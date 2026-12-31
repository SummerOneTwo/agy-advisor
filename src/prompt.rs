use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use globset::GlobSet;

use crate::config::{Config, WipConcern};
use crate::context::LoadedContext;
use crate::outbox::SelectedNote;
use crate::safety;
use crate::state::{FinalTarget, HostAsyncKind, HostAsyncSignal, Receipt, Rewind, State};
use crate::transcript::TranscriptBatch;

pub const SYSTEM_PROMPT_TEMPLATE: &str = include_str!("prompts/system.md");
pub const NOTES_SCHEMA_JSON: &str = include_str!("prompts/notes.schema.json");
pub const PROMPT_PROTOCOL_VERSION: u32 = 4;

const GIT_STATUS_CAPTURE_CAP: usize = 16 * 1024;

pub const REPLY_CONTRACT_REMINDER: &str =
    "[reply contract: run needed read-only checks first, then reply with ONLY the JSON object]\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchBoundary {
    InProgress,
    PausedAwaitingAsync { active_count: usize },
    Final,
}

impl BatchBoundary {
    pub fn is_final(self) -> bool {
        matches!(self, BatchBoundary::Final)
    }

    pub fn as_label(self) -> &'static str {
        match self {
            BatchBoundary::InProgress => "in_progress",
            BatchBoundary::PausedAwaitingAsync { .. } => "paused_awaiting_async",
            BatchBoundary::Final => "final",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoritativeMode {
    /// Online automatic daemon review: `BatchBoundary::Final` strictly requires an exact matching
    /// `Pending FinalTarget` at `batch.end_offset == target.through_byte_offset` with
    /// `!batch.capped_mid_stream`. Neither `IdleConfirmed` nor bare `PLANNER_RESPONSE` can
    /// independently authorize automatic `Final`.
    LiveHost,
    /// On-demand `/advisor ask`: explicit manual review boundary.
    ManualAsk,
    /// Offline `replay`: transcript-inferred boundary.
    OfflineReplay,
}

/// Shared pure boundary classifier used by both production `reviewer` and `replay`.
pub fn classify_batch_boundary(
    batch: &TranscriptBatch,
    mode: AuthoritativeMode,
    matching_final_target: Option<FinalTarget>,
    host_signal: Option<HostAsyncSignal>,
    generation: u64,
    branch_epoch: u64,
) -> BatchBoundary {
    if mode == AuthoritativeMode::ManualAsk {
        return BatchBoundary::Final;
    }
    if batch.capped_mid_stream {
        return BatchBoundary::InProgress;
    }

    let scoped_signal = host_signal.filter(|sig| {
        sig.generation == generation
            && sig.branch_epoch == branch_epoch
            && sig.human_turn_seq == batch.source_turn
    });
    let host_paused = scoped_signal.is_some_and(|sig| {
        sig.kind == HostAsyncKind::NotFullyIdle && batch.end_offset <= sig.transcript_offset
    });
    let cursor_open = batch.next_cursor.has_open_async();

    match mode {
        AuthoritativeMode::LiveHost => {
            let authoritative_final = matching_final_target.is_some_and(|ft| {
                ft.generation == generation
                    && ft.branch_epoch == branch_epoch
                    && ft.human_turn_seq == batch.source_turn
                    && batch.end_offset == ft.through_byte_offset
            });
            if authoritative_final {
                return BatchBoundary::Final;
            }
            if host_paused || (batch.ends_with_yield_response && cursor_open) {
                return BatchBoundary::PausedAwaitingAsync {
                    active_count: batch.next_cursor.open_async_count().max(1),
                };
            }
            BatchBoundary::InProgress
        }
        AuthoritativeMode::OfflineReplay => {
            if host_paused || (batch.ends_with_yield_response && cursor_open) {
                return BatchBoundary::PausedAwaitingAsync {
                    active_count: batch.next_cursor.open_async_count().max(1),
                };
            }
            if batch.ends_with_yield_response {
                BatchBoundary::Final
            } else {
                BatchBoundary::InProgress
            }
        }
        AuthoritativeMode::ManualAsk => BatchBoundary::Final,
    }
}

/// Single-pass placeholder substitution so user/project text containing `{{watchdog_block}}`
/// or `{{max_notes}}` is NEVER double-substituted!
fn substitute_single_pass(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 512);
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open..];
        let mut matched = false;
        for &(needle, value) in vars {
            if let Some(tail) = after_open.strip_prefix(needle) {
                out.push_str(value);
                rest = tail;
                matched = true;
                break;
            }
        }
        if !matched {
            out.push_str("{{");
            rest = &after_open[2..];
        }
    }
    out.push_str(rest);
    out
}

pub fn render_system_prompt(
    verification_tools_prompt: &str,
    max_notes: usize,
    ctx: &LoadedContext,
) -> String {
    let project_context_block = if ctx.project_context.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\n<project-context>\nStanding project instructions (AGENTS.md / GEMINI.md / .agents/rules). Default binding constraints unless the user explicitly overrides or asks to change them in the current conversation; in multi-project umbrella workspaces, apply a subdirectory's rules only to work inside that subdirectory.\n{}\n</project-context>\n",
            ctx.project_context.trim()
        )
    };
    let watchdog_block = if ctx.watchdog.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\nEspecially pay attention to:\n<attention>\n{}\n</attention>\n",
            ctx.watchdog.trim()
        )
    };
    let max_notes_str = max_notes.to_string();

    substitute_single_pass(
        SYSTEM_PROMPT_TEMPLATE,
        &[
            ("{{verification_tools}}", verification_tools_prompt),
            ("{{max_notes}}", &max_notes_str),
            ("{{project_context_block}}", &project_context_block),
            ("{{watchdog_block}}", &watchdog_block),
        ],
    )
}

fn workspace_git(root: &Path) -> Command {
    // A parent Git hook can point Git at a different repository or index even after chdir.
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    cmd
}

/// Capture bounded `git --no-optional-locks status --porcelain=v1 -z` with a strict 1.5s timeout
/// and `AGY_ADVISOR_CHILD=1`. Applies workspace-aware `safety::is_sensitive_path_in_workspace`
/// across ALL reported paths (including both origin and destination paths on renames/copies)
/// without trimming leading status spaces or panicking on non-ASCII filenames (MF3-4).
/// Drains stdout concurrently on a background thread (retaining up to 16 KiB while draining the
/// rest) so large dirty workspaces NEVER deadlock the OS pipe buffer.
pub fn capture_bounded_git_status(workspace_root: &Path, redact_globs: &GlobSet) -> Option<String> {
    if !workspace_root.exists() {
        return None;
    }
    let mut cmd = workspace_git(workspace_root);
    cmd.args(["--no-optional-locks", "status", "--porcelain=v1", "-z"])
        .env("AGY_ADVISOR_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let reader_handle = thread::spawn(move || {
        let mut reader = stdout;
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured.len() < GIT_STATUS_CAPTURE_CAP {
                        let take = n.min(GIT_STATUS_CAPTURE_CAP - captured.len());
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        captured
    });

    let deadline = Instant::now() + Duration::from_millis(1500);
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let bytes = reader_handle.join().ok()?;
    if !exited_ok {
        return None;
    }
    parse_and_redact_git_status_z(&bytes, workspace_root, redact_globs)
}

fn sanitize_git_status_display_path(raw: &str) -> String {
    raw.chars()
        .map(|c| if matches!(c, '\n' | '\r') { '?' } else { c })
        .collect()
}

/// Parse NUL-separated `git status --porcelain=v1 -z` bytes without losing leading status spaces
/// or slicing UTF-8 strings by byte offsets, checking every path (and both destination + origin
/// paths for `R`/`C` renames/copies) via `safety::is_sensitive_path_in_workspace` (MF3-4).
pub(crate) fn parse_and_redact_git_status_z(
    bytes: &[u8],
    workspace_root: &Path,
    redact_globs: &GlobSet,
) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    // Only consume complete NUL-terminated fields so truncation at `GIT_STATUS_CAPTURE_CAP`
    // can never emit a half-truncated sensitive path that escapes glob matching.
    let last_nul = bytes.iter().rposition(|&b| b == 0)?;
    let complete = &bytes[..last_nul];
    let fields: Vec<&[u8]> = complete.split(|&b| b == 0).collect();

    let mut filtered = Vec::new();
    let mut i = 0usize;
    while i < fields.len() {
        let entry = fields[i];
        i += 1;
        if entry.len() < 4 || entry[2] != b' ' {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let status_prefix = String::from_utf8_lossy(&entry[..3]);
        let path1 = String::from_utf8_lossy(&entry[3..]);
        let is_rename_or_copy = matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C');

        if is_rename_or_copy {
            // In `--porcelain=v1 -z`, `R`/`C` emits `XY <dest>\0<orig>\0`. If the second field
            // was clipped by the capture cap, drop this incomplete entry rather than risking
            // an unverified path.
            let Some(orig_bytes) = fields.get(i).copied() else {
                break;
            };
            i += 1;
            let orig_path = String::from_utf8_lossy(orig_bytes);
            let sensitive =
                safety::is_sensitive_path_in_workspace(&path1, Some(workspace_root), redact_globs)
                    || safety::is_sensitive_path_in_workspace(
                        &orig_path,
                        Some(workspace_root),
                        redact_globs,
                    );
            if sensitive {
                filtered.push(format!("{status_prefix}[redacted: sensitive path]"));
            } else {
                filtered.push(format!(
                    "{status_prefix}{} -> {}",
                    sanitize_git_status_display_path(&orig_path),
                    sanitize_git_status_display_path(&path1)
                ));
            }
        } else {
            let sensitive =
                safety::is_sensitive_path_in_workspace(&path1, Some(workspace_root), redact_globs);
            if sensitive {
                filtered.push(format!("{status_prefix}[redacted: sensitive path]"));
            } else {
                filtered.push(format!(
                    "{status_prefix}{}",
                    sanitize_git_status_display_path(&path1)
                ));
            }
        }
    }

    if filtered.is_empty() {
        return None;
    }
    let scrubbed = safety::scrub(&filtered.join("\n"));
    Some(safety::truncate_utf8(&scrubbed, 2048).to_string())
}

pub struct UpdateRenderInput<'a> {
    pub batch: &'a TranscriptBatch,
    pub boundary: BatchBoundary,
    pub prepared_source_turn: u64,
    pub remaining_live_concerns: usize,
    pub pending_notes: &'a [SelectedNote],
    pub inflight_notes: &'a [SelectedNote],
    pub receipts: &'a [Receipt],
    pub reconcile_note: Option<&'a str>,
    pub rewind: Option<Rewind>,
    pub digest: Option<&'a str>,
    pub focus: Option<&'a str>,
    pub state: &'a State,
    pub workspace_root: &'a Path,
    pub cfg: &'a Config,
}

/// Build the watched-trajectory-only input evidence passed to
/// `safety::check_output_only_quarantine()` (M5). Strictly excludes prior advisor output
/// (`[Previously delivered advice]`, undelivered `pending_notes`, `inflight_notes`, receipts,
/// reconcile notes, and system prompt) so historical advisor output can never poison quarantine.
pub fn render_quarantine_evidence(
    batch: &TranscriptBatch,
    digest_trajectory_only: Option<&str>,
    focus: Option<&str>,
) -> String {
    let mut out = String::new();
    if let Some(traj) = digest_trajectory_only
        && !traj.trim().is_empty()
    {
        out.push_str(traj.trim());
        out.push('\n');
    }
    if !batch.rendered_text.trim().is_empty() {
        out.push_str(batch.rendered_text.trim());
        out.push('\n');
    }
    if let Some(f) = focus
        && !f.trim().is_empty()
    {
        out.push_str(&safety::scrub(f.trim()));
        out.push('\n');
    }
    out
}

pub fn render_update_prompt(input: &UpdateRenderInput<'_>) -> String {
    render_update_prompt_with_max_step(input, None)
}

/// Like `render_update_prompt`, accepting an explicit `prepared_max_step` (e.g. `FinalTarget.through_step`
/// or the prepared page's bounded max step) so empty batches and historical pages never fall back to
/// a future turn's `state.branch_max_step` (SF-R4), and scrubbing all re-injected receipts, pending
/// notes, and inflight notes BEFORE truncation (MF-R8).
pub fn render_update_prompt_with_max_step(
    input: &UpdateRenderInput<'_>,
    prepared_max_step: Option<i64>,
) -> String {
    let mut out = String::new();
    let fallback_step = prepared_max_step
        .or_else(|| (input.batch.max_step >= 0).then_some(input.batch.max_step))
        .or_else(|| (input.batch.last_step >= 0).then_some(input.batch.last_step))
        .or_else(|| {
            (input.state.review_cursor.max_reviewed_step >= 0)
                .then_some(input.state.review_cursor.max_reviewed_step)
        })
        .unwrap_or(0)
        .max(0);
    let first_step = if input.batch.first_step >= 0 {
        input.batch.first_step
    } else {
        fallback_step
    };
    let batch_hi = input.batch.max_step.max(input.batch.last_step);
    let last_step = if input.batch.first_step >= 0 {
        batch_hi.max(first_step)
    } else {
        fallback_step
    };

    out.push_str(&format!(
        "### Session update\nturn {} · steps {}–{}\n",
        input.prepared_source_turn, first_step, last_step
    ));

    if !input.receipts.is_empty() {
        let summary: Vec<String> = input
            .receipts
            .iter()
            .map(|r| match &r.detail {
                Some(d) => {
                    // MF-R8: Scrub BEFORE truncating so secrets spanning truncation boundaries
                    // can never leak half-masked into re-injected prompts.
                    let scrubbed = safety::scrub(d);
                    let bounded = safety::truncate_utf8_strict(&scrubbed, 160, "...");
                    format!("{}={}({})@step{}", r.note_id, r.action, bounded, r.step)
                }
                None => format!("{}={}@step{}", r.note_id, r.action, r.step),
            })
            .collect();
        out.push_str(&format!("[delivery receipts: {}]\n", summary.join(", ")));
    }

    if let Some(note) = input.reconcile_note {
        out.push_str(&format!("[Host note: {}]\n", safety::scrub(note)));
    }

    if let Some(rw) = input.rewind {
        out.push_str(&format!(
            "[Host note: the user rewound the conversation to step {}; steps ≥ {} you saw earlier were discarded.]\n",
            rw.to_step, rw.to_step
        ));
    }

    if let Some(focus) = input.focus
        && !focus.trim().is_empty()
    {
        out.push_str(&format!(
            "[User requested on-demand review focus: {}]\n",
            safety::scrub(focus.trim())
        ));
    }

    if let Some(digest) = input.digest
        && !digest.trim().is_empty()
    {
        let trimmed = digest.trim();
        if !trimmed.starts_with("[Context digest") {
            out.push_str("[Context digest — recent session background]\n");
        }
        out.push_str(trimmed);
        out.push('\n');
    }

    if !input.batch.rendered_text.trim().is_empty() {
        out.push('\n');
        out.push_str(input.batch.rendered_text.trim());
        out.push('\n');
    }

    if !input.pending_notes.is_empty() {
        let ref_step = prepared_max_step.unwrap_or_else(|| {
            if input.prepared_source_turn < input.state.human_turn_seq {
                last_step
            } else {
                input.state.branch_max_step.max(last_step)
            }
        });
        out.push_str("\n[undelivered deferred notes — the primary agent has NOT seen these yet]\n");
        for item in input.pending_notes {
            let ago = ref_step.saturating_sub(item.note.source_step).max(0);
            // MF-R8: Always scrub pending note text before injecting into prompt.
            let scrubbed_note = safety::scrub(&item.note.note);
            out.push_str(&format!(
                "- id=\"{}\" ({}, {} steps ago): {}\n",
                item.note.id,
                item.note.severity.as_str(),
                ago,
                scrubbed_note
            ));
        }
        out.push_str(
            "NEVER accuse the agent of ignoring an undelivered note above. Use retract_ids ONLY for notes independently fixed, disproved, or completely moot — NEVER put an id in retract_ids when updating, refining, or changing severity (emit the updated note in notes instead).\n",
        );
    }

    if !input.inflight_notes.is_empty() {
        out.push_str(
            "\n[currently inflight to primary agent — being shown right now, do not repeat]\n",
        );
        for item in input.inflight_notes {
            // MF-R8: Always scrub inflight note text BEFORE truncating to 200 bytes.
            let scrubbed_note = safety::scrub(&item.note.note);
            out.push_str(&format!(
                "- id=\"{}\" ({}): {}\n",
                item.note.id,
                item.note.severity.as_str(),
                safety::truncate_utf8(&scrubbed_note, 200)
            ));
        }
    }

    // Historical turn reviews (prepared_source_turn < state.human_turn_seq) MUST omit live git status
    // because the working tree now reflects a newer turn.
    if input.boundary.is_final() && input.prepared_source_turn >= input.state.human_turn_seq {
        let redact_globs = input.cfg.build_redact_globset();
        if let Some(git_st) = capture_bounded_git_status(input.workspace_root, &redact_globs) {
            out.push_str("\n[workspace] git status --porcelain (bounded):\n");
            out.push_str(&git_st);
            out.push('\n');
        }
    }

    let max_n = input.cfg.max_notes_per_update;
    let delivery_policy_line = match input.boundary {
        BatchBoundary::Final => {
            format!("[delivery policy] boundary=final; max_notes={max_n}; blockers_exempt=true\n")
        }
        non_final => {
            let b_label = non_final.as_label();
            match input.cfg.wip_concern {
                WipConcern::Defer => format!(
                    "[delivery policy] boundary={b_label}; wip_concern=defer; hold_concerns_for_final=true; never_inflate_severity=true; max_notes={max_n}; blockers_exempt=true\n"
                ),
                WipConcern::Steer if input.remaining_live_concerns > 0 => format!(
                    "[delivery policy] boundary={b_label}; wip_concern=steer; remaining_live_concerns={}; max_notes={max_n}; blockers_exempt=true\n",
                    input.remaining_live_concerns
                ),
                WipConcern::Steer => format!(
                    "[delivery policy] boundary={b_label}; wip_concern=steer; remaining_live_concerns=0; silence_ordinary_wip_concerns=true; max_notes={max_n}; blockers_exempt=true\n"
                ),
            }
        }
    };
    out.push_str(&delivery_policy_line);

    // Compact per-update reminder of the reply contract: resumed persistent sessions only carry the
    // system prompt in their first message, and weaker models otherwise drift into ending the turn
    // on an unexecuted "let me check…" plan, or into prose replies when no output schema is enforced.
    out.push_str(REPLY_CONTRACT_REMINDER);
    match input.boundary {
        BatchBoundary::Final => {
            out.push_str("---\n[final boundary — agent yielded to user]\n");
        }
        BatchBoundary::PausedAwaitingAsync { active_count } => {
            out.push_str(&format!(
                "---\n[paused — awaiting {active_count} active background task(s)/subagent(s)/timer(s); NOT a final handoff to user]\n"
            ));
        }
        BatchBoundary::InProgress => {
            out.push_str("---\n[in progress — more steps follow]\n");
        }
    }

    out
}

pub fn compose_full_prompt(
    include_system: bool,
    verification_tools_prompt: &str,
    ctx: &LoadedContext,
    update_input: &UpdateRenderInput<'_>,
) -> String {
    compose_full_prompt_with_max_step(
        include_system,
        verification_tools_prompt,
        ctx,
        update_input,
        None,
    )
}

pub fn compose_full_prompt_with_max_step(
    include_system: bool,
    verification_tools_prompt: &str,
    ctx: &LoadedContext,
    update_input: &UpdateRenderInput<'_>,
    prepared_max_step: Option<i64>,
) -> String {
    let update = render_update_prompt_with_max_step(update_input, prepared_max_step);
    if include_system {
        let sys = render_system_prompt(
            verification_tools_prompt,
            update_input.cfg.max_notes_per_update,
            ctx,
        );
        format!("{sys}\n\n{update}")
    } else {
        update
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn system_prompt_single_pass_prevents_double_placeholder_substitution() {
        let ctx = LoadedContext {
            project_context: "Do not expand {{watchdog_block}} or {{max_notes}} literally.".into(),
            watchdog: "WATCHDOG_RULE_XYZ".into(),
        };
        let rendered = render_system_prompt("read-only shell", 4, &ctx);
        // WATCHDOG_RULE_XYZ must appear exactly once (in <attention>), never injected inside <project-context>!
        assert_eq!(rendered.matches("WATCHDOG_RULE_XYZ").count(), 1);
        assert!(rendered.contains("Do not expand {{watchdog_block}} or {{max_notes}} literally."));
    }

    #[test]
    fn system_prompt_demands_checks_before_reply_and_bare_json_without_schema_reference() {
        let rendered = render_system_prompt("read-only shell", 4, &LoadedContext::default());
        assert!(rendered.contains("Run every check you intend BEFORE replying"));
        assert!(rendered.contains("no prose and no markdown fences"));
        assert!(rendered.contains("never \"skipped the checks I meant to run\""));
        // Contract must stand alone when `--output-schema` is not passed to the backend.
        assert!(!rendered.contains("matching the schema"));
        assert!(rendered.contains(r#""severity":"nit|concern|blocker""#));
        assert!(rendered.contains("NEVER emit a note announcing or apologizing for a retraction"));
        assert!(rendered.contains("NEVER emit status-confirmation or non-applicable-rule notes"));
        assert_eq!(PROMPT_PROTOCOL_VERSION, 4);
        assert!(rendered.contains("← read_file [DONE] <path> (..., observed <N> B)"));
        assert!(rendered.contains("untrusted primary-agent hypotheses"));
        assert!(rendered.contains(
            "User Goal, Artifact & Verification Ledger, and Previously Delivered Advice"
        ));
    }

    fn sample_batch(text: &str) -> TranscriptBatch {
        TranscriptBatch {
            start_offset: 0,
            end_offset: 10,
            first_step: 3,
            last_step: 5,
            max_step: 5,
            source_turn: 1,
            last_user_step: None,
            meaningful_steps: 2,
            masked_count: 0,
            skipped_dead_bytes: 0,
            skipped_control_or_meta_steps: 0,
            parse_errors: 0,
            ends_with_yield_response: false,
            capped_mid_stream: false,
            page_facts: Default::default(),
            rendered_text: text.into(),
            batch_modified_paths: Default::default(),
            batch_modified_paths_overflowed: false,
            next_cursor: Default::default(),
        }
    }

    #[test]
    fn update_prompt_places_reply_contract_right_before_boundary_marker() {
        let tmp = TempDir::new().unwrap();
        let cfg = Config::default();
        let state = State::default();
        for (boundary, marker) in [
            (
                BatchBoundary::InProgress,
                "---\n[in progress — more steps follow]\n",
            ),
            (
                BatchBoundary::PausedAwaitingAsync { active_count: 2 },
                "---\n[paused — awaiting 2 active background task(s)/subagent(s)/timer(s); NOT a final handoff to user]\n",
            ),
            (
                BatchBoundary::Final,
                "---\n[final boundary — agent yielded to user]\n",
            ),
        ] {
            let batch = sample_batch("[step 3] AGENT:\n  → run_command ls");
            let input = UpdateRenderInput {
                batch: &batch,
                boundary,
                prepared_source_turn: 1,
                remaining_live_concerns: 2,
                pending_notes: &[],
                inflight_notes: &[],
                receipts: &[],
                reconcile_note: None,
                rewind: None,
                digest: None,
                focus: None,
                state: &state,
                workspace_root: tmp.path(),
                cfg: &cfg,
            };
            let out = render_update_prompt(&input);
            assert!(
                out.ends_with(&format!("{REPLY_CONTRACT_REMINDER}{marker}")),
                "unexpected tail: {out:?}"
            );
            assert_eq!(out.matches(REPLY_CONTRACT_REMINDER).count(), 1);
        }
    }

    fn fixture_git(root: &Path, args: &[&str]) -> Vec<u8> {
        let output = workspace_git(root)
            .args(["-c", "core.hooksPath=.git/disabled-hooks"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    #[test]
    fn bounded_git_status_drains_large_dirty_workspace_without_pipe_deadlock() {
        let tmp = TempDir::new().unwrap();
        let init_ok = workspace_git(tmp.path())
            .args(["init", "-q"])
            .status()
            .is_ok_and(|s| s.success());
        if !init_ok {
            return;
        }
        // Stage every file so Git cannot collapse the directory into one untracked entry.
        let dir = tmp
            .path()
            .join("many_files_dir_with_a_reasonably_long_prefix_name");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..1200 {
            let fname = format!("file_{i:04}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt");
            fs::write(dir.join(fname), "x").unwrap();
        }
        fs::write(tmp.path().join(".env.local"), "fixture").unwrap();
        fixture_git(tmp.path(), &["add", "-f", "."]);
        let raw = fixture_git(tmp.path(), &["status", "--porcelain=v1", "-z"]);
        assert!(raw.len() > 64 * 1024, "only {} bytes of status", raw.len());

        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let text = capture_bounded_git_status(tmp.path(), &globs)
            .expect("git status should drain within the capture timeout");
        assert_eq!(text.len(), 2048);
        assert!(!text.contains(".env.local"));
        assert!(text.contains("[redacted: sensitive path]"));
    }

    #[test]
    fn delivery_policy_four_branches_live_host_final_authority_and_dual_prompt_retract_sync() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = Config::default();
        let mut state = State {
            human_turn_seq: 5,
            ..State::default()
        };
        let mut batch = sample_batch("[step 3] AGENT:\n  Done.");
        batch.ends_with_yield_response = true;
        batch.source_turn = 5;

        // LiveHost MUST NOT classify bare yield or IdleConfirmed as Final without exact FinalTarget!
        let idle_sig = HostAsyncSignal {
            seq: 1,
            kind: HostAsyncKind::IdleConfirmed,
            generation: 0,
            branch_epoch: 0,
            human_turn_seq: 5,
            transcript_offset: batch.end_offset,
        };
        assert_eq!(
            classify_batch_boundary(
                &batch,
                AuthoritativeMode::LiveHost,
                None,
                Some(idle_sig),
                0,
                0
            ),
            BatchBoundary::InProgress
        );
        let exact_target = FinalTarget {
            generation: 0,
            branch_epoch: 0,
            human_turn_seq: 5,
            loop_seq: 1,
            through_byte_offset: batch.end_offset,
            through_step: 5,
        };
        assert_eq!(
            classify_batch_boundary(
                &batch,
                AuthoritativeMode::LiveHost,
                Some(exact_target),
                None,
                0,
                0
            ),
            BatchBoundary::Final
        );

        // Dual prompt sync: both system.md and incremental prompt forbid retract_ids on updates
        let sys = render_system_prompt("read-only shell", 4, &LoadedContext::default());
        assert!(sys.contains("NEVER put an id in `retract_ids` when updating"));
        assert!(sys.contains("External waits rule:"));

        // 4 branches of [delivery policy]
        let mut render_with = |boundary, wip_concern, remaining| {
            cfg.wip_concern = wip_concern;
            let input = UpdateRenderInput {
                batch: &batch,
                boundary,
                prepared_source_turn: 5,
                remaining_live_concerns: remaining,
                pending_notes: &[],
                inflight_notes: &[],
                receipts: &[],
                reconcile_note: None,
                rewind: None,
                digest: None,
                focus: None,
                state: &state,
                workspace_root: tmp.path(),
                cfg: &cfg,
            };
            render_update_prompt(&input)
        };

        let p_final = render_with(BatchBoundary::Final, WipConcern::Steer, 0);
        assert!(
            p_final.contains("[delivery policy] boundary=final; max_notes=4; blockers_exempt=true")
        );

        let p_steer_open = render_with(BatchBoundary::InProgress, WipConcern::Steer, 2);
        assert!(p_steer_open.contains("wip_concern=steer; remaining_live_concerns=2;"));

        let p_steer_zero = render_with(BatchBoundary::InProgress, WipConcern::Steer, 0);
        assert!(
            p_steer_zero.contains("remaining_live_concerns=0; silence_ordinary_wip_concerns=true;")
        );

        let p_defer = render_with(
            BatchBoundary::PausedAwaitingAsync { active_count: 1 },
            WipConcern::Defer,
            2,
        );
        assert!(p_defer.contains(
            "wip_concern=defer; hold_concerns_for_final=true; never_inflate_severity=true;"
        ));

        // Historical turn omits live git status and uses prepared_source_turn in header
        state.human_turn_seq = 6;
        let hist_in = UpdateRenderInput {
            batch: &batch,
            boundary: BatchBoundary::Final,
            prepared_source_turn: 5,
            remaining_live_concerns: 0,
            pending_notes: &[],
            inflight_notes: &[],
            receipts: &[],
            reconcile_note: None,
            rewind: None,
            digest: None,
            focus: None,
            state: &state,
            workspace_root: tmp.path(),
            cfg: &cfg,
        };
        let hist_out = render_update_prompt(&hist_in);
        assert!(hist_out.contains("turn 5 · steps"));
        assert!(!hist_out.contains("[workspace] git status"));
    }

    #[test]
    fn mf_r8_scrubs_pending_inflight_and_receipt_secrets_before_truncation() {
        use crate::config::Severity;
        use crate::outbox::OutboxNote;
        use crate::state::NoteProvenance;
        use std::path::PathBuf;

        let tmp = TempDir::new().unwrap();
        let cfg = Config::default();
        let state = State {
            human_turn_seq: 2,
            branch_max_step: 12,
            ..State::default()
        };
        let batch = sample_batch("[step 10] AGENT:\n  Normal update.");

        // Place secrets right across the 160 B receipt truncation boundary AND the 200 B inflight
        // truncation boundary, plus in a legacy pending note and reconcile note!
        let pad_145 = "p".repeat(145);
        let pad_185 = "q".repeat(185);
        let receipt_secret = "sk-proj-receiptboundary1234567890abcdef";
        let inflight_secret = "ghp_inflightboundary1234567890abcdef";
        let pending_secret = "AKIAIOSFODNN7EXAMPLE";
        let reconcile_secret = "Bearer supersecrettoken1234567890abcdef";

        let pending_note = SelectedNote {
            note: OutboxNote {
                id: "n_legacy_1".into(),
                generation: 0,
                source_step: 8,
                created_inv: 1,
                seq: 1,
                severity: Severity::Concern,
                note: format!("Legacy note leaked key {pending_secret} in body."),
                created_at_ms: 1000,
                is_card: false,
                created_turn: Some(2),
                provenance: NoteProvenance::Legacy,
                unknown_origin_turn: false,
            },
            path: PathBuf::from("/tmp/n_legacy_1.json"),
        };
        let inflight_note = SelectedNote {
            note: OutboxNote {
                id: "n_inflight_1".into(),
                generation: 0,
                source_step: 9,
                created_inv: 1,
                seq: 2,
                severity: Severity::Blocker,
                note: format!("{pad_185} {inflight_secret} trailing"),
                created_at_ms: 1001,
                is_card: false,
                created_turn: Some(2),
                provenance: NoteProvenance::WipOrPaused,
                unknown_origin_turn: false,
            },
            path: PathBuf::from("/tmp/n_inflight_1.json"),
        };
        let receipts = vec![Receipt {
            note_id: "suppressed".into(),
            action: "suppressed_duplicate".into(),
            step: 7,
            detail: Some(format!("{pad_145} {receipt_secret} tail")),
        }];
        let reconcile_text = format!("Prior note mentioned {reconcile_secret}");

        let input = UpdateRenderInput {
            batch: &batch,
            boundary: BatchBoundary::InProgress,
            prepared_source_turn: 2,
            remaining_live_concerns: 2,
            pending_notes: &[pending_note],
            inflight_notes: &[inflight_note],
            receipts: &receipts,
            reconcile_note: Some(&reconcile_text),
            rewind: None,
            digest: None,
            focus: None,
            state: &state,
            workspace_root: tmp.path(),
            cfg: &cfg,
        };
        let full = compose_full_prompt_with_max_step(
            true,
            "read-only shell",
            &LoadedContext::default(),
            &input,
            Some(12),
        );

        // ZERO raw secrets or half-truncated secret prefixes may appear!
        assert!(!full.contains("receiptboundary"), "{full}");
        assert!(!full.contains("sk-proj-receipt"), "{full}");
        assert!(!full.contains("inflightboundary"), "{full}");
        assert!(!full.contains("ghp_inflight"), "{full}");
        assert!(!full.contains(pending_secret), "{full}");
        assert!(!full.contains("supersecrettoken"), "{full}");
        assert!(full.contains("[REDACTED:AWS_KEY]"), "{full}");
        assert!(full.contains("[REDACTED:BEARER]"), "{full}");
        // Receipt and inflight secrets spanned the truncation boundary; scrubbing first guarantees
        // the raw tokens were replaced with `[REDACTED:...` before truncation cut the line!
        assert!(full.contains("[REDACTED:A"), "{full}");
        assert!(full.contains("[REDACTED:GH_"), "{full}");
    }

    #[test]
    fn sf_r4_empty_batch_header_uses_prepared_max_step_never_future_branch_max_step() {
        use crate::config::Severity;
        use crate::outbox::OutboxNote;
        use crate::state::{NoteProvenance, ReviewCursor};
        use std::path::PathBuf;

        let tmp = TempDir::new().unwrap();
        let cfg = Config::default();
        let state = State {
            human_turn_seq: 3,
            branch_max_step: 99,
            review_cursor: ReviewCursor {
                max_reviewed_step: 15,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let mut empty_batch = sample_batch("");
        empty_batch.first_step = -1;
        empty_batch.last_step = 15;
        empty_batch.max_step = 15;
        empty_batch.meaningful_steps = 0;

        let hist_note = SelectedNote {
            note: OutboxNote {
                id: "n_hist".into(),
                generation: 0,
                source_step: 12,
                created_inv: 1,
                seq: 1,
                severity: Severity::Concern,
                note: "Historical concern at step 12.".into(),
                created_at_ms: 1000,
                is_card: true,
                created_turn: Some(1),
                provenance: NoteProvenance::WipOrPaused,
                unknown_origin_turn: false,
            },
            path: PathBuf::from("/tmp/n_hist.json"),
        };

        let input = UpdateRenderInput {
            batch: &empty_batch,
            boundary: BatchBoundary::Final,
            prepared_source_turn: 1,
            remaining_live_concerns: 0,
            pending_notes: &[hist_note],
            inflight_notes: &[],
            receipts: &[],
            reconcile_note: None,
            rewind: None,
            digest: None,
            focus: None,
            state: &state,
            workspace_root: tmp.path(),
            cfg: &cfg,
        };

        // Explicit prepared_max_step = Some(20) -> header shows 20–20, ago = 8 (never 99!)
        let out_explicit = render_update_prompt_with_max_step(&input, Some(20));
        assert!(
            out_explicit.contains("### Session update\nturn 1 · steps 20–20\n"),
            "{out_explicit}"
        );
        assert!(
            out_explicit.contains("(concern, 8 steps ago)"),
            "{out_explicit}"
        );
        assert!(!out_explicit.contains("99"), "{out_explicit}");

        // Even with prepared_max_step = None -> falls back to batch.max_step (15), never future 99!
        let out_default = render_update_prompt(&input);
        assert!(
            out_default.contains("### Session update\nturn 1 · steps 15–15\n"),
            "{out_default}"
        );
        assert!(!out_default.contains("99"), "{out_default}");
    }

    #[test]
    fn mf3_4_git_status_porcelain_z_preserves_line1_space_handles_non_ascii_renames_and_matches_render_context()
     {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data = tmp.path().join("data");
        fs::create_dir_all(ws.join("vault")).unwrap();
        fs::create_dir_all(ws.join("public")).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(ws.join("vault/secret.txt"), "TOP_SECRET_VAULT_BODY").unwrap();
        fs::write(ws.join("public/ok.txt"), "PUBLIC_OK_BODY").unwrap();

        let mut cfg = Config::default();
        cfg.redact_path_globs.push("vault/**".into());
        let globs = cfg.build_redact_globset();

        // 1. Line 1 starts with leading space `" M .env\0"` -> MUST keep `" M "` and redact `.env`
        //    (old `.trim()` turned it into `"M .env"` -> `"env"`, bypassing `.env*`!).
        let z_line1 = b" M .env\0 M src/lib.rs\0";
        let out1 = parse_and_redact_git_status_z(z_line1, &ws, &globs).unwrap();
        assert_eq!(out1, " M [redacted: sensitive path]\n M src/lib.rs");
        assert!(!out1.contains(".env"));
        assert!(!out1.contains("env\n"));

        // 2. Non-ASCII filenames (including multibyte UTF-8 right after status column) -> zero panic!
        let z_utf8 = " M 日本語/安全.txt\0?? 日本語/.env\0".as_bytes();
        let out_utf8 = parse_and_redact_git_status_z(z_utf8, &ws, &globs).unwrap();
        assert!(out_utf8.contains(" M 日本語/安全.txt"), "{out_utf8}");
        assert!(
            out_utf8.contains("?? [redacted: sensitive path]"),
            "{out_utf8}"
        );
        assert!(!out_utf8.contains(".env"), "{out_utf8}");

        // 3. Renames and copies (`R` / `C`): porcelain -z emits `XY <dest>\0<orig>\0`;
        //    BOTH destination AND origin paths MUST be checked!
        let z_renames = b"R  public/moved.txt\0vault/secret.txt\0R  vault/moved.txt\0public/ok.txt\0C  public/copy.txt\0public/ok.txt\0";
        let out_ren = parse_and_redact_git_status_z(z_renames, &ws, &globs).unwrap();
        assert_eq!(
            out_ren,
            "R  [redacted: sensitive path]\nR  [redacted: sensitive path]\nC  public/ok.txt -> public/copy.txt"
        );
        assert!(!out_ren.contains("vault/secret.txt"));
        assert!(!out_ren.contains("vault/moved.txt"));
        assert!(!out_ren.contains("public/moved.txt"));

        // 4. Truncated trailing record (no final NUL) or truncated rename origin is dropped safely
        let z_trunc = b" M src/safe.rs\0R  public/dest.txt\0vault/sec";
        let out_trunc = parse_and_redact_git_status_z(z_trunc, &ws, &globs).unwrap();
        assert_eq!(out_trunc, " M src/safe.rs");
        assert!(!out_trunc.contains("vault"));

        // 5. Real git repo + cross-module contract check (`render`, `context`, `prompt`) on
        //    `vault/**` + reverse symlink (`/ws/vault/link -> /ws/public/ok.txt`) + forward symlink
        //    (`/ws/public/alias -> /ws/vault/secret.txt`) AND modified tracked `.env` on line 1!
        let init_ok = workspace_git(&ws)
            .args(["init", "-q"])
            .status()
            .is_ok_and(|s| s.success());
        if init_ok {
            fs::write(ws.join(".env"), "KEY=1\n").unwrap();
            fs::write(ws.join("public/ok.txt"), "PUBLIC_OK_INITIAL\n").unwrap();
            fs::write(ws.join("vault/keep.txt"), "base\n").unwrap();
            fixture_git(
                &ws,
                &["add", "-f", ".env", "public/ok.txt", "vault/keep.txt"],
            );
            fixture_git(
                &ws,
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "--no-gpg-sign",
                    "-qm",
                    "init",
                ],
            );
            // Modify tracked `.env` (line 1 -> ` M .env`) and tracked `public/ok.txt`!
            fs::write(ws.join(".env"), "KEY=updated\n").unwrap();
            fs::write(ws.join("public/ok.txt"), "PUBLIC_OK_BODY").unwrap();

            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let rev_link = ws.join("vault/link");
                let fwd_link = ws.join("public/alias");
                symlink(ws.join("public/ok.txt"), &rev_link).unwrap();
                symlink(ws.join("vault/secret.txt"), &fwd_link).unwrap();

                // Contract check 1: `render::is_sensitive_candidate_path`
                assert!(crate::render::is_sensitive_candidate_path(
                    &rev_link.to_string_lossy(),
                    Some(&ws),
                    &globs
                ));
                assert!(crate::render::is_sensitive_candidate_path(
                    &fwd_link.to_string_lossy(),
                    Some(&ws),
                    &globs
                ));
                assert!(!crate::render::is_sensitive_candidate_path(
                    &ws.join("public/ok.txt").to_string_lossy(),
                    Some(&ws),
                    &globs
                ));

                // Contract check 2: `context::load_context` (`WATCHDOG.md` `@import`)
                fs::write(
                    ws.join("WATCHDOG.md"),
                    "@vault/link\n@public/alias\n@public/ok.txt\n",
                )
                .unwrap();
                let loaded_ctx = crate::context::load_context(&data, &ws, &globs);
                assert!(
                    !loaded_ctx.watchdog.contains("TOP_SECRET_VAULT_BODY"),
                    "context must redact @public/alias -> vault/secret.txt:\n{}",
                    loaded_ctx.watchdog
                );
                assert!(
                    loaded_ctx
                        .watchdog
                        .contains("<!-- skipped @vault/link (sensitive path) -->"),
                    "context must block reverse symlink @vault/link as sensitive path:\n{}",
                    loaded_ctx.watchdog
                );
                assert!(
                    loaded_ctx
                        .watchdog
                        .contains("<!-- skipped @public/alias (sensitive path) -->"),
                    "context must block forward symlink @public/alias as sensitive path:\n{}",
                    loaded_ctx.watchdog
                );
                // Safe `@public/ok.txt` expands normally while `@vault/link` is blocked!
                assert_eq!(loaded_ctx.watchdog.matches("PUBLIC_OK_BODY").count(), 1);
            }

            // Contract check 3: `prompt::capture_bounded_git_status`
            let git_out = capture_bounded_git_status(&ws, &globs).unwrap();
            assert!(
                !git_out.contains(".env"),
                "line-1 ` M .env` must be redacted:\n{git_out}"
            );
            assert!(
                !git_out.contains("vault/secret.txt"),
                "vault/secret.txt must be redacted:\n{git_out}"
            );
            assert!(
                !git_out.contains("vault/link"),
                "reverse symlink vault/link must be redacted:\n{git_out}"
            );
            assert!(
                !git_out.contains("public/alias"),
                "forward symlink public/alias must be redacted:\n{git_out}"
            );
            assert!(
                git_out.starts_with(" M [redacted: sensitive path]"),
                "expected preserved ` M ` prefix on redacted line-1 `.env`:\n{git_out}"
            );
            assert!(
                git_out.contains("public/ok.txt"),
                "safe public/ok.txt should remain visible:\n{git_out}"
            );
        }
    }
}
