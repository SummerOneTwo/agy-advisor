use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::context::LoadedContext;
use crate::outbox::SelectedNote;
use crate::safety;
use crate::state::{Receipt, Rewind, State};
use crate::transcript::TranscriptBatch;

pub const SYSTEM_PROMPT_TEMPLATE: &str = include_str!("prompts/system.md");
pub const NOTES_SCHEMA_JSON: &str = include_str!("prompts/notes.schema.json");

const GIT_STATUS_CAPTURE_CAP: usize = 16 * 1024;

pub const REPLY_CONTRACT_REMINDER: &str =
    "[reply contract: run needed read-only checks first, then reply with ONLY the JSON object]\n";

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
            "\n<project-context>\nStanding project instructions (AGENTS.md / GEMINI.md / .agents/rules). Binding on the agent: enforce them, flag drift, NEVER advise against them.\n{}\n</project-context>\n",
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

/// Capture bounded `git status --porcelain` with a strict 1.5s timeout and `AGY_ADVISOR_CHILD=1`.
/// Drains stdout concurrently on a background thread (retaining up to 16 KiB while draining the
/// rest) so large dirty workspaces NEVER deadlock the OS pipe buffer.
pub fn capture_bounded_git_status(workspace_root: &Path) -> Option<String> {
    if !workspace_root.exists() {
        return None;
    }
    let mut cmd = Command::new("git");
    cmd.args(["status", "--porcelain"])
        .current_dir(workspace_root)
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
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let scrubbed = safety::scrub(trimmed);
    Some(safety::truncate_utf8(&scrubbed, 2048).to_string())
}

pub struct UpdateRenderInput<'a> {
    pub batch: &'a TranscriptBatch,
    pub is_final: bool,
    pub pending_notes: &'a [SelectedNote],
    pub receipts: &'a [Receipt],
    pub reconcile_note: Option<&'a str>,
    pub rewind: Option<Rewind>,
    pub digest: Option<&'a str>,
    pub ephemeral_prior_notes: &'a [String],
    pub focus: Option<&'a str>,
    pub state: &'a State,
    pub workspace_root: &'a Path,
    pub cfg: &'a Config,
}

pub fn render_update_prompt(input: &UpdateRenderInput<'_>) -> String {
    let mut out = String::new();
    let first_step = if input.batch.first_step >= 0 {
        input.batch.first_step
    } else {
        input.state.branch_max_step.max(0)
    };
    let last_step = input.batch.last_step.max(first_step);

    out.push_str(&format!(
        "### Session update\nturn {} · steps {}–{}\n",
        input.state.human_turn_seq, first_step, last_step
    ));

    if !input.receipts.is_empty() {
        let summary: Vec<String> = input
            .receipts
            .iter()
            .map(|r| match &r.detail {
                Some(d) => format!("{}={}({})@step{}", r.note_id, r.action, d, r.step),
                None => format!("{}={}@step{}", r.note_id, r.action, r.step),
            })
            .collect();
        out.push_str(&format!("[delivery receipts: {}]\n", summary.join(", ")));
    }

    if let Some(note) = input.reconcile_note {
        out.push_str(&format!("[Host note: {}]\n", note));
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
        out.push_str("[Context digest — recent session background]\n");
        out.push_str(digest.trim());
        out.push('\n');
    }

    if !input.ephemeral_prior_notes.is_empty() {
        out.push_str("[Previously delivered advice in this session (ephemeral mode memory)]\n");
        for item in input.ephemeral_prior_notes {
            out.push_str(&format!("- {}\n", safety::truncate_utf8(item, 220)));
        }
    }

    if !input.batch.rendered_text.trim().is_empty() {
        out.push('\n');
        out.push_str(input.batch.rendered_text.trim());
        out.push('\n');
    }

    if !input.pending_notes.is_empty() {
        out.push_str("\n[pending deferred notes not yet shown to agent]\n");
        for item in input.pending_notes {
            let ago = input
                .state
                .branch_max_step
                .saturating_sub(item.note.source_step)
                .max(0);
            out.push_str(&format!(
                "- id=\"{}\" ({}, {} steps ago): {}\n",
                item.note.id,
                item.note.severity.as_str(),
                ago,
                item.note.note
            ));
        }
        out.push_str("List ids now fixed or moot in retract_ids.\n");
    }

    if input.is_final
        && let Some(git_st) = capture_bounded_git_status(input.workspace_root)
    {
        out.push_str("\n[workspace] git status --porcelain (bounded):\n");
        out.push_str(&git_st);
        out.push('\n');
    }

    // Compact per-update reminder of the reply contract: resumed persistent sessions only carry the
    // system prompt in their first message, and weaker models otherwise drift into ending the turn
    // on an unexecuted "let me check…" plan, or into prose replies when no output schema is enforced.
    out.push_str(REPLY_CONTRACT_REMINDER);
    if input.is_final {
        out.push_str("---\n[final boundary — agent yielded]\n");
    } else {
        out.push_str("---\n[in progress — more steps follow]\n");
    }

    let _ = input.cfg;
    out
}

pub fn compose_full_prompt(
    include_system: bool,
    verification_tools_prompt: &str,
    ctx: &LoadedContext,
    update_input: &UpdateRenderInput<'_>,
) -> String {
    let update = render_update_prompt(update_input);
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
    }

    fn sample_batch(text: &str) -> TranscriptBatch {
        TranscriptBatch {
            start_offset: 0,
            end_offset: 10,
            first_step: 3,
            last_step: 5,
            meaningful_steps: 2,
            skipped_dead_bytes: 0,
            skipped_control_or_meta_steps: 0,
            parse_errors: 0,
            ends_with_yield_response: false,
            capped_mid_stream: false,
            rendered_text: text.into(),
            next_cursor: Default::default(),
        }
    }

    #[test]
    fn update_prompt_places_reply_contract_right_before_boundary_marker() {
        let tmp = TempDir::new().unwrap();
        let cfg = Config::default();
        let state = State::default();
        for is_final in [false, true] {
            let batch = sample_batch("[step 3] AGENT:\n  → run_command ls");
            let input = UpdateRenderInput {
                batch: &batch,
                is_final,
                pending_notes: &[],
                receipts: &[],
                reconcile_note: None,
                rewind: None,
                digest: None,
                ephemeral_prior_notes: &[],
                focus: None,
                state: &state,
                workspace_root: tmp.path(),
                cfg: &cfg,
            };
            let out = render_update_prompt(&input);
            let marker = if is_final {
                "---\n[final boundary — agent yielded]\n"
            } else {
                "---\n[in progress — more steps follow]\n"
            };
            assert!(
                out.ends_with(&format!("{REPLY_CONTRACT_REMINDER}{marker}")),
                "unexpected tail: {out:?}"
            );
            assert_eq!(out.matches(REPLY_CONTRACT_REMINDER).count(), 1);
        }
    }

    #[test]
    fn bounded_git_status_drains_large_dirty_workspace_without_pipe_deadlock() {
        let tmp = TempDir::new().unwrap();
        let init_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(tmp.path())
            .status()
            .is_ok_and(|s| s.success());
        if !init_ok {
            return;
        }
        // Create 1,200 untracked files with long names (~90 KiB of porcelain output > OS pipe buffer)
        let dir = tmp
            .path()
            .join("many_files_dir_with_a_reasonably_long_prefix_name");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..1200 {
            let fname = format!("file_{i:04}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt");
            fs::write(dir.join(fname), "x").unwrap();
        }
        let t0 = Instant::now();
        let status = capture_bounded_git_status(tmp.path());
        assert!(status.is_some());
        assert!(status.as_ref().unwrap().len() <= 2048);
        assert!(
            t0.elapsed() < Duration::from_millis(1400),
            "git status should finish fast without hitting 1.5s pipe deadlock"
        );
    }
}
