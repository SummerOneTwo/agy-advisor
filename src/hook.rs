use std::collections::BTreeSet;
use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::HookStage;
use crate::config::{
    Config, Severity, StopWait, StopWaitOn, WipConcern, default_plugin_dir, resolve_data_dir,
};
use crate::delivery;
use crate::guard::{AdvisorEmissionGuard, normalize_note};
use crate::obs::{self, HookEvent};
use crate::outbox::{
    Outbox, SelectedNote, select_mid_turn_candidates, select_settled_wake_candidates,
    select_stop_continue_candidates, select_turn_start_candidates,
};
use crate::render::{deserialize_null_default, is_control_command};
use crate::reviewer::{evaluate_schedule, kick_reviewer_if_eligible};
use crate::state::{
    AttemptItem, AttemptOrigin, AttemptPhase, DeliveryAttempt, FinalStatus, FinalTarget, FlushKind,
    HostAsyncKind, NoteProvenance, PendingFlush, State, StateLockGuard, conversation_dir,
    load_state, now_ms, persist_state, sha256_hex, sync_generation_file_if_stale,
    write_generation_file,
};
use crate::transcript::{self, SyncReport};
use uuid::Uuid;

const PRE_INV_LOCK_TIMEOUT: Duration = Duration::from_millis(300);
const POST_INV_LOCK_TIMEOUT: Duration = Duration::from_millis(200);
const STOP_LOCK_TIMEOUT: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HookInput {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub conversation_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub workspace_paths: Vec<String>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub transcript_path: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub artifact_directory_path: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub model_name: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub last_user_input: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub hook_event_name: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub cwd: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub invocation_num: u64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub initial_num_steps: u64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub execution_num: u64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub termination_reason: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub error: String,
    pub fully_idle: Option<bool>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub continuation_active: bool,
    pub parent_conversation_id: Option<String>,
}

#[cfg(windows)]
fn normalize_windows_components(path: &Path) -> Vec<String> {
    use std::path::Component;

    let stripped = crate::config::strip_windows_verbatim_prefix(path);
    stripped
        .components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(format!(
                "p:{}",
                p.as_os_str().to_string_lossy().to_ascii_lowercase()
            )),
            Component::RootDir => Some("r:".to_string()),
            Component::CurDir => None,
            Component::ParentDir => Some("..".to_string()),
            Component::Normal(s) => Some(format!("n:{}", s.to_string_lossy().to_ascii_lowercase())),
        })
        .collect()
}

#[cfg(windows)]
fn windows_path_starts_with(cwd: &Path, ws: &Path) -> bool {
    let ws_comps = normalize_windows_components(ws);
    if ws_comps.is_empty() {
        return false;
    }
    let cwd_comps = normalize_windows_components(cwd);
    cwd_comps.len() >= ws_comps.len() && cwd_comps[..ws_comps.len()] == ws_comps[..]
}

fn path_is_within_workspace(cwd: &Path, cwd_canon: Option<&Path>, ws: &Path) -> bool {
    if ws.as_os_str().is_empty() {
        return false;
    }
    if let (Some(cc), Ok(wc)) = (cwd_canon, std::fs::canonicalize(ws))
        && cc.starts_with(&wc)
    {
        return true;
    }
    #[cfg(windows)]
    {
        cwd.starts_with(ws) || windows_path_starts_with(cwd, ws)
    }
    #[cfg(not(windows))]
    {
        cwd.starts_with(ws)
    }
}

fn resolve_workspace_root(input: &HookInput) -> PathBuf {
    let cwd = Path::new(&input.cwd);
    if !input.cwd.is_empty() {
        let cwd_canon = std::fs::canonicalize(cwd).ok();
        for ws in &input.workspace_paths {
            if ws.is_empty() {
                continue;
            }
            let p = Path::new(ws);
            if path_is_within_workspace(cwd, cwd_canon.as_deref(), p) {
                return p.to_path_buf();
            }
        }
    }
    if let Some(first) = input.workspace_paths.iter().find(|s| !s.is_empty()) {
        return PathBuf::from(first);
    }
    if !input.cwd.is_empty() {
        return cwd.to_path_buf();
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

struct PendingHookLog {
    inv: u64,
    turn: u64,
    generation: u64,
    action: String,
    reason: String,
    detail: Value,
}

fn push_log(
    logs: &mut Vec<PendingHookLog>,
    state: &State,
    action: &str,
    reason: &str,
    detail: Value,
) {
    logs.push(PendingHookLog {
        inv: state.invocation_count,
        turn: state.human_turn_seq,
        generation: state.generation,
        action: action.to_string(),
        reason: reason.to_string(),
        detail,
    });
}

fn push_rewind_logs(
    logs: &mut Vec<PendingHookLog>,
    state: &State,
    report: &transcript::SyncReport,
) {
    for rw in &report.rewinds {
        push_log(
            logs,
            state,
            "rewind",
            "rewind_detected",
            json!({
                "from_step": rw.from_step,
                "to_step": rw.to_step,
                "dead_range": rw.dead_range.map(|r| [r.start, r.end]),
                "popped_turns": rw.popped_turns,
                "session_rotated": rw.session_rotated
            }),
        );
    }
    for (dropped, attempts) in &report.evicted_session_cleanups {
        push_log(
            logs,
            state,
            "session_cleanup",
            "evicted_queue_cap",
            json!({
                "backend": dropped.backend,
                "attempts": attempts,
                "queue_cap": crate::state::MAX_SESSIONS_TO_CLEANUP_QUEUE
            }),
        );
    }
}

fn confined_outbox_rel_for_note(item: &SelectedNote) -> Option<String> {
    let fname = item.path.file_name().and_then(|s| s.to_str())?;
    if fname.is_empty()
        || fname == "."
        || fname == ".."
        || fname.contains('/')
        || fname.contains('\\')
        || fname.contains('\0')
    {
        return None;
    }
    let dir_name = item
        .path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|d| matches!(*d, "pending" | "cards"))
        .unwrap_or(if item.note.is_card {
            "cards"
        } else {
            "pending"
        });
    Some(format!("{dir_name}/{fname}"))
}

/// Safely unlink any rewind-invalidated outbox files durably queued in
/// `state.pending_rewind_invalidated_files` (confined strictly inside `outbox/pending/` and
/// `outbox/cards/`, refusing symlinks/non-regular files), removing successfully unlinked (or
/// already missing) entries and persisting the updated queue (MF3-5).
pub fn drain_pending_rewind_invalidated_files(conv_dir: &Path, state: &mut State, outbox: &Outbox) {
    if state.pending_rewind_invalidated_files.is_empty() {
        return;
    }
    let items = std::mem::take(&mut state.pending_rewind_invalidated_files);
    let mut remaining = Vec::new();
    let mut changed = false;
    for entry in items {
        let candidates: Vec<PathBuf> = if let Some((dir, fname)) = entry.split_once('/') {
            if matches!(dir, "pending" | "cards")
                && !fname.is_empty()
                && fname != "."
                && fname != ".."
                && !fname.contains('/')
                && !fname.contains('\\')
                && !fname.contains('\0')
            {
                vec![conv_dir.join("outbox").join(dir).join(fname)]
            } else {
                changed = true;
                continue;
            }
        } else if !entry.is_empty()
            && entry != "."
            && entry != ".."
            && !entry.contains('\\')
            && !entry.contains('\0')
        {
            vec![
                conv_dir.join("outbox").join("pending").join(&entry),
                conv_dir.join("outbox").join("cards").join(&entry),
            ]
        } else {
            changed = true;
            continue;
        };

        let mut all_ok = true;
        for p in candidates {
            if outbox.remove_note_file_checked(&p).is_err() {
                all_ok = false;
            }
        }
        if all_ok {
            changed = true;
        } else {
            remaining.push(entry);
        }
    }
    state.pending_rewind_invalidated_files = remaining;
    if changed {
        let _ = persist_state(conv_dir, state);
    }
}

fn drop_files_and_drain_rewind_queue(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
    items: &[SelectedNote],
) {
    outbox.drop_files(items);
    drain_pending_rewind_invalidated_files(conv_dir, state, outbox);
}

/// Flush buffered `hook.jsonl` entries strictly AFTER `state.lock` has been released (docs/lifecycle.md).
fn flush_hook_logs(conv_dir: &Path, hook: &str, t0: Instant, logs: Vec<PendingHookLog>) {
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let pid = std::process::id();
    for item in logs {
        obs::log_hook(
            conv_dir,
            &HookEvent {
                ts_ms: now_ms(),
                pid,
                hook: hook.to_string(),
                inv: item.inv,
                turn: item.turn,
                generation: item.generation,
                elapsed_ms,
                action: item.action,
                reason: item.reason,
                detail: item.detail,
            },
        );
    }
}

/// Spawn detached background reviewer process (never sets `AGY_ADVISOR_CHILD`, redirects all stdio
/// to null, and detaches into its own session via `setsid()` on Unix or detached flags on Windows).
pub fn spawn_detached_reviewer(data_dir: &Path, conv_id: &str) -> Result<u32, String> {
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(["review", "--conv-id", conv_id, "--data-dir"])
        .arg(data_dir)
        .env_remove("AGY_ADVISOR_CHILD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::{
            HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
        };
        use windows_sys::Win32::System::Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        // Prevent the detached reviewer from inheriting the parent hook's stdio pipe handles;
        // otherwise callers waiting for hook stdout EOF hang until the background daemon exits.
        unsafe {
            for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let h = GetStdHandle(std_id);
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB);
        if let Ok(child) = cmd.spawn() {
            return Ok(child.id());
        }
        let exe2 = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut fallback = Command::new(exe2);
        fallback
            .args(["review", "--conv-id", conv_id, "--data-dir"])
            .arg(data_dir)
            .env_remove("AGY_ADVISOR_CHILD")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        let child = fallback
            .spawn()
            .map_err(|e| format!("spawn detached reviewer: {e}"))?;
        Ok(child.id())
    }

    #[cfg(not(windows))]
    {
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn detached reviewer: {e}"))?;
        Ok(child.id())
    }
}

pub fn run_hook(stage: HookStage) -> Result<(), String> {
    let t0 = Instant::now();
    let data_dir = resolve_data_dir(None);
    // Record the host-provided PLUGIN_DATA into <PLUGIN_ROOT>/.data_dir ONLY when both env vars
    // are explicitly set by the Antigravity plugin runtime (keeps tests isolated).
    if let (Ok(plugin_root), Ok(plugin_data)) = (env::var("PLUGIN_ROOT"), env::var("PLUGIN_DATA"))
        && !plugin_root.trim().is_empty()
        && !plugin_data.trim().is_empty()
    {
        crate::config::record_plugin_data_pointer(
            Path::new(plugin_root.trim()),
            Path::new(plugin_data.trim()),
        );
    }
    let stage_name = match stage {
        HookStage::PreInvocation => "PreInvocation",
        HookStage::PostInvocation => "PostInvocation",
        HookStage::Stop => "Stop",
    };

    let mut raw_stdin = String::new();
    io::stdin()
        .read_to_string(&mut raw_stdin)
        .map_err(|e| format!("read hook stdin: {e}"))?;

    let raw_json: Value = match serde_json::from_str(&raw_stdin) {
        Ok(v) => v,
        Err(e) => {
            obs::log_global_error(
                &data_dir,
                "hook",
                "stdin_json_parse",
                None,
                &format!(
                    "{stage_name} invalid stdin JSON ({} bytes): {e}",
                    raw_stdin.len()
                ),
                Vec::new(),
            );
            println!("{{}}");
            return Ok(());
        }
    };

    let stdin_keys: Vec<String> = raw_json
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let input: HookInput = match serde_json::from_value(raw_json) {
        Ok(v) => v,
        Err(e) => {
            obs::log_global_error(
                &data_dir,
                "hook",
                "stdin_struct_parse",
                None,
                &format!("{stage_name} schema mismatch: {e}"),
                stdin_keys,
            );
            println!("{{}}");
            return Ok(());
        }
    };

    if input.conversation_id.trim().is_empty() {
        obs::log_global_error(
            &data_dir,
            "hook",
            "missing_conversation_id",
            None,
            &format!("{stage_name} missing conversationId"),
            stdin_keys,
        );
        println!("{{}}");
        return Ok(());
    }

    let output = handle_hook_input(stage, &input, &data_dir, t0)?;
    println!("{output}");
    Ok(())
}

/// Core testable Hook handler taking parsed `HookInput` and returning stdout JSON string.
pub fn handle_hook_input(
    stage: HookStage,
    input: &HookInput,
    data_dir: &Path,
    t0: Instant,
) -> Result<String, String> {
    let stage_name = match stage {
        HookStage::PreInvocation => "PreInvocation",
        HookStage::PostInvocation => "PostInvocation",
        HookStage::Stop => "Stop",
    };
    let conv_dir = conversation_dir(data_dir, &input.conversation_id);
    let ws_root = resolve_workspace_root(input);
    let transcript_path = PathBuf::from(&input.transcript_path);
    let loaded_cfg = Config::load(data_dir, Some(&ws_root));
    let cfg = &loaded_cfg.config;

    // 1. `/advisor` command self-immunity short-circuit across all 3 hooks (docs/lifecycle.md)
    if is_control_command(&input.last_user_input) {
        if conv_dir.exists() {
            let st = load_state(&conv_dir).ok().flatten().unwrap_or_default();
            let mut logs = Vec::new();
            push_log(&mut logs, &st, "skip", "skip_control_turn", Value::Null);
            flush_hook_logs(&conv_dir, stage_name, t0, logs);
        }
        return Ok("{}".to_string());
    }

    match stage {
        HookStage::PreInvocation => {
            handle_pre_invocation(input, &conv_dir, &ws_root, &transcript_path, cfg, t0)
        }
        HookStage::PostInvocation => handle_post_invocation(
            input,
            data_dir,
            &conv_dir,
            &ws_root,
            &transcript_path,
            cfg,
            t0,
        ),
        HookStage::Stop => handle_stop(
            input,
            data_dir,
            &conv_dir,
            &ws_root,
            &transcript_path,
            cfg,
            t0,
        ),
    }
}

/// Read the actually installed `Stop` hook timeout from `hooks.json` so Stop wait budgets can
/// never exceed `installed_stop_timeout - 5s` even if the user raised `stop_wait` without reinstalling.
fn read_installed_stop_timeout_secs() -> Option<u64> {
    let mut candidates = Vec::new();
    if let Ok(pr) = env::var("PLUGIN_ROOT")
        && !pr.trim().is_empty()
    {
        candidates.push(PathBuf::from(pr.trim()));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(plugin_root) = exe.parent().and_then(|b| b.parent())
        && plugin_root.join("plugin.json").is_file()
    {
        candidates.push(plugin_root.to_path_buf());
    }
    candidates.push(default_plugin_dir());

    for root in candidates {
        if let Ok(text) = std::fs::read_to_string(root.join("hooks.json"))
            && let Ok(v) = serde_json::from_str::<Value>(&text)
            && let Some(timeout) = v
                .get("agy-advisor")
                .and_then(|a| a.get("Stop"))
                .and_then(|s| s.as_array())
                .and_then(|arr| arr.first())
                .and_then(|entry| entry.get("timeout"))
                .and_then(|t| t.as_u64())
        {
            return Some(timeout);
        }
    }
    None
}

/// Load existing `State` or seed a new conversation from the tail of `transcript.jsonl`.
fn load_or_init_state(
    input: &HookInput,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    logs: &mut Vec<PendingHookLog>,
) -> Result<State, String> {
    let mut seeded = false;
    let mut st = match load_state(conv_dir)? {
        Some(mut existing) => {
            if existing.transcript_path.is_empty()
                && existing.meta.byte_offset == 0
                && !input.transcript_path.is_empty()
            {
                seeded = true;
                transcript::seed_state_from_tail(&mut existing, transcript_path)?;
            }
            existing
        }
        None => {
            seeded = true;
            let mut fresh = State {
                conv_id: input.conversation_id.clone(),
                workspace_root: ws_root.to_string_lossy().to_string(),
                transcript_path: transcript_path.to_string_lossy().to_string(),
                ..State::default()
            };
            transcript::seed_state_from_tail(&mut fresh, transcript_path)?;
            fresh
        }
    };

    st.conv_id = input.conversation_id.clone();
    if !ws_root.as_os_str().is_empty() {
        st.workspace_root = ws_root.to_string_lossy().to_string();
    }
    if !input.transcript_path.is_empty() {
        st.transcript_path = input.transcript_path.clone();
    }

    if st.is_subagent.is_none() {
        if input
            .parent_conversation_id
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            st.is_subagent = Some(true);
        } else {
            st.is_subagent = transcript::detect_subagent(transcript_path);
        }
    }

    if seeded {
        push_log(
            logs,
            &st,
            "init",
            "seed_tail",
            json!({
                "byte_offset": st.meta.byte_offset,
                "branch_max_step": st.branch_max_step,
                "is_subagent": st.is_subagent
            }),
        );
    }

    Ok(st)
}

/// Render the `PreInvocation` `injectSteps` payload without populating `systemMessage.metadata`
/// (see docs/adr/0007-avoid-host-system-message-metadata-panic.md).
fn render_pre_invocation_inject(model_msg: &str, show_ui: bool) -> (String, &'static str) {
    if show_ui {
        (
            json!({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": model_msg
                    }
                }]
            })
            .to_string(),
            "system_message",
        )
    } else {
        (
            json!({
                "injectSteps": [{
                    "ephemeralMessage": model_msg
                }]
            })
            .to_string(),
            "ephemeral_message",
        )
    }
}

pub enum ReconcileContext<'a> {
    PreInvocation {
        is_fresh_human_turn: bool,
        execution_num: u64,
        invocation_num: u64,
    },
    PostInvocation,
    Stop {
        termination_reason: &'a str,
        execution_num: u64,
    },
    ControlOff,
    ControlOn,
    ControlAsk,
    ControlReset {
        target_gen: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    NoAttempt,
    Committed,
    RolledBack { requeue_turn_cards: bool },
    StillAwaiting,
    RetrySameInvocation,
}

fn build_attempt_items(selected: &[SelectedNote]) -> Vec<AttemptItem> {
    selected
        .iter()
        .map(|s| AttemptItem {
            note_id: s.note.id.clone(),
            orig_is_card: s.note.is_card,
            severity: s.note.severity,
            source_step: s.note.source_step,
            created_turn: s.note.created_turn,
            provenance: s.note.provenance,
            unknown_origin_turn: s.note.unknown_origin_turn,
            norm_key: normalize_note(&s.note.note),
            raw_excerpt: s.note.note.clone(),
            invalidated_by_rewind: false,
        })
        .collect()
}

fn verify_transcript_covers(transcript_path: &Path, min_offset: u64) -> Option<u64> {
    let meta = std::fs::metadata(transcript_path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    (len >= min_offset).then_some(len)
}

fn finish_committing_attempt(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
) -> Result<(), String> {
    let Some(mut attempt) = state.active_attempt.clone() else {
        return Ok(());
    };
    attempt.phase = AttemptPhase::Committing;

    if !attempt.receipts_recorded {
        let action = match attempt.origin {
            AttemptOrigin::StopContinue => "delivered_continue",
            _ => "delivered",
        };
        for item in &attempt.items {
            if !item.invalidated_by_rewind {
                state.record_receipt(item.note_id.clone(), action, state.branch_max_step, None);
            }
            // Exact cumulative WIP concern charging predicate (never charges Blocker or Final).
            if item.severity == Severity::Concern
                && item.provenance != NoteProvenance::Final
                && !item.invalidated_by_rewind
                && attempt.human_turn_seq == state.human_turn_seq
                && matches!(
                    attempt.origin,
                    AttemptOrigin::MidTurn | AttemptOrigin::StopContinue
                )
            {
                state.record_wip_concern_charge(
                    item.note_id.clone(),
                    attempt.human_turn_seq,
                    item.source_step,
                );
            }
        }
        // Scoped immunity latch: a late reconciliation from a prior turn/epoch/gen NEVER
        // re-arms immunity on the current turn!
        if attempt.immune_eligible {
            state.latch_immunity(
                attempt.immune_inv,
                attempt.generation,
                attempt.branch_epoch,
                attempt.human_turn_seq,
            );
        }
        attempt.receipts_recorded = true;
    }

    // Phase 3 confirmed-delivered guard history (idempotent via guard_recorded).
    if !attempt.guard_recorded {
        let mut guard = AdvisorEmissionGuard::load(conv_dir);
        for item in &attempt.items {
            if !item.invalidated_by_rewind {
                let text = if item.raw_excerpt.is_empty() {
                    item.norm_key.as_str()
                } else {
                    item.raw_excerpt.as_str()
                };
                guard.record_confirmed_delivered(
                    item.note_id.clone(),
                    item.severity,
                    item.source_step,
                    text,
                );
            }
        }
        guard.save(conv_dir)?;
        attempt.guard_recorded = true;
    }

    state.active_attempt = Some(attempt.clone());
    persist_state(conv_dir, state)?;

    let (valid_items, dead_items): (Vec<AttemptItem>, Vec<AttemptItem>) = attempt
        .items
        .into_iter()
        .partition(|i| !i.invalidated_by_rewind);
    if !dead_items.is_empty() {
        outbox.rollback_attempt(&dead_items, true)?;
    }
    if !valid_items.is_empty() {
        outbox.commit_attempt_to_delivered(&valid_items)?;
    }

    state.active_attempt = None;
    persist_state(conv_dir, state)?;
    Ok(())
}

fn finish_rolling_back_attempt(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
    force_cards: bool,
) -> Result<bool, String> {
    let Some(mut attempt) = state.active_attempt.clone() else {
        return Ok(false);
    };
    attempt.phase = AttemptPhase::RollingBack;

    if !attempt.receipts_recorded {
        for item in &attempt.items {
            if item.invalidated_by_rewind {
                state.record_receipt(
                    item.note_id.clone(),
                    "invalidated_rewind",
                    state.branch_max_step,
                    Some("inflight invalidated by rewind".into()),
                );
            }
        }
        attempt.receipts_recorded = true;
    }
    if attempt.origin == AttemptOrigin::StopContinue {
        state.continuation_pending = false;
    }

    let requeue_turn_cards = matches!(
        attempt.origin,
        AttemptOrigin::TurnStartCards | AttemptOrigin::DisabledCardsFlush
    ) && attempt.items.iter().any(|i| !i.invalidated_by_rewind);
    let effective_force_cards = force_cards
        || state.turn_settled
        || attempt.generation != state.generation
        || attempt.origin == AttemptOrigin::StopContinue;

    state.active_attempt = Some(attempt.clone());
    persist_state(conv_dir, state)?;

    outbox.rollback_attempt(&attempt.items, effective_force_cards)?;
    if !attempt.held_card_ids.is_empty() {
        outbox.move_ids_to_cards_checked(&attempt.held_card_ids)?;
    }

    state.active_attempt = None;
    persist_state(conv_dir, state)?;
    Ok(requeue_turn_cards)
}

fn record_rewind_guard_reset_needed(
    conv_dir: &Path,
    state: &mut State,
    min_rw: i64,
    dropped: usize,
    err: &str,
) {
    state.needs_guard_reset = true;
    obs::log_hook(
        conv_dir,
        &HookEvent {
            ts_ms: now_ms(),
            pid: std::process::id(),
            hook: "Reconcile".to_string(),
            inv: state.invocation_count,
            turn: state.human_turn_seq,
            generation: state.generation,
            elapsed_ms: 0,
            action: "guard_save_error".to_string(),
            reason: "rewind_guard_invalidation_failed".to_string(),
            detail: json!({
                "rewind_to_step": min_rw,
                "dropped_entries": dropped,
                "error": crate::safety::truncate_utf8(&crate::safety::scrub(err), 240)
            }),
        },
    );
}

/// Attempt to invalidate `guard.json` entries `>= min_rw` without prematurely persisting `State`.
/// Returns `true` if `guard.json` read/parse/save failed and `state.needs_guard_reset = true`
/// was armed (caller persists the complete rewind transaction ONCE atomically — MF3-5).
fn invalidate_guard_on_rewind(conv_dir: &Path, state: &mut State, report: &SyncReport) -> bool {
    let Some(min_rw) = report.rewinds.iter().map(|r| r.to_step).min() else {
        return false;
    };
    let guard_path = conv_dir.join("guard.json");
    let raw = match std::fs::read_to_string(&guard_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(e) => {
            record_rewind_guard_reset_needed(
                conv_dir,
                state,
                min_rw,
                0,
                &format!("read guard.json: {e}"),
            );
            return true;
        }
    };
    let mut guard: AdvisorEmissionGuard = match serde_json::from_str(&raw) {
        Ok(g) => g,
        Err(e) => {
            record_rewind_guard_reset_needed(
                conv_dir,
                state,
                min_rw,
                0,
                &format!("parse guard.json: {e}"),
            );
            return true;
        }
    };
    let dropped = guard.invalidate_from_step(min_rw);
    if dropped > 0
        && let Err(e) = guard.save(conv_dir)
    {
        record_rewind_guard_reset_needed(conv_dir, state, min_rw, dropped, &e);
        return true;
    }
    false
}

/// Unified, crash-recoverable delivery attempt reconciler (Invariant 5: persist_state BEFORE file moves).
/// Must be called under `state.lock` after `sync_transcript` at every hook and control-plane entry point.
pub fn reconcile_active_attempt(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
    report: &SyncReport,
    ctx: ReconcileContext<'_>,
) -> Result<ReconcileOutcome, String> {
    // MF3-5: Record ALL rewind-invalidated pending/card filenames into `state` AND mark matching
    // `active_attempt` items `invalidated_by_rewind = true` BEFORE ANY `persist_state` occurs, so
    // a `guard.save` failure or crash between persist and unlink can NEVER commit rewound `meta`
    // without also durably recording attempt invalidations and pending file deletions!
    for inv in &report.invalidated_pending {
        if let Some(rel) = confined_outbox_rel_for_note(inv) {
            state.record_pending_rewind_invalidated_file(rel);
        }
    }
    if let Some(min_rw) = report.rewinds.iter().map(|r| r.to_step).min()
        && let Some(ref mut attempt) = state.active_attempt
    {
        for item in &mut attempt.items {
            if item.source_step >= min_rw {
                item.invalidated_by_rewind = true;
            }
        }
    }
    let guard_save_failed = invalidate_guard_on_rewind(conv_dir, state, report);
    if guard_save_failed {
        // Persist the COMPLETE rewind transaction (rewound meta + `needs_guard_reset = true` +
        // `active_attempt` rewind invalidations + `pending_rewind_invalidated_files`) ONCE
        // atomically before proceeding with attempt reconciliation or early return!
        persist_state(conv_dir, state)?;
    }

    let Some(attempt) = state.active_attempt.clone() else {
        return Ok(ReconcileOutcome::NoAttempt);
    };

    match attempt.phase {
        AttemptPhase::Staging => {
            // Prior hook crashed BEFORE persisting AwaitingEvidence / emitting stdout -> roll back cleanly.
            let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, false)?;
            return Ok(ReconcileOutcome::RolledBack {
                requeue_turn_cards: requeue,
            });
        }
        AttemptPhase::Committing => {
            finish_committing_attempt(conv_dir, state, outbox)?;
            return Ok(ReconcileOutcome::Committed);
        }
        AttemptPhase::RollingBack => {
            let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, false)?;
            return Ok(ReconcileOutcome::RolledBack {
                requeue_turn_cards: requeue,
            });
        }
        AttemptPhase::AwaitingEvidence => {}
    }

    // Check ordered planner events strictly scoped to the attempt's own `(branch_epoch, human_turn_seq)`
    // so an older canceled invocation followed in the same sync batch by a newer turn/branch DONE
    // NEVER falsely commits the canceled attempt (B2).
    let first_matching_terminal = report.planner_events.iter().find(|ev| {
        !ev.is_control_turn
            && ev.byte_offset >= attempt.anchor_byte_offset
            && ev.branch_epoch == attempt.branch_epoch
            && ev.human_turn_seq == attempt.human_turn_seq
            && (ev.status == "DONE" || ev.status == "CANCELED")
    });
    let has_live_done_planner = first_matching_terminal.is_some_and(|ev| ev.status == "DONE");
    let saw_canceled_after_anchor = first_matching_terminal
        .is_some_and(|ev| ev.status == "CANCELED")
        || report.planner_events.iter().any(|ev| {
            !ev.is_control_turn
                && ev.status == "CANCELED"
                && ev.byte_offset >= attempt.anchor_byte_offset
                && ev.branch_epoch == attempt.branch_epoch
                && ev.human_turn_seq == attempt.human_turn_seq
        });
    let rewound_past_anchor = state.branch_epoch != attempt.branch_epoch
        || report
            .rewinds
            .iter()
            .any(|r| r.to_step <= attempt.anchor_step.saturating_add(1));
    let turn_advanced_past_attempt = state.human_turn_seq != attempt.human_turn_seq;

    if has_live_done_planner {
        finish_committing_attempt(conv_dir, state, outbox)?;
        return Ok(ReconcileOutcome::Committed);
    }

    match ctx {
        ReconcileContext::ControlReset { target_gen } => {
            if attempt.generation < target_gen {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
            } else {
                Ok(ReconcileOutcome::StillAwaiting)
            }
        }
        ReconcileContext::ControlOff => {
            let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
            Ok(ReconcileOutcome::RolledBack {
                requeue_turn_cards: requeue,
            })
        }
        ReconcileContext::ControlOn => {
            let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
            Ok(ReconcileOutcome::RolledBack {
                requeue_turn_cards: requeue,
            })
        }
        ReconcileContext::Stop {
            termination_reason,
            execution_num,
        } => {
            let exec_matches = execution_num == 0
                || attempt.execution_num == 0
                || execution_num == attempt.execution_num;
            if termination_reason != "NO_TOOL_CALL"
                || saw_canceled_after_anchor
                || rewound_past_anchor
                || turn_advanced_past_attempt
                || !exec_matches
            {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
            } else if attempt.origin == AttemptOrigin::StopContinue {
                // Duplicate original Stop MUST NEVER self-confirm an in-flight StopContinue without
                // real post-anchor continuation planner execution (`has_live_done_planner` above).
                Ok(ReconcileOutcome::StillAwaiting)
            } else if state.branch_epoch == attempt.branch_epoch
                && state.generation == attempt.generation
                && state.loop_seq == attempt.loop_seq
            {
                finish_committing_attempt(conv_dir, state, outbox)?;
                Ok(ReconcileOutcome::Committed)
            } else {
                Ok(ReconcileOutcome::StillAwaiting)
            }
        }
        ReconcileContext::PreInvocation {
            is_fresh_human_turn,
            execution_num,
            invocation_num,
        } => {
            if rewound_past_anchor
                || saw_canceled_after_anchor
                || is_fresh_human_turn
                || turn_advanced_past_attempt
            {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, false)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
            } else if attempt.execution_num == execution_num
                && attempt.invocation_num == invocation_num
                && attempt.human_turn_seq == state.human_turn_seq
            {
                Ok(ReconcileOutcome::RetrySameInvocation)
            } else {
                Ok(ReconcileOutcome::StillAwaiting)
            }
        }
        ReconcileContext::PostInvocation | ReconcileContext::ControlAsk => {
            if rewound_past_anchor || saw_canceled_after_anchor || turn_advanced_past_attempt {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, false)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
            } else {
                Ok(ReconcileOutcome::StillAwaiting)
            }
        }
    }
}

/// Stage a selected batch into `outbox/inflight/` using the two-phase `DeliveryAttempt` protocol.
/// On staging failure, rolls back cleanly and returns `Err` so the hook fails open without losing cards.
#[allow(clippy::too_many_arguments)]
fn stage_delivery_attempt(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
    selected: &[SelectedNote],
    invalidated_pending: &[SelectedNote],
    origin: AttemptOrigin,
    execution_num: u64,
    invocation_num: u64,
    immune_eligible: bool,
    immune_inv: u64,
) -> Result<String, String> {
    let attempt_id = format!("att_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let items = build_attempt_items(selected);
    let attempt = DeliveryAttempt {
        attempt_id: attempt_id.clone(),
        origin,
        phase: AttemptPhase::Staging,
        generation: state.generation,
        branch_epoch: state.branch_epoch,
        human_turn_seq: state.human_turn_seq,
        loop_seq: state.loop_seq,
        inv: state.invocation_count,
        execution_num,
        invocation_num,
        anchor_byte_offset: state.meta.byte_offset,
        anchor_step: state.branch_max_step,
        immune_eligible,
        immune_inv,
        items: items.clone(),
        held_card_ids: Vec::new(),
        receipts_recorded: false,
        guard_recorded: false,
    };

    // Phase 1: persist Staging intent BEFORE any outbox mutation (Invariant 5)
    state.active_attempt = Some(attempt);
    persist_state(conv_dir, state)?;
    drop_files_and_drain_rewind_queue(conv_dir, state, outbox, invalidated_pending);

    // Phase 2: move files into inflight/
    if let Err(e) = outbox.stage_attempt_to_inflight(&items) {
        let _ = finish_rolling_back_attempt(conv_dir, state, outbox, false);
        return Err(e);
    }

    // Phase 3: persist AwaitingEvidence right before emitting stdout
    if let Some(ref mut a) = state.active_attempt {
        a.phase = AttemptPhase::AwaitingEvidence;
    }
    persist_state(conv_dir, state)?;
    Ok(attempt_id)
}

/// State-First 5-step atomic `Stop -> continue` transaction (docs/lifecycle.md):
/// 1. Require `state.active_attempt.is_none()` and strict-enumerate `prev_gen` pending files.
/// 2. Persist `Staging` at `prev_gen` recording both selected items and `held_card_ids`.
/// 3. Strictly move `selected` -> `inflight/` and `hold_for_cards` -> `cards/`.
/// 4. Atomically persist `new_gen` on BOTH `attempt.generation` and `state.generation` with
///    `AwaitingEvidence`, `continuation_pending = true`, `continuations_this_turn += 1`,
///    `turn_settled = false`, and rebound surviving `T_{n-1}` `FinalSlot`.
///    On ANY pre-step-4 failure (including step-4 `persist_state`), reload durable `state.json`
///    from disk, idempotently recover all selected & held items into `cards/`, and settle cleanly.
/// 5. Atomically write the 8-byte `generation` barrier file; if step 5 fails after step 4
///    committed, retain the durable `new_gen` and `continue` decision (self-healed on next lock).
#[allow(clippy::too_many_arguments)]
fn execute_state_first_stop_continue(
    conv_dir: &Path,
    state: &mut State,
    outbox: &Outbox,
    selected: &[SelectedNote],
    hold_for_cards: &[SelectedNote],
    invalidated_pending: &[SelectedNote],
    execution_num: u64,
    invocation_num: u64,
    logs: &mut Vec<PendingHookLog>,
) -> Result<String, String> {
    if state.active_attempt.is_some() {
        return Err("cannot stage StopContinue while another DeliveryAttempt is active".into());
    }
    let prev_gen = state.generation;
    let new_gen = prev_gen.saturating_add(1);
    let attempt_id = format!("att_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let items = build_attempt_items(selected);
    let held_card_ids: Vec<String> = hold_for_cards.iter().map(|c| c.note.id.clone()).collect();
    let immune_eligible = selected
        .iter()
        .any(|n| n.note.severity >= Severity::Concern);
    let inv_now = state.invocation_count;

    let staging_attempt = DeliveryAttempt {
        attempt_id: attempt_id.clone(),
        origin: AttemptOrigin::StopContinue,
        phase: AttemptPhase::Staging,
        generation: prev_gen,
        branch_epoch: state.branch_epoch,
        human_turn_seq: state.human_turn_seq,
        loop_seq: state.loop_seq,
        inv: inv_now,
        execution_num,
        invocation_num,
        anchor_byte_offset: state.meta.byte_offset,
        anchor_step: state.branch_max_step,
        immune_eligible,
        immune_inv: inv_now,
        items: items.clone(),
        held_card_ids: held_card_ids.clone(),
        receipts_recorded: false,
        guard_recorded: false,
    };

    // Helper: recover from disk on ANY failure through Step 4 `persist_state`
    let recover_pre_commit = |cur_state: &mut State, err_msg: String| -> Result<String, String> {
        let mut disk_state = load_state(conv_dir)
            .ok()
            .flatten()
            .unwrap_or_else(|| cur_state.clone());
        let _ = outbox.rollback_attempt(&items, true);
        let _ = outbox.move_ids_to_cards_checked(&held_card_ids);
        disk_state.active_attempt = None;
        disk_state.continuation_pending = false;
        disk_state.turn_settled = true;
        for item in &items {
            if !item.invalidated_by_rewind {
                disk_state.record_receipt(
                    item.note_id.clone(),
                    "carded",
                    disk_state.branch_max_step,
                    None,
                );
            }
        }
        for hid in &held_card_ids {
            disk_state.record_receipt(hid.clone(), "carded", disk_state.branch_max_step, None);
        }
        let _ = persist_state(conv_dir, &mut disk_state);
        *cur_state = disk_state;
        Err(err_msg)
    };

    // Step 2: Persist Staging intent at prev_gen BEFORE mutating any outbox files
    state.active_attempt = Some(staging_attempt);
    if let Err(e) = persist_state(conv_dir, state) {
        return recover_pre_commit(state, format!("step2 persist staging failed: {e}"));
    }
    drop_files_and_drain_rewind_queue(conv_dir, state, outbox, invalidated_pending);

    // Step 3: Strictly move selected -> inflight/ and hold_for_cards -> cards/
    if let Err(e) = outbox
        .stage_attempt_to_inflight(&items)
        .and_then(|()| outbox.move_to_cards_checked(hold_for_cards))
    {
        return recover_pre_commit(state, format!("step3 outbox migration failed: {e}"));
    }

    // Step 4: Atomically commit new_gen on attempt + state, AwaitingEvidence, and rebind finals
    if let Some(ref mut a) = state.active_attempt {
        a.generation = new_gen;
        a.phase = AttemptPhase::AwaitingEvidence;
    }
    state.generation = new_gen;
    state.continuation_pending = true;
    state.continuations_this_turn = state.continuations_this_turn.saturating_add(1);
    state.turn_settled = false;
    state.rebind_finals_on_continuation(new_gen);
    for c in hold_for_cards {
        state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
    }
    if let Err(e) = persist_state(conv_dir, state) {
        return recover_pre_commit(state, format!("step4 commit persist_state failed: {e}"));
    }

    // Step 5: Publish generation barrier file atomically. If this fails after durable Step 4,
    // retain the committed `new_gen` and `continue` decision (next lock self-heals barrier).
    if let Err(e) = write_generation_file(conv_dir, new_gen) {
        push_log(
            logs,
            state,
            "warn",
            "generation_barrier_deferred",
            json!({ "generation": new_gen, "error": e }),
        );
    }

    let pruned = outbox.prune_cards(50);
    if !pruned.is_empty() {
        for p in pruned {
            state.record_receipt(p.id, "pruned_capacity", state.branch_max_step, None);
        }
        let _ = persist_state(conv_dir, state);
    }

    Ok(attempt_id)
}

fn handle_pre_invocation(
    input: &HookInput,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    cfg: &Config,
    t0: Instant,
) -> Result<String, String> {
    let outbox = Outbox::new(conv_dir);
    let mut logs = Vec::new();

    let output = {
        let _slock = StateLockGuard::acquire(conv_dir, PRE_INV_LOCK_TIMEOUT)?;
        let mut state = load_or_init_state(input, conv_dir, ws_root, transcript_path, &mut logs)?;
        sync_generation_file_if_stale(conv_dir, state.generation);
        drain_pending_rewind_invalidated_files(conv_dir, &mut state, &outbox);

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            push_log(&mut logs, &state, "skip", "skip_subagent", Value::Null);
            "{}".to_string()
        } else {
            // Capture pre-sync settlement/turn/loop snapshot BEFORE sync_transcript mutates state!
            let (pre_sync_turn, _pre_sync_loop, pre_sync_settled) =
                (state.human_turn_seq, state.loop_seq, state.turn_settled);
            let pre_sync_had_human_start = state.has_pending_human_start_flush();
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut logs, &state, &report);
            let sync_saw_human_start = state.human_turn_seq > pre_sync_turn
                || (!pre_sync_had_human_start && state.has_pending_human_start_flush())
                || (report.rewinds.iter().any(|r| r.popped_turns > 0)
                    && state.has_pending_human_start_flush());

            let trimmed_input = input.last_user_input.trim();
            let in_hash = (!trimmed_input.is_empty()).then(|| sha256_hex(trimmed_input.as_bytes()));
            let is_fresh_exec_loop_peek = input.invocation_num == 0 && !state.continuation_pending;
            let input_hash_changed = is_fresh_exec_loop_peek
                && in_hash
                    .as_deref()
                    .is_some_and(|h| h != state.last_user_input_sha256);
            let is_fresh_human_turn = sync_saw_human_start || input_hash_changed;

            // Reconcile any prior inflight DeliveryAttempt BEFORE consuming lifecycle edges!
            let rec = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::PreInvocation {
                    is_fresh_human_turn,
                    execution_num: input.execution_num,
                    invocation_num: input.invocation_num,
                },
            )?;
            let mut requeue_cards = false;
            if let ReconcileOutcome::RolledBack { requeue_turn_cards } = rec {
                push_log(
                    &mut logs,
                    &state,
                    "reconcile",
                    "attempt_rolled_back",
                    json!({ "requeue_turn_cards": requeue_turn_cards }),
                );
                requeue_cards = requeue_turn_cards;
            } else if rec == ReconcileOutcome::Committed {
                push_log(
                    &mut logs,
                    &state,
                    "reconcile",
                    "attempt_committed",
                    Value::Null,
                );
            }

            let invalidated_ids: BTreeSet<String> = report
                .invalidated_pending
                .iter()
                .map(|n| n.note.id.clone())
                .collect();

            if rec == ReconcileOutcome::RetrySameInvocation {
                persist_state(conv_dir, &mut state)?;
                drop_files_and_drain_rewind_queue(
                    conv_dir,
                    &mut state,
                    &outbox,
                    &report.invalidated_pending,
                );
                push_log(
                    &mut logs,
                    &state,
                    "no_delivery",
                    "retry_already_inflight",
                    Value::Null,
                );
                "{}".to_string()
            } else {
                // Single-shot lifecycle edge consumption EVEN WHEN an active_attempt temporarily
                // blocks delivery: pending_flush is preserved until active_attempt reconciles!
                let was_continuation = std::mem::replace(&mut state.continuation_pending, false);
                if was_continuation {
                    state.turn_settled = false;
                }

                let is_fresh_exec_loop = input.invocation_num == 0 && !was_continuation;
                if is_fresh_exec_loop {
                    state.loop_seq = state.loop_seq.saturating_add(1);
                    if sync_saw_human_start {
                        // sync_transcript already called reset_for_new_human_turn() and armed
                        // HumanStart; refresh turn_seq & loop_seq for this fresh loop!
                        state.set_pending_flush(FlushKind::HumanStart);
                    } else if let Some(ref h) = in_hash
                        && h != &state.last_user_input_sha256
                    {
                        state.human_turn_seq = state.human_turn_seq.saturating_add(1);
                        state.reset_for_new_human_turn();
                        state.set_pending_flush(FlushKind::HumanStart);
                        state.last_user_input_sha256 = h.clone();
                        state.pre_counted_user_hash = Some(h.clone());
                    } else if requeue_cards || state.has_pending_human_start_flush() {
                        state.set_pending_flush(FlushKind::HumanStart);
                    } else if pre_sync_settled {
                        // Post-settlement same-turn background/timer wake-up: reopen turn, retire
                        // old loop_seq FinalSlot as ReopenedOrSuperseded, and arm SettledWake!
                        state.turn_settled = false;
                        state.reopen_current_turn_final_slot();
                        state.set_pending_flush(FlushKind::SettledWake);
                    }
                } else if requeue_cards && state.pending_flush.is_none() {
                    state.set_pending_flush(FlushKind::HumanStart);
                } else if let Some(ref mut pf) = state.pending_flush
                    && pf.kind == FlushKind::HumanStart
                    && pf.turn_seq == state.human_turn_seq
                {
                    pf.loop_seq = state.loop_seq;
                }

                // Collect stale-turn pending non-blockers for post-persist migration into cards/
                let stale_pending_non_blockers: Vec<SelectedNote> = if state.human_turn_seq
                    > pre_sync_turn
                    || state.has_pending_human_start_flush()
                {
                    outbox
                        .list_pending(state.generation)
                        .into_iter()
                        .filter(|s| {
                            !invalidated_ids.contains(&s.note.id)
                                && s.note.severity != Severity::Blocker
                                && !s.note.unknown_origin_turn
                                && s.note
                                    .created_turn
                                    .is_some_and(|ct| ct < state.human_turn_seq)
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                if state.active_attempt.is_some() {
                    persist_state(conv_dir, &mut state)?;
                    drop_files_and_drain_rewind_queue(
                        conv_dir,
                        &mut state,
                        &outbox,
                        &report.invalidated_pending,
                    );
                    push_log(
                        &mut logs,
                        &state,
                        "no_delivery",
                        "attempt_inflight",
                        Value::Null,
                    );
                    "{}".to_string()
                } else {
                    let active_flush: Option<PendingFlush> = match state.pending_flush {
                        Some(pf) if pf.turn_seq == state.human_turn_seq => {
                            state.pending_flush = None;
                            Some(pf)
                        }
                        Some(pf) if pf.turn_seq < state.human_turn_seq => {
                            state.pending_flush = None;
                            None
                        }
                        _ => None,
                    };

                    let enabled = state.effective_enabled(cfg);
                    let show_ui = state.effective_show_ui(cfg);
                    let mut migrated_ids: BTreeSet<String> = BTreeSet::new();
                    for sp in &stale_pending_non_blockers {
                        migrated_ids.insert(sp.note.id.clone());
                    }

                    if !enabled {
                        if matches!(
                            active_flush,
                            Some(PendingFlush {
                                kind: FlushKind::HumanStart,
                                ..
                            })
                        ) {
                            let raw_cards: Vec<_> = outbox
                                .list_cards()
                                .into_iter()
                                .filter(|s| !invalidated_ids.contains(&s.note.id))
                                .collect();
                            let (cards, expired_cards) = outbox.partition_expired_cards(
                                raw_cards,
                                state.human_turn_seq,
                                cfg.card_ttl_turns,
                            );
                            for exp in &expired_cards {
                                state.record_receipt(
                                    exp.note.id.clone(),
                                    "expired_ttl",
                                    state.branch_max_step,
                                    None,
                                );
                            }
                            let mut to_drop = report.invalidated_pending.clone();
                            to_drop.extend(expired_cards);
                            // Standalone Nit suppression applies identically on disabled flush!
                            let (selected, _overflow) = select_turn_start_candidates(
                                cards,
                                Vec::new(),
                                cfg.max_notes_per_update,
                            );
                            if !selected.is_empty() {
                                let ids: Vec<String> =
                                    selected.iter().map(|s| s.note.id.clone()).collect();
                                let inv_now = state.invocation_count;
                                match stage_delivery_attempt(
                                    conv_dir,
                                    &mut state,
                                    &outbox,
                                    &selected,
                                    &to_drop,
                                    AttemptOrigin::DisabledCardsFlush,
                                    input.execution_num,
                                    input.invocation_num,
                                    false,
                                    inv_now,
                                ) {
                                    Ok(attempt_id) => {
                                        let _ = outbox
                                            .move_to_cards_checked(&stale_pending_non_blockers);
                                        let model_msg = delivery::render_for_model(
                                            &selected,
                                            true,
                                            state.branch_max_step,
                                            state.human_turn_seq,
                                        );
                                        let (payload, channel) =
                                            render_pre_invocation_inject(&model_msg, show_ui);
                                        push_log(
                                            &mut logs,
                                            &state,
                                            "deliver",
                                            "delivered",
                                            json!({
                                                "attempt_id": attempt_id,
                                                "ids": ids,
                                                "channel": channel,
                                                "show_ui": show_ui,
                                                "disabled_flush": true
                                            }),
                                        );
                                        payload
                                    }
                                    Err(e) => {
                                        push_log(
                                            &mut logs,
                                            &state,
                                            "error",
                                            "stage_failed",
                                            json!({ "error": e }),
                                        );
                                        "{}".to_string()
                                    }
                                }
                            } else {
                                persist_state(conv_dir, &mut state)?;
                                drop_files_and_drain_rewind_queue(
                                    conv_dir, &mut state, &outbox, &to_drop,
                                );
                                let _ = outbox.move_to_cards_checked(&stale_pending_non_blockers);
                                push_log(&mut logs, &state, "skip", "skip_disabled", Value::Null);
                                "{}".to_string()
                            }
                        } else {
                            persist_state(conv_dir, &mut state)?;
                            drop_files_and_drain_rewind_queue(
                                conv_dir,
                                &mut state,
                                &outbox,
                                &report.invalidated_pending,
                            );
                            let _ = outbox.move_to_cards_checked(&stale_pending_non_blockers);
                            push_log(&mut logs, &state, "skip", "skip_disabled", Value::Null);
                            "{}".to_string()
                        }
                    } else {
                        state.invocation_count = state.invocation_count.saturating_add(1);

                        let live_pending: Vec<_> = outbox
                            .list_pending(state.generation)
                            .into_iter()
                            .filter(|s| {
                                !invalidated_ids.contains(&s.note.id)
                                    && !migrated_ids.contains(&s.note.id)
                            })
                            .collect();

                        let mut expired_to_drop = Vec::new();
                        let (selected, no_delivery_reason, origin, immune_eligible) =
                            match active_flush.map(|pf| pf.kind) {
                                Some(FlushKind::HumanStart) => {
                                    let raw_cards: Vec<_> = outbox
                                        .list_cards()
                                        .into_iter()
                                        .filter(|s| !invalidated_ids.contains(&s.note.id))
                                        .collect();
                                    let (combined, expired_cards) = outbox.partition_expired_cards(
                                        raw_cards,
                                        state.human_turn_seq,
                                        cfg.card_ttl_turns,
                                    );
                                    for exp in &expired_cards {
                                        state.record_receipt(
                                            exp.note.id.clone(),
                                            "expired_ttl",
                                            state.branch_max_step,
                                            None,
                                        );
                                    }
                                    expired_to_drop = expired_cards;
                                    let (sel, _overflow) = select_turn_start_candidates(
                                        combined,
                                        live_pending,
                                        cfg.max_notes_per_update,
                                    );
                                    let imm = sel.iter().any(|s| {
                                        !s.note.is_card && s.note.severity >= Severity::Concern
                                    });
                                    let reason = if sel.is_empty() {
                                        "outbox_empty"
                                    } else {
                                        "delivered"
                                    };
                                    (sel, reason, AttemptOrigin::TurnStartCards, imm)
                                }
                                Some(FlushKind::SettledWake) => {
                                    let raw_cards: Vec<_> = outbox
                                        .list_cards()
                                        .into_iter()
                                        .filter(|s| !invalidated_ids.contains(&s.note.id))
                                        .collect();
                                    let (live_cards, expired_cards) = outbox
                                        .partition_expired_cards(
                                            raw_cards,
                                            state.human_turn_seq,
                                            cfg.card_ttl_turns,
                                        );
                                    for exp in &expired_cards {
                                        state.record_receipt(
                                            exp.note.id.clone(),
                                            "expired_ttl",
                                            state.branch_max_step,
                                            None,
                                        );
                                    }
                                    expired_to_drop = expired_cards;
                                    let (sel, reason) = select_settled_wake_candidates(
                                        live_cards,
                                        live_pending,
                                        state.human_turn_seq,
                                        cfg.wip_concern,
                                        state.is_immune(cfg.immune_turns),
                                        state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn),
                                        cfg.max_notes_per_update,
                                    );
                                    // SettledWake uses AttemptOrigin::MidTurn so non-Final concerns
                                    // charge cumulative budget and trigger same-turn immunity!
                                    let imm =
                                        sel.iter().any(|s| s.note.severity >= Severity::Concern);
                                    (sel, reason, AttemptOrigin::MidTurn, imm)
                                }
                                None if state.in_plan_mode => {
                                    (Vec::new(), "in_plan_mode", AttemptOrigin::MidTurn, false)
                                }
                                None => {
                                    let (sel, reason) = select_mid_turn_candidates(
                                        live_pending,
                                        state.human_turn_seq,
                                        cfg.wip_concern,
                                        state.is_immune(cfg.immune_turns),
                                        state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn),
                                        cfg.max_mid_turn_concerns,
                                        cfg.max_notes_per_update,
                                    );
                                    let imm = sel.iter().any(|s| {
                                        !s.note.is_card && s.note.severity >= Severity::Concern
                                    });
                                    (sel, reason, AttemptOrigin::MidTurn, imm)
                                }
                            };

                        let mut files_to_drop = report.invalidated_pending.clone();
                        files_to_drop.extend(expired_to_drop);

                        let long_guidance = !selected.is_empty()
                            && (state.last_boundary_guidance_loop == 0
                                || state
                                    .loop_seq
                                    .saturating_sub(state.last_boundary_guidance_loop)
                                    >= 50);
                        if long_guidance {
                            state.last_boundary_guidance_loop = state.loop_seq;
                        }

                        if !selected.is_empty() {
                            let selected_ids: Vec<String> =
                                selected.iter().map(|s| s.note.id.clone()).collect();
                            let inv_now = state.invocation_count;
                            match stage_delivery_attempt(
                                conv_dir,
                                &mut state,
                                &outbox,
                                &selected,
                                &files_to_drop,
                                origin,
                                input.execution_num,
                                input.invocation_num,
                                immune_eligible,
                                inv_now,
                            ) {
                                Ok(attempt_id) => {
                                    let _ =
                                        outbox.move_to_cards_checked(&stale_pending_non_blockers);
                                    let model_msg = delivery::render_for_model(
                                        &selected,
                                        long_guidance,
                                        state.branch_max_step,
                                        state.human_turn_seq,
                                    );
                                    let (payload, channel) =
                                        render_pre_invocation_inject(&model_msg, show_ui);
                                    push_log(
                                        &mut logs,
                                        &state,
                                        "deliver",
                                        "delivered",
                                        json!({
                                            "attempt_id": attempt_id,
                                            "ids": selected_ids,
                                            "channel": channel,
                                            "show_ui": show_ui,
                                            "flush_kind": active_flush.map(|pf| format!("{:?}", pf.kind)),
                                            "immune_eligible": immune_eligible
                                        }),
                                    );
                                    payload
                                }
                                Err(e) => {
                                    push_log(
                                        &mut logs,
                                        &state,
                                        "error",
                                        "stage_failed",
                                        json!({ "error": e }),
                                    );
                                    "{}".to_string()
                                }
                            }
                        } else {
                            persist_state(conv_dir, &mut state)?;
                            drop_files_and_drain_rewind_queue(
                                conv_dir,
                                &mut state,
                                &outbox,
                                &files_to_drop,
                            );
                            let _ = outbox.move_to_cards_checked(&stale_pending_non_blockers);
                            push_log(
                                &mut logs,
                                &state,
                                "no_delivery",
                                no_delivery_reason,
                                json!({
                                    "flush_kind": active_flush.map(|pf| format!("{:?}", pf.kind)),
                                    "immune_left": state.immune_invocations_left(cfg.immune_turns),
                                    "remaining_wip_concerns": state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn)
                                }),
                            );
                            "{}".to_string()
                        }
                    }
                }
            }
        }
    };

    // Write hook.jsonl strictly AFTER releasing state.lock
    flush_hook_logs(conv_dir, "PreInvocation", t0, logs);
    Ok(output)
}

fn handle_post_invocation(
    input: &HookInput,
    data_dir: &Path,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    cfg: &Config,
    t0: Instant,
) -> Result<String, String> {
    let outbox = Outbox::new(conv_dir);
    let mut logs = Vec::new();

    let (state_snap, want_spawn, skip_reason, unreviewed_bytes) = {
        let _slock = StateLockGuard::acquire(conv_dir, POST_INV_LOCK_TIMEOUT)?;
        let mut state = load_or_init_state(input, conv_dir, ws_root, transcript_path, &mut logs)?;
        sync_generation_file_if_stale(conv_dir, state.generation);
        drain_pending_rewind_invalidated_files(conv_dir, &mut state, &outbox);

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            push_log(&mut logs, &state, "skip", "skip_subagent", Value::Null);
            (state, false, "skip_subagent", 0)
        } else {
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut logs, &state, &report);
            let _ = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::PostInvocation,
            )?;
            persist_state(conv_dir, &mut state)?;
            drop_files_and_drain_rewind_queue(
                conv_dir,
                &mut state,
                &outbox,
                &report.invalidated_pending,
            );

            let unreviewed = state
                .meta
                .byte_offset
                .saturating_sub(state.review_cursor.byte_offset);
            let decision = evaluate_schedule(&state, cfg, state.invocation_count, None);
            (state, decision.runnable, decision.reason, unreviewed)
        }
    };

    // Strict lock ordering: probe `reviewer.lock` and spawn OUTSIDE `state.lock`!
    if want_spawn {
        match kick_reviewer_if_eligible(data_dir, &input.conversation_id, conv_dir) {
            Ok(Some(child_pid)) => push_log(
                &mut logs,
                &state_snap,
                "spawn",
                "spawned_reviewer",
                json!({
                    "child_pid": child_pid,
                    "unreviewed_bytes": unreviewed_bytes,
                    "schedule_reason": skip_reason
                }),
            ),
            Ok(None) => push_log(
                &mut logs,
                &state_snap,
                "no_spawn",
                "reviewer_already_running",
                json!({ "unreviewed_bytes": unreviewed_bytes }),
            ),
            Err(e) => push_log(
                &mut logs,
                &state_snap,
                "error",
                "spawn_failed",
                json!({ "error": e }),
            ),
        }
    } else if skip_reason != "skip_subagent" {
        push_log(
            &mut logs,
            &state_snap,
            "no_spawn",
            skip_reason,
            json!({ "unreviewed_bytes": unreviewed_bytes }),
        );
    }

    flush_hook_logs(conv_dir, "PostInvocation", t0, logs);
    Ok("{}".to_string())
}

fn handle_stop(
    input: &HookInput,
    data_dir: &Path,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    cfg: &Config,
    t0: Instant,
) -> Result<String, String> {
    // Path A: Async pause (`fullyIdle == false` on normal/empty termination reason).
    // Strictly verifies physical transcript coverage before clearing AwaitingHostStop or recording
    // NotFullyIdle (never writes a fallback signal on sync failure!), then kicks reviewer if eligible.
    if input.fully_idle == Some(false)
        && (input.termination_reason.is_empty() || input.termination_reason == "NO_TOOL_CALL")
    {
        if conv_dir.exists() {
            let mut logs = Vec::new();
            let mut should_kick = false;
            let mut snap_for_kick: Option<State> = None;
            if let Ok(_slock) = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)
                && let Ok(Some(mut st)) = load_state(conv_dir)
            {
                sync_generation_file_if_stale(conv_dir, st.generation);
                let outbox = Outbox::new(conv_dir);
                drain_pending_rewind_invalidated_files(conv_dir, &mut st, &outbox);
                if let Ok(report) = transcript::sync_transcript(&mut st, &outbox, transcript_path)
                    && verify_transcript_covers(transcript_path, st.meta.byte_offset).is_some()
                {
                    push_rewind_logs(&mut logs, &st, &report);
                    let _ = reconcile_active_attempt(
                        conv_dir,
                        &mut st,
                        &outbox,
                        &report,
                        ReconcileContext::PostInvocation,
                    );
                    st.clear_matching_awaiting_host_stop(st.meta.byte_offset);
                    st.record_host_async_signal(HostAsyncKind::NotFullyIdle);
                    if persist_state(conv_dir, &mut st).is_ok() {
                        drop_files_and_drain_rewind_queue(
                            conv_dir,
                            &mut st,
                            &outbox,
                            &report.invalidated_pending,
                        );
                    }
                    let decision = evaluate_schedule(&st, cfg, st.invocation_count, None);
                    should_kick = decision.runnable;
                    snap_for_kick = Some(st.clone());
                    push_log(
                        &mut logs,
                        &st,
                        "allow",
                        "not_fully_idle",
                        json!({ "schedule_reason": decision.reason, "kick": should_kick }),
                    );
                } else {
                    push_log(
                        &mut logs,
                        &st,
                        "allow",
                        "not_fully_idle_sync_unverified",
                        Value::Null,
                    );
                }
            } else {
                let st = load_state(conv_dir).ok().flatten().unwrap_or_default();
                push_log(&mut logs, &st, "allow", "not_fully_idle", Value::Null);
            }
            if should_kick
                && let Some(ref st_snap) = snap_for_kick
                && let Ok(Some(pid)) =
                    kick_reviewer_if_eligible(data_dir, &input.conversation_id, conv_dir)
            {
                push_log(
                    &mut logs,
                    st_snap,
                    "spawn",
                    "spawned_reviewer_async_pause",
                    json!({ "child_pid": pid }),
                );
            }
            flush_hook_logs(conv_dir, "Stop", t0, logs);
        }
        return Ok("{}".to_string());
    }

    let outbox = Outbox::new(conv_dir);
    let wait_budget = cfg.effective_stop_wait_budget_capped(read_installed_stop_timeout_secs());
    let deadline = wait_budget.map(|d| Instant::now() + d);
    let mut enter_logs = Vec::new();

    enum StopPhase1 {
        ReturnNow { output: String, kick_bg: bool },
        PositiveWait { target: FinalTarget },
    }

    let phase1 = {
        let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
        let mut state =
            load_or_init_state(input, conv_dir, ws_root, transcript_path, &mut enter_logs)?;
        sync_generation_file_if_stale(conv_dir, state.generation);
        drain_pending_rewind_invalidated_files(conv_dir, &mut state, &outbox);

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            push_log(
                &mut enter_logs,
                &state,
                "allow",
                "skip_subagent",
                Value::Null,
            );
            StopPhase1::ReturnNow {
                output: "{}".to_string(),
                kick_bg: false,
            }
        } else if !state.effective_enabled(cfg) {
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut enter_logs, &state, &report);
            let rec_stop = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::Stop {
                    termination_reason: &input.termination_reason,
                    execution_num: input.execution_num,
                },
            )?;
            if matches!(
                rec_stop,
                ReconcileOutcome::RolledBack {
                    requeue_turn_cards: true
                }
            ) && state.pending_flush.is_none()
            {
                state.set_pending_flush(FlushKind::HumanStart);
            }
            if verify_transcript_covers(transcript_path, state.meta.byte_offset).is_some() {
                state.clear_matching_awaiting_host_stop(state.meta.byte_offset);
            }
            persist_state(conv_dir, &mut state)?;
            drop_files_and_drain_rewind_queue(
                conv_dir,
                &mut state,
                &outbox,
                &report.invalidated_pending,
            );
            push_log(
                &mut enter_logs,
                &state,
                "allow",
                "skip_disabled",
                Value::Null,
            );
            StopPhase1::ReturnNow {
                output: "{}".to_string(),
                kick_bg: false,
            }
        } else {
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut enter_logs, &state, &report);
            let rec_stop = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::Stop {
                    termination_reason: &input.termination_reason,
                    execution_num: input.execution_num,
                },
            )?;
            if matches!(
                rec_stop,
                ReconcileOutcome::RolledBack {
                    requeue_turn_cards: true
                }
            ) && state.pending_flush.is_none()
            {
                state.set_pending_flush(FlushKind::HumanStart);
            }
            let phys_covered =
                verify_transcript_covers(transcript_path, state.meta.byte_offset).is_some();

            let invalidated_ids: BTreeSet<String> = report
                .invalidated_pending
                .iter()
                .map(|n| n.note.id.clone())
                .collect();

            // Duplicate original Stop while StopContinue is still inflight: stay idempotent,
            // NEVER self-confirm and NEVER register a competing FinalTarget!
            if state
                .active_attempt
                .as_ref()
                .is_some_and(|a| a.origin == AttemptOrigin::StopContinue)
            {
                persist_state(conv_dir, &mut state)?;
                drop_files_and_drain_rewind_queue(
                    conv_dir,
                    &mut state,
                    &outbox,
                    &report.invalidated_pending,
                );
                push_log(
                    &mut enter_logs,
                    &state,
                    "allow",
                    "stop_continue_already_inflight",
                    Value::Null,
                );
                StopPhase1::ReturnNow {
                    output: "{}".to_string(),
                    kick_bg: false,
                }
            } else if input.termination_reason != "NO_TOOL_CALL" {
                if phys_covered {
                    state.clear_matching_awaiting_host_stop(state.meta.byte_offset);
                }
                if input.termination_reason == "USER_CANCELED" {
                    state.auto_resume_suppressed = true;
                }
                state.reopen_current_turn_final_slot();
                state.turn_settled = true;
                let live_pending: Vec<_> = outbox
                    .list_pending_for_gen_close_checked(state.generation)
                    .unwrap_or_else(|_| outbox.list_pending(state.generation))
                    .into_iter()
                    .filter(|p| !invalidated_ids.contains(&p.note.id))
                    .collect();
                for p in &live_pending {
                    state.record_receipt(p.note.id.clone(), "carded", state.branch_max_step, None);
                }
                persist_state(conv_dir, &mut state)?;
                drop_files_and_drain_rewind_queue(
                    conv_dir,
                    &mut state,
                    &outbox,
                    &report.invalidated_pending,
                );
                let _ = outbox.move_to_cards_checked(&live_pending);
                outbox.prune_cards(50);
                let kick_bg = state.earliest_pending_final().is_some();
                push_log(
                    &mut enter_logs,
                    &state,
                    "allow",
                    "non_normal_termination",
                    json!({
                        "termination_reason": input.termination_reason,
                        "carded": live_pending.len()
                    }),
                );
                StopPhase1::ReturnNow {
                    output: "{}".to_string(),
                    kick_bg,
                }
            } else {
                // Normal NO_TOOL_CALL Stop: consume matching AwaitingHostStop on ALL paths!
                if phys_covered {
                    state.clear_matching_awaiting_host_stop(state.meta.byte_offset);
                }
                if input.fully_idle == Some(true) {
                    state.record_host_async_signal(HostAsyncKind::IdleConfirmed);
                }

                let qualifies_for_wait = match cfg.stop_wait_on {
                    StopWaitOn::FileEdits => state.turn_first_edit_step.is_some(),
                    StopWaitOn::Tools => state.turn_substantive_tools > 0,
                    StopWaitOn::Mutations => state.turn_has_mutations,
                    StopWaitOn::All => true,
                };
                let skip_plan_mode = state.in_plan_mode && !cfg.review_pure_chat;
                let continue_blocked_reason = if state.in_plan_mode {
                    Some("plan_mode_zero_wait")
                } else if state.auto_resume_suppressed {
                    Some("suppressed_user_canceled")
                } else if state.continuations_this_turn >= cfg.max_continuations {
                    Some("max_continuations_reached")
                } else {
                    None
                };

                // Three-way decoupled background review eligibility (docs/lifecycle.md):
                // `file_edits` only narrows synchronous wait, NOT background final review!
                let background_review_eligible = !skip_plan_mode
                    && state.health.can_run(now_ms())
                    && (state.turn_substantive_tools > 0
                        || cfg.review_pure_chat
                        || (cfg.stop_wait != StopWait::Off && cfg.stop_wait_on == StopWaitOn::All));

                let current_target = FinalTarget {
                    generation: state.generation,
                    branch_epoch: state.branch_epoch,
                    human_turn_seq: state.human_turn_seq,
                    loop_seq: state.loop_seq,
                    through_byte_offset: state.meta.byte_offset,
                    through_step: state.branch_max_step.max(0),
                };

                let already_verified = state
                    .find_final_slot(current_target)
                    .is_some_and(|s| s.status == FinalStatus::Verified);

                let immune = state.is_immune(cfg.immune_turns);
                let allow_ready_concern_continue = cfg.stop_wait == StopWait::Off
                    && cfg.wip_concern == WipConcern::Steer
                    && !immune
                    && !skip_plan_mode
                    && continue_blocked_reason.is_none()
                    && (state.turn_substantive_tools > 0 || qualifies_for_wait);

                // Step 1: Check immediate zero-wait ready continuation BEFORE waiting/settling.
                let mut immediate_continue_out: Option<String> = None;
                let mut strict_enum_err: Option<String> = None;
                if state.active_attempt.is_none() && continue_blocked_reason.is_none() {
                    let locked_ids = state.locked_inflight_ids();
                    match outbox.list_pending_for_gen_close_checked(state.generation) {
                        Ok(raw_pend) => {
                            let pend: Vec<_> = raw_pend
                                .into_iter()
                                .filter(|n| {
                                    !locked_ids.contains(&n.note.id)
                                        && !invalidated_ids.contains(&n.note.id)
                                })
                                .collect();
                            let (sel, hold_for_cards, has_trigger) =
                                select_stop_continue_candidates(
                                    pend,
                                    cfg,
                                    state.human_turn_seq,
                                    already_verified,
                                    immune,
                                    allow_ready_concern_continue,
                                    state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn),
                                );
                            if has_trigger && !sel.is_empty() {
                                let sent_ids: Vec<String> =
                                    sel.iter().map(|s| s.note.id.clone()).collect();
                                let carded_count = hold_for_cards.len();
                                match execute_state_first_stop_continue(
                                    conv_dir,
                                    &mut state,
                                    &outbox,
                                    &sel,
                                    &hold_for_cards,
                                    &report.invalidated_pending,
                                    input.execution_num,
                                    input.invocation_num,
                                    &mut enter_logs,
                                ) {
                                    Ok(attempt_id) => {
                                        let reason = delivery::render_for_model_with_origin(
                                            &sel,
                                            true,
                                            state.branch_max_step,
                                            state.human_turn_seq,
                                            true,
                                        );
                                        push_log(
                                            &mut enter_logs,
                                            &state,
                                            "continue",
                                            "continued_on_notes",
                                            json!({
                                                "attempt_id": attempt_id,
                                                "waited_ms": 0,
                                                "final_done": already_verified,
                                                "continuations_this_turn": state.continuations_this_turn,
                                                "sent_ids": sent_ids,
                                                "carded_count": carded_count
                                            }),
                                        );
                                        immediate_continue_out = Some(
                                            json!({ "decision": "continue", "reason": reason })
                                                .to_string(),
                                        );
                                    }
                                    Err(e) => {
                                        push_log(
                                            &mut enter_logs,
                                            &state,
                                            "allow",
                                            "stop_continue_stage_failed",
                                            json!({ "error": e }),
                                        );
                                        immediate_continue_out = Some("{}".to_string());
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            strict_enum_err = Some(e);
                        }
                    }
                }

                if let Some(out_json) = immediate_continue_out {
                    let kick_bg = state.earliest_pending_final().is_some();
                    StopPhase1::ReturnNow {
                        output: out_json,
                        kick_bg,
                    }
                } else {
                    // Step 2: Pre-wait idempotent FinalTarget upsert BEFORE computing exact_target_is_pending!
                    let exact_target_is_pending = if background_review_eligible && phys_covered {
                        let slot = state.upsert_final_target(current_target);
                        slot.status == FinalStatus::Pending
                    } else {
                        false
                    };

                    let synchronous_wait_eligible = background_review_eligible
                        && qualifies_for_wait
                        && continue_blocked_reason.is_none()
                        && wait_budget.is_some_and(|d| d > Duration::ZERO)
                        && state.active_attempt.is_none()
                        && exact_target_is_pending
                        && strict_enum_err.is_none();

                    if synchronous_wait_eligible {
                        // Positive wait: persist Pending FinalTarget while KEEPING turn_settled = false
                        // and pending/ candidates intact so reviewer outputs land in pending/!
                        persist_state(conv_dir, &mut state)?;
                        drop_files_and_drain_rewind_queue(
                            conv_dir,
                            &mut state,
                            &outbox,
                            &report.invalidated_pending,
                        );
                        push_log(
                            &mut enter_logs,
                            &state,
                            "enter",
                            "stop_enter_wait",
                            json!({
                                "substantive_tools": state.turn_substantive_tools,
                                "has_mutations": state.turn_has_mutations,
                                "has_edits": state.turn_first_edit_step.is_some(),
                                "wait_budget_ms": wait_budget.map(|d| d.as_millis() as u64).unwrap_or(0)
                            }),
                        );
                        StopPhase1::PositiveWait {
                            target: current_target,
                        }
                    } else {
                        // Zero-wait settlement: atomically persist turn_settled=true + FinalTarget
                        // + strict card migration in ONE initial Stop lock!
                        let locked_ids = state.locked_inflight_ids();
                        let pend_to_card: Vec<_> = outbox
                            .list_pending_for_gen_close_checked(state.generation)
                            .unwrap_or_else(|_| outbox.list_pending(state.generation))
                            .into_iter()
                            .filter(|n| {
                                !locked_ids.contains(&n.note.id)
                                    && !invalidated_ids.contains(&n.note.id)
                            })
                            .collect();
                        state.turn_settled = true;
                        for c in &pend_to_card {
                            state.record_receipt(
                                c.note.id.clone(),
                                "carded",
                                state.branch_max_step,
                                None,
                            );
                        }
                        let persisted = persist_state(conv_dir, &mut state).is_ok();
                        if persisted {
                            drop_files_and_drain_rewind_queue(
                                conv_dir,
                                &mut state,
                                &outbox,
                                &report.invalidated_pending,
                            );
                            let _ = outbox.move_to_cards_checked(&pend_to_card);
                            let pruned = outbox.prune_cards(50);
                            if !pruned.is_empty() {
                                for p in pruned {
                                    state.record_receipt(
                                        p.id,
                                        "pruned_capacity",
                                        state.branch_max_step,
                                        None,
                                    );
                                }
                                let _ = persist_state(conv_dir, &mut state);
                            }
                        }

                        let exit_reason = if !persisted {
                            "persist_state_failed"
                        } else if strict_enum_err.is_some() {
                            "pending_enumeration_failed"
                        } else if skip_plan_mode {
                            "plan_mode_zero_wait"
                        } else if let Some(r) = continue_blocked_reason {
                            r
                        } else if cfg.stop_wait == StopWait::Off {
                            "stop_wait_off"
                        } else if !qualifies_for_wait {
                            match cfg.stop_wait_on {
                                StopWaitOn::FileEdits => "file_edits_only_zero_wait",
                                StopWaitOn::Tools => "pure_chat_zero_wait",
                                StopWaitOn::Mutations => "mutations_only_zero_wait",
                                StopWaitOn::All => "zero_wait_allow",
                            }
                        } else if !state.health.can_run(now_ms()) {
                            "health_unavailable"
                        } else {
                            "final_review_clean"
                        };

                        let kick_bg =
                            background_review_eligible || state.earliest_pending_final().is_some();
                        push_log(
                            &mut enter_logs,
                            &state,
                            "allow",
                            exit_reason,
                            json!({
                                "waited_ms": 0,
                                "final_done": already_verified,
                                "carded_total": pend_to_card.len(),
                                "kick_bg": kick_bg,
                                "strict_enum_err": strict_enum_err
                            }),
                        );
                        StopPhase1::ReturnNow {
                            output: "{}".to_string(),
                            kick_bg,
                        }
                    }
                }
            }
        }
    };

    // Flush Phase 1 logs strictly OUTSIDE state.lock
    flush_hook_logs(conv_dir, "Stop", t0, enter_logs);

    let target = match phase1 {
        StopPhase1::ReturnNow { output, kick_bg } => {
            if kick_bg {
                let mut spawn_logs = Vec::new();
                if let Ok(Some(pid)) =
                    kick_reviewer_if_eligible(data_dir, &input.conversation_id, conv_dir)
                {
                    let st_snap = load_state(conv_dir).ok().flatten().unwrap_or_default();
                    push_log(
                        &mut spawn_logs,
                        &st_snap,
                        "spawn",
                        "spawned_reviewer",
                        json!({ "child_pid": pid }),
                    );
                    flush_hook_logs(conv_dir, "Stop", t0, spawn_logs);
                }
            }
            return Ok(output);
        }
        StopPhase1::PositiveWait { target } => target,
    };

    // Positive-wait path: kick reviewer outside state.lock; abort useless sleep if spawn fails!
    let mut need_wait = true;
    match kick_reviewer_if_eligible(data_dir, &input.conversation_id, conv_dir) {
        Ok(Some(child_pid)) => {
            let mut spawn_logs = Vec::new();
            let st_snap = load_state(conv_dir).ok().flatten().unwrap_or_default();
            push_log(
                &mut spawn_logs,
                &st_snap,
                "spawn",
                "spawned_reviewer",
                json!({ "child_pid": child_pid }),
            );
            flush_hook_logs(conv_dir, "Stop", t0, spawn_logs);
        }
        Ok(None) => {}
        Err(e) => {
            let mut spawn_logs = Vec::new();
            let st_snap = load_state(conv_dir).ok().flatten().unwrap_or_default();
            push_log(
                &mut spawn_logs,
                &st_snap,
                "error",
                "spawn_failed",
                json!({ "error": e }),
            );
            flush_hook_logs(conv_dir, "Stop", t0, spawn_logs);
            need_wait = false;
        }
    }

    let wait_start = Instant::now();
    if need_wait && let Some(dl) = deadline {
        while Instant::now() < dl {
            thread::sleep(Duration::from_millis(80));
            if let Ok(Some(snap)) = load_state(conv_dir) {
                let identity_changed = snap.generation != target.generation
                    || snap.branch_epoch != target.branch_epoch
                    || snap.human_turn_seq != target.human_turn_seq
                    || snap.loop_seq != target.loop_seq;
                let target_no_longer_pending = snap
                    .find_final_slot(target)
                    .is_none_or(|s| s.status != FinalStatus::Pending);
                if identity_changed
                    || target_no_longer_pending
                    || !snap.health.can_run(now_ms())
                    || !snap.effective_enabled(cfg)
                {
                    break;
                }
            }
        }
    }
    let waited_ms = if need_wait {
        wait_start.elapsed().as_millis() as u64
    } else {
        0
    };

    let mut exit_logs = Vec::new();
    let (output, kick_after_wait) = {
        let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
        let mut state = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared during Stop wait".to_string())?;
        sync_generation_file_if_stale(conv_dir, state.generation);

        if !state.effective_enabled(cfg) {
            push_log(
                &mut exit_logs,
                &state,
                "allow",
                "skip_disabled",
                json!({ "waited_ms": waited_ms }),
            );
            ("{}".to_string(), false)
        } else if state.generation != target.generation
            || state.branch_epoch != target.branch_epoch
            || state.human_turn_seq != target.human_turn_seq
            || state.loop_seq != target.loop_seq
        {
            // Stale Stop lost current-turn execution identity -> IMMEDIATELY return `{}` without
            // settling, migrating cards, or continuing the newer turn!
            push_log(
                &mut exit_logs,
                &state,
                "allow",
                "state_changed_during_wait",
                json!({
                    "waited_ms": waited_ms,
                    "expected_gen": target.generation,
                    "current_gen": state.generation,
                    "expected_epoch": target.branch_epoch,
                    "current_epoch": state.branch_epoch,
                    "expected_turn": target.human_turn_seq,
                    "current_turn": state.human_turn_seq,
                    "expected_loop": target.loop_seq,
                    "current_loop": state.loop_seq
                }),
            );
            ("{}".to_string(), false)
        } else {
            // Only `FinalStatus::Verified` enjoys completed-final Concern privilege (`Unverified`
            // falls back to timeout policy allowing only Blocker).
            let done_verified = state
                .find_final_slot(target)
                .is_some_and(|s| s.status == FinalStatus::Verified);
            let locked_ids = state.locked_inflight_ids();
            let strict_res = outbox.list_pending_for_gen_close_checked(target.generation);
            let pend: Vec<_> = match &strict_res {
                Ok(list) => list
                    .iter()
                    .filter(|n| !locked_ids.contains(&n.note.id))
                    .cloned()
                    .collect(),
                Err(_) => outbox
                    .list_pending(target.generation)
                    .into_iter()
                    .filter(|n| !locked_ids.contains(&n.note.id))
                    .collect(),
            };

            let immune = state.is_immune(cfg.immune_turns);
            let (sel, hold_for_cards, has_trigger) = select_stop_continue_candidates(
                pend,
                cfg,
                state.human_turn_seq,
                done_verified,
                immune,
                false,
                state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn),
            );

            let can_continue = strict_res.is_ok()
                && state.active_attempt.is_none()
                && has_trigger
                && !sel.is_empty()
                && !state.in_plan_mode
                && !state.auto_resume_suppressed
                && state.continuations_this_turn < cfg.max_continuations;

            if can_continue {
                let sent_ids: Vec<String> = sel.iter().map(|s| s.note.id.clone()).collect();
                let carded_count = hold_for_cards.len();
                match execute_state_first_stop_continue(
                    conv_dir,
                    &mut state,
                    &outbox,
                    &sel,
                    &hold_for_cards,
                    &[],
                    input.execution_num,
                    input.invocation_num,
                    &mut exit_logs,
                ) {
                    Ok(attempt_id) => {
                        let reason = delivery::render_for_model_with_origin(
                            &sel,
                            true,
                            state.branch_max_step,
                            state.human_turn_seq,
                            true,
                        );
                        push_log(
                            &mut exit_logs,
                            &state,
                            "continue",
                            "continued_on_notes",
                            json!({
                                "attempt_id": attempt_id,
                                "waited_ms": waited_ms,
                                "final_done": done_verified,
                                "continuations_this_turn": state.continuations_this_turn,
                                "sent_ids": sent_ids,
                                "carded_count": carded_count
                            }),
                        );
                        let kick_bg = state.earliest_pending_final().is_some();
                        (
                            json!({ "decision": "continue", "reason": reason }).to_string(),
                            kick_bg,
                        )
                    }
                    Err(e) => {
                        push_log(
                            &mut exit_logs,
                            &state,
                            "allow",
                            "stop_continue_stage_failed",
                            json!({ "error": e, "waited_ms": waited_ms }),
                        );
                        ("{}".to_string(), false)
                    }
                }
            } else {
                let downgraded_concerns = hold_for_cards
                    .iter()
                    .filter(|n| n.note.severity == Severity::Concern)
                    .count();
                let mut all_to_card = sel;
                all_to_card.extend(hold_for_cards);
                state.turn_settled = true;
                for c in &all_to_card {
                    state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
                }
                let persisted = persist_state(conv_dir, &mut state).is_ok();
                if persisted {
                    let _ = outbox.move_to_cards_checked(&all_to_card);
                    let pruned = outbox.prune_cards(50);
                    if !pruned.is_empty() {
                        for p in pruned {
                            state.record_receipt(
                                p.id,
                                "pruned_capacity",
                                state.branch_max_step,
                                None,
                            );
                        }
                        let _ = persist_state(conv_dir, &mut state);
                    }
                }

                let exit_reason = if !persisted {
                    "persist_state_failed"
                } else if strict_res.is_err() {
                    "pending_enumeration_failed"
                } else if has_trigger && state.in_plan_mode {
                    "suppressed_plan_mode"
                } else if has_trigger && state.auto_resume_suppressed {
                    "suppressed_user_canceled"
                } else if has_trigger && state.continuations_this_turn >= cfg.max_continuations {
                    "max_continuations_reached"
                } else if !state.health.can_run(now_ms()) {
                    "health_unavailable"
                } else if !done_verified && need_wait {
                    "wait_timeout_allow"
                } else if !has_trigger && immune && downgraded_concerns > 0 {
                    "immune_suppressed_concerns"
                } else {
                    "final_review_clean"
                };

                push_log(
                    &mut exit_logs,
                    &state,
                    "allow",
                    exit_reason,
                    json!({
                        "waited_ms": waited_ms,
                        "final_done": done_verified,
                        "downgraded_concerns": downgraded_concerns,
                        "carded_total": all_to_card.len()
                    }),
                );
                ("{}".to_string(), false)
            }
        }
    };

    if kick_after_wait {
        let _ = kick_reviewer_if_eligible(data_dir, &input.conversation_id, conv_dir);
    }
    flush_hook_logs(conv_dir, "Stop", t0, exit_logs);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn resolve_workspace_root_matches_multi_workspace_and_windows_case_insensitively() {
        let tmp = TempDir::new().unwrap();
        let ws_a = tmp.path().join("ProjA");
        let ws_b = tmp.path().join("ProjB");
        let sub_b = ws_b.join("SubDir");
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();

        let input_exact = HookInput {
            workspace_paths: vec![
                ws_a.to_string_lossy().into_owned(),
                ws_b.to_string_lossy().into_owned(),
            ],
            cwd: sub_b.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert_eq!(resolve_workspace_root(&input_exact), ws_b);

        #[cfg(windows)]
        {
            // 实际目录存在时，驱动器盘符与目录大小写不一致仍应匹配到第二个 workspace
            let ws_a_str = ws_a.to_string_lossy().into_owned();
            let ws_b_str = ws_b.to_string_lossy().into_owned();
            let flipped_cwd = sub_b.to_string_lossy().to_ascii_lowercase();
            let input_real_case = HookInput {
                workspace_paths: vec![ws_a_str, ws_b_str.clone()],
                cwd: flipped_cwd,
                ..Default::default()
            };
            assert_eq!(
                resolve_workspace_root(&input_real_case),
                PathBuf::from(&ws_b_str)
            );

            // 目录不存在时走 Windows 分段大小写不敏感匹配，且遵循路径分段边界
            let input_virtual = HookInput {
                workspace_paths: vec![r"C:\projA".into(), r"C:\projB".into(), r"C:\projB2".into()],
                cwd: r"c:\PROJB2\sub\leaf".into(),
                ..Default::default()
            };
            assert_eq!(
                resolve_workspace_root(&input_virtual),
                PathBuf::from(r"C:\projB2")
            );

            let input_slashes = HookInput {
                workspace_paths: vec![r"C:\projA".into(), r"\\?\C:\projB".into()],
                cwd: "c:/projb/nested/".into(),
                ..Default::default()
            };
            assert_eq!(
                resolve_workspace_root(&input_slashes),
                PathBuf::from(r"\\?\C:\projB")
            );

            let input_unc = HookInput {
                workspace_paths: vec![r"\\SRV\ShareA".into(), r"\\SRV\ShareB\Repo".into()],
                cwd: r"\\srv\shareb\repo\src".into(),
                ..Default::default()
            };
            assert_eq!(
                resolve_workspace_root(&input_unc),
                PathBuf::from(r"\\SRV\ShareB\Repo")
            );
        }
    }

    #[test]
    fn rewind_guard_save_failure_sets_and_persists_needs_guard_reset_and_logs_error() {
        let tmp = TempDir::new().unwrap();
        let conv_dir = tmp.path().join("conv-mf-r5");
        let outbox = Outbox::new(&conv_dir);
        outbox.ensure_dirs().unwrap();

        // Seed guard.json with a ConfirmedDelivered entry on step 5 that must be invalidated
        // when rewinding back to step 3.
        let mut guard = AdvisorEmissionGuard::default();
        guard.record_confirmed_delivered(
            "n_rewound_branch".into(),
            Severity::Blocker,
            5,
            "Dead branch advice that must never resurrect after rewind",
        );
        guard.save(&conv_dir).unwrap();

        let mut state = State {
            conv_id: "conv-mf-r5".into(),
            branch_max_step: 3,
            needs_guard_reset: false,
            ..State::default()
        };
        persist_state(&conv_dir, &mut state).unwrap();

        // Block `AdvisorEmissionGuard::save` deterministically by placing a directory at its temp
        // file path while leaving `guard.json` readable and `state.json` writable.
        let guard_tmp_obstacle = conv_dir.join(format!("guard.json.tmp.{}", std::process::id()));
        std::fs::create_dir_all(&guard_tmp_obstacle).unwrap();

        let report = SyncReport {
            rewinds: vec![crate::transcript::RewindEvent {
                from_step: 6,
                to_step: 3,
                dead_range: None,
                popped_turns: 0,
                session_rotated: false,
            }],
            ..SyncReport::default()
        };

        let outcome = reconcile_active_attempt(
            &conv_dir,
            &mut state,
            &outbox,
            &report,
            ReconcileContext::PostInvocation,
        )
        .expect("reconcile should persist needs_guard_reset cleanly instead of swallowing error");
        assert_eq!(outcome, ReconcileOutcome::NoAttempt);
        assert!(
            state.needs_guard_reset,
            "failed rewind guard.save MUST set state.needs_guard_reset = true"
        );

        let persisted = load_state(&conv_dir).unwrap().unwrap();
        assert!(
            persisted.needs_guard_reset,
            "needs_guard_reset = true MUST be durably persisted to state.json"
        );

        // Confirm stale guard entry is still on disk (proving why needs_guard_reset is essential)
        let stale_guard = AdvisorEmissionGuard::load(&conv_dir);
        assert_eq!(stale_guard.entries.len(), 1);
        assert_eq!(stale_guard.entries[0].note_id, "n_rewound_branch");

        // Confirm hook.jsonl recorded the guard save error
        let hook_log = std::fs::read_to_string(conv_dir.join("hook.jsonl")).unwrap();
        assert!(
            hook_log.contains("guard_save_error")
                && hook_log.contains("rewind_guard_invalidation_failed"),
            "expected guard_save_error in hook.jsonl:\n{hook_log}"
        );

        // Once obstacle is cleared, a subsequent rewind save succeeds cleanly without flipping
        // needs_guard_reset on a fresh state.
        std::fs::remove_dir_all(&guard_tmp_obstacle).unwrap();
        let mut clean_state = State {
            conv_id: "conv-mf-r5".into(),
            branch_max_step: 3,
            needs_guard_reset: false,
            ..State::default()
        };
        reconcile_active_attempt(
            &conv_dir,
            &mut clean_state,
            &outbox,
            &report,
            ReconcileContext::PostInvocation,
        )
        .unwrap();
        assert!(!clean_state.needs_guard_reset);
        assert!(
            AdvisorEmissionGuard::load(&conv_dir).entries.is_empty(),
            "successful rewind guard.save must remove invalidated entry from guard.json"
        );
    }

    #[test]
    fn mf3_5_rewind_guard_save_failure_atomically_persists_active_attempt_invalidation_and_pending_deletions()
     {
        let tmp = TempDir::new().unwrap();
        let conv_dir = tmp.path().join("conv-mf3-5-atomic");
        let outbox = Outbox::new(&conv_dir);
        outbox.ensure_dirs().unwrap();

        // Seed guard.json with a ConfirmedDelivered entry on step 5
        let mut guard = AdvisorEmissionGuard::default();
        guard.record_confirmed_delivered(
            "n_rewound_guard".into(),
            Severity::Blocker,
            5,
            "Dead branch advice",
        );
        guard.save(&conv_dir).unwrap();

        // Seed an inflight note (step 6, belonging to active_attempt) AND a pending note (step 7,
        // invalidated by rewind) AND a surviving pending note (step 1, must NOT be deleted!)
        let mut state = State {
            conv_id: "conv-mf3-5-atomic".into(),
            branch_max_step: 3,
            branch_epoch: 1,
            human_turn_seq: 1,
            ..State::default()
        };
        let inflight_note = Outbox::make_note(
            &mut state,
            0,
            6,
            Severity::Blocker,
            "Inflight note on dead branch".into(),
            false,
        );
        let dead_pending_note = Outbox::make_note(
            &mut state,
            0,
            7,
            Severity::Concern,
            "Pending note on dead branch".into(),
            false,
        );
        let safe_pending_note = Outbox::make_note(
            &mut state,
            0,
            1,
            Severity::Concern,
            "Surviving note on live prefix".into(),
            false,
        );
        let dead_pending_path = outbox.enqueue_pending(&dead_pending_note).unwrap();
        let safe_pending_path = outbox.enqueue_pending(&safe_pending_note).unwrap();
        let _inflight_orig = outbox.enqueue_pending(&inflight_note).unwrap();
        let attempt_items = build_attempt_items(&[SelectedNote {
            note: inflight_note.clone(),
            path: _inflight_orig,
        }]);
        outbox.stage_attempt_to_inflight(&attempt_items).unwrap();

        // Set `active_attempt` in AwaitingEvidence at branch_epoch 1 (matching current state) and
        // anchor_step 1 so `reconcile_active_attempt` with `PostInvocation` on rewind to step 4
        // returns `StillAwaiting` (simulating a crash immediately after guard_save_failed persist!)
        state.active_attempt = Some(DeliveryAttempt {
            attempt_id: "att_mf3_5".into(),
            origin: AttemptOrigin::MidTurn,
            phase: AttemptPhase::AwaitingEvidence,
            generation: 0,
            branch_epoch: 1,
            human_turn_seq: 1,
            loop_seq: 0,
            inv: 1,
            execution_num: 1,
            invocation_num: 1,
            anchor_byte_offset: 100,
            anchor_step: 1,
            immune_eligible: true,
            immune_inv: 1,
            items: attempt_items,
            held_card_ids: Vec::new(),
            receipts_recorded: false,
            guard_recorded: false,
        });
        persist_state(&conv_dir, &mut state).unwrap();

        // Block guard.save deterministically
        let guard_tmp_obstacle = conv_dir.join(format!("guard.json.tmp.{}", std::process::id()));
        std::fs::create_dir_all(&guard_tmp_obstacle).unwrap();

        let report = SyncReport {
            rewinds: vec![crate::transcript::RewindEvent {
                from_step: 8,
                to_step: 4,
                dead_range: None,
                popped_turns: 0,
                session_rotated: false,
            }],
            invalidated_pending: vec![SelectedNote {
                note: dead_pending_note,
                path: dead_pending_path.clone(),
            }],
            ..SyncReport::default()
        };

        let outcome = reconcile_active_attempt(
            &conv_dir,
            &mut state,
            &outbox,
            &report,
            ReconcileContext::PostInvocation,
        )
        .unwrap();
        assert_eq!(outcome, ReconcileOutcome::StillAwaiting);

        // Simulate crash BEFORE caller runs `outbox.drop_files(...)`!
        // Reload persisted state from disk: ALL THREE rewind invariants MUST be durably recorded!
        let mut recovered = load_state(&conv_dir).unwrap().unwrap();
        assert!(recovered.needs_guard_reset);
        let rec_attempt = recovered
            .active_attempt
            .as_ref()
            .expect("active_attempt should remain persisted");
        assert!(
            rec_attempt.items[0].invalidated_by_rewind,
            "MF3-5: active_attempt item on dead branch MUST be marked invalidated_by_rewind BEFORE guard-failure persist!"
        );
        assert_eq!(
            recovered.pending_rewind_invalidated_files.len(),
            1,
            "MF3-5: invalidated_pending file MUST be durably tracked in pending_rewind_invalidated_files"
        );
        assert!(
            dead_pending_path.exists(),
            "file still on disk before post-crash drain"
        );

        // On next hook/reviewer entry after crash, draining unlinks dead pending file safely while
        // preserving surviving live note and clearing the durable queue!
        drain_pending_rewind_invalidated_files(&conv_dir, &mut recovered, &outbox);
        assert!(
            !dead_pending_path.exists(),
            "post-crash drain MUST unlink tracked rewind-invalidated pending file"
        );
        assert!(
            safe_pending_path.exists(),
            "surviving note on live prefix MUST NOT be touched"
        );
        assert!(recovered.pending_rewind_invalidated_files.is_empty());
        let final_disk = load_state(&conv_dir).unwrap().unwrap();
        assert!(final_disk.pending_rewind_invalidated_files.is_empty());

        std::fs::remove_dir_all(&guard_tmp_obstacle).unwrap();
    }
}
