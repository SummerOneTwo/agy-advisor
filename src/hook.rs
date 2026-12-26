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
    Config, ReviewMode, Severity, StopWait, StopWaitOn, WipConcern, default_plugin_dir,
    resolve_data_dir,
};
use crate::delivery;
use crate::guard::{AdvisorEmissionGuard, normalize_note};
use crate::obs::{self, HookEvent};
use crate::outbox::{
    Outbox, SelectedNote, select_mid_turn_candidates, select_stop_continue_candidates,
    select_turn_start_candidates, split_by_budget,
};
use crate::render::{deserialize_null_default, is_control_command};
use crate::state::{
    AttemptItem, AttemptOrigin, AttemptPhase, Boundary, DeliveryAttempt, HostAsyncKind, State,
    StateLockGuard, conversation_dir, is_reviewer_running, load_state, now_ms, persist_state,
    sha256_hex, write_generation_file,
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
            norm_key: normalize_note(&s.note.note),
            raw_excerpt: s.note.note.clone(),
            invalidated_by_rewind: false,
        })
        .collect()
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
        }
        if attempt.immune_eligible
            && attempt.generation == state.generation
            && state
                .immune_start_inv
                .is_none_or(|cur| attempt.immune_inv >= cur)
        {
            state.immune_start_inv = Some(attempt.immune_inv);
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

    state.active_attempt = None;
    persist_state(conv_dir, state)?;
    Ok(requeue_turn_cards)
}

fn invalidate_guard_on_rewind(conv_dir: &Path, report: &SyncReport) {
    if let Some(min_rw) = report.rewinds.iter().map(|r| r.to_step).min() {
        let mut guard = AdvisorEmissionGuard::load(conv_dir);
        if guard.invalidate_from_step(min_rw) > 0 {
            let _ = guard.save(conv_dir);
        }
    }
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
    invalidate_guard_on_rewind(conv_dir, report);
    let Some(mut attempt) = state.active_attempt.clone() else {
        return Ok(ReconcileOutcome::NoAttempt);
    };

    // Mark any inflight items whose source_step falls on a rewound dead branch
    if let Some(min_rw) = report.rewinds.iter().map(|r| r.to_step).min() {
        for item in &mut attempt.items {
            if item.source_step >= min_rw {
                item.invalidated_by_rewind = true;
            }
        }
        state.active_attempt = Some(attempt.clone());
    }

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
            if termination_reason != "NO_TOOL_CALL" {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
            } else if !saw_canceled_after_anchor
                && !rewound_past_anchor
                && !turn_advanced_past_attempt
                && exec_matches
                && state.branch_epoch == attempt.branch_epoch
                && state.generation == attempt.generation
                && state.loop_seq == attempt.loop_seq
            {
                finish_committing_attempt(conv_dir, state, outbox)?;
                Ok(ReconcileOutcome::Committed)
            } else if saw_canceled_after_anchor
                || rewound_past_anchor
                || turn_advanced_past_attempt
                || !exec_matches
            {
                let requeue = finish_rolling_back_attempt(conv_dir, state, outbox, true)?;
                Ok(ReconcileOutcome::RolledBack {
                    requeue_turn_cards: requeue,
                })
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
        receipts_recorded: false,
        guard_recorded: false,
    };

    // Phase 1: persist Staging intent BEFORE any outbox mutation (Invariant 5)
    state.active_attempt = Some(attempt);
    persist_state(conv_dir, state)?;
    outbox.drop_files(invalidated_pending);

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

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            push_log(&mut logs, &state, "skip", "skip_subagent", Value::Null);
            "{}".to_string()
        } else {
            let prev_human_turn_seq = state.human_turn_seq;
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut logs, &state, &report);

            let trimmed_input = input.last_user_input.trim();
            let in_hash = (!trimmed_input.is_empty()).then(|| sha256_hex(trimmed_input.as_bytes()));
            let is_fresh_exec_loop_peek = input.invocation_num == 0 && !state.continuation_pending;
            let input_hash_changed = is_fresh_exec_loop_peek
                && in_hash
                    .as_deref()
                    .is_some_and(|h| h != state.last_user_input_sha256);
            let is_fresh_human_turn =
                state.human_turn_seq > prev_human_turn_seq || input_hash_changed;

            // Reconcile any prior inflight DeliveryAttempt BEFORE advancing loop_seq or selecting notes!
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
            if let ReconcileOutcome::RolledBack { requeue_turn_cards } = rec {
                push_log(
                    &mut logs,
                    &state,
                    "reconcile",
                    "attempt_rolled_back",
                    json!({ "requeue_turn_cards": requeue_turn_cards }),
                );
                if requeue_turn_cards {
                    state.pending_card_flush = true;
                }
            } else if rec == ReconcileOutcome::Committed {
                push_log(
                    &mut logs,
                    &state,
                    "reconcile",
                    "attempt_committed",
                    Value::Null,
                );
            }

            // CRITICAL: exclude rewind-invalidated IDs before selecting notes!
            let invalidated_ids: BTreeSet<String> = report
                .invalidated_pending
                .iter()
                .map(|n| n.note.id.clone())
                .collect();

            if rec == ReconcileOutcome::RetrySameInvocation || state.active_attempt.is_some() {
                persist_state(conv_dir, &mut state)?;
                outbox.drop_files(&report.invalidated_pending);
                let reason = if rec == ReconcileOutcome::RetrySameInvocation {
                    "retry_already_inflight"
                } else {
                    "attempt_inflight"
                };
                push_log(&mut logs, &state, "no_delivery", reason, Value::Null);
                "{}".to_string()
            } else {
                let was_continuation = std::mem::replace(&mut state.continuation_pending, false);
                if was_continuation {
                    state.turn_settled = false;
                }

                let is_fresh_exec_loop = input.invocation_num == 0 && !was_continuation;
                if is_fresh_exec_loop {
                    state.loop_seq = state.loop_seq.saturating_add(1);
                    if !state.pending_card_flush
                        && let Some(ref h) = in_hash
                        && h != &state.last_user_input_sha256
                    {
                        state.human_turn_seq = state.human_turn_seq.saturating_add(1);
                        state.continuations_this_turn = 0;
                        state.auto_resume_suppressed = false;
                        state.turn_settled = false;
                        state.turn_substantive_tools = 0;
                        state.turn_has_mutations = false;
                        state.reviews_this_turn = 0;
                        state.final_boundary = None;
                        state.host_async_signal = None;
                        state.pending_card_flush = true;
                        state.last_user_input_sha256 = h.clone();
                        state.pre_counted_user_hash = Some(h.clone());
                    }
                }

                let flush_cards_now =
                    is_fresh_exec_loop && std::mem::replace(&mut state.pending_card_flush, false);
                let enabled = state.effective_enabled(cfg);
                let show_ui = state.effective_show_ui(cfg);

                if !enabled {
                    if flush_cards_now {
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
                        if !cards.is_empty() {
                            let (selected, _overflow) =
                                split_by_budget(cards, cfg.max_notes_per_update);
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
                                    let model_msg = delivery::render_for_model(
                                        &selected,
                                        true,
                                        state.branch_max_step,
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
                            outbox.drop_files(&to_drop);
                            push_log(&mut logs, &state, "skip", "skip_disabled", Value::Null);
                            "{}".to_string()
                        }
                    } else {
                        persist_state(conv_dir, &mut state)?;
                        outbox.drop_files(&report.invalidated_pending);
                        push_log(&mut logs, &state, "skip", "skip_disabled", Value::Null);
                        "{}".to_string()
                    }
                } else {
                    state.invocation_count = state.invocation_count.saturating_add(1);

                    let live_pending: Vec<_> = outbox
                        .list_pending(state.generation)
                        .into_iter()
                        .filter(|s| !invalidated_ids.contains(&s.note.id))
                        .collect();

                    let mut expired_to_drop = Vec::new();
                    let (selected, no_delivery_reason) = if flush_cards_now {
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
                        let reason = if sel.is_empty() {
                            "outbox_empty"
                        } else {
                            "delivered"
                        };
                        (sel, reason)
                    } else if state.in_plan_mode {
                        (Vec::new(), "in_plan_mode")
                    } else {
                        select_mid_turn_candidates(
                            live_pending,
                            cfg.wip_concern,
                            state.is_immune(cfg.immune_turns),
                            cfg.max_mid_turn_concerns,
                            cfg.max_notes_per_update,
                        )
                    };

                    let mut files_to_drop = report.invalidated_pending.clone();
                    files_to_drop.extend(expired_to_drop);

                    let immune_eligible = selected
                        .iter()
                        .any(|s| !s.note.is_card && s.note.severity >= Severity::Concern);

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
                        let origin = if flush_cards_now {
                            AttemptOrigin::TurnStartCards
                        } else {
                            AttemptOrigin::MidTurn
                        };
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
                                let model_msg = delivery::render_for_model(
                                    &selected,
                                    long_guidance,
                                    state.branch_max_step,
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
                                        "flush_cards_now": flush_cards_now,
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
                        outbox.drop_files(&files_to_drop);
                        push_log(
                            &mut logs,
                            &state,
                            "no_delivery",
                            no_delivery_reason,
                            json!({
                                "flush_cards_now": flush_cards_now,
                                "immune_left": state.immune_invocations_left(cfg.immune_turns)
                            }),
                        );
                        "{}".to_string()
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
            outbox.drop_files(&report.invalidated_pending);

            let unreviewed = state
                .meta
                .byte_offset
                .saturating_sub(state.review_cursor.byte_offset);
            let cadence_ok = state
                .invocation_count
                .saturating_sub(state.last_review_trigger_inv)
                >= cfg.review_interval;

            let (want, reason) = if !state.effective_enabled(cfg) {
                (false, "skip_disabled")
            } else if cfg.review_mode != ReviewMode::Turn {
                (false, "review_mode_agent_end")
            } else if state.in_plan_mode {
                (false, "in_plan_mode")
            } else if !cfg.review_pure_chat && state.turn_substantive_tools == 0 {
                (false, "pure_chat_skipped")
            } else if unreviewed == 0 {
                (false, "no_unreviewed_bytes")
            } else if !cadence_ok {
                (false, "cadence_throttled")
            } else if state.reviews_this_turn >= cfg.max_reviews_per_turn {
                (false, "max_reviews_per_turn_reached")
            } else if !state.health.can_run(now_ms()) {
                (false, "health_paused_or_halted")
            } else {
                (true, "want_spawn")
            };

            (state, want, reason, unreviewed)
        }
    };

    // Strict lock ordering: probe `reviewer.lock` and spawn OUTSIDE `state.lock`!
    if want_spawn {
        if is_reviewer_running(conv_dir) {
            push_log(
                &mut logs,
                &state_snap,
                "no_spawn",
                "reviewer_already_running",
                json!({ "unreviewed_bytes": unreviewed_bytes }),
            );
        } else {
            match spawn_detached_reviewer(data_dir, &input.conversation_id) {
                Ok(child_pid) => push_log(
                    &mut logs,
                    &state_snap,
                    "spawn",
                    "spawned_reviewer",
                    json!({ "child_pid": child_pid, "unreviewed_bytes": unreviewed_bytes }),
                ),
                Err(e) => push_log(
                    &mut logs,
                    &state_snap,
                    "error",
                    "spawn_failed",
                    json!({ "error": e }),
                ),
            }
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
    // Only take the `not_fully_idle` fast path on normal yields (not USER_CANCELED / error)!
    if input.fully_idle == Some(false)
        && (input.termination_reason.is_empty() || input.termination_reason == "NO_TOOL_CALL")
    {
        if conv_dir.exists() {
            let mut logs = Vec::new();
            if let Ok(_slock) = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)
                && let Ok(Some(mut st)) = load_state(conv_dir)
            {
                let outbox = Outbox::new(conv_dir);
                if let Ok(report) = transcript::sync_transcript(&mut st, &outbox, transcript_path) {
                    push_rewind_logs(&mut logs, &st, &report);
                    let _ = reconcile_active_attempt(
                        conv_dir,
                        &mut st,
                        &outbox,
                        &report,
                        ReconcileContext::PostInvocation,
                    );
                    st.record_host_async_signal(HostAsyncKind::NotFullyIdle);
                    if persist_state(conv_dir, &mut st).is_ok() {
                        outbox.drop_files(&report.invalidated_pending);
                    }
                } else {
                    st.record_host_async_signal(HostAsyncKind::NotFullyIdle);
                    let _ = persist_state(conv_dir, &mut st);
                }
                push_log(&mut logs, &st, "allow", "not_fully_idle", Value::Null);
            } else {
                let st = load_state(conv_dir).ok().flatten().unwrap_or_default();
                push_log(&mut logs, &st, "allow", "not_fully_idle", Value::Null);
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
        EarlyReturn,
        Proceed {
            fb: Boundary,
            fb_branch_epoch: u64,
            fb_human_turn_seq: u64,
            should_spawn_bg: bool,
            need_wait: bool,
            early_zero_wait_reason: Option<&'static str>,
            already_done: bool,
        },
    }

    let phase1 = {
        let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
        let mut state =
            load_or_init_state(input, conv_dir, ws_root, transcript_path, &mut enter_logs)?;

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            push_log(
                &mut enter_logs,
                &state,
                "allow",
                "skip_subagent",
                Value::Null,
            );
            StopPhase1::EarlyReturn
        } else if !state.effective_enabled(cfg) {
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut enter_logs, &state, &report);
            let _ = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::Stop {
                    termination_reason: &input.termination_reason,
                    execution_num: input.execution_num,
                },
            )?;
            persist_state(conv_dir, &mut state)?;
            outbox.drop_files(&report.invalidated_pending);
            push_log(
                &mut enter_logs,
                &state,
                "allow",
                "skip_disabled",
                Value::Null,
            );
            StopPhase1::EarlyReturn
        } else {
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut enter_logs, &state, &report);
            let _ = reconcile_active_attempt(
                conv_dir,
                &mut state,
                &outbox,
                &report,
                ReconcileContext::Stop {
                    termination_reason: &input.termination_reason,
                    execution_num: input.execution_num,
                },
            )?;

            let invalidated_ids: BTreeSet<String> = report
                .invalidated_pending
                .iter()
                .map(|n| n.note.id.clone())
                .collect();

            let fb = Boundary {
                generation: state.generation,
                transcript_size: state.transcript_size,
            };

            if input.termination_reason != "NO_TOOL_CALL" {
                if input.termination_reason == "USER_CANCELED" {
                    state.auto_resume_suppressed = true;
                }
                state.final_boundary = None;
                state.turn_settled = true;
                // Exclude rewind-invalidated pending notes so they are NEVER resurrected into cards/!
                let live_pending: Vec<_> = outbox
                    .list_pending(fb.generation)
                    .into_iter()
                    .filter(|p| !invalidated_ids.contains(&p.note.id))
                    .collect();
                for p in &live_pending {
                    state.record_receipt(p.note.id.clone(), "carded", state.branch_max_step, None);
                }
                persist_state(conv_dir, &mut state)?;
                outbox.drop_files(&report.invalidated_pending);
                outbox.move_to_cards(&live_pending);
                outbox.prune_cards(50);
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
                StopPhase1::EarlyReturn
            } else {
                let qualifies_for_wait = match cfg.stop_wait_on {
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
                let early_reason = if skip_plan_mode {
                    Some("plan_mode_zero_wait")
                } else if !qualifies_for_wait {
                    match cfg.stop_wait_on {
                        StopWaitOn::Tools => Some("pure_chat_zero_wait"),
                        StopWaitOn::Mutations => Some("mutations_only_zero_wait"),
                        StopWaitOn::All => None,
                    }
                } else if let Some(r) = continue_blocked_reason {
                    Some(r)
                } else if cfg.stop_wait == StopWait::Off {
                    Some("stop_wait_off")
                } else if !state.health.can_run(now_ms()) {
                    Some("health_unavailable")
                } else {
                    None
                };

                let already_done = state.is_final_review_done(fb);
                let should_spawn = !skip_plan_mode
                    && (qualifies_for_wait || cfg.review_pure_chat)
                    && state.health.can_run(now_ms())
                    && !already_done;
                let need_wait = wait_budget.is_some()
                    && !skip_plan_mode
                    && continue_blocked_reason.is_none()
                    && qualifies_for_wait
                    && state.health.can_run(now_ms())
                    && !already_done;

                // Record confirmed idle signal when host explicitly reports `fully_idle == Some(true)`.
                // Preserve unknown semantics when `fully_idle` is `None`.
                if input.fully_idle == Some(true) {
                    state.record_host_async_signal(HostAsyncKind::IdleConfirmed);
                }

                // Only arm final_boundary when a final review is actually desired; otherwise clear it
                // so a pure-chat/zero-wait turn never leaks a stale final_boundary into the next turn!
                if should_spawn || already_done {
                    state.final_boundary = Some(fb);
                } else {
                    state.final_boundary = None;
                }

                persist_state(conv_dir, &mut state)?;
                outbox.drop_files(&report.invalidated_pending);

                push_log(
                    &mut enter_logs,
                    &state,
                    "enter",
                    "stop_enter",
                    json!({
                        "substantive_tools": state.turn_substantive_tools,
                        "has_mutations": state.turn_has_mutations,
                        "need_wait": need_wait,
                        "should_spawn_bg": should_spawn,
                        "wait_budget_ms": wait_budget.map(|d| d.as_millis() as u64).unwrap_or(0)
                    }),
                );

                StopPhase1::Proceed {
                    fb,
                    fb_branch_epoch: state.branch_epoch,
                    fb_human_turn_seq: state.human_turn_seq,
                    should_spawn_bg: should_spawn,
                    need_wait,
                    early_zero_wait_reason: early_reason,
                    already_done,
                }
            }
        }
    };

    // Flush Phase 1 logs outside state.lock
    flush_hook_logs(conv_dir, "Stop", t0, enter_logs);

    let StopPhase1::Proceed {
        fb,
        fb_branch_epoch,
        fb_human_turn_seq,
        should_spawn_bg,
        mut need_wait,
        early_zero_wait_reason,
        already_done,
    } = phase1
    else {
        return Ok("{}".to_string());
    };

    if should_spawn_bg && !already_done && !is_reviewer_running(conv_dir) {
        let mut spawn_logs = Vec::new();
        let st_snap = load_state(conv_dir).ok().flatten().unwrap_or_default();
        match spawn_detached_reviewer(data_dir, &input.conversation_id) {
            Ok(child_pid) => push_log(
                &mut spawn_logs,
                &st_snap,
                "spawn",
                "spawned_reviewer",
                json!({ "child_pid": child_pid }),
            ),
            Err(e) => {
                push_log(
                    &mut spawn_logs,
                    &st_snap,
                    "error",
                    "spawn_failed",
                    json!({ "error": e }),
                );
                need_wait = false;
            }
        }
        flush_hook_logs(conv_dir, "Stop", t0, spawn_logs);
    }

    let wait_start = Instant::now();
    if need_wait && let Some(dl) = deadline {
        while Instant::now() < dl {
            thread::sleep(Duration::from_millis(80));
            if let Ok(Some(snap)) = load_state(conv_dir)
                && (snap.is_final_review_done(fb)
                    || !snap.health.can_run(now_ms())
                    || !snap.effective_enabled(cfg)
                    || snap.generation != fb.generation)
            {
                break;
            }
        }
    }
    let waited_ms = if need_wait {
        wait_start.elapsed().as_millis() as u64
    } else {
        0
    };

    let mut exit_logs = Vec::new();
    let output = {
        let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
        let mut state = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared during Stop wait".to_string())?;

        // Respect concurrent `ctl off` or generation change that occurred during the Stop wait!
        if !state.effective_enabled(cfg) {
            push_log(
                &mut exit_logs,
                &state,
                "allow",
                "skip_disabled",
                json!({ "waited_ms": waited_ms }),
            );
            "{}".to_string()
        } else if state.generation != fb.generation
            || state.branch_epoch != fb_branch_epoch
            || state.human_turn_seq != fb_human_turn_seq
        {
            push_log(
                &mut exit_logs,
                &state,
                "allow",
                "state_changed_during_wait",
                json!({
                    "waited_ms": waited_ms,
                    "expected_gen": fb.generation,
                    "current_gen": state.generation,
                    "expected_epoch": fb_branch_epoch,
                    "current_epoch": state.branch_epoch,
                    "expected_turn": fb_human_turn_seq,
                    "current_turn": state.human_turn_seq
                }),
            );
            "{}".to_string()
        } else {
            let done = state.is_final_review_done(fb);
            let locked_ids = state.locked_inflight_ids();
            let pend: Vec<_> = outbox
                .list_pending(fb.generation)
                .into_iter()
                .filter(|n| !locked_ids.contains(&n.note.id))
                .collect();

            let immune = state.is_immune(cfg.immune_turns);
            // Strictly scope zero-wait ready-concern continuation to `stop_wait=off` + `wip_concern=steer`
            // on normal qualifying tool turns (never pure-chat, plan-mode, health-unavailable, or wait timeout).
            let allow_ready_concern_continue = cfg.stop_wait == StopWait::Off
                && cfg.wip_concern == WipConcern::Steer
                && !immune
                && early_zero_wait_reason == Some("stop_wait_off");

            let (sel, hold_for_cards, has_trigger) = select_stop_continue_candidates(
                pend,
                cfg,
                done,
                immune,
                allow_ready_concern_continue,
            );

            let can_continue = has_trigger
                && !sel.is_empty()
                && !state.in_plan_mode
                && !state.auto_resume_suppressed
                && state.continuations_this_turn < cfg.max_continuations;

            if can_continue {
                let prev_gen = state.generation;
                let new_gen = prev_gen.saturating_add(1);
                let sent_ids: Vec<String> = sel.iter().map(|s| s.note.id.clone()).collect();
                let carded_count = hold_for_cards.len();
                let immune_eligible = sel.iter().any(|n| n.note.severity >= Severity::Concern);
                let inv_now = state.invocation_count;

                state.continuations_this_turn = state.continuations_this_turn.saturating_add(1);
                state.continuation_pending = true;
                state.turn_settled = false;
                state.generation = new_gen;
                for c in &hold_for_cards {
                    state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
                }

                // Write generation barrier explicitly (never swallow failure!) and stage via DeliveryAttempt
                match write_generation_file(conv_dir, new_gen).and_then(|()| {
                    stage_delivery_attempt(
                        conv_dir,
                        &mut state,
                        &outbox,
                        &sel,
                        &[],
                        AttemptOrigin::StopContinue,
                        input.execution_num,
                        input.invocation_num,
                        immune_eligible,
                        inv_now,
                    )
                }) {
                    Ok(attempt_id) => {
                        outbox.move_to_cards(&hold_for_cards);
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

                        let reason = delivery::render_for_model_with_origin(
                            &sel,
                            true,
                            state.branch_max_step,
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
                                "final_done": done,
                                "continuations_this_turn": state.continuations_this_turn,
                                "sent_ids": sent_ids,
                                "carded_count": carded_count
                            }),
                        );
                        json!({ "decision": "continue", "reason": reason }).to_string()
                    }
                    Err(e) => {
                        state.continuations_this_turn =
                            state.continuations_this_turn.saturating_sub(1);
                        state.continuation_pending = false;
                        state.generation = prev_gen;
                        state.turn_settled = true;
                        let _ = persist_state(conv_dir, &mut state);
                        push_log(
                            &mut exit_logs,
                            &state,
                            "allow",
                            "stop_continue_stage_failed",
                            json!({ "error": e }),
                        );
                        "{}".to_string()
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
                // Invariant 5: only mutate outbox if persist_state succeeded!
                let persisted = persist_state(conv_dir, &mut state).is_ok();
                if persisted {
                    outbox.move_to_cards(&all_to_card);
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
                } else if let Some(r) = early_zero_wait_reason {
                    r
                } else if has_trigger && state.in_plan_mode {
                    "suppressed_plan_mode"
                } else if has_trigger && state.auto_resume_suppressed {
                    "suppressed_user_canceled"
                } else if has_trigger && state.continuations_this_turn >= cfg.max_continuations {
                    "max_continuations_reached"
                } else if !state.health.can_run(now_ms()) {
                    "health_unavailable"
                } else if !done && need_wait {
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
                        "final_done": done,
                        "downgraded_concerns": downgraded_concerns,
                        "carded_total": all_to_card.len()
                    }),
                );
                "{}".to_string()
            }
        }
    };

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
}
