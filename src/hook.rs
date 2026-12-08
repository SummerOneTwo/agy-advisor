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
use crate::obs::{self, HookEvent};
use crate::outbox::{Outbox, split_by_budget};
use crate::render::{deserialize_null_default, is_control_command};
use crate::state::{
    Boundary, State, StateLockGuard, conversation_dir, is_reviewer_running, load_state, now_ms,
    persist_state, sha256_hex, write_generation_file,
};
use crate::transcript;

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

fn resolve_workspace_root(input: &HookInput) -> PathBuf {
    let cwd = Path::new(&input.cwd);
    if !input.cwd.is_empty() {
        for ws in &input.workspace_paths {
            let p = Path::new(ws);
            if cwd.starts_with(p) {
                return p.to_path_buf();
            }
        }
    }
    if let Some(first) = input.workspace_paths.first()
        && !first.is_empty()
    {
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

/// Flush buffered `hook.jsonl` entries strictly AFTER `state.lock` has been released (DESIGN.md §5.1 #8).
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

    // 1. `/advisor` command self-immunity short-circuit across all 3 hooks (DESIGN.md §5.1 #3)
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
            let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
            push_rewind_logs(&mut logs, &state, &report);

            // CRITICAL: exclude rewind-invalidated IDs before selecting notes!
            let invalidated_ids: BTreeSet<String> = report
                .invalidated_pending
                .iter()
                .map(|n| n.note.id.clone())
                .collect();

            let was_continuation = std::mem::replace(&mut state.continuation_pending, false);
            if was_continuation {
                state.turn_settled = false;
            }

            let is_fresh_exec_loop = input.invocation_num == 0 && !was_continuation;
            if is_fresh_exec_loop {
                state.loop_seq = state.loop_seq.saturating_add(1);
                let trimmed_input = input.last_user_input.trim();
                if !state.pending_card_flush && !trimmed_input.is_empty() {
                    let in_hash = sha256_hex(trimmed_input.as_bytes());
                    if in_hash != state.last_user_input_sha256 {
                        state.human_turn_seq = state.human_turn_seq.saturating_add(1);
                        state.continuations_this_turn = 0;
                        state.auto_resume_suppressed = false;
                        state.turn_settled = false;
                        state.turn_substantive_tools = 0;
                        state.turn_has_mutations = false;
                        state.reviews_this_turn = 0;
                        state.final_boundary = None;
                        state.pending_card_flush = true;
                        state.last_user_input_sha256 = in_hash.clone();
                        state.pre_counted_user_hash = Some(in_hash);
                    }
                }
            }

            let flush_cards_now =
                is_fresh_exec_loop && std::mem::replace(&mut state.pending_card_flush, false);
            let enabled = state.effective_enabled(cfg);

            if !enabled {
                if flush_cards_now {
                    let cards = outbox.list_cards();
                    if !cards.is_empty() {
                        let (selected, _overflow) =
                            split_by_budget(cards, cfg.max_notes_per_update);
                        let ids: Vec<String> = selected.iter().map(|s| s.note.id.clone()).collect();
                        for s in &selected {
                            state.record_receipt(
                                s.note.id.clone(),
                                "delivered",
                                state.branch_max_step,
                                None,
                            );
                        }
                        persist_state(conv_dir, &mut state)?;
                        outbox.drop_files(&report.invalidated_pending);
                        outbox.commit_delivered(&selected);
                        let model_msg =
                            delivery::render_for_model(&selected, true, state.branch_max_step);
                        let user_md = delivery::render_for_user(&selected, state.branch_max_step);
                        push_log(
                            &mut logs,
                            &state,
                            "deliver",
                            "delivered",
                            json!({ "ids": ids, "channel": "dual", "disabled_flush": true }),
                        );
                        json!({
                            "injectSteps": [{
                                "systemMessage": {
                                    "systemMessage": model_msg,
                                    "metadata": { "user_markdown": user_md }
                                }
                            }]
                        })
                        .to_string()
                    } else {
                        persist_state(conv_dir, &mut state)?;
                        outbox.drop_files(&report.invalidated_pending);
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
                let ui_only = state.pending_continue_user_card.take();

                let live_pending: Vec<_> = outbox
                    .list_pending(state.generation)
                    .into_iter()
                    .filter(|s| !invalidated_ids.contains(&s.note.id))
                    .collect();

                let (selected, no_delivery_reason) = if flush_cards_now {
                    let mut combined = outbox.list_cards();
                    for p in live_pending {
                        if p.note.severity == Severity::Blocker {
                            combined.push(p);
                        }
                    }
                    let (sel, _overflow) = split_by_budget(combined, cfg.max_notes_per_update);
                    let reason = if sel.is_empty() {
                        "outbox_empty"
                    } else {
                        "delivered"
                    };
                    (sel, reason)
                } else if state.in_plan_mode {
                    (Vec::new(), "in_plan_mode")
                } else {
                    let immune = state.is_immune(cfg.immune_turns);
                    let has_live_concern = live_pending
                        .iter()
                        .any(|s| s.note.severity == Severity::Concern);
                    let has_any_live = !live_pending.is_empty();
                    let eligible: Vec<_> = live_pending
                        .into_iter()
                        .filter(|s| {
                            s.note.severity == Severity::Blocker
                                || (s.note.severity == Severity::Concern
                                    && cfg.wip_concern == WipConcern::Steer
                                    && !immune)
                        })
                        .collect();
                    let (sel, _ovf) = split_by_budget(eligible, cfg.max_notes_per_update);
                    let reason = if !sel.is_empty() {
                        "delivered"
                    } else if !has_any_live {
                        "outbox_empty"
                    } else if cfg.wip_concern == WipConcern::Steer && immune && has_live_concern {
                        "immune_active"
                    } else {
                        "mid_turn_deferred"
                    };
                    (sel, reason)
                };

                let immune_started = selected
                    .iter()
                    .any(|s| !s.note.is_card && s.note.severity >= Severity::Concern);
                if immune_started {
                    state.immune_start_inv = Some(state.invocation_count);
                }

                let long_guidance = !selected.is_empty()
                    && (state.last_boundary_guidance_loop == 0
                        || state
                            .loop_seq
                            .saturating_sub(state.last_boundary_guidance_loop)
                            >= 50);
                if long_guidance {
                    state.last_boundary_guidance_loop = state.loop_seq;
                }

                let selected_ids: Vec<String> =
                    selected.iter().map(|s| s.note.id.clone()).collect();
                for s in &selected {
                    state.record_receipt(
                        s.note.id.clone(),
                        "delivered",
                        state.branch_max_step,
                        None,
                    );
                }

                // Invariant 5: persist_state MUST succeed before mutating outbox files!
                persist_state(conv_dir, &mut state)?;
                outbox.drop_files(&report.invalidated_pending);
                outbox.commit_delivered(&selected);

                let merged_user_md = delivery::join_non_empty_markdown(
                    ui_only,
                    delivery::render_for_user(&selected, state.branch_max_step),
                );

                if !selected.is_empty() {
                    let model_msg =
                        delivery::render_for_model(&selected, long_guidance, state.branch_max_step);
                    push_log(
                        &mut logs,
                        &state,
                        "deliver",
                        "delivered",
                        json!({
                            "ids": selected_ids,
                            "channel": "dual",
                            "flush_cards_now": flush_cards_now,
                            "immune_started": immune_started
                        }),
                    );
                    json!({
                        "injectSteps": [{
                            "systemMessage": {
                                "systemMessage": model_msg,
                                "metadata": { "user_markdown": merged_user_md }
                            }
                        }]
                    })
                    .to_string()
                } else if !merged_user_md.is_empty() {
                    push_log(
                        &mut logs,
                        &state,
                        "deliver",
                        "delivered",
                        json!({
                            "ids": [],
                            "channel": "ui_only",
                            "flush_cards_now": flush_cards_now
                        }),
                    );
                    json!({
                        "injectSteps": [{
                            "systemMessage": {
                                "systemMessage": "",
                                "metadata": { "user_markdown": merged_user_md }
                            }
                        }]
                    })
                    .to_string()
                } else {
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
    if input.fully_idle == Some(false) {
        if conv_dir.exists() {
            let st = load_state(conv_dir).ok().flatten().unwrap_or_default();
            let mut logs = Vec::new();
            push_log(&mut logs, &st, "allow", "not_fully_idle", Value::Null);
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
            persist_state(conv_dir, &mut state)?;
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
        } else if state.generation != fb.generation {
            push_log(
                &mut exit_logs,
                &state,
                "allow",
                "generation_changed_during_wait",
                json!({
                    "waited_ms": waited_ms,
                    "expected_gen": fb.generation,
                    "current_gen": state.generation
                }),
            );
            "{}".to_string()
        } else {
            let done = state.is_final_review_done(fb);
            let pend = outbox.list_pending(fb.generation);

            let immune = state.is_immune(cfg.immune_turns);
            let (sendable, hold_for_cards): (Vec<_>, Vec<_>) = pend
                .into_iter()
                .partition(|n| n.note.severity == Severity::Blocker || (done && !immune));

            let has_trigger = sendable
                .iter()
                .any(|n| n.note.severity >= cfg.continue_severity);

            let can_continue = has_trigger
                && !state.in_plan_mode
                && !state.auto_resume_suppressed
                && state.continuations_this_turn < cfg.max_continuations;

            if can_continue {
                let (sel, overflow) = split_by_budget(sendable, cfg.max_notes_per_update);
                state.continuations_this_turn = state.continuations_this_turn.saturating_add(1);
                state.continuation_pending = true;
                state.turn_settled = false;
                state.generation = state.generation.saturating_add(1);
                let new_gen = state.generation;
                if sel.iter().any(|n| n.note.severity >= Severity::Concern) {
                    state.immune_start_inv = Some(state.invocation_count);
                }
                state.pending_continue_user_card =
                    Some(delivery::render_for_user(&sel, state.branch_max_step));

                let sent_ids: Vec<String> = sel.iter().map(|s| s.note.id.clone()).collect();
                let carded_count = hold_for_cards.len() + overflow.len();
                for s in &sel {
                    state.record_receipt(
                        s.note.id.clone(),
                        "delivered_continue",
                        state.branch_max_step,
                        None,
                    );
                }
                for c in hold_for_cards.iter().chain(overflow.iter()) {
                    state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
                }

                // Invariant 5: persist_state first, then write generation barrier & move outbox files!
                if let Err(e) = persist_state(conv_dir, &mut state) {
                    push_log(
                        &mut exit_logs,
                        &state,
                        "allow",
                        "persist_state_failed",
                        json!({ "error": e }),
                    );
                    "{}".to_string()
                } else {
                    let _ = write_generation_file(conv_dir, new_gen);
                    outbox.commit_delivered(&sel);
                    outbox.move_to_cards(&hold_for_cards);
                    outbox.move_to_cards(&overflow);
                    outbox.prune_cards(50);

                    let reason = delivery::render_for_model(&sel, true, state.branch_max_step);
                    push_log(
                        &mut exit_logs,
                        &state,
                        "continue",
                        "continued_on_notes",
                        json!({
                            "waited_ms": waited_ms,
                            "final_done": done,
                            "continuations_this_turn": state.continuations_this_turn,
                            "sent_ids": sent_ids,
                            "carded_count": carded_count
                        }),
                    );
                    json!({ "decision": "continue", "reason": reason }).to_string()
                }
            } else {
                let downgraded_concerns = hold_for_cards
                    .iter()
                    .filter(|n| n.note.severity == Severity::Concern)
                    .count();
                let mut all_to_card = sendable;
                all_to_card.extend(hold_for_cards);
                state.turn_settled = true;
                for c in &all_to_card {
                    state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
                }
                // Invariant 5: only mutate outbox if persist_state succeeded!
                let persisted = persist_state(conv_dir, &mut state).is_ok();
                if persisted {
                    outbox.move_to_cards(&all_to_card);
                    outbox.prune_cards(50);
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
