use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::HookStage;
use crate::config::{Config, ReviewMode, Severity, StopWait, StopWaitOn, resolve_data_dir};
use crate::delivery;
use crate::obs::{self, HookEvent};
use crate::outbox::{Outbox, split_by_budget};
use crate::render::is_control_command;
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
    pub conversation_id: String,
    pub workspace_paths: Vec<String>,
    pub transcript_path: String,
    pub artifact_directory_path: String,
    pub model_name: String,
    pub last_user_input: String,
    pub hook_event_name: String,
    pub cwd: String,
    pub invocation_num: u64,
    pub initial_num_steps: u64,
    pub execution_num: u64,
    pub termination_reason: String,
    pub error: String,
    pub fully_idle: Option<bool>,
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

fn log_hook_event(
    conv_dir: &Path,
    hook: &str,
    state: &State,
    t0: Instant,
    action: &str,
    reason: &str,
    detail: Value,
) {
    obs::log_hook(
        conv_dir,
        &HookEvent {
            ts_ms: now_ms(),
            pid: std::process::id(),
            hook: hook.to_string(),
            inv: state.invocation_count,
            turn: state.human_turn_seq,
            generation: state.generation,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            action: action.to_string(),
            reason: reason.to_string(),
            detail,
        },
    );
}

fn log_rewinds(conv_dir: &Path, hook: &str, state: &State, t0: Instant, report: &transcript::SyncReport) {
    for rw in &report.rewinds {
        log_hook_event(
            conv_dir,
            hook,
            state,
            t0,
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
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        cmd.creation_flags(
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        );
        if let Ok(child) = cmd.spawn() {
            return Ok(child.id());
        }
        // Retry without breakaway flag if Job denies breakaway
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
        return Ok(child.id());
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn detached reviewer: {e}"))?;
    Ok(child.id())
}

pub fn run_hook(stage: HookStage) -> Result<(), String> {
    let t0 = Instant::now();
    let data_dir = resolve_data_dir(None);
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
                &format!("{stage_name} invalid stdin JSON ({} bytes): {e}", raw_stdin.len()),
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
            log_hook_event(
                &conv_dir,
                stage_name,
                &st,
                t0,
                "skip",
                "skip_control_turn",
                Value::Null,
            );
        }
        return Ok("{}".to_string());
    }

    match stage {
        HookStage::PreInvocation => {
            handle_pre_invocation(input, data_dir, &conv_dir, &ws_root, &transcript_path, cfg, t0)
        }
        HookStage::PostInvocation => {
            handle_post_invocation(input, data_dir, &conv_dir, &ws_root, &transcript_path, cfg, t0)
        }
        HookStage::Stop => {
            handle_stop(input, data_dir, &conv_dir, &ws_root, &transcript_path, cfg, t0)
        }
    }
}

/// Load existing `State` or seed a new conversation from the tail of `transcript.jsonl` (DESIGN.md §5.1 #5–6).
fn load_or_init_state(
    input: &HookInput,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    stage_name: &str,
    t0: Instant,
) -> Result<(State, bool), String> {
    let mut seeded = false;
    let mut st = match load_state(conv_dir)? {
        Some(existing) => existing,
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

    // Subagent classification: prefer explicit stdin field if present, else verified step-0 signature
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
        log_hook_event(
            conv_dir,
            stage_name,
            &st,
            t0,
            "init",
            "seed_tail",
            json!({
                "byte_offset": st.meta.byte_offset,
                "branch_max_step": st.branch_max_step,
                "is_subagent": st.is_subagent
            }),
        );
    }

    Ok((st, seeded))
}

fn handle_pre_invocation(
    input: &HookInput,
    _data_dir: &Path,
    conv_dir: &Path,
    ws_root: &Path,
    transcript_path: &Path,
    cfg: &Config,
    t0: Instant,
) -> Result<String, String> {
    let outbox = Outbox::new(conv_dir);
    let _slock = StateLockGuard::acquire(conv_dir, PRE_INV_LOCK_TIMEOUT)?;
    let (mut state, _) =
        load_or_init_state(input, conv_dir, ws_root, transcript_path, "PreInvocation", t0)?;

    if state.is_subagent == Some(true) && !cfg.subagents {
        persist_state(conv_dir, &mut state)?;
        log_hook_event(conv_dir, "PreInvocation", &state, t0, "skip", "skip_subagent", Value::Null);
        return Ok("{}".to_string());
    }

    let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
    log_rewinds(conv_dir, "PreInvocation", &state, t0, &report);

    let was_continuation = std::mem::replace(&mut state.continuation_pending, false);
    if was_continuation {
        state.turn_settled = false;
    }

    let is_fresh_exec_loop = input.invocation_num == 0 && !was_continuation;
    if is_fresh_exec_loop {
        state.loop_seq = state.loop_seq.saturating_add(1);
        // Fallback when USER_INPUT line hasn't hit disk yet at PreInvocation(0)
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
                state.pending_card_flush = true;
                state.last_user_input_sha256 = in_hash.clone();
                state.pre_counted_user_hash = Some(in_hash);
            }
        }
    }

    let flush_cards_now =
        is_fresh_exec_loop && std::mem::replace(&mut state.pending_card_flush, false);
    let enabled = state.effective_enabled(cfg);

    // When disabled: only flush leftover cards once at a fresh human turn, else no-op
    if !enabled {
        if flush_cards_now {
            let cards = outbox.list_cards();
            if !cards.is_empty() {
                let (selected, _overflow) = split_by_budget(cards, cfg.max_notes_per_update);
                let ids: Vec<String> = selected.iter().map(|s| s.note.id.clone()).collect();
                for s in &selected {
                    state.record_receipt(s.note.id.clone(), "delivered", state.branch_max_step, None);
                }
                persist_state(conv_dir, &mut state)?;
                outbox.drop_files(&report.invalidated_pending);
                outbox.commit_delivered(&selected);
                let model_msg = delivery::render_for_model(&selected, true, state.branch_max_step);
                let user_md = delivery::render_for_user(&selected, state.branch_max_step);
                log_hook_event(
                    conv_dir,
                    "PreInvocation",
                    &state,
                    t0,
                    "deliver",
                    "delivered",
                    json!({ "ids": ids, "channel": "dual", "disabled_flush": true }),
                );
                return Ok(json!({
                    "injectSteps": [{
                        "systemMessage": {
                            "systemMessage": model_msg,
                            "metadata": { "user_markdown": user_md }
                        }
                    }]
                })
                .to_string());
            }
        }
        persist_state(conv_dir, &mut state)?;
        outbox.drop_files(&report.invalidated_pending);
        log_hook_event(conv_dir, "PreInvocation", &state, t0, "skip", "skip_disabled", Value::Null);
        return Ok("{}".to_string());
    }

    state.invocation_count = state.invocation_count.saturating_add(1);
    let ui_only = state.pending_continue_user_card.take();

    let (selected, no_delivery_reason) = if flush_cards_now {
        let (sel, _overflow) =
            outbox.select_cards_and_blockers(state.generation, cfg.max_notes_per_update);
        let reason = if sel.is_empty() { "outbox_empty" } else { "delivered" };
        (sel, reason)
    } else if state.in_plan_mode {
        (Vec::new(), "in_plan_mode")
    } else {
        let sel = outbox.select_mid_turn(state.generation, &state, cfg);
        let reason = if !sel.is_empty() {
            "delivered"
        } else if outbox.list_pending(state.generation).is_empty() {
            "outbox_empty"
        } else if state.is_immune(cfg.immune_turns) {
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

    let selected_ids: Vec<String> = selected.iter().map(|s| s.note.id.clone()).collect();
    for s in &selected {
        state.record_receipt(s.note.id.clone(), "delivered", state.branch_max_step, None);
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
        let model_msg = delivery::render_for_model(&selected, long_guidance, state.branch_max_step);
        log_hook_event(
            conv_dir,
            "PreInvocation",
            &state,
            t0,
            "deliver",
            "delivered",
            json!({
                "ids": selected_ids,
                "channel": "dual",
                "flush_cards_now": flush_cards_now,
                "immune_started": immune_started
            }),
        );
        Ok(json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": model_msg,
                    "metadata": { "user_markdown": merged_user_md }
                }
            }]
        })
        .to_string())
    } else if !merged_user_md.is_empty() {
        log_hook_event(
            conv_dir,
            "PreInvocation",
            &state,
            t0,
            "deliver",
            "delivered",
            json!({
                "ids": [],
                "channel": "ui_only",
                "flush_cards_now": flush_cards_now
            }),
        );
        Ok(json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": "",
                    "metadata": { "user_markdown": merged_user_md }
                }
            }]
        })
        .to_string())
    } else {
        log_hook_event(
            conv_dir,
            "PreInvocation",
            &state,
            t0,
            "no_delivery",
            no_delivery_reason,
            json!({
                "flush_cards_now": flush_cards_now,
                "immune_left": state.immune_invocations_left(cfg.immune_turns)
            }),
        );
        Ok("{}".to_string())
    }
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
    let (state_snap, want_spawn, skip_reason, unreviewed_bytes) = {
        let _slock = StateLockGuard::acquire(conv_dir, POST_INV_LOCK_TIMEOUT)?;
        let (mut state, _) =
            load_or_init_state(input, conv_dir, ws_root, transcript_path, "PostInvocation", t0)?;

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            log_hook_event(conv_dir, "PostInvocation", &state, t0, "skip", "skip_subagent", Value::Null);
            return Ok("{}".to_string());
        }

        let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
        log_rewinds(conv_dir, "PostInvocation", &state, t0, &report);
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
    };

    // Strict lock ordering: probe `reviewer.lock` and spawn OUTSIDE `state.lock`!
    if want_spawn {
        if is_reviewer_running(conv_dir) {
            log_hook_event(
                conv_dir,
                "PostInvocation",
                &state_snap,
                t0,
                "no_spawn",
                "reviewer_already_running",
                json!({ "unreviewed_bytes": unreviewed_bytes }),
            );
        } else {
            match spawn_detached_reviewer(data_dir, &input.conversation_id) {
                Ok(child_pid) => log_hook_event(
                    conv_dir,
                    "PostInvocation",
                    &state_snap,
                    t0,
                    "spawn",
                    "spawned_reviewer",
                    json!({ "child_pid": child_pid, "unreviewed_bytes": unreviewed_bytes }),
                ),
                Err(e) => log_hook_event(
                    conv_dir,
                    "PostInvocation",
                    &state_snap,
                    t0,
                    "error",
                    "spawn_failed",
                    json!({ "error": e }),
                ),
            }
        }
    } else {
        log_hook_event(
            conv_dir,
            "PostInvocation",
            &state_snap,
            t0,
            "no_spawn",
            skip_reason,
            json!({ "unreviewed_bytes": unreviewed_bytes }),
        );
    }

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
            log_hook_event(conv_dir, "Stop", &st, t0, "allow", "not_fully_idle", Value::Null);
        }
        return Ok("{}".to_string());
    }

    let outbox = Outbox::new(conv_dir);
    let wait_budget = cfg.effective_stop_wait_budget();
    let deadline = wait_budget.map(|d| Instant::now() + d);

    let (fb, should_spawn_bg, need_wait, early_zero_wait_reason, already_done) = {
        let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
        let (mut state, _) =
            load_or_init_state(input, conv_dir, ws_root, transcript_path, "Stop", t0)?;

        if state.is_subagent == Some(true) && !cfg.subagents {
            persist_state(conv_dir, &mut state)?;
            log_hook_event(conv_dir, "Stop", &state, t0, "allow", "skip_subagent", Value::Null);
            return Ok("{}".to_string());
        }

        if !state.effective_enabled(cfg) {
            persist_state(conv_dir, &mut state)?;
            log_hook_event(conv_dir, "Stop", &state, t0, "allow", "skip_disabled", Value::Null);
            return Ok("{}".to_string());
        }

        let report = transcript::sync_transcript(&mut state, &outbox, transcript_path)?;
        log_rewinds(conv_dir, "Stop", &state, t0, &report);

        let fb = Boundary {
            generation: state.generation,
            transcript_size: state.transcript_size,
        };
        state.final_boundary = Some(fb);

        if input.termination_reason != "NO_TOOL_CALL" {
            if input.termination_reason == "USER_CANCELED" {
                state.auto_resume_suppressed = true;
            }
            state.turn_settled = true;
            let pending = outbox.list_pending(fb.generation);
            for p in &pending {
                state.record_receipt(p.note.id.clone(), "carded", state.branch_max_step, None);
            }
            persist_state(conv_dir, &mut state)?;
            outbox.drop_files(&report.invalidated_pending);
            outbox.move_to_cards(&pending);
            log_hook_event(
                conv_dir,
                "Stop",
                &state,
                t0,
                "allow",
                "non_normal_termination",
                json!({ "termination_reason": input.termination_reason, "carded": pending.len() }),
            );
            return Ok("{}".to_string());
        }

        let qualifies_for_wait = match cfg.stop_wait_on {
            StopWaitOn::Tools => state.turn_substantive_tools > 0,
            StopWaitOn::Mutations => state.turn_has_mutations,
            StopWaitOn::All => true,
        };
        let early_reason = if !qualifies_for_wait {
            match cfg.stop_wait_on {
                StopWaitOn::Tools => Some("pure_chat_zero_wait"),
                StopWaitOn::Mutations => Some("mutations_only_zero_wait"),
                StopWaitOn::All => None,
            }
        } else if cfg.stop_wait == StopWait::Off {
            Some("stop_wait_off")
        } else if !state.health.can_run(now_ms()) {
            Some("health_unavailable")
        } else {
            None
        };

        let already_done = state.is_final_review_done(fb);
        let should_spawn = (qualifies_for_wait || cfg.review_pure_chat)
            && state.health.can_run(now_ms())
            && !already_done;
        let need_wait =
            wait_budget.is_some() && qualifies_for_wait && state.health.can_run(now_ms()) && !already_done;

        persist_state(conv_dir, &mut state)?;
        outbox.drop_files(&report.invalidated_pending);

        log_hook_event(
            conv_dir,
            "Stop",
            &state,
            t0,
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

        (fb, should_spawn, need_wait, early_reason, already_done)
    };

    // Spawn background reviewer outside state.lock if needed
    if should_spawn_bg && !already_done && !is_reviewer_running(conv_dir) {
        let _ = spawn_detached_reviewer(data_dir, &input.conversation_id);
    }

    // Wait up to bounded budget for final review completion
    let wait_start = Instant::now();
    if need_wait
        && let Some(dl) = deadline
    {
        while Instant::now() < dl {
            thread::sleep(Duration::from_millis(80));
            if let Ok(Some(snap)) = load_state(conv_dir)
                && (snap.is_final_review_done(fb) || !snap.health.can_run(now_ms()))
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

    // Final Stop decision under state.lock
    let _slock = StateLockGuard::acquire(conv_dir, STOP_LOCK_TIMEOUT)?;
    let mut state = load_state(conv_dir)?
        .ok_or_else(|| "state.json disappeared during Stop wait".to_string())?;
    let done = state.is_final_review_done(fb);
    let pend = outbox.list_pending(fb.generation);

    // Strict partition (DESIGN.md §5.5 & §9): when final review did NOT finish (!done),
    // unverified concerns/nits are NEVER allowed to ride along with a blocker or trigger continue!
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
        state.pending_continue_user_card = Some(delivery::render_for_user(&sel, state.branch_max_step));

        let sent_ids: Vec<String> = sel.iter().map(|s| s.note.id.clone()).collect();
        let carded_count = hold_for_cards.len() + overflow.len();
        for s in &sel {
            state.record_receipt(s.note.id.clone(), "delivered_continue", state.branch_max_step, None);
        }
        for c in hold_for_cards.iter().chain(overflow.iter()) {
            state.record_receipt(c.note.id.clone(), "carded", state.branch_max_step, None);
        }

        // Invariant 5: persist_state first, then write generation barrier & move outbox files!
        if persist_state(conv_dir, &mut state).is_err() {
            return Ok("{}".to_string());
        }
        let _ = write_generation_file(conv_dir, new_gen);
        outbox.commit_delivered(&sel);
        outbox.move_to_cards(&hold_for_cards);
        outbox.move_to_cards(&overflow);

        let reason = delivery::render_for_model(&sel, true, state.branch_max_step);
        log_hook_event(
            conv_dir,
            "Stop",
            &state,
            t0,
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
        Ok(json!({ "decision": "continue", "reason": reason }).to_string())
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
        let _ = persist_state(conv_dir, &mut state);
        outbox.move_to_cards(&all_to_card);

        let exit_reason = if let Some(r) = early_zero_wait_reason {
            r
        } else if !done && need_wait {
            "wait_timeout_allow"
        } else if has_trigger && state.in_plan_mode {
            "suppressed_plan_mode"
        } else if has_trigger && state.auto_resume_suppressed {
            "suppressed_user_canceled"
        } else if has_trigger && state.continuations_this_turn >= cfg.max_continuations {
            "max_continuations_reached"
        } else if !has_trigger && immune && downgraded_concerns > 0 {
            "immune_suppressed_concerns"
        } else {
            "final_review_clean"
        };

        log_hook_event(
            conv_dir,
            "Stop",
            &state,
            t0,
            "allow",
            exit_reason,
            json!({
                "waited_ms": waited_ms,
                "final_done": done,
                "downgraded_concerns": downgraded_concerns,
                "carded_total": all_to_card.len()
            }),
        );
        Ok("{}".to_string())
    }
}
