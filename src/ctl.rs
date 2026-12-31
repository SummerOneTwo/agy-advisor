use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use globset::GlobSet;
use serde_json::Value;

use crate::backend::{HostEnv, create_backend};
use crate::config::{
    Config, Severity, create_private_file, ensure_private_dir, open_private_rw, remove_toml_key,
    resolve_data_dir, strip_windows_verbatim_prefix, upsert_toml_value,
};
use crate::doctor::{collect_doctor_report, format_doctor_report};
use crate::guard::AdvisorEmissionGuard;
use crate::hook::{ReconcileContext, reconcile_active_attempt};
use crate::model;
use crate::obs;
use crate::outbox::{Outbox, SelectedNote, is_card_live_readonly};
use crate::render;
use crate::reviewer;
use crate::safety;
use crate::state::{
    HealthStatus, ModelPref, ReviewerLockGuard, State, StateLockGuard, conversation_dir,
    is_reviewer_running, load_state, now_ms, persist_state, safe_kill_proc_group, sanitize_conv_id,
    sync_generation_file_if_stale, write_generation_file,
};
use crate::transcript;
use crate::{ConvTarget, CtlCommand};

const CTL_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const CTL_ON_PRESCAN_MAX_ATTEMPTS: usize = 3;

struct ConvEntry {
    conv_id: String,
    dir: PathBuf,
    state: State,
    mtime_ms: u64,
}

fn list_all_conversations(data_dir: &Path) -> Vec<ConvEntry> {
    let convs_root = data_dir.join("conversations");
    let Ok(canon_root) = fs::canonicalize(&convs_root) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&convs_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if !entry
            .file_type()
            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        {
            continue;
        }
        let dir = entry.path();
        if fs::canonicalize(&dir)
            .ok()
            .and_then(|c| c.parent().map(Path::to_path_buf))
            .as_ref()
            != Some(&canon_root)
        {
            continue;
        }
        let state_path = dir.join("state.json");
        let Ok(Some(st)) = load_state(&dir) else {
            continue;
        };
        let mtime_ms = fs::metadata(&state_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(st.updated_at_ms);
        let conv_id = if !st.conv_id.is_empty() {
            st.conv_id.clone()
        } else {
            dir.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string()
        };
        out.push(ConvEntry {
            conv_id,
            dir,
            state: st,
            mtime_ms,
        });
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.mtime_ms));
    out
}

/// Resolve target conversation `(raw_conv_id, conv_dir)` from `--conv`, `ANTIGRAVITY_CONVERSATION_ID`,
/// or `--latest` (docs/operations.md).
fn resolve_conversation(data_dir: &Path, target: &ConvTarget) -> Result<(String, PathBuf), String> {
    if let Some(ref prefix) = target.conv {
        let p = prefix.trim();
        if p.is_empty() {
            return Err("--conv cannot be empty".to_string());
        }
        let exact_dir = conversation_dir(data_dir, p);
        if exact_dir.join("state.json").exists() {
            return Ok((p.to_string(), exact_dir));
        }
        let all = list_all_conversations(data_dir);
        let matches: Vec<&ConvEntry> = all
            .iter()
            .filter(|c| {
                c.conv_id.starts_with(p)
                    || c.dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.starts_with(p))
            })
            .collect();
        return match matches.len() {
            1 => Ok((matches[0].conv_id.clone(), matches[0].dir.clone())),
            0 => Err(format!(
                "no conversation matching '{p}' under {}",
                data_dir.join("conversations").display()
            )),
            n => Err(format!(
                "ambiguous conversation prefix '{p}' matched {n} conversations; specify more characters"
            )),
        };
    }

    if !target.latest
        && let Ok(env_id) = env::var("ANTIGRAVITY_CONVERSATION_ID")
        && !env_id.trim().is_empty()
    {
        let cid = env_id.trim().to_string();
        let dir = conversation_dir(data_dir, &cid);
        return Ok((cid, dir));
    }

    if target.latest {
        let all = list_all_conversations(data_dir);
        if let Some(first) = all.into_iter().next() {
            return Ok((first.conv_id, first.dir));
        }
        return Err(format!(
            "no conversations found under {}",
            data_dir.join("conversations").display()
        ));
    }

    Err(
        "no conversation target specified: set ANTIGRAVITY_CONVERSATION_ID, pass --conv <id>, or pass --latest"
            .to_string(),
    )
}

fn current_workspace_for_state(st: Option<&State>) -> PathBuf {
    st.filter(|s| !s.workspace_root.is_empty())
        .map(|s| PathBuf::from(&s.workspace_root))
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub fn run_ctl(target: ConvTarget, action: Option<CtlCommand>) -> Result<(), String> {
    let data_dir = resolve_data_dir(target.data_dir.as_deref());
    let cmd = action.unwrap_or(CtlCommand::Status);

    match cmd {
        CtlCommand::List { limit } => cmd_list(&data_dir, limit),
        CtlCommand::Gc { days } => cmd_gc(&data_dir, days),
        CtlCommand::On => cmd_toggle(&data_dir, &target, true),
        CtlCommand::Off => cmd_toggle(&data_dir, &target, false),
        CtlCommand::Ui {
            mode,
            workspace,
            global,
        } => cmd_set_ui(&data_dir, &target, &mode, workspace, global),
        CtlCommand::Status => cmd_status(&data_dir, &target),
        CtlCommand::Logs { limit, run, follow } => cmd_logs(&data_dir, &target, limit, run, follow),
        CtlCommand::Models => cmd_models(&data_dir, &target),
        CtlCommand::Model {
            slug,
            allow_unlisted,
            workspace,
            global,
        } => cmd_set_model(&data_dir, &target, &slug, allow_unlisted, workspace, global),
        CtlCommand::Effort {
            level,
            workspace,
            global,
        } => cmd_set_effort(&data_dir, &target, &level, workspace, global),
        CtlCommand::Backend {
            id,
            workspace,
            global,
        } => cmd_set_backend(&data_dir, &target, &id, workspace, global),
        CtlCommand::Dump { mode, raw, limit } => {
            let show_raw = match mode.as_deref() {
                None => raw,
                Some("raw") => true,
                Some(other) => {
                    return Err(format!(
                        "unknown dump mode '{other}' (expected 'raw' or omit)"
                    ));
                }
            };
            cmd_dump(&data_dir, &target, show_raw, limit)
        }
        CtlCommand::Diag { out } => cmd_diag(&data_dir, &target, out),
        CtlCommand::Ask { focus } => cmd_ask(&data_dir, &target, focus),
        CtlCommand::Reset => cmd_reset(&data_dir, &target),
    }
}

/// Pure read-only collection of live queued notes (`cards/` + current-gen `pending/`) for CLI
/// visibility (`ctl list` / `ctl status`): zero disk writes, deduplicated by `note_id`, excluding
/// locked inflight notes, and ordered Blocker-first (`severity DESC, created_at_ms DESC, seq ASC`).
fn collect_live_queued_readonly(
    ob: &Outbox,
    st: &State,
    card_ttl_turns: u64,
) -> (Vec<SelectedNote>, usize) {
    let locked = st.locked_inflight_ids();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in ob.list_cards() {
        if !locked.contains(&item.note.id)
            && is_card_live_readonly(&item.note, st.human_turn_seq, card_ttl_turns)
            && seen.insert(item.note.id.clone())
        {
            out.push(item);
        }
    }
    for item in ob.list_pending(st.generation) {
        if !locked.contains(&item.note.id) && seen.insert(item.note.id.clone()) {
            out.push(item);
        }
    }
    out.sort_by(|a, b| {
        b.note
            .severity
            .cmp(&a.note.severity)
            .then_with(|| b.note.created_at_ms.cmp(&a.note.created_at_ms))
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });
    let blockers = out
        .iter()
        .filter(|n| n.note.severity == Severity::Blocker)
        .count();
    (out, blockers)
}

fn cmd_list(data_dir: &Path, limit: usize) -> Result<(), String> {
    let all = list_all_conversations(data_dir);
    if all.is_empty() {
        println!(
            "No advisor conversations recorded under {}.",
            data_dir.display()
        );
        return Ok(());
    }
    let loaded_global = Config::load(data_dir, None);

    // Compute read-only live queued cards & Blocker count BEFORE `--limit` truncation and rank
    // Blocker-bearing conversations first (most recent first within each group).
    let mut ranked: Vec<(ConvEntry, usize, usize)> = all
        .into_iter()
        .map(|entry| {
            let ob = Outbox::new(&entry.dir);
            let ws_path = (!entry.state.workspace_root.is_empty())
                .then(|| PathBuf::from(&entry.state.workspace_root));
            let ttl = ws_path
                .as_deref()
                .map(|w| Config::load(data_dir, Some(w)).config.card_ttl_turns)
                .unwrap_or(loaded_global.config.card_ttl_turns);
            let (live, blockers) = collect_live_queued_readonly(&ob, &entry.state, ttl);
            (entry, blockers, live.len())
        })
        .collect();
    ranked.sort_by(|a, b| {
        (b.1 > 0)
            .cmp(&(a.1 > 0))
            .then_with(|| b.0.mtime_ms.cmp(&a.0.mtime_ms))
    });

    println!(
        "{:<38} {:<8} {:<10} {:<7} {:<14} {:<24}",
        "CONVERSATION", "ENABLED", "HEALTH", "REVIEWS", "CARDS", "WORKSPACE"
    );
    for (entry, blockers, total_queued) in ranked.into_iter().take(limit) {
        let en = if entry.state.effective_enabled(&loaded_global.config) {
            "on"
        } else {
            "off"
        };
        let health = match &entry.state.health.status {
            HealthStatus::Healthy => "healthy",
            HealthStatus::Paused { .. } => "paused",
            HealthStatus::Halted { .. } => "halted",
        };
        let cards_col = if blockers > 0 && total_queued > blockers {
            format!("{total_queued} ({blockers} [BLOCKER])")
        } else if blockers > 0 {
            format!("{blockers} [BLOCKER]")
        } else if total_queued > 0 {
            total_queued.to_string()
        } else {
            "-".to_string()
        };
        let ws_short = safety::truncate_utf8(&entry.state.workspace_root, 48);
        println!(
            "{:<38} {:<8} {:<10} {:<7} {:<14} {}",
            safety::truncate_utf8(&entry.conv_id, 38),
            en,
            health,
            entry.state.usage.total_reviews,
            cards_col,
            ws_short
        );
    }
    Ok(())
}

enum EnableAttemptOutcome {
    AlreadyOn,
    Enabled {
        ws: PathBuf,
        has_cleanups: bool,
    },
    Retry {
        tr_path_hint: String,
        two_phase_hint: bool,
        user_hash_hint: String,
        reason: &'static str,
    },
}

/// Enable advisor for `conv_id` while guaranteeing `prescan_tail_seed` NEVER executes under
/// `reviewer.lock` or `state.lock` (MF7):
/// - Pre-scans outside all locks, refusing to commit unstable (`fingerprint: None`) scans.
/// - Re-verifies `transcript_path`, `two_phase_plan_mode`, `last_user_input_sha256`, and live
///   transcript fingerprint under `reviewer.lock -> state.lock`.
/// - On snapshot mismatch, releases BOTH locks without mutating state and retries outside locks up
///   to `max_attempts` times, returning a clear error if the transcript never stabilizes.
///
/// Returns `Ok(true)` if transitioned OFF -> ON, or `Ok(false)` if already ON (idempotent no-op).
fn enable_conversation_with_prescan<F>(
    data_dir: &Path,
    conv_id: &str,
    conv_dir: &Path,
    max_attempts: usize,
    mut prescan_fn: F,
) -> Result<bool, String>
where
    F: FnMut(&Path, bool, &str) -> Result<Option<transcript::PreScannedTail>, String>,
{
    // Fast idempotent check under `state.lock`: if conversation is already effectively
    // enabled, return a pure no-op without waiting on `reviewer.lock` or wiping Finals,
    // WIP concern charges, immunity, or rotating an active healthy session!
    let (mut tr_path_hint, mut two_phase_hint, mut user_hash_hint) = {
        let _slock = StateLockGuard::acquire(conv_dir, CTL_LOCK_TIMEOUT)?;
        match load_state(conv_dir)? {
            None => {
                let mut st = State {
                    conv_id: conv_id.to_string(),
                    workspace_root: env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .to_string_lossy()
                        .to_string(),
                    enabled_override: Some(true),
                    ..State::default()
                };
                persist_state(conv_dir, &mut st)?;
                return Ok(true);
            }
            Some(st) => {
                let ws = current_workspace_for_state(Some(&st));
                let cfg = Config::load(data_dir, Some(&ws)).config;
                if st.effective_enabled(&cfg) {
                    return Ok(false);
                }
                (
                    st.transcript_path.clone(),
                    st.two_phase_plan_mode,
                    st.last_user_input_sha256.clone(),
                )
            }
        }
    };

    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        // 1. Pre-scan transcript tail strictly OUTSIDE all locks.
        let pre_scanned = if !tr_path_hint.is_empty() {
            let tr = PathBuf::from(&tr_path_hint);
            prescan_fn(&tr, two_phase_hint, &user_hash_hint)?
        } else {
            None
        };

        // Refuse to commit an unstable scan whose transcript fingerprint changed mid-scan!
        if matches!(&pre_scanned, Some(ps) if ps.fingerprint.is_none()) {
            if attempt + 1 >= attempts {
                return Err(format!(
                    "`ctl on` aborted after {attempts} attempt(s): transcript kept changing during tail scan (unstable fingerprint); advisor state left unchanged — retry `ctl on`"
                ));
            }
            let _slock = StateLockGuard::acquire(conv_dir, CTL_LOCK_TIMEOUT)?;
            if let Some(st) = load_state(conv_dir)? {
                let ws = current_workspace_for_state(Some(&st));
                let cfg = Config::load(data_dir, Some(&ws)).config;
                if st.effective_enabled(&cfg) {
                    return Ok(false);
                }
                tr_path_hint = st.transcript_path;
                two_phase_hint = st.two_phase_plan_mode;
                user_hash_hint = st.last_user_input_sha256;
            }
            continue;
        }

        // 2. Acquire locks in canonical order `reviewer.lock -> state.lock` (matching `cmd_reset`).
        let rev_lock = ReviewerLockGuard::acquire_blocking(conv_dir, Duration::from_secs(10))?;
        let attempt_res = (|| -> Result<EnableAttemptOutcome, String> {
            let _slock = StateLockGuard::acquire(conv_dir, CTL_LOCK_TIMEOUT)?;
            let mut st = load_state(conv_dir)?.unwrap_or_else(|| State {
                conv_id: conv_id.to_string(),
                workspace_root: env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .to_string_lossy()
                    .to_string(),
                ..State::default()
            });
            let ws = current_workspace_for_state(Some(&st));
            let cfg = Config::load(data_dir, Some(&ws)).config;
            if st.effective_enabled(&cfg) {
                // Another concurrent `ctl on` already enabled it while we waited for reviewer.lock.
                return Ok(EnableAttemptOutcome::AlreadyOn);
            }

            // Re-verify transcript path, plan mode, user input hash, and live file fingerprint
            // BEFORE mutating state or outbox; NEVER call `prescan_tail_seed` while holding locks!
            let seed_to_apply = if !st.transcript_path.is_empty() {
                let tr = PathBuf::from(&st.transcript_path);
                match transcript::transcript_fingerprint(&tr)? {
                    None => None,
                    Some(live_fp) => {
                        let matched = pre_scanned.and_then(|ps| {
                            let same_path = st.transcript_path == tr_path_hint;
                            let same_mode = ps.two_phase_input == st.two_phase_plan_mode;
                            let same_user_hash = st.last_user_input_sha256 == user_hash_hint;
                            let same_fp = ps.fingerprint == Some(live_fp);
                            (same_path && same_mode && same_user_hash && same_fp).then_some(ps)
                        });
                        if let Some(ps) = matched {
                            Some(ps)
                        } else {
                            return Ok(EnableAttemptOutcome::Retry {
                                tr_path_hint: st.transcript_path.clone(),
                                two_phase_hint: st.two_phase_plan_mode,
                                user_hash_hint: st.last_user_input_sha256.clone(),
                                reason: "transcript or state snapshot changed before lock commit",
                            });
                        }
                    }
                }
            } else {
                None
            };

            let outbox = Outbox::new(conv_dir);
            let empty_report = crate::transcript::SyncReport::default();
            // Propagate reconcile errors cleanly (never swallow!).
            let _ = reconcile_active_attempt(
                conv_dir,
                &mut st,
                &outbox,
                &empty_report,
                ReconcileContext::ControlOn,
            )?;

            if let Some(scanned) = seed_to_apply {
                transcript::apply_prescanned_tail_seed(&mut st, scanned);
            }

            // Enqueue any pre-existing backend session for deferred cleanup, bump session_epoch,
            // force fresh context digest, and preserve valid ConfirmedDelivered guard entries!
            if let Some(old) = st.backend_session.take() {
                st.enqueue_session_cleanup(old);
            }
            st.session_epoch = st.session_epoch.saturating_add(1);
            st.enabled_override = Some(true);
            st.needs_context_digest = true;
            let has_cleanups = !st.sessions_to_cleanup.is_empty();
            persist_state(conv_dir, &mut st)?;
            Ok(EnableAttemptOutcome::Enabled { ws, has_cleanups })
        })();

        // SF-R7: drain pending session cleanups strictly WHILE STILL HOLDING `reviewer.lock`
        // (after `state.lock` was dropped, and BEFORE handing off to any newly spawned reviewer)
        // so `ctl on` and a handed-off reviewer can NEVER concurrently drain/double-count the
        // same cleanup handles or race on `reviewer.jsonl`!
        if let Ok(EnableAttemptOutcome::Enabled {
            ref ws,
            has_cleanups: true,
        }) = attempt_res
        {
            let loaded = Config::load(data_dir, Some(ws));
            let host_env = HostEnv {
                data_dir: data_dir.to_path_buf(),
                workspace_root: ws.clone(),
                cfg: loaded.config,
            };
            reviewer::drain_session_cleanup_queue(conv_dir, &host_env);
        }

        let _ = reviewer::release_reviewer_lock_and_handoff(
            rev_lock, false, data_dir, conv_id, conv_dir, None, None, true,
        );

        match attempt_res? {
            EnableAttemptOutcome::AlreadyOn => return Ok(false),
            EnableAttemptOutcome::Enabled { .. } => return Ok(true),
            EnableAttemptOutcome::Retry {
                tr_path_hint: next_tr,
                two_phase_hint: next_tp,
                user_hash_hint: next_hash,
                reason,
            } => {
                tr_path_hint = next_tr;
                two_phase_hint = next_tp;
                user_hash_hint = next_hash;
                if attempt + 1 >= attempts {
                    return Err(format!(
                        "`ctl on` aborted after {attempts} attempt(s): {reason}; advisor state left unchanged — retry `ctl on`"
                    ));
                }
            }
        }
    }

    Err(format!(
        "`ctl on` aborted after {attempts} attempt(s); advisor state left unchanged — retry `ctl on`"
    ))
}

fn cmd_toggle(data_dir: &Path, target: &ConvTarget, enable: bool) -> Result<(), String> {
    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;

    if enable {
        let transitioned = enable_conversation_with_prescan(
            data_dir,
            &conv_id,
            &conv_dir,
            CTL_ON_PRESCAN_MAX_ATTEMPTS,
            transcript::prescan_tail_seed,
        )?;
        if transitioned {
            println!("Advisor turned ON for conversation {conv_id}.");
        } else {
            println!("Advisor is already ON for conversation {conv_id}.");
        }
        return Ok(());
    }

    let proc_to_kill = {
        let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
        let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
            conv_id: conv_id.clone(),
            workspace_root: env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .to_string_lossy()
                .to_string(),
            ..State::default()
        });
        let outbox = Outbox::new(&conv_dir);
        let empty_report = crate::transcript::SyncReport::default();
        st.enabled_override = Some(false);
        let _ = reconcile_active_attempt(
            &conv_dir,
            &mut st,
            &outbox,
            &empty_report,
            ReconcileContext::ControlOff,
        )?;
        // Strictly enumerate & migrate live pending notes before closing generation!
        let prev_pending = outbox.list_pending_for_gen_close_checked(st.generation)?;
        for p in &prev_pending {
            st.record_receipt(p.note.id.clone(), "carded", st.branch_max_step, None);
        }
        st.clear_final_targets();
        st.generation = st.generation.saturating_add(1);
        let new_gen = st.generation;
        let kill_proc = st.backend_proc.take();
        // Invariant 5: persist state.json strictly BEFORE moving outbox files or writing generation barrier!
        persist_state(&conv_dir, &mut st)?;
        outbox.move_to_cards_checked(&prev_pending)?;
        outbox.prune_cards(50);
        let _ = write_generation_file(&conv_dir, new_gen);
        kill_proc
    };

    if let Some(p) = proc_to_kill {
        let _ = safe_kill_proc_group(p);
    }

    println!("Advisor turned OFF for conversation {conv_id}.");
    Ok(())
}

fn cmd_set_ui(
    data_dir: &Path,
    target: &ConvTarget,
    mode: &str,
    workspace: bool,
    global: bool,
) -> Result<(), String> {
    if workspace && global {
        return Err("cannot specify both --workspace and --global".to_string());
    }
    let parsed = match mode.trim().to_ascii_lowercase().as_str() {
        "on" | "true" => Some(true),
        "off" | "false" => Some(false),
        "inherit" => None,
        _ => {
            return Err(format!(
                "invalid ui mode '{mode}' (expected 'on', 'off', or 'inherit')"
            ));
        }
    };

    if global {
        let path = data_dir.join("advisor.toml");
        match parsed {
            Some(v) => {
                upsert_toml_value(&path, &["show_ui"], toml::Value::Boolean(v), true)?;
                println!(
                    "Set global show_ui = {} ({})",
                    if v { "on" } else { "off" },
                    path.display()
                );
            }
            None => {
                remove_toml_key(&path, &["show_ui"], true)?;
                println!("Cleared global show_ui override ({})", path.display());
            }
        }
        return Ok(());
    }

    if workspace {
        let st_opt = resolve_conversation(data_dir, target)
            .ok()
            .and_then(|(_, d)| load_state(&d).ok().flatten());
        let ws = current_workspace_for_state(st_opt.as_ref());
        let path = ws.join(".agents/advisor.toml");
        match parsed {
            Some(v) => {
                upsert_toml_value(&path, &["show_ui"], toml::Value::Boolean(v), false)?;
                println!(
                    "Set workspace show_ui = {} ({})",
                    if v { "on" } else { "off" },
                    path.display()
                );
            }
            None => {
                remove_toml_key(&path, &["show_ui"], false)?;
                println!("Cleared workspace show_ui override ({})", path.display());
            }
        }
        return Ok(());
    }

    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
    let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
        conv_id: conv_id.clone(),
        workspace_root: env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .to_string_lossy()
            .to_string(),
        ..State::default()
    });
    st.show_ui_override = parsed;
    persist_state(&conv_dir, &mut st)?;
    let label = match parsed {
        Some(true) => "on",
        Some(false) => "off",
        None => "inherit",
    };
    println!("Set session ui = {label} for {conv_id}.");
    Ok(())
}

fn resolve_status_model_readonly(
    active_bid: &str,
    data_dir: &Path,
    ws: PathBuf,
    loaded: &crate::config::LoadedConfig,
    st: &State,
) -> (
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
) {
    if let Ok(backend) = create_backend(active_bid) {
        let env_ctx = HostEnv {
            data_dir: data_dir.to_path_buf(),
            workspace_root: ws,
            cfg: loaded.config.clone(),
        };
        let resolved = model::resolve_for_backend_readonly(backend.as_ref(), &env_ctx, loaded, st);
        (
            resolved.model,
            resolved.model_source,
            resolved.model_fallback_note,
            resolved.effort,
            resolved.effort_source,
            resolved.effort_clamped_from,
        )
    } else {
        let pref = st.model_overrides.get(active_bid);
        (
            pref.and_then(|p| p.model.clone()),
            "unresolved".to_string(),
            Some(format!("unsupported backend '{active_bid}'")),
            pref.and_then(|p| p.effort.clone()),
            "unresolved".to_string(),
            None,
        )
    }
}

fn cmd_status(data_dir: &Path, target: &ConvTarget) -> Result<(), String> {
    let (conv_id, conv_dir) = match resolve_conversation(data_dir, target) {
        Ok(v) => v,
        Err(e) if target.conv.is_some() || target.latest => return Err(e),
        Err(_) => {
            // Fall back to global status (strictly zero-write, zero-subprocess read-only lookup!)
            let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = Config::load(data_dir, Some(&ws));
            let cfg = &loaded.config;
            let (model_opt, model_source, _, effort_opt, effort_source, effort_clamped_from) =
                resolve_status_model_readonly(
                    &cfg.backend,
                    data_dir,
                    ws,
                    &loaded,
                    &State::default(),
                );
            println!(
                "agy-advisor (no active conversation matched; showing global/workspace defaults)"
            );
            println!("  enabled : {}", cfg.enabled);
            println!("  ui      : {}", if cfg.show_ui { "on" } else { "off" });
            println!("  backend : {}", cfg.backend);
            println!(
                "  model   : {} [{}]",
                model_opt.as_deref().unwrap_or("(default)"),
                model_source
            );
            let effort_str = match (&effort_opt, &effort_clamped_from) {
                (Some(eff), Some(from)) => {
                    format!("{eff} (clamped from {from}) [{effort_source}]")
                }
                (Some(eff), None) => format!("{eff} [{effort_source}]"),
                (None, _) => format!("(default) [{effort_source}]"),
            };
            println!("  effort  : {effort_str}");
            if let Some(ref warn) = loaded.global_load_warning {
                println!("  warning : {}", safety::scrub(warn));
            }
            println!("  tip     : run `agy-advisor ctl list` or pass `--latest`");
            return Ok(());
        }
    };

    let st = load_state(&conv_dir)?.unwrap_or_else(|| State {
        conv_id: conv_id.clone(),
        ..State::default()
    });
    let ws = current_workspace_for_state(Some(&st));
    let loaded = Config::load(data_dir, Some(&ws));
    let cfg = &loaded.config;
    let active_bid = st.active_backend_id(cfg);
    let (
        model_opt,
        model_source,
        model_fallback_note,
        effort_opt,
        effort_source,
        effort_clamped_from,
    ) = resolve_status_model_readonly(active_bid, data_dir, ws, &loaded, &st);

    let ob = Outbox::new(&conv_dir);
    let pending_cnt = ob.list_pending(st.generation).len();
    let inflight = ob.list_inflight();
    let (live_queued, live_blockers) = collect_live_queued_readonly(&ob, &st, cfg.card_ttl_turns);
    let live_cards_cnt = live_queued.iter().filter(|n| n.note.is_card).count();
    let mut delivered = ob.list_delivered();
    delivered.sort_by_key(|a| std::cmp::Reverse(a.note.created_at_ms));

    let health_str = match &st.health.status {
        HealthStatus::Healthy => "healthy".to_string(),
        HealthStatus::Paused { until_ms, reason } => {
            let rem_s = until_ms.saturating_sub(now_ms()) / 1000;
            format!("paused ({rem_s}s left): {reason}")
        }
        HealthStatus::Halted { reason } => format!("halted: {reason}"),
    };

    let effort_str = match (&effort_opt, &effort_clamped_from) {
        (Some(eff), Some(from)) => {
            format!("{eff} (clamped from {from}) [{effort_source}]")
        }
        (Some(eff), None) => format!("{eff} [{effort_source}]"),
        (None, _) => format!("(default) [{effort_source}]"),
    };

    let (ui_on, ui_source) = if let Some(ov) = st.show_ui_override {
        (ov, "session")
    } else if let Some(ws_val) = loaded
        .workspace_raw
        .as_ref()
        .and_then(|t| t.get("show_ui"))
        .and_then(|v| v.as_bool())
    {
        (ws_val, "workspace")
    } else if let Some(gl_val) = loaded
        .global_raw
        .as_ref()
        .and_then(|t| t.get("show_ui"))
        .and_then(|v| v.as_bool())
    {
        (gl_val, "global")
    } else {
        (cfg.show_ui, "default")
    };

    println!("agy-advisor status ({conv_id})");
    println!(
        "  enabled       : {} (reviewer running: {})",
        if st.effective_enabled(cfg) {
            "on"
        } else {
            "off"
        },
        is_reviewer_running(&conv_dir)
    );
    println!(
        "  ui            : {} [{ui_source}]",
        if ui_on { "on" } else { "off" }
    );
    println!("  health        : {health_str}");
    if let Some(ref warn) = loaded.global_load_warning {
        println!("  config_warn   : {}", safety::scrub(warn));
    }
    if let Some(ref err) = st.health.last_error {
        println!("  last_error    : {}", safety::truncate_utf8(err, 160));
    }
    println!("  backend       : {active_bid}");
    println!(
        "  model         : {} [{}]",
        model_opt.as_deref().unwrap_or("(default)"),
        model_source
    );
    if let Some(ref fb_note) = model_fallback_note {
        println!("  model_notice  : {fb_note}");
    }
    println!("  effort        : {effort_str}");
    println!(
        "  reviews       : {} total (turn #{}, cont {}/{}, gen {})",
        st.usage.total_reviews,
        st.human_turn_seq,
        st.continuations_this_turn,
        cfg.max_continuations,
        st.generation
    );
    println!(
        "  tokens        : {} in ({} cached) / {} out",
        st.usage.input_tokens, st.usage.cached_tokens, st.usage.output_tokens
    );
    if !inflight.is_empty() {
        println!(
            "  outbox        : {} pending, {} inflight, {} cards queued ({} blockers), {} delivered",
            pending_cnt,
            inflight.len(),
            live_cards_cnt,
            live_blockers,
            delivered.len()
        );
    } else {
        println!(
            "  outbox        : {} pending, {} cards queued ({} blockers), {} delivered",
            pending_cnt,
            live_cards_cnt,
            live_blockers,
            delivered.len()
        );
    }

    let tool_usage = obs::recent_tool_usage(&conv_dir, 20);
    if tool_usage.runs > 0 {
        println!(
            "  verification  : {} tool call(s) across last {} successful run(s)",
            tool_usage.tool_calls, tool_usage.runs
        );
    }
    if active_bid != "script" && tool_usage.zero_tool_streak >= obs::ZERO_TOOL_WARN_MIN_RUNS {
        let hint = if active_bid == "codex" && cfg.backends.codex.output_schema {
            "set [backends.codex] output_schema = false, then run `agy-advisor doctor`"
        } else {
            "run `agy-advisor doctor` or try another model (`ctl model <slug>`)"
        };
        println!(
            "  warning       : last {} successful reviews made 0 tool calls; the reviewer cannot verify claims and may rubber-stamp `notes: []` ({hint})",
            tool_usage.zero_tool_streak
        );
    }

    if !live_queued.is_empty() {
        let header = if live_blockers > 0 {
            format!("queued_cards  : ({live_blockers} [BLOCKER] waiting)")
        } else {
            "queued_cards  :".to_string()
        };
        println!("  {header}");
        for item in live_queued.iter().take(5) {
            let sev_tag = if item.note.severity == Severity::Blocker {
                "BLOCKER"
            } else {
                item.note.severity.as_str()
            };
            let safe_note = safety::scrub(&item.note.note);
            println!(
                "    - [{}] (step {}) {}",
                sev_tag,
                item.note.source_step,
                safety::truncate_utf8(&safe_note, 140)
            );
        }
    }
    if !inflight.is_empty() {
        println!("  inflight      :");
        for item in inflight.iter().take(3) {
            let safe_note = safety::scrub(&item.note.note);
            println!(
                "    - [{}] (step {}) {}",
                item.note.severity.as_str(),
                item.note.source_step,
                safety::truncate_utf8(&safe_note, 140)
            );
        }
    }
    if !delivered.is_empty() {
        println!("  recent_delivered :");
        for item in delivered.iter().take(3) {
            let safe_note = safety::scrub(&item.note.note);
            println!(
                "    - [{}] (step {}) {}",
                item.note.severity.as_str(),
                item.note.source_step,
                safety::truncate_utf8(&safe_note, 140)
            );
        }
    }
    Ok(())
}

fn cmd_logs(
    data_dir: &Path,
    target: &ConvTarget,
    limit: usize,
    run_selector: Option<String>,
    follow: bool,
) -> Result<(), String> {
    let (_conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    if let Some(sel) = run_selector {
        let detail = obs::render_run_detail(&conv_dir, &sel)?;
        println!("{detail}");
        return Ok(());
    }

    let global_err = data_dir.join("global-error.jsonl");
    let mut last_rendered = obs::render_timeline(&conv_dir, &global_err, limit);
    println!("{last_rendered}");

    if follow {
        loop {
            thread::sleep(Duration::from_millis(500));
            let cur = obs::render_timeline(&conv_dir, &global_err, limit);
            if cur != last_rendered {
                // Find longest suffix of old_lines matching prefix of new_lines so sliding windows
                // don't reprint all `limit` lines on eviction.
                let old_lines: Vec<&str> = last_rendered.lines().collect();
                let new_lines: Vec<&str> = cur.lines().collect();
                let max_k = old_lines.len().min(new_lines.len());
                let overlap = (0..=max_k)
                    .rev()
                    .find(|&k| old_lines[old_lines.len() - k..] == new_lines[..k])
                    .unwrap_or(0);
                for line in &new_lines[overlap..] {
                    println!("{line}");
                }
                last_rendered = cur;
            }
        }
    }
    Ok(())
}

fn cmd_models(data_dir: &Path, target: &ConvTarget) -> Result<(), String> {
    let st_opt = resolve_conversation(data_dir, target)
        .ok()
        .and_then(|(_, d)| load_state(&d).ok().flatten());
    let ws = current_workspace_for_state(st_opt.as_ref());
    let loaded = Config::load(data_dir, Some(&ws));
    let cfg = &loaded.config;
    let st = st_opt.unwrap_or_default();
    let bid = st.active_backend_id(cfg);
    let backend = create_backend(bid)?;
    let env_ctx = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws,
        cfg: cfg.clone(),
    };
    let resolved = model::resolve_for_backend(backend.as_ref(), &env_ctx, &loaded, &st);
    let models = backend.list_models(&env_ctx)?;

    println!("Available models for backend '{bid}':");
    for m in models {
        let active = resolved.model.as_deref() == Some(m.slug.as_str());
        let marker = if active { "*" } else { " " };
        let efforts = if m.efforts.is_empty() {
            "-".to_string()
        } else {
            m.efforts.join(", ")
        };
        println!(" {marker} {:<32} efforts=[{efforts}]", m.slug);
    }
    println!(
        "\nActive: model={} [{}], effort={} [{}]",
        resolved.model.as_deref().unwrap_or("(default)"),
        resolved.model_source,
        resolved.effort.as_deref().unwrap_or("(default)"),
        resolved.effort_source
    );
    Ok(())
}

fn cmd_set_model(
    data_dir: &Path,
    target: &ConvTarget,
    slug: &str,
    allow_unlisted: bool,
    workspace: bool,
    global: bool,
) -> Result<(), String> {
    let st_opt = resolve_conversation(data_dir, target)
        .ok()
        .and_then(|(_, d)| load_state(&d).ok().flatten());
    let ws = current_workspace_for_state(st_opt.as_ref());
    let loaded = Config::load(data_dir, Some(&ws));
    let cfg = &loaded.config;
    let bid = st_opt
        .as_ref()
        .map(|s| s.active_backend_id(cfg))
        .unwrap_or(cfg.backend.as_str())
        .to_string();

    if !slug.eq_ignore_ascii_case("inherit") && !allow_unlisted {
        let backend = create_backend(&bid)?;
        let env_ctx = HostEnv {
            data_dir: data_dir.to_path_buf(),
            workspace_root: ws.clone(),
            cfg: cfg.clone(),
        };
        if let Ok(catalog) = backend.list_models(&env_ctx)
            && !catalog.is_empty()
            && !catalog.iter().any(|m| m.slug == slug)
        {
            return Err(format!(
                "model '{slug}' is not in '{bid}' catalog (run `/advisor models` to list, or pass --allow-unlisted)"
            ));
        }
    }

    if global {
        let path = data_dir.join("advisor.toml");
        upsert_toml_value(
            &path,
            &["backends", &bid, "model"],
            toml::Value::String(slug.to_string()),
            true,
        )?;
        upsert_toml_value(
            &path,
            &["backends", &bid, "allow_unlisted_model"],
            toml::Value::Boolean(allow_unlisted),
            true,
        )?;
        println!("Set global [{bid}] model = {slug} ({})", path.display());
        return Ok(());
    }

    if workspace {
        let path = ws.join(".agents/advisor.toml");
        upsert_toml_value(
            &path,
            &["backends", &bid, "model"],
            toml::Value::String(slug.to_string()),
            false,
        )?;
        upsert_toml_value(
            &path,
            &["backends", &bid, "allow_unlisted_model"],
            toml::Value::Boolean(allow_unlisted),
            false,
        )?;
        println!("Set workspace [{bid}] model = {slug} ({})", path.display());
        return Ok(());
    }

    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
    let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
        conv_id: conv_id.clone(),
        workspace_root: ws.to_string_lossy().to_string(),
        ..State::default()
    });
    let entry = st
        .model_overrides
        .entry(bid.clone())
        .or_insert_with(ModelPref::default);
    entry.model = Some(slug.to_string());
    entry.allow_unlisted = allow_unlisted;
    persist_state(&conv_dir, &mut st)?;
    println!("Set session [{bid}] model = {slug} for {conv_id}.");
    Ok(())
}

fn cmd_set_effort(
    data_dir: &Path,
    target: &ConvTarget,
    level: &str,
    workspace: bool,
    global: bool,
) -> Result<(), String> {
    let st_opt = resolve_conversation(data_dir, target)
        .ok()
        .and_then(|(_, d)| load_state(&d).ok().flatten());
    let ws = current_workspace_for_state(st_opt.as_ref());
    let loaded = Config::load(data_dir, Some(&ws));
    let cfg = &loaded.config;
    let bid = st_opt
        .as_ref()
        .map(|s| s.active_backend_id(cfg))
        .unwrap_or(cfg.backend.as_str())
        .to_string();

    if global {
        let path = data_dir.join("advisor.toml");
        upsert_toml_value(
            &path,
            &["backends", &bid, "effort"],
            toml::Value::String(level.to_string()),
            true,
        )?;
        println!("Set global [{bid}] effort = {level} ({})", path.display());
        return Ok(());
    }

    if workspace {
        let path = ws.join(".agents/advisor.toml");
        upsert_toml_value(
            &path,
            &["backends", &bid, "effort"],
            toml::Value::String(level.to_string()),
            false,
        )?;
        println!(
            "Set workspace [{bid}] effort = {level} ({})",
            path.display()
        );
        return Ok(());
    }

    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
    let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
        conv_id: conv_id.clone(),
        workspace_root: ws.to_string_lossy().to_string(),
        ..State::default()
    });
    let entry = st
        .model_overrides
        .entry(bid.clone())
        .or_insert_with(ModelPref::default);
    entry.effort = Some(level.to_string());
    persist_state(&conv_dir, &mut st)?;
    println!("Set session [{bid}] effort = {level} for {conv_id}.");
    Ok(())
}

fn cmd_set_backend(
    data_dir: &Path,
    target: &ConvTarget,
    backend_id: &str,
    workspace: bool,
    global: bool,
) -> Result<(), String> {
    let backend = create_backend(backend_id)?;
    let st_opt = resolve_conversation(data_dir, target)
        .ok()
        .and_then(|(_, d)| load_state(&d).ok().flatten());
    let ws = current_workspace_for_state(st_opt.as_ref());
    let loaded = Config::load(data_dir, Some(&ws));
    let env_ctx = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws.clone(),
        cfg: loaded.config.clone(),
    };
    let install = backend.detect(&env_ctx)?;

    if global {
        let path = data_dir.join("advisor.toml");
        upsert_toml_value(
            &path,
            &["backend"],
            toml::Value::String(backend_id.to_string()),
            true,
        )?;
        println!(
            "Switched global backend = {backend_id} ({}, {})",
            install.version,
            path.display()
        );
        return Ok(());
    }

    if workspace {
        let path = ws.join(".agents/advisor.toml");
        upsert_toml_value(
            &path,
            &["backend"],
            toml::Value::String(backend_id.to_string()),
            false,
        )?;
        println!(
            "Switched workspace backend = {backend_id} ({}, {})",
            install.version,
            path.display()
        );
        return Ok(());
    }

    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
    let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
        conv_id: conv_id.clone(),
        workspace_root: ws.to_string_lossy().to_string(),
        ..State::default()
    });
    st.backend_override = Some(backend_id.to_string());
    persist_state(&conv_dir, &mut st)?;
    println!(
        "Switched session backend = {backend_id} ({}) for {conv_id}.",
        install.version
    );
    Ok(())
}

fn cmd_dump(
    data_dir: &Path,
    target: &ConvTarget,
    show_raw: bool,
    limit: usize,
) -> Result<(), String> {
    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;
    let audit_path = conv_dir.join("advisor.jsonl");
    if audit_path.exists() {
        let text = fs::read_to_string(&audit_path)
            .map_err(|e| format!("read {}: {e}", audit_path.display()))?;
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(limit);
        println!(
            "=== advisor.jsonl (last {} of {}) ===",
            lines.len() - start,
            lines.len()
        );
        for line in &lines[start..] {
            println!("{}", safety::scrub(line));
        }
    } else {
        println!("No advisor audit records yet for {conv_id}.");
        if !show_raw {
            return Ok(());
        }
    }

    if show_raw {
        let run_dir = conv_dir.join("run");
        if let Ok(entries) = fs::read_dir(&run_dir) {
            let mut prefixes: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();
            for e in entries.flatten() {
                if let Some(name) = e.file_name().to_str()
                    && let Some((pref, _)) = name.split_once('.')
                {
                    let seq = pref
                        .split_once('-')
                        .and_then(|(s, _)| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    prefixes
                        .entry((seq, pref.to_string()))
                        .or_default()
                        .push(e.path());
                }
            }
            let recent: Vec<_> = prefixes.into_iter().rev().take(5).collect();
            println!("\n=== Recent raw backend runs (up to 5) ===");
            for ((seq, pref), _) in recent.into_iter().rev() {
                if let Ok(detail) = obs::render_run_detail(&conv_dir, &pref) {
                    println!("--- #{seq:06} ---\n{detail}");
                }
            }
        }
    }
    Ok(())
}

fn verify_confined_dir(
    dir: &Path,
    canon_root: &Path,
    label: &str,
) -> Result<Option<PathBuf>, String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory {label} in diagnostic export: {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", dir.display())),
    }
    let canon =
        fs::canonicalize(dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
    if !canon.starts_with(canon_root) {
        return Err(format!(
            "refusing {label} escaping root in diagnostic export: {}",
            dir.display()
        ));
    }
    Ok(Some(canon))
}

fn verify_confined_regular_file(src: &Path, canon_root: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(src) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink in diagnostic export: {}",
                    src.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular file in diagnostic export: {}",
                    src.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("stat {}: {e}", src.display())),
    }
    let canon =
        fs::canonicalize(src).map_err(|e| format!("canonicalize {}: {e}", src.display()))?;
    if !canon.starts_with(canon_root) {
        return Err(format!(
            "refusing file escaping root in diagnostic export: {}",
            src.display()
        ));
    }
    Ok(true)
}

fn refuse_symlink_dst(dst: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dst) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing symlink destination in diagnostic export: {}",
            dst.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("stat {}: {e}", dst.display())),
    }
}

/// Safely create or validate an output subdirectory under `canon_out_dir`, refusing any
/// pre-existing symlink or non-directory BEFORE `ensure_private_dir` touches permissions (MF-R6).
fn ensure_confined_dst_dir(dir: &Path, canon_out_dir: &Path) -> Result<PathBuf, String> {
    refuse_symlink_dst(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(format!(
                "refusing non-directory destination in diagnostic export: {}",
                dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", dir.display())),
    }
    ensure_private_dir(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("stat {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "refusing symlink or non-directory destination in diagnostic export: {}",
            dir.display()
        ));
    }
    let canon =
        fs::canonicalize(dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
    if !canon.starts_with(canon_out_dir) {
        return Err(format!(
            "refusing destination escaping output root in diagnostic export: {}",
            dir.display()
        ));
    }
    Ok(canon)
}

/// Open and read a regular file strictly confined under `canon_root` without check-then-open
/// TOCTOU (MF-R6): on Unix opens with `O_NOFOLLOW | O_NONBLOCK`, verifies `file.metadata()` is a
/// regular file matching the confined path's `(dev, ino)`, and reads from the verified handle.
fn read_confined_regular_file(src: &Path, canon_root: &Path) -> Result<Option<Vec<u8>>, String> {
    if !verify_confined_regular_file(src, canon_root)? {
        return Ok(None);
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let mut file = match opts.open(src) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "refusing symlink in diagnostic export: {}",
                src.display()
            ));
        }
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EISDIR) => {
            return Err(format!(
                "refusing non-regular file in diagnostic export: {}",
                src.display()
            ));
        }
        Err(e) => return Err(format!("open {}: {e}", src.display())),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", src.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing non-regular file in diagnostic export: {}",
            src.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let lmeta =
            fs::symlink_metadata(src).map_err(|e| format!("stat {}: {e}", src.display()))?;
        if lmeta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink in diagnostic export: {}",
                src.display()
            ));
        }
        if !lmeta.file_type().is_file() || lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino() {
            return Err(format!(
                "refusing concurrently replaced file in diagnostic export: {}",
                src.display()
            ));
        }
        let canon =
            fs::canonicalize(src).map_err(|e| format!("canonicalize {}: {e}", src.display()))?;
        if !canon.starts_with(canon_root) {
            return Err(format!(
                "refusing file escaping root in diagnostic export: {}",
                src.display()
            ));
        }
    }

    let mut raw_bytes = Vec::new();
    file.read_to_end(&mut raw_bytes)
        .map_err(|e| format!("read {}: {e}", src.display()))?;
    Ok(Some(raw_bytes))
}

fn copy_scrubbed(src: &Path, dst: &Path, canon_root: &Path) -> Result<(), String> {
    let Some(raw_bytes) = read_confined_regular_file(src, canon_root)? else {
        return Ok(());
    };
    refuse_symlink_dst(dst)?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let scrubbed = safety::scrub(&raw);
    let mut f = create_private_file(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    f.write_all(scrubbed.as_bytes())
        .map_err(|e| format!("write {}: {e}", dst.display()))?;
    Ok(())
}

fn lexically_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn check_rel_against_globs(path: &Path, root: &Path, redact_globset: &GlobSet) -> bool {
    if let Ok(rel) = path.strip_prefix(root) {
        let rel_str = rel.to_string_lossy();
        if !rel_str.is_empty() && safety::is_sensitive_path(&rel_str, redact_globset) {
            return true;
        }
    }
    false
}

/// Workspace-relative, lexical, canonical, and symlink-aware sensitive-path check for `ctl diag`
/// structured state scrubbing (SF-R5).
fn is_sensitive_path_in_workspace(
    raw: &str,
    workspace_root: Option<&Path>,
    redact_globset: &GlobSet,
) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if render::is_sensitive_candidate_path(trimmed, workspace_root, redact_globset) {
        return true;
    }
    let Some(ws) = workspace_root else {
        return false;
    };
    let clean_ws = strip_windows_verbatim_prefix(ws);
    let lex_ws = lexically_normalize_path(&clean_ws);
    let canon_ws = fs::canonicalize(ws)
        .ok()
        .map(|p| strip_windows_verbatim_prefix(&p));

    #[cfg(not(windows))]
    let cand = {
        let norm = trimmed.replace('\\', "/");
        if Path::new(&norm).is_absolute() {
            PathBuf::from(norm)
        } else {
            ws.join(norm)
        }
    };
    #[cfg(windows)]
    let cand = {
        let p = PathBuf::from(trimmed);
        if p.is_absolute() { p } else { ws.join(p) }
    };

    if check_rel_against_globs(&cand, &clean_ws, redact_globset) {
        return true;
    }
    let lex_cand = lexically_normalize_path(&strip_windows_verbatim_prefix(&cand));
    if check_rel_against_globs(&lex_cand, &lex_ws, redact_globset) {
        return true;
    }

    if let Some(ref cws) = canon_ws {
        if check_rel_against_globs(&cand, cws, redact_globset)
            || check_rel_against_globs(&lex_cand, cws, redact_globset)
        {
            return true;
        }
        if let Ok(canon) = fs::canonicalize(&cand) {
            let clean = strip_windows_verbatim_prefix(&canon);
            if check_rel_against_globs(&clean, cws, redact_globset)
                || check_rel_against_globs(&clean, &clean_ws, redact_globset)
            {
                return true;
            }
        } else if let Some(parent) = cand.parent()
            && let Some(fname) = cand.file_name()
            && let Ok(canon_parent) = fs::canonicalize(parent)
        {
            let joined = strip_windows_verbatim_prefix(&canon_parent).join(fname);
            if check_rel_against_globs(&joined, cws, redact_globset)
                || check_rel_against_globs(&joined, &clean_ws, redact_globset)
            {
                return true;
            }
        }
    }

    // Inspect symlink target hops (including dangling symlinks) relative to workspace_root too.
    let mut cur = cand;
    for _ in 0..8 {
        match fs::read_link(&cur) {
            Ok(target) => {
                let next = if target.is_absolute() {
                    target
                } else {
                    cur.parent().map(|p| p.join(&target)).unwrap_or(target)
                };
                let lex_next = lexically_normalize_path(&strip_windows_verbatim_prefix(&next));
                if check_rel_against_globs(&lex_next, &lex_ws, redact_globset)
                    || canon_ws
                        .as_deref()
                        .is_some_and(|cws| check_rel_against_globs(&lex_next, cws, redact_globset))
                {
                    return true;
                }
                cur = next;
            }
            Err(_) => break,
        }
    }

    false
}

fn text_matches_sensitive_path(
    text: &str,
    workspace_root: Option<&Path>,
    redact_globset: &GlobSet,
) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    if is_sensitive_path_in_workspace(trimmed, workspace_root, redact_globset) {
        return true;
    }
    for raw_tok in trimmed.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '|'
            )
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if is_sensitive_path_in_workspace(tok, workspace_root, redact_globset) {
            return true;
        }
        let no_ellipsis = tok.trim_end_matches("...");
        if no_ellipsis != tok
            && !no_ellipsis.is_empty()
            && is_sensitive_path_in_workspace(no_ellipsis, workspace_root, redact_globset)
        {
            return true;
        }
        if let Some((_, rhs)) = tok.split_once('=')
            && !rhs.is_empty()
            && is_sensitive_path_in_workspace(rhs, workspace_root, redact_globset)
        {
            return true;
        }
    }
    false
}

fn scrub_json_strings_recursive(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = safety::scrub(s);
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_json_strings_recursive(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_strings_recursive(v);
            }
        }
        _ => {}
    }
}

/// Structurally re-scrub an exported `state.json` (SF11 / SF-R5) against the current effective
/// `redact_path_globs`: extracts `workspace_root` for workspace-relative + canonical/symlink-aware
/// checks, conservatively redacts truncated (`display_path_truncated` or legacy `"..."`) `ToolRef`
/// entries whose full path cannot be verified against new policies, clears all path/exemption
/// fields (`display_path`, `display_path_truncated`, `line_range`, `is_masking_exempt`), drops
/// sensitive/truncated `turn_modified_paths`, and scrubs secrets from all JSON strings.
fn scrub_state_json_for_diag(raw: &str, redact_globset: &GlobSet) -> String {
    let Ok(mut root) = serde_json::from_str::<Value>(raw) else {
        return safety::scrub(raw);
    };
    let workspace_root: Option<PathBuf> = root
        .get("workspace_root")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let ws_ref = workspace_root.as_deref();

    if let Some(rc) = root
        .get_mut("review_cursor")
        .and_then(|v| v.as_object_mut())
    {
        if let Some(pairing) = rc.get_mut("pairing").and_then(|v| v.as_object_mut()) {
            for (_, tr_val) in pairing.iter_mut() {
                let Some(tr) = tr_val.as_object_mut() else {
                    continue;
                };
                let existing_sensitive = tr
                    .get("is_sensitive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let display_path_opt = tr.get("display_path").and_then(Value::as_str);
                let dp_truncated = tr
                    .get("display_path_truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || display_path_opt.is_some_and(|s| s.ends_with("..."));
                let dp_sensitive = display_path_opt
                    .is_some_and(|s| text_matches_sensitive_path(s, ws_ref, redact_globset));
                let sum_sensitive = tr
                    .get("summary")
                    .and_then(Value::as_str)
                    .is_some_and(|s| text_matches_sensitive_path(s, ws_ref, redact_globset));
                if existing_sensitive || dp_sensitive || sum_sensitive || dp_truncated {
                    tr.insert("is_sensitive".into(), Value::Bool(true));
                    tr.insert(
                        "summary".into(),
                        Value::String("[redacted: sensitive path]".into()),
                    );
                    tr.remove("display_path");
                    tr.remove("display_path_truncated");
                    tr.remove("line_range");
                    tr.remove("is_masking_exempt");
                }
            }
        }
        if let Some(mod_paths) = rc
            .get_mut("turn_modified_paths")
            .and_then(|v| v.as_array_mut())
        {
            mod_paths.retain(|item| {
                !item.as_str().is_some_and(|s| {
                    s.ends_with("...") || text_matches_sensitive_path(s, ws_ref, redact_globset)
                })
            });
        }
    }
    scrub_json_strings_recursive(&mut root);
    let serialized = serde_json::to_string_pretty(&root).unwrap_or_else(|_| raw.to_string());
    safety::scrub(&serialized)
}

fn copy_scrubbed_state_json(
    src: &Path,
    dst: &Path,
    canon_root: &Path,
    redact_globset: &GlobSet,
) -> Result<(), String> {
    let Some(raw_bytes) = read_confined_regular_file(src, canon_root)? else {
        return Ok(());
    };
    refuse_symlink_dst(dst)?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let scrubbed = scrub_state_json_for_diag(&raw, redact_globset);
    let mut f = create_private_file(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    f.write_all(scrubbed.as_bytes())
        .map_err(|e| format!("write {}: {e}", dst.display()))?;
    Ok(())
}

/// Filter `global-error.jsonl` to entries with no `conv_id` or matching `conv_id` /
/// `sanitize_conv_id(conv_id)`, capped to the last 200 entries and scrubbed for secrets.
fn copy_filtered_global_errors(
    src: &Path,
    dst: &Path,
    conv_id: &str,
    canon_data_dir: &Path,
) -> Result<(), String> {
    let Some(raw_bytes) = read_confined_regular_file(src, canon_data_dir)? else {
        return Ok(());
    };
    refuse_symlink_dst(dst)?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let sanitized = sanitize_conv_id(conv_id);
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let include = match serde_json::from_str::<Value>(line) {
            Ok(v) => match v.get("conv_id") {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) => s.is_empty() || s == conv_id || s == &sanitized,
                _ => false,
            },
            Err(_) => true,
        };
        if include {
            kept.push(safety::scrub(line));
        }
    }
    let start = kept.len().saturating_sub(200);
    let mut out = String::new();
    for line in &kept[start..] {
        out.push_str(line);
        out.push('\n');
    }
    let mut f = create_private_file(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    f.write_all(out.as_bytes())
        .map_err(|e| format!("write {}: {e}", dst.display()))?;
    Ok(())
}

fn cmd_diag(data_dir: &Path, target: &ConvTarget, out_opt: Option<PathBuf>) -> Result<(), String> {
    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;

    // SF11: verify conversation directory & state.json confinement and reject symlinks/non-files
    // BEFORE reading any file during diagnostic export (Invariant 4).
    let canon_data_dir = fs::canonicalize(data_dir)
        .map_err(|e| format!("canonicalize {}: {e}", data_dir.display()))?;
    let canon_conv_dir = verify_confined_dir(&conv_dir, &canon_data_dir, "conversation directory")?
        .ok_or_else(|| {
            format!(
                "conversation directory does not exist: {}",
                conv_dir.display()
            )
        })?;
    let state_bytes_opt =
        read_confined_regular_file(&conv_dir.join("state.json"), &canon_conv_dir)?;

    let out_dir = match out_opt {
        Some(p) => p,
        None => {
            let diag_root = data_dir.join("diag");
            refuse_symlink_dst(&diag_root)?;
            diag_root.join(format!("diag-{}-{}", sanitize_conv_id(&conv_id), now_ms()))
        }
    };
    refuse_symlink_dst(&out_dir)?;
    match fs::symlink_metadata(&out_dir) {
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(format!(
                "refusing non-directory destination in diagnostic export: {}",
                out_dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", out_dir.display())),
    }
    ensure_private_dir(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    let out_meta =
        fs::symlink_metadata(&out_dir).map_err(|e| format!("stat {}: {e}", out_dir.display()))?;
    if out_meta.file_type().is_symlink() || !out_meta.file_type().is_dir() {
        return Err(format!(
            "refusing symlink or non-directory destination in diagnostic export: {}",
            out_dir.display()
        ));
    }
    let canon_out_dir = fs::canonicalize(&out_dir)
        .map_err(|e| format!("canonicalize {}: {e}", out_dir.display()))?;

    let st_opt: Option<State> = match &state_bytes_opt {
        Some(bytes) => {
            let raw = String::from_utf8_lossy(bytes);
            Some(
                serde_json::from_str::<State>(&raw)
                    .map_err(|e| format!("parse {}: {e}", conv_dir.join("state.json").display()))?,
            )
        }
        None => None,
    };
    let ws = current_workspace_for_state(st_opt.as_ref());

    // 1. Doctor report (fast offline checks)
    let doc = collect_doctor_report(None, Some(data_dir), &ws, true);
    let doc_text = safety::scrub(&format_doctor_report(&doc));
    let doctor_dst = out_dir.join("doctor.txt");
    refuse_symlink_dst(&doctor_dst)?;
    create_private_file(&doctor_dst)
        .and_then(|mut f| f.write_all(doc_text.as_bytes()))
        .map_err(|e| format!("write doctor.txt: {e}"))?;

    // 2. Effective merged config summary
    let loaded = Config::load(data_dir, Some(&ws));
    let redact_globset = loaded.config.build_redact_globset();
    let cfg_toml = toml::to_string_pretty(&loaded.config).unwrap_or_default();
    let cfg_scrubbed = safety::scrub(&cfg_toml);
    let cfg_dst = out_dir.join("effective_config.toml");
    refuse_symlink_dst(&cfg_dst)?;
    create_private_file(&cfg_dst)
        .and_then(|mut f| f.write_all(cfg_scrubbed.as_bytes()))
        .map_err(|e| format!("write effective_config.toml: {e}"))?;

    // 3. Scrubbed state (structured JSON re-scrub), guard, and all 4 JSONL streams
    copy_filtered_global_errors(
        &data_dir.join("global-error.jsonl"),
        &out_dir.join("global-error.jsonl"),
        &conv_id,
        &canon_data_dir,
    )?;
    copy_scrubbed_state_json(
        &conv_dir.join("state.json"),
        &out_dir.join("state.json"),
        &canon_conv_dir,
        &redact_globset,
    )?;
    for fname in [
        "guard.json",
        "hook.jsonl",
        "reviewer.jsonl",
        "advisor.jsonl",
    ] {
        copy_scrubbed(&conv_dir.join(fname), &out_dir.join(fname), &canon_conv_dir)?;
    }

    // 4. Up to 3 latest normal runs + 3 latest fault (.err.) runs, all confined & scrubbed!
    let src_run = conv_dir.join("run");
    if let Some(canon_run_dir) = verify_confined_dir(&src_run, &canon_conv_dir, "run directory")?
        && let Ok(entries) = fs::read_dir(&src_run)
    {
        let mut normal: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();
        let mut faults: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();
        for e in entries.flatten() {
            if let Some(name) = e.file_name().to_str()
                && let Some((pref, rest)) = name.split_once('.')
            {
                let seq = pref
                    .split_once('-')
                    .and_then(|(s, _)| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if rest.starts_with("err.") {
                    faults
                        .entry((seq, pref.to_string()))
                        .or_default()
                        .push(e.path());
                } else {
                    normal
                        .entry((seq, pref.to_string()))
                        .or_default()
                        .push(e.path());
                }
            }
        }
        let dst_run = out_dir.join("run");
        let _canon_dst_run = ensure_confined_dst_dir(&dst_run, &canon_out_dir)?;
        for (_, paths) in normal
            .into_iter()
            .rev()
            .take(3)
            .chain(faults.into_iter().rev().take(3))
        {
            for p in paths {
                if let Some(fname) = p.file_name() {
                    copy_scrubbed(&p, &dst_run.join(fname), &canon_run_dir)?;
                }
            }
        }
    }

    println!(
        "Exported scrubbed diagnostic bundle to: {}",
        out_dir.display()
    );
    Ok(())
}

fn cmd_ask(data_dir: &Path, target: &ConvTarget, focus: Option<String>) -> Result<(), String> {
    let (conv_id, _conv_dir) = resolve_conversation(data_dir, target)?;
    let audit = reviewer::run_on_demand_review(data_dir, &conv_id, focus.as_deref())?;
    println!(
        "On-demand review completed ({}, {:.1}s, model={}, effort={}):",
        audit.outcome,
        audit.elapsed_ms as f64 / 1000.0,
        audit.model,
        audit.effort
    );
    if let Some(err) = audit.error {
        println!("  error: {err}");
    }
    if audit.raw_notes.is_empty() {
        println!("  (no issues reported)");
    } else {
        for n in audit.raw_notes {
            println!(
                "  - [{}] {:?}: {}",
                n.severity.as_str(),
                n.disposition,
                n.note_preview
            );
        }
    }
    Ok(())
}

fn cmd_reset(data_dir: &Path, target: &ConvTarget) -> Result<(), String> {
    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;

    // Phase 1: preempt any in-flight backend review immediately (bump generation & record reset target)
    let (target_gen, proc_to_kill) = {
        let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
        let mut st = load_state(&conv_dir)?
            .ok_or_else(|| format!("no advisor state exists yet for conversation '{conv_id}'"))?;
        sync_generation_file_if_stale(&conv_dir, st.generation);
        let outbox = Outbox::new(&conv_dir);
        let prev_pending = outbox.list_pending_for_gen_close_checked(st.generation)?;
        for p in &prev_pending {
            st.record_receipt(p.note.id.clone(), "carded", st.branch_max_step, None);
        }
        st.clear_final_targets();
        st.generation = st.generation.saturating_add(1);
        let new_gen = st.generation;
        st.reset_target_generation = Some(new_gen);
        let kill_proc = st.backend_proc.take();
        persist_state(&conv_dir, &mut st)?;
        outbox.move_to_cards_checked(&prev_pending)?;
        let _ = write_generation_file(&conv_dir, new_gen);
        (new_gen, kill_proc)
    };
    if let Some(p) = proc_to_kill {
        let _ = safe_kill_proc_group(p);
    }

    // Phase 2: strictly follow lock hierarchy (`reviewer.lock -> state.lock`) so we cannot race
    // with a finishing reviewer daemon overwriting guard.json or backend_session, and only reconcile
    // attempts strictly older than `target_gen` so concurrent new-generation injections are preserved!
    let rev_lock = ReviewerLockGuard::acquire_blocking(&conv_dir, Duration::from_secs(10))?;
    let phase2_res = (|| -> Result<(PathBuf, bool), String> {
        let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
        let mut st = load_state(&conv_dir)?
            .ok_or_else(|| format!("no advisor state exists yet for conversation '{conv_id}'"))?;
        let outbox = Outbox::new(&conv_dir);
        let empty_report = crate::transcript::SyncReport::default();
        let _ = reconcile_active_attempt(
            &conv_dir,
            &mut st,
            &outbox,
            &empty_report,
            ReconcileContext::ControlReset { target_gen },
        );
        if st.reset_target_generation == Some(target_gen) {
            st.reset_target_generation = None;
        }
        if let Some(s) = st.backend_session.take() {
            st.enqueue_session_cleanup(s);
        }
        // SF4: keep `sessions_to_cleanup` durable in state.json until `end_session_checked`
        // actually succeeds so crashes or transient delete errors never drop cleanup handles.
        let has_cleanups = !st.sessions_to_cleanup.is_empty();
        st.session_epoch = st.session_epoch.saturating_add(1);
        st.health.reset();
        st.consecutive_quarantines = 0;
        st.reconcile_note = None;
        st.needs_context_digest = true;
        st.needs_guard_reset = false;
        let ws = current_workspace_for_state(Some(&st));
        let mut g = AdvisorEmissionGuard::load(&conv_dir);
        g.reset();
        g.save(&conv_dir)?;
        persist_state(&conv_dir, &mut st)?;
        Ok((ws, has_cleanups))
    })();

    // SF-R7: drain queued session cleanups strictly WHILE STILL HOLDING `reviewer.lock` (after
    // `state.lock` is dropped, and BEFORE handing off) using the unified retry/logging drainer so
    // `ctl reset` never races a newly handed-off reviewer or writes `reviewer.jsonl` unlocked!
    if let Ok((ref ws, true)) = phase2_res {
        let loaded = Config::load(data_dir, Some(ws));
        let env_ctx = HostEnv {
            data_dir: data_dir.to_path_buf(),
            workspace_root: ws.clone(),
            cfg: loaded.config,
        };
        reviewer::drain_session_cleanup_queue(&conv_dir, &env_ctx);
    }

    // Release reviewer.lock via unified handoff (wrote_heartbeat = false) so any new post-reset
    // work or Pending FinalTarget that arrived while reset held reviewer.lock is never orphaned!
    let _ = reviewer::release_reviewer_lock_and_handoff(
        rev_lock, false, data_dir, &conv_id, &conv_dir, None, None, true,
    );
    let _ = phase2_res?;

    println!("Reset backend session, emission guard, and health state for {conv_id}.");
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcStats {
    pub removed_convs: usize,
    pub removed_diags: usize,
}

const AUTO_GC_INTERVAL_MS: u64 = 12 * 3_600_000;

/// Perform safe garbage collection of:
/// 1. Expired conversation directories under `<data_dir>/conversations/` (with strict
///    `reviewer.lock -> state.lock` ordering, symlink rejection, active-conv protection, and
///    backend session deletion via `end_session`).
/// 2. Expired diagnostic bundle directories under `<data_dir>/diag/`.
pub fn perform_gc(
    data_dir: &Path,
    days: u64,
    active_conv_override: Option<&str>,
) -> Result<GcStats, String> {
    let cutoff_ms = now_ms().saturating_sub(days.saturating_mul(86_400_000));
    let active_env_conv = env::var("ANTIGRAVITY_CONVERSATION_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let all = list_all_conversations(data_dir);
    let mut stats = GcStats::default();

    // Sweep any leftover `.gc-trash/` directories from previous interrupted GC runs
    let trash_root = data_dir.join(".gc-trash");
    if let (Ok(canon_trash), Ok(entries)) =
        (fs::canonicalize(&trash_root), fs::read_dir(&trash_root))
    {
        for e in entries.flatten() {
            if e.file_type()
                .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                && fs::canonicalize(e.path())
                    .ok()
                    .and_then(|c| c.parent().map(Path::to_path_buf))
                    .as_ref()
                    == Some(&canon_trash)
            {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }

    for entry in all {
        if entry.mtime_ms >= cutoff_ms {
            continue;
        }
        let dir_name = entry.dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_active = [active_env_conv.as_deref(), active_conv_override]
            .into_iter()
            .flatten()
            .any(|ac| ac == entry.conv_id || sanitize_conv_id(ac) == dir_name);
        if is_active {
            continue;
        }

        // Strict lock order: `reviewer.lock -> state.lock`, then re-verify mtime under locks
        let Ok(Some(rev_lock)) =
            ReviewerLockGuard::try_acquire(&entry.dir, 1, Duration::from_millis(5))
        else {
            continue;
        };

        // Atomically rename the expired conversation directory into `.gc-trash/` BEFORE releasing
        // locks or running slow `end_session()` calls, so a concurrent Hook resuming the same
        // conversation creates a fresh directory cleanly and is NEVER wiped by `remove_dir_all`!
        let staged = {
            let Ok(_slock) = StateLockGuard::acquire(&entry.dir, Duration::from_millis(200)) else {
                let _ = reviewer::release_reviewer_lock_and_handoff(
                    rev_lock,
                    false,
                    data_dir,
                    &entry.conv_id,
                    &entry.dir,
                    None,
                    None,
                    true,
                );
                continue;
            };
            let state_path = entry.dir.join("state.json");
            let fresh_mtime = fs::metadata(&state_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(u64::MAX);
            if fresh_mtime >= cutoff_ms {
                drop(_slock);
                // Conversation became active while GC held reviewer.lock -> hand off cleanly!
                let _ = reviewer::release_reviewer_lock_and_handoff(
                    rev_lock,
                    false,
                    data_dir,
                    &entry.conv_id,
                    &entry.dir,
                    None,
                    None,
                    true,
                );
                continue;
            }
            let st = match load_state(&entry.dir) {
                Ok(Some(s)) => s,
                _ => {
                    drop(_slock);
                    let _ = reviewer::release_reviewer_lock_and_handoff(
                        rev_lock,
                        false,
                        data_dir,
                        &entry.conv_id,
                        &entry.dir,
                        None,
                        None,
                        true,
                    );
                    continue;
                }
            };
            if ensure_private_dir(&trash_root).is_err() {
                drop(_slock);
                let _ = reviewer::release_reviewer_lock_and_handoff(
                    rev_lock,
                    false,
                    data_dir,
                    &entry.conv_id,
                    &entry.dir,
                    None,
                    None,
                    true,
                );
                continue;
            }
            let trash_dir =
                trash_root.join(format!("{dir_name}-{}-{}", std::process::id(), now_ms()));
            #[cfg(unix)]
            let renamed_ok = fs::rename(&entry.dir, &trash_dir).is_ok();
            #[cfg(not(unix))]
            let renamed_ok = false;

            let ws = current_workspace_for_state(Some(&st));
            let mut sessions = st.sessions_to_cleanup;
            if let Some(active) = st.backend_session {
                sessions.push(active);
            }

            (renamed_ok, trash_dir, ws, sessions)
        };

        let (renamed_ok, trash_dir, ws, sessions) = staged;
        #[cfg(unix)]
        if !renamed_ok {
            let _ = reviewer::release_reviewer_lock_and_handoff(
                rev_lock,
                false,
                data_dir,
                &entry.conv_id,
                &entry.dir,
                None,
                None,
                true,
            );
            continue;
        }
        drop(rev_lock);

        #[cfg(not(unix))]
        let renamed_ok = renamed_ok || fs::rename(&entry.dir, &trash_dir).is_ok();
        if !renamed_ok {
            #[cfg(not(unix))]
            let _ = reviewer::handoff_after_unlock(
                data_dir,
                &entry.conv_id,
                &entry.dir,
                None,
                None,
                true,
            );
            continue;
        }

        let loaded = Config::load(data_dir, Some(&ws));
        let env_ctx = HostEnv {
            data_dir: data_dir.to_path_buf(),
            workspace_root: ws,
            cfg: loaded.config,
        };
        let mut seen = BTreeSet::new();
        for sess in sessions {
            if !seen.insert((sess.backend.clone(), sess.session_id.clone())) {
                continue;
            }
            if let Ok(be) = create_backend(&sess.backend) {
                be.end_session(&env_ctx, &sess);
            }
        }
        if fs::remove_dir_all(&trash_dir).is_ok() {
            stats.removed_convs += 1;
        }
    }

    // Also prune expired diagnostic bundles under `<data_dir>/diag/`
    let diag_root = data_dir.join("diag");
    if let (Ok(canon_diag), Ok(entries)) = (fs::canonicalize(&diag_root), fs::read_dir(&diag_root))
    {
        for entry in entries.flatten() {
            if !entry
                .file_type()
                .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
            {
                continue;
            }
            let dir = entry.path();
            if fs::canonicalize(&dir)
                .ok()
                .and_then(|c| c.parent().map(Path::to_path_buf))
                .as_ref()
                != Some(&canon_diag)
            {
                continue;
            }
            let mtime_ms = fs::metadata(&dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(u64::MAX);
            if mtime_ms < cutoff_ms && fs::remove_dir_all(&dir).is_ok() {
                stats.removed_diags += 1;
            }
        }
    }

    Ok(stats)
}

/// Throttled automatic lazy GC called by exiting detached reviewer daemons (at most once per 12h,
/// protected by non-blocking `<data_dir>/.gc.lock`, zero hook-path latency impact).
pub fn maybe_run_auto_gc(data_dir: &Path, gc_days: u64, active_conv_id: &str) -> Option<GcStats> {
    if gc_days == 0 {
        return None;
    }
    if ensure_private_dir(data_dir).is_err() {
        return None;
    }
    let lock_path = data_dir.join(".gc.lock");
    let lock_file = open_private_rw(&lock_path).ok()?;
    if lock_file.try_lock().is_err() {
        return None;
    }

    let stamp_path = data_dir.join(".last_gc_ms");
    let now = now_ms();
    if let Ok(raw) = fs::read_to_string(&stamp_path)
        && let Ok(last_ms) = raw.trim().parse::<u64>()
        && now.saturating_sub(last_ms) < AUTO_GC_INTERVAL_MS
    {
        let _ = lock_file.unlock();
        return None;
    }

    if let Ok(mut f) = create_private_file(&stamp_path) {
        let _ = f.write_all(now.to_string().as_bytes());
    }
    let res = perform_gc(data_dir, gc_days, Some(active_conv_id)).ok();
    let _ = lock_file.unlock();
    res
}

fn cmd_gc(data_dir: &Path, days: u64) -> Result<(), String> {
    let stats = perform_gc(data_dir, days, None)?;
    println!(
        "GC complete: removed {} conversation(s) and {} diag bundle(s) inactive for >{days} days.",
        stats.removed_convs, stats.removed_diags
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use tempfile::TempDir;

    fn write_step(path: &Path, step_index: i64, content: &str, append: bool) {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .append(append)
            .truncate(!append)
            .open(path)
            .unwrap();
        writeln!(
            f,
            r#"{{"step_index":{step_index},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n{content}\n</USER_REQUEST>"}}"#
        )
        .unwrap();
    }

    #[test]
    fn ctl_on_retries_prescan_outside_locks_on_transcript_and_user_hash_change_and_rejects_unstable_fp()
     {
        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(data.join("advisor.toml"), "backend = \"script\"\n").unwrap();

        let tr = tmp.path().join("transcript.jsonl");
        write_step(&tr, 0, "Turn 1", false);

        let conv_id = "conv-mf7-retry";
        let conv_dir = conversation_dir(&data, conv_id);
        let mut st = State {
            conv_id: conv_id.into(),
            workspace_root: ws.to_string_lossy().into_owned(),
            transcript_path: tr.to_string_lossy().into_owned(),
            enabled_override: Some(false),
            last_user_input_sha256: "hash-initial".into(),
            ..State::default()
        };
        persist_state(&conv_dir, &mut st).unwrap();

        // 1. Transcript mutates after prescan #1, AND user hash mutates after prescan #2 ->
        //    succeeds on attempt #3, verifying NEITHER reviewer.lock NOR state.lock is held during any prescan!
        let mut calls = 0usize;
        let transitioned = enable_conversation_with_prescan(
            &data,
            conv_id,
            &conv_dir,
            CTL_ON_PRESCAN_MAX_ATTEMPTS,
            |path, two_phase, user_hash| {
                calls += 1;
                // Prove neither lock is held while prescan_tail_seed executes!
                {
                    let _rev =
                        ReviewerLockGuard::try_acquire(&conv_dir, 1, Duration::from_millis(1))
                            .unwrap()
                            .expect("reviewer.lock MUST NOT be held during prescan_tail_seed");
                    let _sl = StateLockGuard::acquire(&conv_dir, Duration::from_millis(50))
                        .expect("state.lock MUST NOT be held during prescan_tail_seed");
                }
                let ps = transcript::prescan_tail_seed(path, two_phase, user_hash)?;
                if calls == 1 {
                    // Mutate transcript after prescan #1 so lock-time fingerprint check mismatches
                    write_step(path, 1, "Turn 2 appended mid-flight", true);
                } else if calls == 2 {
                    assert_eq!(user_hash, "hash-initial");
                    // Mutate last_user_input_sha256 in state.json so lock-time user-hash check mismatches
                    let _sl = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT).unwrap();
                    let mut cur = load_state(&conv_dir).unwrap().unwrap();
                    cur.last_user_input_sha256 = "hash-updated".into();
                    persist_state(&conv_dir, &mut cur).unwrap();
                } else if calls == 3 {
                    assert_eq!(user_hash, "hash-updated");
                }
                Ok(ps)
            },
        )
        .expect("ctl on should succeed on 3rd attempt after out-of-lock retries");
        assert!(transitioned);
        assert_eq!(calls, 3);
        let after = load_state(&conv_dir).unwrap().unwrap();
        assert_eq!(after.enabled_override, Some(true));
        assert!(after.meta.byte_offset >= fs::metadata(&tr).unwrap().len());

        // 2. Unstable `fingerprint: None` scan MUST be refused and NEVER committed!
        let mut st_off = after;
        st_off.enabled_override = Some(false);
        st_off.session_epoch = 7;
        persist_state(&conv_dir, &mut st_off).unwrap();

        let mut unstable_calls = 0usize;
        let err_unstable = enable_conversation_with_prescan(
            &data,
            conv_id,
            &conv_dir,
            CTL_ON_PRESCAN_MAX_ATTEMPTS,
            |path, two_phase, user_hash| {
                unstable_calls += 1;
                let mut ps = transcript::prescan_tail_seed(path, two_phase, user_hash)?.unwrap();
                ps.fingerprint = None;
                Ok(Some(ps))
            },
        )
        .expect_err("unstable fingerprint: None scan must fail instead of committing");
        assert_eq!(unstable_calls, CTL_ON_PRESCAN_MAX_ATTEMPTS);
        assert!(err_unstable.contains("unstable fingerprint"));
        let unchanged = load_state(&conv_dir).unwrap().unwrap();
        assert_eq!(unchanged.enabled_override, Some(false));
        assert_eq!(unchanged.session_epoch, 7);

        // 3. Exhausting retries when transcript mutates every time fails cleanly & leaves state unchanged!
        let mut churn_calls = 0usize;
        let err_churn = enable_conversation_with_prescan(
            &data,
            conv_id,
            &conv_dir,
            CTL_ON_PRESCAN_MAX_ATTEMPTS,
            |path, two_phase, user_hash| {
                churn_calls += 1;
                let ps = transcript::prescan_tail_seed(path, two_phase, user_hash)?;
                write_step(path, 10 + churn_calls as i64, "Continuous churn", true);
                Ok(ps)
            },
        )
        .expect_err("exhausted retries must return error");
        assert_eq!(churn_calls, CTL_ON_PRESCAN_MAX_ATTEMPTS);
        assert!(err_churn.contains("aborted after 3 attempt(s)"));
        let still_off = load_state(&conv_dir).unwrap().unwrap();
        assert_eq!(still_off.enabled_override, Some(false));
        assert_eq!(still_off.session_epoch, 7);
    }

    #[cfg(unix)]
    #[test]
    fn ctl_reset_keeps_failed_cleanup_sessions_durable_and_removes_only_confirmed_deletes() {
        use crate::state::SessionHandle;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let tid_ok = "019b0000-0000-7000-8000-000000000001";
        let tid_fail = "019b0000-0000-7000-8000-000000000002";
        let fail_flag = tmp.path().join("fail_second.flag");
        fs::write(&fail_flag, "1").unwrap();

        let fake_codex = tmp.path().join("fake-codex-reset");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "delete" ]; then
  if [ "$3" = "{tid_fail}" ] && [ -f "{fail_flag}" ]; then
    echo "transient sqlite busy error" >&2
    exit 1
  fi
  exit 0
fi
exit 0
"#,
            fail_flag = fail_flag.display()
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            data.join("advisor.toml"),
            format!(
                "backend = \"codex\"\n[backends.codex]\nbin = {:?}\n",
                fake_codex.to_string_lossy()
            ),
        )
        .unwrap();

        let conv_id = "conv-sf4-reset";
        let conv_dir = conversation_dir(&data, conv_id);
        let mut st = State {
            conv_id: conv_id.into(),
            workspace_root: ws.to_string_lossy().into_owned(),
            backend_session: Some(SessionHandle {
                backend: "codex".into(),
                session_id: tid_fail.into(),
                ..SessionHandle::default()
            }),
            sessions_to_cleanup: vec![SessionHandle {
                backend: "codex".into(),
                session_id: tid_ok.into(),
                ..SessionHandle::default()
            }],
            ..State::default()
        };
        persist_state(&conv_dir, &mut st).unwrap();

        let target = ConvTarget {
            conv: Some(conv_id.into()),
            latest: false,
            data_dir: Some(data.clone()),
        };

        // First reset: tid_ok succeeds & is removed; tid_fail fails & stays durable in sessions_to_cleanup!
        cmd_reset(&data, &target).expect("ctl reset should succeed even when one delete fails");
        let st1 = load_state(&conv_dir).unwrap().unwrap();
        assert!(st1.backend_session.is_none());
        assert_eq!(st1.sessions_to_cleanup.len(), 1);
        assert_eq!(st1.sessions_to_cleanup[0].session_id, tid_fail);

        // Once transient failure resolves, a subsequent reset deletes tid_fail & empties the queue!
        fs::remove_file(&fail_flag).unwrap();
        cmd_reset(&data, &target).expect("second ctl reset should finish cleanup");
        let st2 = load_state(&conv_dir).unwrap().unwrap();
        assert!(st2.sessions_to_cleanup.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn ctl_on_drains_session_cleanup_queue_while_holding_reviewer_lock() {
        use crate::state::SessionHandle;
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let tid_old = "019b0000-0000-7000-8000-0000000000c1";
        let started_flag = tmp.path().join("delete_started.flag");
        let allow_finish_flag = tmp.path().join("allow_finish.flag");
        let fake_codex = tmp.path().join("fake-codex-ctl-on-lock");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "delete" ]; then
  : > "{started}"
  i=0
  while [ ! -f "{allow}" ] && [ "$i" -lt 600 ]; do
    sleep 0.02
    i=$((i + 1))
  done
  exit 0
fi
exit 0
"#,
            started = started_flag.display(),
            allow = allow_finish_flag.display()
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            data.join("advisor.toml"),
            format!(
                "backend = \"codex\"\n[backends.codex]\nbin = {:?}\n",
                fake_codex.to_string_lossy()
            ),
        )
        .unwrap();

        let conv_id = "conv-sf-r7-ctl-on-lock";
        let conv_dir = conversation_dir(&data, conv_id);
        let mut st = State {
            conv_id: conv_id.into(),
            workspace_root: ws.to_string_lossy().into_owned(),
            enabled_override: Some(false),
            backend_session: Some(SessionHandle {
                backend: "codex".into(),
                session_id: tid_old.into(),
                ..SessionHandle::default()
            }),
            ..State::default()
        };
        persist_state(&conv_dir, &mut st).unwrap();

        let data_bg = data.clone();
        let conv_dir_bg = conv_dir.clone();
        let worker = thread::spawn(move || {
            enable_conversation_with_prescan(
                &data_bg,
                conv_id,
                &conv_dir_bg,
                CTL_ON_PRESCAN_MAX_ATTEMPTS,
                transcript::prescan_tail_seed,
            )
        });

        // Wait until `codex delete --force` is actively executing inside `ctl on`
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        while !started_flag.exists()
            && !worker.is_finished()
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        if !started_flag.exists() {
            let _ = fs::write(&allow_finish_flag, "abort");
            let res = worker.join();
            panic!("expected ctl on to invoke codex delete --force (worker result: {res:?})");
        }

        // SF-R7: `reviewer.lock` MUST STILL BE HELD while `ctl on` drains `sessions_to_cleanup`
        // so a newly handed-off reviewer can NEVER run concurrently and double-drain/double-count!
        let lock_probe = ReviewerLockGuard::try_acquire(&conv_dir, 1, Duration::from_millis(5))
            .expect("try_acquire should not error");
        assert!(
            lock_probe.is_none(),
            "reviewer.lock MUST remain held while ctl on drains session cleanup queue"
        );

        // Release the delete script and confirm `ctl on` finishes cleanly with empty queue
        fs::write(&allow_finish_flag, "go").unwrap();
        let transitioned = worker.join().unwrap().expect("ctl on should succeed");
        assert!(transitioned);
        let st_after = load_state(&conv_dir).unwrap().unwrap();
        assert_eq!(st_after.enabled_override, Some(true));
        assert!(st_after.backend_session.is_none());
        assert!(st_after.sessions_to_cleanup.is_empty());
    }
}
