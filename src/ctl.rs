use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use crate::backend::{HostEnv, create_backend};
use crate::config::{
    Config, Severity, create_private_file, ensure_private_dir, open_private_rw, remove_toml_key,
    resolve_data_dir, upsert_toml_value,
};
use crate::doctor::{collect_doctor_report, format_doctor_report};
use crate::guard::AdvisorEmissionGuard;
use crate::hook::{ReconcileContext, reconcile_active_attempt};
use crate::model;
use crate::obs;
use crate::outbox::{Outbox, SelectedNote, is_card_live_readonly};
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

fn cmd_toggle(data_dir: &Path, target: &ConvTarget, enable: bool) -> Result<(), String> {
    let (conv_id, conv_dir) = resolve_conversation(data_dir, target)?;

    if enable {
        // Fast idempotent check under `state.lock`: if conversation is already effectively
        // enabled, return a pure no-op without waiting on `reviewer.lock` or wiping Finals,
        // WIP concern charges, immunity, or rotating an active healthy session!
        let pre_info = {
            let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
            match load_state(&conv_dir)? {
                None => {
                    let mut st = State {
                        conv_id: conv_id.clone(),
                        workspace_root: env::current_dir()
                            .unwrap_or_else(|_| PathBuf::from("."))
                            .to_string_lossy()
                            .to_string(),
                        enabled_override: Some(true),
                        ..State::default()
                    };
                    persist_state(&conv_dir, &mut st)?;
                    println!("Advisor turned ON for conversation {conv_id}.");
                    return Ok(());
                }
                Some(st) => {
                    let ws = current_workspace_for_state(Some(&st));
                    let cfg = Config::load(data_dir, Some(&ws)).config;
                    if st.effective_enabled(&cfg) {
                        println!("Advisor is already ON for conversation {conv_id}.");
                        return Ok(());
                    }
                    (
                        st.transcript_path.clone(),
                        st.two_phase_plan_mode,
                        st.last_user_input_sha256.clone(),
                    )
                }
            }
        };

        // Transitioning disabled -> enabled:
        // 1. Pre-scan transcript tail OUTSIDE locks first (avoiding holding state.lock on large files).
        let (tr_path_hint, two_phase_hint, user_hash_hint) = pre_info;
        let pre_scanned = if !tr_path_hint.is_empty() {
            let tr = PathBuf::from(&tr_path_hint);
            transcript::prescan_tail_seed(&tr, two_phase_hint, &user_hash_hint)?
        } else {
            None
        };

        // 2. Acquire locks in canonical order `reviewer.lock -> state.lock` (matching `cmd_reset` Phase 2).
        let rev_lock = ReviewerLockGuard::acquire_blocking(&conv_dir, Duration::from_secs(10))?;
        let transition_res = (|| -> Result<Option<(PathBuf, bool)>, String> {
            let _slock = StateLockGuard::acquire(&conv_dir, CTL_LOCK_TIMEOUT)?;
            let mut st = load_state(&conv_dir)?.unwrap_or_else(|| State {
                conv_id: conv_id.clone(),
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
                return Ok(None);
            }

            let outbox = Outbox::new(&conv_dir);
            let empty_report = crate::transcript::SyncReport::default();
            // Propagate reconcile errors cleanly (never swallow!).
            let _ = reconcile_active_attempt(
                &conv_dir,
                &mut st,
                &outbox,
                &empty_report,
                ReconcileContext::ControlOn,
            )?;

            // Re-verify transcript len/mtime under lock before applying pre-scanned tail seed;
            // propagate any read/seed error BEFORE mutating state so state is never half-wiped.
            if !st.transcript_path.is_empty() {
                let tr = PathBuf::from(&st.transcript_path);
                let live_fp = transcript::transcript_fingerprint(&tr)?;
                let reuse_prescan = pre_scanned.and_then(|ps| {
                    let same_path = st.transcript_path == tr_path_hint;
                    let same_mode = ps.two_phase_input == st.two_phase_plan_mode;
                    let same_fp = ps.fingerprint.is_some() && ps.fingerprint == live_fp;
                    (same_path && same_mode && same_fp).then_some(ps)
                });
                if let Some(scanned) = reuse_prescan {
                    transcript::apply_prescanned_tail_seed(&mut st, scanned);
                } else if let Some(rescanned) = transcript::prescan_tail_seed(
                    &tr,
                    st.two_phase_plan_mode,
                    &st.last_user_input_sha256,
                )? {
                    transcript::apply_prescanned_tail_seed(&mut st, rescanned);
                }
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
            persist_state(&conv_dir, &mut st)?;
            Ok(Some((ws, has_cleanups)))
        })();

        let _ = reviewer::release_reviewer_lock_and_handoff(
            rev_lock, false, data_dir, &conv_id, &conv_dir, None, None, true,
        );
        let transitioned = transition_res?;
        match transitioned {
            None => {
                println!("Advisor is already ON for conversation {conv_id}.");
            }
            Some((ws, has_cleanups)) => {
                if has_cleanups {
                    let loaded = Config::load(data_dir, Some(&ws));
                    let host_env = HostEnv {
                        data_dir: data_dir.to_path_buf(),
                        workspace_root: ws,
                        cfg: loaded.config,
                    };
                    reviewer::drain_session_cleanup_queue(&conv_dir, &host_env);
                }
                println!("Advisor turned ON for conversation {conv_id}.");
            }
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

fn copy_scrubbed(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_file() {
        return Ok(());
    }
    let raw_bytes = fs::read(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let scrubbed = safety::scrub(&raw);
    let mut f = create_private_file(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    f.write_all(scrubbed.as_bytes())
        .map_err(|e| format!("write {}: {e}", dst.display()))?;
    Ok(())
}

/// Filter `global-error.jsonl` to entries with no `conv_id` or matching `conv_id` /
/// `sanitize_conv_id(conv_id)`, capped to the last 200 entries and scrubbed for secrets.
fn copy_filtered_global_errors(src: &Path, dst: &Path, conv_id: &str) -> Result<(), String> {
    if !src.is_file() {
        return Ok(());
    }
    let raw_bytes = fs::read(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let sanitized = sanitize_conv_id(conv_id);
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let include = match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => match v.get("conv_id") {
                None | Some(serde_json::Value::Null) => true,
                Some(serde_json::Value::String(s)) => {
                    s.is_empty() || s == conv_id || s == &sanitized
                }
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
    let out_dir = out_opt.unwrap_or_else(|| {
        data_dir
            .join("diag")
            .join(format!("diag-{}-{}", sanitize_conv_id(&conv_id), now_ms()))
    });
    ensure_private_dir(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;

    let st_opt = load_state(&conv_dir)?;
    let ws = current_workspace_for_state(st_opt.as_ref());

    // 1. Doctor report (fast offline checks)
    let doc = collect_doctor_report(None, Some(data_dir), &ws, true);
    let doc_text = safety::scrub(&format_doctor_report(&doc));
    create_private_file(&out_dir.join("doctor.txt"))
        .and_then(|mut f| f.write_all(doc_text.as_bytes()))
        .map_err(|e| format!("write doctor.txt: {e}"))?;

    // 2. Effective merged config summary
    let loaded = Config::load(data_dir, Some(&ws));
    let cfg_toml = toml::to_string_pretty(&loaded.config).unwrap_or_default();
    let cfg_scrubbed = safety::scrub(&cfg_toml);
    create_private_file(&out_dir.join("effective_config.toml"))
        .and_then(|mut f| f.write_all(cfg_scrubbed.as_bytes()))
        .map_err(|e| format!("write effective_config.toml: {e}"))?;

    // 3. Scrubbed state, guard, and all 4 JSONL streams (global-error filtered to this conv)
    copy_filtered_global_errors(
        &data_dir.join("global-error.jsonl"),
        &out_dir.join("global-error.jsonl"),
        &conv_id,
    )?;
    for fname in [
        "state.json",
        "guard.json",
        "hook.jsonl",
        "reviewer.jsonl",
        "advisor.jsonl",
    ] {
        copy_scrubbed(&conv_dir.join(fname), &out_dir.join(fname))?;
    }

    // 4. Up to 3 latest normal runs + 3 latest fault (.err.) runs, all scrubbed!
    let src_run = conv_dir.join("run");
    if let Ok(entries) = fs::read_dir(&src_run) {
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
        ensure_private_dir(&dst_run).map_err(|e| format!("create {}: {e}", dst_run.display()))?;
        for (_, paths) in normal
            .into_iter()
            .rev()
            .take(3)
            .chain(faults.into_iter().rev().take(3))
        {
            for p in paths {
                if let Some(fname) = p.file_name() {
                    copy_scrubbed(&p, &dst_run.join(fname))?;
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
    let phase2_res = (|| -> Result<(PathBuf, Vec<crate::state::SessionHandle>), String> {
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
        let to_clean = st.take_sessions_to_cleanup();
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
        Ok((ws, to_clean))
    })();

    // Release reviewer.lock via unified handoff (wrote_heartbeat = false) so any new post-reset
    // work or Pending FinalTarget that arrived while reset held reviewer.lock is never orphaned!
    let _ = reviewer::release_reviewer_lock_and_handoff(
        rev_lock, false, data_dir, &conv_id, &conv_dir, None, None, true,
    );
    let (ws, sessions_to_clean) = phase2_res?;

    let loaded = Config::load(data_dir, Some(&ws));
    let env_ctx = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws,
        cfg: loaded.config,
    };
    for sess in sessions_to_clean {
        if let Ok(be) = create_backend(&sess.backend) {
            be.end_session(&env_ctx, &sess);
        }
    }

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
