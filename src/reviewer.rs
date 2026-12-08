use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde_json::json;

use crate::backend::{
    AdvisorBackend, HostEnv, ReviewErrorKind, ReviewOutcome, ReviewRequest, create_backend,
};
use crate::config::{Config, LogLevel, ReviewMode, SessionMode};
use crate::context;
use crate::guard::{AdvisorEmissionGuard, GuardDecision};
use crate::model::{self, ResolvedModelSelection};
use crate::obs::{self, AdvisorAudit, AuditedNote, NoteDisposition};
use crate::outbox::{Outbox, OutboxNote};
use crate::prompt::{self, UpdateRenderInput};
use crate::safety;
use crate::state::{
    Boundary, ProcRef, Receipt, ReviewerLockGuard, Rewind, State, StateLockGuard, conversation_dir,
    current_proc_ref, load_state, now_ms, persist_state, remove_heartbeat, safe_kill_proc_group,
    touch_heartbeat,
};
use crate::transcript::{self, TranscriptBatch};

const STATE_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const MAX_IDLE_TICKS: u32 = 8;

/// Main detached reviewer daemon loop implementing docs/reviewer.md.
pub fn run_reviewer_daemon(data_dir: &Path, conv_id: &str) -> Result<(), String> {
    let conv_dir = conversation_dir(data_dir, conv_id);
    let outbox = Outbox::new(&conv_dir);
    let _ = outbox.ensure_dirs();

    loop {
        let Some(_rev_lock) =
            ReviewerLockGuard::try_acquire(&conv_dir, 3, Duration::from_millis(2))?
        else {
            obs::log_reviewer(
                &conv_dir,
                "lock_contended_exit",
                "already_running",
                json!({}),
            );
            return Ok(());
        };

        let my_proc = current_proc_ref();
        obs::log_reviewer(
            &conv_dir,
            "reviewer_start",
            "acquired_lock",
            json!({ "pid": my_proc.pid }),
        );

        let stale_proc = {
            let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
            if let Some(mut st) = load_state(&conv_dir)? {
                let stale = st.backend_proc.take();
                st.reviewer_proc = Some(my_proc);
                let _ = persist_state(&conv_dir, &mut st);
                stale
            } else {
                None
            }
        };
        if let Some(stale) = stale_proc {
            let killed = safe_kill_proc_group(stale);
            obs::log_reviewer(
                &conv_dir,
                "reap_stale_backend",
                if killed { "killed" } else { "already_dead" },
                json!({ "pid": stale.pid }),
            );
        }

        let mut idle_ticks = 0u32;
        let mut transient_failures = 0u32;
        let mut last_scanned_end_offset = 0u64;
        let mut last_scanned_branch_epoch = 0u64;
        let exit_reason: &'static str;

        loop {
            touch_heartbeat(&conv_dir);

            let (snap, session_to_clean) = {
                let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
                let Some(mut st) = load_state(&conv_dir)? else {
                    exit_reason = "missing_state";
                    break;
                };
                let to_clean = st.session_to_cleanup.take();
                if to_clean.is_some() {
                    let _ = persist_state(&conv_dir, &mut st);
                }
                (st, to_clean)
            };

            let ws_root = PathBuf::from(&snap.workspace_root);
            let loaded_cfg = Config::load(
                data_dir,
                (!snap.workspace_root.is_empty()).then_some(ws_root.as_path()),
            );
            let cfg = &loaded_cfg.config;
            let host_env = HostEnv {
                data_dir: data_dir.to_path_buf(),
                workspace_root: ws_root.clone(),
                cfg: cfg.clone(),
            };

            if let Some(old_sess) = session_to_clean
                && let Ok(old_be) = create_backend(&old_sess.backend)
            {
                old_be.end_session(&host_env, &old_sess);
            }

            if !snap.effective_enabled(cfg) || !snap.health.can_run(now_ms()) {
                exit_reason = "disabled_or_unhealthy";
                break;
            }

            let active_backend_id = snap.active_backend_id(cfg);
            let backend = match create_backend(active_backend_id) {
                Ok(b) => b,
                Err(e) => {
                    // Record health failure so post-unlock double-check never spins at 100% CPU
                    if let Ok(_slock) = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)
                        && let Ok(Some(mut st)) = load_state(&conv_dir)
                    {
                        st.health.record_failure(now_ms(), e.clone(), false);
                        let _ = persist_state(&conv_dir, &mut st);
                    }
                    obs::log_reviewer(
                        &conv_dir,
                        "backend_init_error",
                        "unsupported_backend",
                        json!({ "backend": active_backend_id, "error": e }),
                    );
                    exit_reason = "disabled_or_unhealthy";
                    break;
                }
            };

            let transcript_path = PathBuf::from(&snap.transcript_path);
            let batch = transcript::read_batch(
                &snap.review_cursor,
                &snap.dead_ranges,
                &transcript_path,
                cfg,
            )?;
            last_scanned_end_offset = batch.end_offset;
            last_scanned_branch_epoch = snap.branch_epoch;

            let final_needed = snap.final_boundary.is_some_and(|fb| {
                fb.generation == snap.generation && !snap.is_final_review_done(fb)
            });

            if batch.meaningful_steps == 0 && !final_needed {
                if batch.end_offset > snap.review_cursor.byte_offset {
                    let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
                    if let Some(mut st) = load_state(&conv_dir)?
                        && st.branch_epoch == snap.branch_epoch
                        && st.review_cursor.byte_offset == snap.review_cursor.byte_offset
                    {
                        st.review_cursor = batch.next_cursor.clone();
                        st.prune_dead_ranges_before(batch.end_offset);
                        let _ = persist_state(&conv_dir, &mut st);
                    }
                }
                idle_ticks += 1;
                if cfg.log_level == LogLevel::Debug {
                    obs::log_reviewer(
                        &conv_dir,
                        "idle_tick",
                        "no_new_steps",
                        json!({ "tick": idle_ticks }),
                    );
                }
                if idle_ticks >= MAX_IDLE_TICKS {
                    exit_reason = "idle_timeout";
                    break;
                }
                thread::sleep(IDLE_POLL_INTERVAL);
                continue;
            }
            idle_ticks = 0;

            let is_final = !batch.capped_mid_stream
                && ((final_needed
                    && snap
                        .final_boundary
                        .is_some_and(|fb| batch.end_offset >= fb.transcript_size))
                    || batch.ends_with_yield_response);

            // Prevent infinite empty-batch backend loop if final_boundary points beyond missing/truncated file
            if final_needed
                && !is_final
                && batch.meaningful_steps == 0
                && batch.end_offset == snap.review_cursor.byte_offset
            {
                let file_len = std::fs::metadata(&transcript_path)
                    .map(|m| m.len())
                    .unwrap_or(0);
                let unfulfillable = !transcript_path.exists()
                    || snap
                        .final_boundary
                        .is_some_and(|fb| file_len < fb.transcript_size);
                if unfulfillable {
                    if let Ok(_slock) = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)
                        && let Ok(Some(mut st)) = load_state(&conv_dir)
                    {
                        st.final_boundary = None;
                        let _ = persist_state(&conv_dir, &mut st);
                    }
                    exit_reason = "unfulfillable_final_boundary";
                    break;
                }
                thread::sleep(IDLE_POLL_INTERVAL);
                continue;
            }

            if !is_final && !final_needed {
                if snap.in_plan_mode {
                    exit_reason = "in_plan_mode";
                    break;
                }
                if !cfg.review_pure_chat && snap.turn_substantive_tools == 0 {
                    exit_reason = "pure_chat_skipped";
                    break;
                }
                if cfg.review_mode == ReviewMode::AgentEnd {
                    exit_reason = "review_mode_agent_end";
                    break;
                }
                if batch.meaningful_steps < cfg.min_batch_steps {
                    exit_reason = "min_batch_steps_not_met";
                    break;
                }
                if snap.reviews_this_turn >= cfg.max_reviews_per_turn {
                    exit_reason = "max_reviews_per_turn";
                    break;
                }
            }

            // Skip pure-chat yield turns when `review_pure_chat == false` and Stop didn't request a final review
            if !final_needed && !cfg.review_pure_chat && snap.turn_substantive_tools == 0 {
                exit_reason = "pure_chat_skipped";
                break;
            }

            obs::log_reviewer(
                &conv_dir,
                "batch_scan",
                if is_final { "final_batch" } else { "wip_batch" },
                json!({
                    "cursor_offset": batch.start_offset,
                    "end_offset": batch.end_offset,
                    "skipped_dead_bytes": batch.skipped_dead_bytes,
                    "meaningful_steps": batch.meaningful_steps,
                    "skipped_control_or_meta": batch.skipped_control_or_meta_steps,
                    "capped_mid_stream": batch.capped_mid_stream,
                    "final_needed": final_needed,
                    "is_final": is_final
                }),
            );

            let outcome_kind = execute_single_review(
                &conv_dir,
                &outbox,
                &host_env,
                &loaded_cfg,
                backend.as_ref(),
                &snap,
                &transcript_path,
                &batch,
                is_final,
                false,
                None,
            )?;

            if outcome_kind == "preempted" {
                // Immediately release reviewer.lock so `ctl reset` / `ctl off` / Stop continuation
                // never blocks waiting for a preempted daemon to start another backend call.
                exit_reason = "preempted";
                break;
            } else if outcome_kind == "failed" {
                transient_failures += 1;
                thread::sleep(Duration::from_millis(if transient_failures == 1 {
                    1000
                } else {
                    3000
                }));
            } else {
                transient_failures = 0;
            }
        }

        // Release reviewer.lock and perform post-unlock state double-check to eliminate lost wakeups!
        remove_heartbeat(&conv_dir);
        drop(_rev_lock);

        let never_reenter = matches!(
            exit_reason,
            "disabled_or_unhealthy"
                | "missing_state"
                | "unfulfillable_final_boundary"
                | "preempted"
        );
        let has_more_work = if never_reenter {
            false
        } else {
            let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
            if let Some(st) = load_state(&conv_dir)? {
                let ws_root = PathBuf::from(&st.workspace_root);
                let loaded = Config::load(
                    data_dir,
                    (!st.workspace_root.is_empty()).then_some(ws_root.as_path()),
                );
                let cfg = &loaded.config;
                let transcript_exists =
                    !st.transcript_path.is_empty() && Path::new(&st.transcript_path).is_file();
                let final_pending = transcript_exists
                    && st.final_boundary.is_some_and(|fb| {
                        fb.generation == st.generation && !st.is_final_review_done(fb)
                    });
                let new_bytes_or_rewind = st.meta.byte_offset > last_scanned_end_offset
                    || st.branch_epoch != last_scanned_branch_epoch;
                let allow_turn_reenter = transcript_exists
                    && new_bytes_or_rewind
                    && matches!(
                        exit_reason,
                        "idle_timeout"
                            | "min_batch_steps_not_met"
                            | "pure_chat_skipped"
                            | "in_plan_mode"
                    );
                let new_turn_work = cfg.review_mode == ReviewMode::Turn
                    && !st.in_plan_mode
                    && allow_turn_reenter
                    && st.meta.byte_offset > st.review_cursor.byte_offset
                    && st.reviews_this_turn < cfg.max_reviews_per_turn
                    && (cfg.review_pure_chat || st.turn_substantive_tools > 0);
                st.effective_enabled(cfg)
                    && st.health.can_run(now_ms())
                    && (final_pending || new_turn_work)
            } else {
                false
            }
        };

        if !has_more_work {
            obs::log_reviewer(&conv_dir, "reviewer_exit", exit_reason, json!({}));
            // Opportunistic throttled background GC (at most once every 12h, after releasing reviewer.lock)
            let gc_days = Config::load(data_dir, None).config.gc_days;
            let _ = crate::ctl::maybe_run_auto_gc(data_dir, gc_days, conv_id);
            return Ok(());
        }
        obs::log_reviewer(
            &conv_dir,
            "double_check_reenter",
            "new_work_arrived_during_unlock",
            json!({ "prev_exit_reason": exit_reason }),
        );
    }
}

/// On-demand synchronous review triggered by `/advisor ask [focus]`.
/// Always delivers notes into `outbox/cards/` per docs/operations.md.
pub fn run_on_demand_review(
    data_dir: &Path,
    conv_id: &str,
    focus: Option<&str>,
) -> Result<AdvisorAudit, String> {
    let conv_dir = conversation_dir(data_dir, conv_id);
    let outbox = Outbox::new(&conv_dir);
    outbox.ensure_dirs()?;

    let _rev_lock = ReviewerLockGuard::acquire_blocking(&conv_dir, Duration::from_secs(60))?;
    touch_heartbeat(&conv_dir);

    let (snap, stale_sess) = {
        let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(&conv_dir)?
            .ok_or_else(|| "no advisor state found for this conversation yet".to_string())?;
        let transcript_path = PathBuf::from(&st.transcript_path);
        let report = transcript::sync_transcript(&mut st, &outbox, &transcript_path)?;
        let to_clean = st.session_to_cleanup.take();
        persist_state(&conv_dir, &mut st)?;
        outbox.drop_files(&report.invalidated_pending);
        (st, to_clean)
    };

    let ws_root = PathBuf::from(&snap.workspace_root);
    let loaded_cfg = Config::load(
        data_dir,
        (!snap.workspace_root.is_empty()).then_some(ws_root.as_path()),
    );
    let cfg = &loaded_cfg.config;
    let host_env = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws_root,
        cfg: cfg.clone(),
    };
    if let Some(old) = stale_sess
        && let Ok(old_be) = create_backend(&old.backend)
    {
        old_be.end_session(&host_env, &old);
    }

    let backend = create_backend(snap.active_backend_id(cfg))?;
    let transcript_path = PathBuf::from(&snap.transcript_path);
    let batch = transcript::read_batch(
        &snap.review_cursor,
        &snap.dead_ranges,
        &transcript_path,
        cfg,
    )?;

    let audit = execute_single_review_returning_audit(
        &conv_dir,
        &outbox,
        &host_env,
        &loaded_cfg,
        backend.as_ref(),
        &snap,
        &transcript_path,
        &batch,
        true,
        true,
        focus,
    )?;
    remove_heartbeat(&conv_dir);
    Ok(audit)
}

#[allow(clippy::too_many_arguments)]
fn execute_single_review(
    conv_dir: &Path,
    outbox: &Outbox,
    host_env: &HostEnv,
    loaded_cfg: &crate::config::LoadedConfig,
    backend: &dyn AdvisorBackend,
    state_snap: &State,
    transcript_path: &Path,
    batch: &TranscriptBatch,
    is_final: bool,
    force_cards: bool,
    focus: Option<&str>,
) -> Result<String, String> {
    let audit = execute_single_review_returning_audit(
        conv_dir,
        outbox,
        host_env,
        loaded_cfg,
        backend,
        state_snap,
        transcript_path,
        batch,
        is_final,
        force_cards,
        focus,
    )?;
    Ok(audit.outcome)
}

struct PreparedTurn {
    expected_gen: u64,
    expected_b_epoch: u64,
    run_seq: u64,
    pending_notes: Vec<crate::outbox::SelectedNote>,
    receipts: Vec<Receipt>,
    reconcile: Option<String>,
    rewind: Option<Rewind>,
    want_digest: bool,
    session_before: Option<crate::state::SessionHandle>,
    resolved_model: ResolvedModelSelection,
    state_snapshot: State,
}

#[allow(clippy::too_many_arguments)]
fn execute_single_review_returning_audit(
    conv_dir: &Path,
    outbox: &Outbox,
    host_env: &HostEnv,
    loaded_cfg: &crate::config::LoadedConfig,
    backend: &dyn AdvisorBackend,
    state_snap: &State,
    transcript_path: &Path,
    batch: &TranscriptBatch,
    is_final: bool,
    force_cards: bool,
    focus: Option<&str>,
) -> Result<AdvisorAudit, String> {
    let cfg = &host_env.cfg;
    let caps = backend.caps();

    // Resolve model & effort OUTSIDE `state.lock` (Invariant 6: never spawn `codex debug models` under state.lock!)
    let resolved_model = model::resolve_for_backend(backend, host_env, loaded_cfg, state_snap);

    // Step 1: Take snapshot & pop causal signals under state.lock
    let (prep, pre_cleanup_session) = {
        let _slock = StateLockGuard::acquire(conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared during review".to_string())?;

        if std::mem::replace(&mut st.needs_guard_reset, false) {
            let mut g = AdvisorEmissionGuard::load(conv_dir);
            g.reset();
            let _ = g.save(conv_dir);
        }

        // Rotate session on backend switch OR on model/effort switch when backend cannot hot-switch
        let should_rotate = st.backend_session.as_ref().and_then(|sess| {
            if sess.backend != backend.id() {
                Some("backend_switch")
            } else if !caps.model_switch_on_resume && sess.model != resolved_model.model {
                Some("model_switch_no_hot_resume")
            } else if !caps.effort_switch_on_resume && sess.effort != resolved_model.effort {
                Some("effort_switch_no_hot_resume")
            } else {
                None
            }
        });
        let mut pre_cleanup = st.session_to_cleanup.take();
        if let Some(reason) = should_rotate {
            if let Some(old) = st.backend_session.take() {
                pre_cleanup = Some(old);
            }
            let mut g = AdvisorEmissionGuard::load(conv_dir);
            g.reset();
            let _ = g.save(conv_dir);
            st.needs_context_digest = true;
            obs::log_reviewer(
                conv_dir,
                "session_rotate",
                reason,
                json!({ "backend": backend.id() }),
            );
        }

        let expected_gen = st.generation;
        let expected_b_epoch = st.branch_epoch;
        st.last_review_trigger_inv = st.invocation_count;
        if !is_final {
            st.reviews_this_turn = st.reviews_this_turn.saturating_add(1);
        }
        st.run_seq = st.run_seq.saturating_add(1);
        let run_seq = st.run_seq;

        let pending_notes = outbox.list_undelivered(expected_gen);
        let receipts = std::mem::take(&mut st.receipts);
        let reconcile = st.reconcile_note.take();
        let rewind = st.rewind.take();
        let want_digest = std::mem::replace(&mut st.needs_context_digest, false);
        let session_before = st.backend_session.clone();

        persist_state(conv_dir, &mut st)?;
        (
            PreparedTurn {
                expected_gen,
                expected_b_epoch,
                run_seq,
                pending_notes,
                receipts,
                reconcile,
                rewind,
                want_digest,
                session_before,
                resolved_model,
                state_snapshot: st,
            },
            pre_cleanup,
        )
    };

    // Clean up any rotated session OUTSIDE state.lock BEFORE invoking the backend
    if let Some(old_sess) = pre_cleanup_session
        && let Ok(old_be) = create_backend(&old_sess.backend)
    {
        old_be.end_session(host_env, &old_sess);
    }

    // Step 2: Compose prompt outside state.lock
    let is_ephemeral =
        backend.id() == "codex" && cfg.backends.codex.session_mode == SessionMode::Ephemeral;
    let is_fresh_session = prep.session_before.is_none() || is_ephemeral;

    let digest_text = if prep.want_digest || is_ephemeral || focus.is_some() {
        let d = transcript::build_tail_digest(
            transcript_path,
            batch.start_offset,
            &prep.state_snapshot.dead_ranges,
            16_384,
            cfg,
        );
        (!d.is_empty()).then_some(d)
    } else {
        None
    };

    let ephemeral_prior_notes: Vec<String> = if is_ephemeral {
        outbox
            .list_delivered()
            .into_iter()
            .take(8)
            .map(|n| format!("[{}] {}", n.note.severity.as_str(), n.note.note))
            .collect()
    } else {
        Vec::new()
    };

    let redact_globs = cfg.build_redact_globset();
    let loaded_ctx = if is_fresh_session {
        context::load_context(&host_env.data_dir, &host_env.workspace_root, &redact_globs)
    } else {
        context::LoadedContext::default()
    };

    let update_in = UpdateRenderInput {
        batch,
        is_final,
        pending_notes: &prep.pending_notes,
        receipts: &prep.receipts,
        reconcile_note: prep.reconcile.as_deref(),
        rewind: prep.rewind,
        digest: digest_text.as_deref(),
        ephemeral_prior_notes: &ephemeral_prior_notes,
        focus,
        state: &prep.state_snapshot,
        workspace_root: &host_env.workspace_root,
        cfg,
    };

    let full_prompt = prompt::compose_full_prompt(
        is_fresh_session,
        caps.verification_tools_prompt,
        &loaded_ctx,
        &update_in,
    );

    let model_label = prep
        .resolved_model
        .model
        .clone()
        .unwrap_or_else(|| "default".to_string());
    let effort_label = prep
        .resolved_model
        .effort
        .clone()
        .unwrap_or_else(|| "default".to_string());

    obs::log_reviewer(
        conv_dir,
        "backend_invoke_start",
        if is_fresh_session { "new" } else { "resume" },
        json!({
            "run_seq": prep.run_seq,
            "backend": backend.id(),
            "model": model_label,
            "model_source": prep.resolved_model.model_source,
            "effort": effort_label,
            "effort_clamped_from": prep.resolved_model.effort_clamped_from,
            "prompt_bytes": full_prompt.len(),
            "steps": [batch.first_step, batch.last_step],
            "is_final": is_final
        }),
    );

    let on_spawn = |proc_ref: ProcRef| {
        if let Ok(_slock) = StateLockGuard::acquire(conv_dir, Duration::from_millis(200))
            && let Ok(Some(mut st)) = load_state(conv_dir)
        {
            st.backend_proc = Some(proc_ref);
            let _ = persist_state(conv_dir, &mut st);
        }
    };

    // Step 3: Invoke pluggable backend (outside state.lock!)
    let outcome = backend.review(ReviewRequest {
        env: host_env,
        conv_dir,
        run_seq: prep.run_seq,
        session: prep.session_before.clone(),
        model: prep.resolved_model.model.clone(),
        effort: prep.resolved_model.effort.clone(),
        prompt: &full_prompt,
        timeout: cfg.backend_timeout(backend.id()),
        expected_generation: prep.expected_gen,
        on_spawn: &on_spawn,
    });

    // Step 4: Commit state atomically under state.lock, strictly obeying Invariant 5
    // (persist guard.json + state.json FIRST, then apply all outbox enqueues/retracts!).
    let (audit, sessions_to_clean_now) = {
        let _slock = StateLockGuard::acquire(conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared after backend review".to_string())?;
        st.backend_proc = None;
        let mut guard = AdvisorEmissionGuard::load(conv_dir);

        let plan = apply_outcome(
            conv_dir,
            &mut st,
            &mut guard,
            outbox,
            outcome,
            &prep,
            batch,
            is_final,
            force_cards,
            &full_prompt,
            backend.id(),
            &model_label,
            &effort_label,
            cfg,
        );

        let mut cleanup_list = plan.extra_sessions_to_cleanup;
        if let Some(s) = st.session_to_cleanup.take() {
            cleanup_list.push(s);
        }

        // Phase 1: persist guard.json & state.json atomically BEFORE mutating outbox!
        guard.save(conv_dir)?;
        persist_state(conv_dir, &mut st)?;

        // Phase 2: apply all outbox writes/retracts while still holding state.lock so any
        // waking Stop hook acquires state.lock AFTER all outbox files are visible on disk!
        for n in &plan.pending_to_enqueue {
            let _ = outbox.enqueue_pending(n);
        }
        for n in &plan.cards_to_enqueue {
            let _ = outbox.enqueue_card(n);
        }
        if !plan.cards_to_enqueue.is_empty() {
            outbox.prune_cards(50);
        }
        if !plan.retract_ids_to_unlink.is_empty() {
            let _ = outbox.retract_by_ids(prep.expected_gen, &plan.retract_ids_to_unlink);
        }

        (plan.audit, cleanup_list)
    };

    for old_sess in sessions_to_clean_now {
        if let Ok(old_be) = create_backend(&old_sess.backend) {
            old_be.end_session(host_env, &old_sess);
        }
    }

    obs::log_reviewer(
        conv_dir,
        "backend_invoke_end",
        &audit.outcome,
        json!({
            "run_id": audit.run_id,
            "elapsed_ms": audit.elapsed_ms,
            "readonly_tools": audit.readonly_tools,
            "input_tokens": audit.input_tokens,
            "output_tokens": audit.output_tokens,
            "raw_notes": audit.raw_notes.len(),
            "error": audit.error
        }),
    );
    obs::append_advisor_audit(conv_dir, &audit);
    obs::prune_runs_and_delivered(conv_dir, cfg.keep_normal_runs, cfg.keep_failed_runs, 200);

    Ok(audit)
}

fn restore_unconsumed_signals(state: &mut State, prep: &PreparedTurn, restore_reconcile: bool) {
    if !prep.receipts.is_empty() {
        let mut combined = prep.receipts.clone();
        combined.extend(std::mem::take(&mut state.receipts));
        if combined.len() > 64 {
            let excess = combined.len() - 64;
            combined.drain(0..excess);
        }
        state.receipts = combined;
    }
    if let Some(rw) = prep.rewind {
        let merged = state
            .rewind
            .map(|cur| cur.to_step.min(rw.to_step))
            .unwrap_or(rw.to_step);
        state.rewind = Some(Rewind { to_step: merged });
    }
    if restore_reconcile
        && state.reconcile_note.is_none()
        && let Some(ref rec) = prep.reconcile
    {
        state.reconcile_note = Some(rec.clone());
    }
    if prep.want_digest {
        state.needs_context_digest = true;
    }
}

/// Safely adopt `res_session` ONLY if a concurrent large rewind did not already invalidate/schedule
/// cleanup for the session while this batch was in flight (prevents resurrecting a deleted thread!).
fn adopt_session_unless_invalidated(
    state: &mut State,
    res_session: Option<crate::state::SessionHandle>,
    extra_cleanup: &mut Vec<crate::state::SessionHandle>,
) {
    let invalidated_mid_flight = state.needs_guard_reset
        || state.session_to_cleanup.is_some() && state.backend_session.is_none();
    if invalidated_mid_flight {
        if let Some(s) = res_session {
            let already_queued = state
                .session_to_cleanup
                .as_ref()
                .is_some_and(|c| c.session_id == s.session_id);
            if !already_queued {
                extra_cleanup.push(s);
            }
        }
    } else {
        state.backend_session = res_session;
    }
}

struct OutcomePlan {
    audit: AdvisorAudit,
    pending_to_enqueue: Vec<OutboxNote>,
    cards_to_enqueue: Vec<OutboxNote>,
    retract_ids_to_unlink: Vec<String>,
    extra_sessions_to_cleanup: Vec<crate::state::SessionHandle>,
}

#[allow(clippy::too_many_arguments)]
fn apply_outcome(
    conv_dir: &Path,
    state: &mut State,
    guard: &mut AdvisorEmissionGuard,
    outbox: &Outbox,
    outcome: ReviewOutcome,
    prep: &PreparedTurn,
    batch: &TranscriptBatch,
    is_final: bool,
    force_cards: bool,
    prompt_text: &str,
    backend_id: &str,
    model_label: &str,
    effort_label: &str,
    cfg: &Config,
) -> OutcomePlan {
    let mut plan = OutcomePlan {
        audit: AdvisorAudit {
            ts_ms: now_ms(),
            pid: std::process::id(),
            run_id: String::new(),
            backend: backend_id.to_string(),
            model: model_label.to_string(),
            effort: effort_label.to_string(),
            effort_clamped_from: prep.resolved_model.effort_clamped_from.clone(),
            turn: state.human_turn_seq,
            generation: prep.expected_gen,
            step_first: batch.first_step,
            step_last: batch.last_step,
            is_final,
            outcome: String::new(),
            elapsed_ms: 0,
            readonly_tools: 0,
            input_tokens: 0,
            cached_tokens: 0,
            output_tokens: 0,
            retracted_ids: Vec::new(),
            raw_notes: Vec::new(),
            error: None,
        },
        pending_to_enqueue: Vec::new(),
        cards_to_enqueue: Vec::new(),
        retract_ids_to_unlink: Vec::new(),
        extra_sessions_to_cleanup: Vec::new(),
    };

    match outcome {
        ReviewOutcome::Preempted {
            run_id,
            killed_mid_flight,
            elapsed_ms,
        } => {
            plan.audit.run_id = run_id;
            plan.audit.outcome = "preempted".into();
            plan.audit.elapsed_ms = elapsed_ms;
            restore_unconsumed_signals(state, prep, !killed_mid_flight);
            if killed_mid_flight {
                if let Some(old) = state.backend_session.take() {
                    plan.extra_sessions_to_cleanup.push(old);
                }
                guard.reset();
                state.needs_context_digest = true;
                obs::log_reviewer(conv_dir, "session_rotate", "killed_mid_flight", json!({}));
            } else {
                state.reconcile_note = Some(format!(
                    "Your prior reply for steps {}–{} was superseded by a concurrent continuation and not delivered; re-raise any issue that still applies.",
                    batch.first_step, batch.last_step
                ));
            }
            plan
        }
        ReviewOutcome::Failed(err) => {
            plan.audit.run_id = err.run_id;
            plan.audit.outcome = "failed".into();
            plan.audit.elapsed_ms = err.elapsed_ms;
            plan.audit.error = Some(err.message.clone());

            let rotate = err.kind == ReviewErrorKind::SessionInvalidOrOverflow;
            restore_unconsumed_signals(state, prep, !rotate);

            let is_rate_limit = err.kind == ReviewErrorKind::RateLimit;
            state
                .health
                .record_failure(now_ms(), err.message.clone(), is_rate_limit);

            if rotate {
                if let Some(old) = state.backend_session.take() {
                    plan.extra_sessions_to_cleanup.push(old);
                }
                guard.reset();
                state.needs_context_digest = true;
                obs::log_reviewer(conv_dir, "session_rotate", "context_overflow", json!({}));
            }
            plan
        }
        ReviewOutcome::Succeeded(res) => {
            plan.audit.run_id = res.run_id.clone();
            plan.audit.elapsed_ms = res.elapsed_ms;
            plan.audit.readonly_tools = res.usage.readonly_tools;
            plan.audit.input_tokens = res.usage.input_tokens;
            plan.audit.cached_tokens = res.usage.cached_tokens;
            plan.audit.output_tokens = res.usage.output_tokens;

            state.usage.total_reviews = state.usage.total_reviews.saturating_add(1);
            state.usage.input_tokens = state
                .usage
                .input_tokens
                .saturating_add(res.usage.input_tokens);
            state.usage.cached_tokens = state
                .usage
                .cached_tokens
                .saturating_add(res.usage.cached_tokens);
            state.usage.output_tokens = state
                .usage
                .output_tokens
                .saturating_add(res.usage.output_tokens);

            // Case 1: Generation changed concurrently (Stop -> continue or ctl off)
            if state.generation != prep.expected_gen {
                plan.audit.outcome = "discarded_stale_generation".into();
                adopt_session_unless_invalidated(
                    state,
                    res.session,
                    &mut plan.extra_sessions_to_cleanup,
                );
                state.reconcile_note = Some(format!(
                    "Your prior reply for steps {}–{} was discarded due to a concurrent continuation (gen {} -> {}); re-raise any issue that still holds.",
                    batch.first_step, batch.last_step, prep.expected_gen, state.generation
                ));
                for n in res.output.notes {
                    plan.audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::DiscardedStaleGeneration {
                            expected_gen: prep.expected_gen,
                            current_gen: state.generation,
                        },
                    });
                }
                return plan;
            }

            // Case 2: Rewind occurred while batch was in-flight and overlaps dead_ranges OR
            // crossed tail-seed boundary (advancing review_cursor ahead of batch.start_offset):
            // keep warm session (unless large-rewind invalidated it), discard notes, and leave
            // review_cursor untouched so the next read_batch skips dead_ranges with exact line_no!
            let overlapped_rewind = state.branch_epoch != prep.expected_b_epoch
                && (state
                    .first_intersecting_dead_range(batch.start_offset, batch.end_offset)
                    .is_some()
                    || state.review_cursor.byte_offset > batch.start_offset);
            if overlapped_rewind {
                plan.audit.outcome = "discarded_dead_branch_overlap".into();
                adopt_session_unless_invalidated(
                    state,
                    res.session,
                    &mut plan.extra_sessions_to_cleanup,
                );
                state.reconcile_note = Some(
                    "Your prior batch overlapped steps discarded by a user rewind; its notes were dropped. Only review the live steps that follow."
                        .to_string(),
                );
                for n in res.output.notes {
                    plan.audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::DiscardedDeadBranchOverlap {
                            expected_epoch: prep.expected_b_epoch,
                            current_epoch: state.branch_epoch,
                        },
                    });
                }
                return plan;
            }

            // Case 3: Output-only quarantine check across all returned notes (docs/security.md)
            if let Some((_bad_note, rule)) = res.output.notes.iter().find_map(|n| {
                safety::check_output_only_quarantine(&n.note, prompt_text).map(|r| (n, r))
            }) {
                plan.audit.outcome = "quarantined".into();
                plan.audit.error = Some(format!("output-only quarantine matched rule: {rule}"));
                obs::mark_run_as_fault(&conv_dir.join("run"), &res.run_id);
                for n in res.output.notes {
                    plan.audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::QuarantinedOutputOnly {
                            rule: rule.to_string(),
                        },
                    });
                }

                if let Some(old) = state.backend_session.take().or(res.session) {
                    plan.extra_sessions_to_cleanup.push(old);
                }
                guard.reset();
                state.needs_context_digest = true;
                state.consecutive_quarantines = state.consecutive_quarantines.saturating_add(1);
                obs::log_reviewer(
                    conv_dir,
                    "session_rotate",
                    "quarantine_hit",
                    json!({ "rule": rule, "consecutive": state.consecutive_quarantines }),
                );

                if state.consecutive_quarantines >= 2 {
                    state.consecutive_quarantines = 0;
                    state.review_cursor = batch.next_cursor.clone();
                    state.prune_dead_ranges_before(batch.end_offset);
                    if is_final && !batch.capped_mid_stream {
                        state.final_reviewed = Some(Boundary {
                            generation: prep.expected_gen,
                            transcript_size: batch.end_offset,
                        });
                    }
                }
                return plan;
            }

            // Case 4: Valid review batch -> stage outbox mutations (executed AFTER persist_state!)
            state.consecutive_quarantines = 0;
            state.health.record_success();
            adopt_session_unless_invalidated(
                state,
                res.session,
                &mut plan.extra_sessions_to_cleanup,
            );
            plan.audit.outcome = "succeeded".into();

            let pending_now = outbox.list_undelivered(prep.expected_gen);
            for rid in &res.output.retract_ids {
                if pending_now.iter().any(|p| &p.note.id == rid) {
                    plan.retract_ids_to_unlink.push(rid.clone());
                    state.record_receipt(rid.clone(), "retracted", batch.last_step, None);
                }
            }
            plan.audit.retracted_ids = plan.retract_ids_to_unlink.clone();

            let guarded = guard.admit(res.output.notes, cfg.max_notes_per_update);
            let source_step = if batch.last_step >= 0 {
                batch.last_step
            } else {
                state.branch_max_step.max(0)
            };
            let send_to_cards = force_cards || state.turn_settled;

            for item in guarded {
                let preview = safety::truncate_utf8(&item.note.note, 140).to_string();
                let disposition = match item.decision {
                    GuardDecision::DroppedEmptyOrPlatitude => {
                        NoteDisposition::DroppedEmptyOrPlatitude
                    }
                    GuardDecision::DroppedDuplicate(prev) => {
                        state.record_receipt(
                            "suppressed".into(),
                            "suppressed_duplicate",
                            source_step,
                            Some(preview.clone()),
                        );
                        NoteDisposition::DroppedDuplicate {
                            prev_severity: prev,
                        }
                    }
                    GuardDecision::DroppedBudgetOverflow => {
                        state.record_receipt(
                            "suppressed".into(),
                            "suppressed_budget",
                            source_step,
                            Some(preview.clone()),
                        );
                        NoteDisposition::DroppedBudgetOverflow
                    }
                    GuardDecision::Admitted => {
                        let outbox_note = Outbox::make_note(
                            state,
                            prep.expected_gen,
                            source_step,
                            item.note.severity,
                            item.note.note,
                            send_to_cards,
                        );
                        let nid = outbox_note.id.clone();
                        if send_to_cards {
                            plan.cards_to_enqueue.push(outbox_note);
                            state.record_receipt(nid.clone(), "carded_late", source_step, None);
                            NoteDisposition::QueuedCardsLate { note_id: nid }
                        } else {
                            plan.pending_to_enqueue.push(outbox_note);
                            NoteDisposition::QueuedPending { note_id: nid }
                        }
                    }
                };
                plan.audit.raw_notes.push(AuditedNote {
                    severity: item.note.severity,
                    note_preview: preview,
                    disposition,
                });
            }

            state.review_cursor = batch.next_cursor.clone();
            state.prune_dead_ranges_before(batch.end_offset);
            state.last_reviewed_was_wip = !is_final;
            if is_final && !batch.capped_mid_stream {
                state.final_reviewed = Some(Boundary {
                    generation: prep.expected_gen,
                    transcript_size: batch.end_offset,
                });
            }

            // Proactive session rotation check (docs/reviewer.md)
            let rotate_info = state.backend_session.as_ref().and_then(|sess| {
                let ctx_cap = prep
                    .resolved_model
                    .context_window
                    .map(|cw| (cw as f64 * 0.4) as u64)
                    .unwrap_or(u64::MAX);
                let token_limit = cfg.rotate_input_tokens.min(ctx_cap);
                let reason = if sess.last_input_tokens > token_limit {
                    Some("token_budget")
                } else if sess.reviews >= cfg.rotate_max_reviews {
                    Some("max_reviews")
                } else {
                    None
                };
                reason.map(|r| (r, sess.reviews, sess.last_input_tokens))
            });
            if let Some((reason, reviews, last_input_tokens)) = rotate_info {
                if let Some(old) = state.backend_session.take() {
                    plan.extra_sessions_to_cleanup.push(old);
                }
                guard.reset();
                state.needs_context_digest = true;
                obs::log_reviewer(
                    conv_dir,
                    "session_rotate",
                    reason,
                    json!({ "reviews": reviews, "last_input_tokens": last_input_tokens }),
                );
            }

            plan
        }
    }
}
