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
use crate::outbox::Outbox;
use crate::prompt::{self, UpdateRenderInput};
use crate::safety;
use crate::state::{
    Boundary, ProcRef, Receipt, ReviewerLockGuard, Rewind, State, StateLockGuard,
    conversation_dir, current_proc_ref, load_state, now_ms, persist_state, remove_heartbeat,
    safe_kill_proc_group, touch_heartbeat,
};
use crate::transcript::{self, TranscriptBatch};

const STATE_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const MAX_IDLE_TICKS: u32 = 8;

/// Main detached reviewer daemon loop implementing DESIGN.md §6.1–§6.2.
pub fn run_reviewer_daemon(data_dir: &Path, conv_id: &str) -> Result<(), String> {
    let conv_dir = conversation_dir(data_dir, conv_id);
    let outbox = Outbox::new(&conv_dir);
    let _ = outbox.ensure_dirs();

    loop {
        // Level-1 lock: 3 × 2ms micro-retry avoids transient Hook `try_lock_shared` probe window
        let Some(_rev_lock) =
            ReviewerLockGuard::try_acquire(&conv_dir, 3, Duration::from_millis(2))?
        else {
            obs::log_reviewer(&conv_dir, "lock_contended_exit", "already_running", json!({}));
            return Ok(());
        };

        let my_proc = current_proc_ref();
        obs::log_reviewer(
            &conv_dir,
            "reviewer_start",
            "acquired_lock",
            json!({ "pid": my_proc.pid }),
        );

        // Reap any orphaned backend process group recorded by a previously crashed reviewer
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
            let active_backend_id = snap.active_backend_id(cfg);
            let backend = match create_backend(active_backend_id) {
                Ok(b) => b,
                Err(e) => {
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

            let transcript_path = PathBuf::from(&snap.transcript_path);
            let batch = transcript::read_batch(
                &snap.review_cursor,
                &snap.dead_ranges,
                &transcript_path,
                cfg,
            )?;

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

            // CRITICAL safeguard (§6.1): when `final_needed == true`, NEVER break early on
            // min_batch_steps / review_mode / max_reviews_per_turn, preventing infinite re-enter loops!
            if !is_final && !final_needed {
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

            let failed = execute_single_review(
                &conv_dir,
                &outbox,
                &host_env,
                &loaded_cfg,
                backend.as_ref(),
                &transcript_path,
                &batch,
                is_final,
                None,
            )?;

            if failed {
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

        let has_more_work = {
            let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
            if let Some(st) = load_state(&conv_dir)? {
                let ws_root = PathBuf::from(&st.workspace_root);
                let loaded = Config::load(
                    data_dir,
                    (!st.workspace_root.is_empty()).then_some(ws_root.as_path()),
                );
                let cfg = &loaded.config;
                let final_pending = st.final_boundary.is_some_and(|fb| {
                    fb.generation == st.generation && !st.is_final_review_done(fb)
                });
                let new_turn_work = cfg.review_mode == ReviewMode::Turn
                    && st.meta.byte_offset > st.review_cursor.byte_offset
                    && st.reviews_this_turn < cfg.max_reviews_per_turn
                    && exit_reason == "idle_timeout";
                st.effective_enabled(cfg)
                    && st.health.can_run(now_ms())
                    && (final_pending || new_turn_work)
            } else {
                false
            }
        };

        if !has_more_work {
            obs::log_reviewer(&conv_dir, "reviewer_exit", exit_reason, json!({}));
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

    let snap = {
        let _slock = StateLockGuard::acquire(&conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(&conv_dir)?
            .ok_or_else(|| "no advisor state found for this conversation yet".to_string())?;
        let transcript_path = PathBuf::from(&st.transcript_path);
        let report = transcript::sync_transcript(&mut st, &outbox, &transcript_path)?;
        persist_state(&conv_dir, &mut st)?;
        outbox.drop_files(&report.invalidated_pending);
        st
    };

    let ws_root = PathBuf::from(&snap.workspace_root);
    let loaded_cfg = Config::load(
        data_dir,
        (!snap.workspace_root.is_empty()).then_some(ws_root.as_path()),
    );
    let cfg = &loaded_cfg.config;
    let backend = create_backend(snap.active_backend_id(cfg))?;
    let host_env = HostEnv {
        data_dir: data_dir.to_path_buf(),
        workspace_root: ws_root,
        cfg: cfg.clone(),
    };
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
        &transcript_path,
        &batch,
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
    transcript_path: &Path,
    batch: &TranscriptBatch,
    is_final: bool,
    focus: Option<&str>,
) -> Result<bool, String> {
    let audit = execute_single_review_returning_audit(
        conv_dir,
        outbox,
        host_env,
        loaded_cfg,
        backend,
        transcript_path,
        batch,
        is_final,
        focus,
    )?;
    Ok(audit.outcome == "failed")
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
    transcript_path: &Path,
    batch: &TranscriptBatch,
    is_final: bool,
    focus: Option<&str>,
) -> Result<AdvisorAudit, String> {
    let cfg = &host_env.cfg;

    // Step 1: Take snapshot & pop causal signals under state.lock
    let prep = {
        let _slock = StateLockGuard::acquire(conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared during review".to_string())?;

        // Apply deferred guard reset if Hook triggered a large rewind rotation
        if std::mem::replace(&mut st.needs_guard_reset, false) {
            let mut g = AdvisorEmissionGuard::load(conv_dir);
            g.reset();
            let _ = g.save(conv_dir);
        }

        // Rotate session if active backend changed since last session
        if let Some(ref sess) = st.backend_session
            && sess.backend != backend.id()
        {
            let old = st.backend_session.take();
            st.session_to_cleanup = old;
            st.needs_context_digest = true;
            obs::log_reviewer(
                conv_dir,
                "session_rotate",
                "model_or_backend_switch",
                json!({ "new_backend": backend.id() }),
            );
        }

        let resolved_model = model::resolve_for_backend(backend, host_env, loaded_cfg, &st);
        let expected_gen = st.generation;
        let expected_b_epoch = st.branch_epoch;
        st.last_review_trigger_inv = st.invocation_count;
        if !is_final {
            st.reviews_this_turn = st.reviews_this_turn.saturating_add(1);
        }
        st.run_seq = st.run_seq.saturating_add(1);
        let run_seq = st.run_seq;

        let pending_notes = outbox.list_pending(expected_gen);
        let receipts = std::mem::take(&mut st.receipts);
        let reconcile = st.reconcile_note.take();
        let rewind = st.rewind.take();
        let want_digest = std::mem::replace(&mut st.needs_context_digest, false);
        let session_before = st.backend_session.clone();

        persist_state(conv_dir, &mut st)?;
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
        }
    };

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
        backend.caps().verification_tools_prompt,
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

    // Step 4: Commit outcome atomically under state.lock
    let (audit, session_to_clean_now) = {
        let _slock = StateLockGuard::acquire(conv_dir, STATE_LOCK_TIMEOUT)?;
        let mut st = load_state(conv_dir)?
            .ok_or_else(|| "state.json disappeared after backend review".to_string())?;
        st.backend_proc = None;
        let mut guard = AdvisorEmissionGuard::load(conv_dir);

        let (audit, retract_ids_to_unlink) = apply_outcome(
            conv_dir,
            &mut st,
            &mut guard,
            outbox,
            outcome,
            &prep,
            batch,
            is_final,
            &full_prompt,
            backend.id(),
            &model_label,
            &effort_label,
            cfg,
        )?;

        guard.save(conv_dir)?;
        persist_state(conv_dir, &mut st)?;

        // Phase 2 outbox unlink of retracted notes strictly AFTER persist_state succeeds
        if !retract_ids_to_unlink.is_empty() {
            let _ = outbox.retract_by_ids(prep.expected_gen, &retract_ids_to_unlink);
        }

        let to_clean = st.session_to_cleanup.take();
        if to_clean.is_some() {
            let _ = persist_state(conv_dir, &mut st);
        }
        (audit, to_clean)
    };

    if let Some(old_sess) = session_to_clean_now
        && let Ok(old_be) = create_backend(&old_sess.backend)
    {
        old_be.end_session(host_env, &old_sess);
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

fn restore_unconsumed_signals(state: &mut State, prep: &PreparedTurn) {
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
    if prep.want_digest {
        state.needs_context_digest = true;
    }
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
    prompt_text: &str,
    backend_id: &str,
    model_label: &str,
    effort_label: &str,
    cfg: &Config,
) -> Result<(AdvisorAudit, Vec<String>), String> {
    let mut audit = AdvisorAudit {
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
    };

    match outcome {
        ReviewOutcome::Preempted {
            run_id,
            killed_mid_flight,
            elapsed_ms,
        } => {
            audit.run_id = run_id;
            audit.outcome = "preempted".into();
            audit.elapsed_ms = elapsed_ms;
            restore_unconsumed_signals(state, prep);
            if killed_mid_flight {
                if let Some(old) = state.backend_session.take() {
                    state.session_to_cleanup = Some(old);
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
            Ok((audit, Vec::new()))
        }
        ReviewOutcome::Failed(err) => {
            audit.run_id = err.run_id;
            audit.outcome = "failed".into();
            audit.elapsed_ms = err.elapsed_ms;
            audit.error = Some(err.message.clone());
            restore_unconsumed_signals(state, prep);

            let is_rate_limit = err.kind == ReviewErrorKind::RateLimit;
            state
                .health
                .record_failure(now_ms(), err.message.clone(), is_rate_limit);

            if err.kind == ReviewErrorKind::SessionInvalidOrOverflow {
                if let Some(old) = state.backend_session.take() {
                    state.session_to_cleanup = Some(old);
                }
                guard.reset();
                state.needs_context_digest = true;
                obs::log_reviewer(conv_dir, "session_rotate", "context_overflow", json!({}));
            }
            Ok((audit, Vec::new()))
        }
        ReviewOutcome::Succeeded(res) => {
            audit.run_id = res.run_id.clone();
            audit.elapsed_ms = res.elapsed_ms;
            audit.readonly_tools = res.usage.readonly_tools;
            audit.input_tokens = res.usage.input_tokens;
            audit.cached_tokens = res.usage.cached_tokens;
            audit.output_tokens = res.usage.output_tokens;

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
                audit.outcome = "discarded_stale_generation".into();
                state.backend_session = res.session;
                state.reconcile_note = Some(format!(
                    "Your prior reply for steps {}–{} was discarded due to a concurrent continuation (gen {} -> {}); re-raise any issue that still holds.",
                    batch.first_step, batch.last_step, prep.expected_gen, state.generation
                ));
                for n in res.output.notes {
                    audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::DiscardedStaleGeneration {
                            expected_gen: prep.expected_gen,
                            current_gen: state.generation,
                        },
                    });
                }
                return Ok((audit, Vec::new()));
            }

            // Case 2: Rewind occurred while batch was in-flight and overlaps dead_ranges:
            // keep warm session alive, discard potentially polluted notes, leave cursor to re-read clean prefix!
            if state.branch_epoch != prep.expected_b_epoch
                && let Some(dr) =
                    state.first_intersecting_dead_range(batch.start_offset, batch.end_offset)
            {
                audit.outcome = "discarded_dead_branch_overlap".into();
                state.backend_session = res.session;
                if dr.start <= batch.start_offset && state.review_cursor.byte_offset < dr.end {
                    // Pure dead-branch batch: skip directly past dead range end
                    state.review_cursor.byte_offset = dr.end;
                }
                state.reconcile_note = Some(
                    "Your prior batch overlapped steps discarded by a user rewind; its notes were dropped. Only review the live steps that follow."
                        .to_string(),
                );
                for n in res.output.notes {
                    audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::DiscardedDeadBranchOverlap {
                            expected_epoch: prep.expected_b_epoch,
                            current_epoch: state.branch_epoch,
                        },
                    });
                }
                return Ok((audit, Vec::new()));
            }

            // Case 3: Output-only quarantine check across all returned notes (DESIGN.md §10.3)
            if let Some((_bad_note, rule)) = res.output.notes.iter().find_map(|n| {
                safety::check_output_only_quarantine(&n.note, prompt_text).map(|r| (n, r))
            }) {
                audit.outcome = "quarantined".into();
                audit.error = Some(format!("output-only quarantine matched rule: {rule}"));
                obs::mark_run_as_fault(&conv_dir.join("run"), &res.run_id);
                for n in res.output.notes {
                    audit.raw_notes.push(AuditedNote {
                        severity: n.severity,
                        note_preview: safety::truncate_utf8(&n.note, 140).to_string(),
                        disposition: NoteDisposition::QuarantinedOutputOnly {
                            rule: rule.to_string(),
                        },
                    });
                }

                if let Some(old) = state.backend_session.take().or(res.session) {
                    state.session_to_cleanup = Some(old);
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

                // After 2 consecutive quarantines on the same batch, advance cursor to avoid infinite loop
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
                return Ok((audit, Vec::new()));
            }

            // Case 4: Valid review batch -> commit retract_ids, guard, outbox, cursor, and rotation checks
            state.consecutive_quarantines = 0;
            state.health.record_success();
            state.backend_session = res.session;
            audit.outcome = "succeeded".into();

            let pending_now = outbox.list_pending(prep.expected_gen);
            let mut valid_retracts = Vec::new();
            for rid in &res.output.retract_ids {
                if pending_now.iter().any(|p| &p.note.id == rid) {
                    valid_retracts.push(rid.clone());
                    state.record_receipt(rid.clone(), "retracted", batch.last_step, None);
                }
            }
            audit.retracted_ids = valid_retracts.clone();

            let guarded = guard.admit(res.output.notes, cfg.max_notes_per_update);
            let source_step = if batch.last_step >= 0 {
                batch.last_step
            } else {
                state.branch_max_step.max(0)
            };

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
                            state.turn_settled,
                        );
                        let nid = outbox_note.id.clone();
                        if state.turn_settled {
                            outbox.enqueue_card(&outbox_note)?;
                            state.record_receipt(nid.clone(), "carded_late", source_step, None);
                            NoteDisposition::QueuedCardsLate { note_id: nid }
                        } else {
                            outbox.enqueue_pending(&outbox_note)?;
                            NoteDisposition::QueuedPending { note_id: nid }
                        }
                    }
                };
                audit.raw_notes.push(AuditedNote {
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

            // Proactive session rotation check (DESIGN.md §7.4)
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
                state.session_to_cleanup = state.backend_session.take();
                guard.reset();
                state.needs_context_digest = true;
                obs::log_reviewer(
                    conv_dir,
                    "session_rotate",
                    reason,
                    json!({ "reviews": reviews, "last_input_tokens": last_input_tokens }),
                );
            }

            Ok((audit, valid_retracts))
        }
    }
}
