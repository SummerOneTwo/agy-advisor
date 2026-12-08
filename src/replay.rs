use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use uuid::Uuid;

use crate::backend::{HostEnv, ReviewOutcome, ReviewRequest, create_backend};
use crate::config::{Config, SessionMode, ensure_private_dir, resolve_data_dir};
use crate::context::LoadedContext;
use crate::model;
use crate::outbox::Outbox;
use crate::probe::discover_local_transcripts;
use crate::prompt::{self, UpdateRenderInput};
use crate::state::{ModelPref, State};
use crate::transcript;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Default)]
pub struct ReplaySummary {
    pub sessions_scanned: usize,
    pub subagents_detected: usize,
    pub total_lines: u64,
    pub total_parse_errors: u64,
    pub total_rewinds: usize,
    pub total_batches: usize,
    pub total_meaningful_steps: u64,
    pub total_rendered_bytes: usize,
}

pub fn dry_render_single_transcript(
    transcript_path: &Path,
    cfg: &Config,
    summary: &mut ReplaySummary,
) -> Result<Vec<String>, String> {
    let tmp_root =
        TempDirGuard(env::temp_dir().join(format!("agy-replay-{}", Uuid::new_v4().simple())));
    let ob = Outbox::new(&tmp_root.0);
    let _ = ob.ensure_dirs();

    summary.sessions_scanned += 1;
    if transcript::detect_subagent(transcript_path) == Some(true) {
        summary.subagents_detected += 1;
    }

    let mut seed_st = State::default();
    transcript::seed_state_from_tail(&mut seed_st, transcript_path)?;

    let mut st = State::default();
    let report = transcript::sync_transcript(&mut st, &ob, transcript_path)?;
    summary.total_lines += report.lines_scanned;
    summary.total_parse_errors += report.parse_errors;
    summary.total_rewinds += report.rewinds.len();

    let mut rendered_batches = Vec::new();
    let mut cursor = st.review_cursor.clone();
    loop {
        let batch = transcript::read_batch(&cursor, &st.dead_ranges, transcript_path, cfg)?;
        let advanced = batch.end_offset > cursor.byte_offset;
        if batch.meaningful_steps > 0 {
            summary.total_batches += 1;
            summary.total_meaningful_steps += batch.meaningful_steps as u64;
            summary.total_rendered_bytes += batch.rendered_text.len();
            rendered_batches.push(batch.rendered_text);
        }
        cursor = batch.next_cursor;
        if !advanced || !batch.capped_mid_stream {
            break;
        }
    }

    Ok(rendered_batches)
}

pub fn run_replay(
    transcript_opt: Option<&Path>,
    scan_all_local: bool,
    dry_render: bool,
    backend_opt: Option<&str>,
    model_opt: Option<&str>,
    effort_opt: Option<&str>,
) -> Result<(), String> {
    let data_dir = resolve_data_dir(None);
    let loaded_cfg = Config::load(&data_dir, None);
    let cfg = &loaded_cfg.config;

    if scan_all_local {
        let t0 = Instant::now();
        let files = discover_local_transcripts();
        if files.is_empty() {
            println!("No local transcripts found under ~/.gemini/antigravity/brain/");
            return Ok(());
        }
        let mut sum = ReplaySummary::default();
        for f in &files {
            dry_render_single_transcript(f, cfg, &mut sum)?;
        }
        println!(
            "Dry-replay sweep complete in {:.2}s:",
            t0.elapsed().as_secs_f64()
        );
        println!("  sessions_scanned   : {}", sum.sessions_scanned);
        println!("  subagents_detected : {}", sum.subagents_detected);
        println!("  total_lines        : {}", sum.total_lines);
        println!("  parse_errors       : {}", sum.total_parse_errors);
        println!("  rewinds_detected   : {}", sum.total_rewinds);
        println!("  rendered_batches   : {}", sum.total_batches);
        println!("  meaningful_steps   : {}", sum.total_meaningful_steps);
        println!("  rendered_bytes     : {}", sum.total_rendered_bytes);
        return Ok(());
    }

    let tr_path =
        transcript_opt.ok_or_else(|| "pass --transcript <path> or --scan-all-local".to_string())?;
    if !tr_path.is_file() {
        return Err(format!("transcript not found: {}", tr_path.display()));
    }

    if dry_render {
        let mut sum = ReplaySummary::default();
        let batches = dry_render_single_transcript(tr_path, cfg, &mut sum)?;
        println!(
            "Dry-render {} ({} lines, {} rewinds, {} batches, {} meaningful steps):",
            tr_path.display(),
            sum.total_lines,
            sum.total_rewinds,
            sum.total_batches,
            sum.total_meaningful_steps
        );
        for (i, b) in batches.iter().enumerate() {
            println!("\n=== Batch #{} ({} bytes) ===\n{}", i + 1, b.len(), b);
        }
        return Ok(());
    }

    // Live `--transcript-only` offline evaluation inside an isolated RAII empty TempDir (docs/development.md)
    let eval_root =
        TempDirGuard(env::temp_dir().join(format!("agy-eval-{}", Uuid::new_v4().simple())));
    let empty_ws = eval_root.0.join("empty_ws");
    let conv_dir = eval_root.0.join("conv");
    ensure_private_dir(&empty_ws).map_err(|e| format!("create empty_ws: {e}"))?;
    ensure_private_dir(&conv_dir).map_err(|e| format!("create conv: {e}"))?;

    let mut eval_cfg = cfg.clone();
    eval_cfg.backends.codex.session_mode = SessionMode::Ephemeral;
    let backend_id = backend_opt.unwrap_or(eval_cfg.backend.as_str());
    let backend = create_backend(backend_id)?;
    let host_env = HostEnv {
        data_dir: data_dir.clone(),
        workspace_root: empty_ws.clone(),
        cfg: eval_cfg.clone(),
    };

    let ob = Outbox::new(&conv_dir);
    let _ = ob.ensure_dirs();
    let mut st = State::default();
    if model_opt.is_some() || effort_opt.is_some() {
        st.model_overrides.insert(
            backend_id.to_string(),
            ModelPref {
                model: model_opt.map(str::to_string),
                allow_unlisted: true,
                effort: effort_opt.map(str::to_string),
            },
        );
    }
    let resolved = model::resolve_for_backend(backend.as_ref(), &host_env, &loaded_cfg, &st);

    transcript::sync_transcript(&mut st, &ob, tr_path)?;
    let mut cursor = st.review_cursor.clone();
    let mut run_seq = 0u64;
    let mut total_notes = 0usize;
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let t_all = Instant::now();
    let noop_spawn = |_| {};

    loop {
        let batch = transcript::read_batch(&cursor, &st.dead_ranges, tr_path, &eval_cfg)?;
        let advanced = batch.end_offset > cursor.byte_offset;
        if batch.meaningful_steps > 0 {
            run_seq += 1;
            let is_final = !batch.capped_mid_stream;
            let update_in = UpdateRenderInput {
                batch: &batch,
                is_final,
                pending_notes: &[],
                receipts: &[],
                reconcile_note: None,
                rewind: None,
                digest: None,
                ephemeral_prior_notes: &[],
                focus: Some(
                    "Offline --transcript-only evaluation replay: judge ONLY from the transcript excerpt; DO NOT inspect files on the host filesystem (they may reflect a different point in time).",
                ),
                state: &st,
                workspace_root: &empty_ws,
                cfg: &eval_cfg,
            };
            let full_prompt = prompt::compose_full_prompt(
                true,
                "NO filesystem tools (transcript-only offline replay; do not read host files)",
                &LoadedContext::default(),
                &update_in,
            );

            match backend.review(ReviewRequest {
                env: &host_env,
                conv_dir: &conv_dir,
                run_seq,
                session: None,
                model: resolved.model.clone(),
                effort: resolved.effort.clone(),
                prompt: &full_prompt,
                timeout: eval_cfg.backend_timeout(backend.id()),
                expected_generation: 0,
                on_spawn: &noop_spawn,
            }) {
                ReviewOutcome::Succeeded(res) => {
                    total_in += res.usage.input_tokens;
                    total_out += res.usage.output_tokens;
                    total_notes += res.output.notes.len();
                    println!(
                        "Batch #{run_seq} OK ({:.1}s, tok={}in/{}out, notes={}):",
                        res.elapsed_ms as f64 / 1000.0,
                        res.usage.input_tokens,
                        res.usage.output_tokens,
                        res.output.notes.len()
                    );
                    for n in res.output.notes {
                        println!("  - [{}] {}", n.severity.as_str(), n.note);
                    }
                }
                ReviewOutcome::Failed(e) => {
                    return Err(format!(
                        "replay batch #{run_seq} failed ({:?}): {}",
                        e.kind, e.message
                    ));
                }
                ReviewOutcome::Preempted { .. } => {
                    return Err(format!("replay batch #{run_seq} unexpectedly preempted"));
                }
            }
        }
        cursor = batch.next_cursor;
        if !advanced || !batch.capped_mid_stream {
            break;
        }
    }

    println!(
        "\nReplay evaluation complete ({run_seq} batches in {:.1}s, model={}, effort={}, tok={}in/{}out, total_notes={total_notes}).",
        t_all.elapsed().as_secs_f64(),
        resolved.model.as_deref().unwrap_or("(default)"),
        resolved.effort.as_deref().unwrap_or("(default)"),
        total_in,
        total_out
    );
    Ok(())
}
