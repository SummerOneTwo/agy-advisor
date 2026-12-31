use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use uuid::Uuid;

use crate::backend::{HostEnv, ReviewOutcome, ReviewRequest, create_backend};
use crate::config::{Config, SessionMode, ensure_private_dir, resolve_data_dir};
use crate::context::{self, LoadedContext};
use crate::model;
use crate::outbox::Outbox;
use crate::probe::discover_local_transcripts;
use crate::prompt::{self, AuthoritativeMode, BatchBoundary, UpdateRenderInput};
use crate::state::{ModelPref, State};
use crate::transcript::{self, StepRange, TranscriptBatch};

/// RAII cleanup guard ONLY for program-created temporary directories (NEVER wrap user `--workspace`!).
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

pub struct RenderedReplayBatch {
    pub batch: TranscriptBatch,
    pub boundary: BatchBoundary,
}

fn collect_replay_batches(
    transcript_path: &Path,
    cfg: &Config,
    step_range: Option<StepRange>,
    workspace_root: Option<&Path>,
    summary: &mut ReplaySummary,
) -> Result<(State, Vec<RenderedReplayBatch>), String> {
    let tmp_root =
        TempDirGuard(env::temp_dir().join(format!("agy-replay-{}", Uuid::new_v4().simple())));
    let ob = Outbox::new(&tmp_root.0);
    let _ = ob.ensure_dirs();

    // Replay starts at byte zero. Keep the regular-file check without scanning the tail
    // to initialize a live review cursor that replay would discard.
    transcript::transcript_fingerprint(transcript_path)?;
    summary.sessions_scanned += 1;
    if transcript::detect_subagent(transcript_path) == Some(true) {
        summary.subagents_detected += 1;
    }

    let mut st = State::default();
    let report = transcript::sync_transcript(&mut st, &ob, transcript_path)?;
    summary.total_lines += report.lines_scanned;
    summary.total_parse_errors += report.parse_errors;
    summary.total_rewinds += report.rewinds.len();

    let mut rendered_batches = Vec::new();
    let mut cursor = st.review_cursor.clone();
    loop {
        let batch = transcript::read_batch_with_ceiling_in_workspace(
            &cursor,
            &st.dead_ranges,
            transcript_path,
            cfg,
            None,
            step_range,
            workspace_root,
        )?;
        let has_next_page = batch.capped_mid_stream && batch.end_offset > cursor.byte_offset;
        if has_next_page {
            cursor = batch.next_cursor.clone();
        }
        if batch.meaningful_steps > 0 {
            let boundary = prompt::classify_batch_boundary(
                &batch,
                AuthoritativeMode::OfflineReplay,
                None,
                None,
                st.generation,
                st.branch_epoch,
            );
            summary.total_batches += 1;
            summary.total_meaningful_steps += batch.meaningful_steps as u64;
            summary.total_rendered_bytes += batch.rendered_text.len();
            rendered_batches.push(RenderedReplayBatch { batch, boundary });
        }
        if !has_next_page {
            break;
        }
    }

    Ok((st, rendered_batches))
}

pub fn dry_render_single_transcript(
    transcript_path: &Path,
    cfg: &Config,
    summary: &mut ReplaySummary,
) -> Result<Vec<String>, String> {
    let (_, batches) = collect_replay_batches(transcript_path, cfg, None, None, summary)?;
    Ok(batches.into_iter().map(|b| b.batch.rendered_text).collect())
}

#[allow(clippy::too_many_arguments)]
pub fn run_replay(
    transcript_opt: Option<&Path>,
    scan_all_local: bool,
    dry_render: bool,
    step_range_opt: Option<&str>,
    workspace_opt: Option<&Path>,
    backend_opt: Option<&str>,
    model_opt: Option<&str>,
    effort_opt: Option<&str>,
) -> Result<(), String> {
    if scan_all_local && (step_range_opt.is_some() || workspace_opt.is_some()) {
        return Err(
            "--scan-all-local cannot be combined with --step-range or --workspace".to_string(),
        );
    }

    let parsed_range = match step_range_opt {
        Some(raw) => Some(StepRange::parse(raw)?),
        None => None,
    };

    let borrowed_workspace: Option<PathBuf> = match workspace_opt {
        Some(ws) => {
            if !ws.is_dir() {
                return Err(format!(
                    "--workspace is not an existing directory: {}",
                    ws.display()
                ));
            }
            let canon = fs::canonicalize(ws)
                .map_err(|e| format!("canonicalize --workspace {}: {e}", ws.display()))?;
            Some(canon)
        }
        None => None,
    };

    let data_dir = resolve_data_dir(None);
    let loaded_cfg = Config::load(&data_dir, borrowed_workspace.as_deref());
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
        let (_, batches) = collect_replay_batches(
            tr_path,
            cfg,
            parsed_range,
            borrowed_workspace.as_deref(),
            &mut sum,
        )?;
        println!(
            "Dry-render {} ({} lines, {} rewinds, {} batches, {} meaningful steps):",
            tr_path.display(),
            sum.total_lines,
            sum.total_rewinds,
            sum.total_batches,
            sum.total_meaningful_steps
        );
        if batches.is_empty()
            && let Some(r) = parsed_range
        {
            println!(
                "No live meaningful steps matched --step-range {}..{}.",
                r.start, r.end
            );
            return Ok(());
        }
        for (i, item) in batches.iter().enumerate() {
            println!(
                "\n=== Batch #{} (steps {}..{}, {} bytes, boundary={} [transcript-inferred]) ===\n{}",
                i + 1,
                item.batch.first_step,
                item.batch.max_step,
                item.batch.rendered_text.len(),
                item.boundary.as_label(),
                item.batch.rendered_text
            );
        }
        return Ok(());
    }

    // Isolated RAII TempDir owns ONLY program-created eval scratch dirs (NEVER user --workspace!)
    let eval_root =
        TempDirGuard(env::temp_dir().join(format!("agy-eval-{}", Uuid::new_v4().simple())));
    let conv_dir = eval_root.0.join("conv");
    ensure_private_dir(&conv_dir).map_err(|e| format!("create conv: {e}"))?;

    let effective_ws: PathBuf = if let Some(ref user_ws) = borrowed_workspace {
        user_ws.clone()
    } else {
        let empty_ws = eval_root.0.join("empty_ws");
        ensure_private_dir(&empty_ws).map_err(|e| format!("create empty_ws: {e}"))?;
        empty_ws
    };

    let mut eval_cfg = cfg.clone();
    eval_cfg.backends.codex.session_mode = SessionMode::Ephemeral;
    let backend_id = backend_opt.unwrap_or(eval_cfg.backend.as_str());
    let backend = create_backend(backend_id)?;
    let host_env = HostEnv {
        data_dir: data_dir.clone(),
        workspace_root: effective_ws.clone(),
        cfg: eval_cfg.clone(),
    };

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

    let mut sum = ReplaySummary::default();
    let (synced_st, batches) = collect_replay_batches(
        tr_path,
        &eval_cfg,
        parsed_range,
        borrowed_workspace.as_deref(),
        &mut sum,
    )?;
    if batches.is_empty()
        && let Some(r) = parsed_range
    {
        println!(
            "No live meaningful steps matched --step-range {}..{}.",
            r.start, r.end
        );
        return Ok(());
    }

    let redact_globs = eval_cfg.build_redact_globset();
    let (loaded_ctx, tools_prompt, focus_note) = if let Some(ref user_ws) = borrowed_workspace {
        (
            context::load_project_only_context(user_ws, &redact_globs),
            backend.caps().verification_tools_prompt,
            "Offline replay against provided read-only workspace snapshot: verify claims against this workspace only.",
        )
    } else {
        (
            LoadedContext::default(),
            "NO filesystem tools (transcript-only offline replay; do not read host files)",
            "Offline --transcript-only evaluation replay: judge ONLY from the transcript excerpt; DO NOT inspect files on the host filesystem (they may reflect a different point in time).",
        )
    };

    let mut run_seq = 0u64;
    let mut total_notes = 0usize;
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let t_all = Instant::now();
    let noop_spawn = |_| {};

    for item in batches {
        run_seq += 1;
        let update_in = UpdateRenderInput {
            batch: &item.batch,
            boundary: item.boundary,
            prepared_source_turn: item.batch.source_turn,
            remaining_live_concerns: eval_cfg.max_wip_concerns_per_turn,
            pending_notes: &[],
            inflight_notes: &[],
            receipts: &[],
            reconcile_note: None,
            rewind: None,
            digest: None,
            focus: Some(focus_note),
            state: &synced_st,
            workspace_root: &effective_ws,
            cfg: &eval_cfg,
        };
        let full_prompt = prompt::compose_full_prompt(true, tools_prompt, &loaded_ctx, &update_in);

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
                    "Batch #{run_seq} OK (steps {}..{}, boundary={}, {:.1}s, tok={}in/{}out, notes={}):",
                    item.batch.first_step,
                    item.batch.max_step,
                    item.boundary.as_label(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ReadFileRenderMode;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn seeded_replay_ranges_follow_the_live_branch_across_pages() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        for seed in 0..32 {
            let mut rng = fastrand::Rng::with_seed(seed);
            let mut rows = String::new();
            let mut live = Vec::new();
            for revision in 0..64 {
                // Edits append a new version of a step and replace the rest of the branch.
                if !live.is_empty() && rng.u8(..8) == 0 {
                    let rewind = rng.usize(1..=live.len().min(4));
                    live.truncate(live.len() - rewind);
                }
                let step = live.len();
                let (source, kind) = if step.is_multiple_of(2) {
                    ("USER_EXPLICIT", "USER_INPUT")
                } else {
                    ("MODEL", "PLANNER_RESPONSE")
                };
                let marker = format!("revision-{revision}");
                let repeats = if seed == 0 { 400 } else { rng.usize(..32) };
                let row = json!({
                    "step_index": step,
                    "source": source,
                    "type": kind,
                    "status": "DONE",
                    "content": format!("{marker} {}", "文🦀".repeat(repeats)),
                });
                rows.push_str(&row.to_string());
                rows.push('\n');
                live.push(marker);
            }
            fs::write(&path, rows).unwrap();

            let (start, end) = if seed == 0 {
                (0, live.len() - 1)
            } else {
                let start = rng.usize(..live.len());
                (start, rng.usize(start..live.len()))
            };
            let range = StepRange {
                start: start as i64,
                end: end as i64,
            };
            let mut summary = ReplaySummary::default();
            let (_, batches) =
                collect_replay_batches(&path, &cfg, Some(range), None, &mut summary).unwrap();
            let actual: Vec<_> = batches
                .iter()
                .flat_map(|item| item.batch.rendered_text.split_whitespace())
                .filter(|word| word.starts_with("revision-"))
                .collect();
            assert_eq!(actual, &live[start..=end], "seed {seed}, range {range:?}");
            assert_eq!(summary.total_meaningful_steps, actual.len() as u64);
            if seed == 0 {
                assert!(batches.len() > 1);
            }
        }
    }

    #[test]
    fn transcript_only_replay_with_none_workspace_never_emits_locator() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let real_file = ws.join("src/app.rs");
        let body = format!("REPLAY_HEAD_{}_REPLAY_TAIL", "r".repeat(3200));
        fs::write(&real_file, &body).unwrap();

        let tr = tmp.path().join("transcript.jsonl");
        let path_arg = serde_json::to_string(&real_file.to_string_lossy()).unwrap();
        let line0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInspect app\n</USER_REQUEST>"}"#;
        let line1 = format!(
            r#"{{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"read_file","args":{{"Path":{}}}}}]}}"#,
            serde_json::to_string(&path_arg).unwrap()
        );
        let line2 = format!(
            r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#,
            serde_json::to_string(&body).unwrap()
        );
        fs::write(&tr, format!("{line0}\n{line1}\n{line2}\n")).unwrap();

        let cfg = Config {
            read_file_render: ReadFileRenderMode::Locator,
            ..Config::default()
        };
        let mut sum = ReplaySummary::default();
        let rendered = dry_render_single_transcript(&tr, &cfg, &mut sum).unwrap();
        let combined = rendered.join("\n");
        assert!(
            !combined.contains("content omitted"),
            "transcript-only replay (workspace_root=None) MUST NEVER emit Locator:\n{combined}"
        );
        assert!(combined.contains("REPLAY_HEAD_"));
        assert!(combined.contains("_REPLAY_TAIL"));
    }
}
