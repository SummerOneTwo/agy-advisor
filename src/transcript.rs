use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::config::Config;
use crate::outbox::{Outbox, SelectedNote};
use crate::render::{
    FullTranscriptReader, RawStep, extract_user_request, is_control_command,
    is_non_substantive_tool, is_read_only_tool, render_step,
};
use crate::safety;
use crate::state::{ByteCursor, ByteRange, ReviewCursor, Rewind, State, sha256_hex};

const TAIL_SEED_WINDOWS: &[u64] = &[64 * 1024, 256 * 1024, 1024 * 1024];
const MAX_BATCH_RENDERED_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct RewindEvent {
    pub from_step: i64,
    pub to_step: i64,
    pub dead_range: Option<ByteRange>,
    pub popped_turns: usize,
    pub session_rotated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    pub lines_scanned: u64,
    pub parse_errors: u64,
    pub rewinds: Vec<RewindEvent>,
    /// Pending outbox files invalidated by rewinds; caller MUST unlink these ONLY AFTER
    /// `persist_state(&state)` succeeds (Invariant 5: persist before mutating outbox).
    pub invalidated_pending: Vec<SelectedNote>,
}

#[derive(Debug, Clone)]
pub struct TranscriptBatch {
    pub start_offset: u64,
    pub end_offset: u64,
    pub first_step: i64,
    pub last_step: i64,
    pub meaningful_steps: u32,
    pub skipped_dead_bytes: u64,
    pub skipped_control_or_meta_steps: u32,
    pub parse_errors: u64,
    pub ends_with_yield_response: bool,
    pub capped_mid_stream: bool,
    pub rendered_text: String,
    pub next_cursor: ReviewCursor,
}

/// Detect whether `transcript_path` belongs to an agent-spawned subagent (DESIGN.md §4.6).
pub fn detect_subagent(transcript_path: &Path) -> Option<bool> {
    let file = File::open(transcript_path).ok()?;
    let mut reader = BufReader::new(file);
    let mut first_line = Vec::new();
    let n = reader.read_until(b'\n', &mut first_line).ok()?;
    if n == 0 || !first_line.ends_with(b"\n") {
        return None;
    }
    let first_str = std::str::from_utf8(&first_line).ok()?;
    let step0: RawStep = serde_json::from_str(first_str).ok()?;
    let looks_like_subagent_step0 = step0.step_type == "SYSTEM_MESSAGE"
        && step0.source == "SYSTEM"
        && step0.content.contains("[Message]")
        && step0.content.contains("sender=");
    if !looks_like_subagent_step0 {
        return Some(false);
    }
    let mut buf = Vec::new();
    for _ in 0..32 {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) if buf.ends_with(b"\n") => {
                if let Ok(s) = std::str::from_utf8(&buf)
                    && let Ok(st) = serde_json::from_str::<RawStep>(s)
                    && st.step_type == "USER_INPUT"
                {
                    return Some(false);
                }
            }
            _ => break,
        }
    }
    Some(true)
}

fn scan_last_complete_line(path: &Path) -> Result<(u64, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = [0u8; 32 * 1024];
    let mut total_read = 0u64;
    let mut last_nl_offset = 0u64;
    let mut line_count = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            if b == b'\n' {
                line_count += 1;
                last_nl_offset = total_read + i as u64 + 1;
            }
        }
        total_read += n as u64;
    }
    Ok((last_nl_offset, line_count))
}

/// Detect verified Antigravity two-phase `<plan_execute_protocol>` system-message transitions.
/// Anchored to the inner `<SYSTEM_MESSAGE>` prefix and explicitly ignores `[Message]` subagent /
/// background task notifications so arbitrary stdout can never spoof plan mode!
fn detect_plan_mode_system_msg(step: &RawStep) -> Option<bool> {
    if step.step_type != "SYSTEM_MESSAGE" {
        return None;
    }
    let body = step
        .content
        .rsplit_once("<SYSTEM_MESSAGE>")
        .map(|(_, inner)| inner)
        .unwrap_or(&step.content)
        .trim_start();
    if body.starts_with("[Message]") {
        return None;
    }
    if body.starts_with("Plan mode is off:") {
        Some(false)
    } else if body.starts_with("[plan review] Plan mode is on:")
        || body.starts_with("Plan mode is on:")
    {
        Some(true)
    } else {
        None
    }
}

/// Workspace file-editing tools that Antigravity's read-only Plan Mode explicitly refuses.
/// Seeing any of these in a `DONE` `PLANNER_RESPONSE` proves Plan Mode is NOT active.
fn is_plan_refused_edit_tool(name: &str) -> bool {
    matches!(
        name,
        "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "apply_patch"
    )
}

/// First attach or `/advisor on` tail seeding (DESIGN.md §5.1 #5):
/// Positions `meta` at the last complete `\n` in `transcript.jsonl`, replays trailing lines
/// (expanding window up to 1 MiB if the final line exceeds 64 KiB) to accurately restore
/// `branch_max_step`, `in_plan_mode`, `two_phase_plan_mode`, `in_control_turn`,
/// `turn_substantive_tools`, `turn_has_mutations`, and `step_offsets`.
/// When the file ends right after an active turn's newly written `USER_INPUT` (with no model
/// response after it yet), `review_cursor` is aligned at that `USER_INPUT` offset so the current
/// turn's full `<USER_REQUEST>` enters `<new_trajectory_steps>` instead of only the 16 KiB digest.
pub fn seed_state_from_tail(state: &mut State, transcript_path: &Path) -> Result<(), String> {
    if !transcript_path.exists() {
        return Ok(());
    }
    let (end_offset, line_count) = scan_last_complete_line(transcript_path)?;

    // Reset branch-tracking state cleanly so repeated `/advisor on` never leaks stale offsets
    state.step_offsets.clear();
    state.user_turn_steps.clear();
    state.dead_ranges.clear();
    state.turn_substantive_tools = 0;
    state.turn_has_mutations = false;

    let mut chosen_slice: Vec<u8> = Vec::new();
    let mut chosen_start = 0u64;
    let mut found_complete_line = false;

    for &win in TAIL_SEED_WINDOWS {
        let scan_start = end_offset.saturating_sub(win);
        let mut file = File::open(transcript_path)
            .map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
        file.seek(SeekFrom::Start(scan_start))
            .map_err(|e| format!("seek {}: {e}", transcript_path.display()))?;
        let mut tail_bytes = Vec::new();
        file.take(end_offset - scan_start)
            .read_to_end(&mut tail_bytes)
            .map_err(|e| format!("read tail: {e}"))?;

        let (slice_start, has_line) = if scan_start > 0 {
            if let Some(pos) = tail_bytes.iter().position(|&b| b == b'\n') {
                (pos + 1, pos + 1 < tail_bytes.len())
            } else {
                (tail_bytes.len(), false)
            }
        } else {
            (0, !tail_bytes.is_empty())
        };

        chosen_start = scan_start + slice_start as u64;
        chosen_slice = tail_bytes[slice_start..].to_vec();
        if has_line || scan_start == 0 {
            found_complete_line = has_line;
            break;
        }
    }

    let mut branch_max = -1i64;
    let mut in_plan = false;
    let mut two_phase = state.two_phase_plan_mode;
    let mut in_ctrl = false;
    let mut last_user_hash = state.last_user_input_sha256.clone();
    let mut trailing_open_user_turn: Option<(i64, u64, u64)> = None;

    if found_complete_line {
        let slice_lines = chosen_slice.iter().filter(|&&b| b == b'\n').count() as u64;
        let mut cur_offset = chosen_start;

        for (line_start_no, line_bytes) in (line_count.saturating_sub(slice_lines)..)
            .zip(chosen_slice.split_inclusive(|&b| b == b'\n'))
        {
            let line_start_offset = cur_offset;
            cur_offset += line_bytes.len() as u64;
            if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if let Ok(line_str) = std::str::from_utf8(line_bytes)
                && let Ok(step) = serde_json::from_str::<RawStep>(line_str)
                && let Some(idx) = step.valid_step_index()
            {
                let is_branch_anchor = matches!(
                    step.step_type.as_str(),
                    "USER_INPUT" | "PLANNER_RESPONSE" | "CHECKPOINT"
                );
                if is_branch_anchor && idx <= branch_max {
                    // Replay rewind inside tail window so dead branch steps don't stick
                    state.step_offsets.split_off(&idx);
                    state.user_turn_steps.retain(|&s| s < idx);
                    branch_max = idx.saturating_sub(1);
                    in_plan = two_phase;
                    in_ctrl = false;
                    trailing_open_user_turn = None;
                    state.turn_substantive_tools = 0;
                    state.turn_has_mutations = false;
                }

                state.record_step_offset(idx, line_start_offset);
                branch_max = branch_max.max(idx);

                if !in_ctrl
                    && let Some(plan_on) = detect_plan_mode_system_msg(&step)
                {
                    two_phase = true;
                    in_plan = plan_on;
                }

                if step.step_type == "USER_INPUT" {
                    let req = extract_user_request(&step.content);
                    if is_control_command(&req) {
                        in_ctrl = true;
                        trailing_open_user_turn = None;
                    } else {
                        in_ctrl = false;
                        if two_phase {
                            in_plan = true;
                        }
                        last_user_hash = sha256_hex(req.as_bytes());
                        state.user_turn_steps.push(idx);
                        state.turn_substantive_tools = 0;
                        state.turn_has_mutations = false;
                        trailing_open_user_turn = Some((idx, line_start_offset, line_start_no));
                    }
                } else if !in_ctrl && step.step_type == "PLANNER_RESPONSE" {
                    trailing_open_user_turn = None;
                    if step.status == "DONE" {
                        for tc in &step.tool_calls {
                            if tc.name == "enter_plan_mode" {
                                in_plan = true;
                            } else if tc.name == "exit_plan_mode" {
                                in_plan = false;
                            } else if is_plan_refused_edit_tool(&tc.name) {
                                // Plan mode cannot invoke file-edit tools; self-heal if UI toggled off
                                in_plan = false;
                                two_phase = false;
                            }
                            if !is_non_substantive_tool(&tc.name) {
                                state.turn_substantive_tools =
                                    state.turn_substantive_tools.saturating_add(1);
                            }
                            if !is_read_only_tool(&tc.name) {
                                state.turn_has_mutations = true;
                            }
                        }
                    }
                }
            }
        }
    }

    state.meta = ByteCursor {
        byte_offset: end_offset,
        line_no: line_count,
    };
    state.transcript_size = end_offset;
    state.branch_max_step = branch_max;
    state.in_plan_mode = in_plan;
    state.two_phase_plan_mode = two_phase;
    state.in_control_turn = in_ctrl;
    state.last_user_input_sha256 = last_user_hash;
    if let Some((u_idx, u_off, u_line)) = trailing_open_user_turn {
        state.human_turn_seq = state.human_turn_seq.max(1);
        state.review_cursor = ReviewCursor {
            byte_offset: u_off,
            line_no: u_line,
            max_reviewed_step: u_idx.saturating_sub(1),
            in_control_turn: false,
            pairing: Default::default(),
        };
    } else {
        state.review_cursor = ReviewCursor {
            byte_offset: end_offset,
            line_no: line_count,
            max_reviewed_step: branch_max,
            in_control_turn: in_ctrl,
            pairing: Default::default(),
        };
    }
    state.needs_context_digest = true;
    Ok(())
}

/// Build a bounded `max_bytes` scrubbed background digest of recent live steps preceding `before_offset`,
/// skipping any bytes in `dead_ranges` so discarded rewind branches never leak into rotated sessions.
pub fn build_tail_digest(
    transcript_path: &Path,
    before_offset: u64,
    dead_ranges: &[ByteRange],
    max_bytes: usize,
    cfg: &Config,
) -> String {
    if before_offset == 0 || !transcript_path.exists() {
        return String::new();
    }
    let Ok(mut file) = File::open(transcript_path) else {
        return String::new();
    };
    let scan_window = (max_bytes as u64).saturating_mul(6).max(64 * 1024);
    let scan_start = before_offset.saturating_sub(scan_window);
    if file.seek(SeekFrom::Start(scan_start)).is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    if file
        .take(before_offset - scan_start)
        .read_to_end(&mut raw)
        .is_err()
    {
        return String::new();
    }
    let mut slice = raw.as_slice();
    let mut cur_offset = scan_start;
    if scan_start > 0 {
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[pos + 1..];
            cur_offset += pos as u64 + 1;
        } else {
            return String::new();
        }
    }

    let redact_globs = cfg.build_redact_globset();
    let mut pairing = Default::default();
    let mut full_reader = FullTranscriptReader::for_compact_path(transcript_path);
    let mut in_ctrl = false;
    let mut rendered_chunks: Vec<String> = Vec::new();

    for line_bytes in slice.split(|&b| b == b'\n') {
        let line_len = line_bytes.len() as u64 + 1;
        let line_offset = cur_offset;
        cur_offset += line_len;
        if line_bytes.is_empty() {
            continue;
        }
        if dead_ranges.iter().any(|r| r.contains_offset(line_offset)) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(line_bytes) else {
            continue;
        };
        let Ok(step) = serde_json::from_str::<RawStep>(line_str) else {
            continue;
        };
        if step.valid_step_index().is_none() {
            continue;
        }
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            if is_control_command(&req) {
                in_ctrl = true;
                continue;
            }
            in_ctrl = false;
        }
        if in_ctrl {
            continue;
        }
        let r = render_step(&step, 0, &mut pairing, &mut full_reader, cfg, &redact_globs);
        if !r.text.is_empty() {
            rendered_chunks.push(r.text);
        }
    }

    let mut selected = Vec::new();
    let mut used = 0usize;
    for chunk in rendered_chunks.into_iter().rev() {
        if used + chunk.len() > max_bytes && !selected.is_empty() {
            break;
        }
        used += chunk.len();
        selected.push(chunk);
    }
    selected.reverse();
    let joined = selected.join("");
    safety::truncate_utf8_head_tail(&joined, max_bytes / 2, max_bytes / 2)
}

/// Hook-side incremental transcript scan implementing DESIGN.md §5.2.
/// Never deletes outbox files directly: returns `report.invalidated_pending` so caller can
/// `persist_state(&state)` first and then unlink files (Invariant 5).
pub fn sync_transcript(
    state: &mut State,
    outbox: &Outbox,
    transcript_path: &Path,
) -> Result<SyncReport, String> {
    let mut report = SyncReport::default();
    if !transcript_path.exists() {
        return Ok(report);
    }

    let mut file = File::open(transcript_path)
        .map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", transcript_path.display()))?
        .len();
    if file_len <= state.meta.byte_offset {
        return Ok(report);
    }

    file.seek(SeekFrom::Start(state.meta.byte_offset))
        .map_err(|e| format!("seek {}: {e}", transcript_path.display()))?;
    let mut reader = BufReader::new(file);

    let mut cur_offset = state.meta.byte_offset;
    let mut cur_line_no = state.meta.line_no;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read {}: {e}", transcript_path.display()))?;
        if n == 0 || !buf.ends_with(b"\n") {
            break;
        }
        let line_byte_offset = cur_offset;
        cur_offset += n as u64;
        cur_line_no += 1;
        report.lines_scanned += 1;

        let Ok(line_str) = std::str::from_utf8(&buf) else {
            report.parse_errors += 1;
            continue;
        };
        let Ok(step) = serde_json::from_str::<RawStep>(line_str) else {
            report.parse_errors += 1;
            continue;
        };
        let Some(idx) = step.valid_step_index() else {
            report.parse_errors += 1;
            continue;
        };

        // 1. History rewind detection runs BEFORE control-turn skip so rewinding out of or across
        //    an `/advisor` control turn never goes undetected or skips unreviewed live prefixes!
        let is_branch_anchor = matches!(
            step.step_type.as_str(),
            "USER_INPUT" | "PLANNER_RESPONSE" | "CHECKPOINT"
        );
        if is_branch_anchor && idx <= state.branch_max_step {
            let prev_branch_max = state.branch_max_step;
            let had_reviewed = state.review_cursor.max_reviewed_step >= idx;
            let prev_reviewed = state.review_cursor.max_reviewed_step;

            state.branch_epoch = state.branch_epoch.saturating_add(1);
            state.in_control_turn = false;
            state.review_cursor.in_control_turn = false;
            state.in_plan_mode = state.two_phase_plan_mode;

            let invalidated = outbox.find_pending_from_step(idx);
            for inv_note in &invalidated {
                if !report
                    .invalidated_pending
                    .iter()
                    .any(|x| x.note.id == inv_note.note.id)
                {
                    state.record_receipt(
                        inv_note.note.id.clone(),
                        "invalidated_rewind",
                        idx,
                        Some(format!("rewound to step {idx}")),
                    );
                    report.invalidated_pending.push(inv_note.clone());
                }
            }

            let before_turns = state.user_turn_steps.len();
            state.user_turn_steps.retain(|&s| s < idx);
            let popped_turns = before_turns - state.user_turn_steps.len();
            state.human_turn_seq = state.human_turn_seq.saturating_sub(popped_turns as u64);

            // Find earliest recorded offset >= idx so rewinds targeting a non-anchor or /advisor
            // step still find the exact dead-branch start without jumping past unreviewed live steps!
            let dead_start_opt = state
                .step_offsets
                .range(idx..)
                .next()
                .map(|(_, &off)| off);

            let recorded_range = if let Some(dead_start) = dead_start_opt {
                state.add_dead_range(dead_start, line_byte_offset);
                Some(ByteRange {
                    start: dead_start,
                    end: line_byte_offset,
                })
            } else {
                // Rewound past mid-session tail-seeding point: realign cursor to new branch start
                state.dead_ranges.clear();
                state.review_cursor.byte_offset = line_byte_offset;
                state.review_cursor.line_no = cur_line_no.saturating_sub(1);
                state.needs_context_digest = true;
                None
            };

            state.step_offsets.split_off(&idx);
            state.review_cursor.pairing.split_off(&idx);
            state.review_cursor.max_reviewed_step = prev_reviewed.min(idx.saturating_sub(1));
            state.branch_max_step = idx.saturating_sub(1);

            let mut session_rotated = false;
            if had_reviewed {
                if prev_reviewed - idx >= 6 {
                    if let Some(old) = state.backend_session.take() {
                        state.session_to_cleanup = Some(old);
                    }
                    state.needs_context_digest = true;
                    state.needs_guard_reset = true;
                    state.rewind = None;
                    session_rotated = true;
                } else {
                    // Retain the earliest rewind target across multiple rewinds before consumption
                    let merged_to = state
                        .rewind
                        .map(|r| r.to_step.min(idx))
                        .unwrap_or(idx);
                    state.rewind = Some(Rewind { to_step: merged_to });
                }
            }

            report.rewinds.push(RewindEvent {
                from_step: prev_branch_max,
                to_step: idx,
                dead_range: recorded_range,
                popped_turns,
                session_rotated,
            });
        }

        // Record step_offsets for ALL steps (including /advisor control steps) so subsequent rewinds
        // never miss dead-branch starts!
        state.record_step_offset(idx, line_byte_offset);
        state.branch_max_step = state.branch_max_step.max(idx);

        // 2. Identify and skip /advisor control turn ranges
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            if is_control_command(&req) {
                state.in_control_turn = true;
                continue;
            } else {
                state.in_control_turn = false;
                if state.two_phase_plan_mode {
                    state.in_plan_mode = true;
                }
            }
        }
        if state.in_control_turn {
            continue;
        }

        if let Some(plan_on) = detect_plan_mode_system_msg(&step) {
            state.two_phase_plan_mode = true;
            state.in_plan_mode = plan_on;
        }

        // 3. New real human turn advancement (reconciling pre_counted_user_hash from PreInvocation(0))
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            let req_hash = sha256_hex(req.as_bytes());
            state.user_turn_steps.push(idx);
            state.turn_substantive_tools = 0;
            state.turn_has_mutations = false;
            state.reviews_this_turn = 0;
            state.final_boundary = None;
            if state.pre_counted_user_hash.as_deref() == Some(req_hash.as_str()) {
                state.pre_counted_user_hash = None;
            } else {
                // Always clear any stale unmatched pre_counted_user_hash
                state.pre_counted_user_hash = None;
                state.human_turn_seq = state.human_turn_seq.saturating_add(1);
                state.continuations_this_turn = 0;
                state.auto_resume_suppressed = false;
                state.turn_settled = false;
                state.pending_card_flush = true;
                state.last_user_input_sha256 = req_hash;
            }
        }

        if step.step_type == "PLANNER_RESPONSE" && step.status == "DONE" {
            for tc in &step.tool_calls {
                if tc.name == "enter_plan_mode" {
                    state.in_plan_mode = true;
                } else if tc.name == "exit_plan_mode" {
                    state.in_plan_mode = false;
                } else if is_plan_refused_edit_tool(&tc.name) {
                    // Self-heal if user turned off two-phase plan mode in the UI
                    state.in_plan_mode = false;
                    state.two_phase_plan_mode = false;
                }
                if !is_non_substantive_tool(&tc.name) {
                    state.turn_substantive_tools = state.turn_substantive_tools.saturating_add(1);
                }
                if !is_read_only_tool(&tc.name) {
                    state.turn_has_mutations = true;
                }
            }
        }
    }

    state.meta = ByteCursor {
        byte_offset: cur_offset,
        line_no: cur_line_no,
    };
    state.transcript_size = cur_offset;
    Ok(report)
}

/// Reviewer-side batch reader: reads complete lines from `cursor.byte_offset` to EOF,
/// automatically skipping bytes inside `dead_ranges`, and soft-capping rendered output at 64 KiB
/// (after at least 1 meaningful step) to prevent context-overflow halt loops after long pauses.
pub fn read_batch(
    cursor: &ReviewCursor,
    dead_ranges: &[ByteRange],
    transcript_path: &Path,
    cfg: &Config,
) -> Result<TranscriptBatch, String> {
    let mut next_cursor = cursor.clone();
    let mut batch = TranscriptBatch {
        start_offset: cursor.byte_offset,
        end_offset: cursor.byte_offset,
        first_step: -1,
        last_step: cursor.max_reviewed_step,
        meaningful_steps: 0,
        skipped_dead_bytes: 0,
        skipped_control_or_meta_steps: 0,
        parse_errors: 0,
        ends_with_yield_response: false,
        capped_mid_stream: false,
        rendered_text: String::new(),
        next_cursor: cursor.clone(),
    };

    if !transcript_path.exists() {
        return Ok(batch);
    }

    let mut file = File::open(transcript_path)
        .map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", transcript_path.display()))?
        .len();
    if file_len <= cursor.byte_offset {
        return Ok(batch);
    }

    file.seek(SeekFrom::Start(cursor.byte_offset))
        .map_err(|e| format!("seek {}: {e}", transcript_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut full_reader = FullTranscriptReader::for_compact_path(transcript_path);
    let redact_globs = cfg.build_redact_globset();

    let mut cur_offset = cursor.byte_offset;
    let mut cur_line_no = cursor.line_no;
    let mut buf = Vec::new();

    loop {
        if batch.meaningful_steps > 0 && batch.rendered_text.len() >= MAX_BATCH_RENDERED_BYTES {
            batch.capped_mid_stream = true;
            break;
        }
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read {}: {e}", transcript_path.display()))?;
        if n == 0 || !buf.ends_with(b"\n") {
            break;
        }
        let line_byte_offset = cur_offset;
        cur_offset += n as u64;
        cur_line_no += 1;

        if dead_ranges.iter().any(|r| r.contains_offset(line_byte_offset)) {
            batch.skipped_dead_bytes += n as u64;
            continue;
        }

        let Ok(line_str) = std::str::from_utf8(&buf) else {
            batch.parse_errors += 1;
            continue;
        };
        let Ok(step) = serde_json::from_str::<RawStep>(line_str) else {
            batch.parse_errors += 1;
            continue;
        };
        let Some(idx) = step.valid_step_index() else {
            batch.parse_errors += 1;
            continue;
        };

        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            if is_control_command(&req) {
                next_cursor.in_control_turn = true;
                batch.skipped_control_or_meta_steps += 1;
                continue;
            } else {
                next_cursor.in_control_turn = false;
            }
        }
        if next_cursor.in_control_turn {
            batch.skipped_control_or_meta_steps += 1;
            continue;
        }

        let rendered = render_step(
            &step,
            cur_line_no,
            &mut next_cursor.pairing,
            &mut full_reader,
            cfg,
            &redact_globs,
        );
        if rendered.meaningful {
            if batch.first_step < 0 {
                batch.first_step = idx;
            }
            batch.last_step = idx;
            batch.meaningful_steps += 1;
            batch.ends_with_yield_response = rendered.is_yield_response;
            next_cursor.max_reviewed_step = next_cursor.max_reviewed_step.max(idx);
        } else {
            batch.skipped_control_or_meta_steps += 1;
        }
        if !rendered.text.is_empty() {
            batch.rendered_text.push_str(&rendered.text);
        }
    }

    next_cursor.byte_offset = cur_offset;
    next_cursor.line_no = cur_line_no;
    batch.end_offset = cur_offset;
    batch.next_cursor = next_cursor;
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn dead_ranges_rewind_skips_dead_branch_without_skipping_earlier_live_steps() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nBuild parser\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/a.rs\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok a.rs"}"#,
            r#"{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDEAD BRANCH REQUEST\n</USER_REQUEST>"}"#,
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"CANCELED","content":"DEAD BRANCH REPLY"}"#,
            r#"{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLIVE RESEND REQUEST\n</USER_REQUEST>"}"#,
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"LIVE RESEND FINAL"}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let mut st = State::default();
        let report = sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(report.rewinds.len(), 1);
        assert_eq!(report.rewinds[0].to_step, 3);
        assert_eq!(report.rewinds[0].popped_turns, 1);
        assert_eq!(st.human_turn_seq, 2);
        assert_eq!(st.branch_epoch, 1);
        assert_eq!(st.generation, 0);
        assert_eq!(st.dead_ranges.len(), 1);

        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(batch.skipped_dead_bytes > 0);
        assert!(batch.rendered_text.contains("Build parser"));
        assert!(batch.rendered_text.contains("ok a.rs"));
        assert!(!batch.rendered_text.contains("DEAD BRANCH"));
        assert!(batch.rendered_text.contains("LIVE RESEND REQUEST"));
        assert!(batch.rendered_text.contains("LIVE RESEND FINAL"));
        assert!(batch.ends_with_yield_response);

        // Digest must ALSO skip dead_ranges
        let digest = build_tail_digest(&tr, st.transcript_size, &st.dead_ranges, 4096, &cfg);
        assert!(!digest.contains("DEAD BRANCH"));
        assert!(digest.contains("LIVE RESEND FINAL"));
    }

    #[test]
    fn rewind_replacing_advisor_control_turn_preserves_unreviewed_live_prefix() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        // Steps 0..1 are live unreviewed work; step 2 is `/advisor status`; user edits step 2 into a real prompt!
        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nIMPORTANT LIVE TASK\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Working on live task"}"#,
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"status text"}"#,
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEDITED PROMPT\n</USER_REQUEST>"}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let mut st = State::default();
        let report = sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(report.rewinds.len(), 1);
        assert_eq!(st.review_cursor.byte_offset, 0); // MUST NOT jump past steps 0..1!

        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(batch.rendered_text.contains("IMPORTANT LIVE TASK"));
        assert!(!batch.rendered_text.contains("/advisor status"));
        assert!(batch.rendered_text.contains("EDITED PROMPT"));
    }

    #[test]
    fn seed_from_tail_replays_rewinds_and_preserves_mid_turn_tool_counts() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");

        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nStart\n</USER_REQUEST>"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"dead high step"}"#,
            r#"{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReal work\n</USER_REQUEST>"}"#,
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let mut st = State::default();
        seed_state_from_tail(&mut st, &tr).unwrap();
        // branch_max_step MUST be 2 (live), NOT 5 (dead branch)!
        assert_eq!(st.branch_max_step, 2);
        assert_eq!(st.turn_substantive_tools, 1);
        assert!(st.turn_has_mutations);
    }

    #[test]
    fn skips_advisor_control_turns_and_detects_subagents() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Status output"}"#,
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFix bug\n</USER_REQUEST>"}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        assert_eq!(detect_subagent(&tr), Some(false));
        let mut st = State::default();
        sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(st.human_turn_seq, 1);

        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(!batch.rendered_text.contains("/advisor status"));
        assert!(!batch.rendered_text.contains("Status output"));
        assert!(batch.rendered_text.contains("Fix bug"));

        let sub_tr = tmp.path().join("sub_transcript.jsonl");
        fs::write(
            &sub_tr,
            "{\"step_index\":0,\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"status\":\"DONE\",\"content\":\"[Message] sender=parent-123 content=audit\"}\n",
        )
        .unwrap();
        assert_eq!(detect_subagent(&sub_tr), Some(true));
    }

    #[test]
    fn seed_from_tail_preserves_trailing_open_user_input_and_tracks_two_phase_plan_mode() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nOld task\n</USER_REQUEST>"}"#;
        let l1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"exit_plan_mode","args":{}}]}"#;
        let l2 = r#"{"step_index":2,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"Plan mode is off: execution model running"}"#;
        let l3 = r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All done."}"#;
        let l4 = r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nBrand new planning question\n</USER_REQUEST>"}"#;
        let prefix = format!("{l0}\n{l1}\n{l2}\n{l3}\n");
        let full = format!("{prefix}{l4}\n");
        fs::write(&tr, &full).unwrap();

        let mut st = State::default();
        seed_state_from_tail(&mut st, &tr).unwrap();

        // Trailing open USER_INPUT (step 4) stays ahead of review_cursor so it enters <new_trajectory_steps>!
        assert_eq!(st.meta.byte_offset, full.len() as u64);
        assert_eq!(st.review_cursor.byte_offset, prefix.len() as u64);
        assert_eq!(st.review_cursor.max_reviewed_step, 3);
        assert_eq!(st.human_turn_seq, 1);
        // Two-phase plan mode detected from step 1/2 -> step 4 USER_INPUT automatically starts in plan mode!
        assert!(st.two_phase_plan_mode);
        assert!(st.in_plan_mode);

        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(batch.rendered_text.contains("Brand new planning question"));
        assert!(!batch.rendered_text.contains("Old task"));

        // Verify background task [Message] containing "Plan mode is on:" NEVER spoofs plan mode,
        // and file-edit tools self-heal out of latched two_phase_plan_mode!
        let spoof = RawStep {
            step_index: Some(10),
            step_type: "SYSTEM_MESSAGE".into(),
            content: "[Message] sender=task-1 content=Plan mode is on: fake stdout".into(),
            ..Default::default()
        };
        assert_eq!(detect_plan_mode_system_msg(&spoof), None);

        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let edit_line = r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"a.rs\""}}]}"#;
        fs::write(&tr, format!("{full}{edit_line}\n")).unwrap();
        sync_transcript(&mut st, &ob, &tr).unwrap();
        assert!(!st.in_plan_mode);
        assert!(!st.two_phase_plan_mode);
    }
}
