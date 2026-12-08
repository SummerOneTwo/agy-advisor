use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::config::Config;
use crate::outbox::Outbox;
use crate::render::{
    FullTranscriptReader, RawStep, extract_user_request, is_control_command, is_meta_tool,
    is_read_only_tool, render_step,
};
use crate::safety;
use crate::state::{ByteCursor, ByteRange, ReviewCursor, Rewind, State, sha256_hex};

const TAIL_SEED_SCAN_BYTES: u64 = 64 * 1024;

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
    pub rendered_text: String,
    pub next_cursor: ReviewCursor,
}

/// Detect whether `transcript_path` belongs to an agent-spawned subagent (DESIGN.md §4.6).
/// Verified 100% across 73/73 local subagents (0 false positives):
/// Line 0 is `SYSTEM_MESSAGE` with `source == "SYSTEM"` containing `[Message]` and `sender=`,
/// and no `USER_INPUT` lines exist.
pub fn detect_subagent(transcript_path: &Path) -> Option<bool> {
    let file = File::open(transcript_path).ok()?;
    let mut reader = BufReader::new(file);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).ok()?;
    if n == 0 || !first_line.ends_with('\n') {
        return None;
    }
    let step0: RawStep = serde_json::from_str(&first_line).ok()?;
    let looks_like_subagent_step0 = step0.step_type == "SYSTEM_MESSAGE"
        && step0.source == "SYSTEM"
        && step0.content.contains("[Message]")
        && step0.content.contains("sender=");
    if !looks_like_subagent_step0 {
        return Some(false);
    }
    // Confirm no USER_INPUT exists in the first 32 lines
    let mut buf = String::new();
    for _ in 0..32 {
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => break,
            Ok(_) if buf.ends_with('\n') => {
                if let Ok(st) = serde_json::from_str::<RawStep>(&buf)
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

/// Count complete newline-terminated lines and exact byte offset of the last `\n` in a file.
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

/// First attach or `/advisor on` tail seeding (DESIGN.md §5.1 #5):
/// Positions `meta` and `review_cursor` at the last complete `\n` in `transcript.jsonl`,
/// reverse-scans the trailing 64 KiB to restore `branch_max_step`, `in_plan_mode`, `in_control_turn`,
/// and sets `needs_context_digest = true`.
pub fn seed_state_from_tail(state: &mut State, transcript_path: &Path) -> Result<(), String> {
    if !transcript_path.exists() {
        return Ok(());
    }
    let (end_offset, line_count) = scan_last_complete_line(transcript_path)?;
    let scan_start = end_offset.saturating_sub(TAIL_SEED_SCAN_BYTES);

    let mut file =
        File::open(transcript_path).map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
    file.seek(SeekFrom::Start(scan_start))
        .map_err(|e| format!("seek {}: {e}", transcript_path.display()))?;

    let mut tail_bytes = Vec::new();
    file.take(end_offset - scan_start)
        .read_to_end(&mut tail_bytes)
        .map_err(|e| format!("read tail: {e}"))?;

    // If we started mid-line, skip through the first '\n'
    let mut slice = tail_bytes.as_slice();
    let mut cur_offset = scan_start;
    if scan_start > 0 {
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[pos + 1..];
            cur_offset += pos as u64 + 1;
        } else {
            slice = &[];
        }
    }

    let mut branch_max = -1i64;
    let mut in_plan = false;
    let mut in_ctrl = false;
    let mut last_user_hash = state.last_user_input_sha256.clone();

    for line_bytes in slice.split(|&b| b == b'\n') {
        let line_len = line_bytes.len() as u64 + 1;
        if line_bytes.is_empty() {
            cur_offset += line_len;
            continue;
        }
        if let Ok(line_str) = std::str::from_utf8(line_bytes)
            && let Ok(step) = serde_json::from_str::<RawStep>(line_str)
        {
            if step.step_type == "USER_INPUT" {
                let req = extract_user_request(&step.content);
                if is_control_command(&req) {
                    in_ctrl = true;
                } else {
                    in_ctrl = false;
                    last_user_hash = sha256_hex(req.as_bytes());
                    state.user_turn_steps.push(step.step_index);
                }
            }
            if !in_ctrl && step.step_type == "PLANNER_RESPONSE" && step.status == "DONE" {
                for tc in &step.tool_calls {
                    if tc.name == "enter_plan_mode" {
                        in_plan = true;
                    } else if tc.name == "exit_plan_mode" {
                        in_plan = false;
                    }
                }
            }
            if matches!(
                step.step_type.as_str(),
                "USER_INPUT" | "PLANNER_RESPONSE" | "CHECKPOINT"
            ) {
                state.record_step_offset(step.step_index, cur_offset);
            }
            branch_max = branch_max.max(step.step_index);
        }
        cur_offset += line_len;
    }

    state.meta = ByteCursor {
        byte_offset: end_offset,
        line_no: line_count,
    };
    state.transcript_size = end_offset;
    state.branch_max_step = branch_max;
    state.in_plan_mode = in_plan;
    state.in_control_turn = in_ctrl;
    state.last_user_input_sha256 = last_user_hash;
    state.review_cursor = ReviewCursor {
        byte_offset: end_offset,
        line_no: line_count,
        max_reviewed_step: branch_max,
        in_control_turn: in_ctrl,
        pairing: Default::default(),
    };
    state.dead_ranges.clear();
    state.needs_context_digest = true;
    Ok(())
}

/// Build a bounded `max_bytes` scrubbed background digest of recent steps preceding `before_offset`.
pub fn build_tail_digest(
    transcript_path: &Path,
    before_offset: u64,
    max_bytes: usize,
    cfg: &Config,
) -> String {
    if before_offset == 0 || !transcript_path.exists() {
        return String::new();
    }
    let Ok(mut file) = File::open(transcript_path) else {
        return String::new();
    };
    let scan_window = (max_bytes as u64).saturating_mul(6).max(TAIL_SEED_SCAN_BYTES);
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
    if scan_start > 0 {
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            slice = &slice[pos + 1..];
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
        if line_bytes.is_empty() {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(line_bytes) else {
            continue;
        };
        let Ok(step) = serde_json::from_str::<RawStep>(line_str) else {
            continue;
        };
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
        // Digest uses compact line directly (line_no=0 avoids unnecessary full scan)
        let r = render_step(&step, 0, &mut pairing, &mut full_reader, cfg, &redact_globs);
        if !r.text.is_empty() {
            rendered_chunks.push(r.text);
        }
    }

    // Keep the most recent chunks up to `max_bytes`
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

/// Hook-side incremental transcript scan implementing DESIGN.md §5.2 verbatim.
pub fn sync_transcript(
    state: &mut State,
    outbox: &Outbox,
    transcript_path: &Path,
) -> Result<SyncReport, String> {
    let mut report = SyncReport::default();
    if !transcript_path.exists() {
        return Ok(report);
    }

    let mut file =
        File::open(transcript_path).map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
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
            // Stop before incomplete trailing line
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
        let idx = step.step_index;

        // 1. Identify and skip /advisor control turn ranges
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            if is_control_command(&req) {
                state.in_control_turn = true;
                state.branch_max_step = state.branch_max_step.max(idx);
                continue;
            } else {
                state.in_control_turn = false;
            }
        }
        if state.in_control_turn {
            state.branch_max_step = state.branch_max_step.max(idx);
            continue;
        }

        // 2. History rewind detection & dead_ranges registration (without moving lagging cursor
        //    and without bumping generation to kill warm reviewer thread)
        let is_branch_anchor = matches!(
            step.step_type.as_str(),
            "USER_INPUT" | "PLANNER_RESPONSE" | "CHECKPOINT"
        );
        if is_branch_anchor && idx <= state.branch_max_step {
            let prev_branch_max = state.branch_max_step;
            let had_reviewed = state.review_cursor.max_reviewed_step >= idx;
            let prev_reviewed = state.review_cursor.max_reviewed_step;

            state.branch_epoch = state.branch_epoch.saturating_add(1);
            let invalidated = outbox.invalidate_pending_from_step(idx);
            for inv_note in invalidated {
                state.record_receipt(
                    inv_note.id,
                    "invalidated_rewind",
                    idx,
                    Some(format!("rewound to step {idx}")),
                );
            }

            // Roll back human_turn_seq for discarded USER_INPUT steps in dead branch
            let before_turns = state.user_turn_steps.len();
            state.user_turn_steps.retain(|&s| s < idx);
            let popped_turns = before_turns - state.user_turn_steps.len();
            state.human_turn_seq = state.human_turn_seq.saturating_sub(popped_turns as u64);

            // Register dead byte range [dead_start, line_byte_offset)
            let recorded_range = if let Some(&dead_start) = state.step_offsets.get(&idx) {
                state.add_dead_range(dead_start, line_byte_offset);
                Some(ByteRange {
                    start: dead_start,
                    end: line_byte_offset,
                })
            } else {
                // Rewound past mid-session tail-seeding point: realign cursor to new branch start
                state.dead_ranges.clear();
                state.review_cursor.byte_offset = line_byte_offset;
                state.review_cursor.line_no = cur_line_no - 1;
                state.needs_context_digest = true;
                None
            };

            state.step_offsets.split_off(&idx);
            state.review_cursor.pairing.split_off(&idx);
            state.review_cursor.max_reviewed_step = prev_reviewed.min(idx - 1);
            state.branch_max_step = idx - 1;

            let mut session_rotated = false;
            if had_reviewed {
                if prev_reviewed - idx >= 6 {
                    if let Some(old) = state.backend_session.take() {
                        state.session_to_cleanup = Some(old);
                    }
                    state.needs_context_digest = true;
                    state.rewind = None;
                    session_rotated = true;
                } else {
                    state.rewind = Some(Rewind { to_step: idx });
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

        if is_branch_anchor {
            state.record_step_offset(idx, line_byte_offset);
        }
        state.branch_max_step = state.branch_max_step.max(idx);

        // 3. New real human turn advancement (reconciling pre_counted_user_hash from PreInvocation(0))
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            let req_hash = sha256_hex(req.as_bytes());
            state.user_turn_steps.push(idx);
            state.turn_substantive_tools = 0;
            state.turn_has_mutations = false;
            state.reviews_this_turn = 0;
            if state.pre_counted_user_hash.as_deref() == Some(req_hash.as_str()) {
                state.pre_counted_user_hash = None;
            } else {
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
                }
                if !is_meta_tool(&tc.name) {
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
/// automatically skipping any bytes falling inside `dead_ranges` without losing live prefixes.
/// Always initializes `end_offset = cursor.byte_offset` (never 0 on empty read).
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
        rendered_text: String::new(),
        next_cursor: cursor.clone(),
    };

    if !transcript_path.exists() {
        return Ok(batch);
    }

    let mut file =
        File::open(transcript_path).map_err(|e| format!("open {}: {e}", transcript_path.display()))?;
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

        // Skip any line inside recorded dead_ranges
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
                batch.first_step = step.step_index;
            }
            batch.last_step = step.step_index;
            batch.meaningful_steps += 1;
            batch.ends_with_yield_response = rendered.is_yield_response;
            next_cursor.max_reviewed_step = next_cursor.max_reviewed_step.max(step.step_index);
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

        // Steps 0..=2 are live unreviewed prefix; steps 3..=4 get rewound back to step 3!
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
        // human_turn_seq should be 2 (step 0 + live step 3), NOT 3!
        assert_eq!(st.human_turn_seq, 2);
        assert_eq!(st.branch_epoch, 1);
        assert_eq!(st.generation, 0); // rewind MUST NOT bump generation!
        assert_eq!(st.dead_ranges.len(), 1);

        // Reviewer cursor is still at byte 0: read_batch must include steps 0..2 AND live steps 3..4,
        // while completely skipping DEAD BRANCH!
        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(batch.skipped_dead_bytes > 0);
        assert!(batch.rendered_text.contains("Build parser"));
        assert!(batch.rendered_text.contains("ok a.rs"));
        assert!(!batch.rendered_text.contains("DEAD BRANCH"));
        assert!(batch.rendered_text.contains("LIVE RESEND REQUEST"));
        assert!(batch.rendered_text.contains("LIVE RESEND FINAL"));
        assert!(batch.ends_with_yield_response);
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

        // Subagent transcript fixture
        let sub_tr = tmp.path().join("sub_transcript.jsonl");
        fs::write(
            &sub_tr,
            "{\"step_index\":0,\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"status\":\"DONE\",\"content\":\"[Message] sender=parent-123 content=audit\"}\n",
        )
        .unwrap();
        assert_eq!(detect_subagent(&sub_tr), Some(true));
    }
}
