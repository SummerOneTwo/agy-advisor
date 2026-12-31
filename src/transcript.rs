use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::config::{Config, Severity, compute_privacy_policy_sha256};
use crate::outbox::{Outbox, SelectedNote};
use crate::render::{
    self, AsyncStepEvent, BackgroundTaskUpdate, CommandBodyVerdict, FullTranscriptReader,
    LocatorFallback, RawStep, RenderOptions, classify_row_signal, extract_user_request,
    is_control_command, is_explicit_edit_tool, is_render_meta_tool, render_step_with_options,
};
use crate::safety;
pub use crate::state::DIGEST_HISTORY_WINDOW_BYTES;
use crate::state::{
    AwaitingHostStop, ByteCursor, ByteRange, ControlTurnState, FlushKind, MAX_TURN_MODIFIED_PATHS,
    ReviewCursor, ReviewSignals, Rewind, SessionHandle, State, StepMeta, ToolRef, sha256_hex,
};

const TAIL_SEED_WINDOWS: &[u64] = &[320 * 1024, 512 * 1024, 1024 * 1024];
const MAX_BATCH_RENDERED_BYTES: usize = 64 * 1024;
pub const DIGEST_MAX_BYTES: usize = 16_384;
pub const DIGEST_USER_GOAL_MAX_BYTES: usize = 2_400;
pub const DIGEST_LEDGER_MAX_BYTES: usize = 2_000;
pub const DIGEST_PRIOR_ADVICE_MAX_BYTES: usize = 1_500;
pub const DIGEST_MAX_COMMANDS: usize = 5;
pub const DIGEST_MAX_PRIOR_ADVICE: usize = 6;
pub const DIGEST_FULL_READER_MAX_BYTES: u64 = 4 * 1024 * 1024;
pub const DIGEST_FULL_READER_MAX_EXPANSIONS: usize = 24;
pub const DIGEST_FULL_READER_MAX_LINE_BYTES: usize = 512 * 1024;

const DIGEST_OUTER_HEADER: &str = "[Context digest — recent session background]\n";

/// Legacy scan-window helper kept for `build_tail_digest_from`; production structured digests
/// use the unified `DIGEST_HISTORY_WINDOW_BYTES` (256 KiB) constant directly.
pub fn digest_scan_window(max_bytes: usize) -> u64 {
    (max_bytes as u64).saturating_mul(6).max(64 * 1024)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageFacts {
    pub start_offset: u64,
    pub end_offset: u64,
    pub meaningful_steps: u32,
    pub capped_mid_stream: bool,
    pub has_substantive: bool,
    pub has_non_read_only: bool,
    pub has_edit: bool,
    pub has_priority: bool,
}

#[derive(Debug, Clone)]
pub struct RewindEvent {
    pub from_step: i64,
    pub to_step: i64,
    pub dead_range: Option<ByteRange>,
    pub popped_turns: usize,
    pub session_rotated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannerEvent {
    pub byte_offset: u64,
    pub step_index: i64,
    pub branch_epoch: u64,
    pub human_turn_seq: u64,
    pub status: String,
    pub is_control_turn: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    pub lines_scanned: u64,
    pub parse_errors: u64,
    pub rewinds: Vec<RewindEvent>,
    /// Ordered `PLANNER_RESPONSE` events scanned on this sync (used for delivery commit/rollback evidence).
    pub planner_events: Vec<PlannerEvent>,
    /// Pending outbox files invalidated by rewinds; caller MUST unlink these ONLY AFTER
    /// `persist_state(&state)` succeeds (Invariant 5: persist before mutating outbox).
    pub invalidated_pending: Vec<SelectedNote>,
    /// Superseded session handles evicted from `sessions_to_cleanup` at queue capacity during
    /// large rewinds so callers can log `evicted_queue_cap` cleanly without silent drops (SF3-8).
    pub evicted_session_cleanups: Vec<(SessionHandle, u32)>,
}

#[derive(Debug, Clone)]
pub struct TranscriptBatch {
    pub start_offset: u64,
    pub end_offset: u64,
    pub first_step: i64,
    pub last_step: i64,
    /// Maximum step index seen among meaningful steps in this batch (safe under out-of-order GENERIC).
    pub max_step: i64,
    /// Human turn index in transcript order for the reviewed steps.
    pub source_turn: u64,
    /// Highest non-control `USER_INPUT` step index observed inside this batch, if any.
    pub last_user_step: Option<i64>,
    pub meaningful_steps: u32,
    pub masked_count: u32,
    pub skipped_dead_bytes: u64,
    pub skipped_control_or_meta_steps: u32,
    pub parse_errors: u64,
    pub ends_with_yield_response: bool,
    pub capped_mid_stream: bool,
    pub page_facts: PageFacts,
    pub rendered_text: String,
    /// Non-sensitive paths edited anywhere inside this live batch (even across an in-batch
    /// `USER_INPUT` boundary), passed to `build_structured_digest_with_live_edits` so rotation
    /// digests never emit stale on-disk `Locator` pointers for files edited in the live batch
    /// (SF-R6).
    pub batch_modified_paths: BTreeSet<String>,
    /// True if `batch_modified_paths` reached `MAX_TURN_MODIFIED_PATHS` or any sensitive edit
    /// occurred in this live batch (disabling `Locator` masking in the paired rotation digest).
    pub batch_modified_paths_overflowed: bool,
    pub next_cursor: ReviewCursor,
}

pub fn apply_async_events(cursor: &mut ReviewCursor, events: &[AsyncStepEvent]) {
    for ev in events {
        match ev {
            AsyncStepEvent::Open { key, handle } => {
                cursor.insert_async(key.clone(), handle.clone());
            }
            AsyncStepEvent::CloseBySender(sender) => {
                cursor.close_async_by_sender(sender);
            }
            AsyncStepEvent::CloseSubagents(ids) => {
                for id in ids {
                    cursor.close_async_by_sender(id);
                }
            }
            AsyncStepEvent::CloseAllSubagents => {
                cursor.close_all_subagents();
            }
            AsyncStepEvent::CloseOldestTask => {
                cursor.close_oldest_task();
            }
        }
    }
}

/// Detect whether `transcript_path` belongs to an agent-spawned subagent (see docs/host-integration.md).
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

/// Rebuild unread `ReviewSignals` (strictly from surviving lines with `start_offset >= cursor`)
/// and current-turn watermarks (`turn_substantive_tools`, `turn_has_mutations`,
/// `turn_first_{substantive,mutation,edit}_step`) across the entire surviving current human turn.
fn rebuild_signals_and_turn_watermarks(state: &mut State) {
    let cursor_off = state.review_cursor.byte_offset;
    let cur_turn = state.human_turn_seq;
    let mut signals = ReviewSignals::default();
    let mut sub_tools = 0u32;
    let mut first_sub: Option<i64> = None;
    let mut first_mut: Option<i64> = None;
    let mut first_edit: Option<i64> = None;

    for (&step_idx, meta) in &state.step_meta {
        if meta.start_offset >= cursor_off {
            if meta.is_substantive {
                signals.last_substantive_end = signals.last_substantive_end.max(meta.end_offset);
            }
            if meta.is_non_read_only {
                signals.last_non_read_only_end =
                    signals.last_non_read_only_end.max(meta.end_offset);
            }
            if meta.is_edit {
                signals.last_edit_end = signals.last_edit_end.max(meta.end_offset);
            }
            if meta.is_priority {
                signals.last_priority_end = signals.last_priority_end.max(meta.end_offset);
            }
        }
        if meta.human_turn_seq == cur_turn {
            sub_tools = sub_tools.saturating_add(meta.substantive_tool_count);
            if meta.is_substantive || meta.substantive_tool_count > 0 {
                first_sub = Some(first_sub.map_or(step_idx, |f| f.min(step_idx)));
            }
            if meta.is_non_read_only {
                first_mut = Some(first_mut.map_or(step_idx, |f| f.min(step_idx)));
            }
            if meta.is_edit {
                first_edit = Some(first_edit.map_or(step_idx, |f| f.min(step_idx)));
            }
        }
    }

    state.signals = signals;
    state.turn_substantive_tools = sub_tools;
    state.turn_has_mutations = first_mut.is_some();
    state.turn_first_substantive_step = first_sub;
    state.turn_first_mutation_step = first_mut;
    state.turn_first_edit_step = first_edit;
}

/// Record maximal contiguous dead ranges in `[scan_start, scan_end)` for a rewind to `rewind_to_step`,
/// preserving any interleaved surviving out-of-order rows with `step_index < rewind_to_step`.
fn record_segmented_dead_ranges_from_slice(
    dead_ranges: &mut Vec<ByteRange>,
    slice: &[u8],
    slice_base_offset: u64,
    rewind_to_step: i64,
) -> Option<ByteRange> {
    let mut cur = slice_base_offset;
    let mut seg_start: Option<u64> = None;
    let mut seg_end: u64 = slice_base_offset;
    let mut first_range: Option<ByteRange> = None;
    let mut new_ranges: Vec<ByteRange> = Vec::new();

    for line_bytes in slice.split_inclusive(|&b| b == b'\n') {
        let row_start = cur;
        let row_end = cur + line_bytes.len() as u64;
        cur = row_end;
        let already_dead = dead_ranges.iter().any(|r| r.contains_offset(row_start));
        let is_surviving = !already_dead
            && std::str::from_utf8(line_bytes)
                .ok()
                .and_then(|s| serde_json::from_str::<RawStep>(s).ok())
                .and_then(|st| st.valid_step_index())
                .is_some_and(|s| s < rewind_to_step);
        if is_surviving {
            if let Some(s) = seg_start.take()
                && s < seg_end
            {
                let range = ByteRange {
                    start: s,
                    end: seg_end,
                };
                if first_range.is_none() {
                    first_range = Some(range);
                }
                new_ranges.push(range);
            }
        } else {
            if seg_start.is_none() {
                seg_start = Some(row_start);
            }
            seg_end = row_end;
        }
    }
    if let Some(s) = seg_start.take()
        && s < seg_end
    {
        let range = ByteRange {
            start: s,
            end: seg_end,
        };
        if first_range.is_none() {
            first_range = Some(range);
        }
        new_ranges.push(range);
    }
    dead_ranges.extend(new_ranges);

    dead_ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<ByteRange> = Vec::with_capacity(dead_ranges.len());
    for r in dead_ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(r.end);
        } else {
            merged.push(r);
        }
    }
    *dead_ranges = merged;
    first_range
}

fn record_segmented_dead_ranges_on_rewind(
    state: &mut State,
    transcript_path: &Path,
    dead_min_off: u64,
    line_byte_offset: u64,
    rewind_to_step: i64,
) -> Result<Option<ByteRange>, String> {
    if dead_min_off >= line_byte_offset {
        return Ok(None);
    }
    let has_interleaved_survivor = state
        .step_offsets
        .range(..rewind_to_step)
        .any(|(_, &off)| off >= dead_min_off);
    if !has_interleaved_survivor {
        state.add_dead_range(dead_min_off, line_byte_offset);
        return Ok(Some(ByteRange {
            start: dead_min_off,
            end: line_byte_offset,
        }));
    }

    let mut file = File::open(transcript_path)
        .map_err(|e| format!("open {} for rewind scan: {e}", transcript_path.display()))?;
    file.seek(SeekFrom::Start(dead_min_off))
        .map_err(|e| format!("seek {} for rewind scan: {e}", transcript_path.display()))?;
    let mut buf = Vec::with_capacity((line_byte_offset - dead_min_off) as usize);
    file.take(line_byte_offset - dead_min_off)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {} for rewind scan: {e}", transcript_path.display()))?;
    Ok(record_segmented_dead_ranges_from_slice(
        &mut state.dead_ranges,
        &buf,
        dead_min_off,
        rewind_to_step,
    ))
}

fn step_is_meta_only_planner(step: &RawStep) -> bool {
    step.step_type == "PLANNER_RESPONSE"
        && !step.tool_calls.is_empty()
        && step
            .tool_calls
            .iter()
            .all(|tc| is_render_meta_tool(&tc.name))
        && step.content.trim().is_empty()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptFingerprint {
    pub len: u64,
    pub modified: Option<std::time::SystemTime>,
}

/// Stat `transcript_path` returning `Ok(None)` strictly on `NotFound`, and propagating all other
/// filesystem errors (permission denied, broken symlink, etc.) cleanly.
pub fn transcript_fingerprint(path: &Path) -> Result<Option<TranscriptFingerprint>, String> {
    match std::fs::metadata(path) {
        Ok(m) => {
            if !m.is_file() {
                return Err(format!(
                    "transcript path {} is not a regular file",
                    path.display()
                ));
            }
            Ok(Some(TranscriptFingerprint {
                len: m.len(),
                modified: m.modified().ok(),
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

/// Result of scanning `transcript.jsonl` tail outside locks so callers (e.g. `ctl on`) can verify
/// the transcript fingerprint under `reviewer.lock -> state.lock` before applying atomically.
pub struct PreScannedTail {
    pub fingerprint: Option<TranscriptFingerprint>,
    pub two_phase_input: bool,
    end_offset: u64,
    line_count: u64,
    chosen_start: u64,
    branch_max: i64,
    in_plan: bool,
    two_phase: bool,
    in_ctrl: bool,
    ctrl_verified: bool,
    pre_trailing_user_ctrl: (bool, bool),
    last_user_hash: String,
    trailing_open_user_turn: Option<(i64, u64, u64)>,
    awaiting_host_stop_step: Option<(i64, u64)>,
    step_offsets: std::collections::BTreeMap<i64, u64>,
    step_meta: std::collections::BTreeMap<i64, StepMeta>,
    user_turn_steps: Vec<i64>,
    control_turn_steps: Vec<i64>,
    dead_ranges: Vec<ByteRange>,
    turn_substantive_tools: u32,
    turn_has_mutations: bool,
    turn_first_substantive_step: Option<i64>,
    turn_first_mutation_step: Option<i64>,
    turn_first_edit_step: Option<i64>,
}

/// Scan the tail of `transcript_path` without holding `state.lock`, returning `Ok(None)` if the
/// transcript file does not exist yet or `Err` on any I/O failure (never mutating `State`!).
pub fn prescan_tail_seed(
    transcript_path: &Path,
    two_phase_plan_mode: bool,
    last_user_input_sha256: &str,
) -> Result<Option<PreScannedTail>, String> {
    let Some(fp_before) = transcript_fingerprint(transcript_path)? else {
        return Ok(None);
    };
    let (end_offset, line_count) = scan_last_complete_line(transcript_path)?;
    let min_digest_coverage = DIGEST_HISTORY_WINDOW_BYTES;

    struct TailReplayResult {
        chosen_start: u64,
        branch_max: i64,
        in_plan: bool,
        two_phase: bool,
        in_ctrl: bool,
        ctrl_verified: bool,
        pre_trailing_user_ctrl: (bool, bool),
        last_user_hash: String,
        trailing_open_user_turn: Option<(i64, u64, u64)>,
        awaiting_host_stop_step: Option<(i64, u64)>,
        step_offsets: std::collections::BTreeMap<i64, u64>,
        step_meta: std::collections::BTreeMap<i64, StepMeta>,
        user_turn_steps: Vec<i64>,
        control_turn_steps: Vec<i64>,
        dead_ranges: Vec<ByteRange>,
        turn_substantive_tools: u32,
        turn_has_mutations: bool,
        turn_first_substantive_step: Option<i64>,
        turn_first_mutation_step: Option<i64>,
        turn_first_edit_step: Option<i64>,
    }

    let mut best_result: Option<TailReplayResult> = None;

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

        let chosen_start = scan_start + slice_start as u64;
        let chosen_slice = &tail_bytes[slice_start..];

        let mut res = TailReplayResult {
            chosen_start,
            branch_max: -1,
            in_plan: false,
            two_phase: two_phase_plan_mode,
            in_ctrl: false,
            ctrl_verified: chosen_start == 0,
            pre_trailing_user_ctrl: (false, chosen_start == 0),
            last_user_hash: last_user_input_sha256.to_string(),
            trailing_open_user_turn: None,
            awaiting_host_stop_step: None,
            step_offsets: Default::default(),
            step_meta: Default::default(),
            user_turn_steps: Vec::new(),
            control_turn_steps: Vec::new(),
            dead_ranges: Vec::new(),
            turn_substantive_tools: 0,
            turn_has_mutations: false,
            turn_first_substantive_step: None,
            turn_first_mutation_step: None,
            turn_first_edit_step: None,
        };
        let mut local_turn_seq = 0u64;
        let mut meta_tool_steps: std::collections::BTreeSet<i64> = Default::default();
        // MF-R3: When starting mid-file (`chosen_start > 0`), `in_ctrl` is UNVERIFIED until an
        // explicit `USER_INPUT` is observed inside the scan window. Track observed `(step, is_ctrl)`
        // user-turn anchors so rewinds also restore `ctrl_verified` accurately.
        let mut ctrl_verified = chosen_start == 0;
        let mut seen_user_turns: Vec<(i64, bool)> = Vec::new();

        if has_line {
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
                    if is_branch_anchor && idx <= res.branch_max {
                        if let Some(dead_min_off) =
                            res.step_offsets.range(idx..).map(|(_, &off)| off).min()
                            && dead_min_off >= chosen_start
                            && dead_min_off < line_start_offset
                        {
                            let rel_start = (dead_min_off - chosen_start) as usize;
                            let rel_end = (line_start_offset - chosen_start) as usize;
                            record_segmented_dead_ranges_from_slice(
                                &mut res.dead_ranges,
                                &chosen_slice[rel_start..rel_end],
                                dead_min_off,
                                idx,
                            );
                        }
                        res.step_offsets.split_off(&idx);
                        res.step_meta.split_off(&idx);
                        meta_tool_steps.split_off(&idx);
                        let before = res.user_turn_steps.len();
                        res.user_turn_steps.retain(|&s| s < idx);
                        let popped = before - res.user_turn_steps.len();
                        local_turn_seq = local_turn_seq.saturating_sub(popped as u64);
                        seen_user_turns.retain(|&(s, _)| s < idx);
                        res.branch_max = idx.saturating_sub(1);
                        res.in_plan = res.two_phase;
                        if let Some(&(_, was_ctrl)) = seen_user_turns.last() {
                            res.in_ctrl = was_ctrl;
                            ctrl_verified = true;
                        } else {
                            res.in_ctrl = false;
                            ctrl_verified = chosen_start == 0;
                        }
                        res.trailing_open_user_turn = None;
                        res.awaiting_host_stop_step = None;
                        res.turn_substantive_tools = 0;
                        res.turn_has_mutations = false;
                        res.turn_first_substantive_step = None;
                        res.turn_first_mutation_step = None;
                        res.turn_first_edit_step = None;
                        for (&si, m) in &res.step_meta {
                            if m.human_turn_seq == local_turn_seq {
                                res.turn_substantive_tools = res
                                    .turn_substantive_tools
                                    .saturating_add(m.substantive_tool_count);
                                if m.is_substantive || m.substantive_tool_count > 0 {
                                    res.turn_first_substantive_step = Some(
                                        res.turn_first_substantive_step.map_or(si, |f| f.min(si)),
                                    );
                                }
                                if m.is_non_read_only {
                                    res.turn_has_mutations = true;
                                    res.turn_first_mutation_step = Some(
                                        res.turn_first_mutation_step.map_or(si, |f| f.min(si)),
                                    );
                                }
                                if m.is_edit {
                                    res.turn_first_edit_step =
                                        Some(res.turn_first_edit_step.map_or(si, |f| f.min(si)));
                                }
                            }
                        }
                    }

                    res.step_offsets.insert(idx, line_start_offset);
                    res.branch_max = res.branch_max.max(idx);

                    if !res.in_ctrl
                        && let Some(plan_on) = detect_plan_mode_system_msg(&step)
                    {
                        res.two_phase = true;
                        res.in_plan = plan_on;
                    }

                    if step.step_type == "USER_INPUT" {
                        let req = extract_user_request(&step.content);
                        let prev_ctrl_pair = (res.in_ctrl, ctrl_verified);
                        ctrl_verified = true;
                        if is_control_command(&req) {
                            res.in_ctrl = true;
                            seen_user_turns.push((idx, true));
                            res.trailing_open_user_turn = None;
                        } else {
                            res.in_ctrl = false;
                            res.pre_trailing_user_ctrl = prev_ctrl_pair;
                            seen_user_turns.push((idx, false));
                            if res.two_phase {
                                res.in_plan = true;
                            }
                            local_turn_seq = local_turn_seq.saturating_add(1);
                            res.last_user_hash = sha256_hex(req.as_bytes());
                            res.user_turn_steps.push(idx);
                            res.turn_substantive_tools = 0;
                            res.turn_has_mutations = false;
                            res.turn_first_substantive_step = None;
                            res.turn_first_mutation_step = None;
                            res.turn_first_edit_step = None;
                            res.awaiting_host_stop_step = None;
                            res.trailing_open_user_turn =
                                Some((idx, line_start_offset, line_start_no));
                        }
                    } else if !res.in_ctrl && step.step_type == "PLANNER_RESPONSE" {
                        res.trailing_open_user_turn = None;
                        if step.status == "DONE" {
                            for (i, tc) in step.tool_calls.iter().enumerate() {
                                if is_render_meta_tool(&tc.name) {
                                    meta_tool_steps.insert(idx + 1 + i as i64);
                                }
                                if tc.name == "enter_plan_mode" {
                                    res.in_plan = true;
                                } else if tc.name == "exit_plan_mode" {
                                    res.in_plan = false;
                                } else if is_explicit_edit_tool(&tc.name) {
                                    res.in_plan = false;
                                    res.two_phase = false;
                                }
                            }
                            if step.tool_calls.is_empty() {
                                res.awaiting_host_stop_step = Some((idx, cur_offset));
                            } else {
                                let sig = classify_row_signal(&step, false);
                                if sig.substantive_tool_count > 0 {
                                    if res
                                        .awaiting_host_stop_step
                                        .is_some_and(|(aw_step, _)| idx > aw_step)
                                    {
                                        res.awaiting_host_stop_step = None;
                                    }
                                    res.turn_substantive_tools = res
                                        .turn_substantive_tools
                                        .saturating_add(sig.substantive_tool_count);
                                    res.turn_first_substantive_step = Some(
                                        res.turn_first_substantive_step.map_or(idx, |f| f.min(idx)),
                                    );
                                }
                                if sig.is_non_read_only {
                                    res.turn_has_mutations = true;
                                    res.turn_first_mutation_step = Some(
                                        res.turn_first_mutation_step.map_or(idx, |f| f.min(idx)),
                                    );
                                }
                                if sig.is_edit {
                                    res.turn_first_edit_step =
                                        Some(res.turn_first_edit_step.map_or(idx, |f| f.min(idx)));
                                }
                                res.step_meta.insert(
                                    idx,
                                    StepMeta {
                                        start_offset: line_start_offset,
                                        end_offset: cur_offset,
                                        human_turn_seq: local_turn_seq,
                                        substantive_tool_count: sig.substantive_tool_count,
                                        is_substantive: sig.is_substantive,
                                        is_non_read_only: sig.is_non_read_only,
                                        is_edit: sig.is_edit,
                                        is_priority: sig.is_priority,
                                        ctrl_verified: ctrl_verified && !res.in_ctrl,
                                    },
                                );
                            }
                        }
                    } else if !res.in_ctrl {
                        let is_meta_generic =
                            step.step_type == "GENERIC" && meta_tool_steps.contains(&idx);
                        if !is_meta_generic {
                            let sig = classify_row_signal(&step, false);
                            if (sig.is_priority || step.step_type == "ERROR_MESSAGE")
                                && res
                                    .awaiting_host_stop_step
                                    .is_some_and(|(aw_step, _)| idx > aw_step)
                            {
                                res.awaiting_host_stop_step = None;
                            }
                            res.step_meta.insert(
                                idx,
                                StepMeta {
                                    start_offset: line_start_offset,
                                    end_offset: cur_offset,
                                    human_turn_seq: local_turn_seq,
                                    substantive_tool_count: 0,
                                    is_substantive: sig.is_substantive,
                                    is_non_read_only: sig.is_non_read_only,
                                    is_edit: sig.is_edit,
                                    is_priority: sig.is_priority,
                                    ctrl_verified: ctrl_verified && !res.in_ctrl,
                                },
                            );
                        }
                    }
                }
            }
        }

        res.ctrl_verified = ctrl_verified;
        res.control_turn_steps = seen_user_turns
            .iter()
            .filter(|&&(_, is_ctrl)| is_ctrl)
            .map(|&(s, _)| s)
            .collect();

        let cursor_candidate = res
            .trailing_open_user_turn
            .map(|(_, u_off, _)| u_off)
            .unwrap_or(end_offset);
        let coverage_ok = has_line
            && (chosen_start == 0
                || cursor_candidate.saturating_sub(chosen_start) >= min_digest_coverage);
        best_result = Some(res);
        if coverage_ok || scan_start == 0 {
            break;
        }
    }

    let fp_after = transcript_fingerprint(transcript_path)?;
    let stable_fp = fp_after.filter(|after| *after == fp_before);

    let res = best_result.expect("TAIL_SEED_WINDOWS is non-empty");
    Ok(Some(PreScannedTail {
        fingerprint: stable_fp,
        two_phase_input: two_phase_plan_mode,
        end_offset,
        line_count,
        chosen_start: res.chosen_start,
        branch_max: res.branch_max,
        in_plan: res.in_plan,
        two_phase: res.two_phase,
        in_ctrl: res.in_ctrl,
        ctrl_verified: res.ctrl_verified,
        pre_trailing_user_ctrl: res.pre_trailing_user_ctrl,
        last_user_hash: res.last_user_hash,
        trailing_open_user_turn: res.trailing_open_user_turn,
        awaiting_host_stop_step: res.awaiting_host_stop_step,
        step_offsets: res.step_offsets,
        step_meta: res.step_meta,
        user_turn_steps: res.user_turn_steps,
        control_turn_steps: res.control_turn_steps,
        dead_ranges: res.dead_ranges,
        turn_substantive_tools: res.turn_substantive_tools,
        turn_has_mutations: res.turn_has_mutations,
        turn_first_substantive_step: res.turn_first_substantive_step,
        turn_first_mutation_step: res.turn_first_mutation_step,
        turn_first_edit_step: res.turn_first_edit_step,
    }))
}

/// Atomically apply a `PreScannedTail` onto `state` in memory (infallible, zero disk I/O).
pub fn apply_prescanned_tail_seed(state: &mut State, res: PreScannedTail) {
    // Reset branch-tracking state cleanly so repeated tail seeds never leak stale offsets
    state.step_offsets.clear();
    state.step_meta.clear();
    state.step_meta_truncated = false;
    state.step_offsets_floor_step = 0;
    state.user_turn_steps.clear();
    state.control_turn_steps.clear();
    state.dead_ranges.clear();
    state.turn_substantive_tools = 0;
    state.turn_has_mutations = false;
    state.turn_first_substantive_step = None;
    state.turn_first_mutation_step = None;
    state.turn_first_edit_step = None;
    state.signals = ReviewSignals::default();
    state.signals_need_rescan = false;
    state.awaiting_host_stop = None;
    state.clear_final_targets();
    state.wip_concern_charges.clear();
    state.clear_immunity();

    let chosen_start = res.chosen_start;
    let first_indexed_step = res.step_offsets.keys().next().copied().unwrap_or(0);
    for (k, v) in res.step_offsets {
        state.record_step_offset(k, v);
    }
    if chosen_start > 0 {
        state.step_offsets_floor_step = state.step_offsets_floor_step.max(first_indexed_step);
    }
    for (k, m) in res.step_meta {
        state.record_step_meta(k, m);
    }
    state.user_turn_steps = res.user_turn_steps;
    state.control_turn_steps = res.control_turn_steps;
    state.dead_ranges = res.dead_ranges;
    state.trusted_dead_range_floor_offset = chosen_start;
    state.trusted_floor_initialized = true;
    state.digest_window_bytes = DIGEST_HISTORY_WINDOW_BYTES;

    state.meta = ByteCursor {
        byte_offset: res.end_offset,
        line_no: res.line_count,
    };
    state.transcript_size = res.end_offset;
    state.branch_max_step = res.branch_max;
    state.in_plan_mode = res.in_plan;
    state.two_phase_plan_mode = res.two_phase;
    state.in_control_turn = res.in_ctrl;
    state.ctrl_verified = res.ctrl_verified;
    state.last_user_input_sha256 = res.last_user_hash;
    state.turn_substantive_tools = res.turn_substantive_tools;
    state.turn_has_mutations = res.turn_has_mutations;
    state.turn_first_substantive_step = res.turn_first_substantive_step;
    state.turn_first_mutation_step = res.turn_first_mutation_step;
    state.turn_first_edit_step = res.turn_first_edit_step;
    let next_cursor_version = state.review_cursor.cursor_version.saturating_add(1);
    state.host_async_signal = None;
    if let Some((u_idx, u_off, u_line)) = res.trailing_open_user_turn {
        let (pre_in_ctrl, pre_ctrl_verified) = res.pre_trailing_user_ctrl;
        state.human_turn_seq = state.human_turn_seq.max(1);
        state.awaiting_host_stop = None;
        state.review_cursor = ReviewCursor {
            byte_offset: u_off,
            line_no: u_line,
            max_reviewed_step: u_idx.saturating_sub(1),
            in_control_turn: pre_in_ctrl,
            ctrl_verified: pre_ctrl_verified,
            pairing: Default::default(),
            cursor_version: next_cursor_version,
            current_turn_seq: state.human_turn_seq.saturating_sub(1),
            pending_async: Default::default(),
            async_overflow: false,
            turn_modified_paths: Default::default(),
            turn_modified_paths_overflowed: false,
        };
    } else {
        state.awaiting_host_stop =
            res.awaiting_host_stop_step
                .map(|(step, through_byte_offset)| AwaitingHostStop {
                    generation: state.generation,
                    branch_epoch: state.branch_epoch,
                    human_turn_seq: state.human_turn_seq,
                    loop_seq: state.loop_seq,
                    through_byte_offset,
                    step,
                });
        state.review_cursor = ReviewCursor {
            byte_offset: res.end_offset,
            line_no: res.line_count,
            max_reviewed_step: res.branch_max,
            in_control_turn: res.in_ctrl,
            ctrl_verified: res.ctrl_verified,
            pairing: Default::default(),
            cursor_version: next_cursor_version,
            current_turn_seq: state.human_turn_seq,
            pending_async: Default::default(),
            async_overflow: false,
            turn_modified_paths: Default::default(),
            turn_modified_paths_overflowed: false,
        };
    }
    // Re-align step_meta human_turn_seq for the trailing turn if needed, and compute unread signals
    rebuild_signals_and_turn_watermarks(state);
    // Preserve tail-seeded current turn counters when local_turn_seq differed from state.human_turn_seq
    state.turn_substantive_tools = res.turn_substantive_tools;
    state.turn_has_mutations = res.turn_has_mutations;
    state.turn_first_substantive_step = res.turn_first_substantive_step;
    state.turn_first_mutation_step = res.turn_first_mutation_step;
    state.turn_first_edit_step = res.turn_first_edit_step;
    state.needs_context_digest = true;
}

/// First attach or `/advisor on` tail seeding (docs/lifecycle.md):
/// Positions `meta` at the last complete `\n` in `transcript.jsonl`, replays trailing lines
/// (expanding window up to 1 MiB so at least `DIGEST_HISTORY_WINDOW_BYTES` = 256 KiB
/// preceding the final `review_cursor.byte_offset` is covered for dead-range reconstruction when
/// possible), and initializes `trusted_dead_range_floor_offset` to the verified scan floor so
/// `build_structured_digest` never exposes unverified discarded bytes preceding the tail window.
pub fn seed_state_from_tail(state: &mut State, transcript_path: &Path) -> Result<(), String> {
    if let Some(scanned) = prescan_tail_seed(
        transcript_path,
        state.two_phase_plan_mode,
        &state.last_user_input_sha256,
    )? {
        apply_prescanned_tail_seed(state, scanned);
    }
    Ok(())
}

/// Legacy raw-tail digest builder retained for compatibility tests; production reviews use
/// `build_structured_digest` (unified 256 KiB trusted window, strictly 16 KiB capped).
pub fn build_tail_digest(
    transcript_path: &Path,
    before_offset: u64,
    dead_ranges: &[ByteRange],
    max_bytes: usize,
    cfg: &Config,
) -> String {
    build_tail_digest_from(
        transcript_path,
        before_offset,
        dead_ranges,
        0,
        max_bytes,
        cfg,
    )
}

/// Legacy raw-tail digest builder clipped above `trusted_floor_offset`; production reviews use
/// `build_structured_digest`.
pub fn build_tail_digest_from(
    transcript_path: &Path,
    before_offset: u64,
    dead_ranges: &[ByteRange],
    trusted_floor_offset: u64,
    max_bytes: usize,
    cfg: &Config,
) -> String {
    if before_offset == 0 || trusted_floor_offset >= before_offset || !transcript_path.exists() {
        return String::new();
    }
    let Ok(mut file) = File::open(transcript_path) else {
        return String::new();
    };
    let scan_window = digest_scan_window(max_bytes);
    let scan_start = before_offset
        .saturating_sub(scan_window)
        .max(trusted_floor_offset);
    if scan_start >= before_offset {
        return String::new();
    }
    let starts_on_line_boundary = if scan_start == 0 {
        true
    } else if file.seek(SeekFrom::Start(scan_start - 1)).is_ok() {
        let mut prev = [0u8; 1];
        file.read_exact(&mut prev).is_ok() && prev[0] == b'\n'
    } else {
        false
    };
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
    if !starts_on_line_boundary {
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
        let r = render_step_with_options(
            &step,
            0,
            None,
            &mut pairing,
            &mut full_reader,
            cfg,
            &redact_globs,
            RenderOptions::digest(None, cfg.read_file_render, None)
                .with_transcript_path(Some(transcript_path))
                .with_source_line_locator(Some((line_offset, line_len))),
        );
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

/// Strict UTF-8-safe byte-accounting writer guaranteeing `len() <= cap` at every write
/// (accounting for headers, newlines, bullets, and truncation markers with zero grace overflow).
pub struct BoundedDigestWriter {
    buf: String,
    cap: usize,
}

impl BoundedDigestWriter {
    pub fn new(cap: usize) -> Self {
        let cap = cap.min(DIGEST_MAX_BYTES);
        Self {
            buf: String::with_capacity(cap),
            cap,
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.cap.saturating_sub(self.buf.len())
    }

    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Append `s` strictly if the entire string fits within `self.remaining()`.
    pub fn try_push_str(&mut self, s: &str) -> bool {
        if s.len() > self.remaining() {
            return false;
        }
        self.buf.push_str(s);
        debug_assert!(self.buf.len() <= self.cap);
        true
    }

    /// Append `header + strictly_truncated_body + "\n"` within `section_cap.min(self.remaining())`,
    /// returning the exact appended slice if written.
    pub fn push_bounded_section(
        &mut self,
        header: &str,
        body: &str,
        section_cap: usize,
        head_ratio_num: usize,
        head_ratio_den: usize,
    ) -> Option<String> {
        let budget = section_cap.min(self.remaining());
        let body_trimmed = body.trim();
        if body_trimmed.is_empty() {
            return None;
        }
        let overhead = header.len().saturating_add(1);
        if budget <= overhead {
            return None;
        }
        let body_budget = budget - overhead;
        let clipped = safety::truncate_utf8_head_tail_strict(
            body_trimmed,
            body_budget,
            head_ratio_num,
            head_ratio_den,
        );
        if clipped.is_empty() {
            return None;
        }
        let total = header.len().saturating_add(clipped.len()).saturating_add(1);
        if total > budget {
            return None;
        }
        let mut block = String::with_capacity(total);
        block.push_str(header);
        block.push_str(&clipped);
        block.push('\n');
        debug_assert!(block.len() <= budget);
        self.buf.push_str(&block);
        debug_assert!(self.buf.len() <= self.cap);
        Some(block)
    }

    /// Append a complete pre-built sub-writer block strictly if it fits within `self.remaining()`.
    pub fn push_sub_writer(&mut self, sub: BoundedDigestWriter) -> Option<String> {
        if sub.is_empty() || sub.len() > self.remaining() {
            return None;
        }
        let s = sub.into_string();
        self.buf.push_str(&s);
        debug_assert!(self.buf.len() <= self.cap);
        Some(s)
    }

    pub fn into_string(self) -> String {
        debug_assert!(self.buf.len() <= self.cap);
        self.buf
    }
}

/// Explicit causal target for structured digest construction (M2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestTarget {
    pub target_turn_seq: u64,
    pub before_offset: u64,
    pub batch_first_step: Option<i64>,
    pub batch_contains_user_input: bool,
    pub is_historical_final: bool,
}

/// Branch-valid, confirmed-delivered prior advisor note passed into structured digest (M5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorDeliveredAdvice {
    pub note_id: String,
    pub severity: Severity,
    pub source_step: i64,
    pub scrubbed_note: String,
}

impl PriorDeliveredAdvice {
    pub fn from_raw_note(note_id: String, severity: Severity, source_step: i64, raw: &str) -> Self {
        Self {
            note_id,
            severity,
            source_step,
            scrubbed_note: safety::scrub(raw),
        }
    }
}

/// Bounded `FullTranscriptReader` limits enforced inside structured digest rendering (S6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullReaderBudget {
    pub max_total_read_bytes: u64,
    pub max_expansions: usize,
    pub max_line_bytes: usize,
}

impl Default for FullReaderBudget {
    fn default() -> Self {
        Self {
            max_total_read_bytes: DIGEST_FULL_READER_MAX_BYTES,
            max_expansions: DIGEST_FULL_READER_MAX_EXPANSIONS,
            max_line_bytes: DIGEST_FULL_READER_MAX_LINE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructuredDigest {
    /// Complete structured digest (including outer `[Context digest ...]` header), strictly `<= max_bytes`.
    pub text: String,
    /// Watched-trajectory sections ONLY (`[User Goal]`, `[Artifact & Verification Ledger]`,
    /// `[Recent Steps]`), excluding `[Previously delivered advice ...]` for M5 quarantine isolation.
    pub trajectory_only_text: String,
    /// `None` when goal recovery was skipped (`batch_contains_user_input == true` or empty digest);
    /// `Some(true)` when target turn's `USER_INPUT` was recovered into `[User Goal]`;
    /// `Some(false)` when no trusted `USER_INPUT` for `target_turn_seq` existed in window.
    pub goal_recovered: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOutcome {
    Attempted,
    Succeeded,
    Failed,
    Unknown,
}

impl EditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Attempted => "attempted",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

struct EditLedgerEntry {
    target: String,
    outcome: EditOutcome,
    last_call_step: i64,
    error_snippet: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmdOutcome {
    Succeeded,
    Failed,
    Running,
    Unknown,
}

impl CmdOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Running => "running",
            Self::Unknown => "unknown",
        }
    }
}

struct CommandLedgerEntry {
    command: String,
    is_sensitive: bool,
    outcome: CmdOutcome,
    exit_code: Option<i32>,
    error_snippet: Option<String>,
    task_id: Option<String>,
}

fn sender_matches_task_id(sender: &str, task_id: &str) -> bool {
    let s = sender.trim();
    let t = task_id.trim();
    if s.is_empty() || t.is_empty() {
        return false;
    }
    if s == t {
        return true;
    }
    let tail = s.rsplit('/').next().unwrap_or(s);
    if let Some(step_num) = tail.strip_prefix("task-")
        && !step_num.is_empty()
        && step_num.chars().all(|c| c.is_ascii_digit())
    {
        return t == format!("step-{step_num}") || t == tail;
    }
    false
}

/// Build the structured, artifact-anchored context digest strictly bounded to
/// `max_bytes.min(DIGEST_MAX_BYTES)` (`DIGEST_MAX_BYTES = 16_384`), consuming ONLY live non-dead
/// rows from one bounded disk read over `[effective_trusted_floor, target.before_offset)` (up to
/// 256 KiB) followed by a bounded two-pass in-memory scan over the parsed slice.
pub fn build_structured_digest(
    transcript_path: &Path,
    state: &State,
    target: DigestTarget,
    prior_advice: &[PriorDeliveredAdvice],
    max_bytes: usize,
    cfg: &Config,
) -> StructuredDigest {
    build_structured_digest_with_budget(
        transcript_path,
        state,
        target,
        prior_advice,
        max_bytes,
        cfg,
        FullReaderBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_structured_digest_with_budget(
    transcript_path: &Path,
    state: &State,
    target: DigestTarget,
    prior_advice: &[PriorDeliveredAdvice],
    max_bytes: usize,
    cfg: &Config,
    reader_budget: FullReaderBudget,
) -> StructuredDigest {
    build_structured_digest_with_live_edits(
        transcript_path,
        state,
        target,
        prior_advice,
        None,
        false,
        max_bytes,
        cfg,
        reader_budget,
    )
}

/// Like `build_structured_digest_with_budget`, also accepting the prepared live batch's
/// `live_modified_paths` and `live_modified_paths_overflowed` so files read in history and
/// modified later in the live batch on a rotation turn never emit stale disk `Locator` pointers
/// (SF-R6).
#[allow(clippy::too_many_arguments)]
pub fn build_structured_digest_with_live_edits(
    transcript_path: &Path,
    state: &State,
    target: DigestTarget,
    prior_advice: &[PriorDeliveredAdvice],
    live_modified_paths: Option<&BTreeSet<String>>,
    live_modified_paths_overflowed: bool,
    max_bytes: usize,
    cfg: &Config,
    reader_budget: FullReaderBudget,
) -> StructuredDigest {
    let effective_max_bytes = max_bytes.min(DIGEST_MAX_BYTES);
    if effective_max_bytes == 0 {
        return StructuredDigest::default();
    }

    let effective_trusted_floor = state.effective_trusted_digest_floor();
    let scan_start = target
        .before_offset
        .saturating_sub(DIGEST_HISTORY_WINDOW_BYTES)
        .max(effective_trusted_floor);
    let can_scan =
        target.before_offset > 0 && scan_start < target.before_offset && transcript_path.exists();

    if !can_scan && prior_advice.is_empty() {
        return StructuredDigest::default();
    }

    struct DigestChunk {
        text: String,
        locator_fallback: Option<LocatorFallback>,
    }

    let ws_opt = (!state.workspace_root.is_empty()).then(|| Path::new(&state.workspace_root));

    let mut recovered_user_goal: Option<String> = None;
    let mut edit_entries: Vec<EditLedgerEntry> = Vec::new();
    let mut edit_index_by_target: BTreeMap<String, usize> = BTreeMap::new();
    let mut pending_edit_results: BTreeMap<i64, Vec<(usize, i64, bool)>> = BTreeMap::new();
    let mut cmd_entries: Vec<CommandLedgerEntry> = Vec::new();
    let mut pending_cmd_results: BTreeMap<i64, usize> = BTreeMap::new();
    let mut recent_chunks: Vec<DigestChunk> = Vec::new();

    if can_scan && let Ok(mut file) = File::open(transcript_path) {
        let starts_on_line_boundary = if scan_start == 0 {
            true
        } else if file.seek(SeekFrom::Start(scan_start - 1)).is_ok() {
            let mut prev = [0u8; 1];
            file.read_exact(&mut prev).is_ok() && prev[0] == b'\n'
        } else {
            false
        };

        let mut raw = Vec::new();
        let read_ok = file.seek(SeekFrom::Start(scan_start)).is_ok()
            && file
                .take(target.before_offset - scan_start)
                .read_to_end(&mut raw)
                .is_ok();

        if read_ok && !raw.is_empty() {
            let (slice, slice_start_offset) = if starts_on_line_boundary {
                (raw.as_slice(), scan_start)
            } else if let Some(pos) = raw.iter().position(|&b| b == b'\n') {
                (&raw[pos + 1..], scan_start + pos as u64 + 1)
            } else {
                (&[][..], target.before_offset)
            };

            let slice_complete_lines = slice.iter().filter(|&&b| b == b'\n').count() as u64;
            let known_before_line_no: Option<u64> = if target.before_offset
                == state.review_cursor.byte_offset
                && state.review_cursor.line_no > 0
            {
                Some(state.review_cursor.line_no)
            } else if target.before_offset == state.meta.byte_offset && state.meta.line_no > 0 {
                Some(state.meta.line_no)
            } else {
                None
            };
            let mut next_line_no: Option<u64> = if slice_start_offset == 0 {
                Some(1)
            } else {
                known_before_line_no.and_then(|bln| {
                    bln.checked_sub(slice_complete_lines)
                        .and_then(|diff| diff.checked_add(1))
                })
            };

            struct ParsedDigestRow {
                line_offset: u64,
                line_len: u64,
                physical_line_no: u64,
                step_idx: i64,
                step: RawStep,
            }

            // Parse live non-dead JSONL lines ONCE in memory from the single bounded 256 KiB disk
            // read, advancing physical_line_no across every physical line (empty, invalid, dead,
            // and control lines) so FullTranscriptReader stays 1:1 aligned (S6, N2).
            let mut parsed_rows: Vec<ParsedDigestRow> = Vec::new();
            let mut parse_offset = slice_start_offset;
            for line_bytes in slice.split_inclusive(|&b| b == b'\n') {
                if !line_bytes.ends_with(b"\n") {
                    break;
                }
                let line_offset = parse_offset;
                let line_len = line_bytes.len() as u64;
                parse_offset += line_len;

                let physical_line_no = next_line_no.unwrap_or(0);
                if let Some(ref mut ln) = next_line_no {
                    *ln = ln.saturating_add(1);
                }

                if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                if state
                    .dead_ranges
                    .iter()
                    .any(|r| r.contains_offset(line_offset))
                {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(line_bytes) else {
                    continue;
                };
                let Ok(step) = serde_json::from_str::<RawStep>(line_str) else {
                    continue;
                };
                let Some(step_idx) = step.valid_step_index() else {
                    continue;
                };
                parsed_rows.push(ParsedDigestRow {
                    line_offset,
                    line_len,
                    physical_line_no,
                    step_idx,
                    step,
                });
            }

            let window_clipped = slice_start_offset > 0 || effective_trusted_floor > 0;
            let slice_has_user_input = parsed_rows
                .iter()
                .any(|row| row.step.step_type == "USER_INPUT");
            // SF6 + MF3-3: When a single non-control turn exceeds 256 KiB and the digest window
            // starts mid-turn without a USER_INPUT inside the slice, prove non-control state via:
            //  (a) single-turn continuity ONLY when a trusted non-control `USER_INPUT` anchor
            //      exists strictly BEFORE `target.before_offset` (not trailing after it!), no
            //      later `/advisor` control anchor precedes `target.before_offset`, AND the
            //      corresponding state/cursor is `VerifiedNonControl` (`!in_control_turn &&
            //      ctrl_verified`), or
            //  (b) exact per-row `(step_idx, start_offset == line_offset)` membership in
            //      `state.step_meta` with `ctrl_verified == true`.
            // Unpaired boundary `GENERIC` rows remain safely redacted via `window_clipped`.
            let step_is_strictly_before = |s: i64| -> bool {
                match state.step_offsets.get(&s) {
                    Some(&off) => off < target.before_offset,
                    None => {
                        state.trusted_dead_range_floor_offset == 0
                            && !state.step_offsets.is_empty()
                            && s < state.step_offsets_floor_step
                    }
                }
            };
            let last_user_before = state
                .user_turn_steps
                .iter()
                .copied()
                .filter(|&s| step_is_strictly_before(s))
                .max();
            let last_ctrl_before = state
                .control_turn_steps
                .iter()
                .copied()
                .filter(|&s| step_is_strictly_before(s))
                .max();
            let has_verified_non_ctrl_anchor_before = match (last_user_before, last_ctrl_before) {
                (Some(u), Some(c)) => u > c,
                (Some(_), None) => true,
                _ => false,
            };
            let single_turn_non_ctrl_proven = !slice_has_user_input
                && has_verified_non_ctrl_anchor_before
                && ((target.before_offset == state.meta.byte_offset
                    && !state.in_control_turn
                    && state.ctrl_verified)
                    || (target.before_offset == state.review_cursor.byte_offset
                        && !state.review_cursor.in_control_turn
                        && state.review_cursor.ctrl_verified
                        && state.review_cursor.current_turn_seq > 0));
            let row_proven_non_control = |step_idx: i64, line_offset: u64| -> bool {
                state
                    .step_meta
                    .get(&step_idx)
                    .is_some_and(|m| m.start_offset == line_offset && m.ctrl_verified)
            };

            let mut ctrl_verified = !window_clipped || single_turn_non_ctrl_proven;
            let mut in_ctrl = false;
            let mut pairing: BTreeMap<i64, ToolRef> = BTreeMap::new();
            let mut pairing_evicted = false;
            let mut full_reader = FullTranscriptReader::for_compact_path_bounded(
                transcript_path,
                reader_budget.max_total_read_bytes,
                reader_budget.max_expansions,
                reader_budget.max_line_bytes,
            );
            let redact_globs = cfg.build_redact_globset();
            let policy_sha = compute_privacy_policy_sha256(cfg);

            // Pass 1 (in-memory over parsed_rows): pre-collect non-sensitive edited paths across
            // verified live rows (plus current-turn modified paths from cursor and the prepared
            // live batch — SF-R6) so files edited anywhere in the digest window or live batch
            // are NEVER replaced with stale disk `Locator` pointers!
            let mut modified_paths: BTreeSet<String> =
                state.review_cursor.turn_modified_paths.clone();
            let mut modified_paths_overflowed = state.review_cursor.turn_modified_paths_overflowed
                || live_modified_paths_overflowed;
            if let Some(live_paths) = live_modified_paths {
                for p in live_paths {
                    if !modified_paths.contains(p) {
                        if modified_paths.len() < MAX_TURN_MODIFIED_PATHS {
                            modified_paths.insert(p.clone());
                        } else {
                            modified_paths_overflowed = true;
                            break;
                        }
                    }
                }
            }
            {
                let mut pre_ctrl_verified = !window_clipped || single_turn_non_ctrl_proven;
                let mut pre_in_ctrl = false;
                for row in &parsed_rows {
                    let step = &row.step;
                    if step.step_type == "USER_INPUT" {
                        let req = extract_user_request(&step.content);
                        pre_ctrl_verified = true;
                        pre_in_ctrl = is_control_command(&req);
                        continue;
                    }
                    if !pre_ctrl_verified && row_proven_non_control(row.step_idx, row.line_offset) {
                        pre_ctrl_verified = true;
                        pre_in_ctrl = false;
                    }
                    if pre_in_ctrl || !pre_ctrl_verified {
                        continue;
                    }
                    if step.step_type == "PLANNER_RESPONSE"
                        && !matches!(step.status.as_str(), "CANCELED" | "INVALID")
                    {
                        for tc in &step.tool_calls {
                            if is_explicit_edit_tool(&tc.name) {
                                if render::tool_targets_sensitive_path_in_workspace(
                                    tc,
                                    ws_opt,
                                    &redact_globs,
                                ) {
                                    modified_paths_overflowed = true;
                                } else {
                                    for p in render::extract_non_sensitive_edit_paths(
                                        tc,
                                        ws_opt,
                                        &redact_globs,
                                    ) {
                                        if !modified_paths.contains(&p) {
                                            if modified_paths.len() < MAX_TURN_MODIFIED_PATHS {
                                                modified_paths.insert(p);
                                            } else {
                                                modified_paths_overflowed = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Pass 2 (in-memory over parsed_rows): build [User Goal], Ledger, and [Recent Steps].
            for row in parsed_rows {
                let line_offset = row.line_offset;
                let line_len = row.line_len;
                let physical_line_no = row.physical_line_no;
                let step_idx = row.step_idx;
                let step = row.step;

                if step.step_type == "USER_INPUT" {
                    let req = extract_user_request(&step.content);
                    ctrl_verified = true;
                    if is_control_command(&req) {
                        in_ctrl = true;
                        continue;
                    }
                    in_ctrl = false;
                    if !target.batch_contains_user_input
                        && state.exact_turn_seq_for_user_step(step_idx)
                            == Some(target.target_turn_seq)
                    {
                        let scrubbed_req = safety::scrub(req.trim());
                        if !scrubbed_req.is_empty() {
                            recovered_user_goal = Some(scrubbed_req);
                        }
                    }
                    let r = render_step_with_options(
                        &step,
                        physical_line_no,
                        None,
                        &mut pairing,
                        &mut full_reader,
                        cfg,
                        &redact_globs,
                        RenderOptions::digest(ws_opt, cfg.read_file_render, Some(&modified_paths))
                            .with_modified_paths_overflowed(modified_paths_overflowed)
                            .with_transcript_path(Some(transcript_path))
                            .with_source_line_locator(Some((line_offset, line_len)))
                            .with_privacy_policy_sha256(Some(&policy_sha)),
                    );
                    if !r.text.is_empty() {
                        recent_chunks.push(DigestChunk {
                            text: r.text,
                            locator_fallback: r.locator_fallback,
                        });
                    }
                    continue;
                }

                if !ctrl_verified && row_proven_non_control(step_idx, line_offset) {
                    ctrl_verified = true;
                    in_ctrl = false;
                }

                if in_ctrl {
                    continue;
                }

                // M4: before `in_ctrl` is established by a verified `USER_INPUT` or trusted
                // boundary metadata inside a clipped window, NEVER emit raw content from unverified
                // pre-boundary steps (prevents cross-window `.env` outputs and `/advisor` control
                // steps from leaking).
                if !ctrl_verified {
                    if step.step_type == "GENERIC" {
                        recent_chunks.push(DigestChunk {
                            text: format!(
                                "[step {step_idx}] ← tool [history boundary — content omitted]\n"
                            ),
                            locator_fallback: None,
                        });
                    }
                    continue;
                }

                match step.step_type.as_str() {
                    "PLANNER_RESPONSE" => {
                        if matches!(step.status.as_str(), "CANCELED" | "INVALID") {
                            continue;
                        }
                        let full_step = render::fetch_full_step_if_needed(
                            &step,
                            physical_line_no,
                            &mut full_reader,
                        );
                        let effective_calls = full_step
                            .as_ref()
                            .filter(|fs| !fs.tool_calls.is_empty())
                            .map(|fs| fs.tool_calls.as_slice())
                            .unwrap_or(step.tool_calls.as_slice());

                        let mut newly_modified: Vec<String> = Vec::new();
                        let mut newly_overflowed = false;
                        for (i, tc) in effective_calls.iter().enumerate() {
                            let result_step = step_idx + 1 + i as i64;
                            if is_explicit_edit_tool(&tc.name) {
                                let is_sensitive = render::tool_targets_sensitive_path_in_workspace(
                                    tc,
                                    ws_opt,
                                    &redact_globs,
                                );
                                if is_sensitive {
                                    if !modified_paths_overflowed {
                                        modified_paths_overflowed = true;
                                        newly_overflowed = true;
                                    }
                                } else {
                                    for p in render::extract_non_sensitive_edit_paths(
                                        tc,
                                        ws_opt,
                                        &redact_globs,
                                    ) {
                                        if !modified_paths.contains(&p) {
                                            if modified_paths.len() < MAX_TURN_MODIFIED_PATHS {
                                                modified_paths.insert(p.clone());
                                                newly_modified.push(p);
                                            } else if !modified_paths_overflowed {
                                                modified_paths_overflowed = true;
                                                newly_overflowed = true;
                                            }
                                        }
                                    }
                                }
                                let initial_outcome = if step.status == "DONE" {
                                    EditOutcome::Attempted
                                } else {
                                    EditOutcome::Unknown
                                };
                                for target in render::extract_edit_ledger_targets_in_workspace(
                                    tc,
                                    ws_opt,
                                    &redact_globs,
                                ) {
                                    let entry_idx = if let Some(&existing) =
                                        edit_index_by_target.get(&target.dedup_key)
                                    {
                                        edit_entries[existing].target = target.display_label;
                                        edit_entries[existing].outcome = initial_outcome;
                                        edit_entries[existing].last_call_step = step_idx;
                                        edit_entries[existing].error_snippet = None;
                                        existing
                                    } else {
                                        let idx = edit_entries.len();
                                        edit_index_by_target.insert(target.dedup_key, idx);
                                        edit_entries.push(EditLedgerEntry {
                                            target: target.display_label,
                                            outcome: initial_outcome,
                                            last_call_step: step_idx,
                                            error_snippet: None,
                                        });
                                        idx
                                    };
                                    pending_edit_results.entry(result_step).or_default().push((
                                        entry_idx,
                                        step_idx,
                                        is_sensitive || target.is_sensitive,
                                    ));
                                }
                            } else if tc.name == "run_command" {
                                let is_sensitive = render::tool_targets_sensitive_path_in_workspace(
                                    tc,
                                    ws_opt,
                                    &redact_globs,
                                );
                                let command = render::extract_command_line_in_workspace(
                                    tc,
                                    ws_opt,
                                    &redact_globs,
                                )
                                .unwrap_or_else(|| "<command>".to_string());
                                let cmd_idx = cmd_entries.len();
                                cmd_entries.push(CommandLedgerEntry {
                                    command,
                                    is_sensitive,
                                    outcome: CmdOutcome::Unknown,
                                    exit_code: None,
                                    error_snippet: None,
                                    task_id: None,
                                });
                                pending_cmd_results.insert(result_step, cmd_idx);
                            }
                        }

                        if newly_overflowed {
                            for chunk in &mut recent_chunks {
                                if let Some(taken) = chunk.locator_fallback.take() {
                                    chunk.text = taken.fallback_text;
                                }
                            }
                        } else if !newly_modified.is_empty() {
                            for chunk in &mut recent_chunks {
                                if let Some(ref fb) = chunk.locator_fallback
                                    && newly_modified.iter().any(|k| {
                                        render::locator_fallback_matches_modified(fb, ws_opt, k)
                                    })
                                    && let Some(taken) = chunk.locator_fallback.take()
                                {
                                    chunk.text = taken.fallback_text;
                                }
                            }
                        }

                        let r = render_step_with_options(
                            &step,
                            physical_line_no,
                            full_step.as_ref(),
                            &mut pairing,
                            &mut full_reader,
                            cfg,
                            &redact_globs,
                            RenderOptions::digest(
                                ws_opt,
                                cfg.read_file_render,
                                Some(&modified_paths),
                            )
                            .with_modified_paths_overflowed(modified_paths_overflowed)
                            .with_transcript_path(Some(transcript_path))
                            .with_source_line_locator(Some((line_offset, line_len)))
                            .with_privacy_policy_sha256(Some(&policy_sha)),
                        );
                        if r.pairing_evicted {
                            pairing_evicted = true;
                        }
                        if !r.text.is_empty() {
                            recent_chunks.push(DigestChunk {
                                text: r.text,
                                locator_fallback: r.locator_fallback,
                            });
                        }
                    }
                    "GENERIC" => {
                        let tool_ref = pairing.get(&step_idx);
                        if tool_ref.is_some_and(|t| is_render_meta_tool(&t.name)) {
                            continue;
                        }
                        // M4: unpaired GENERIC in clipped or pairing-evicted window -> safe placeholder.
                        if (window_clipped || pairing_evicted) && tool_ref.is_none() {
                            recent_chunks.push(DigestChunk {
                                text: format!(
                                    "[step {step_idx}] ← tool [history boundary — content omitted]\n"
                                ),
                                locator_fallback: None,
                            });
                            continue;
                        }

                        // M13: pair GENERIC result with edit ledger entries
                        if let Some(mapped_edits) = pending_edit_results.get(&step_idx) {
                            let raw_err = step.error_text();
                            let (outcome, err_source) =
                                if matches!(step.status.as_str(), "ERROR" | "INVALID" | "CANCELED")
                                    || !raw_err.is_empty()
                                {
                                    let src = if !raw_err.is_empty() {
                                        raw_err.as_str()
                                    } else {
                                        render::strip_generic_timestamp_header(&step.content)
                                    };
                                    (EditOutcome::Failed, Some(src))
                                } else if step.status == "DONE" {
                                    (EditOutcome::Succeeded, None)
                                } else if step.status == "RUNNING" {
                                    (EditOutcome::Attempted, None)
                                } else {
                                    (EditOutcome::Unknown, None)
                                };
                            for &(entry_idx, call_step, is_sensitive) in mapped_edits {
                                let entry = &mut edit_entries[entry_idx];
                                if entry.last_call_step == call_step {
                                    entry.outcome = outcome;
                                    entry.error_snippet = if is_sensitive {
                                        None
                                    } else {
                                        err_source.and_then(|s| {
                                            render::extract_scrubbed_error_snippet(s, 100)
                                        })
                                    };
                                }
                            }
                        }

                        // M13 + MF6: pair GENERIC result with command ledger entry without promoting
                        // `CommandBodyVerdict::Inconclusive` to `Succeeded`.
                        if let Some(&cmd_idx) = pending_cmd_results.get(&step_idx) {
                            let entry = &mut cmd_entries[cmd_idx];
                            let raw_err = step.error_text();
                            if matches!(step.status.as_str(), "ERROR" | "INVALID" | "CANCELED")
                                || !raw_err.is_empty()
                            {
                                entry.outcome = CmdOutcome::Failed;
                                entry.exit_code = None;
                                if !entry.is_sensitive {
                                    let src = if !raw_err.is_empty() {
                                        raw_err.as_str()
                                    } else {
                                        render::strip_generic_timestamp_header(&step.content)
                                    };
                                    entry.error_snippet =
                                        render::extract_scrubbed_error_snippet(src, 140);
                                }
                            } else if step.status == "RUNNING"
                                || step
                                    .content
                                    .contains("running as a background task with task id:")
                            {
                                entry.outcome = CmdOutcome::Running;
                                entry.task_id = Some(
                                    render::extract_bg_task_id(&step.content)
                                        .unwrap_or_else(|| format!("step-{step_idx}")),
                                );
                            } else if step.status == "DONE" {
                                let stripped =
                                    render::strip_generic_timestamp_header(&step.content);
                                match render::detect_command_body_verdict(stripped) {
                                    CommandBodyVerdict::Failed { exit_code } => {
                                        entry.outcome = CmdOutcome::Failed;
                                        entry.exit_code = exit_code;
                                        if !entry.is_sensitive {
                                            entry.error_snippet =
                                                render::extract_scrubbed_error_snippet(
                                                    stripped, 140,
                                                );
                                        }
                                    }
                                    CommandBodyVerdict::ExplicitSuccess => {
                                        entry.outcome = CmdOutcome::Succeeded;
                                        entry.exit_code = None;
                                        entry.error_snippet = None;
                                    }
                                    CommandBodyVerdict::Inconclusive => {
                                        entry.outcome = CmdOutcome::Unknown;
                                        entry.exit_code = None;
                                        entry.error_snippet = None;
                                    }
                                }
                            } else {
                                entry.outcome = CmdOutcome::Unknown;
                            }
                        }

                        let r = render_step_with_options(
                            &step,
                            physical_line_no,
                            None,
                            &mut pairing,
                            &mut full_reader,
                            cfg,
                            &redact_globs,
                            RenderOptions::digest(
                                ws_opt,
                                cfg.read_file_render,
                                Some(&modified_paths),
                            )
                            .with_modified_paths_overflowed(modified_paths_overflowed)
                            .with_transcript_path(Some(transcript_path))
                            .with_source_line_locator(Some((line_offset, line_len)))
                            .with_privacy_policy_sha256(Some(&policy_sha)),
                        );
                        if !r.text.is_empty() {
                            recent_chunks.push(DigestChunk {
                                text: r.text,
                                locator_fallback: r.locator_fallback,
                            });
                        }
                    }
                    "SYSTEM_MESSAGE" => {
                        if step.content.contains("<advisor-feedback") {
                            continue;
                        }
                        if step.source != "SYSTEM_SDK" {
                            // MF6 + SF3-5: Use shared structured background task envelope parser;
                            // require an explicit sender match AND an anchored terminal envelope
                            // whose parent verdict is never overridden by body subprocess codes.
                            let env = render::parse_background_task_envelope(&step.content);
                            let matched_idx = env.sender.as_deref().and_then(|sender| {
                                cmd_entries.iter().position(|c| {
                                    c.outcome == CmdOutcome::Running
                                        && c.task_id
                                            .as_deref()
                                            .is_some_and(|tid| sender_matches_task_id(sender, tid))
                                })
                            });
                            if let Some(cidx) = matched_idx {
                                let entry = &mut cmd_entries[cidx];
                                match env.update {
                                    BackgroundTaskUpdate::Running
                                    | BackgroundTaskUpdate::Unknown => {
                                        // Progress, non-terminal, or conflicting evidence: keep Running.
                                    }
                                    BackgroundTaskUpdate::Terminal(
                                        CommandBodyVerdict::Failed { exit_code },
                                    ) => {
                                        entry.outcome = CmdOutcome::Failed;
                                        entry.exit_code = exit_code;
                                        if !entry.is_sensitive {
                                            entry.error_snippet =
                                                render::extract_scrubbed_error_snippet(
                                                    &step.content,
                                                    140,
                                                );
                                        }
                                    }
                                    BackgroundTaskUpdate::Terminal(
                                        CommandBodyVerdict::ExplicitSuccess,
                                    ) => {
                                        entry.outcome = CmdOutcome::Succeeded;
                                        entry.exit_code = None;
                                        entry.error_snippet = None;
                                    }
                                    BackgroundTaskUpdate::Terminal(
                                        CommandBodyVerdict::Inconclusive,
                                    ) => {
                                        // Clean structured terminal completion without exit code -> Unknown.
                                        entry.outcome = CmdOutcome::Unknown;
                                        entry.exit_code = None;
                                        entry.error_snippet = None;
                                    }
                                }
                            }
                        }
                        let r = render_step_with_options(
                            &step,
                            physical_line_no,
                            None,
                            &mut pairing,
                            &mut full_reader,
                            cfg,
                            &redact_globs,
                            RenderOptions::digest(
                                ws_opt,
                                cfg.read_file_render,
                                Some(&modified_paths),
                            )
                            .with_modified_paths_overflowed(modified_paths_overflowed)
                            .with_transcript_path(Some(transcript_path))
                            .with_source_line_locator(Some((line_offset, line_len)))
                            .with_privacy_policy_sha256(Some(&policy_sha)),
                        );
                        if !r.text.is_empty() {
                            recent_chunks.push(DigestChunk {
                                text: r.text,
                                locator_fallback: r.locator_fallback,
                            });
                        }
                    }
                    _ => {
                        let r = render_step_with_options(
                            &step,
                            physical_line_no,
                            None,
                            &mut pairing,
                            &mut full_reader,
                            cfg,
                            &redact_globs,
                            RenderOptions::digest(
                                ws_opt,
                                cfg.read_file_render,
                                Some(&modified_paths),
                            )
                            .with_modified_paths_overflowed(modified_paths_overflowed)
                            .with_transcript_path(Some(transcript_path))
                            .with_source_line_locator(Some((line_offset, line_len)))
                            .with_privacy_policy_sha256(Some(&policy_sha)),
                        );
                        if !r.text.is_empty() {
                            recent_chunks.push(DigestChunk {
                                text: r.text,
                                locator_fallback: r.locator_fallback,
                            });
                        }
                    }
                }
            }
        }
    }

    // Assemble bounded structured digest (M12 + SF8): hard cap `effective_max_bytes <= DIGEST_MAX_BYTES`
    // counting EVERY byte.
    let mut out = BoundedDigestWriter::new(effective_max_bytes);
    let mut traj_only = String::new();
    if !out.try_push_str(DIGEST_OUTER_HEADER) {
        return StructuredDigest::default();
    }
    let mut sections_written = 0usize;

    // Section 1: [User Goal] (<= 2,400 B; omitted if live batch already contains USER_INPUT)
    let mut goal_written = false;
    if !target.batch_contains_user_input
        && let Some(ref goal_text) = recovered_user_goal
        && let Some(block) =
            out.push_bounded_section("[User Goal]\n", goal_text, DIGEST_USER_GOAL_MAX_BYTES, 2, 3)
    {
        traj_only.push_str(&block);
        sections_written += 1;
        goal_written = true;
    }

    // Section 2: [Artifact & Verification Ledger] (<= 2,000 B)
    if !edit_entries.is_empty() || !cmd_entries.is_empty() {
        let sec_cap = DIGEST_LEDGER_MAX_BYTES.min(out.remaining());
        let mut sec = BoundedDigestWriter::new(sec_cap);
        let header = if sections_written > 0 {
            "\n[Artifact & Verification Ledger]\n"
        } else {
            "[Artifact & Verification Ledger]\n"
        };
        if sec.try_push_str(header) {
            // SF8: Prioritize newest Failed / Running commands over older routine passing commands
            // when selecting up to DIGEST_MAX_COMMANDS (5), preserving chronological order.
            let mut selected_cmd_indices: Vec<usize> = Vec::with_capacity(DIGEST_MAX_COMMANDS);
            for (idx, c) in cmd_entries.iter().enumerate().rev() {
                if selected_cmd_indices.len() >= DIGEST_MAX_COMMANDS {
                    break;
                }
                if matches!(c.outcome, CmdOutcome::Failed | CmdOutcome::Running) {
                    selected_cmd_indices.push(idx);
                }
            }
            for (idx, _) in cmd_entries.iter().enumerate().rev() {
                if selected_cmd_indices.len() >= DIGEST_MAX_COMMANDS {
                    break;
                }
                if !selected_cmd_indices.contains(&idx) {
                    selected_cmd_indices.push(idx);
                }
            }
            selected_cmd_indices.sort_unstable();

            let cmd_lines: Vec<String> = selected_cmd_indices
                .into_iter()
                .map(|idx| {
                    let c = &cmd_entries[idx];
                    let status_str = match (c.outcome, c.exit_code) {
                        (CmdOutcome::Failed, Some(code)) => format!("failed (exit {code})"),
                        (other, _) => other.as_str().to_string(),
                    };
                    let raw_line = match &c.error_snippet {
                        Some(snip) if c.outcome == CmdOutcome::Failed => {
                            format!("- `{}` [{status_str}: {snip}]", c.command)
                        }
                        _ => format!("- `{}` [{status_str}]", c.command),
                    };
                    let mut bounded = safety::truncate_utf8_strict(&raw_line, 240, "...");
                    bounded.push('\n');
                    bounded
                })
                .collect();

            let cmd_block_bytes: usize = if cmd_lines.is_empty() {
                0
            } else {
                "Recent commands:\n".len() + cmd_lines.iter().map(String::len).sum::<usize>()
            };

            let mut any_ledger_item = false;

            if !edit_entries.is_empty() {
                let edit_header = "Edit targets:\n";
                let edit_lines: Vec<String> = edit_entries
                    .iter()
                    .map(|e| {
                        let raw_line = match &e.error_snippet {
                            Some(snip) if e.outcome == EditOutcome::Failed => {
                                format!("- {} [failed: {snip}]", e.target)
                            }
                            _ => format!("- {} [{}]", e.target, e.outcome.as_str()),
                        };
                        let mut bounded = safety::truncate_utf8_strict(&raw_line, 200, "...");
                        bounded.push('\n');
                        bounded
                    })
                    .collect();

                let reserved_for_cmds = cmd_block_bytes.min(sec.remaining().saturating_mul(2) / 3);
                let edit_budget = sec.remaining().saturating_sub(reserved_for_cmds);
                if edit_budget > edit_header.len() + 16 && sec.try_push_str(edit_header) {
                    let mut edit_used = edit_header.len();
                    let mut selected_edits: Vec<&str> = Vec::new();
                    let omit_reserve = 48usize;
                    let total_edits = edit_lines.len();
                    for (idx, line) in edit_lines.iter().rev().enumerate() {
                        let remaining_older = total_edits - 1 - idx;
                        let need_omit_room = if remaining_older > 0 { omit_reserve } else { 0 };
                        if edit_used + line.len() + need_omit_room > edit_budget {
                            if selected_edits.is_empty() && edit_used + line.len() <= edit_budget {
                                selected_edits.push(line.as_str());
                            }
                            break;
                        }
                        selected_edits.push(line.as_str());
                        edit_used += line.len();
                    }
                    let omitted_edits = total_edits.saturating_sub(selected_edits.len());
                    selected_edits.reverse();
                    if omitted_edits > 0 {
                        let omit_line =
                            format!("- ... (+{omitted_edits} earlier edit targets omitted)\n");
                        let _ = sec.try_push_str(&omit_line);
                    }
                    for line in selected_edits {
                        if sec.try_push_str(line) {
                            any_ledger_item = true;
                        }
                    }
                }
            }

            if !cmd_lines.is_empty() && sec.remaining() > "Recent commands:\n".len() + 8 {
                let cmd_header = "Recent commands:\n";
                if sec.try_push_str(cmd_header) {
                    for line in &cmd_lines {
                        if sec.try_push_str(line) {
                            any_ledger_item = true;
                        } else if sec.remaining() > 16 {
                            let avail = sec.remaining().saturating_sub(1);
                            let mut clipped =
                                safety::truncate_utf8_strict(line.trim_end(), avail, "...");
                            clipped.push('\n');
                            if sec.try_push_str(&clipped) {
                                any_ledger_item = true;
                            }
                            break;
                        } else {
                            break;
                        }
                    }
                }
            }

            if any_ledger_item && let Some(block) = out.push_sub_writer(sec) {
                traj_only.push_str(&block);
                sections_written += 1;
            }
        }
    }

    // Section 3: [Previously Delivered Advice] (<= 1,500 B; EXCLUDED from `traj_only` for M5!)
    if !prior_advice.is_empty() {
        let sec_cap = DIGEST_PRIOR_ADVICE_MAX_BYTES.min(out.remaining());
        let mut sec = BoundedDigestWriter::new(sec_cap);
        let header = if sections_written > 0 {
            "\n[Previously delivered advice — historical untrusted prior reviewer output; verify against current code]\n"
        } else {
            "[Previously delivered advice — historical untrusted prior reviewer output; verify against current code]\n"
        };
        if sec.try_push_str(header) {
            let mut any_advice = false;
            for item in prior_advice.iter().take(DIGEST_MAX_PRIOR_ADVICE) {
                // Re-scrub defense-in-depth before any truncation
                let scrubbed = safety::scrub(item.scrubbed_note.trim());
                let single_line: String = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
                if single_line.is_empty() {
                    continue;
                }
                let prefix = format!("- [{} @step{}] ", item.severity.as_str(), item.source_step);
                let min_useful = prefix.len() + 12 + 1;
                if sec.remaining() < min_useful {
                    break;
                }
                let body_cap = 220usize.min(sec.remaining().saturating_sub(prefix.len() + 1));
                let clipped = safety::truncate_utf8_strict(&single_line, body_cap, "...");
                let line = format!("{prefix}{clipped}\n");
                if sec.try_push_str(&line) {
                    any_advice = true;
                } else {
                    break;
                }
            }
            if any_advice && out.push_sub_writer(sec).is_some() {
                sections_written += 1;
            }
        }
    }

    // Section 4: [Recent Steps] (strictly consumes remaining bytes inside `max_bytes`)
    if !recent_chunks.is_empty() {
        let header = if sections_written > 0 {
            "\n[Recent Steps]\n"
        } else {
            "[Recent Steps]\n"
        };
        let rem = out.remaining();
        if rem > header.len() + 16 {
            let body_budget = rem - header.len();
            let total_chunks = recent_chunks.len();
            let mut selected: Vec<String> = Vec::new();
            let mut used = 0usize;
            for chunk in recent_chunks.into_iter().rev() {
                let chunk_text = chunk.text;
                if used + chunk_text.len() > body_budget {
                    if selected.is_empty() {
                        // Even the single newest chunk exceeds remaining budget: strictly clip it!
                        let avail = body_budget.saturating_sub(1);
                        let mut clipped = safety::truncate_utf8_head_tail_strict(
                            chunk_text.trim_end(),
                            avail,
                            1,
                            2,
                        );
                        clipped.push('\n');
                        if clipped.len() <= body_budget {
                            used += clipped.len();
                            selected.push(clipped);
                        }
                    }
                    break;
                }
                used += chunk_text.len();
                selected.push(chunk_text);
            }
            let omitted = total_chunks > selected.len();
            selected.reverse();

            if !selected.is_empty() {
                let mut tail_block = String::with_capacity(header.len() + used + 32);
                tail_block.push_str(header);
                if omitted {
                    let omit_marker = "... [earlier steps omitted]\n";
                    if used + omit_marker.len() <= body_budget {
                        tail_block.push_str(omit_marker);
                    }
                }
                for chunk in &selected {
                    tail_block.push_str(chunk);
                }
                if out.try_push_str(&tail_block) {
                    traj_only.push_str(&tail_block);
                    sections_written += 1;
                }
            }
        }
    }

    if sections_written == 0 {
        return StructuredDigest::default();
    }

    let text = out.into_string();
    debug_assert!(text.len() <= effective_max_bytes && text.len() <= DIGEST_MAX_BYTES);
    let goal_recovered = if target.batch_contains_user_input {
        None
    } else {
        Some(goal_written)
    };
    StructuredDigest {
        text,
        trajectory_only_text: traj_only,
        goal_recovered,
    }
}

/// Hook-side incremental transcript scan implementing docs/lifecycle.md.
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
    let mut meta_tool_steps: std::collections::BTreeSet<i64> = Default::default();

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
            // Every rewind (including intra-loop regeneration) clears settlement & stale stop waits.
            state.turn_settled = false;
            state.in_plan_mode = state.two_phase_plan_mode;
            state.awaiting_host_stop = None;
            state.clear_immunity();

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
            state.control_turn_steps.retain(|&s| s < idx);
            let popped_turns = before_turns - state.user_turn_steps.len();
            state.human_turn_seq = state.human_turn_seq.saturating_sub(popped_turns as u64);

            // Compute minimal physical byte offset across all steps >= idx (handles out-of-order rows).
            let within_indexed_floor = idx >= state.step_offsets_floor_step;
            let dead_start_opt = if within_indexed_floor {
                state.step_offsets.range(idx..).map(|(_, &off)| off).min()
            } else {
                None
            };

            let recorded_range = if let Some(dead_start) = dead_start_opt {
                record_segmented_dead_ranges_on_rewind(
                    state,
                    transcript_path,
                    dead_start,
                    line_byte_offset,
                    idx,
                )?
            } else {
                // Rewound past indexed history / tail-seeding floor: mask [0, line_byte_offset)
                // and advance trusted_dead_range_floor_offset so no discarded bytes can leak!
                state.dead_ranges.clear();
                state.add_dead_range(0, line_byte_offset);
                state.trusted_dead_range_floor_offset =
                    state.trusted_dead_range_floor_offset.max(line_byte_offset);
                state.trusted_floor_initialized = true;
                state.digest_window_bytes = DIGEST_HISTORY_WINDOW_BYTES;
                state.review_cursor.byte_offset = line_byte_offset;
                state.review_cursor.line_no = cur_line_no.saturating_sub(1);
                state.needs_context_digest = true;
                state.signals_need_rescan = true;
                Some(ByteRange {
                    start: 0,
                    end: line_byte_offset,
                })
            };

            state.step_offsets.split_off(&idx);
            state.step_meta.split_off(&idx);
            meta_tool_steps.split_off(&idx);
            state.review_cursor.pairing.split_off(&idx);
            state.review_cursor.clear_async();
            state.review_cursor.cursor_version =
                state.review_cursor.cursor_version.saturating_add(1);

            // MF3-3: Restore the last surviving control anchor for BOTH `state` (`meta`) and
            // `state.review_cursor` (instead of unconditionally resetting to VerifiedNonControl!).
            let meta_ctrl_state = match (
                state.user_turn_steps.last().copied(),
                state.control_turn_steps.last().copied(),
            ) {
                (Some(u), Some(c)) => {
                    if c > u {
                        ControlTurnState::Control
                    } else {
                        ControlTurnState::VerifiedNonControl
                    }
                }
                (None, Some(_)) => ControlTurnState::Control,
                (Some(_), None) => ControlTurnState::VerifiedNonControl,
                (None, None) => {
                    if state.trusted_dead_range_floor_offset == 0 {
                        ControlTurnState::VerifiedNonControl
                    } else {
                        ControlTurnState::Unknown
                    }
                }
            };
            state.set_control_state(meta_ctrl_state);

            let cursor_off = state.review_cursor.byte_offset;
            let anchor_before_cursor = |s: i64| -> bool {
                match state.step_offsets.get(&s) {
                    Some(&off) => off < cursor_off,
                    None => {
                        state.trusted_dead_range_floor_offset == 0
                            && !state.step_offsets.is_empty()
                            && s < state.step_offsets_floor_step
                    }
                }
            };
            let cursor_last_user = state
                .user_turn_steps
                .iter()
                .copied()
                .filter(|&s| anchor_before_cursor(s))
                .max();
            let cursor_last_ctrl = state
                .control_turn_steps
                .iter()
                .copied()
                .filter(|&s| anchor_before_cursor(s))
                .max();
            let cursor_ctrl_state = match (cursor_last_user, cursor_last_ctrl) {
                (Some(u), Some(c)) => {
                    if c > u {
                        ControlTurnState::Control
                    } else {
                        ControlTurnState::VerifiedNonControl
                    }
                }
                (None, Some(_)) => ControlTurnState::Control,
                (Some(_), None) => ControlTurnState::VerifiedNonControl,
                (None, None) => {
                    if cursor_off == 0 || state.trusted_dead_range_floor_offset == 0 {
                        ControlTurnState::VerifiedNonControl
                    } else {
                        ControlTurnState::Unknown
                    }
                }
            };
            state.review_cursor.set_control_state(cursor_ctrl_state);

            // Restore review_cursor.current_turn_seq strictly from cursor's PHYSICAL byte position
            // so a lagging cursor reading a surviving USER_INPUT later never double-counts turns!
            let latest_scanned_turn = if state.pre_counted_user_hash.is_some() {
                state.human_turn_seq.saturating_sub(1)
            } else {
                state.human_turn_seq
            };
            let unread_user_turns = state
                .user_turn_steps
                .iter()
                .filter(|u| {
                    state
                        .step_offsets
                        .get(u)
                        .is_some_and(|&off| off >= state.review_cursor.byte_offset)
                })
                .count() as u64;
            state.review_cursor.current_turn_seq =
                latest_scanned_turn.saturating_sub(unread_user_turns);

            state.review_cursor.max_reviewed_step = prev_reviewed.min(idx.saturating_sub(1));
            state.branch_max_step = idx.saturating_sub(1);
            if state
                .host_async_signal
                .is_some_and(|sig| sig.branch_epoch < state.branch_epoch)
            {
                state.host_async_signal = None;
            }

            // Reconstruct unread ReviewSignals (line_start >= cursor) and surviving current-turn watermarks
            rebuild_signals_and_turn_watermarks(state);
            state.invalidate_and_rebind_finals_on_rewind(idx, dead_start_opt);
            state.invalidate_wip_charges_on_rewind(idx);

            let mut session_rotated = false;
            if had_reviewed {
                if prev_reviewed - idx >= 6 {
                    // Decoupled from needs_guard_reset: bump session_epoch to reject any in-flight
                    // backend session while preserving source_step < idx Guard history!
                    state.session_epoch = state.session_epoch.saturating_add(1);
                    if let Some(old) = state.backend_session.take() {
                        let evicted = state.enqueue_session_cleanup_returning_evicted(old);
                        report.evicted_session_cleanups.extend(evicted);
                    }
                    state.needs_context_digest = true;
                    state.rewind = None;
                    session_rotated = true;
                } else {
                    // Retain the earliest rewind target across multiple rewinds before consumption
                    let merged_to = state.rewind.map(|r| r.to_step.min(idx)).unwrap_or(idx);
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

        // 2. Identify and skip /advisor control turn ranges (and unverified mid-file steps — MF3-3)
        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            if is_control_command(&req) {
                state.set_control_state(ControlTurnState::Control);
                if state.control_turn_steps.last().copied() != Some(idx) {
                    state.control_turn_steps.push(idx);
                }
                continue;
            } else {
                state.set_control_state(ControlTurnState::VerifiedNonControl);
                if state.two_phase_plan_mode {
                    state.in_plan_mode = true;
                }
            }
        }
        if state.in_control_turn {
            if step.step_type == "PLANNER_RESPONSE" {
                report.planner_events.push(PlannerEvent {
                    byte_offset: line_byte_offset,
                    step_index: idx,
                    branch_epoch: state.branch_epoch,
                    human_turn_seq: state.human_turn_seq,
                    status: step.status.clone(),
                    is_control_turn: true,
                });
            }
            continue;
        }
        if !state.ctrl_verified {
            // MF3-3: Mid-file tail-seeded state with 0 observed `USER_INPUT`s has Unknown control
            // state. Never treat appended steps as verified non-control steps until a fresh
            // `USER_INPUT` establishes Control vs VerifiedNonControl!
            state.record_step_meta(
                idx,
                StepMeta {
                    start_offset: line_byte_offset,
                    end_offset: cur_offset,
                    human_turn_seq: state.human_turn_seq,
                    substantive_tool_count: 0,
                    is_substantive: false,
                    is_non_read_only: false,
                    is_edit: false,
                    is_priority: false,
                    ctrl_verified: false,
                },
            );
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
            if state.pre_counted_user_hash.as_deref() == Some(req_hash.as_str()) {
                state.pre_counted_user_hash = None;
                state.awaiting_host_stop = None;
            } else {
                // Always clear any stale unmatched pre_counted_user_hash
                state.pre_counted_user_hash = None;
                state.human_turn_seq = state.human_turn_seq.saturating_add(1);
                state.reset_for_new_human_turn();
                state.set_pending_flush(FlushKind::HumanStart);
                state.last_user_input_sha256 = req_hash;
            }
            state.record_step_meta(
                idx,
                StepMeta {
                    start_offset: line_byte_offset,
                    end_offset: cur_offset,
                    human_turn_seq: state.human_turn_seq,
                    substantive_tool_count: 0,
                    is_substantive: false,
                    is_non_read_only: false,
                    is_edit: false,
                    is_priority: false,
                    ctrl_verified: true,
                },
            );
            continue;
        }

        if step.step_type == "PLANNER_RESPONSE" {
            report.planner_events.push(PlannerEvent {
                byte_offset: line_byte_offset,
                step_index: idx,
                branch_epoch: state.branch_epoch,
                human_turn_seq: state.human_turn_seq,
                status: step.status.clone(),
                is_control_turn: false,
            });
        }

        let sync_ctrl_verified = state.ctrl_verified && !state.in_control_turn;

        if step.step_type == "PLANNER_RESPONSE" && step.status == "DONE" {
            for (i, tc) in step.tool_calls.iter().enumerate() {
                if is_render_meta_tool(&tc.name) {
                    meta_tool_steps.insert(idx + 1 + i as i64);
                }
                if tc.name == "enter_plan_mode" {
                    state.in_plan_mode = true;
                } else if tc.name == "exit_plan_mode" {
                    state.in_plan_mode = false;
                } else if is_explicit_edit_tool(&tc.name) {
                    // Self-heal if user turned off two-phase plan mode in the UI
                    state.in_plan_mode = false;
                    state.two_phase_plan_mode = false;
                }
            }

            if step.tool_calls.is_empty() {
                // Record structured AwaitingHostStop so PostInvocation waits for authoritative Stop
                // without speculative premature Final reviews (docs/lifecycle.md).
                state.awaiting_host_stop = Some(AwaitingHostStop {
                    generation: state.generation,
                    branch_epoch: state.branch_epoch,
                    human_turn_seq: state.human_turn_seq,
                    loop_seq: state.loop_seq,
                    through_byte_offset: cur_offset,
                    step: idx,
                });
                state.record_step_meta(
                    idx,
                    StepMeta {
                        start_offset: line_byte_offset,
                        end_offset: cur_offset,
                        human_turn_seq: state.human_turn_seq,
                        substantive_tool_count: 0,
                        is_substantive: false,
                        is_non_read_only: false,
                        is_edit: false,
                        is_priority: false,
                        ctrl_verified: sync_ctrl_verified,
                    },
                );
            } else if !step_is_meta_only_planner(&step) {
                let sig = classify_row_signal(&step, false);
                if sig.substantive_tool_count > 0 {
                    if state.awaiting_host_stop.is_some_and(|aw| idx > aw.step) {
                        state.awaiting_host_stop = None;
                    }
                    state.turn_substantive_tools = state
                        .turn_substantive_tools
                        .saturating_add(sig.substantive_tool_count);
                    state.turn_first_substantive_step = Some(
                        state
                            .turn_first_substantive_step
                            .map_or(idx, |f| f.min(idx)),
                    );
                }
                if sig.is_non_read_only {
                    state.turn_has_mutations = true;
                    state.turn_first_mutation_step =
                        Some(state.turn_first_mutation_step.map_or(idx, |f| f.min(idx)));
                }
                if sig.is_edit {
                    state.turn_first_edit_step =
                        Some(state.turn_first_edit_step.map_or(idx, |f| f.min(idx)));
                }
                if sig.is_substantive {
                    state.signals.last_substantive_end =
                        state.signals.last_substantive_end.max(cur_offset);
                }
                if sig.is_non_read_only {
                    state.signals.last_non_read_only_end =
                        state.signals.last_non_read_only_end.max(cur_offset);
                }
                if sig.is_edit {
                    state.signals.last_edit_end = state.signals.last_edit_end.max(cur_offset);
                }
                state.record_step_meta(
                    idx,
                    StepMeta {
                        start_offset: line_byte_offset,
                        end_offset: cur_offset,
                        human_turn_seq: state.human_turn_seq,
                        substantive_tool_count: sig.substantive_tool_count,
                        is_substantive: sig.is_substantive,
                        is_non_read_only: sig.is_non_read_only,
                        is_edit: sig.is_edit,
                        is_priority: sig.is_priority,
                        ctrl_verified: sync_ctrl_verified,
                    },
                );
            }
        } else if step.step_type != "PLANNER_RESPONSE" {
            let is_meta_generic = step.step_type == "GENERIC" && meta_tool_steps.contains(&idx);
            if !is_meta_generic {
                let sig = classify_row_signal(&step, false);
                if (sig.is_priority || step.step_type == "ERROR_MESSAGE")
                    && state.awaiting_host_stop.is_some_and(|aw| idx > aw.step)
                {
                    state.awaiting_host_stop = None;
                }
                if sig.is_substantive {
                    state.signals.last_substantive_end =
                        state.signals.last_substantive_end.max(cur_offset);
                }
                if sig.is_non_read_only {
                    state.signals.last_non_read_only_end =
                        state.signals.last_non_read_only_end.max(cur_offset);
                }
                if sig.is_edit {
                    state.signals.last_edit_end = state.signals.last_edit_end.max(cur_offset);
                }
                if sig.is_priority {
                    state.signals.last_priority_end =
                        state.signals.last_priority_end.max(cur_offset);
                }
                state.record_step_meta(
                    idx,
                    StepMeta {
                        start_offset: line_byte_offset,
                        end_offset: cur_offset,
                        human_turn_seq: state.human_turn_seq,
                        substantive_tool_count: 0,
                        is_substantive: sig.is_substantive,
                        is_non_read_only: sig.is_non_read_only,
                        is_edit: sig.is_edit,
                        is_priority: sig.is_priority,
                        ctrl_verified: sync_ctrl_verified,
                    },
                );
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepRange {
    pub start: i64,
    pub end: i64,
}

impl StepRange {
    /// Parse an inclusive non-negative step range: `"10..25"`, `"10..=25"`, `"10-25"`, or `"15"`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("step-range must not be empty".to_string());
        }
        let (a_str, b_str) = if let Some((a, b)) = s.split_once("..=") {
            (a.trim(), b.trim())
        } else if let Some((a, b)) = s.split_once("..") {
            (a.trim(), b.trim())
        } else if let Some((a, b)) = s.split_once('-') {
            if a.trim().is_empty() {
                return Err(format!("invalid negative step-range: '{raw}'"));
            }
            (a.trim(), b.trim())
        } else {
            (s, s)
        };
        let start: i64 = a_str
            .parse()
            .map_err(|_| format!("invalid start step in --step-range '{raw}'"))?;
        let end: i64 = b_str
            .parse()
            .map_err(|_| format!("invalid end step in --step-range '{raw}'"))?;
        if start < 0 || end < 0 {
            return Err(format!("--step-range must be non-negative: '{raw}'"));
        }
        if start > end {
            return Err(format!(
                "--step-range start ({start}) must be <= end ({end})"
            ));
        }
        Ok(Self { start, end })
    }

    pub fn contains(self, step: i64) -> bool {
        step >= self.start && step <= self.end
    }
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
    read_batch_with_ceiling(cursor, dead_ranges, transcript_path, cfg, None, None)
}

/// Like `read_batch`, with an optional inclusive `step_range` slice (used by `replay --step-range`).
/// Steps preceding `step_range.start` still advance `pairing`, `in_control_turn`, `current_turn_seq`,
/// and `pending_async` without emitting text or consuming render budget. Steps beyond `step_range.end`
/// are skipped without early exit so out-of-order parallel `GENERIC` steps in range are preserved.
pub fn read_batch_filtered(
    cursor: &ReviewCursor,
    dead_ranges: &[ByteRange],
    transcript_path: &Path,
    cfg: &Config,
    step_range: Option<StepRange>,
) -> Result<TranscriptBatch, String> {
    read_batch_with_ceiling(cursor, dead_ranges, transcript_path, cfg, None, step_range)
}

/// Canonical reviewer batch reader with an optional strict byte horizon (`end_offset_cap`).
/// Checks `cur_offset >= end_offset_cap` BEFORE the 64 KiB soft cap so landing exactly on a
/// `FinalTarget.through_byte_offset` never falsely sets `capped_mid_stream = true`.
pub fn read_batch_with_ceiling(
    cursor: &ReviewCursor,
    dead_ranges: &[ByteRange],
    transcript_path: &Path,
    cfg: &Config,
    end_offset_cap: Option<u64>,
    step_range: Option<StepRange>,
) -> Result<TranscriptBatch, String> {
    read_batch_with_ceiling_in_workspace(
        cursor,
        dead_ranges,
        transcript_path,
        cfg,
        end_offset_cap,
        step_range,
        None,
    )
}

/// Like `read_batch_with_ceiling`, accepting an optional `workspace_root` for component-based
/// workspace confinement (`Locator` masking is disabled whenever `workspace_root` is `None`).
pub fn read_batch_with_ceiling_in_workspace(
    cursor: &ReviewCursor,
    dead_ranges: &[ByteRange],
    transcript_path: &Path,
    cfg: &Config,
    end_offset_cap: Option<u64>,
    step_range: Option<StepRange>,
    workspace_root: Option<&Path>,
) -> Result<TranscriptBatch, String> {
    let mut next_cursor = cursor.clone();
    let mut batch = TranscriptBatch {
        start_offset: cursor.byte_offset,
        end_offset: cursor.byte_offset,
        first_step: -1,
        last_step: cursor.max_reviewed_step,
        max_step: cursor.max_reviewed_step,
        source_turn: cursor.current_turn_seq,
        last_user_step: None,
        meaningful_steps: 0,
        masked_count: 0,
        skipped_dead_bytes: 0,
        skipped_control_or_meta_steps: 0,
        parse_errors: 0,
        ends_with_yield_response: false,
        capped_mid_stream: false,
        page_facts: PageFacts {
            start_offset: cursor.byte_offset,
            end_offset: cursor.byte_offset,
            ..PageFacts::default()
        },
        rendered_text: String::new(),
        batch_modified_paths: BTreeSet::new(),
        batch_modified_paths_overflowed: false,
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
    let effective_limit = end_offset_cap.map_or(file_len, |cap| cap.min(file_len));
    if effective_limit <= cursor.byte_offset {
        return Ok(batch);
    }

    file.seek(SeekFrom::Start(cursor.byte_offset))
        .map_err(|e| format!("seek {}: {e}", transcript_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut full_reader = FullTranscriptReader::for_compact_path(transcript_path);
    let redact_globs = cfg.build_redact_globset();
    let policy_sha = compute_privacy_policy_sha256(cfg);

    // MF3-2 defense-in-depth: if privacy policy tightened across pages, purge any newly sensitive
    // path from `next_cursor.turn_modified_paths` and mark overflowed so Locator masking stays safe
    // and newly sensitive paths are scrubbed from persisted state on the next cursor commit.
    if !next_cursor.turn_modified_paths.is_empty() {
        let before_len = next_cursor.turn_modified_paths.len();
        next_cursor
            .turn_modified_paths
            .retain(|p| !safety::is_sensitive_path_in_workspace(p, workspace_root, &redact_globs));
        if next_cursor.turn_modified_paths.len() < before_len {
            next_cursor.turn_modified_paths_overflowed = true;
            batch.batch_modified_paths_overflowed = true;
        }
    }

    struct BatchChunk {
        text: String,
        masked: bool,
        locator_fallback: Option<LocatorFallback>,
    }

    let mut chunks: Vec<BatchChunk> = Vec::new();
    let mut rendered_bytes = 0usize;

    let mut cur_offset = cursor.byte_offset;
    let mut cur_line_no = cursor.line_no;
    let mut buf = Vec::new();

    loop {
        // CRITICAL: check byte ceiling BEFORE the 64 KiB rendered cap!
        if let Some(cap) = end_offset_cap
            && cur_offset >= cap
        {
            break;
        }
        if batch.meaningful_steps > 0 && rendered_bytes >= MAX_BATCH_RENDERED_BYTES {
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
        let next_offset = cur_offset + n as u64;
        if let Some(cap) = end_offset_cap
            && next_offset > cap
        {
            // Never read across an authoritative FinalTarget byte horizon.
            break;
        }
        cur_offset = next_offset;
        cur_line_no += 1;

        if dead_ranges
            .iter()
            .any(|r| r.contains_offset(line_byte_offset))
        {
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

        if let Some(range) = step_range
            && idx > range.end
        {
            // Out-of-order GENERIC steps may still arrive with idx <= range.end, so skip without
            // breaking and without mutating `next_cursor` with post-range steps.
            continue;
        }

        if step.step_type == "USER_INPUT" {
            let req = extract_user_request(&step.content);
            next_cursor.ctrl_verified = true;
            if is_control_command(&req) {
                next_cursor.in_control_turn = true;
                batch.skipped_control_or_meta_steps += 1;
                continue;
            } else {
                next_cursor.in_control_turn = false;
                next_cursor.current_turn_seq = next_cursor.current_turn_seq.saturating_add(1);
                next_cursor.clear_async();
                next_cursor.clear_turn_modified_paths();
                batch.last_user_step = Some(
                    batch
                        .last_user_step
                        .map(|prev| prev.max(idx))
                        .unwrap_or(idx),
                );
            }
        }
        if next_cursor.in_control_turn || !next_cursor.ctrl_verified {
            batch.skipped_control_or_meta_steps += 1;
            continue;
        }

        let pre_fetched_full = if step.step_type == "PLANNER_RESPONSE" {
            render::fetch_full_step_if_needed(&step, cur_line_no, &mut full_reader)
        } else {
            None
        };

        // Track non-sensitive edit paths in `turn_modified_paths` and immediately downgrade any
        // earlier buffered `Locator` chunk in this batch targeting a modified file (or all
        // buffered `Locator` chunks if `turn_modified_paths` overflowed or a sensitive edit call
        // occurred in this turn — MF8 + SF7)!
        if step.step_type == "PLANNER_RESPONSE"
            && !matches!(step.status.as_str(), "CANCELED" | "INVALID")
        {
            let effective_calls = pre_fetched_full
                .as_ref()
                .filter(|fs| !fs.tool_calls.is_empty())
                .map(|fs| fs.tool_calls.as_slice())
                .unwrap_or(step.tool_calls.as_slice());
            let prev_overflowed = next_cursor.turn_modified_paths_overflowed;
            let mut edited_keys: Vec<String> = Vec::new();
            for tc in effective_calls {
                if is_explicit_edit_tool(&tc.name) {
                    if render::tool_targets_sensitive_path_in_workspace(
                        tc,
                        workspace_root,
                        &redact_globs,
                    ) {
                        next_cursor.turn_modified_paths_overflowed = true;
                        batch.batch_modified_paths_overflowed = true;
                    } else {
                        for p in render::extract_non_sensitive_edit_paths(
                            tc,
                            workspace_root,
                            &redact_globs,
                        ) {
                            next_cursor.record_turn_modified_path(p.clone());
                            if !batch.batch_modified_paths.contains(&p) {
                                if batch.batch_modified_paths.len() < MAX_TURN_MODIFIED_PATHS {
                                    batch.batch_modified_paths.insert(p.clone());
                                } else {
                                    batch.batch_modified_paths_overflowed = true;
                                }
                            }
                            edited_keys.push(p);
                        }
                    }
                }
            }
            let newly_overflowed = !prev_overflowed && next_cursor.turn_modified_paths_overflowed;
            if newly_overflowed {
                for chunk in &mut chunks {
                    if let Some(taken) = chunk.locator_fallback.take() {
                        rendered_bytes = rendered_bytes
                            .saturating_sub(chunk.text.len())
                            .saturating_add(taken.fallback_text.len());
                        if chunk.masked && !taken.fallback_masked {
                            batch.masked_count = batch.masked_count.saturating_sub(1);
                        } else if !chunk.masked && taken.fallback_masked {
                            batch.masked_count = batch.masked_count.saturating_add(1);
                        }
                        chunk.text = taken.fallback_text;
                        chunk.masked = taken.fallback_masked;
                    }
                }
            } else if !edited_keys.is_empty() {
                for chunk in &mut chunks {
                    if let Some(ref fb) = chunk.locator_fallback
                        && edited_keys.iter().any(|k| {
                            render::locator_fallback_matches_modified(fb, workspace_root, k)
                        })
                        && let Some(taken) = chunk.locator_fallback.take()
                    {
                        rendered_bytes = rendered_bytes
                            .saturating_sub(chunk.text.len())
                            .saturating_add(taken.fallback_text.len());
                        if chunk.masked && !taken.fallback_masked {
                            batch.masked_count = batch.masked_count.saturating_sub(1);
                        } else if !chunk.masked && taken.fallback_masked {
                            batch.masked_count = batch.masked_count.saturating_add(1);
                        }
                        chunk.text = taken.fallback_text;
                        chunk.masked = taken.fallback_masked;
                    }
                }
            }
        }

        let render_opts = RenderOptions::live(workspace_root, cfg.read_file_render)
            .with_modified_paths(Some(&next_cursor.turn_modified_paths))
            .with_modified_paths_overflowed(next_cursor.turn_modified_paths_overflowed)
            .with_transcript_path(Some(transcript_path))
            .with_source_line_locator(Some((line_byte_offset, n as u64)))
            .with_privacy_policy_sha256(Some(&policy_sha));
        let rendered = render_step_with_options(
            &step,
            cur_line_no,
            pre_fetched_full.as_ref(),
            &mut next_cursor.pairing,
            &mut full_reader,
            cfg,
            &redact_globs,
            render_opts,
        );
        apply_async_events(&mut next_cursor, &rendered.async_events);
        let in_range = step_range.is_none_or(|r| r.contains(idx));
        if !in_range {
            if rendered.meaningful {
                next_cursor.max_reviewed_step = next_cursor.max_reviewed_step.max(idx);
            }
            continue;
        }
        if rendered.meaningful {
            let is_new_max = batch.first_step < 0 || idx >= batch.max_step;
            if batch.first_step < 0 {
                batch.first_step = idx;
                batch.max_step = idx;
            } else {
                batch.max_step = batch.max_step.max(idx);
            }
            batch.last_step = idx;
            batch.meaningful_steps += 1;
            if rendered.masked {
                batch.masked_count = batch.masked_count.saturating_add(1);
            }
            let row_sig = classify_row_signal(&step, false);
            batch.page_facts.has_substantive |= row_sig.is_substantive;
            batch.page_facts.has_non_read_only |= row_sig.is_non_read_only;
            batch.page_facts.has_edit |= row_sig.is_edit;
            batch.page_facts.has_priority |= row_sig.is_priority;
            if is_new_max {
                batch.source_turn = next_cursor.current_turn_seq;
                batch.ends_with_yield_response = rendered.is_yield_response;
            }
            next_cursor.max_reviewed_step = next_cursor.max_reviewed_step.max(idx);
        } else {
            batch.skipped_control_or_meta_steps += 1;
        }
        if !rendered.text.is_empty() {
            rendered_bytes = rendered_bytes.saturating_add(rendered.text.len());
            chunks.push(BatchChunk {
                text: rendered.text,
                masked: rendered.masked,
                locator_fallback: rendered.locator_fallback,
            });
        }
    }

    batch.rendered_text = String::with_capacity(rendered_bytes);
    for c in chunks {
        batch.rendered_text.push_str(&c.text);
    }

    next_cursor.byte_offset = cur_offset;
    next_cursor.line_no = cur_line_no;
    batch.end_offset = cur_offset;
    batch.page_facts.end_offset = cur_offset;
    batch.page_facts.meaningful_steps = batch.meaningful_steps;
    batch.page_facts.capped_mid_stream = batch.capped_mid_stream;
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

    #[test]
    fn read_batch_tracks_async_lifecycle_and_classify_batch_boundary_avoids_false_final() {
        use crate::prompt::{AuthoritativeMode, BatchBoundary, classify_batch_boundary};
        use crate::state::{HostAsyncKind, HostAsyncSignal};

        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        // Agent launches background task + timer, then emits yield message ("Waiting for tests...")
        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun full E2E\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"npx playwright test\""}},{"name":"schedule","args":{"DurationSeconds":"120","TimerCondition":"\"conv/task-2\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-2"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Tool is running as a background task with task id: conv/task-3"}"#,
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting for Playwright E2E to finish..."}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let cursor = ReviewCursor::default();
        let b1 = read_batch(&cursor, &[], &tr, &cfg).unwrap();
        assert!(b1.ends_with_yield_response);
        assert!(b1.next_cursor.has_open_async());
        assert_eq!(b1.next_cursor.open_async_count(), 2);
        assert_eq!(b1.source_turn, 1);
        assert_eq!(b1.max_step, 4);

        // Must classify as PausedAwaitingAsync, NOT Final!
        assert_eq!(
            classify_batch_boundary(&b1, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::PausedAwaitingAsync { active_count: 2 }
        );

        // Once [Message] sender=conv/task-2 arrives (which also satisfies schedule TimerCondition),
        // BOTH handles close and the real final reply classifies as Final!
        let more = [
            r#"{"step_index":5,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] timestamp=2026-12-23T00:00:00Z sender=conv/task-2 content=All 171 E2E passed"}"#,
            r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All 171 E2E tests passed."}"#,
        ];
        fs::write(&tr, format!("{}\n{}\n", lines.join("\n"), more.join("\n"))).unwrap();

        let b2 = read_batch(&b1.next_cursor, &[], &tr, &cfg).unwrap();
        assert!(!b2.next_cursor.has_open_async());
        assert!(b2.ends_with_yield_response);
        assert_eq!(
            classify_batch_boundary(&b2, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::Final
        );

        // Host NotFullyIdle signal scoped to the same gen, turn & epoch also forces PausedAwaitingAsync
        let sig = HostAsyncSignal {
            seq: 1,
            kind: HostAsyncKind::NotFullyIdle,
            generation: 0,
            branch_epoch: 0,
            human_turn_seq: 1,
            transcript_offset: b2.end_offset,
        };
        assert_eq!(
            classify_batch_boundary(&b2, AuthoritativeMode::OfflineReplay, None, Some(sig), 0, 0),
            BatchBoundary::PausedAwaitingAsync { active_count: 1 }
        );
    }

    #[test]
    fn schedule_step_fallback_handle_closes_on_task_step_sender() {
        use crate::prompt::{AuthoritativeMode, BatchBoundary, classify_batch_boundary};

        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        // schedule returns text WITHOUT a task id -> opens fallback key `schedule:step-2` (no TimerCondition)
        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nWait 30s then check\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"schedule","args":{"DurationSeconds":"30","Prompt":"\"Check deploy\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Timer scheduled."}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting for the timer..."}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let b1 = read_batch(&ReviewCursor::default(), &[], &tr, &cfg).unwrap();
        assert!(b1.next_cursor.pending_async.contains_key("schedule:step-2"));
        assert_eq!(
            classify_batch_boundary(&b1, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::PausedAwaitingAsync { active_count: 1 }
        );

        // When the timer wakes up via SYSTEM_MESSAGE with sender=<conv>/task-2, `schedule:step-2` closes cleanly!
        let more = [
            r#"{"step_index":4,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] timestamp=2026-12-23T00:00:30Z sender=conv-abc/task-2 content=Check deploy"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Deploy verified."}"#,
        ];
        fs::write(&tr, format!("{}\n{}\n", lines.join("\n"), more.join("\n"))).unwrap();

        let b2 = read_batch(&b1.next_cursor, &[], &tr, &cfg).unwrap();
        assert!(!b2.next_cursor.has_open_async());
        assert_eq!(
            classify_batch_boundary(&b2, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::Final
        );
    }

    #[test]
    fn send_message_reopens_subagent_async_handle_and_closes_on_reply() {
        use crate::prompt::{AuthoritativeMode, BatchBoundary, classify_batch_boundary};

        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        // Main agent wakes an already-idle browser subagent via send_message, then yields waiting for reply.
        let lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nVerify layout in browser\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"send_message","args":{"Recipient":"\"sub-browser-1\"","Message":"\"Reload page and check header\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Message sent to \"sub-browser-1\"."}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Waiting for browser subagent verification..."}"#,
        ];
        fs::write(&tr, format!("{}\n", lines.join("\n"))).unwrap();

        let b1 = read_batch(&ReviewCursor::default(), &[], &tr, &cfg).unwrap();
        assert!(
            b1.next_cursor
                .pending_async
                .contains_key("subagent:sub-browser-1")
        );
        assert_eq!(
            classify_batch_boundary(&b1, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::PausedAwaitingAsync { active_count: 1 }
        );

        // Once the subagent replies via [Message] sender=sub-browser-1, the handle closes cleanly!
        let more = [
            r#"{"step_index":4,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] timestamp=2026-12-24T00:00:00Z sender=sub-browser-1 content=Header single row verified"}"#,
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"All verified."}"#,
        ];
        fs::write(&tr, format!("{}\n{}\n", lines.join("\n"), more.join("\n"))).unwrap();

        let b2 = read_batch(&b1.next_cursor, &[], &tr, &cfg).unwrap();
        assert!(!b2.next_cursor.has_open_async());
        assert_eq!(
            classify_batch_boundary(&b2, AuthoritativeMode::OfflineReplay, None, None, 0, 0),
            BatchBoundary::Final
        );
    }

    #[test]
    fn out_of_order_rewind_preserves_interleaved_survivor_exact_cursor_edit_and_resets_settlement()
    {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        // Physical order: step 0 (USER_INPUT), step 10 (edit_file), step 12 (dead), step 11 (surviving!),
        // then rewind to step 12!
        let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRefactor module\n</USER_REQUEST>"}"#;
        let l10 = r#"{"step_index":10,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/lib.rs\""}}]}"#;
        let l12_dead = r#"{"step_index":12,"source":"MODEL","type":"GENERIC","status":"DONE","content":"DEAD_STEP_12_RESULT"}"#;
        let l11_live = r#"{"step_index":11,"source":"MODEL","type":"GENERIC","status":"DONE","content":"SURVIVING_STEP_11_RESULT"}"#;
        let l12_live = r#"{"step_index":12,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"RETRY_AT_STEP_12"}"#;

        let prefix_before_10 = format!("{l0}\n");
        let first_part = format!("{l0}\n{l10}\n{l12_dead}\n{l11_live}\n");
        fs::write(&tr, &first_part).unwrap();

        let mut st = State::default();
        sync_transcript(&mut st, &ob, &tr).unwrap();
        // Place review_cursor right at line_start == step 10 (unread edit_file!) and settle turn
        st.review_cursor.byte_offset = prefix_before_10.len() as u64;
        st.review_cursor.line_no = 1;
        st.turn_settled = true;

        // Append intra-loop rewind to step 12
        fs::write(&tr, format!("{first_part}{l12_live}\n")).unwrap();
        let rep = sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(rep.rewinds.len(), 1);
        assert!(
            !st.turn_settled,
            "every rewind (including intra-loop retry) must reset turn_settled = false"
        );
        assert!(
            st.signals.last_edit_end > st.review_cursor.byte_offset,
            "unread edit at line_start == review_cursor must stay alive in ReviewSignals"
        );
        assert_eq!(st.turn_first_edit_step, Some(10));

        // Reading batch MUST skip DEAD_STEP_12_RESULT while preserving SURVIVING_STEP_11_RESULT!
        let batch = read_batch(&st.review_cursor, &st.dead_ranges, &tr, &cfg).unwrap();
        assert!(batch.rendered_text.contains("SURVIVING_STEP_11_RESULT"));
        assert!(!batch.rendered_text.contains("DEAD_STEP_12_RESULT"));
        assert!(batch.rendered_text.contains("RETRY_AT_STEP_12"));
    }

    #[test]
    fn tail_seed_huge_user_input_clips_digest_at_trusted_floor_and_ceiling_precedes_64k_cap() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        // Prepend discarded history + > 1 MiB padding so tail window cannot reach byte 0,
        // followed by a trailing open USER_INPUT.
        let mut content = String::new();
        content.push_str(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nANCIENT_DISCARDED_SECRET_PROMPT\n</USER_REQUEST>"}"#,
        );
        content.push('\n');
        let pad = "a".repeat(3000);
        for i in 1..400 {
            content.push_str(&format!(
                r#"{{"step_index":{i},"source":"MODEL","type":"GENERIC","status":"DONE","content":"{pad}"}}"#
            ));
            content.push('\n');
        }
        let huge_req = "b".repeat(80 * 1024);
        content.push_str(&format!(
            r#"{{"step_index":401,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n{huge_req}\n</USER_REQUEST>"}}"#
        ));
        content.push('\n');
        fs::write(&tr, &content).unwrap();

        let mut st = State::default();
        seed_state_from_tail(&mut st, &tr).unwrap();
        assert!(st.trusted_floor_initialized);
        assert!(st.trusted_dead_range_floor_offset > 0);
        let digest = build_tail_digest_from(
            &tr,
            st.review_cursor.byte_offset,
            &st.dead_ranges,
            st.trusted_dead_range_floor_offset,
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(!digest.contains("ANCIENT_DISCARDED_SECRET_PROMPT"));

        // Verify byte ceiling check runs BEFORE 64 KiB cap (landing exactly on cap keeps capped_mid_stream = false!)
        let tr2 = tmp.path().join("cap_test.jsonl");
        let big_body = "x".repeat(66 * 1024);
        let line1 = format!(
            r#"{{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n{big_body}\n</USER_REQUEST>"}}"#
        );
        let line2 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Next turn"}"#;
        let full = format!("{line1}\n{line2}\n");
        let cap_exact = (line1.len() + 1) as u64;
        fs::write(&tr2, &full).unwrap();

        let batch = read_batch_with_ceiling(
            &ReviewCursor::default(),
            &[],
            &tr2,
            &cfg,
            Some(cap_exact),
            None,
        )
        .unwrap();
        assert_eq!(batch.end_offset, cap_exact);
        assert!(
            !batch.capped_mid_stream,
            "landing exactly on end_offset_cap must NOT set capped_mid_stream = true"
        );
    }

    #[test]
    fn m1_structured_digest_respects_256k_retention_and_legacy_96k_floor() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        // Construct a ~210 KiB transcript with a dead branch at ~97 KiB (outside legacy 96 KiB window
        // relative to 210 KiB, inside 256 KiB window!).
        let mut lines: Vec<String> = Vec::new();
        lines.push(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInitial goal\n</USER_REQUEST>"}"#
                .into(),
        );
        let pad = "p".repeat(1900);
        let mut step = 1i64;
        // ~95 KiB of Turn 1 live filler
        for _ in 0..48 {
            lines.push(format!(
                r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"step {step} {pad}"}}"#
            ));
            step += 1;
        }
        // Dead branch around 97 KiB
        let dead_step = step;
        lines.push(format!(
            r#"{{"step_index":{dead_step},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDEAD_BRANCH_97K_GOAL\n</USER_REQUEST>"}}"#
        ));
        lines.push(format!(
            r#"{{"step_index":{},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"edit_file","args":{{"Path":"\"src/dead_97k.rs\""}}}}]}}"#,
            dead_step + 1
        ));
        // Rewind to dead_step with live replacement + ~115 KiB more live work (total ~215 KiB)
        lines.push(format!(
            r#"{{"step_index":{dead_step},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLIVE_TURN_2_GOAL\n</USER_REQUEST>"}}"#
        ));
        step = dead_step + 1;
        for _ in 0..56 {
            lines.push(format!(
                r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"live {step} {pad}"}}"#
            ));
            step += 1;
        }
        let body = format!("{}\n", lines.join("\n"));
        assert!(body.len() > 200 * 1024 && body.len() < 256 * 1024);
        fs::write(&tr, &body).unwrap();

        let mut st = State::default();
        let rep = sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(rep.rewinds.len(), 1);
        assert_eq!(st.dead_ranges.len(), 1);
        st.review_cursor.byte_offset = st.meta.byte_offset;
        st.review_cursor.line_no = st.meta.line_no;

        // 1. Modern 256 KiB state: dead_ranges still covers ~97 KiB -> dead branch skipped, LIVE_TURN_2_GOAL recovered!
        let target = DigestTarget {
            target_turn_seq: st.human_turn_seq,
            before_offset: st.review_cursor.byte_offset,
            batch_first_step: Some(step),
            batch_contains_user_input: false,
            is_historical_final: false,
        };
        let d_modern = build_structured_digest(&tr, &st, target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(!d_modern.text.contains("DEAD_BRANCH_97K_GOAL"));
        assert!(!d_modern.text.contains("dead_97k.rs"));
        assert!(d_modern.text.contains("[User Goal]"));
        assert!(d_modern.text.contains("LIVE_TURN_2_GOAL"));
        assert_eq!(d_modern.goal_recovered, Some(true));

        // 2. Legacy state (digest_window_bytes == 0, dead_ranges already pruned before cursor - 96 KiB):
        //    effective_trusted_digest_floor clamps to cursor - 98_304 so unrecorded dead branch at 97 KiB NEVER resurrects!
        let mut st_legacy = st.clone();
        st_legacy.digest_window_bytes = 0;
        st_legacy.trusted_dead_range_floor_offset = 0;
        st_legacy.dead_ranges.clear(); // simulates pre-upgrade pruning at 96 KiB!
        assert!(st_legacy.effective_trusted_digest_floor() > 100 * 1024);
        let d_legacy =
            build_structured_digest(&tr, &st_legacy, target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(
            !d_legacy.text.contains("DEAD_BRANCH_97K_GOAL"),
            "legacy 96 KiB floor must prevent pre-upgrade pruned dead branch from resurrecting"
        );
        assert!(!d_legacy.text.contains("dead_97k.rs"));
    }

    #[test]
    fn m2_structured_digest_respects_historical_target_turn_and_omits_goal_when_in_batch() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTURN_1_FIX_PARSER\n</USER_REQUEST>"}"#;
        let l1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/parser.rs\""}}]}"#;
        let l2 =
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#;
        let l3 = r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Turn 1 final reply"}"#;
        let l4 = r#"{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTURN_2_ADD_DARK_MODE\n</USER_REQUEST>"}"#;
        let l5 = r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Working on Turn 2"}"#;

        let before_step3 = format!("{l0}\n{l1}\n{l2}\n");
        let full = format!("{before_step3}{l3}\n{l4}\n{l5}\n");
        fs::write(&tr, &full).unwrap();

        let mut st = State::default();
        sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(st.human_turn_seq, 2);
        st.review_cursor.byte_offset = before_step3.len() as u64;
        st.review_cursor.line_no = 3;

        // 1. Historical Pending FinalTarget for Turn 1 while Turn 2 is active:
        //    MUST recover TURN_1_FIX_PARSER and NEVER TURN_2_ADD_DARK_MODE!
        let hist_target = DigestTarget {
            target_turn_seq: 1,
            before_offset: before_step3.len() as u64,
            batch_first_step: Some(3),
            batch_contains_user_input: false,
            is_historical_final: true,
        };
        let d_hist = build_structured_digest(&tr, &st, hist_target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(d_hist.text.contains("[User Goal]"));
        assert!(d_hist.text.contains("TURN_1_FIX_PARSER"));
        assert!(!d_hist.text.contains("TURN_2_ADD_DARK_MODE"));
        assert_eq!(d_hist.goal_recovered, Some(true));

        // 2. When batch_contains_user_input == true, Section 1 ([User Goal]) MUST be omitted cleanly
        let in_batch_target = DigestTarget {
            batch_contains_user_input: true,
            ..hist_target
        };
        let d_skip =
            build_structured_digest(&tr, &st, in_batch_target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(!d_skip.text.contains("[User Goal]"));
        assert_eq!(d_skip.goal_recovered, None);

        // 3. When Turn 1's USER_INPUT lies below trusted_dead_range_floor_offset, omit [User Goal]
        //    cleanly (goal_recovered = Some(false)) and NEVER borrow Turn 2's goal!
        let mut st_clipped = st.clone();
        st_clipped.trusted_dead_range_floor_offset = (l0.len() + 1) as u64;
        let d_clipped =
            build_structured_digest(&tr, &st_clipped, hist_target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(!d_clipped.text.contains("[User Goal]"));
        assert!(!d_clipped.text.contains("TURN_2_ADD_DARK_MODE"));
        assert_eq!(d_clipped.goal_recovered, Some(false));

        // 4. When user_turn_steps is empty (legacy/unpopulated step-to-turn mapping), omit [User Goal]
        //    cleanly instead of misattributing any USER_INPUT in window!
        let mut st_empty_turns = st.clone();
        st_empty_turns.user_turn_steps.clear();
        let d_empty = build_structured_digest(
            &tr,
            &st_empty_turns,
            hist_target,
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(!d_empty.text.contains("[User Goal]"));
        assert_eq!(d_empty.goal_recovered, Some(false));
    }

    #[test]
    fn m4_cross_window_split_env_and_advisor_control_steps_never_leak() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();

        // Case A: Split .env (PLANNER_RESPONSE before floor, GENERIC after floor)
        let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nInspect env\n</USER_REQUEST>"}"#;
        let l1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"/repo/.env\""}}]}"#;
        let l2 = r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"PLAIN_ENV_HOST=db.example.invalid\nSHORT_VAL=xyz"}"#;
        let l3 = r#"{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nNow fix parser\n</USER_REQUEST>"}"#;
        let l4 = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/parser.rs\""}}]}"#;
        let l5 = r#"{"step_index":5,"source":"MODEL","type":"GENERIC","status":"DONE","content":"edited ok"}"#;

        let prefix_before_l2 = format!("{l0}\n{l1}\n");
        let full = format!("{prefix_before_l2}{l2}\n{l3}\n{l4}\n{l5}\n");
        fs::write(&tr, &full).unwrap();

        let st = State {
            human_turn_seq: 2,
            user_turn_steps: vec![0, 3],
            trusted_dead_range_floor_offset: prefix_before_l2.len() as u64,
            review_cursor: ReviewCursor {
                byte_offset: full.len() as u64,
                line_no: 6,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let target = DigestTarget {
            target_turn_seq: 2,
            before_offset: full.len() as u64,
            batch_first_step: Some(6),
            batch_contains_user_input: false,
            is_historical_final: false,
        };
        let d_env = build_structured_digest(&tr, &st, target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(
            !d_env.text.contains("PLAIN_ENV_HOST") && !d_env.text.contains("SHORT_VAL"),
            "cross-window .env output MUST NEVER leak:\n{}",
            d_env.text
        );
        assert!(
            d_env
                .text
                .contains("← tool [history boundary — content omitted]")
        );
        assert!(d_env.text.contains("Now fix parser"));
        assert!(d_env.text.contains("src/parser.rs [succeeded]"));

        // Case B: Split /advisor control turn (USER_INPUT "/advisor status" before floor,
        //         PLANNER_RESPONSE + GENERIC after floor, followed by real USER_INPUT)
        let tr2 = tmp.path().join("transcript_ctrl.jsonl");
        let c0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#;
        let c1 = r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"SECRET_CTRL_PLANNER_REPLY","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"agy-advisor ctl status\""}}]}"#;
        let c2 = r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"SECRET_CTRL_CMD_STDOUT"}"#;
        let c3 = r#"{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReal user goal after ctrl\n</USER_REQUEST>"}"#;
        let c4 = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Real agent step"}"#;
        let before_c1 = format!("{c0}\n");
        let full_c = format!("{before_c1}{c1}\n{c2}\n{c3}\n{c4}\n");
        fs::write(&tr2, &full_c).unwrap();

        let st_c = State {
            human_turn_seq: 1,
            user_turn_steps: vec![3],
            trusted_dead_range_floor_offset: before_c1.len() as u64,
            review_cursor: ReviewCursor {
                byte_offset: full_c.len() as u64,
                line_no: 5,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_ctrl = build_structured_digest(
            &tr2,
            &st_c,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full_c.len() as u64,
                batch_first_step: Some(5),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            !d_ctrl.text.contains("SECRET_CTRL_PLANNER_REPLY")
                && !d_ctrl.text.contains("SECRET_CTRL_CMD_STDOUT")
                && !d_ctrl.text.contains("agy-advisor ctl status"),
            "cross-window /advisor control steps MUST NEVER leak:\n{}",
            d_ctrl.text
        );
        assert!(
            d_ctrl
                .text
                .contains("← tool [history boundary — content omitted]")
        );
        assert!(d_ctrl.text.contains("Real user goal after ctrl"));
        assert!(d_ctrl.text.contains("Real agent step"));

        // Case C: Pairing eviction (> 256 tools starting at offset 0) with late out-of-order GENERIC
        let tr3 = tmp.path().join("transcript_evict.jsonl");
        let mut ev_lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nMany tools\n</USER_REQUEST>"}"#.to_string(),
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"/repo/.env\""}}]}"#.to_string(),
        ];
        // Add 260 tool calls so pairing entry for step 2 is evicted (> 256 cap)
        let mut cur_s = 10i64;
        for _ in 0..260 {
            ev_lines.push(format!(
                r#"{{"step_index":{cur_s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"list_dir","args":{{"DirectoryPath":"\"src\""}}}}]}}"#
            ));
            cur_s += 2;
        }
        // Now out-of-order GENERIC for step 2 (.env output!) arrives after eviction
        ev_lines.push(
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"EVICTED_ENV_SECRET=do_not_leak"}"#
                .to_string(),
        );
        let full_ev = format!("{}\n", ev_lines.join("\n"));
        fs::write(&tr3, &full_ev).unwrap();
        let st_ev = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            trusted_dead_range_floor_offset: 0,
            review_cursor: ReviewCursor {
                byte_offset: full_ev.len() as u64,
                line_no: ev_lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_ev = build_structured_digest(
            &tr3,
            &st_ev,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full_ev.len() as u64,
                batch_first_step: Some(cur_s + 1),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            !d_ev.text.contains("EVICTED_ENV_SECRET"),
            "evicted pairing .env output MUST NEVER leak:\n{}",
            d_ev.text
        );
        assert!(
            d_ev.text
                .contains("← tool [history boundary — content omitted]")
        );
    }

    #[test]
    fn m12_bounded_digest_writer_enforces_16384_hard_cap_with_maxed_sections_and_utf8() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_maxed.jsonl");
        let cfg = Config::default();

        // Section 1: huge multi-byte UTF-8 user goal (> 12 KiB)
        let huge_goal = format!(
            "目标开始🚀{}目标结束🔥",
            "中文需求描述与边界约束".repeat(400)
        );
        let mut lines = vec![format!(
            r#"{{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n{huge_goal}\n</USER_REQUEST>"}}"#
        )];

        // Section 2: 30 edit targets + 8 failed commands with long multi-byte errors + long <thinking>
        let mut s = 1i64;
        for i in 0..30 {
            let thinking = "思考内容🧠".repeat(200);
            lines.push(format!(
                r#"{{"step_index":{s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","thinking":"{thinking}","tool_calls":[{{"name":"edit_file","args":{{"Path":"\"src/very_long_module_directory_name/sub_module_{i:02}_handler.rs\""}}}}]}}"#
            ));
            lines.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}}"#,
                s + 1
            ));
            s += 2;
        }
        for i in 0..8 {
            let err_msg = format!(
                "Command exited with code {}\nerror[E0308]: {} {}",
                i + 1,
                "类型不匹配详细诊断信息".repeat(20),
                i
            );
            let err_json = serde_json::to_string(&err_msg).unwrap();
            lines.push(format!(
                r#"{{"step_index":{s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"cargo test --package crate_{i} --test integration_suite_long_name\""}}}}]}}"#
            ));
            lines.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":{err_json}}}"#,
                s + 1
            ));
            s += 2;
        }
        // Huge recent step at the tail (> 2 KiB content + > 2 KiB thinking)
        let big_thinking = "Z".repeat(2000);
        let big_reply = "最新步骤正文🚀".repeat(400);
        lines.push(format!(
            r#"{{"step_index":{s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","thinking":"{big_thinking}","content":"{big_reply}"}}"#
        ));
        let full = format!("{}\n", lines.join("\n"));
        fs::write(&tr, &full).unwrap();

        let st = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: full.len() as u64,
                line_no: lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };

        // Section 3: 6 long multi-byte prior advice notes
        let prior: Vec<PriorDeliveredAdvice> = (0..6)
            .map(|i| {
                PriorDeliveredAdvice::from_raw_note(
                    format!("n_{i}"),
                    Severity::Concern,
                    i + 1,
                    &format!("历史建议#{i}: {}", "请检查边界条件与脱敏逻辑⚠️".repeat(30)),
                )
            })
            .collect();

        let digest = build_structured_digest(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full.len() as u64,
                batch_first_step: Some(s + 1),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &prior,
            DIGEST_MAX_BYTES,
            &cfg,
        );

        assert!(
            digest.text.len() <= DIGEST_MAX_BYTES,
            "hard invariant breached: digest.len() = {} > {}",
            digest.text.len(),
            DIGEST_MAX_BYTES
        );
        assert!(digest.text.starts_with(DIGEST_OUTER_HEADER));
        assert!(digest.text.contains("[User Goal]"));
        assert!(digest.text.contains("[Artifact & Verification Ledger]"));
        assert!(digest.text.contains("[Previously delivered advice"));
        assert!(digest.text.contains("[Recent Steps]"));
        // Thinking inside digest tail MUST be capped at 512 B!
        assert!(!digest.text.contains(&"Z".repeat(513)));
        // Trajectory-only quarantine text MUST exclude Section 3!
        assert!(
            !digest
                .trajectory_only_text
                .contains("[Previously delivered advice")
        );
        assert!(!digest.trajectory_only_text.contains("历史建议#0"));
        assert!(digest.trajectory_only_text.contains("[User Goal]"));
        assert!(digest.trajectory_only_text.contains("[Recent Steps]"));
    }

    #[test]
    fn m13_artifact_and_verification_ledger_tracks_all_states_apply_patch_bg_tasks_and_scrubs() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_ledger.jsonl");
        let cfg = Config::default();

        let clean_patch_arg = serde_json::to_string(
            "*** Begin Patch\n*** Update File: src/multi_a.rs\n*** Add File: src/multi_b.rs\n*** End Patch",
        )
        .unwrap();
        let mixed_sensitive_patch_arg = serde_json::to_string(
            "*** Begin Patch\n*** Update File: src/secret_sibling.rs\n*** Add File: .env.local\n*** End Patch",
        )
        .unwrap();
        let lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun verification and edits\n</USER_REQUEST>"}"#.to_string(),
            // Edit 1: succeeded (step 1 -> result step 2)
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/ok.rs\""}}]}"#.to_string(),
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
            // Edit 2: failed with secret in error (step 3 -> result step 4)
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"write_file","args":{"Path":"\"src/fail.rs\""}}]}"#.to_string(),
            r#"{"step_index":4,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"permission denied OPENAI_API_KEY=sk-proj-editsecret1234567890abcdef"}"#.to_string(),
            // Edit 3a: clean multi-file apply_patch (step 5 -> result step 6)
            format!(r#"{{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"apply_patch","args":{{"patch":{clean_patch_arg}}}}}]}}"#),
            r#"{"step_index":6,"source":"MODEL","type":"GENERIC","status":"DONE","content":"patched"}"#.to_string(),
            // Edit 3b: mixed sensitive apply_patch (step 50 -> result step 51): whole-call redaction (MF8)!
            format!(r#"{{"step_index":50,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"apply_patch","args":{{"patch":{mixed_sensitive_patch_arg}}}}}]}}"#),
            r#"{"step_index":51,"source":"MODEL","type":"GENERIC","status":"DONE","content":"patched"}"#.to_string(),
            // Edit 4: unknown status (step 7 -> result step 8)
            r#"{"step_index":7,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/weird.rs\""}}]}"#.to_string(),
            r#"{"step_index":8,"source":"MODEL","type":"GENERIC","status":"PENDING_MYSTERY","content":""}"#.to_string(),
            // Commands (6 total so only last 5 appear!):
            // Cmd 0 (dropped by <=5 cap): echo oldest
            r#"{"step_index":9,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"echo oldest_cmd_dropped\""}}]}"#.to_string(),
            r#"{"step_index":10,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 0"}"#.to_string(),
            // Cmd 1: succeeded (exit 0)
            r#"{"step_index":11,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo fmt --check\""}}]}"#.to_string(),
            r#"{"step_index":12,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 0"}"#.to_string(),
            // Cmd 2: DONE status but non-zero exit code + secret in stderr (must scrub BEFORE truncation!)
            r#"{"step_index":13,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo test\""}}]}"#.to_string(),
            r#"{"step_index":14,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 101\nerror: auth failed with Bearer supersecrettoken1234567890abcdef"}"#.to_string(),
            // Cmd 3: background task completed via SYSTEM_MESSAGE before before_offset -> failed
            r#"{"step_index":15,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"npm test\""}}]}"#.to_string(),
            r#"{"step_index":16,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-16"}"#.to_string(),
            r#"{"step_index":17,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-16 content=Task finished with result: Exit code: 2\nFAIL suite.test.ts"}"#.to_string(),
            // Cmd 4: still running before before_offset (receives a NotificationTimeoutSeconds
            //        "still running" progress SYSTEM_MESSAGE AND an ambiguous heartbeat message
            //        before before_offset; actual completion arrives AFTER before_offset!)
            r#"{"step_index":18,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo bench\""}}]}"#.to_string(),
            r#"{"step_index":19,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-19"}"#.to_string(),
            r#"{"step_index":20,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-19 content=Background command is still running after 600s: cargo bench"}"#.to_string(),
            r#"{"step_index":21,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-19 content=Progress update: 40% benchmarks processed"}"#.to_string(),
            // Cmd 5 + Edit 5: emitted before before_offset, results sit AFTER before_offset!
            // -> Edit 5 MUST stay [attempted] (NEVER "modified"!), Cmd 5 MUST stay [unknown]!
            r#"{"step_index":22,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/pending_edit.rs\""}},{"name":"run_command","args":{"CommandLine":"\"cargo clippy\""}}]}"#.to_string(),
        ];
        let before_prefix = format!("{}\n", lines.join("\n"));
        // Post-horizon rows AFTER before_offset (must NEVER be peeked!)
        let after_horizon = concat!(
            r#"{"step_index":23,"source":"MODEL","type":"GENERIC","status":"DONE","content":"pending edit succeeded later"}"#,
            "\n",
            r#"{"step_index":24,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 0"}"#,
            "\n",
            r#"{"step_index":25,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-19 content=Task finished with result: Exit code: 0"}"#,
            "\n",
        );
        fs::write(&tr, format!("{before_prefix}{after_horizon}")).unwrap();

        let st = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: before_prefix.len() as u64,
                line_no: lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };

        let digest = build_structured_digest(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: before_prefix.len() as u64,
                batch_first_step: Some(23),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );

        let t = &digest.text;
        let ledger_start = t
            .find("[Artifact & Verification Ledger]")
            .expect("missing ledger section");
        let ledger_end = t[ledger_start..]
            .find("\n[Recent Steps]")
            .map(|rel| ledger_start + rel)
            .unwrap_or(t.len());
        let ledger = &t[ledger_start..ledger_end];

        assert!(ledger.contains("Edit targets:"), "{ledger}");
        assert!(!ledger.contains("Modified files:"), "{ledger}");
        assert!(ledger.contains("- src/ok.rs [succeeded]"), "{ledger}");
        assert!(ledger.contains("- src/fail.rs [failed:"), "{ledger}");
        assert!(!t.contains("sk-proj-editsecret"), "{t}");
        assert!(ledger.contains("- src/multi_a.rs [succeeded]"), "{ledger}");
        assert!(ledger.contains("- src/multi_b.rs [succeeded]"), "{ledger}");
        assert!(
            ledger.contains("- [redacted: sensitive path] [succeeded]"),
            "{ledger}"
        );
        assert!(
            !t.contains("secret_sibling.rs"),
            "MF8 whole-call sensitivity redaction must not leak sibling path from mixed apply_patch:\n{t}"
        );
        assert!(!t.contains(".env.local"), "{t}");
        assert!(ledger.contains("- src/weird.rs [unknown]"), "{ledger}");
        assert!(
            ledger.contains("- src/pending_edit.rs [attempted]"),
            "edit without result before before_offset MUST stay [attempted]:\n{ledger}"
        );

        // Last <= 5 commands in ledger: oldest dropped, all 4 states represented accurately
        assert!(!ledger.contains("oldest_cmd_dropped"), "{ledger}");
        assert!(
            ledger.contains("`cargo fmt --check` [succeeded]"),
            "{ledger}"
        );
        assert!(
            ledger.contains("`cargo test` [failed (exit 101):"),
            "{ledger}"
        );
        assert!(!t.contains("supersecrettoken1234567890"), "{t}");
        assert!(ledger.contains("[REDACTED:BEARER]"), "{ledger}");
        assert!(
            ledger.contains("`npm test` [failed (exit 2):")
                && ledger.contains("FAIL suite.test.ts"),
            "{ledger}"
        );
        assert!(
            ledger.contains("`cargo bench` [running]"),
            "bg task completed AFTER before_offset MUST stay [running]:\n{ledger}"
        );
        assert!(
            ledger.contains("`cargo clippy` [unknown]"),
            "command result AFTER before_offset MUST stay [unknown]:\n{ledger}"
        );

        // Once before_offset includes the actual completion SYSTEM_MESSAGE (step 25), `cargo bench`
        // transitions from [running] -> [succeeded]!
        let full_len = (before_prefix.len() + after_horizon.len()) as u64;
        let st_after = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: full_len,
                line_no: lines.len() as u64 + 3,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_after = build_structured_digest(
            &tr,
            &st_after,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full_len,
                batch_first_step: Some(26),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            d_after.text.contains("`cargo bench` [succeeded]"),
            "completed bg task must transition to [succeeded]:\n{}",
            d_after.text
        );
    }

    #[test]
    fn s6_digest_backcounts_exact_physical_line_no_and_bounds_full_transcript_reader() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript.jsonl");
        let full_tr = tmp.path().join("transcript_full.jsonl");
        let cfg = Config::default();

        // Build compact & full transcripts starting with prefix before trusted floor, followed by:
        // empty line, invalid JSON line, dead line, /advisor control turn, and TWO truncated edit steps!
        let l1 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEarlier clipped turn\n</USER_REQUEST>"}"#;
        let l2 = ""; // empty physical line!
        let l3 = "not-valid-json-line"; // invalid physical line!
        let l4 = r#"{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nDEAD_LINE_PROMPT\n</USER_REQUEST>"}"#;
        let l5 = r#"{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#;
        let l6 = r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"ctrl reply"}"#;
        let l7 = r#"{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReal edit turn\n</USER_REQUEST>"}"#;
        let l8_compact = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/expanded_one.rs\"","Edits":"\"<truncated>\""}}],"truncated_fields":["tool_calls"]}"#;
        let l8_full = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/expanded_one.rs\"","Edits":"[{\"Target\":\"OLD_TOKEN_LINE_8\",\"Replacement\":\"NEW_TOKEN_LINE_8\"}]"}}]}"#;
        let l9 =
            r#"{"step_index":5,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#;
        let l10_compact = r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/expanded_two.rs\"","Edits":"\"<truncated>\""}}],"truncated_fields":["tool_calls"]}"#;
        let l10_full = r#"{"step_index":6,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/expanded_two.rs\"","Edits":"[{\"Target\":\"OLD_TOKEN_LINE_10\",\"Replacement\":\"NEW_TOKEN_LINE_10\"}]"}}]}"#;
        let l11 =
            r#"{"step_index":7,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#;

        let compact_lines = [l1, l2, l3, l4, l5, l6, l7, l8_compact, l9, l10_compact, l11];
        let full_lines = [l1, l2, l3, l4, l5, l6, l7, l8_full, l9, l10_full, l11];
        let compact_body = format!("{}\n", compact_lines.join("\n"));
        let full_body = format!("{}\n", full_lines.join("\n"));
        fs::write(&tr, &compact_body).unwrap();
        fs::write(&full_tr, &full_body).unwrap();

        let floor_after_l1 = (l1.len() + 1) as u64;
        let dead_start = (l1.len() + 1 + l2.len() + 1 + l3.len() + 1) as u64;
        let dead_end = dead_start + (l4.len() + 1) as u64;

        let st = State {
            human_turn_seq: 2,
            user_turn_steps: vec![0, 3],
            trusted_dead_range_floor_offset: floor_after_l1,
            dead_ranges: vec![ByteRange {
                start: dead_start,
                end: dead_end,
            }],
            review_cursor: ReviewCursor {
                byte_offset: compact_body.len() as u64,
                line_no: compact_lines.len() as u64, // 11 physical lines!
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let target = DigestTarget {
            target_turn_seq: 2,
            before_offset: compact_body.len() as u64,
            batch_first_step: Some(8),
            batch_contains_user_input: false,
            is_historical_final: false,
        };

        // 1. Default budget: exact back-counted physical line_no expands BOTH line 8 and line 10!
        let d_full = build_structured_digest(&tr, &st, target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(
            d_full.text.contains("NEW_TOKEN_LINE_8"),
            "physical line_no back-count must expand line 8 despite empty/invalid/dead/ctrl lines:\n{}",
            d_full.text
        );
        assert!(d_full.text.contains("NEW_TOKEN_LINE_10"), "{}", d_full.text);
        assert!(!d_full.text.contains("DEAD_LINE_PROMPT"));

        // 2. Bounded FullReaderBudget (max_expansions = 1): expands line 8, gracefully falls back to
        //    compact step for line 10 without failing!
        let d_capped = build_structured_digest_with_budget(
            &tr,
            &st,
            target,
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
            FullReaderBudget {
                max_total_read_bytes: 1024 * 1024,
                max_expansions: 1,
                max_line_bytes: 64 * 1024,
            },
        );
        assert!(d_capped.text.contains("NEW_TOKEN_LINE_8"));
        assert!(!d_capped.text.contains("NEW_TOKEN_LINE_10"));
        assert!(d_capped.text.contains("src/expanded_two.rs [succeeded]"));
    }

    #[test]
    fn s5_batch_and_digest_disable_locator_on_same_turn_edit_deleted_file_and_replay_none_ws() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let ws_evil = tmp.path().join("ws-evil");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(&ws_evil).unwrap();

        fs::write(ws.join("src/unchanged.rs"), "unchanged disk content\n").unwrap();
        fs::write(
            ws.join("src/edited_later.rs"),
            "edited later disk content\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/edited_earlier.rs"),
            "edited earlier disk content\n",
        )
        .unwrap();
        fs::write(ws.join("AGENTS.md"), "agents rule content\n").unwrap();
        fs::write(ws_evil.join("other.rs"), "outside workspace content\n").unwrap();
        // `src/deleted.rs` does NOT exist on disk (simulates deleted file).

        let body_unchanged = format!("UNCHANGED_HEAD_{}_UNCHANGED_TAIL", "u".repeat(3200));
        let body_edited_later = format!("EDLATER_HEAD_{}_EDLATER_TAIL", "l".repeat(3200));
        let body_deleted = format!("DELETED_HEAD_{}_DELETED_TAIL", "d".repeat(3200));
        let body_agents = format!("AGENTS_HEAD_{}_AGENTS_TAIL", "a".repeat(3200));
        let body_outside = format!("OUTSIDE_HEAD_{}_OUTSIDE_TAIL", "o".repeat(3200));
        let body_grep = format!("GREP_HEAD_{}_GREP_TAIL", "g".repeat(3200));
        let body_spilled = format!("SPILLED_HEAD_{}_SPILLED_TAIL", "s".repeat(3200));

        let tr = tmp.path().join("transcript_p1b.jsonl");
        let lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nAudit masking rules\n</USER_REQUEST>"}"#.to_string(),
            // Step 1..2: read unchanged.rs -> Locator eligible!
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/unchanged.rs\""}}]}"#.to_string(),
            format!(r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_unchanged).unwrap()),
            // Step 3..4: read edited_later.rs BEFORE it is edited at step 5 -> MUST downgrade from Locator to Compact!
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/edited_later.rs\""}}]}"#.to_string(),
            format!(r#"{{"step_index":4,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_edited_later).unwrap()),
            // Step 5..6: edit edited_later.rs and edited_earlier.rs in the same turn!
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/edited_later.rs\""}},{"name":"edit_file","args":{"Path":"\"src/edited_earlier.rs\""}}]}"#.to_string(),
            r#"{"step_index":6,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
            r#"{"step_index":7,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
            // Step 8..9: read deleted.rs (missing on disk) -> Compact fallback, NEVER Locator
            r#"{"step_index":8,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/deleted.rs\""}}]}"#.to_string(),
            format!(r#"{{"step_index":9,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_deleted).unwrap()),
            // Step 10..11: read AGENTS.md -> EXEMPT (verbatim)
            r#"{"step_index":10,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"AGENTS.md\""}}]}"#.to_string(),
            format!(r#"{{"step_index":11,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_agents).unwrap()),
            // Step 12..13: read sibling /ws-evil/other.rs -> Compact fallback, NEVER Locator
            format!(r#"{{"step_index":12,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"read_file","args":{{"Path":{}}}}}]}}"#, serde_json::to_string(&serde_json::to_string(&ws_evil.join("other.rs").to_string_lossy()).unwrap()).unwrap()),
            format!(r#"{{"step_index":13,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_outside).unwrap()),
            // Step 14..15: grep_search -> NEVER Locator-masked
            r#"{"step_index":14,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"grep_search","args":{"SearchPath":"\"src\""}}]}"#.to_string(),
            format!(r#"{{"step_index":15,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_grep).unwrap()),
            // Step 16..17: spilled output.txt -> EXEMPT (verbatim)
            r#"{"step_index":16,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"/tmp/brain/c/.system_generated/steps/7/output.txt\""}}]}"#.to_string(),
            format!(r#"{{"step_index":17,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_spilled).unwrap()),
        ];
        let body_part1 = format!("{}\n", lines.join("\n"));
        fs::write(&tr, &body_part1).unwrap();

        let cfg_loc = Config {
            read_file_render: crate::config::ReadFileRenderMode::Locator,
            ..Config::default()
        };

        // 1. Live batch WITH workspace_root = Some(&ws) in Locator mode
        let b_ws = read_batch_with_ceiling_in_workspace(
            &ReviewCursor::default(),
            &[],
            &tr,
            &cfg_loc,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(
            b_ws.rendered_text
                .contains("← read_file [DONE] src/unchanged.rs (observed ")
                && b_ws.rendered_text.contains("content omitted"),
            "unchanged confined file should be Locator-masked:\n{}",
            b_ws.rendered_text
        );
        assert!(
            !b_ws.rendered_text.contains("UNCHANGED_HEAD_"),
            "unchanged file body should be omitted in Locator mode"
        );
        // edited_later.rs was edited AFTER read in the same batch -> downgraded to Compact!
        assert!(b_ws.rendered_text.contains("EDLATER_HEAD_"));
        assert!(b_ws.rendered_text.contains("_EDLATER_TAIL"));
        // deleted.rs, AGENTS.md, /ws-evil/other.rs, grep_search, spilled output.txt NEVER locator-masked!
        assert!(b_ws.rendered_text.contains("DELETED_HEAD_"));
        assert!(b_ws.rendered_text.contains("AGENTS_HEAD_"));
        assert!(b_ws.rendered_text.contains("OUTSIDE_HEAD_"));
        assert!(b_ws.rendered_text.contains("GREP_HEAD_"));
        assert!(b_ws.rendered_text.contains("SPILLED_HEAD_"));
        assert_eq!(b_ws.masked_count, 4); // unchanged (Locator) + edited_later (Compact) + deleted (Compact) + outside (Compact)
        assert!(
            b_ws.next_cursor
                .turn_modified_paths
                .contains("src/edited_earlier.rs")
        );

        // 2. Batch 2 in SAME turn reading edited_earlier.rs -> still disabled for Locator via persisted turn_modified_paths!
        let body_edited_earlier = format!("EDEARLIER_HEAD_{}_EDEARLIER_TAIL", "e".repeat(3200));
        let edited_earlier_json = serde_json::to_string(&body_edited_earlier).unwrap();
        let part2 = format!(
            "{}\n{{\"step_index\":19,\"source\":\"MODEL\",\"type\":\"GENERIC\",\"status\":\"DONE\",\"content\":{edited_earlier_json}}}\n",
            r#"{"step_index":18,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/edited_earlier.rs\""}}]}"#,
        );
        let mut f = std::fs::OpenOptions::new().append(true).open(&tr).unwrap();
        use std::io::Write as _;
        f.write_all(part2.as_bytes()).unwrap();
        let b2 = read_batch_with_ceiling_in_workspace(
            &b_ws.next_cursor,
            &[],
            &tr,
            &cfg_loc,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(!b2.rendered_text.contains("content omitted"));
        assert!(b2.rendered_text.contains("EDEARLIER_HEAD_"));

        // 3. New Turn 2 USER_INPUT clears turn_modified_paths -> edited_earlier.rs eligible for Locator again!
        let part3 = format!(
            "{}\n{}\n{{\"step_index\":22,\"source\":\"MODEL\",\"type\":\"GENERIC\",\"status\":\"DONE\",\"content\":{edited_earlier_json}}}\n",
            r#"{"step_index":20,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nSecond turn\n</USER_REQUEST>"}"#,
            r#"{"step_index":21,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/edited_earlier.rs\""}}]}"#,
        );
        f.write_all(part3.as_bytes()).unwrap();
        let b3 = read_batch_with_ceiling_in_workspace(
            &b2.next_cursor,
            &[],
            &tr,
            &cfg_loc,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(b3.rendered_text.contains("content omitted"));
        assert!(!b3.rendered_text.contains("EDEARLIER_HEAD_"));

        // 4. Transcript-only replay (`workspace_root = None`) NEVER emits Locator even in Locator mode!
        let b_replay = read_batch_with_ceiling_in_workspace(
            &ReviewCursor::default(),
            &[],
            &tr,
            &cfg_loc,
            Some(body_part1.len() as u64),
            None,
            None,
        )
        .unwrap();
        assert!(
            !b_replay.rendered_text.contains("content omitted"),
            "workspace_root=None MUST NEVER emit Locator:\n{}",
            b_replay.rendered_text
        );
        assert!(b_replay.rendered_text.contains("UNCHANGED_HEAD_"));

        // 5. Structured digest (`in_digest == true`) with Compact config & workspace_root set:
        //    applies Locator ONLY to verified unchanged workspace file, falls back to Compact for
        //    edited/deleted/outside, and preserves ALL Step 1-4 exemptions!
        let st_digest = State {
            workspace_root: ws.to_string_lossy().into_owned(),
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: body_part1.len() as u64,
                line_no: lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d = build_structured_digest(
            &tr,
            &st_digest,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: body_part1.len() as u64,
                batch_first_step: Some(18),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &Config::default(), // default Compact mode!
        );
        assert!(d.text.len() <= DIGEST_MAX_BYTES);
        // Digest tail fits the newer steps; also test a focused digest containing unchanged.rs + AGENTS.md + output.txt
        let tr_small = tmp.path().join("transcript_digest_small.jsonl");
        let small_lines = vec![
            lines[0].clone(),
            lines[1].clone(),
            lines[2].clone(), // unchanged.rs -> Locator
            lines[3].clone(),
            lines[4].clone(), // edited_later.rs -> Compact (modified at step 5!)
            lines[5].clone(),
            lines[6].clone(),
            lines[10].clone(),
            lines[11].clone(), // AGENTS.md -> verbatim
            lines[14].clone(),
            lines[15].clone(), // grep_search -> verbatim
            lines[16].clone(),
            lines[17].clone(), // spilled output.txt -> verbatim
        ];
        let small_body = format!("{}\n", small_lines.join("\n"));
        fs::write(&tr_small, &small_body).unwrap();
        let st_small = State {
            workspace_root: ws.to_string_lossy().into_owned(),
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: small_body.len() as u64,
                line_no: small_lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_small = build_structured_digest(
            &tr_small,
            &st_small,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: small_body.len() as u64,
                batch_first_step: Some(20),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &Config::default(),
        );
        assert!(
            d_small
                .text
                .contains("← read_file [DONE] src/unchanged.rs (observed ")
                && d_small.text.contains("content omitted"),
            "digest must Locator-mask eligible unchanged workspace file:\n{}",
            d_small.text
        );
        assert!(!d_small.text.contains("UNCHANGED_HEAD_"));
        assert!(d_small.text.contains("EDLATER_HEAD_"));
        assert!(d_small.text.contains("AGENTS_HEAD_"));
        assert!(d_small.text.contains("GREP_HEAD_"));
        assert!(d_small.text.contains("SPILLED_HEAD_"));
    }

    #[test]
    fn sf9_digest_line_no_underflow_never_panics_and_disables_full_expansion() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_underflow.jsonl");
        let full_tr = tmp.path().join("transcript_full.jsonl");
        let cfg = Config::default();

        let l0 = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nEarlier clipped line\n</USER_REQUEST>"}"#;
        let l1 = r#"{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nUnderflow target goal\n</USER_REQUEST>"}"#;
        let l2_compact = r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/u.rs\"","Edits":"\"<truncated>\""}}],"truncated_fields":["tool_calls"]}"#;
        let l2_full = r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/u.rs\"","Edits":"[{\"Target\":\"OLD\",\"Replacement\":\"SHOULD_NOT_EXPAND_ON_DRIFTED_LINE_NO\"}]"}}]}"#;
        let l3 =
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#;
        let l4 = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Step 4"}"#;

        let compact_body = format!("{l0}\n{l1}\n{l2_compact}\n{l3}\n{l4}\n");
        let full_body = format!("{l0}\n{l1}\n{l2_full}\n{l3}\n{l4}\n");
        fs::write(&tr, &compact_body).unwrap();
        fs::write(&full_tr, &full_body).unwrap();

        // Trusted floor after l0 -> slice has 4 complete lines, while stale review_cursor.line_no
        // is only 2 (`bln = 2 < slice_complete_lines = 4`)! Must NOT panic and must disable full expansion.
        let st = State {
            human_turn_seq: 2,
            user_turn_steps: vec![0, 1],
            trusted_dead_range_floor_offset: (l0.len() + 1) as u64,
            review_cursor: ReviewCursor {
                byte_offset: compact_body.len() as u64,
                line_no: 2,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let digest = build_structured_digest(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 2,
                before_offset: compact_body.len() as u64,
                batch_first_step: Some(5),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            digest.text.contains("Underflow target goal"),
            "{}",
            digest.text
        );
        assert!(
            digest.text.contains("src/u.rs [succeeded]"),
            "{}",
            digest.text
        );
        assert!(
            !digest.text.contains("SHOULD_NOT_EXPAND_ON_DRIFTED_LINE_NO"),
            "drifted line_no (< slice_complete_lines) must disable full-transcript expansion:\n{}",
            digest.text
        );
    }

    #[test]
    fn sf8_bounded_digest_writer_hard_caps_at_16384_and_prioritizes_failed_running_commands() {
        // 1. BoundedDigestWriter::new clamps self.cap to DIGEST_MAX_BYTES regardless of caller cap
        let mut writer = BoundedDigestWriter::new(64 * 1024);
        assert_eq!(writer.remaining(), DIGEST_MAX_BYTES);
        assert!(!writer.try_push_str(&"x".repeat(DIGEST_MAX_BYTES + 1)));
        assert!(writer.try_push_str(&"x".repeat(DIGEST_MAX_BYTES)));
        assert_eq!(writer.len(), DIGEST_MAX_BYTES);
        assert_eq!(writer.remaining(), 0);

        // 2. Public build_structured_digest_with_budget also hard-caps at DIGEST_MAX_BYTES even
        //    when caller requests 65,536 B, AND Ledger prioritizes early failed & running commands
        //    over newer routine passing commands!
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_sf8.jsonl");
        let cfg = Config::default();

        let mut lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nVerify SF8 hard cap and command prioritization\n</USER_REQUEST>"}"#.to_string(),
            // Early failed command (cmd 0)
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo test --lib\""}}]}"#.to_string(),
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 101\nerror: assertion failed"}"#.to_string(),
            // Early still-running command (cmd 1)
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"cargo bench --all\""}}]}"#.to_string(),
            r#"{"step_index":4,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-4"}"#.to_string(),
        ];
        // Followed by 5 routine passing commands (cmds 2..6) + lots of step text (>25 KiB total)
        let mut s = 5i64;
        for i in 1..=5 {
            lines.push(format!(
                r#"{{"step_index":{s},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"echo routine_ok_{i}\""}}}}]}}"#
            ));
            lines.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 0\n{}"}}"#,
                s + 1,
                "padding ".repeat(600)
            ));
            s += 2;
        }
        let body = format!("{}\n", lines.join("\n"));
        fs::write(&tr, &body).unwrap();

        let st = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: body.len() as u64,
                line_no: lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let digest = build_structured_digest_with_budget(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: body.len() as u64,
                batch_first_step: Some(s + 1),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            65_536, // Caller requests > 16,384 B!
            &cfg,
            FullReaderBudget::default(),
        );
        assert!(
            digest.text.len() <= DIGEST_MAX_BYTES,
            "public builder MUST hard-cap at DIGEST_MAX_BYTES (16384), got {}",
            digest.text.len()
        );
        let ledger_start = digest
            .text
            .find("[Artifact & Verification Ledger]")
            .unwrap();
        let ledger_end = digest.text[ledger_start..]
            .find("\n[Recent Steps]")
            .map(|rel| ledger_start + rel)
            .unwrap_or(digest.text.len());
        let ledger = &digest.text[ledger_start..ledger_end];
        assert!(
            ledger.contains("`cargo test --lib` [failed (exit 101):"),
            "earlier failed command must be prioritized over routine passing commands:\n{ledger}"
        );
        assert!(
            ledger.contains("`cargo bench --all` [running]"),
            "earlier running command must be prioritized over routine passing commands:\n{ledger}"
        );
        // Oldest routine passing commands dropped to make room for failed + running (5 total)
        assert!(!ledger.contains("echo routine_ok_1"), "{ledger}");
        assert!(!ledger.contains("echo routine_ok_2"), "{ledger}");
        assert!(ledger.contains("echo routine_ok_5"), "{ledger}");
    }

    #[test]
    fn mf6_inconclusive_verdicts_senderless_bg_tasks_and_long_or_redacted_edit_dedup() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_mf6.jsonl");
        let cfg = Config::default();

        let long_prefix = format!(
            "packages/{}",
            (0..12)
                .map(|i| format!("nested_component_{i:02}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let long_a = format!("{long_prefix}/module_alpha.rs");
        let long_b = format!("{long_prefix}/module_beta.rs");
        assert!(long_a.len() > crate::state::TOOL_REF_DISPLAY_PATH_MAX_BYTES);
        assert!(long_b.len() > crate::state::TOOL_REF_DISPLAY_PATH_MAX_BYTES);

        let lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nVerify MF6 ledger honesty\n</USER_REQUEST>"}"#.to_string(),
            // 1. Sync DONE command with NO exit code -> MUST stay [unknown], NOT [succeeded]!
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"custom_tool --check\""}}]}"#.to_string(),
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Finished processing files."}"#.to_string(),
            // 2. Two parallel background commands: task-4 and task-6
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"bg_job_one\""}}]}"#.to_string(),
            r#"{"step_index":4,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-4"}"#.to_string(),
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"bg_job_two\""}}]}"#.to_string(),
            r#"{"step_index":6,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-6"}"#.to_string(),
            // 2a. Progress message with generic "completed" & "exited" for task-4 -> stays [running]!
            r#"{"step_index":7,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-4 content=worker shard completed and child process exited loop"}"#.to_string(),
            // 2b. Senderless `Task finished with result: Exit code: 0` -> MUST NOT match task-4 or task-6!
            r#"{"step_index":8,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"Task finished with result: Exit code: 0"}"#.to_string(),
            // 2c. Sender-matched task-6 with structured completion but NO exit code -> [unknown], NOT [succeeded]!
            r#"{"step_index":9,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-6 content=Task finished with result: output collected"}"#.to_string(),
            // 3. Two distinct >160 B edit targets sharing identical 157 B display prefix (A fails, B succeeds)
            format!(r#"{{"step_index":10,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"edit_file","args":{{"Path":{}}}}}]}}"#, serde_json::to_string(&serde_json::to_string(&long_a).unwrap()).unwrap()),
            r#"{"step_index":11,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"failed editing alpha"}"#.to_string(),
            format!(r#"{{"step_index":12,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"edit_file","args":{{"Path":{}}}}}]}}"#, serde_json::to_string(&serde_json::to_string(&long_b).unwrap()).unwrap()),
            r#"{"step_index":13,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
            // 4. Two distinct sensitive edits (.env fails, secrets.pem succeeds) -> neither overwrites the other!
            r#"{"step_index":14,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\".env\""}}]}"#.to_string(),
            r#"{"step_index":15,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"denied SECRET_ENV_VALUE"}"#.to_string(),
            r#"{"step_index":16,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"secrets.pem\""}}]}"#.to_string(),
            r#"{"step_index":17,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
        ];
        let body = format!("{}\n", lines.join("\n"));
        fs::write(&tr, &body).unwrap();

        let st = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: body.len() as u64,
                line_no: lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let digest = build_structured_digest(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: body.len() as u64,
                batch_first_step: Some(18),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        let ledger_start = digest
            .text
            .find("[Artifact & Verification Ledger]")
            .unwrap();
        let ledger_end = digest.text[ledger_start..]
            .find("\n[Recent Steps]")
            .map(|rel| ledger_start + rel)
            .unwrap_or(digest.text.len());
        let ledger = &digest.text[ledger_start..ledger_end];

        assert!(
            ledger.contains("`custom_tool --check` [unknown]"),
            "Inconclusive DONE command must stay [unknown], never [succeeded]:\n{ledger}"
        );
        assert!(
            ledger.contains("`bg_job_one` [running]"),
            "generic completed/exited + senderless Task finished must leave bg_job_one [running]:\n{ledger}"
        );
        assert!(
            ledger.contains("`bg_job_two` [unknown]"),
            "structured completion without exit 0 must become [unknown], never [succeeded]:\n{ledger}"
        );
        // Both long paths appear separately (failed alpha NOT overwritten by succeeded beta!)
        assert!(
            ledger.contains("[failed: failed editing alpha]"),
            "long path A failure must not be overwritten by colliding truncated long path B:\n{ledger}"
        );
        assert!(
            ledger.contains("... [succeeded]"),
            "long path B success must also appear:\n{ledger}"
        );
        // Both sensitive edits appear separately (failed .env NOT overwritten by succeeded secrets.pem!)
        assert!(
            ledger.contains("- [redacted: sensitive path] [failed]"),
            "distinct sensitive edit failure must not be overwritten by second sensitive edit:\n{ledger}"
        );
        assert!(
            ledger.contains("- [redacted: sensitive path] [succeeded]"),
            "second sensitive edit success must also appear:\n{ledger}"
        );
        assert!(!digest.text.contains("SECRET_ENV_VALUE"));
    }

    #[test]
    fn sf6_single_turn_over_256k_recovers_mid_turn_steps_and_ledger_while_redacting_unpaired_boundary()
     {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_sf6.jsonl");
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        // Build one single non-control turn exceeding DIGEST_HISTORY_WINDOW_BYTES (256 KiB):
        // - Step 0: USER_INPUT at byte 0
        // - Padding steps pushing offset past ~40 KiB, then a split .env read right across the
        //   256 KiB lookback boundary, then >256 KiB of mid-turn work ending with paired edit + command!
        let mut lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nLong single turn over 256 KiB\n</USER_REQUEST>"}"#.to_string(),
        ];
        let pad_4k = "p".repeat(4000);
        let mut step = 1i64;
        // ~40 KiB before the split .env call
        for _ in 0..10 {
            lines.push(format!(
                r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"{pad_4k}"}}"#
            ));
            step += 1;
        }
        // Split .env read: PLANNER_RESPONSE sits before the 256 KiB cutoff, GENERIC lands inside window
        let env_planner_step = step;
        lines.push(format!(
            r#"{{"step_index":{env_planner_step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"read_file","args":{{"Path":"\"/repo/.env\""}}}}]}}"#
        ));
        step += 1;
        let env_generic_step = step;
        lines.push(format!(
            r#"{{"step_index":{env_generic_step},"source":"MODEL","type":"GENERIC","status":"DONE","content":"BOUNDARY_ENV_LEAK_TOKEN=should_be_omitted"}}"#
        ));
        step += 1;

        // Now add ~252 KiB of normal steps inside the same turn so `before_offset - 256 KiB` lands
        // cleanly between `env_planner_step` and `env_generic_step` (wait: let's measure exact bytes!)
        let prefix_including_env_planner: usize =
            lines[..lines.len() - 1].iter().map(|l| l.len() + 1).sum();
        let mut tail_bytes = lines.last().unwrap().len() + 1;
        while tail_bytes < (DIGEST_HISTORY_WINDOW_BYTES as usize - 6 * 1024) {
            let row = format!(
                r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"{pad_4k}"}}"#
            );
            tail_bytes += row.len() + 1;
            lines.push(row);
            step += 1;
        }
        // Paired edit + paired failed command near the tail of the >256 KiB single turn
        lines.push(format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"edit_file","args":{{"Path":"\"src/late_mid_turn_fix.rs\""}}}}]}}"#
        ));
        lines.push(format!(
            r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}}"#,
            step + 1
        ));
        step += 2;
        lines.push(format!(
            r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"cargo test --test sf6\""}}}}]}}"#
        ));
        lines.push(format!(
            r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"Command exited with code 101\nerror: sf6 failure"}}"#,
            step + 1
        ));
        step += 2;

        let full_body = format!("{}\n", lines.join("\n"));
        let total_len = full_body.len() as u64;
        assert!(
            total_len > DIGEST_HISTORY_WINDOW_BYTES,
            "turn must exceed 256 KiB ({total_len})"
        );
        // Ensure scan_start falls strictly before env_generic_step and after env_planner_step
        // by setting trusted floor right after env_planner_step if needed, AND verifying scan_start > 0!
        let scan_start_natural = total_len.saturating_sub(DIGEST_HISTORY_WINDOW_BYTES);
        assert!(scan_start_natural > 0);
        fs::write(&tr, &full_body).unwrap();

        let mut st = State::default();
        sync_transcript(&mut st, &ob, &tr).unwrap();
        assert_eq!(st.human_turn_seq, 1);
        assert!(!st.in_control_turn);
        st.trusted_dead_range_floor_offset =
            (prefix_including_env_planner as u64).max(scan_start_natural);
        st.review_cursor = ReviewCursor {
            byte_offset: total_len,
            line_no: lines.len() as u64,
            max_reviewed_step: step - 1,
            in_control_turn: false,
            current_turn_seq: 1,
            ..ReviewCursor::default()
        };

        let digest = build_structured_digest(
            &tr,
            &st,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: total_len,
                batch_first_step: Some(step),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        // Valid mid-turn paired steps MUST NOT be degraded to empty placeholders!
        assert!(
            digest.text.contains("src/late_mid_turn_fix.rs [succeeded]"),
            "SF6 must recover paired edits inside >256 KiB single turn:\n{}",
            digest.text
        );
        assert!(
            digest
                .text
                .contains("`cargo test --test sf6` [failed (exit 101):"),
            "SF6 must recover paired commands inside >256 KiB single turn:\n{}",
            digest.text
        );
        // Unpaired boundary .env GENERIC MUST STILL NEVER LEAK!
        assert!(
            !digest.text.contains("BOUNDARY_ENV_LEAK_TOKEN"),
            "unpaired boundary .env GENERIC must stay safely redacted:\n{}",
            digest.text
        );
    }

    #[test]
    fn sf7_and_mf8_live_batch_129_edits_overflow_and_sensitive_apply_patch_disable_locator() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/target_file.rs"), "disk content\n").unwrap();
        fs::write(ws.join("src/sibling_safe.rs"), "sibling disk content\n").unwrap();

        let body_target = format!("TARGET_HEAD_{}_TARGET_TAIL", "t".repeat(3200));
        let body_sibling = format!("SIBLING_HEAD_{}_SIBLING_TAIL", "s".repeat(3200));
        let cfg_loc = Config {
            read_file_render: crate::config::ReadFileRenderMode::Locator,
            ..Config::default()
        };

        // Case A: 129 unique edits in one turn sets turn_modified_paths_overflowed = true and
        // disables Locator for both earlier reads in the batch and later batches of the same turn!
        let tr_ov = tmp.path().join("transcript_ov.jsonl");
        let mut ov_lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nMany edits\n</USER_REQUEST>"}"#.to_string(),
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/target_file.rs\""}}]}"#.to_string(),
            format!(r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_target).unwrap()),
        ];
        let mut tool_calls = Vec::new();
        for i in 0..129 {
            tool_calls.push(format!(
                r#"{{"name":"edit_file","args":{{"Path":"\"src/gen_{i:03}.rs\""}}}}"#
            ));
        }
        ov_lines.push(format!(
            r#"{{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{}]}}"#,
            tool_calls.join(",")
        ));
        fs::write(&tr_ov, format!("{}\n", ov_lines.join("\n"))).unwrap();

        let b1 = read_batch_with_ceiling_in_workspace(
            &ReviewCursor::default(),
            &[],
            &tr_ov,
            &cfg_loc,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(b1.next_cursor.turn_modified_paths_overflowed);
        assert_eq!(
            b1.next_cursor.turn_modified_paths.len(),
            MAX_TURN_MODIFIED_PATHS
        );
        assert!(
            !b1.rendered_text.contains("content omitted"),
            "129th edit overflow must downgrade earlier Locator chunk:\n{}",
            b1.rendered_text
        );
        assert!(b1.rendered_text.contains("TARGET_HEAD_"));

        // Case B: Mixed sensitive apply_patch (src/sibling_safe.rs + .env) neither persists
        // src/sibling_safe.rs in turn_modified_paths NOR leaves earlier Locator read stale!
        let tr_sens = tmp.path().join("transcript_sens_patch.jsonl");
        let patch_arg = serde_json::to_string(
            "*** Begin Patch\n*** Update File: src/sibling_safe.rs\n*** Update File: .env\n*** End Patch",
        )
        .unwrap();
        let sens_lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nMixed patch\n</USER_REQUEST>"}"#.to_string(),
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/sibling_safe.rs\""}}]}"#.to_string(),
            format!(r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#, serde_json::to_string(&body_sibling).unwrap()),
            format!(r#"{{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{{"name":"apply_patch","args":{{"patch":{patch_arg}}}}}]}}"#),
        ];
        fs::write(&tr_sens, format!("{}\n", sens_lines.join("\n"))).unwrap();

        let b_sens = read_batch_with_ceiling_in_workspace(
            &ReviewCursor::default(),
            &[],
            &tr_sens,
            &cfg_loc,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(
            b_sens.next_cursor.turn_modified_paths.is_empty(),
            "whole-call redaction must not persist sibling path from sensitive apply_patch"
        );
        assert!(b_sens.next_cursor.turn_modified_paths_overflowed);
        assert!(
            !b_sens.rendered_text.contains("content omitted")
                && b_sens.rendered_text.contains("SIBLING_HEAD_"),
            "sensitive apply_patch must conservatively downgrade earlier Locator chunk:\n{}",
            b_sens.rendered_text
        );
    }

    #[test]
    fn mf_r3_clipped_tail_seed_control_turn_sets_ctrl_verified_false_and_never_leaks_into_digest() {
        let tmp = TempDir::new().unwrap();
        let conv_dir = tmp.path().join("conv");
        fs::create_dir_all(&conv_dir).unwrap();
        let tr = tmp.path().join("transcript_mfr3.jsonl");
        let cfg = Config::default();

        // Case A: A >350 KiB `/advisor status` control turn whose USER_INPUT falls BEFORE the
        // initial 320 KiB tail-seed window, followed by a real non-control USER_INPUT.
        let mut lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#.to_string(),
        ];
        let pad_4k = "c".repeat(4000);
        let mut step = 1i64;
        // Push ~360 KiB of `/advisor` control-turn rows so step 0 falls before the 320 KiB window
        for _ in 0..90 {
            lines.push(format!(
                r#"{{"step_index":{step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"CLIPPED_CTRL_PLANNER_SECRET {pad_4k}","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"agy-advisor ctl status\""}}}}]}}"#
            ));
            lines.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"CLIPPED_CTRL_GENERIC_SECRET"}}"#,
                step + 1
            ));
            step += 2;
        }
        let real_user_step = step;
        lines.push(format!(
            r#"{{"step_index":{real_user_step},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nReal user goal after clipped control turn\n</USER_REQUEST>"}}"#
        ));
        step += 1;
        let real_planner_step = step;
        lines.push(format!(
            r#"{{"step_index":{real_planner_step},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Real post-control reply","tool_calls":[{{"name":"edit_file","args":{{"Path":"\"src/real_change.rs\""}}}}]}}"#
        ));
        lines.push(format!(
            r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}}"#,
            step + 1
        ));
        step += 2;

        let body = format!("{}\n", lines.join("\n"));
        assert!(body.len() as u64 > 340 * 1024);
        fs::write(&tr, &body).unwrap();

        // Real pipeline: prescan_tail_seed -> apply_prescanned_tail_seed -> persist/load -> build_structured_digest
        let scanned = prescan_tail_seed(&tr, false, "").unwrap().unwrap();
        assert!(
            scanned.chosen_start > 0,
            "tail seed must start mid-file after step 0 USER_INPUT"
        );
        let mut st = State {
            conv_id: "conv-mfr3".into(),
            transcript_path: tr.to_string_lossy().into_owned(),
            ..State::default()
        };
        apply_prescanned_tail_seed(&mut st, scanned);
        // Every step_meta before real_user_step MUST have ctrl_verified == false; after -> true!
        let mut saw_unverified = false;
        for (&s, meta) in &st.step_meta {
            if s < real_user_step {
                assert!(
                    !meta.ctrl_verified,
                    "pre-USER_INPUT mid-file tail-seeded step {s} must have ctrl_verified=false"
                );
                saw_unverified = true;
            } else {
                assert!(
                    meta.ctrl_verified,
                    "post-USER_INPUT step {s} must have ctrl_verified=true"
                );
            }
        }
        assert!(saw_unverified, "expected pre-USER_INPUT step_meta entries");

        crate::state::persist_state(&conv_dir, &mut st).unwrap();
        let loaded = crate::state::load_state(&conv_dir).unwrap().unwrap();

        let digest = build_structured_digest(
            &tr,
            &loaded,
            DigestTarget {
                target_turn_seq: loaded.human_turn_seq,
                before_offset: body.len() as u64,
                batch_first_step: Some(step),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            !digest.text.contains("CLIPPED_CTRL_PLANNER_SECRET")
                && !digest.text.contains("CLIPPED_CTRL_GENERIC_SECRET")
                && !digest.text.contains("agy-advisor ctl status"),
            "clipped /advisor control-turn steps MUST NEVER leak into digest:\n{}",
            digest.text
        );
        assert!(
            digest
                .text
                .contains("Real user goal after clipped control turn"),
            "real turn goal after control turn must be recovered:\n{}",
            digest.text
        );
        assert!(
            digest.text.contains("src/real_change.rs [succeeded]"),
            "real turn edits must appear in ledger:\n{}",
            digest.text
        );

        // Case B: Clipped >1.1 MiB /advisor control turn with ZERO USER_INPUT in any tail window!
        let tr_huge = tmp.path().join("transcript_mfr3_huge.jsonl");
        let mut huge_lines = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor logs\n</USER_REQUEST>"}"#.to_string(),
        ];
        let pad_8k = "x".repeat(8000);
        let mut hstep = 1i64;
        for _ in 0..150 {
            huge_lines.push(format!(
                r#"{{"step_index":{hstep},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"HUGE_CTRL_SECRET {pad_8k}","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"agy-advisor ctl logs\""}}}}]}}"#
            ));
            huge_lines.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"HUGE_CTRL_OUT"}}"#,
                hstep + 1
            ));
            hstep += 2;
        }
        let huge_body = format!("{}\n", huge_lines.join("\n"));
        assert!(huge_body.len() as u64 > 1024 * 1024);
        fs::write(&tr_huge, &huge_body).unwrap();

        let scanned_huge = prescan_tail_seed(&tr_huge, false, "").unwrap().unwrap();
        assert!(scanned_huge.chosen_start > 0);
        let mut st_huge = State {
            conv_id: "conv-mfr3-huge".into(),
            transcript_path: tr_huge.to_string_lossy().into_owned(),
            ..State::default()
        };
        apply_prescanned_tail_seed(&mut st_huge, scanned_huge);
        assert!(st_huge.user_turn_steps.is_empty());
        assert!(st_huge.step_meta.values().all(|m| !m.ctrl_verified));
        let d_huge = build_structured_digest(
            &tr_huge,
            &st_huge,
            DigestTarget {
                target_turn_seq: 0,
                before_offset: huge_body.len() as u64,
                batch_first_step: Some(hstep),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            !d_huge.text.contains("HUGE_CTRL_SECRET")
                && !d_huge.text.contains("HUGE_CTRL_OUT")
                && !d_huge.text.contains("agy-advisor ctl logs"),
            "huge clipped /advisor turn with no in-window USER_INPUT must leak nothing:\n{}",
            d_huge.text
        );
    }

    #[test]
    fn sf_r6_live_batch_edit_downgrades_history_read_from_locator_to_compact() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/hot.rs"), "new edited disk content\n").unwrap();

        let tr = tmp.path().join("transcript_sfr6.jsonl");
        let old_read_body = format!("HISTORY_READ_HEAD_{}_HISTORY_READ_TAIL", "h".repeat(3000));
        let hist_lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRefactor hot.rs\n</USER_REQUEST>"}"#.to_string(),
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"src/hot.rs\""}}]}"#.to_string(),
            format!(
                r#"{{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":{}}}"#,
                serde_json::to_string(&old_read_body).unwrap()
            ),
        ];
        let live_lines = [
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"src/hot.rs\"","Target":"\"old\"","Replacement":"\"new\""}}]}"#.to_string(),
            r#"{"step_index":4,"source":"MODEL","type":"GENERIC","status":"DONE","content":"ok"}"#.to_string(),
            // Even if a subsequent USER_INPUT appears in the SAME live batch (clearing next_cursor.turn_modified_paths),
            // batch.batch_modified_paths still retains `src/hot.rs` for the paired rotation digest!
            r#"{"step_index":5,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nFollow up\n</USER_REQUEST>"}"#.to_string(),
        ];
        let hist_text = format!("{}\n", hist_lines.join("\n"));
        let full_text = format!("{hist_text}{}\n", live_lines.join("\n"));
        fs::write(&tr, &full_text).unwrap();

        let cfg = Config {
            read_file_render: crate::config::ReadFileRenderMode::Locator,
            ..Config::default()
        };
        let st = State {
            workspace_root: ws.to_string_lossy().into_owned(),
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: hist_text.len() as u64,
                line_no: hist_lines.len() as u64,
                max_reviewed_step: 2,
                current_turn_seq: 1,
                ..ReviewCursor::default()
            },
            ..State::default()
        };

        let live_batch = read_batch_with_ceiling_in_workspace(
            &st.review_cursor,
            &[],
            &tr,
            &cfg,
            None,
            None,
            Some(&ws),
        )
        .unwrap();
        assert!(
            live_batch.batch_modified_paths.contains("src/hot.rs"),
            "live batch must retain edited path even after subsequent in-batch USER_INPUT: {:?}",
            live_batch.batch_modified_paths
        );

        let target = DigestTarget {
            target_turn_seq: 1,
            before_offset: hist_text.len() as u64,
            batch_first_step: Some(3),
            batch_contains_user_input: false,
            is_historical_final: false,
        };
        // Sanity check: without live edits, history read emits Locator
        let d_without = build_structured_digest(&tr, &st, target, &[], DIGEST_MAX_BYTES, &cfg);
        assert!(
            d_without.text.contains("content omitted"),
            "baseline unchanged history read should emit Locator:\n{}",
            d_without.text
        );

        // With live batch edits propagated, history read MUST downgrade from Locator to Compact!
        let d_with_live = build_structured_digest_with_live_edits(
            &tr,
            &st,
            target,
            &[],
            Some(&live_batch.batch_modified_paths),
            live_batch.batch_modified_paths_overflowed,
            DIGEST_MAX_BYTES,
            &cfg,
            FullReaderBudget::default(),
        );
        assert!(
            !d_with_live.text.contains("content omitted"),
            "SF-R6: history read edited in current live batch MUST NOT emit stale Locator:\n{}",
            d_with_live.text
        );
        assert!(
            d_with_live.text.contains("HISTORY_READ_HEAD_")
                && d_with_live.text.contains("HISTORY_READ_TAIL"),
            "SF-R6: downgraded Compact rendering must preserve historical read excerpt:\n{}",
            d_with_live.text
        );
    }

    #[test]
    fn sf_r8_bg_task_progress_with_subprocess_exit_zero_stays_running_until_terminal_failure() {
        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_sfr8.jsonl");
        let cfg = Config::default();

        // Prefix: task-4 starts RUNNING, receives TWO progress updates mentioning subprocess exit 0
        // (one with "still running" + standalone `Command exited with code 0`, and one progress
        // notification without "still running" quoting subprocess exit 0)
        let prefix_lines = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun long integration job\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"./run_pipeline.sh\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-2"}"#,
            r#"{"step_index":3,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-2 content=Task is still running after 30s\nCommand exited with code 0\nstill executing stage 2"}"#,
            r#"{"step_index":4,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-2 content=Progress update: helper subprocess exited with code 0\nExit code: 0\ncontinuing stage 2"}"#,
        ];
        let prefix_text = format!("{}\n", prefix_lines.join("\n"));
        let terminal_line = r#"{"step_index":5,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-2 content=Task finished with result: Command exited with code 1\nerror: stage 2 crashed"}"#;
        let full_text = format!("{prefix_text}{terminal_line}\n");
        fs::write(&tr, &full_text).unwrap();

        let st_mid = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: prefix_text.len() as u64,
                line_no: prefix_lines.len() as u64,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_mid = build_structured_digest(
            &tr,
            &st_mid,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: prefix_text.len() as u64,
                batch_first_step: Some(5),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            d_mid.text.contains("`./run_pipeline.sh` [running]"),
            "progress excerpts mentioning subprocess exit 0 MUST keep parent task [running]:\n{}",
            d_mid.text
        );
        assert!(!d_mid.text.contains("`./run_pipeline.sh` [succeeded]"));

        // Now terminal failure arrives at step 5 -> transitions cleanly from Running -> Failed (exit 1)!
        let st_end = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: full_text.len() as u64,
                line_no: prefix_lines.len() as u64 + 1,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let d_end = build_structured_digest(
            &tr,
            &st_end,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full_text.len() as u64,
                batch_first_step: Some(6),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            d_end.text.contains("`./run_pipeline.sh` [failed (exit 1):"),
            "subsequent real terminal failure MUST record [failed (exit 1)] accurately:\n{}",
            d_end.text
        );
    }

    #[test]
    fn mf3_3_clipped_control_turn_with_trailing_open_user_and_zero_user_tail_seed_and_rewind_restore()
     {
        let tmp = TempDir::new().unwrap();
        let conv_dir = tmp.path().join("conv-mf3-3");
        let ob = Outbox::new(&conv_dir);
        ob.ensure_dirs().unwrap();
        let cfg = Config::default();

        // Scenario 1 (Bypass 1): Clipped `/advisor` control turn (>350 KiB) + trailing open
        // normal `USER_INPUT` (no planner yet!) + existing non-zero `human_turn_seq = 5`!
        let tr1 = tmp.path().join("tr1.jsonl");
        let mut lines1 = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#.to_string(),
        ];
        let pad_4k = "z".repeat(4000);
        let mut s1 = 1i64;
        for _ in 0..95 {
            lines1.push(format!(
                r#"{{"step_index":{s1},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"BYPASS1_CTRL_SECRET {pad_4k}","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"agy-advisor ctl status\""}}}}]}}"#
            ));
            lines1.push(format!(
                r#"{{"step_index":{},"source":"MODEL","type":"GENERIC","status":"DONE","content":"BYPASS1_CTRL_GENERIC"}}"#,
                s1 + 1
            ));
            s1 += 2;
        }
        let trailing_user_step = s1;
        lines1.push(format!(
            r#"{{"step_index":{trailing_user_step},"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nTrailing open real user prompt\n</USER_REQUEST>"}}"#
        ));
        let body1 = format!("{}\n", lines1.join("\n"));
        fs::write(&tr1, &body1).unwrap();

        let scanned1 = prescan_tail_seed(&tr1, false, "").unwrap().unwrap();
        assert!(scanned1.chosen_start > 0);
        let mut st1 = State {
            conv_id: "conv-mf3-3-b1".into(),
            transcript_path: tr1.to_string_lossy().into_owned(),
            human_turn_seq: 5, // existing conversation with non-zero human_turn_seq!
            ..State::default()
        };
        apply_prescanned_tail_seed(&mut st1, scanned1);
        assert_eq!(st1.review_cursor.current_turn_seq, 4);
        assert_eq!(
            st1.review_cursor.control_state(),
            ControlTurnState::Unknown,
            "cursor before trailing open USER_INPUT after clipped window MUST be Unknown"
        );
        // Digest at `review_cursor.byte_offset` (right before trailing open USER_INPUT) MUST NOT
        // trigger `single_turn_non_ctrl_proven` or leak clipped control-turn secrets!
        let d1 = build_structured_digest(
            &tr1,
            &st1,
            DigestTarget {
                target_turn_seq: 4,
                before_offset: st1.review_cursor.byte_offset,
                batch_first_step: Some(trailing_user_step),
                batch_contains_user_input: true,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            !d1.text.contains("BYPASS1_CTRL_SECRET")
                && !d1.text.contains("BYPASS1_CTRL_GENERIC")
                && !d1.text.contains("agy-advisor ctl status"),
            "MF3-3 bypass 1: trailing open USER_INPUT MUST NOT prove clipped control prefix:\n{}",
            d1.text
        );

        // Scenario 2 (Bypass 2): Huge clipped `/advisor` turn (>1.1 MiB) with ZERO `USER_INPUT`s
        // in any tail window -> persist + reload -> append more control steps -> sync_transcript,
        // live `read_batch`, AND rotation digest MUST leak ZERO control steps, until a fresh real
        // `USER_INPUT` arrives!
        let tr2 = tmp.path().join("tr2.jsonl");
        let mut lines2 = vec![
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor diag\n</USER_REQUEST>"}"#.to_string(),
        ];
        let pad_8k = "q".repeat(8000);
        let mut s2 = 1i64;
        for _ in 0..150 {
            lines2.push(format!(
                r#"{{"step_index":{s2},"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"BYPASS2_PRE_SEED {pad_8k}"}}"#
            ));
            s2 += 1;
        }
        let body2_pre = format!("{}\n", lines2.join("\n"));
        fs::write(&tr2, &body2_pre).unwrap();

        let scanned2 = prescan_tail_seed(&tr2, false, "").unwrap().unwrap();
        let mut st2 = State {
            conv_id: "conv-mf3-3-b2".into(),
            transcript_path: tr2.to_string_lossy().into_owned(),
            ..State::default()
        };
        apply_prescanned_tail_seed(&mut st2, scanned2);
        assert_eq!(st2.control_state(), ControlTurnState::Unknown);
        assert_eq!(st2.review_cursor.control_state(), ControlTurnState::Unknown);

        // Persist and reload from disk to verify `ctrl_verified = false` survives serde roundtrip!
        crate::state::persist_state(&conv_dir, &mut st2).unwrap();
        let mut st2 = crate::state::load_state(&conv_dir).unwrap().unwrap();
        assert_eq!(st2.control_state(), ControlTurnState::Unknown);
        assert_eq!(st2.review_cursor.control_state(), ControlTurnState::Unknown);

        // Append more `/advisor` control steps BEFORE any new USER_INPUT
        let appended_ctrl = format!(
            "{{\"step_index\":{s2},\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"BYPASS2_APPENDED_CTRL_SECRET\"}}\n\
             {{\"step_index\":{},\"source\":\"MODEL\",\"type\":\"GENERIC\",\"status\":\"DONE\",\"content\":\"BYPASS2_APPENDED_CTRL_BODY\"}}\n",
            s2 + 1
        );
        fs::write(&tr2, format!("{body2_pre}{appended_ctrl}")).unwrap();

        sync_transcript(&mut st2, &ob, &tr2).unwrap();
        assert_eq!(st2.control_state(), ControlTurnState::Unknown);
        assert!(!st2.step_meta.get(&s2).unwrap().ctrl_verified);

        let live_b = read_batch(&st2.review_cursor, &st2.dead_ranges, &tr2, &cfg).unwrap();
        assert_eq!(live_b.meaningful_steps, 0);
        assert!(
            !live_b
                .rendered_text
                .contains("BYPASS2_APPENDED_CTRL_SECRET")
        );
        assert!(!live_b.rendered_text.contains("BYPASS2_APPENDED_CTRL_BODY"));
        assert_eq!(
            live_b.next_cursor.control_state(),
            ControlTurnState::Unknown
        );

        let d2 = build_structured_digest(
            &tr2,
            &st2,
            DigestTarget {
                target_turn_seq: 0,
                before_offset: st2.meta.byte_offset,
                batch_first_step: Some(s2 + 2),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(!d2.text.contains("BYPASS2_PRE_SEED"));
        assert!(!d2.text.contains("BYPASS2_APPENDED_CTRL_SECRET"));
        assert!(!d2.text.contains("BYPASS2_APPENDED_CTRL_BODY"));

        // Now append a fresh real USER_INPUT + step -> live batch flips to VerifiedNonControl!
        let fresh_real = format!(
            "{{\"step_index\":{},\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"<USER_REQUEST>\\nFresh real task\\n</USER_REQUEST>\"}}\n\
             {{\"step_index\":{},\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"FRESH_REAL_REPLY\"}}\n",
            s2 + 2,
            s2 + 3
        );
        fs::write(&tr2, format!("{body2_pre}{appended_ctrl}{fresh_real}")).unwrap();
        let live_after = read_batch(&live_b.next_cursor, &st2.dead_ranges, &tr2, &cfg).unwrap();
        assert_eq!(
            live_after.next_cursor.control_state(),
            ControlTurnState::VerifiedNonControl
        );
        assert!(live_after.rendered_text.contains("FRESH_REAL_REPLY"));
        assert!(
            !live_after
                .rendered_text
                .contains("BYPASS2_APPENDED_CTRL_SECRET")
        );

        // Scenario 3: Rewind inside a `/advisor` control turn MUST restore `Control` (not reset to
        // `VerifiedNonControl`)!
        let tr3 = tmp.path().join("tr3.jsonl");
        let base3 = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nNormal task\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Normal reply"}"#,
            r#"{"step_index":2,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\n/advisor status\n</USER_REQUEST>"}"#,
            r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"CTRL_BEFORE_REWIND"}"#,
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"CTRL_STEP_4"}"#,
        ];
        fs::write(&tr3, format!("{}\n", base3.join("\n"))).unwrap();
        let mut st3 = State::default();
        sync_transcript(&mut st3, &ob, &tr3).unwrap();
        assert_eq!(st3.control_state(), ControlTurnState::Control);
        // Simulate review_cursor having advanced past step 2 into the control turn
        let b3 = read_batch(&st3.review_cursor, &st3.dead_ranges, &tr3, &cfg).unwrap();
        st3.review_cursor = b3.next_cursor;
        assert_eq!(st3.review_cursor.control_state(), ControlTurnState::Control);

        // Rewind to step 4 (still inside `/advisor status` started at step 2!)
        let rw_line = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"CTRL_REGENERATED_4"}"#;
        fs::write(&tr3, format!("{}\n{rw_line}\n", base3.join("\n"))).unwrap();
        sync_transcript(&mut st3, &ob, &tr3).unwrap();
        assert_eq!(
            st3.control_state(),
            ControlTurnState::Control,
            "rewind inside surviving /advisor control turn must stay in Control state"
        );
        assert_eq!(
            st3.review_cursor.control_state(),
            ControlTurnState::Control,
            "review_cursor after rewind inside surviving /advisor control turn must stay Control"
        );
        let b3_after = read_batch(&st3.review_cursor, &st3.dead_ranges, &tr3, &cfg).unwrap();
        assert!(!b3_after.rendered_text.contains("CTRL_REGENERATED_4"));
    }

    #[test]
    fn sf3_5_conflicting_parent_failed_child_exit_zero_and_live_pending_async_still_running() {
        use crate::prompt::{AuthoritativeMode, BatchBoundary, classify_batch_boundary};

        let tmp = TempDir::new().unwrap();
        let tr = tmp.path().join("transcript_sf3_5.jsonl");
        let cfg = Config::default();

        // Background task starts RUNNING, receives `"still running"` progress notification WITH
        // sender (and quoted exit 0!), then receives terminal failure whose body quotes a child
        // subprocess `Command exited with code 0` / `Exit code: 0`!
        let step0_to_3 = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nRun background build\n</USER_REQUEST>"}"#,
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"./build_all.sh\""}}]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-2"}"#,
            r#"{"step_index":3,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-2 content=Background command is still running after 30s\nCommand exited with code 0"}"#,
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Still waiting on background build..."}"#,
        ];
        let mid_text = format!("{}\n", step0_to_3.join("\n"));
        fs::write(&tr, &mid_text).unwrap();

        // Live async check: `"still running"` with sender MUST NOT close `pending_async`!
        let live_mid = read_batch(&ReviewCursor::default(), &[], &tr, &cfg).unwrap();
        assert!(
            live_mid.next_cursor.has_open_async(),
            "SF3-5: `still running` with sender MUST preserve task in pending_async"
        );
        assert_eq!(
            classify_batch_boundary(
                &live_mid,
                AuthoritativeMode::OfflineReplay,
                None,
                None,
                0,
                0
            ),
            BatchBoundary::PausedAwaitingAsync { active_count: 1 }
        );

        // Now append terminal failure whose body quotes a child subprocess exiting 0!
        let step5 = r#"{"step_index":5,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"[Message] sender=conv/task-2 content=Task finished with result: Command failed with exit code 1\nsubprocess output:\nCommand exited with code 0\nExit code: 0"}"#;
        let full_text = format!("{mid_text}{step5}\n");
        fs::write(&tr, &full_text).unwrap();

        // Live async check: terminal envelope closes `pending_async` cleanly!
        let live_end = read_batch(&live_mid.next_cursor, &[], &tr, &cfg).unwrap();
        assert!(!live_end.next_cursor.has_open_async());

        // Digest ledger check: parent failure (exit 1) MUST NOT be overridden by child `Exit code: 0`!
        let st_end = State {
            human_turn_seq: 1,
            user_turn_steps: vec![0],
            review_cursor: ReviewCursor {
                byte_offset: full_text.len() as u64,
                line_no: 6,
                ..ReviewCursor::default()
            },
            ..State::default()
        };
        let digest = build_structured_digest(
            &tr,
            &st_end,
            DigestTarget {
                target_turn_seq: 1,
                before_offset: full_text.len() as u64,
                batch_first_step: Some(6),
                batch_contains_user_input: false,
                is_historical_final: false,
            },
            &[],
            DIGEST_MAX_BYTES,
            &cfg,
        );
        assert!(
            digest.text.contains("`./build_all.sh` [failed (exit 1):"),
            "SF3-5: quoted child `Exit code: 0` in body MUST NOT override parent exit 1:\n{}",
            digest.text
        );
        assert!(!digest.text.contains("`./build_all.sh` [succeeded]"));
    }
}
