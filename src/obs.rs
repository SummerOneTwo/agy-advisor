use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::ReviewMetrology;
use crate::config::{Severity, ensure_private_dir, open_private_append, open_private_rw};
use crate::outbox::Outbox;
use crate::safety;
use crate::state::{now_ms, sanitize_conv_id};

const GLOBAL_ERR_MAX_BYTES: u64 = 1024 * 1024;
const HOOK_LOG_MAX_BYTES: u64 = 1024 * 1024;
const REVIEWER_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const ADVISOR_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalErrorEvent {
    pub ts_ms: u64,
    pub pid: u32,
    pub subcommand: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conv_id: Option<String>,
    pub error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdin_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookEvent {
    pub ts_ms: u64,
    pub pid: u32,
    pub hook: String,
    pub inv: u64,
    pub turn: u64,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub elapsed_ms: u64,
    pub action: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub detail: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewerEvent {
    pub ts_ms: u64,
    pub pid: u32,
    pub event: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub detail: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NoteDisposition {
    QueuedPending {
        note_id: String,
    },
    QueuedCardsLate {
        note_id: String,
    },
    ReplacedUndelivered {
        replaced_id: String,
        new_note_id: String,
    },
    DroppedEmptyOrPlatitude,
    DroppedDuplicate {
        prev_severity: Severity,
    },
    DroppedBudgetOverflow,
    QuarantinedOutputOnly {
        rule: String,
    },
    DiscardedStaleGeneration {
        expected_gen: u64,
        current_gen: u64,
    },
    DiscardedDeadBranchOverlap {
        expected_epoch: u64,
        current_epoch: u64,
    },
    DiscardedAsyncPause,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditedNote {
    pub severity: Severity,
    pub note_preview: String,
    pub disposition: NoteDisposition,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisorAudit {
    pub ts_ms: u64,
    pub pid: u32,
    pub run_id: String,
    pub backend: String,
    pub model: String,
    pub effort: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort_clamped_from: Option<String>,
    pub turn: u64,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub step_first: i64,
    pub step_last: i64,
    pub is_final: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<String>,
    pub outcome: String,
    pub elapsed_ms: u64,
    pub readonly_tools: u32,
    pub input_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub retracted_ids: Vec<String>,
    #[serde(default)]
    pub raw_notes: Vec<AuditedNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_recovered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_bytes: Option<usize>,
    #[serde(flatten, default)]
    pub metrology: ReviewMetrology,
}

fn append_jsonl_rotating(path: &Path, max_bytes: u64, line_bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = ensure_private_dir(parent);
    }

    // Only attempt rotation under a non-blocking exclusive lock when size exceeds threshold;
    // re-check length under lock so concurrent writers never perform double-rename clobbering.
    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= max_bytes
    {
        let rot_lock_path = PathBuf::from(format!("{}.rotlock", path.display()));
        if let Ok(lock_file) = open_private_rw(&rot_lock_path)
            && lock_file.try_lock().is_ok()
        {
            if let Ok(m2) = fs::metadata(path)
                && m2.len() >= max_bytes
            {
                let rotated = PathBuf::from(format!("{}.1", path.display()));
                let _ = fs::rename(path, &rotated);
            }
            let _ = lock_file.unlock();
        }
    }

    if let Ok(mut f) = open_private_append(path) {
        let _ = f.write_all(line_bytes);
    }
}

pub fn log_global_error(
    data_dir: &Path,
    subcommand: &str,
    phase: &str,
    conv_id: Option<&str>,
    error: &str,
    stdin_keys: Vec<String>,
) {
    let event = GlobalErrorEvent {
        ts_ms: now_ms(),
        pid: std::process::id(),
        subcommand: subcommand.to_string(),
        phase: phase.to_string(),
        conv_id: conv_id.map(str::to_string),
        error: safety::scrub(error),
        stdin_keys,
    };
    if let Ok(mut bytes) = serde_json::to_vec(&event) {
        bytes.push(b'\n');
        append_jsonl_rotating(
            &data_dir.join("global-error.jsonl"),
            GLOBAL_ERR_MAX_BYTES,
            &bytes,
        );
    }
}

pub fn log_hook(conv_dir: &Path, event: &HookEvent) {
    if let Ok(mut bytes) = serde_json::to_vec(event) {
        bytes.push(b'\n');
        append_jsonl_rotating(&conv_dir.join("hook.jsonl"), HOOK_LOG_MAX_BYTES, &bytes);
    }
}

pub fn log_reviewer(conv_dir: &Path, event_name: &str, reason: &str, detail: Value) {
    let event = ReviewerEvent {
        ts_ms: now_ms(),
        pid: std::process::id(),
        event: event_name.to_string(),
        reason: reason.to_string(),
        detail,
    };
    if let Ok(mut bytes) = serde_json::to_vec(&event) {
        bytes.push(b'\n');
        append_jsonl_rotating(
            &conv_dir.join("reviewer.jsonl"),
            REVIEWER_LOG_MAX_BYTES,
            &bytes,
        );
    }
}

pub fn append_advisor_audit(conv_dir: &Path, audit: &AdvisorAudit) {
    if let Ok(mut bytes) = serde_json::to_vec(audit) {
        bytes.push(b'\n');
        append_jsonl_rotating(
            &conv_dir.join("advisor.jsonl"),
            ADVISOR_LOG_MAX_BYTES,
            &bytes,
        );
    }
}

/// Rename all files belonging to a run prefix `{seq:06}-{pid}.*` into `{seq:06}-{pid}.err.*`
/// so they are protected by the independent fault ring buffer.
pub fn mark_run_as_fault(run_dir: &Path, run_prefix: &str) {
    let Ok(entries) = fs::read_dir(run_dir) else {
        return;
    };
    let dot_prefix = format!("{run_prefix}.");
    let err_prefix = format!("{run_prefix}.err.");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(&dot_prefix) && !name_str.starts_with(&err_prefix) {
            let suffix = &name_str[dot_prefix.len()..];
            let dst = run_dir.join(format!("{err_prefix}{suffix}"));
            let _ = fs::rename(entry.path(), dst);
        }
    }
}

/// Maintain dual independent ring buffers in `run/`:
/// - keep latest `keep_normal` normal runs (`{seq:06}-{pid}.*`)
/// - keep latest `keep_failed` fault runs (`{seq:06}-{pid}.err.*`)
///
/// Also caps `outbox/delivered/` to `keep_delivered` items.
pub fn prune_runs_and_delivered(
    conv_dir: &Path,
    keep_normal: usize,
    keep_failed: usize,
    keep_delivered: usize,
) {
    let run_dir = conv_dir.join("run");
    if let Ok(entries) = fs::read_dir(&run_dir) {
        let mut normal_groups: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();
        let mut fault_groups: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();

        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some((prefix, rest)) = name.split_once('.') else {
                continue;
            };
            let seq = prefix
                .split_once('-')
                .and_then(|(s, _)| s.parse::<u64>().ok())
                .unwrap_or(0);
            let key = (seq, prefix.to_string());
            if rest.starts_with("err.") {
                fault_groups.entry(key).or_default().push(path);
            } else {
                normal_groups.entry(key).or_default().push(path);
            }
        }

        if normal_groups.len() > keep_normal {
            let excess = normal_groups.len() - keep_normal;
            for (_, paths) in normal_groups.into_iter().take(excess) {
                for p in paths {
                    let _ = fs::remove_file(p);
                }
            }
        }

        if fault_groups.len() > keep_failed {
            let excess = fault_groups.len() - keep_failed;
            for (_, paths) in fault_groups.into_iter().take(excess) {
                for p in paths {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }

    Outbox::new(conv_dir).prune_delivered(keep_delivered);
}

#[derive(Debug)]
struct TimelineItem {
    ts_ms: u64,
    order: usize,
    rendered: String,
}

fn format_ts_hms(ts_ms: u64) -> String {
    let total_secs = ts_ms / 1000;
    let ms = ts_ms % 1000;
    let secs_in_day = total_secs % 86_400;
    let h = secs_in_day / 3600;
    let m = (secs_in_day % 3600) / 60;
    let s = secs_in_day % 60;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

fn read_jsonl_lines(path: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    let rotated = PathBuf::from(format!("{}.1", path.display()));
    if let Ok(text) = fs::read_to_string(rotated) {
        lines.extend(text.lines().map(str::to_string));
    }
    if let Ok(text) = fs::read_to_string(path) {
        lines.extend(text.lines().map(str::to_string));
    }
    lines
}

/// Minimum number of consecutive successful runs with zero tool calls before `ctl status` warns
/// that the reviewer is likely unable to verify anything (e.g. schema-constrained gateway models).
pub const ZERO_TOOL_WARN_MIN_RUNS: usize = 8;

/// Tool usage over the most recent successful backend runs of a conversation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecentToolUsage {
    /// Successful runs inspected (at most `window`).
    pub runs: usize,
    /// Total read-only tool calls across those runs.
    pub tool_calls: u64,
    /// Length of the trailing streak of successful runs with zero tool calls.
    pub zero_tool_streak: usize,
}

pub fn recent_tool_usage(conv_dir: &Path, window: usize) -> RecentToolUsage {
    let tools: Vec<u32> = read_jsonl_lines(&conv_dir.join("advisor.jsonl"))
        .iter()
        .filter_map(|l| serde_json::from_str::<AdvisorAudit>(l).ok())
        .filter(|a| a.outcome == "succeeded")
        .map(|a| a.readonly_tools)
        .collect();
    let recent = &tools[tools.len().saturating_sub(window)..];
    RecentToolUsage {
        runs: recent.len(),
        tool_calls: recent.iter().map(|&t| u64::from(t)).sum(),
        zero_tool_streak: tools.iter().rev().take_while(|&&t| t == 0).count(),
    }
}

pub fn render_timeline(conv_dir: &Path, global_err_path: &Path, limit: usize) -> String {
    let mut items: Vec<TimelineItem> = Vec::new();
    let mut seq = 0usize;

    for line in read_jsonl_lines(&conv_dir.join("hook.jsonl")) {
        if let Ok(ev) = serde_json::from_str::<HookEvent>(&line) {
            let detail_str = if ev.detail.is_null() {
                String::new()
            } else {
                format!(" {}", ev.detail)
            };
            let rendered = format!(
                "{} [{:<10} inv#{}] action={} reason={} ({}ms){}",
                format_ts_hms(ev.ts_ms),
                ev.hook,
                ev.inv,
                ev.action,
                ev.reason,
                ev.elapsed_ms,
                detail_str
            );
            items.push(TimelineItem {
                ts_ms: ev.ts_ms,
                order: seq,
                rendered,
            });
            seq += 1;
        }
    }

    for line in read_jsonl_lines(&conv_dir.join("reviewer.jsonl")) {
        if let Ok(ev) = serde_json::from_str::<ReviewerEvent>(&line) {
            let detail_str = if ev.detail.is_null() {
                String::new()
            } else {
                format!(" {}", ev.detail)
            };
            let rendered = format!(
                "{} [Reviewer  ] event={} reason={}{}",
                format_ts_hms(ev.ts_ms),
                ev.event,
                ev.reason,
                detail_str
            );
            items.push(TimelineItem {
                ts_ms: ev.ts_ms,
                order: seq,
                rendered,
            });
            seq += 1;
        }
    }

    for line in read_jsonl_lines(&conv_dir.join("advisor.jsonl")) {
        if let Ok(a) = serde_json::from_str::<AdvisorAudit>(&line) {
            let mut buf = format!(
                "{} [Audit     ] run#{} {} in {:.1}s (model={}, effort={}, steps={}..{}, tools={}, tok={}in/{}out, raw_notes={})",
                format_ts_hms(a.ts_ms),
                a.run_id,
                a.outcome,
                a.elapsed_ms as f64 / 1000.0,
                a.model,
                a.effort,
                a.step_first,
                a.step_last,
                a.readonly_tools,
                a.input_tokens,
                a.output_tokens,
                a.raw_notes.len(),
            );
            if let Some(err) = &a.error {
                buf.push_str(&format!("\n                   └─ error: {err}"));
            }
            if !a.retracted_ids.is_empty() {
                buf.push_str(&format!(
                    "\n                   ├─ retracted: {:?}",
                    a.retracted_ids
                ));
            }
            for (idx, n) in a.raw_notes.iter().enumerate() {
                let branch = if idx + 1 == a.raw_notes.len() {
                    "└─"
                } else {
                    "├─"
                };
                buf.push_str(&format!(
                    "\n                   {branch} note[{idx}] {} -> {:?}: {}",
                    n.severity.as_str(),
                    n.disposition,
                    safety::truncate_utf8(&n.note_preview, 100)
                ));
            }
            items.push(TimelineItem {
                ts_ms: a.ts_ms,
                order: seq,
                rendered: buf,
            });
            seq += 1;
        }
    }

    let conv_name = conv_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    for line in read_jsonl_lines(global_err_path) {
        if let Ok(ev) = serde_json::from_str::<GlobalErrorEvent>(&line)
            && (ev.conv_id.is_none()
                || ev
                    .conv_id
                    .as_deref()
                    .is_some_and(|c| c == conv_name || sanitize_conv_id(c) == conv_name))
        {
            let rendered = format!(
                "{} [GlobalErr ] subcmd={} phase={} error={}",
                format_ts_hms(ev.ts_ms),
                ev.subcommand,
                ev.phase,
                ev.error
            );
            items.push(TimelineItem {
                ts_ms: ev.ts_ms,
                order: seq,
                rendered,
            });
            seq += 1;
        }
    }

    items.sort_by_key(|i| (i.ts_ms, i.order));
    if items.is_empty() {
        return "(no log entries yet for this conversation)".to_string();
    }
    let start = items.len().saturating_sub(limit);
    items[start..]
        .iter()
        .map(|i| i.rendered.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn render_run_detail(conv_dir: &Path, selector: &str) -> Result<String, String> {
    let run_dir = conv_dir.join("run");
    let entries = fs::read_dir(&run_dir)
        .map_err(|_| format!("no run directory found at {}", run_dir.display()))?;

    let mut groups: BTreeMap<(u64, bool, String), Vec<PathBuf>> = BTreeMap::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some((prefix, rest)) = name.split_once('.') else {
            continue;
        };
        let seq = prefix
            .split_once('-')
            .and_then(|(s, _)| s.parse::<u64>().ok())
            .unwrap_or(0);
        let is_err = rest.starts_with("err.");
        groups
            .entry((seq, is_err, prefix.to_string()))
            .or_default()
            .push(entry.path());
    }

    if groups.is_empty() {
        return Err("no backend runs recorded yet".to_string());
    }

    let chosen = match selector {
        "last" => groups.keys().next_back().cloned(),
        "last-err" => groups.keys().rev().find(|(_, is_err, _)| *is_err).cloned(),
        other => {
            let target_seq = other.trim_start_matches('#').parse::<u64>().ok();
            groups
                .keys()
                .rev()
                .find(|(seq, _, prefix)| target_seq == Some(*seq) || prefix.starts_with(other))
                .cloned()
        }
    }
    .ok_or_else(|| format!("no run matching selector '{selector}'"))?;

    let (seq, is_err, prefix) = chosen;
    let files = groups
        .get(&(seq, is_err, prefix.clone()))
        .cloned()
        .unwrap_or_default();
    let mut out = format!(
        "=== Run #{seq:06} ({prefix}) [{}] ===\n",
        if is_err { "FAULT" } else { "OK" }
    );
    for ext in ["last.json", "stderr.log", "stdout.jsonl", "prompt.md"] {
        if let Some(p) = files.iter().find(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.ends_with(ext))
        }) {
            let raw_bytes = fs::read(p).unwrap_or_default();
            let content = String::from_utf8_lossy(&raw_bytes);
            let scrubbed = safety::scrub(&content);
            let excerpt = safety::truncate_utf8_head_tail(&scrubbed, 2048, 1024);
            out.push_str(&format!(
                "\n--- {} ({} bytes) ---\n{}\n",
                p.display(),
                raw_bytes.len(),
                excerpt
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn advisor_audit_deserializes_legacy_json_and_roundtrips_shadow_metrology() {
        use crate::backend::UsageMode;

        // Legacy AdvisorAudit line without any P0-A shadow telemetry fields must still parse cleanly
        let legacy = r#"{"ts_ms":1000,"pid":42,"run_id":"000001-42","backend":"codex","model":"acme/model-x","effort":"high","turn":1,"gen":0,"step_first":0,"step_last":5,"is_final":true,"outcome":"succeeded","elapsed_ms":500,"readonly_tools":2,"input_tokens":12000,"cached_tokens":8000,"output_tokens":200}"#;
        let parsed: AdvisorAudit = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.metrology, ReviewMetrology::default());
        assert_eq!(parsed.digest_bytes, None);
        assert_eq!(parsed.goal_recovered, None);
        assert_eq!(parsed.masked_count, None);
        assert_eq!(parsed.live_bytes, None);

        // Serializing an audit with default metrology must NOT emit null telemetry keys
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("api_turns_est"));
        assert!(!reserialized.contains("usage_mode"));
        assert!(!reserialized.contains("idle_ms"));
        assert!(!reserialized.contains("digest_bytes"));
        assert!(!reserialized.contains("goal_recovered"));
        assert!(!reserialized.contains("masked_count"));
        assert!(!reserialized.contains("live_bytes"));

        // Populated shadow telemetry serializes as flat top-level JSON fields and round-trips
        let mut with_meta = parsed;
        with_meta.digest_bytes = Some(4321);
        with_meta.goal_recovered = Some(true);
        with_meta.masked_count = Some(3);
        with_meta.live_bytes = Some(8192);
        with_meta.metrology = ReviewMetrology {
            api_turns_est: Some(3),
            tool_waves: Some(2),
            reasoning_items: Some(1),
            unmatched_events: Some(0),
            usage_mode: Some(UsageMode::CumulativeDelta),
            usage_gap: Some(false),
            usage_anomaly: None,
            est_context_tokens: Some(23_318),
            effective_token_limit: Some(96_000),
            session_reviews: Some(4),
            idle_ms: Some(12_500),
            rotation_reason: Some("token_budget".into()),
        };
        let encoded = serde_json::to_string(&with_meta).unwrap();
        let val: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(val["api_turns_est"], 3);
        assert_eq!(val["tool_waves"], 2);
        assert_eq!(val["reasoning_items"], 1);
        assert_eq!(val["unmatched_events"], 0);
        assert_eq!(val["usage_mode"], "cumulative_delta");
        assert_eq!(val["usage_gap"], false);
        assert!(val.get("usage_anomaly").is_none());
        assert_eq!(val["est_context_tokens"], 23_318);
        assert_eq!(val["effective_token_limit"], 96_000);
        assert_eq!(val["session_reviews"], 4);
        assert_eq!(val["idle_ms"], 12_500);
        assert_eq!(val["rotation_reason"], "token_budget");

        let decoded: AdvisorAudit = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.metrology, with_meta.metrology);
        assert_eq!(decoded.digest_bytes, Some(4321));
        assert_eq!(decoded.goal_recovered, Some(true));
        assert_eq!(decoded.masked_count, Some(3));
        assert_eq!(decoded.live_bytes, Some(8192));
    }

    #[test]
    fn recent_tool_usage_counts_window_and_trailing_zero_tool_streak() {
        let tmp = TempDir::new().unwrap();
        assert_eq!(
            recent_tool_usage(tmp.path(), 20),
            RecentToolUsage::default()
        );

        let line = |i: u64, outcome: &str, tools: u32| {
            format!(
                r#"{{"ts_ms":{i},"pid":1,"run_id":"{i:06}-1","backend":"codex","model":"m","effort":"high","turn":1,"gen":0,"step_first":0,"step_last":1,"is_final":false,"outcome":"{outcome}","elapsed_ms":10,"readonly_tools":{tools},"input_tokens":1,"cached_tokens":0,"output_tokens":1}}"#
            )
        };
        let mut lines = vec![line(1, "succeeded", 3), line(2, "succeeded", 2)];
        for i in 3..13 {
            lines.push(line(i, "succeeded", 0));
        }
        // Failed runs are ignored and do not break the zero-tool streak.
        lines.push(line(13, "failed", 0));
        lines.push("not json".into());
        fs::write(tmp.path().join("advisor.jsonl"), lines.join("\n")).unwrap();

        let u = recent_tool_usage(tmp.path(), 20);
        assert_eq!(u.runs, 12);
        assert_eq!(u.tool_calls, 5);
        assert_eq!(u.zero_tool_streak, 10);
        assert!(u.zero_tool_streak >= ZERO_TOOL_WARN_MIN_RUNS);

        let narrow = recent_tool_usage(tmp.path(), 4);
        assert_eq!(narrow.runs, 4);
        assert_eq!(narrow.tool_calls, 0);
        assert_eq!(narrow.zero_tool_streak, 10);
    }

    #[test]
    fn dual_ring_buffer_preserves_fault_runs_across_25_normal_runs() {
        let tmp = TempDir::new().unwrap();
        let run_dir = tmp.path().join("run");
        fs::create_dir_all(&run_dir).unwrap();

        for seq in 1..=5u64 {
            let prefix = format!("{seq:06}-1000");
            fs::write(run_dir.join(format!("{prefix}.stderr.log")), "err").unwrap();
            fs::write(run_dir.join(format!("{prefix}.prompt.md")), "prompt").unwrap();
            mark_run_as_fault(&run_dir, &prefix);
        }

        for seq in 6..=30u64 {
            let prefix = format!("{seq:06}-2000");
            fs::write(run_dir.join(format!("{prefix}.stdout.jsonl")), "{}").unwrap();
            fs::write(run_dir.join(format!("{prefix}.last.json")), "{}").unwrap();
        }

        prune_runs_and_delivered(tmp.path(), 20, 10, 200);

        let names: Vec<String> = fs::read_dir(&run_dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();

        let fault_count = names.iter().filter(|n| n.contains(".err.")).count();
        assert_eq!(fault_count, 10);

        let normal_count = names.iter().filter(|n| !n.contains(".err.")).count();
        assert_eq!(normal_count, 40);
        assert!(names.iter().any(|n| n.starts_with("000011-")));
        assert!(!names.iter().any(|n| n.starts_with("000006-")));
    }

    #[test]
    fn timeline_matches_exact_sanitized_conv_id_without_substring_leak() {
        let tmp = TempDir::new().unwrap();
        let raw_id = "conv-alpha-1234567890-extra-long-conversation-identifier-beyond-48-chars";
        let conv = tmp.path().join(sanitize_conv_id(raw_id));
        fs::create_dir_all(&conv).unwrap();

        log_global_error(
            tmp.path(),
            "review",
            "panic",
            Some(raw_id),
            "our boom",
            vec![],
        );
        log_global_error(
            tmp.path(),
            "review",
            "panic",
            Some("1"),
            "unrelated boom",
            vec![],
        );
        log_hook(
            &conv,
            &HookEvent {
                ts_ms: 1000,
                pid: 1,
                hook: "Stop".into(),
                inv: 2,
                turn: 1,
                generation: 0,
                elapsed_ms: 12,
                action: "allow".into(),
                reason: "pure_chat_zero_wait".into(),
                detail: Value::Null,
            },
        );
        let timeline = render_timeline(&conv, &tmp.path().join("global-error.jsonl"), 20);
        assert!(timeline.contains("pure_chat_zero_wait"));
        assert!(timeline.contains("our boom"));
        assert!(!timeline.contains("unrelated boom"));
    }
}
