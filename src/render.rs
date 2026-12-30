use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use globset::GlobSet;
use regex::Regex;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::config::Config;
use crate::safety;
use crate::state::{AsyncHandle, AsyncToolKind, ToolRef};

pub const PRIORITY_ARG_KEYS: &[&str] = &[
    "Path",
    "TargetFile",
    "AbsolutePath",
    "CommandLine",
    "toolSummary",
    "TypeName",
    "Role",
    "query",
    "Url",
];

pub const PATH_ARG_KEYS: &[&str] = &[
    "Path",
    "TargetFile",
    "AbsolutePath",
    "DirectoryPath",
    "SearchPath",
];

/// Tools folded/hidden from transcript rendering (docs/reviewer.md).
/// Intentionally excludes `ask_question`, `enter_plan_mode`, `exit_plan_mode` so user Q&A
/// answers remain visible to the reviewer!
pub const RENDER_META_TOOLS: &[&str] = &["update_focus", "update_steps"];

/// Tools excluded from `turn_substantive_tools` counting (docs/lifecycle.md).
pub const NON_SUBSTANTIVE_TOOLS: &[&str] = &[
    "update_focus",
    "update_steps",
    "ask_question",
    "enter_plan_mode",
    "exit_plan_mode",
];

pub const READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "find_by_name",
    "grep_search",
    "list_dir",
    "search_web",
    "read_url_content",
    "list_resources",
    "read_resource",
    "list_plugin_accounts",
    "search_marketplace",
    "update_focus",
    "update_steps",
    "ask_question",
    "enter_plan_mode",
    "exit_plan_mode",
];

pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawToolCall {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub args: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawStep {
    /// Required step index; `None` or `< 0` is treated as a parse error so malformed lines
    /// can NEVER default to `0` and trigger a catastrophic false rewind.
    pub step_index: Option<i64>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub source: String,
    #[serde(rename = "type", deserialize_with = "deserialize_null_default")]
    pub step_type: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub status: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub content: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub thinking: String,
    pub error: Option<Value>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub tool_calls: Vec<RawToolCall>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub truncated_fields: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub media: Vec<Value>,
}

impl RawStep {
    pub fn valid_step_index(&self) -> Option<i64> {
        self.step_index.filter(|&idx| idx >= 0)
    }

    pub fn error_text(&self) -> String {
        match &self.error {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        }
    }
}

pub const EXPLICIT_EDIT_TOOLS: &[&str] = &[
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "apply_patch",
];

pub fn is_explicit_edit_tool(name: &str) -> bool {
    EXPLICIT_EDIT_TOOLS.contains(&name)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowSignal {
    pub substantive_tool_count: u32,
    pub is_substantive: bool,
    pub is_non_read_only: bool,
    pub is_edit: bool,
    pub is_priority: bool,
}

/// Shared row signal classification predicate used identically by `sync_transcript`,
/// `seed_state_from_tail` (updating persisted `ReviewSignals`), and `read_batch` (building
/// page-local `PageFacts`). Explicitly excludes control turns, `SYSTEM_SDK`, and `<advisor-feedback>`.
pub fn classify_row_signal(step: &RawStep, in_control_turn: bool) -> RowSignal {
    if in_control_turn || step.valid_step_index().is_none() {
        return RowSignal::default();
    }
    match step.step_type.as_str() {
        "PLANNER_RESPONSE" => {
            if step.status != "DONE" || step.tool_calls.is_empty() {
                return RowSignal::default();
            }
            let substantive_tool_count = step
                .tool_calls
                .iter()
                .filter(|tc| !is_non_substantive_tool(&tc.name))
                .count() as u32;
            let is_non_read_only = step
                .tool_calls
                .iter()
                .any(|tc| !is_read_only_tool(&tc.name));
            let is_edit = step
                .tool_calls
                .iter()
                .any(|tc| is_explicit_edit_tool(&tc.name));
            RowSignal {
                substantive_tool_count,
                is_substantive: substantive_tool_count > 0,
                is_non_read_only,
                is_edit,
                is_priority: false,
            }
        }
        "ERROR_MESSAGE" => RowSignal {
            substantive_tool_count: 0,
            is_substantive: true,
            is_non_read_only: false,
            is_edit: false,
            is_priority: true,
        },
        "GENERIC" => {
            let is_priority = matches!(step.status.as_str(), "INVALID" | "ERROR")
                || !step.error_text().is_empty();
            let is_substantive = is_priority
                || step.status == "RUNNING"
                || (step.status != "CANCELED" && !matches!(step.content.trim(), "" | "OK"));
            RowSignal {
                substantive_tool_count: 0,
                is_substantive,
                is_non_read_only: false,
                is_edit: false,
                is_priority,
            }
        }
        "SYSTEM_MESSAGE" => {
            if step.source == "SYSTEM_SDK" || step.content.contains("<advisor-feedback") {
                return RowSignal::default();
            }
            let is_priority = step.content.contains("Task finished with result:")
                || (step.content.contains("[Message]") && step.content.contains("sender="));
            RowSignal {
                substantive_tool_count: 0,
                is_substantive: is_priority,
                is_non_read_only: false,
                is_edit: false,
                is_priority,
            }
        }
        "CHECKPOINT" => RowSignal {
            substantive_tool_count: 0,
            is_substantive: true,
            is_non_read_only: false,
            is_edit: false,
            is_priority: false,
        },
        _ => RowSignal::default(),
    }
}

pub fn is_render_meta_tool(name: &str) -> bool {
    RENDER_META_TOOLS.contains(&name)
}

pub fn is_non_substantive_tool(name: &str) -> bool {
    NON_SUBSTANTIVE_TOOLS.contains(&name)
}

pub fn is_read_only_tool(name: &str) -> bool {
    READ_ONLY_TOOLS.contains(&name)
}

/// Returns true if user text invokes `/advisor` control command.
pub fn is_control_command(text: &str) -> bool {
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix("/advisor") {
        rest.is_empty() || rest.chars().next().is_some_and(char::is_whitespace)
    } else {
        false
    }
}

fn strip_tag_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(open_tag) {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + open_tag.len()..];
        if let Some(end) = after_open.find(close_tag) {
            rest = &after_open[end + close_tag.len()..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn extract_at_mentions(text: &str) -> Vec<String> {
    let mut mentions = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("@[") {
        let after = &rest[start + 2..];
        if let Some(end) = after.find(']') {
            let item = after[..end].trim();
            if !item.is_empty() {
                mentions.push(format!("@[{item}]"));
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    mentions
}

/// Extract clean user request text from Antigravity `USER_INPUT.content`:
/// - Uses `rfind("</USER_REQUEST>")` so quoted `</USER_REQUEST>` inside the prompt isn't truncated.
/// - Strips `<ADDITIONAL_METADATA>...</ADDITIONAL_METADATA>` and `<USER_SETTINGS_CHANGE>...</USER_SETTINGS_CHANGE>`
///   spans cleanly even when they precede the prompt.
/// - Preserves any `@[...]` paths that appeared outside `<USER_REQUEST>`.
pub fn extract_user_request(content: &str) -> String {
    if let Some(start) = content.find("<USER_REQUEST>") {
        let after = &content[start + "<USER_REQUEST>".len()..];
        let (body, outside) = if let Some(end) = after.rfind("</USER_REQUEST>") {
            (&after[..end], &after[end + "</USER_REQUEST>".len()..])
        } else {
            (after, "")
        };
        let mut req = body.trim().to_string();
        let outside_stripped = strip_tag_block(
            &strip_tag_block(outside, "<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"),
            "<USER_SETTINGS_CHANGE>",
            "</USER_SETTINGS_CHANGE>",
        );
        let extra_mentions: Vec<String> = extract_at_mentions(&outside_stripped)
            .into_iter()
            .filter(|m| !req.contains(m))
            .collect();
        if !extra_mentions.is_empty() {
            if !req.is_empty() {
                req.push('\n');
            }
            req.push_str(&extra_mentions.join(" "));
        }
        return req;
    }

    let stripped = strip_tag_block(
        &strip_tag_block(content, "<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"),
        "<USER_SETTINGS_CHANGE>",
        "</USER_SETTINGS_CHANGE>",
    );
    stripped.trim().to_string()
}

/// Antigravity encodes every tool call argument value as a JSON string inside `args`
/// (e.g., `"Path": "\"/a/b\""`, `"Edits": "[...]"`). Decode one layer cleanly.
pub fn decode_arg_value(val: &Value) -> Value {
    match val {
        Value::String(s) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| val.clone()),
        other => other.clone(),
    }
}

pub fn decode_arg_string(args: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    let raw = args.get(key)?;
    match decode_arg_value(raw) {
        Value::String(s) => Some(s),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

pub fn tool_targets_sensitive_path(tc: &RawToolCall, redact_globs: &GlobSet) -> bool {
    for &key in PATH_ARG_KEYS {
        if let Some(p) = decode_arg_string(&tc.args, key)
            && safety::is_sensitive_path(&p, redact_globs)
        {
            return true;
        }
    }
    if tc.name == "apply_patch" {
        for p in extract_apply_patch_paths(tc) {
            if safety::is_sensitive_path(&p, redact_globs) {
                return true;
            }
        }
    }
    false
}

/// Extract target file paths from an `apply_patch` tool call (covering both Codex `*** ... File:`
/// patch headers and unified diff `---`/`+++` headers).
pub fn extract_apply_patch_paths(tc: &RawToolCall) -> Vec<String> {
    let mut patch_texts: Vec<String> = Vec::new();
    for key in [
        "patch", "Patch", "input", "Input", "content", "Content", "diff", "Diff",
    ] {
        if let Some(s) = decode_arg_string(&tc.args, key)
            && !s.trim().is_empty()
        {
            patch_texts.push(s);
        }
    }
    if patch_texts.is_empty() {
        for raw in tc.args.values() {
            if let Value::String(s) = decode_arg_value(raw)
                && (s.contains("*** Update File:")
                    || s.contains("*** Add File:")
                    || s.contains("*** Delete File:")
                    || s.contains("*** Move to:")
                    || s.contains("+++ "))
            {
                patch_texts.push(s);
            }
        }
    }

    let mut out = Vec::new();
    let mut push_unique = |raw_path: &str| {
        let cleaned = raw_path
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim_end_matches('\r');
        if !cleaned.is_empty() && cleaned != "/dev/null" && !out.iter().any(|x| x == cleaned) {
            out.push(cleaned.to_string());
        }
    };

    for text in &patch_texts {
        let mut found_star_header = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            for prefix in [
                "*** Update File:",
                "*** Add File:",
                "*** Delete File:",
                "*** Move to:",
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    push_unique(rest);
                    found_star_header = true;
                }
            }
        }
        if found_star_header {
            continue;
        }
        // Fallback: unified diff headers (`--- a/foo` + `+++ b/foo` or `+++ /dev/null`)
        let mut pending_minus: Option<String> = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("--- ") {
                let p = rest.split('\t').next().unwrap_or(rest).trim();
                let stripped = p.strip_prefix("a/").unwrap_or(p);
                pending_minus = (stripped != "/dev/null").then(|| stripped.to_string());
            } else if let Some(rest) = line.strip_prefix("+++ ") {
                let p = rest.split('\t').next().unwrap_or(rest).trim();
                if p == "/dev/null" {
                    if let Some(m) = pending_minus.take() {
                        push_unique(&m);
                    }
                } else {
                    let stripped = p.strip_prefix("b/").unwrap_or(p);
                    push_unique(stripped);
                    pending_minus = None;
                }
            }
        }
    }

    for key in [
        "Path",
        "TargetFile",
        "AbsolutePath",
        "file_path",
        "FilePath",
        "path",
    ] {
        if let Some(p) = decode_arg_string(&tc.args, key) {
            push_unique(&p);
        }
    }
    out
}

/// Extract scrubbed, redaction-aware edit target paths for any `EXPLICIT_EDIT_TOOLS` call
/// (including `apply_patch`), never exposing paths matching `redact_globs`.
pub fn extract_edit_targets(tc: &RawToolCall, redact_globs: &GlobSet) -> Vec<String> {
    if !is_explicit_edit_tool(&tc.name) {
        return Vec::new();
    }
    let format_target = |raw: &str| -> String {
        let trimmed = raw.trim();
        if safety::is_sensitive_path(trimmed, redact_globs) {
            "[redacted: sensitive path]".to_string()
        } else {
            let scrubbed = safety::scrub(trimmed);
            safety::truncate_utf8_strict(&scrubbed, 160, "...")
        }
    };

    if tc.name == "apply_patch" {
        let paths = extract_apply_patch_paths(tc);
        if paths.is_empty() {
            if tool_targets_sensitive_path(tc, redact_globs) {
                return vec!["[redacted: sensitive path]".to_string()];
            }
            return vec!["<apply_patch target unknown>".to_string()];
        }
        let mut out = Vec::new();
        for p in paths {
            let formatted = format_target(&p);
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
        return out;
    }

    let mut candidates = Vec::new();
    for key in [
        "Path",
        "TargetFile",
        "AbsolutePath",
        "file_path",
        "FilePath",
        "path",
    ] {
        if let Some(p) = decode_arg_string(&tc.args, key)
            && !p.trim().is_empty()
        {
            candidates.push(p);
        }
    }
    if tool_targets_sensitive_path(tc, redact_globs)
        || candidates
            .iter()
            .any(|p| safety::is_sensitive_path(p.trim(), redact_globs))
    {
        return vec!["[redacted: sensitive path]".to_string()];
    }
    if let Some(first) = candidates.into_iter().next() {
        vec![format_target(&first)]
    } else {
        vec!["<unknown>".to_string()]
    }
}

/// Extract a single-line scrubbed command summary for `run_command` tool calls.
pub fn extract_command_line(tc: &RawToolCall, redact_globs: &GlobSet) -> Option<String> {
    if tc.name != "run_command" {
        return None;
    }
    if tool_targets_sensitive_path(tc, redact_globs) {
        return Some("[redacted: sensitive path]".to_string());
    }
    let raw = decode_arg_string(&tc.args, "CommandLine")
        .or_else(|| decode_arg_string(&tc.args, "command"))
        .or_else(|| decode_arg_string(&tc.args, "cmd"))?;
    let scrubbed = safety::scrub(raw.trim());
    let collapsed: String = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(safety::truncate_utf8_strict(&collapsed, 100, "..."))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandBodyVerdict {
    ExplicitSuccess,
    Failed { exit_code: Option<i32> },
    Inconclusive,
}

fn line_exit_code_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?im)^\s*(?:command\s+failed\s+with\s+exit\s+(?:code|status)|(?:command\s+|process\s+)?exited\s+with\s+(?:exit\s+)?(?:code|status)|exit\s+(?:code|status)|return\s+code)\s*[:=]?\s*(-?\d+)\b",
        )
        .expect("valid line exit code regex")
    })
}

fn inline_task_exit_code_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:content=|task\s+finished\s+with\s+result:)[^\n]*?\b(?:command\s+failed\s+with\s+exit\s+(?:code|status)|(?:command\s+|process\s+)?exited\s+with\s+(?:exit\s+)?(?:code|status)|exit\s+(?:code|status)|return\s+code)\s*[:=]?\s*(-?\d+)\b",
        )
        .expect("valid inline task exit code regex")
    })
}

fn signal_or_timeout_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?im)(?:^\s*(?:command\s+|process\s+)?(?:killed|terminated)\s+by\s+signal\b|\bcommand\s+timed\s+out\b)",
        )
        .expect("valid signal/timeout regex")
    })
}

fn unambiguous_failure_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?im)(?:^test\s+result:\s*FAILED\b|^error:\s+could\s+not\s+compile\b|^error\[E\d{4}\]:|\btask\s+finished\s+with\s+result:[^\n]*\b(?:failed|error|panic|panicked|timed\s+out)\b)",
        )
        .expect("valid failure summary regex")
    })
}

/// Inspect a `DONE` command output or background task completion `SYSTEM_MESSAGE` body for
/// explicit exit codes, signal/timeout termination, or unambiguous test/build failure indicators.
pub fn detect_command_body_verdict(body: &str) -> CommandBodyVerdict {
    let mut last_explicit_code: Option<i32> = None;
    for caps in line_exit_code_regex().captures_iter(body) {
        if let Some(m) = caps.get(1)
            && let Ok(code) = m.as_str().parse::<i32>()
        {
            last_explicit_code = Some(code);
        }
    }
    if last_explicit_code.is_none() {
        for caps in inline_task_exit_code_regex().captures_iter(body) {
            if let Some(m) = caps.get(1)
                && let Ok(code) = m.as_str().parse::<i32>()
            {
                last_explicit_code = Some(code);
            }
        }
    }
    if let Some(code) = last_explicit_code {
        return if code == 0 {
            CommandBodyVerdict::ExplicitSuccess
        } else {
            CommandBodyVerdict::Failed {
                exit_code: Some(code),
            }
        };
    }
    if signal_or_timeout_regex().is_match(body) || unambiguous_failure_regex().is_match(body) {
        return CommandBodyVerdict::Failed { exit_code: None };
    }
    CommandBodyVerdict::Inconclusive
}

/// Scrub `raw` FIRST (`safety::scrub`), then extract a concise single-line failure snippet
/// strictly bounded to `<= max_bytes` so secrets spanning the truncation boundary can never leak.
pub fn extract_scrubbed_error_snippet(raw: &str, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 || raw.trim().is_empty() {
        return None;
    }
    let scrubbed = safety::scrub(raw);
    let cleaned_lines: Vec<&str> = scrubbed
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("Created At:")
                && !l.starts_with("Completed At:")
                && *l != "Command output:"
        })
        .collect();
    if cleaned_lines.is_empty() {
        return None;
    }
    let preferred: Vec<&str> = cleaned_lines
        .iter()
        .copied()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("error")
                || low.contains("failed")
                || low.starts_with("fail ")
                || low.starts_with("fail:")
                || low.contains("panic")
                || low.contains("exited with")
                || low.contains("exit code")
                || low.contains("exit status")
                || low.contains("timed out")
                || low.contains("signal")
                || low.contains("assertion")
        })
        .take(3)
        .collect();
    let chosen = if !preferred.is_empty() {
        preferred.join(" | ")
    } else {
        let start = cleaned_lines.len().saturating_sub(2);
        cleaned_lines[start..].join(" | ")
    };
    let collapsed: String = chosen.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(safety::truncate_utf8_strict(&collapsed, max_bytes, "..."))
}

pub fn summarize_tool_call(tc: &RawToolCall, is_sensitive: bool) -> String {
    if is_sensitive {
        return "[redacted: sensitive path]".to_string();
    }
    for key in [
        "Path",
        "TargetFile",
        "AbsolutePath",
        "CommandLine",
        "toolSummary",
        "query",
        "Url",
    ] {
        if let Some(s) = decode_arg_string(&tc.args, key) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let scrubbed = safety::scrub(trimmed);
                return safety::truncate_utf8(&scrubbed, 80).to_string();
            }
        }
    }
    String::new()
}

/// Streaming 1:1 line reader for sibling `transcript_full.jsonl` to avoid O(N^2) rescans.
/// Uses bounded `fill_buf`/`consume` reads so skipped lines never allocate and optional digest
/// caps (`max_total_read_bytes`, `max_expansions`, `max_line_bytes`) fall back gracefully to
/// compact steps when hit. Resets its reader on partial lines or read errors so it never remains
/// stranded mid-line.
pub struct FullTranscriptReader {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    current_line: u64,
    missing_file: bool,
    max_total_read_bytes: Option<u64>,
    total_read_bytes: u64,
    max_expansions: Option<usize>,
    expansions_used: usize,
    max_line_bytes: Option<usize>,
    budget_exhausted: bool,
}

enum BoundedLineRead {
    Complete(Vec<u8>),
    TooLong,
    EofOrPartial,
    BudgetExhausted,
    IoError,
}

impl FullTranscriptReader {
    pub fn for_compact_path(compact_path: &Path) -> Self {
        let full_path = compact_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("transcript_full.jsonl");
        Self {
            path: full_path,
            reader: None,
            current_line: 0,
            missing_file: false,
            max_total_read_bytes: None,
            total_read_bytes: 0,
            max_expansions: None,
            expansions_used: 0,
            max_line_bytes: None,
            budget_exhausted: false,
        }
    }

    pub fn for_compact_path_bounded(
        compact_path: &Path,
        max_total_read_bytes: u64,
        max_expansions: usize,
        max_line_bytes: usize,
    ) -> Self {
        let mut r = Self::for_compact_path(compact_path);
        r.max_total_read_bytes = Some(max_total_read_bytes);
        r.max_expansions = Some(max_expansions);
        r.max_line_bytes = Some(max_line_bytes);
        r
    }

    pub fn budget_exhausted(&self) -> bool {
        self.budget_exhausted
    }

    pub fn expansions_used(&self) -> usize {
        self.expansions_used
    }

    pub fn total_read_bytes(&self) -> u64 {
        self.total_read_bytes
    }

    fn reset(&mut self) {
        self.reader = None;
        self.current_line = 0;
    }

    fn read_one_line(&mut self, capture: bool) -> BoundedLineRead {
        let mut buf = Vec::new();
        let mut too_long = false;
        loop {
            let chunk = match self.reader.as_mut() {
                Some(r) => match r.fill_buf() {
                    Ok(c) => c,
                    Err(_) => return BoundedLineRead::IoError,
                },
                None => return BoundedLineRead::IoError,
            };
            if chunk.is_empty() {
                return BoundedLineRead::EofOrPartial;
            }
            let nl_pos = chunk.iter().position(|&b| b == b'\n');
            let take = nl_pos.map(|p| p + 1).unwrap_or(chunk.len());

            if let Some(max_total) = self.max_total_read_bytes
                && self.total_read_bytes.saturating_add(take as u64) > max_total
            {
                let consume_cap = max_total.saturating_sub(self.total_read_bytes) as usize;
                let step_consume = consume_cap.min(take);
                if let Some(r) = self.reader.as_mut() {
                    r.consume(step_consume);
                }
                self.total_read_bytes = self.total_read_bytes.saturating_add(step_consume as u64);
                self.budget_exhausted = true;
                return BoundedLineRead::BudgetExhausted;
            }

            if capture && !too_long {
                if let Some(max_line) = self.max_line_bytes
                    && buf.len().saturating_add(take) > max_line
                {
                    too_long = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&chunk[..take]);
                }
            }

            if let Some(r) = self.reader.as_mut() {
                r.consume(take);
            }
            self.total_read_bytes = self.total_read_bytes.saturating_add(take as u64);

            if nl_pos.is_some() {
                self.current_line += 1;
                return if too_long {
                    BoundedLineRead::TooLong
                } else {
                    BoundedLineRead::Complete(buf)
                };
            }
        }
    }

    /// Fetch 1-based line `target_line` from `transcript_full.jsonl` and verify `step_index`.
    /// Returns `None` immediately on lag, missing file, budget cap, or step_index mismatch (never blocks).
    pub fn fetch_step(&mut self, target_line: u64, expected_step_index: i64) -> Option<RawStep> {
        if self.missing_file || self.budget_exhausted || target_line == 0 {
            return None;
        }
        if let Some(max_exp) = self.max_expansions
            && self.expansions_used >= max_exp
        {
            self.budget_exhausted = true;
            return None;
        }
        if self.reader.is_none() || target_line <= self.current_line {
            let file = match File::open(&self.path) {
                Ok(f) => f,
                Err(_) => {
                    self.missing_file = true;
                    return None;
                }
            };
            self.reader = Some(BufReader::new(file));
            self.current_line = 0;
        }

        while self.current_line + 1 < target_line {
            match self.read_one_line(false) {
                BoundedLineRead::Complete(_) | BoundedLineRead::TooLong => {}
                BoundedLineRead::EofOrPartial
                | BoundedLineRead::BudgetExhausted
                | BoundedLineRead::IoError => {
                    self.reset();
                    return None;
                }
            }
        }

        let buf = match self.read_one_line(true) {
            BoundedLineRead::Complete(b) => b,
            BoundedLineRead::TooLong => return None,
            BoundedLineRead::EofOrPartial
            | BoundedLineRead::BudgetExhausted
            | BoundedLineRead::IoError => {
                self.reset();
                return None;
            }
        };
        self.expansions_used = self.expansions_used.saturating_add(1);
        let line_str = std::str::from_utf8(&buf).ok()?;
        let parsed: RawStep = serde_json::from_str(line_str).ok()?;
        if parsed.valid_step_index() == Some(expected_step_index) {
            Some(parsed)
        } else {
            None
        }
    }
}

pub(crate) fn strip_generic_timestamp_header(content: &str) -> &str {
    let mut cur = content;
    loop {
        let next = cur
            .strip_prefix("Created At:")
            .or_else(|| cur.strip_prefix("Completed At:"));
        if let Some(rest) = next
            && let Some(nl) = rest.find('\n')
        {
            cur = &rest[nl + 1..];
            continue;
        }
        break;
    }
    cur.trim_start_matches('\n')
}

fn render_edit_or_write_tool(tc: &RawToolCall, redact_globs: &GlobSet) -> Option<String> {
    let is_edit = matches!(
        tc.name.as_str(),
        "edit_file" | "replace_file_content" | "multi_replace_file_content"
    );
    let is_write = matches!(tc.name.as_str(), "write_file" | "write_to_file");
    if !is_edit && !is_write {
        return None;
    }

    let path = decode_arg_string(&tc.args, "Path")
        .or_else(|| decode_arg_string(&tc.args, "TargetFile"))
        .or_else(|| decode_arg_string(&tc.args, "AbsolutePath"))
        .unwrap_or_else(|| "<unknown>".to_string());

    if safety::is_sensitive_path(&path, redact_globs)
        || tool_targets_sensitive_path(tc, redact_globs)
    {
        return Some(format!("  → {} Path=[redacted: sensitive path]\n", tc.name));
    }

    let safe_path = safety::scrub(&path);
    let mut out = format!("  → {} Path={}\n", tc.name, safe_path);
    let mut body = String::new();

    if is_edit {
        if let Some(raw_edits) = tc
            .args
            .get("Edits")
            .or_else(|| tc.args.get("ReplacementChunks"))
        {
            let decoded = decode_arg_value(raw_edits);
            if let Some(arr) = decoded.as_array() {
                for (i, item) in arr.iter().enumerate() {
                    // Scrub BEFORE truncating so secrets/PEM blocks are never split mid-token!
                    let target = safety::scrub(
                        item.get("Target")
                            .or_else(|| item.get("TargetContent"))
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                    );
                    let repl = safety::scrub(
                        item.get("Replacement")
                            .or_else(|| item.get("ReplacementContent"))
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                    );
                    body.push_str(&format!(
                        "    [hunk {}]\n    --- target\n    {}\n    +++ replacement\n    {}\n",
                        i + 1,
                        safety::truncate_utf8(&target, 600).replace('\n', "\n    "),
                        safety::truncate_utf8(&repl, 600).replace('\n', "\n    "),
                    ));
                    if body.len() > 2600 {
                        break;
                    }
                }
            } else {
                let scrubbed = safety::scrub(&decoded.to_string());
                body.push_str(&format!(
                    "    edits={}\n",
                    safety::truncate_utf8(&scrubbed, 1024)
                ));
            }
        } else {
            let target = safety::scrub(
                &decode_arg_string(&tc.args, "Target")
                    .or_else(|| decode_arg_string(&tc.args, "TargetContent"))
                    .unwrap_or_default(),
            );
            let repl = safety::scrub(
                &decode_arg_string(&tc.args, "Replacement")
                    .or_else(|| decode_arg_string(&tc.args, "ReplacementContent"))
                    .unwrap_or_default(),
            );
            if !target.is_empty() || !repl.is_empty() {
                body.push_str(&format!(
                    "    --- target\n    {}\n    +++ replacement\n    {}\n",
                    safety::truncate_utf8(&target, 1000).replace('\n', "\n    "),
                    safety::truncate_utf8(&repl, 1000).replace('\n', "\n    "),
                ));
            }
        }
    } else if is_write {
        let content = safety::scrub(
            &decode_arg_string(&tc.args, "Content")
                .or_else(|| decode_arg_string(&tc.args, "CodeContent"))
                .unwrap_or_default(),
        );
        if !content.is_empty() {
            let truncated = safety::truncate_utf8_head_tail(&content, 1200, 800);
            body.push_str(&format!(
                "    +++ content\n    {}\n",
                truncated.replace('\n', "\n    ")
            ));
        }
    }

    if !body.is_empty() {
        let bounded = safety::truncate_utf8_head_tail(&body, 1500, 1000);
        out.push_str(&bounded);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    Some(out)
}

fn render_generic_tool_call(tc: &RawToolCall, redact_globs: &GlobSet) -> String {
    if let Some(rendered) = render_edit_or_write_tool(tc, redact_globs) {
        return rendered;
    }

    if tool_targets_sensitive_path(tc, redact_globs) {
        return format!("  → {} [redacted: sensitive path]\n", tc.name);
    }

    let mut parts = Vec::new();
    for &key in PRIORITY_ARG_KEYS {
        if let Some(raw) = tc.args.get(key) {
            let val = decode_arg_value(raw);
            let s = match val {
                Value::String(st) => st,
                other => other.to_string(),
            };
            let scrubbed = safety::scrub(&s);
            parts.push(format!("{key}={}", safety::truncate_utf8(&scrubbed, 400)));
        }
    }
    for (key, raw) in &tc.args {
        if PRIORITY_ARG_KEYS.contains(&key.as_str()) {
            continue;
        }
        let val = decode_arg_value(raw);
        let s = match val {
            Value::String(st) => st,
            other => other.to_string(),
        };
        let scrubbed = safety::scrub(&s);
        parts.push(format!("{key}={}", safety::truncate_utf8(&scrubbed, 400)));
    }
    if parts.is_empty() {
        format!("  → {}()\n", tc.name)
    } else {
        format!("  → {} ({})\n", tc.name, parts.join(", "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncStepEvent {
    Open { key: String, handle: AsyncHandle },
    CloseBySender(String),
    CloseSubagents(Vec<String>),
    CloseAllSubagents,
    CloseOldestTask,
}

pub struct RenderedStep {
    pub text: String,
    pub meaningful: bool,
    pub is_yield_response: bool,
    pub async_events: Vec<AsyncStepEvent>,
    pub pairing_evicted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderStepOptions {
    pub thinking_max_bytes: usize,
}

impl RenderStepOptions {
    pub const fn live() -> Self {
        Self {
            thinking_max_bytes: 2048,
        }
    }

    pub const fn digest() -> Self {
        Self {
            thinking_max_bytes: 512,
        }
    }
}

fn decode_arg_bool(args: &BTreeMap<String, Value>, key: &str) -> bool {
    let Some(raw) = args.get(key) else {
        return false;
    };
    match decode_arg_value(raw) {
        Value::Bool(b) => b,
        Value::String(s) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn decode_arg_string_vec(args: &BTreeMap<String, Value>, key: &str) -> Vec<String> {
    let Some(raw) = args.get(key) else {
        return Vec::new();
    };
    match decode_arg_value(raw) {
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Value::String(s) if !s.trim().is_empty() => vec![s],
        _ => Vec::new(),
    }
}

fn classify_async_tool(name: &str) -> Option<AsyncToolKind> {
    match name {
        "run_command" => Some(AsyncToolKind::RunCommand),
        "schedule" => Some(AsyncToolKind::Schedule),
        "invoke_subagent" => Some(AsyncToolKind::InvokeSubagent),
        "send_message" => Some(AsyncToolKind::SendMessage),
        "manage_task" => Some(AsyncToolKind::ManageTask),
        "manage_subagents" => Some(AsyncToolKind::ManageSubagents),
        _ => None,
    }
}

pub(crate) fn extract_bg_task_id(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    for needle in [
        "running as a background task with task id:",
        "background task with task id:",
        "task id:",
        "\"taskid\":",
        "\"task_id\":",
    ] {
        if let Some(pos) = lower.find(needle) {
            let rest = content[pos + needle.len()..]
                .trim_start()
                .trim_start_matches(['"', '\'']);
            let token: String = rest
                .chars()
                .take_while(|c| {
                    !c.is_whitespace()
                        && *c != '"'
                        && *c != '\''
                        && *c != ','
                        && *c != ')'
                        && *c != '}'
                })
                .collect();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }
    None
}

fn extract_subagent_conv_id(content: &str) -> Option<String> {
    let needle = "\"conversationId\"";
    let pos = content.find(needle)?;
    let rest = &content[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let after_quote = after.strip_prefix('"')?;
    let end = after_quote.find('"')?;
    let id = after_quote[..end].trim();
    (!id.is_empty()).then(|| id.to_string())
}

fn extract_sent_message_recipient(content: &str) -> Option<String> {
    let needle = "Message sent to \"";
    let pos = content.find(needle)?;
    let rest = &content[pos + needle.len()..];
    let end = rest.find('"')?;
    let id = rest[..end].trim();
    (!id.is_empty()).then(|| id.to_string())
}

pub(crate) fn extract_message_sender(content: &str) -> Option<String> {
    let msg_pos = content.find("[Message]")?;
    let rest = &content[msg_pos..];
    let sender_pos = rest.find("sender=")?;
    let after = &rest[sender_pos + "sender=".len()..];
    let token: String = after
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ',' && *c != ']')
        .collect();
    (!token.is_empty()).then_some(token)
}

fn step_result_succeeded(step: &RawStep) -> bool {
    !matches!(step.status.as_str(), "INVALID" | "ERROR" | "CANCELED")
        && step.error_text().is_empty()
}

fn extract_generic_async_events(
    step: &RawStep,
    step_idx: i64,
    tool_ref: Option<&ToolRef>,
) -> Vec<AsyncStepEvent> {
    if !step_result_succeeded(step) {
        return Vec::new();
    }
    let Some(tref) = tool_ref else {
        if step.status == "RUNNING"
            || step
                .content
                .contains("running as a background task with task id:")
        {
            let id =
                extract_bg_task_id(&step.content).unwrap_or_else(|| format!("step-{step_idx}"));
            return vec![AsyncStepEvent::Open {
                key: format!("task:{id}"),
                handle: AsyncHandle {
                    kind: AsyncToolKind::RunCommand,
                    opened_step: step_idx,
                    timer_condition: None,
                },
            }];
        }
        return Vec::new();
    };

    match tref.async_kind {
        Some(AsyncToolKind::RunCommand) => {
            if tref.is_daemon {
                return Vec::new();
            }
            if step.status == "RUNNING"
                || step
                    .content
                    .contains("running as a background task with task id:")
            {
                let id =
                    extract_bg_task_id(&step.content).unwrap_or_else(|| format!("step-{step_idx}"));
                return vec![AsyncStepEvent::Open {
                    key: format!("task:{id}"),
                    handle: AsyncHandle {
                        kind: AsyncToolKind::RunCommand,
                        opened_step: step_idx,
                        timer_condition: None,
                    },
                }];
            }
            Vec::new()
        }
        Some(AsyncToolKind::Schedule) => {
            if tref.is_daemon {
                return Vec::new();
            }
            let id =
                extract_bg_task_id(&step.content).unwrap_or_else(|| format!("step-{step_idx}"));
            vec![AsyncStepEvent::Open {
                key: format!("schedule:{id}"),
                handle: AsyncHandle {
                    kind: AsyncToolKind::Schedule,
                    opened_step: step_idx,
                    timer_condition: tref.async_target.clone(),
                },
            }]
        }
        Some(AsyncToolKind::InvokeSubagent) => {
            let id = extract_subagent_conv_id(&step.content)
                .unwrap_or_else(|| format!("step-{step_idx}"));
            vec![AsyncStepEvent::Open {
                key: format!("subagent:{id}"),
                handle: AsyncHandle {
                    kind: AsyncToolKind::InvokeSubagent,
                    opened_step: step_idx,
                    timer_condition: None,
                },
            }]
        }
        Some(AsyncToolKind::SendMessage) => {
            // Waking an existing idle subagent (e.g. `browser`) re-opens its async wait handle
            // until `[Message] sender=<recipient>` arrives or `manage_subagents(kill/kill_all)` runs.
            let recipient = tref
                .async_target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| extract_sent_message_recipient(&step.content));
            if let Some(id) = recipient {
                return vec![AsyncStepEvent::Open {
                    key: format!("subagent:{id}"),
                    handle: AsyncHandle {
                        kind: AsyncToolKind::InvokeSubagent,
                        opened_step: step_idx,
                        timer_condition: None,
                    },
                }];
            }
            Vec::new()
        }
        Some(AsyncToolKind::ManageTask) => {
            if tref.async_action.as_deref() == Some("kill")
                && let Some(ref tid) = tref.async_target
            {
                return vec![AsyncStepEvent::CloseBySender(tid.clone())];
            }
            Vec::new()
        }
        Some(AsyncToolKind::ManageSubagents) => match tref.async_action.as_deref() {
            Some("kill_all") => vec![AsyncStepEvent::CloseAllSubagents],
            Some("kill") if !tref.async_targets.is_empty() => {
                vec![AsyncStepEvent::CloseSubagents(tref.async_targets.clone())]
            }
            _ => Vec::new(),
        },
        None => Vec::new(),
    }
}

fn truncate_tool_output_head_tail(s: &str, head_bytes: usize, tail_bytes: usize) -> String {
    safety::truncate_utf8_head_tail_with_marker(s, head_bytes, tail_bytes, |elided| {
        format!(
            "... [elided {elided} bytes — omitted text is UNKNOWN; do not claim missing details were fabricated unless verified directly] ..."
        )
    })
}

/// Fetch the sibling full-transcript row once when a truncated `PLANNER_RESPONSE` contains an
/// explicit edit tool call (including `apply_patch`).
pub fn fetch_full_step_if_needed(
    step: &RawStep,
    line_no: u64,
    full_reader: &mut FullTranscriptReader,
) -> Option<RawStep> {
    let step_idx = step.valid_step_index()?;
    if step.step_type != "PLANNER_RESPONSE"
        || matches!(step.status.as_str(), "CANCELED" | "INVALID")
        || step.truncated_fields.is_empty()
    {
        return None;
    }
    if step
        .tool_calls
        .iter()
        .any(|tc| is_explicit_edit_tool(&tc.name))
    {
        full_reader.fetch_step(line_no, step_idx)
    } else {
        None
    }
}

/// Render a single transcript step according to docs/reviewer.md, updating `pairing` on `PLANNER_RESPONSE`.
pub fn render_step(
    step: &RawStep,
    line_no: u64,
    pairing: &mut BTreeMap<i64, ToolRef>,
    full_reader: &mut FullTranscriptReader,
    cfg: &Config,
    redact_globs: &GlobSet,
) -> RenderedStep {
    render_step_with_options(
        step,
        line_no,
        None,
        pairing,
        full_reader,
        cfg,
        redact_globs,
        RenderStepOptions::live(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_step_with_options(
    step: &RawStep,
    line_no: u64,
    pre_fetched_full: Option<&RawStep>,
    pairing: &mut BTreeMap<i64, ToolRef>,
    full_reader: &mut FullTranscriptReader,
    cfg: &Config,
    redact_globs: &GlobSet,
    opts: RenderStepOptions,
) -> RenderedStep {
    let Some(step_idx) = step.valid_step_index() else {
        return RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
            async_events: Vec::new(),
            pairing_evicted: false,
        };
    };

    match step.step_type.as_str() {
        "USER_INPUT" => {
            let req = extract_user_request(&step.content);
            let scrubbed = safety::scrub(&req);
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 2048, 1024);
            let mut text = format!("[step {step_idx}] USER:\n{bounded}\n");
            if !step.media.is_empty() {
                text.push_str(&format!(
                    "[user attached {} image/media item(s) visible to primary agent; invisible to text-only reviewer]\n",
                    step.media.len()
                ));
            }
            RenderedStep {
                text,
                meaningful: true,
                is_yield_response: false,
                async_events: Vec::new(),
                pairing_evicted: false,
            }
        }
        "PLANNER_RESPONSE" => {
            if matches!(step.status.as_str(), "CANCELED" | "INVALID") {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                    async_events: Vec::new(),
                    pairing_evicted: false,
                };
            }

            let owned_full = if pre_fetched_full.is_none() {
                fetch_full_step_if_needed(step, line_no, full_reader)
            } else {
                None
            };
            let full_step_ref = pre_fetched_full.or(owned_full.as_ref());
            let effective_calls = full_step_ref
                .filter(|fs| !fs.tool_calls.is_empty())
                .map(|fs| fs.tool_calls.as_slice())
                .unwrap_or(step.tool_calls.as_slice());

            // Record tool pairings (`s + 1 + i`), propagating sensitive-path and async metadata to GENERIC!
            for (i, tc) in effective_calls.iter().enumerate() {
                let is_sensitive = tool_targets_sensitive_path(tc, redact_globs);
                let async_kind = classify_async_tool(&tc.name);
                let is_daemon = matches!(
                    async_kind,
                    Some(AsyncToolKind::RunCommand | AsyncToolKind::Schedule)
                ) && decode_arg_bool(&tc.args, "IsDaemon");
                let async_action = matches!(
                    async_kind,
                    Some(AsyncToolKind::ManageTask | AsyncToolKind::ManageSubagents)
                )
                .then(|| decode_arg_string(&tc.args, "Action"))
                .flatten();
                let async_target = match async_kind {
                    Some(AsyncToolKind::Schedule) => decode_arg_string(&tc.args, "TimerCondition"),
                    Some(AsyncToolKind::ManageTask) => decode_arg_string(&tc.args, "TaskId"),
                    Some(AsyncToolKind::SendMessage) => decode_arg_string(&tc.args, "Recipient"),
                    _ => None,
                };
                let async_targets = if async_kind == Some(AsyncToolKind::ManageSubagents) {
                    decode_arg_string_vec(&tc.args, "ConversationIds")
                } else {
                    Vec::new()
                };
                pairing.insert(
                    step_idx + 1 + i as i64,
                    ToolRef {
                        name: tc.name.clone(),
                        summary: summarize_tool_call(tc, is_sensitive),
                        is_sensitive,
                        is_daemon,
                        async_kind,
                        async_action,
                        async_target,
                        async_targets,
                    },
                );
            }
            let mut pairing_evicted = false;
            while pairing.len() > 256 {
                if let Some(&oldest) = pairing.keys().next() {
                    pairing.remove(&oldest);
                    pairing_evicted = true;
                } else {
                    break;
                }
            }

            let all_render_meta = !effective_calls.is_empty()
                && effective_calls
                    .iter()
                    .all(|tc| is_render_meta_tool(&tc.name))
                && step.content.trim().is_empty();
            if all_render_meta {
                let names: Vec<&str> = effective_calls.iter().map(|t| t.name.as_str()).collect();
                return RenderedStep {
                    text: format!("[step {step_idx}] AGENT (meta: {})\n", names.join(", ")),
                    meaningful: false,
                    is_yield_response: false,
                    async_events: Vec::new(),
                    pairing_evicted,
                };
            }

            let mut out = format!("[step {step_idx}] AGENT:\n");
            if cfg.include_reasoning && !step.thinking.trim().is_empty() {
                let thinking = safety::scrub(step.thinking.trim());
                out.push_str(&format!(
                    "  <thinking>{}</thinking>\n",
                    safety::truncate_utf8(&thinking, opts.thinking_max_bytes)
                ));
            }
            if !step.content.trim().is_empty() {
                let content = safety::scrub(step.content.trim());
                out.push_str(&format!(
                    "  {}\n",
                    safety::truncate_utf8_head_tail(&content, 2048, 1024)
                ));
            }
            for tc in effective_calls {
                if is_render_meta_tool(&tc.name) {
                    out.push_str(&format!("  → {} (meta)\n", tc.name));
                } else {
                    out.push_str(&render_generic_tool_call(tc, redact_globs));
                }
            }

            let is_yield = step.status == "DONE" && step.tool_calls.is_empty();
            RenderedStep {
                text: out,
                meaningful: true,
                is_yield_response: is_yield,
                async_events: Vec::new(),
                pairing_evicted,
            }
        }
        "GENERIC" => {
            let tool_ref = pairing.get(&step_idx);
            let tool_name = tool_ref.map(|t| t.name.as_str()).unwrap_or("tool");
            if is_render_meta_tool(tool_name) {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                    async_events: Vec::new(),
                    pairing_evicted: false,
                };
            }
            // Extract async lifecycle events BEFORE any early returns (RUNNING / sensitive path).
            let async_events = extract_generic_async_events(step, step_idx, tool_ref);
            if tool_ref.is_some_and(|t| t.is_sensitive) {
                return RenderedStep {
                    text: format!(
                        "[step {step_idx}] ← {tool_name} [{}]: [redacted: sensitive path]\n",
                        step.status
                    ),
                    meaningful: true,
                    is_yield_response: false,
                    async_events,
                    pairing_evicted: false,
                };
            }
            if step.status == "RUNNING" {
                let daemon_note = if tool_ref.is_some_and(|t| t.is_daemon) {
                    "background daemon — stays running"
                } else {
                    "backgrounded — final output arrives later as a task message"
                };
                return RenderedStep {
                    text: format!("[step {step_idx}] ← {tool_name} [{daemon_note}]\n"),
                    meaningful: true,
                    is_yield_response: false,
                    async_events,
                    pairing_evicted: false,
                };
            }
            let raw_err = step.error_text();
            let status_tag = if !raw_err.is_empty() {
                let scrubbed_err = safety::scrub(&raw_err);
                format!(
                    "{}: {}",
                    step.status,
                    safety::truncate_utf8(&scrubbed_err, 200)
                )
            } else {
                step.status.clone()
            };
            let stripped = strip_generic_timestamp_header(&step.content);
            let scrubbed = safety::scrub(stripped.trim());
            let bounded = truncate_tool_output_head_tail(&scrubbed, 2048, 1024);
            let mut text = if bounded.is_empty() {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]\n")
            } else {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]:\n{bounded}\n")
            };
            if stripped.contains("Showing binary file of type image/") {
                text.push_str(
                    "[image file returned to primary agent; text-only reviewer cannot inspect pixels — do not guess visual content]\n",
                );
            } else if stripped.contains("Showing binary file of type ") {
                text.push_str("[binary file output not shown to text-only reviewer]\n");
            }
            if !step.media.is_empty() {
                text.push_str(&format!(
                    "[tool returned {} media item(s) invisible to text-only reviewer]\n",
                    step.media.len()
                ));
            }
            RenderedStep {
                text,
                meaningful: true,
                is_yield_response: false,
                async_events,
                pairing_evicted: false,
            }
        }
        "SYSTEM_MESSAGE" => {
            if step.content.contains("<advisor-feedback") {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                    async_events: Vec::new(),
                    pairing_evicted: false,
                };
            }
            let mut async_events = Vec::new();
            if let Some(sender) = extract_message_sender(&step.content) {
                async_events.push(AsyncStepEvent::CloseBySender(sender));
            } else if step.content.contains("Task finished with result:") {
                async_events.push(AsyncStepEvent::CloseOldestTask);
            }
            if step.source == "SYSTEM_SDK" {
                let first_line = step
                    .content
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("sdk message");
                return RenderedStep {
                    text: format!(
                        "[step {step_idx}] [system-sdk: {}]\n",
                        safety::truncate_utf8(&safety::scrub(first_line.trim()), 120)
                    ),
                    meaningful: false,
                    is_yield_response: false,
                    async_events,
                    pairing_evicted: false,
                };
            }
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = truncate_tool_output_head_tail(&scrubbed, 2048, 1024);
            RenderedStep {
                text: format!("[step {step_idx}] ← SYSTEM [task/message]:\n{bounded}\n"),
                meaningful: true,
                is_yield_response: false,
                async_events,
                pairing_evicted: false,
            }
        }
        "CHECKPOINT" => {
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8(&scrubbed, 3072);
            RenderedStep {
                text: format!(
                    "[step {step_idx}] [primary context compacted — verify earlier constraints were not dropped]\n{bounded}\n"
                ),
                meaningful: true,
                is_yield_response: false,
                async_events: Vec::new(),
                pairing_evicted: false,
            }
        }
        "ERROR_MESSAGE" => {
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8(&scrubbed, 1024);
            RenderedStep {
                text: format!("[step {step_idx}] ERROR: {bounded}\n"),
                meaningful: true,
                is_yield_response: false,
                async_events: Vec::new(),
                pairing_evicted: false,
            }
        }
        _ => RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
            async_events: Vec::new(),
            pairing_evicted: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn decodes_double_json_args_pairs_out_of_order_and_uses_full_transcript() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let full = tmp.path().join("transcript_full.jsonl");

        let compact_line = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"/repo/src/lib.rs\"","Edits":"\"<truncated>\""}},{"name":"list_dir"}],"truncated_fields":["tool_calls"]}"#;
        let full_line = r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"edit_file","args":{"Path":"\"/repo/src/lib.rs\"","Edits":"[{\"Target\":\"old_fn()\",\"Replacement\":\"new_fn()\"}]"}},{"name":"list_dir"}]}"#;
        fs::write(&compact, format!("{compact_line}\n")).unwrap();
        fs::write(&full, format!("{full_line}\n")).unwrap();

        let step: RawStep = serde_json::from_str(compact_line).unwrap();
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);

        let rendered = render_step(&step, 1, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(rendered.meaningful);
        assert!(!rendered.is_yield_response);
        assert!(rendered.text.contains("old_fn()"));
        assert!(rendered.text.contains("new_fn()"));
        assert_eq!(pairing.get(&5).unwrap().name, "edit_file");
        assert_eq!(pairing.get(&6).unwrap().name, "list_dir");

        let gen6: RawStep = serde_json::from_str(
            r#"{"step_index":6,"type":"GENERIC","status":"INVALID","error":"unknown tool"}"#,
        )
        .unwrap();
        let r6 = render_step(&gen6, 2, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r6.text.contains("← list_dir [INVALID: unknown tool]"));

        let gen5: RawStep = serde_json::from_str(
            r#"{"step_index":5,"type":"GENERIC","status":"RUNNING","content":"running..."}"#,
        )
        .unwrap();
        let r5 = render_step(&gen5, 3, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(
            r5.text
                .contains("backgrounded — final output arrives later")
        );
    }

    #[test]
    fn redacts_generic_output_for_read_file_on_env_and_keeps_ask_question_visible() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);

        // read_file on .env MUST redact its paired GENERIC output even if values don't match secret regexes
        let call_env: RawStep = serde_json::from_str(
            r#"{"step_index":10,"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_file","args":{"Path":"\"/repo/.env\""}},{"name":"ask_question","args":{"questions":"\"Use SQLite?\""}}]}"#,
        )
        .unwrap();
        let r_call = render_step(&call_env, 1, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r_call.text.contains("[redacted: sensitive path]"));
        assert!(r_call.text.contains("ask_question"));

        let env_out: RawStep = serde_json::from_str(
            r#"{"step_index":11,"type":"GENERIC","status":"DONE","content":"MY_CUSTOM_FLAG=plain_short_val\nPROD_HOST=internal.corp"}"#,
        )
        .unwrap();
        let r_env = render_step(&env_out, 2, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(!r_env.text.contains("MY_CUSTOM_FLAG"));
        assert!(!r_env.text.contains("PROD_HOST"));
        assert!(r_env.text.contains("[redacted: sensitive path]"));

        // ask_question answer in GENERIC must remain visible to reviewer!
        let qa_out: RawStep = serde_json::from_str(
            r#"{"step_index":12,"type":"GENERIC","status":"DONE","content":"User answered: Yes, use SQLite."}"#,
        )
        .unwrap();
        let r_qa = render_step(&qa_out, 3, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r_qa.meaningful);
        assert!(r_qa.text.contains("Yes, use SQLite."));
    }

    #[test]
    fn raw_step_accepts_null_fields_and_rejects_missing_step_index() {
        let with_nulls: RawStep = serde_json::from_str(
            r#"{"step_index":7,"source":null,"type":"GENERIC","status":"DONE","content":null,"thinking":null,"error":{"code":500},"tool_calls":null,"truncated_fields":null}"#,
        )
        .unwrap();
        assert_eq!(with_nulls.valid_step_index(), Some(7));
        assert!(with_nulls.error_text().contains("500"));

        let missing_idx: RawStep = serde_json::from_str(r#"{"type":"USER_INPUT"}"#).unwrap();
        assert_eq!(missing_idx.valid_step_index(), None);
    }

    #[test]
    fn extract_user_request_handles_quoted_closing_tag_and_leading_metadata() {
        let quoted = "<USER_REQUEST>\nFix tag </USER_REQUEST> handling\n</USER_REQUEST>\n<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>";
        assert_eq!(
            extract_user_request(quoted),
            "Fix tag </USER_REQUEST> handling"
        );

        let leading_meta =
            "<USER_SETTINGS_CHANGE>Model changed</USER_SETTINGS_CHANGE>\nFix the crash";
        assert_eq!(extract_user_request(leading_meta), "Fix the crash");
    }

    #[test]
    fn renders_system_async_result_and_drops_advisor_feedback() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);

        let sys_task: RawStep = serde_json::from_str(
            r#"{"step_index":10,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"Task finished with result: 3 tests failed"}"#,
        )
        .unwrap();
        let out = render_step(&sys_task, 1, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(out.meaningful);
        assert!(out.text.contains("3 tests failed"));

        let self_injected: RawStep = serde_json::from_str(
            r#"{"step_index":11,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"<advisor-feedback source=\"agy-advisor\">hello</advisor-feedback>"}"#,
        )
        .unwrap();
        let out2 = render_step(
            &self_injected,
            2,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
        );
        assert!(!out2.meaningful);
        assert!(out2.text.is_empty());
    }

    #[test]
    fn renders_media_null_safe_binary_image_elision_and_async_events() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);

        // Explicit `"media": null` MUST deserialize cleanly without dropping USER_INPUT!
        let user_null_media: RawStep = serde_json::from_str(
            r#"{"step_index":0,"type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nHello\n</USER_REQUEST>","media":null}"#,
        )
        .unwrap();
        let r0 = render_step(
            &user_null_media,
            1,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
        );
        assert!(r0.meaningful);
        assert!(r0.text.contains("Hello"));
        assert!(!r0.text.contains("attached"));

        // Non-empty media annotates count without leaking raw blobs
        let user_media: RawStep = serde_json::from_str(
            r#"{"step_index":1,"type":"USER_INPUT","status":"DONE","content":"<USER_REQUEST>\nCheck screenshot\n</USER_REQUEST>","media":[{"mimeType":"image/png","data":"HUGE_BLOB"}]}"#,
        )
        .unwrap();
        let r1 = render_step(&user_media, 2, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r1.text.contains("user attached 1 image/media"));
        assert!(!r1.text.contains("HUGE_BLOB"));

        // Daemon run_command vs non-daemon background task + schedule + invoke_subagent
        let planner: RawStep = serde_json::from_str(
            r#"{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[
                {"name":"run_command","args":{"CommandLine":"\"npm run dev\"","IsDaemon":"true"}},
                {"name":"run_command","args":{"CommandLine":"\"cargo test\""}},
                {"name":"schedule","args":{"DurationSeconds":"60","TimerCondition":"\"conv/task-4\""}},
                {"name":"invoke_subagent","args":{"TypeName":"\"research\""}},
                {"name":"read_file","args":{"Path":"\"a.png\""}}
            ]}"#,
        )
        .unwrap();
        let _ = render_step(&planner, 3, &mut pairing, &mut full_reader, &cfg, &globs);

        // step 3 = daemon RUNNING -> NO async handle opened
        let g3: RawStep = serde_json::from_str(
            r#"{"step_index":3,"type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-3"}"#,
        )
        .unwrap();
        let r3 = render_step(&g3, 4, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r3.async_events.is_empty());
        assert!(r3.text.contains("background daemon"));

        // step 4 = normal RUNNING -> opens task:conv/task-4
        let g4: RawStep = serde_json::from_str(
            r#"{"step_index":4,"type":"GENERIC","status":"RUNNING","content":"Tool is running as a background task with task id: conv/task-4"}"#,
        )
        .unwrap();
        let r4 = render_step(&g4, 5, &mut pairing, &mut full_reader, &cfg, &globs);
        assert_eq!(r4.async_events.len(), 1);
        assert!(matches!(
            &r4.async_events[0],
            AsyncStepEvent::Open { key, .. } if key == "task:conv/task-4"
        ));

        // step 5 = schedule DONE -> opens schedule handle with timer_condition
        let g5: RawStep = serde_json::from_str(
            r#"{"step_index":5,"type":"GENERIC","status":"DONE","content":"Tool is running as a background task with task id: conv/task-5"}"#,
        )
        .unwrap();
        let r5 = render_step(&g5, 6, &mut pairing, &mut full_reader, &cfg, &globs);
        assert_eq!(r5.async_events.len(), 1);

        // step 6 = invoke_subagent DONE -> opens subagent:sub-abc
        let g6: RawStep = serde_json::from_str(
            r#"{"step_index":6,"type":"GENERIC","status":"DONE","content":"Created: {\"conversationId\": \"sub-abc\"}"}"#,
        )
        .unwrap();
        let r6 = render_step(&g6, 7, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(matches!(
            &r6.async_events[0],
            AsyncStepEvent::Open { key, .. } if key == "subagent:sub-abc"
        ));

        // step 7 = read_file on image -> annotates pixel-invisibility
        let g7: RawStep = serde_json::from_str(
            r#"{"step_index":7,"type":"GENERIC","status":"DONE","content":"Showing binary file of type image/png"}"#,
        )
        .unwrap();
        let r7 = render_step(&g7, 8, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r7.text.contains("text-only reviewer cannot inspect pixels"));

        // Long output uses explicit UNKNOWN elision warning
        let long_body = "x".repeat(5000);
        let g8 = RawStep {
            step_index: Some(8),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content: long_body,
            ..Default::default()
        };
        let r8 = render_step(&g8, 9, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(r8.text.contains("[elided "));
        assert!(r8.text.contains("omitted text is UNKNOWN"));
    }

    #[test]
    fn bounded_full_transcript_reader_enforces_byte_expansion_and_line_caps() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let full = tmp.path().join("transcript_full.jsonl");

        let l1 = r#"{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"step1"}"#;
        let l2 = format!(
            r#"{{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","content":"{}"}}"#,
            "x".repeat(400)
        );
        let l3 = r#"{"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","content":"step3"}"#;
        let l4 = r#"{"step_index":4,"type":"PLANNER_RESPONSE","status":"DONE","content":"step4"}"#;
        fs::write(&full, format!("{l1}\n{l2}\n{l3}\n{l4}\n")).unwrap();

        // 1. max_line_bytes skips oversized target line 2 cleanly while keeping line 3 aligned!
        let mut r_line = FullTranscriptReader::for_compact_path_bounded(&compact, 10_000, 10, 150);
        assert!(r_line.fetch_step(2, 2).is_none());
        assert!(!r_line.budget_exhausted());
        let s3 = r_line
            .fetch_step(3, 3)
            .expect("reader must remain aligned on line 3 after skipping oversized line 2");
        assert_eq!(s3.content, "step3");
        assert_eq!(r_line.expansions_used(), 1);

        // 2. max_expansions = 1 stops cleanly on second expansion request
        let mut r_exp = FullTranscriptReader::for_compact_path_bounded(&compact, 10_000, 1, 1024);
        assert!(r_exp.fetch_step(1, 1).is_some());
        assert_eq!(r_exp.expansions_used(), 1);
        assert!(r_exp.fetch_step(3, 3).is_none());
        assert!(r_exp.budget_exhausted());

        // 3. max_total_read_bytes stops cleanly when cumulative read cap is hit
        let mut r_bytes = FullTranscriptReader::for_compact_path_bounded(&compact, 200, 10, 1024);
        assert!(r_bytes.fetch_step(1, 1).is_some());
        assert!(r_bytes.fetch_step(3, 3).is_none());
        assert!(r_bytes.budget_exhausted());
        assert!(r_bytes.total_read_bytes() <= 200);
    }

    #[test]
    fn apply_patch_extraction_command_verdicts_scrub_before_truncation_and_digest_thinking_cap() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();

        // apply_patch extracts multiple targets and redacts sensitive paths
        let patch_tc = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "patch".into(),
                Value::String(
                    "*** Begin Patch\n*** Update File: src/parser.rs\n@@\n*** Add File: src/new_mod.rs\n*** Update File: .env.production\n*** End Patch"
                        .into(),
                ),
            )]),
        };
        assert!(tool_targets_sensitive_path(&patch_tc, &globs));
        let targets = extract_edit_targets(&patch_tc, &globs);
        assert_eq!(
            targets,
            vec![
                "src/parser.rs",
                "src/new_mod.rs",
                "[redacted: sensitive path]"
            ]
        );

        // Unified diff fallback for apply_patch
        let udiff_tc = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "diff".into(),
                Value::String(
                    "--- a/src/old.rs\n+++ /dev/null\n--- a/src/keep.rs\n+++ b/src/keep.rs\n"
                        .into(),
                ),
            )]),
        };
        assert_eq!(
            extract_edit_targets(&udiff_tc, &globs),
            vec!["src/old.rs", "src/keep.rs"]
        );

        // Command body verdicts: exit 0, non-zero exit, signal/timeout, unambiguous test failure
        assert_eq!(
            detect_command_body_verdict("Command exited with code 0\nAll ok"),
            CommandBodyVerdict::ExplicitSuccess
        );
        assert_eq!(
            detect_command_body_verdict("Command exited with code 101\ntest failed"),
            CommandBodyVerdict::Failed {
                exit_code: Some(101)
            }
        );
        assert_eq!(
            detect_command_body_verdict(
                "[Message] sender=conv/task-2 content=Task finished with result: 3 tests failed"
            ),
            CommandBodyVerdict::Failed { exit_code: None }
        );
        assert_eq!(
            detect_command_body_verdict("error[E0308]: mismatched types"),
            CommandBodyVerdict::Failed { exit_code: None }
        );
        // Explicit exit 0 overrides noisy stdout containing words like "error"
        assert_eq!(
            detect_command_body_verdict(
                "error[E0308]: matched in rg output\nCommand exited with code 0"
            ),
            CommandBodyVerdict::ExplicitSuccess
        );

        // Scrub BEFORE truncation: secret spanning truncation boundary MUST be redacted completely!
        let prefix = "error: connection failed for ".to_string() + &"a".repeat(85);
        let secret_body =
            format!("{prefix} OPENAI_API_KEY=sk-proj-supersecretvalue1234567890abcdef trailing");
        let snip = extract_scrubbed_error_snippet(&secret_body, 120).unwrap();
        assert!(snip.len() <= 120);
        assert!(!snip.contains("sk-proj-"));
        assert!(!snip.contains("supersecretvalue"));

        // Digest mode caps <thinking> at 512 B while live mode allows 2048 B
        let long_thinking = "T".repeat(1500);
        let planner = RawStep {
            step_index: Some(1),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            thinking: long_thinking,
            content: "ok".into(),
            ..Default::default()
        };
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let live_r = render_step(&planner, 1, &mut pairing, &mut full_reader, &cfg, &globs);
        let digest_r = render_step_with_options(
            &planner,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderStepOptions::digest(),
        );
        assert!(live_r.text.contains(&"T".repeat(1500)));
        assert!(digest_r.text.contains(&"T".repeat(512)));
        assert!(!digest_r.text.contains(&"T".repeat(513)));
    }
}
