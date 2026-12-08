use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use globset::GlobSet;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::config::Config;
use crate::safety;
use crate::state::ToolRef;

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
    false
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
/// Uses raw byte `read_until(b'\n')` and resets its reader on partial lines or read errors so it
/// never remains stranded mid-line.
pub struct FullTranscriptReader {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    current_line: u64,
    missing_file: bool,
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
        }
    }

    fn reset(&mut self) {
        self.reader = None;
        self.current_line = 0;
    }

    /// Fetch 1-based line `target_line` from `transcript_full.jsonl` and verify `step_index`.
    /// Returns `None` immediately on lag, missing file, or step_index mismatch (never blocks).
    pub fn fetch_step(&mut self, target_line: u64, expected_step_index: i64) -> Option<RawStep> {
        if self.missing_file || target_line == 0 {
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

        let mut buf = Vec::new();
        while self.current_line < target_line {
            buf.clear();
            let read_res = self.reader.as_mut()?.read_until(b'\n', &mut buf);
            match read_res {
                Ok(0) => {
                    self.reset();
                    return None;
                }
                Ok(_) if !buf.ends_with(b"\n") => {
                    // Partial live line: reset reader so next call won't start mid-line
                    self.reset();
                    return None;
                }
                Ok(_) => {
                    self.current_line += 1;
                }
                Err(_) => {
                    self.reset();
                    return None;
                }
            }
        }
        let line_str = std::str::from_utf8(&buf).ok()?;
        let parsed: RawStep = serde_json::from_str(line_str).ok()?;
        if parsed.valid_step_index() == Some(expected_step_index) {
            Some(parsed)
        } else {
            None
        }
    }
}

fn strip_generic_timestamp_header(content: &str) -> &str {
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

pub struct RenderedStep {
    pub text: String,
    pub meaningful: bool,
    pub is_yield_response: bool,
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
    let Some(step_idx) = step.valid_step_index() else {
        return RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
        };
    };

    match step.step_type.as_str() {
        "USER_INPUT" => {
            let req = extract_user_request(&step.content);
            let scrubbed = safety::scrub(&req);
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 2048, 1024);
            RenderedStep {
                text: format!("[step {step_idx}] USER:\n{bounded}\n"),
                meaningful: true,
                is_yield_response: false,
            }
        }
        "PLANNER_RESPONSE" => {
            if matches!(step.status.as_str(), "CANCELED" | "INVALID") {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                };
            }

            let needs_full = !step.truncated_fields.is_empty()
                && step.tool_calls.iter().any(|tc| {
                    matches!(
                        tc.name.as_str(),
                        "edit_file"
                            | "write_file"
                            | "replace_file_content"
                            | "multi_replace_file_content"
                            | "write_to_file"
                    )
                });
            let full_step = if needs_full {
                full_reader.fetch_step(line_no, step_idx)
            } else {
                None
            };
            let effective_calls = full_step
                .as_ref()
                .filter(|fs| !fs.tool_calls.is_empty())
                .map(|fs| fs.tool_calls.as_slice())
                .unwrap_or(step.tool_calls.as_slice());

            // Record tool pairings (`s + 1 + i`), propagating sensitive-path status to GENERIC!
            for (i, tc) in effective_calls.iter().enumerate() {
                let is_sensitive = tool_targets_sensitive_path(tc, redact_globs);
                pairing.insert(
                    step_idx + 1 + i as i64,
                    ToolRef {
                        name: tc.name.clone(),
                        summary: summarize_tool_call(tc, is_sensitive),
                        is_sensitive,
                    },
                );
            }
            while pairing.len() > 256 {
                if let Some(&oldest) = pairing.keys().next() {
                    pairing.remove(&oldest);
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
                };
            }

            let mut out = format!("[step {step_idx}] AGENT:\n");
            if cfg.include_reasoning && !step.thinking.trim().is_empty() {
                let thinking = safety::scrub(step.thinking.trim());
                out.push_str(&format!(
                    "  <thinking>{}</thinking>\n",
                    safety::truncate_utf8(&thinking, 2048)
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
                };
            }
            if tool_ref.is_some_and(|t| t.is_sensitive) {
                return RenderedStep {
                    text: format!(
                        "[step {step_idx}] ← {tool_name} [{}]: [redacted: sensitive path]\n",
                        step.status
                    ),
                    meaningful: true,
                    is_yield_response: false,
                };
            }
            if step.status == "RUNNING" {
                return RenderedStep {
                    text: format!(
                        "[step {step_idx}] ← {tool_name} [backgrounded — final output arrives later as a task message]\n"
                    ),
                    meaningful: true,
                    is_yield_response: false,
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
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 1024, 512);
            let text = if bounded.is_empty() {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]\n")
            } else {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]:\n{bounded}\n")
            };
            RenderedStep {
                text,
                meaningful: true,
                is_yield_response: false,
            }
        }
        "SYSTEM_MESSAGE" => {
            if step.content.contains("<advisor-feedback") {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                };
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
                };
            }
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 1024, 512);
            RenderedStep {
                text: format!("[step {step_idx}] ← SYSTEM [task/message]:\n{bounded}\n"),
                meaningful: true,
                is_yield_response: false,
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
            }
        }
        "ERROR_MESSAGE" => {
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8(&scrubbed, 1024);
            RenderedStep {
                text: format!("[step {step_idx}] ERROR: {bounded}\n"),
                meaningful: true,
                is_yield_response: false,
            }
        }
        _ => RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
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
}
