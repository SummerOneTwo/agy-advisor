use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use globset::GlobSet;
use serde::Deserialize;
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

pub const META_TOOLS: &[&str] = &[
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawToolCall {
    pub name: String,
    pub args: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawStep {
    pub step_index: i64,
    pub source: String,
    #[serde(rename = "type")]
    pub step_type: String,
    pub status: String,
    pub content: String,
    pub thinking: String,
    pub error: String,
    pub tool_calls: Vec<RawToolCall>,
    pub truncated_fields: Vec<String>,
}

pub fn is_meta_tool(name: &str) -> bool {
    META_TOOLS.contains(&name)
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

/// Extract clean user request text from Antigravity `USER_INPUT.content`:
/// strips `<ADDITIONAL_METADATA>` and `<USER_SETTINGS_CHANGE>`, keeping `<USER_REQUEST>` body.
pub fn extract_user_request(content: &str) -> String {
    if let Some(start) = content.find("<USER_REQUEST>") {
        let after = &content[start + "<USER_REQUEST>".len()..];
        if let Some(end) = after.find("</USER_REQUEST>") {
            return after[..end].trim().to_string();
        }
        return after.trim().to_string();
    }
    let mut cleaned = content;
    if let Some(idx) = cleaned.find("<ADDITIONAL_METADATA>") {
        cleaned = &cleaned[..idx];
    }
    if let Some(idx) = cleaned.find("<USER_SETTINGS_CHANGE>") {
        cleaned = &cleaned[..idx];
    }
    cleaned.trim().to_string()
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

pub fn summarize_tool_call(tc: &RawToolCall) -> String {
    for key in ["Path", "TargetFile", "AbsolutePath", "CommandLine", "toolSummary", "query", "Url"] {
        if let Some(s) = decode_arg_string(&tc.args, key) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return safety::truncate_utf8(trimmed, 80).to_string();
            }
        }
    }
    String::new()
}

/// Streaming 1:1 line reader for sibling `transcript_full.jsonl` to avoid O(N^2) rescans.
pub struct FullTranscriptReader {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    current_line: u64,
    failed: bool,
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
            failed: false,
        }
    }

    /// Fetch 1-based line `target_line` from `transcript_full.jsonl` and verify `step_index`.
    /// Returns `None` immediately on lag, missing file, or step_index mismatch (never blocks).
    pub fn fetch_step(&mut self, target_line: u64, expected_step_index: i64) -> Option<RawStep> {
        if self.failed || target_line == 0 {
            return None;
        }
        if self.reader.is_none() || target_line <= self.current_line {
            let file = match File::open(&self.path) {
                Ok(f) => f,
                Err(_) => {
                    self.failed = true;
                    return None;
                }
            };
            self.reader = Some(BufReader::new(file));
            self.current_line = 0;
        }

        let reader = self.reader.as_mut()?;
        let mut buf = String::new();
        while self.current_line < target_line {
            buf.clear();
            let n = reader.read_line(&mut buf).ok()?;
            if n == 0 || !buf.ends_with('\n') {
                return None;
            }
            self.current_line += 1;
        }
        let parsed: RawStep = serde_json::from_str(&buf).ok()?;
        if parsed.step_index == expected_step_index {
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
        .unwrap_or_else(|| "<unknown>".to_string());

    if safety::is_sensitive_path(&path, redact_globs) {
        return Some(format!(
            "  → {} Path=[redacted: sensitive path]\n",
            tc.name
        ));
    }

    let mut out = format!("  → {} Path={}\n", tc.name, path);
    let mut body = String::new();

    if is_edit {
        // Handle `Edits` / `ReplacementChunks` array or single `Target` + `Replacement`
        if let Some(raw_edits) = tc.args.get("Edits").or_else(|| tc.args.get("ReplacementChunks")) {
            let decoded = decode_arg_value(raw_edits);
            if let Some(arr) = decoded.as_array() {
                for (i, item) in arr.iter().enumerate() {
                    let target = item
                        .get("Target")
                        .or_else(|| item.get("TargetContent"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let repl = item
                        .get("Replacement")
                        .or_else(|| item.get("ReplacementContent"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    body.push_str(&format!(
                        "    [hunk {}]\n    --- target\n    {}\n    +++ replacement\n    {}\n",
                        i + 1,
                        safety::truncate_utf8(target, 600).replace('\n', "\n    "),
                        safety::truncate_utf8(repl, 600).replace('\n', "\n    "),
                    ));
                    if body.len() > 2600 {
                        break;
                    }
                }
            } else {
                body.push_str(&format!(
                    "    edits={}\n",
                    safety::truncate_utf8(&decoded.to_string(), 1024)
                ));
            }
        } else {
            let target = decode_arg_string(&tc.args, "Target")
                .or_else(|| decode_arg_string(&tc.args, "TargetContent"))
                .unwrap_or_default();
            let repl = decode_arg_string(&tc.args, "Replacement")
                .or_else(|| decode_arg_string(&tc.args, "ReplacementContent"))
                .unwrap_or_default();
            if !target.is_empty() || !repl.is_empty() {
                body.push_str(&format!(
                    "    --- target\n    {}\n    +++ replacement\n    {}\n",
                    safety::truncate_utf8(&target, 1000).replace('\n', "\n    "),
                    safety::truncate_utf8(&repl, 1000).replace('\n', "\n    "),
                ));
            }
        }
    } else if is_write {
        let content = decode_arg_string(&tc.args, "Content")
            .or_else(|| decode_arg_string(&tc.args, "CodeContent"))
            .unwrap_or_default();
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
        out.push_str(&safety::scrub(&bounded));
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

    // Check if tool targets a sensitive path
    for key in ["Path", "TargetFile", "AbsolutePath"] {
        if let Some(p) = decode_arg_string(&tc.args, key)
            && safety::is_sensitive_path(&p, redact_globs)
        {
            return format!("  → {} {}=[redacted: sensitive path]\n", tc.name, key);
        }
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

/// Render a single transcript step according to DESIGN.md §6.3, updating `pairing` on `PLANNER_RESPONSE`.
pub fn render_step(
    step: &RawStep,
    line_no: u64,
    pairing: &mut BTreeMap<i64, ToolRef>,
    full_reader: &mut FullTranscriptReader,
    cfg: &Config,
    redact_globs: &GlobSet,
) -> RenderedStep {
    match step.step_type.as_str() {
        "USER_INPUT" => {
            let req = extract_user_request(&step.content);
            let scrubbed = safety::scrub(&req);
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 2048, 1024);
            RenderedStep {
                text: format!("[step {}] USER:\n{}\n", step.step_index, bounded),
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

            // Record tool pairings (`s + 1 + i`) for all tool calls on this step
            for (i, tc) in step.tool_calls.iter().enumerate() {
                pairing.insert(
                    step.step_index + 1 + i as i64,
                    ToolRef {
                        name: tc.name.clone(),
                        summary: summarize_tool_call(tc),
                    },
                );
            }
            // Keep pairing map bounded
            while pairing.len() > 256 {
                if let Some(&oldest) = pairing.keys().next() {
                    pairing.remove(&oldest);
                } else {
                    break;
                }
            }

            let all_meta = !step.tool_calls.is_empty()
                && step.tool_calls.iter().all(|tc| is_meta_tool(&tc.name))
                && step.content.trim().is_empty();
            if all_meta {
                let names: Vec<&str> = step.tool_calls.iter().map(|t| t.name.as_str()).collect();
                return RenderedStep {
                    text: format!(
                        "[step {}] AGENT (meta: {})\n",
                        step.step_index,
                        names.join(", ")
                    ),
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
                full_reader.fetch_step(line_no, step.step_index)
            } else {
                None
            };
            let effective_calls = full_step
                .as_ref()
                .filter(|fs| !fs.tool_calls.is_empty())
                .map(|fs| fs.tool_calls.as_slice())
                .unwrap_or(step.tool_calls.as_slice());

            let mut out = format!("[step {}] AGENT:\n", step.step_index);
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
                if is_meta_tool(&tc.name) {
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
            let tool_ref = pairing.get(&step.step_index);
            let tool_name = tool_ref
                .map(|t| t.name.as_str())
                .unwrap_or("tool");
            if is_meta_tool(tool_name) {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                };
            }
            if step.status == "RUNNING" {
                return RenderedStep {
                    text: format!(
                        "[step {}] ← {} [backgrounded — final output arrives later as a task message]\n",
                        step.step_index, tool_name
                    ),
                    meaningful: true,
                    is_yield_response: false,
                };
            }
            let status_tag = if !step.error.is_empty() {
                format!("{}: {}", step.status, safety::truncate_utf8(&step.error, 200))
            } else {
                step.status.clone()
            };
            let stripped = strip_generic_timestamp_header(&step.content);
            let scrubbed = safety::scrub(stripped.trim());
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 1024, 512);
            let text = if bounded.is_empty() {
                format!("[step {}] ← {} [{}]\n", step.step_index, tool_name, status_tag)
            } else {
                format!(
                    "[step {}] ← {} [{}]:\n{}\n",
                    step.step_index, tool_name, status_tag, bounded
                )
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
                        "[step {}] [system-sdk: {}]\n",
                        step.step_index,
                        safety::truncate_utf8(&safety::scrub(first_line.trim()), 120)
                    ),
                    meaningful: false,
                    is_yield_response: false,
                };
            }
            // source == "SYSTEM" carries async run_command outputs and subagent replies -> render in full spec!
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8_head_tail(&scrubbed, 1024, 512);
            RenderedStep {
                text: format!("[step {}] ← SYSTEM [task/message]:\n{}\n", step.step_index, bounded),
                meaningful: true,
                is_yield_response: false,
            }
        }
        "CHECKPOINT" => {
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8(&scrubbed, 3072);
            RenderedStep {
                text: format!(
                    "[step {}] [primary context compacted — verify earlier constraints were not dropped]\n{}\n",
                    step.step_index, bounded
                ),
                meaningful: true,
                is_yield_response: false,
            }
        }
        "ERROR_MESSAGE" => {
            let scrubbed = safety::scrub(step.content.trim());
            let bounded = safety::truncate_utf8(&scrubbed, 1024);
            RenderedStep {
                text: format!("[step {}] ERROR: {}\n", step.step_index, bounded),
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

        // Out-of-order GENERIC: step 6 arrives before step 5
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
        assert!(r5.text.contains("backgrounded — final output arrives later"));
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
        let out2 = render_step(&self_injected, 2, &mut pairing, &mut full_reader, &cfg, &globs);
        assert!(!out2.meaningful);
        assert!(out2.text.is_empty());
    }
}
