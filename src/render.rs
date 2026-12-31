use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use globset::GlobSet;
use regex::Regex;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::config::{
    Config, ReadFileRenderMode, compute_privacy_policy_sha256, strip_windows_verbatim_prefix,
};
use crate::safety;
use crate::state::{
    AsyncHandle, AsyncToolKind, TOOL_REF_DISPLAY_PATH_MAX_BYTES, TOOL_REF_LINE_RANGE_MAX_BYTES,
    ToolRef, sha256_hex,
};

/// Safe upper bound on re-reading a single originating `PLANNER_RESPONSE` JSONL line during
/// cross-page privacy policy re-evaluation (MF3-2).
const MAX_TOOL_REF_SOURCE_LINE_BYTES: u64 = 2 * 1024 * 1024;

pub const PRIORITY_ARG_KEYS: &[&str] = &[
    "Path",
    "TargetFile",
    "AbsolutePath",
    "file_path",
    "FilePath",
    "path",
    "DirectoryPath",
    "SearchPath",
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
    "file_path",
    "FilePath",
    "path",
];

/// Strict allowlist of tools eligible for `Locator` / `Compact` read-file masking (S5).
/// Directory/search tools (`grep_search`, `find_by_name`, `list_dir`) are intentionally excluded
/// because their query/filter/snapshot cannot be reproduced from a directory path alone.
pub const MASKABLE_READ_FILE_TOOLS: &[&str] = &["read_file", "view_file"];

/// Minimum observed output bytes before `Locator` masking activates (S5).
pub const LOCATOR_MIN_OBSERVED_BYTES: usize = 512;
pub const COMPACT_HEAD_BYTES: usize = 1024;
pub const COMPACT_TAIL_BYTES: usize = 600;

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
            let env = parse_background_task_envelope(&step.content);
            let is_priority = match env.update {
                BackgroundTaskUpdate::Running => false,
                BackgroundTaskUpdate::Terminal(_) => true,
                BackgroundTaskUpdate::Unknown => env.sender.is_some(),
            };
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

fn is_windows_absolute_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if raw.starts_with(r"\\") {
        return true;
    }
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
}

fn lexically_normalize_slashes(raw: &str) -> String {
    let norm = raw.trim().replace('\\', "/");
    if norm.is_empty() {
        return String::new();
    }
    let abs = norm.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&top) = stack.last() {
                    if top != ".." {
                        stack.pop();
                    } else if !abs {
                        stack.push("..");
                    }
                } else if !abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if abs {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

fn host_candidate_path(raw: &str, workspace_root: Option<&Path>) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    #[cfg(not(windows))]
    if is_windows_absolute_path(trimmed) {
        return None;
    }
    if Path::new(trimmed).is_absolute() || is_windows_absolute_path(trimmed) {
        return Some(PathBuf::from(trimmed));
    }
    let ws = workspace_root?;
    #[cfg(not(windows))]
    let rel = trimmed.replace('\\', "/");
    #[cfg(windows)]
    let rel = trimmed.to_string();
    Some(ws.join(rel))
}

/// Run logical, lexically normalized, workspace-relativized, canonical, and symlink-target
/// sensitive-path checks via Wave 1's authoritative `safety::is_sensitive_path_in_workspace`
/// (MF3-4: canonical NEVER overrides logical — reverse symlinks `/ws/vault/link -> /ws/public/ok`
/// AND forward symlinks `/ws/public/alias -> /ws/vault/secret` both match `vault/**`!).
pub fn is_sensitive_candidate_path(
    raw: &str,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> bool {
    safety::is_sensitive_path_in_workspace(raw, workspace_root, redact_globs)
}

/// Extract ALL candidate decoded paths from a tool call across unified `PATH_ARG_KEYS`
/// (plus `apply_patch` patch headers when `tc.name == "apply_patch"`).
pub fn extract_candidate_paths(tc: &RawToolCall) -> Vec<String> {
    let mut out = Vec::new();
    for &key in PATH_ARG_KEYS {
        if let Some(p) = decode_arg_string(&tc.args, key) {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    if tc.name == "apply_patch" {
        for p in extract_apply_patch_paths(tc) {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

pub fn tool_targets_sensitive_path_in_workspace(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> bool {
    extract_candidate_paths(tc)
        .iter()
        .any(|p| is_sensitive_candidate_path(p, workspace_root, redact_globs))
}

pub fn tool_targets_sensitive_path(tc: &RawToolCall, redact_globs: &GlobSet) -> bool {
    tool_targets_sensitive_path_in_workspace(tc, None, redact_globs)
}

#[derive(Debug, Clone)]
pub(crate) struct ConfinedWorkspaceFile {
    pub canonical_path: PathBuf,
    pub rel_path: String,
}

/// Verify that `raw_path` resolves to an existing, non-sensitive regular file strictly confined
/// inside `workspace_root` using component-based comparison (never string-prefix matching).
pub(crate) fn resolve_confined_workspace_file(
    raw_path: &str,
    workspace_root: &Path,
    redact_globs: &GlobSet,
) -> Option<ConfinedWorkspaceFile> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if is_sensitive_candidate_path(trimmed, Some(workspace_root), redact_globs) {
        return None;
    }
    #[cfg(not(windows))]
    if is_windows_absolute_path(trimmed) {
        return None;
    }

    let is_abs = Path::new(trimmed).is_absolute() || is_windows_absolute_path(trimmed);
    let candidate = if is_abs {
        PathBuf::from(trimmed)
    } else {
        #[cfg(not(windows))]
        let normalized_rel = trimmed.replace('\\', "/");
        #[cfg(windows)]
        let normalized_rel = trimmed.to_string();

        let mut depth: i32 = 0;
        for comp in Path::new(&normalized_rel).components() {
            match comp {
                Component::Normal(_) => depth += 1,
                Component::CurDir => {}
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return None;
                    }
                }
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        workspace_root.join(&normalized_rel)
    };

    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(workspace_root).ok()?);
    let canon_target = strip_windows_verbatim_prefix(&fs::canonicalize(&candidate).ok()?);

    let rel = canon_target.strip_prefix(&canon_ws).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    if safety::is_sensitive_path_in_workspace(
        &canon_target.to_string_lossy(),
        Some(workspace_root),
        redact_globs,
    ) {
        return None;
    }
    let meta = fs::metadata(&canon_target).ok()?;
    if !meta.is_file() {
        return None;
    }
    let rel_path = rel.to_string_lossy().replace('\\', "/");
    Some(ConfinedWorkspaceFile {
        canonical_path: canon_target,
        rel_path,
    })
}

fn relativize_if_confined_dir_or_lexical(trimmed: &str, workspace_root: &Path) -> Option<String> {
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    #[cfg(not(windows))]
    if is_windows_absolute_path(trimmed) {
        return None;
    }

    let canon_ws_opt = fs::canonicalize(workspace_root)
        .ok()
        .map(|p| strip_windows_verbatim_prefix(&p));
    let raw_ws = strip_windows_verbatim_prefix(workspace_root);
    let lex_ws_str = lexically_normalize_slashes(&raw_ws.to_string_lossy());
    let lex_ws = (!lex_ws_str.is_empty()).then(|| PathBuf::from(&lex_ws_str));

    if let Some(ref canon_ws) = canon_ws_opt
        && let Some(cand) = host_candidate_path(trimmed, Some(workspace_root))
    {
        if let Ok(canon_cand_raw) = fs::canonicalize(&cand) {
            let canon_cand = strip_windows_verbatim_prefix(&canon_cand_raw);
            if let Ok(rel) = canon_cand.strip_prefix(canon_ws)
                && !rel.as_os_str().is_empty()
                && rel.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
            // Existing path that resolved OUTSIDE `workspace_root` must NEVER be relativized.
            return None;
        }
        if let Some(parent) = cand.parent()
            && let Some(fname) = cand.file_name()
            && let Ok(canon_parent_raw) = fs::canonicalize(parent)
        {
            let joined = strip_windows_verbatim_prefix(&canon_parent_raw).join(fname);
            if let Ok(rel) = joined.strip_prefix(canon_ws)
                && !rel.as_os_str().is_empty()
                && rel.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
            // Existing parent resolved OUTSIDE `workspace_root`: never relativize.
            return None;
        }
    }

    // Lexical fallback for non-existent paths (or non-existent workspace roots in unit tests)
    if Path::new(trimmed).is_absolute() || is_windows_absolute_path(trimmed) {
        let lex_p = PathBuf::from(lexically_normalize_slashes(trimmed));
        let roots = [canon_ws_opt.as_ref(), Some(&raw_ws), lex_ws.as_ref()];
        for root in roots.into_iter().flatten() {
            if let Ok(rel) = lex_p.strip_prefix(root)
                && !rel.as_os_str().is_empty()
                && rel.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        return None;
    }

    // Relative path with no `..` escape above workspace root
    if !Path::new(trimmed).is_absolute() && !is_windows_absolute_path(trimmed) {
        let normalized_rel = trimmed.replace('\\', "/");
        let mut depth: i32 = 0;
        for comp in Path::new(&normalized_rel).components() {
            match comp {
                Component::Normal(_) => depth += 1,
                Component::CurDir => {}
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return None;
                    }
                }
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        let lex = lexically_normalize_slashes(&normalized_rel);
        let cleaned = lex.strip_prefix("./").unwrap_or(&lex);
        if !cleaned.is_empty() && cleaned != "." && !cleaned.starts_with("..") {
            return Some(cleaned.to_string());
        }
    }

    None
}

fn format_non_sensitive_display_path_checked(
    raw: &str,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_sensitive_candidate_path(trimmed, workspace_root, redact_globs) {
        return None;
    }
    let chosen = if let Some(ws) = workspace_root {
        if let Some(confined) = resolve_confined_workspace_file(trimmed, ws, redact_globs) {
            confined.rel_path
        } else if let Some(rel) = relativize_if_confined_dir_or_lexical(trimmed, ws) {
            rel
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };
    let scrubbed = safety::scrub(&chosen);
    if scrubbed.is_empty()
        || safety::is_sensitive_path_in_workspace(&scrubbed, workspace_root, redact_globs)
    {
        return None;
    }
    let truncated = scrubbed.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES;
    let display = safety::truncate_utf8_strict(&scrubbed, TOOL_REF_DISPLAY_PATH_MAX_BYTES, "...");
    Some((display, truncated))
}

fn format_non_sensitive_display_path(
    raw: &str,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Option<String> {
    format_non_sensitive_display_path_checked(raw, workspace_root, redact_globs).map(|(d, _)| d)
}

fn decode_arg_positive_u64(args: &BTreeMap<String, Value>, key: &str) -> Option<u64> {
    let raw = args.get(key)?;
    match decode_arg_value(raw) {
        Value::Number(n) => n.as_u64().filter(|&v| v > 0),
        Value::String(s) => s.trim().parse::<u64>().ok().filter(|&v| v > 0),
        _ => None,
    }
}

fn extract_tool_line_range(tc: &RawToolCall) -> Option<String> {
    let start = decode_arg_positive_u64(&tc.args, "StartLine")
        .or_else(|| decode_arg_positive_u64(&tc.args, "start_line"));
    let end = decode_arg_positive_u64(&tc.args, "EndLine")
        .or_else(|| decode_arg_positive_u64(&tc.args, "end_line"));
    let raw = match (start, end) {
        (Some(s), Some(e)) => format!("L{s}-{e}"),
        (Some(s), None) => format!("L{s}-"),
        (None, Some(e)) => format!("L1-{e}"),
        (None, None) => return None,
    };
    Some(safety::truncate_utf8_strict(
        &raw,
        TOOL_REF_LINE_RANGE_MAX_BYTES,
        "",
    ))
}

fn path_str_is_exempt(raw: &str) -> bool {
    let norm = raw.trim().replace('\\', "/");
    let comps: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    // 1. Spilled tool output files (`/.system_generated/steps/*/output.txt`)
    for win in comps.windows(2) {
        if win[0].eq_ignore_ascii_case(".system_generated") && win[1].eq_ignore_ascii_case("steps")
        {
            return true;
        }
    }
    // 2. Project rule files under `.agents/rules/`
    for win in comps.windows(2) {
        if win[0].eq_ignore_ascii_case(".agents") && win[1].eq_ignore_ascii_case("rules") {
            return true;
        }
    }
    // 3. Standing rule/watchdog docs by filename
    if let Some(last) = comps.last()
        && (last.eq_ignore_ascii_case("AGENTS.md")
            || last.eq_ignore_ascii_case("GEMINI.md")
            || last.eq_ignore_ascii_case("WATCHDOG.md"))
    {
        return true;
    }
    false
}

pub(crate) fn is_exempt_read_file_path(raw: &str, workspace_root: Option<&Path>) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if path_str_is_exempt(trimmed) {
        return true;
    }
    let lex = lexically_normalize_slashes(trimmed);
    if !lex.is_empty() && path_str_is_exempt(&lex) {
        return true;
    }
    if let Some(cand) = host_candidate_path(trimmed, workspace_root) {
        if let Ok(canon) = fs::canonicalize(&cand) {
            let clean = strip_windows_verbatim_prefix(&canon);
            if path_str_is_exempt(&clean.to_string_lossy()) {
                return true;
            }
        } else if let Some(parent) = cand.parent()
            && let Some(fname) = cand.file_name()
            && let Ok(canon_parent) = fs::canonicalize(parent)
        {
            let joined = strip_windows_verbatim_prefix(&canon_parent).join(fname);
            if path_str_is_exempt(&joined.to_string_lossy()) {
                return true;
            }
        }
        // Also inspect symlink targets (up to 8 hops) so broken/dangling symlinks to exempt
        // rule/watchdog/spilled-output paths are recognized before display_path truncation.
        let mut cur = cand;
        for _ in 0..8 {
            match fs::read_link(&cur) {
                Ok(target) => {
                    if path_str_is_exempt(&target.to_string_lossy()) {
                        return true;
                    }
                    let next = if target.is_absolute() {
                        target
                    } else {
                        cur.parent().map(|p| p.join(&target)).unwrap_or(target)
                    };
                    let next_lex = lexically_normalize_slashes(&next.to_string_lossy());
                    if !next_lex.is_empty() && path_str_is_exempt(&next_lex) {
                        return true;
                    }
                    cur = next;
                }
                Err(_) => break,
            }
        }
    }
    false
}

pub fn is_maskable_read_file_tool(name: &str) -> bool {
    MASKABLE_READ_FILE_TOOLS.contains(&name)
}

pub fn normalize_modified_path_key(raw: &str, workspace_root: Option<&Path>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ws) = workspace_root
        && let Ok(canon_ws_raw) = fs::canonicalize(ws)
    {
        let canon_ws = strip_windows_verbatim_prefix(&canon_ws_raw);
        if let Some(cand) = host_candidate_path(trimmed, Some(ws))
            && let Ok(canon_cand_raw) = fs::canonicalize(&cand)
        {
            let canon_cand = strip_windows_verbatim_prefix(&canon_cand_raw);
            if let Ok(rel) = canon_cand.strip_prefix(&canon_ws)
                && !rel.as_os_str().is_empty()
            {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
            return Some(canon_cand.to_string_lossy().replace('\\', "/"));
        }
        if let Some(rel) = relativize_if_confined_dir_or_lexical(trimmed, ws) {
            return Some(rel);
        }
    }
    let lex = lexically_normalize_slashes(trimmed);
    let stripped = lex.strip_prefix("./").unwrap_or(&lex);
    (!stripped.is_empty()).then(|| stripped.to_string())
}

fn modified_path_hash_token(path_key: &str) -> String {
    format!("sha256:{}", sha256_hex(path_key.as_bytes()))
}

fn is_confined_file_modified(
    display_path: &str,
    confined: &ConfinedWorkspaceFile,
    workspace_root: &Path,
    modified_paths: &BTreeSet<String>,
) -> bool {
    if modified_paths.is_empty() {
        return false;
    }
    let canon_str = confined.canonical_path.to_string_lossy().replace('\\', "/");
    let rel_str = confined.rel_path.as_str();
    let norm_display = lexically_normalize_slashes(display_path);
    let norm_display_stripped = norm_display.strip_prefix("./").unwrap_or(&norm_display);
    let rel_hash = modified_path_hash_token(rel_str);
    let canon_hash = modified_path_hash_token(&canon_str);
    let display_hash = modified_path_hash_token(norm_display_stripped);

    if modified_paths.contains(rel_str)
        || modified_paths.contains(&canon_str)
        || modified_paths.contains(display_path)
        || modified_paths.contains(norm_display_stripped)
        || modified_paths.contains(&rel_hash)
        || modified_paths.contains(&canon_hash)
        || modified_paths.contains(&display_hash)
    {
        return true;
    }
    for entry in modified_paths {
        if entry.starts_with("sha256:") {
            continue;
        }
        // Legacy pre-upgrade state may contain 160 B `"..."`-truncated entries in
        // `turn_modified_paths`; treat any prefix match conservatively as modified (SF7).
        if let Some(prefix) = entry.strip_suffix("...") {
            if !prefix.is_empty()
                && (rel_str.starts_with(prefix)
                    || canon_str.starts_with(prefix)
                    || norm_display_stripped.starts_with(prefix))
            {
                return true;
            }
            continue;
        }
        if let Some(entry_key) = normalize_modified_path_key(entry, Some(workspace_root))
            && (entry_key == rel_str
                || entry_key == canon_str
                || entry_key == norm_display_stripped)
        {
            return true;
        }
    }
    false
}

/// Extract non-sensitive normalized paths targeted by any `EXPLICIT_EDIT_TOOLS` call
/// (including `apply_patch`), enforcing whole-call sensitivity redaction (MF8): if ANY
/// candidate path in the call is sensitive, returns empty so sibling paths are never leaked.
/// Keys exceeding `TOOL_REF_DISPLAY_PATH_MAX_BYTES` are encoded as fixed-length `sha256:<hex>`
/// tokens instead of lossy `"..."` truncation (SF7).
pub fn extract_non_sensitive_edit_paths(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Vec<String> {
    if !is_explicit_edit_tool(&tc.name) {
        return Vec::new();
    }
    let candidates = extract_candidate_paths(tc);
    if candidates
        .iter()
        .any(|raw| is_sensitive_candidate_path(raw, workspace_root, redact_globs))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in candidates {
        if let Some(key) = normalize_modified_path_key(&raw, workspace_root) {
            let scrubbed = safety::scrub(&key);
            if !scrubbed.is_empty() && !safety::is_sensitive_path(&scrubbed, redact_globs) {
                let stored = if scrubbed.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES {
                    modified_path_hash_token(&scrubbed)
                } else {
                    scrubbed
                };
                if !out.contains(&stored) {
                    out.push(stored);
                }
            }
        }
    }
    out
}

pub fn locator_fallback_matches_modified(
    fb: &LocatorFallback,
    workspace_root: Option<&Path>,
    modified_key: &str,
) -> bool {
    let canon_str = fb.canonical_path.to_string_lossy().replace('\\', "/");
    if modified_key == fb.rel_path || modified_key == canon_str {
        return true;
    }
    if modified_key.starts_with("sha256:") {
        return modified_key == modified_path_hash_token(&fb.rel_path)
            || modified_key == modified_path_hash_token(&canon_str);
    }
    if let Some(prefix) = modified_key.strip_suffix("...") {
        return !prefix.is_empty()
            && (fb.rel_path.starts_with(prefix) || canon_str.starts_with(prefix));
    }
    if let Some(norm) = normalize_modified_path_key(modified_key, workspace_root) {
        return norm == fb.rel_path || norm == canon_str;
    }
    false
}

/// Extract target file paths from an `apply_patch` tool call (covering both Codex `*** ... File:`
/// patch headers and unified diff `---`/`+++` headers — ALWAYS extracting both old and new paths
/// and scanning unified diff headers even when `***` headers also appear; MF-R4A).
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
                    || s.contains("--- ")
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

    let clean_unified_diff_path = |rest: &str, strip_prefix: &str| -> String {
        let base = rest
            .split('\t')
            .next()
            .unwrap_or(rest)
            .trim()
            .trim_end_matches('\r')
            .trim_matches('"')
            .trim_matches('\'');
        base.strip_prefix(strip_prefix).unwrap_or(base).to_string()
    };

    for text in &patch_texts {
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
                }
            }
        }
        // Always extract BOTH `---` old paths and `+++` new paths from unified diff headers
        // (skipping only `/dev/null`), even when `***` headers are also present in the same
        // patch text, so sensitive-old -> benign-new diffs trigger whole-call redaction (MF-R4A).
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("--- ") {
                let path = clean_unified_diff_path(rest, "a/");
                push_unique(&path);
            } else if let Some(rest) = line.strip_prefix("+++ ") {
                let path = clean_unified_diff_path(rest, "b/");
                push_unique(&path);
            }
        }
    }

    for &key in PATH_ARG_KEYS {
        if let Some(p) = decode_arg_string(&tc.args, key) {
            push_unique(&p);
        }
    }
    out
}

/// Structured edit ledger target carrying a pre-truncation collision-free deduplication key
/// alongside the bounded, redaction-aware display label (MF6 + MF8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditLedgerTarget {
    pub dedup_key: String,
    pub display_label: String,
    pub is_sensitive: bool,
}

/// Extract edit ledger targets with whole-call sensitivity redaction (MF8) and pre-truncation
/// SHA-256 deduplication keys (MF6) so distinct long (>160 B) paths and distinct sensitive calls
/// never collide in the Artifact & Verification Ledger.
pub fn extract_edit_ledger_targets_in_workspace(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Vec<EditLedgerTarget> {
    if !is_explicit_edit_tool(&tc.name) {
        return Vec::new();
    }
    let candidates = extract_candidate_paths(tc);
    if candidates
        .iter()
        .any(|p| is_sensitive_candidate_path(p, workspace_root, redact_globs))
    {
        let mut norm_keys: Vec<String> = candidates
            .iter()
            .map(|p| {
                normalize_modified_path_key(p, workspace_root)
                    .unwrap_or_else(|| p.trim().to_string())
            })
            .collect();
        norm_keys.sort();
        norm_keys.dedup();
        let joined = norm_keys.join("\0");
        return vec![EditLedgerTarget {
            dedup_key: format!("sensitive-sha256:{}", sha256_hex(joined.as_bytes())),
            display_label: "[redacted: sensitive path]".to_string(),
            is_sensitive: true,
        }];
    }

    let make_non_sensitive = |raw: &str| -> EditLedgerTarget {
        let trimmed = raw.trim();
        let full_key = normalize_modified_path_key(trimmed, workspace_root)
            .unwrap_or_else(|| trimmed.to_string());
        let display = format_non_sensitive_display_path(trimmed, workspace_root, redact_globs)
            .unwrap_or_else(|| "[redacted: sensitive path]".to_string());
        let is_sensitive = display == "[redacted: sensitive path]";
        let prefix = if is_sensitive {
            "sensitive-sha256"
        } else {
            "path-sha256"
        };
        EditLedgerTarget {
            dedup_key: format!("{prefix}:{}", sha256_hex(full_key.as_bytes())),
            display_label: display,
            is_sensitive,
        }
    };

    if tc.name == "apply_patch" {
        let paths = extract_apply_patch_paths(tc);
        if paths.is_empty() {
            return vec![EditLedgerTarget {
                dedup_key: "unknown:apply_patch".to_string(),
                display_label: "<apply_patch target unknown>".to_string(),
                is_sensitive: false,
            }];
        }
        let mut out: Vec<EditLedgerTarget> = Vec::new();
        for p in paths {
            let entry = make_non_sensitive(&p);
            if !out.iter().any(|x| x.dedup_key == entry.dedup_key) {
                out.push(entry);
            }
        }
        return out;
    }

    if let Some(first) = candidates.into_iter().next() {
        vec![make_non_sensitive(&first)]
    } else {
        vec![EditLedgerTarget {
            dedup_key: "unknown:edit".to_string(),
            display_label: "<unknown>".to_string(),
            is_sensitive: false,
        }]
    }
}

/// Extract scrubbed, redaction-aware edit target paths for any `EXPLICIT_EDIT_TOOLS` call
/// (including `apply_patch`), enforcing whole-call sensitivity redaction (MF8).
pub fn extract_edit_targets_in_workspace(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Vec<String> {
    extract_edit_ledger_targets_in_workspace(tc, workspace_root, redact_globs)
        .into_iter()
        .map(|t| t.display_label)
        .collect()
}

/// Extract scrubbed, redaction-aware edit target paths for any `EXPLICIT_EDIT_TOOLS` call
/// (including `apply_patch`), never exposing paths matching `redact_globs`.
pub fn extract_edit_targets(tc: &RawToolCall, redact_globs: &GlobSet) -> Vec<String> {
    extract_edit_targets_in_workspace(tc, None, redact_globs)
}

/// Extract a single-line scrubbed command summary for `run_command` tool calls.
pub fn extract_command_line_in_workspace(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Option<String> {
    if tc.name != "run_command" {
        return None;
    }
    if tool_targets_sensitive_path_in_workspace(tc, workspace_root, redact_globs) {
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

pub fn extract_command_line(tc: &RawToolCall, redact_globs: &GlobSet) -> Option<String> {
    extract_command_line_in_workspace(tc, None, redact_globs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandBodyVerdict {
    ExplicitSuccess,
    Failed { exit_code: Option<i32> },
    Inconclusive,
}

/// Structured background task update parsed from a `SYSTEM_MESSAGE` envelope (SF3-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundTaskUpdate {
    /// Explicit mid-run progress / still-running notification: keeps task `Running` in BOTH the
    /// digest ledger AND live `ReviewCursor.pending_async` (NEVER emits `CloseBySender`).
    Running,
    /// Explicit anchored terminal task completion envelope with the parent task's own verdict
    /// (parsed strictly from the envelope status line, never overridden by body subprocess codes).
    Terminal(CommandBodyVerdict),
    /// Non-terminal, unrecognized, or conflicting envelope evidence. Keeps a `Running` command as
    /// `Running` in the digest ledger; in live async, closes non-running sender handles (e.g.
    /// schedule timer wakeups or subagent replies) when a sender is present.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBackgroundTaskEnvelope {
    pub sender: Option<String>,
    pub update: BackgroundTaskUpdate,
}

fn envelope_status_exit_code_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:command\s+failed\s+with\s+exit\s+(?:code|status)|(?:command\s+|process\s+)?exited\s+with\s+(?:exit\s+)?(?:code|status)|exit\s+(?:code|status)|return\s+code)\s*[:=]?\s*(-?\d+)\b",
        )
        .expect("valid envelope status exit code regex")
    })
}

fn envelope_status_failure_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:failed|failure|error|panic|panicked|timed\s+out|killed|terminated\s+by\s+signal|aborted|abort|exception)\b",
        )
        .expect("valid envelope status failure regex")
    })
}

fn strip_ascii_ci_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    if s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_envelope_status_line(status_line: &str) -> BackgroundTaskUpdate {
    let trimmed = status_line.trim();
    if trimmed.is_empty() {
        return BackgroundTaskUpdate::Terminal(CommandBodyVerdict::Inconclusive);
    }
    let mut codes = Vec::new();
    for caps in envelope_status_exit_code_regex().captures_iter(trimmed) {
        if let Some(m) = caps.get(1)
            && let Ok(code) = m.as_str().parse::<i32>()
        {
            codes.push(code);
        }
    }
    let has_failure_indicator = signal_or_timeout_regex().is_match(trimmed)
        || envelope_status_failure_regex().is_match(trimmed);
    let has_zero = codes.contains(&0);
    let non_zero: Vec<i32> = codes.iter().copied().filter(|&c| c != 0).collect();

    if has_zero && !non_zero.is_empty() {
        // Conflicting exit codes on the envelope status line itself -> stay Unknown/Running.
        return BackgroundTaskUpdate::Unknown;
    }
    if has_zero {
        if has_failure_indicator {
            // Conflicting failure wording alongside exit 0 on the envelope line -> stay Unknown.
            return BackgroundTaskUpdate::Unknown;
        }
        return BackgroundTaskUpdate::Terminal(CommandBodyVerdict::ExplicitSuccess);
    }
    if !non_zero.is_empty() {
        let unique_code = non_zero
            .first()
            .copied()
            .filter(|&first| non_zero.iter().all(|&c| c == first));
        return BackgroundTaskUpdate::Terminal(CommandBodyVerdict::Failed {
            exit_code: unique_code,
        });
    }
    if has_failure_indicator {
        return BackgroundTaskUpdate::Terminal(CommandBodyVerdict::Failed { exit_code: None });
    }
    BackgroundTaskUpdate::Terminal(CommandBodyVerdict::Inconclusive)
}

/// Shared structured parser for `SYSTEM_MESSAGE` background task envelopes used by BOTH the
/// digest verification ledger (`transcript.rs`) and live `ReviewCursor.pending_async` (`render.rs`)
/// (SF3-5).
///
/// - Anchors header parsing strictly to the `[Message]` framing line (or first line when
///   senderless), NEVER matching arbitrary full-body `.contains(...)`.
/// - Classifies `"still running"` / `"Progress update:"` framing as `BackgroundTaskUpdate::Running`
///   so live `pending_async` handles are NEVER prematurely closed.
/// - Determines parent task verdicts strictly from the envelope's own status/exit line, NEVER
///   allowing a quoted subprocess `exit 0` in the body to override a failed parent task.
pub fn parse_background_task_envelope(content: &str) -> ParsedBackgroundTaskEnvelope {
    let trimmed_outer = match content.rsplit_once("<SYSTEM_MESSAGE>") {
        Some((_, after)) => after.trim_start(),
        None => content.trim_start(),
    };
    let (header_line, body_after_header) = match trimmed_outer.split_once('\n') {
        Some((h, rest)) => (h, rest),
        None => (trimmed_outer, ""),
    };

    let (sender, first_payload_line, remaining_body) = if header_line.starts_with("[Message]")
        && header_line
            .as_bytes()
            .get("[Message]".len())
            .is_none_or(|b| b.is_ascii_whitespace())
    {
        let (meta_part, payload_first) = match header_line.find("content=") {
            Some(pos) => (&header_line[..pos], &header_line[pos + "content=".len()..]),
            None => (header_line, ""),
        };
        let sender = meta_part.find("sender=").and_then(|pos| {
            let after = &meta_part[pos + "sender=".len()..];
            let token: String = after
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ',' && *c != ']'
                })
                .collect();
            (!token.is_empty()).then_some(token)
        });
        (sender, payload_first, body_after_header)
    } else {
        (None, header_line, body_after_header)
    };

    let first_trimmed = first_payload_line.trim();
    let first_low = first_trimmed.to_ascii_lowercase();

    // 1. Explicit still-running / progress notification on the envelope header line.
    if first_low.contains("still running")
        || first_low.starts_with("progress update:")
        || first_low.starts_with("task progress:")
    {
        return ParsedBackgroundTaskEnvelope {
            sender,
            update: BackgroundTaskUpdate::Running,
        };
    }

    // 2. Anchored wrapper terminal task headers (`Task finished with result:`, `Task finished:`,
    //    `Command finished`). Inspect ONLY the header's own status tail (or the immediate first
    //    non-empty line if the wrapper ended with a bare colon), NEVER arbitrary body lines!
    let wrapper_tail = strip_ascii_ci_prefix(first_trimmed, "task finished with result:")
        .or_else(|| strip_ascii_ci_prefix(first_trimmed, "task finished:"))
        .or_else(|| {
            strip_ascii_ci_prefix(first_trimmed, "command finished")
                .filter(|rest| rest.is_empty() || rest.starts_with([':', ' ', '\t', '(', ',', '.']))
        });
    if let Some(raw_tail) = wrapper_tail {
        let cleaned_tail = raw_tail.trim_start_matches([':', ' ', '\t']);
        let status_line = if !cleaned_tail.is_empty() {
            cleaned_tail
        } else {
            remaining_body
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
        };
        return ParsedBackgroundTaskEnvelope {
            sender,
            update: parse_envelope_status_line(status_line),
        };
    }

    // 3. Direct anchored exit/signal/timeout status line at the start of the envelope payload.
    const DIRECT_TERMINAL_PREFIXES: &[&str] = &[
        "command failed with exit",
        "command exited with",
        "process exited with",
        "exited with exit ",
        "exited with code",
        "exited with status",
        "exit code",
        "exit status",
        "command timed out",
        "task timed out",
        "command killed by signal",
        "command terminated by signal",
        "process killed by signal",
        "process terminated by signal",
    ];
    if DIRECT_TERMINAL_PREFIXES
        .iter()
        .any(|p| first_low.starts_with(p))
    {
        return ParsedBackgroundTaskEnvelope {
            sender,
            update: parse_envelope_status_line(first_trimmed),
        };
    }

    ParsedBackgroundTaskEnvelope {
        sender,
        update: BackgroundTaskUpdate::Unknown,
    }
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
        // SF-R8: Restrict inline exit-code extraction to explicit task-completion envelopes
        // (`task finished with result:`, `task finished:`, `command finished`) or a directly
        // anchored `content=<exit-phrase>` header, never arbitrary mid-body subprocess logs.
        Regex::new(
            r"(?i)(?:(?:task\s+finished\s+with\s+result:|task\s+finished:|command\s+finished)[^\n]*?\b|content=\s*)(?:command\s+failed\s+with\s+exit\s+(?:code|status)|(?:command\s+|process\s+)?exited\s+with\s+(?:exit\s+)?(?:code|status)|exit\s+(?:code|status)|return\s+code)\s*[:=]?\s*(-?\d+)\b",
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
    for &key in PATH_ARG_KEYS {
        if let Some(s) = decode_arg_string(&tc.args, key) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                let scrubbed = safety::scrub(trimmed);
                return safety::truncate_utf8(&scrubbed, 80).to_string();
            }
        }
    }
    for key in ["CommandLine", "toolSummary", "query", "Url"] {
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

fn render_edit_or_write_tool(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> Option<String> {
    let is_edit = matches!(
        tc.name.as_str(),
        "edit_file" | "replace_file_content" | "multi_replace_file_content"
    );
    let is_write = matches!(tc.name.as_str(), "write_file" | "write_to_file");
    if !is_edit && !is_write {
        return None;
    }

    if tool_targets_sensitive_path_in_workspace(tc, workspace_root, redact_globs) {
        return Some(format!("  → {} Path=[redacted: sensitive path]\n", tc.name));
    }

    let path = extract_candidate_paths(tc)
        .into_iter()
        .next()
        .unwrap_or_else(|| "<unknown>".to_string());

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

fn render_generic_tool_call(
    tc: &RawToolCall,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> String {
    if let Some(rendered) = render_edit_or_write_tool(tc, workspace_root, redact_globs) {
        return rendered;
    }

    if tool_targets_sensitive_path_in_workspace(tc, workspace_root, redact_globs) {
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

#[derive(Debug, Clone)]
pub struct LocatorFallback {
    pub canonical_path: PathBuf,
    pub rel_path: String,
    pub fallback_text: String,
    pub fallback_masked: bool,
}

pub struct RenderedStep {
    pub text: String,
    pub meaningful: bool,
    pub is_yield_response: bool,
    pub async_events: Vec<AsyncStepEvent>,
    pub pairing_evicted: bool,
    pub masked: bool,
    pub locator_fallback: Option<LocatorFallback>,
}

#[derive(Debug, Clone, Copy)]
pub struct RenderOptions<'a> {
    pub workspace_root: Option<&'a Path>,
    pub read_file_render: ReadFileRenderMode,
    pub in_digest: bool,
    pub thinking_max_bytes: usize,
    pub modified_paths: Option<&'a BTreeSet<String>>,
    pub modified_paths_overflowed: bool,
    /// Compact `transcript.jsonl` path used to re-read originating `PLANNER_RESPONSE` lines on
    /// cross-page privacy policy changes (MF3-2).
    pub transcript_path: Option<&'a Path>,
    /// Exact `(byte_offset, byte_len)` of the current JSONL line in `transcript.jsonl` (MF3-2).
    pub source_line_locator: Option<(u64, u64)>,
    /// Precomputed `compute_privacy_policy_sha256(cfg)` for this batch/digest render (MF3-2).
    pub privacy_policy_sha256: Option<&'a str>,
}

impl<'a> RenderOptions<'a> {
    pub fn live(workspace_root: Option<&'a Path>, read_file_render: ReadFileRenderMode) -> Self {
        Self {
            workspace_root,
            read_file_render,
            in_digest: false,
            thinking_max_bytes: 2048,
            modified_paths: None,
            modified_paths_overflowed: false,
            transcript_path: None,
            source_line_locator: None,
            privacy_policy_sha256: None,
        }
    }

    pub fn digest(
        workspace_root: Option<&'a Path>,
        read_file_render: ReadFileRenderMode,
        modified_paths: Option<&'a BTreeSet<String>>,
    ) -> Self {
        Self {
            workspace_root,
            read_file_render,
            in_digest: true,
            thinking_max_bytes: 512,
            modified_paths,
            modified_paths_overflowed: false,
            transcript_path: None,
            source_line_locator: None,
            privacy_policy_sha256: None,
        }
    }

    pub fn with_modified_paths(mut self, modified_paths: Option<&'a BTreeSet<String>>) -> Self {
        self.modified_paths = modified_paths;
        self
    }

    pub fn with_modified_paths_overflowed(mut self, overflowed: bool) -> Self {
        self.modified_paths_overflowed = overflowed;
        self
    }

    pub fn with_transcript_path(mut self, transcript_path: Option<&'a Path>) -> Self {
        self.transcript_path = transcript_path;
        self
    }

    pub fn with_source_line_locator(mut self, locator: Option<(u64, u64)>) -> Self {
        self.source_line_locator = locator;
        self
    }

    pub fn with_privacy_policy_sha256(mut self, sha: Option<&'a str>) -> Self {
        self.privacy_policy_sha256 = sha;
        self
    }
}

/// Re-read the bounded originating `PLANNER_RESPONSE` line from `transcript_path` at
/// `(source_byte_offset, source_byte_len)` (refusing symlinks and non-regular files), verify the
/// paired tool call matches `(generic_step_idx, tool_ref.name)`, and re-evaluate ALL candidate
/// paths against `safety::is_sensitive_path_in_workspace` (MF3-2).
///
/// Fails closed (`true` = sensitive -> emit redaction placeholder) if ANY candidate path is now
/// sensitive OR if the source line cannot be opened, verified, parsed, or had truncated
/// `tool_calls`.
fn reverify_tool_ref_sensitive_from_source(
    transcript_path: Option<&Path>,
    tool_ref: &ToolRef,
    generic_step_idx: i64,
    workspace_root: Option<&Path>,
    redact_globs: &GlobSet,
) -> bool {
    let Some(path) = transcript_path else {
        return true;
    };
    let (Some(off), Some(len)) = (tool_ref.source_byte_offset, tool_ref.source_byte_len) else {
        return true;
    };
    if len == 0 || len > MAX_TOOL_REF_SOURCE_LINE_BYTES {
        return true;
    }

    #[cfg(unix)]
    let mut file = {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        let mut oo = OpenOptions::new();
        oo.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        match oo.open(path) {
            Ok(f) => f,
            Err(_) => return true,
        }
    };
    #[cfg(not(unix))]
    let mut file = {
        match fs::symlink_metadata(path) {
            Ok(lm) if !lm.file_type().is_symlink() && lm.file_type().is_file() => {}
            _ => return true,
        }
        match File::open(path) {
            Ok(f) => f,
            Err(_) => return true,
        }
    };

    let Ok(meta) = file.metadata() else {
        return true;
    };
    if !meta.is_file() {
        return true;
    }
    let Some(end) = off.checked_add(len) else {
        return true;
    };
    if end > meta.len() {
        return true;
    }
    if file.seek(SeekFrom::Start(off)).is_err() {
        return true;
    }
    let mut buf = vec![0u8; len as usize];
    if file.read_exact(&mut buf).is_err() {
        return true;
    }
    let Ok(line_str) = std::str::from_utf8(&buf) else {
        return true;
    };
    let Ok(parsed) = serde_json::from_str::<RawStep>(line_str) else {
        return true;
    };
    if parsed.step_type != "PLANNER_RESPONSE" {
        return true;
    }
    let Some(p_idx) = parsed.valid_step_index() else {
        return true;
    };
    let Some(diff) = generic_step_idx
        .checked_sub(p_idx)
        .and_then(|d| d.checked_sub(1))
    else {
        return true;
    };
    let Ok(tc_idx) = usize::try_from(diff) else {
        return true;
    };
    let Some(tc) = parsed.tool_calls.get(tc_idx) else {
        return true;
    };
    if tc.name != tool_ref.name {
        return true;
    }
    if extract_candidate_paths(tc)
        .iter()
        .any(|p| safety::is_sensitive_path_in_workspace(p, workspace_root, redact_globs))
    {
        return true;
    }
    // If compact `tool_calls` were truncated upstream, we cannot prove all untruncated path
    // arguments are non-sensitive from this line alone -> fail closed.
    if parsed.truncated_fields.iter().any(|f| f == "tool_calls") {
        return true;
    }
    false
}

fn format_read_file_meta(line_range: Option<&str>, observed_bytes: usize) -> String {
    match line_range.filter(|s| !s.is_empty()) {
        Some(lr) => format!("{lr}, observed {observed_bytes} B"),
        None => format!("observed {observed_bytes} B"),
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
        RenderOptions::live(None, cfg.read_file_render),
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
    opts: RenderOptions<'_>,
) -> RenderedStep {
    let Some(step_idx) = step.valid_step_index() else {
        return RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
            async_events: Vec::new(),
            pairing_evicted: false,
            masked: false,
            locator_fallback: None,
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
                masked: false,
                locator_fallback: None,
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
                    masked: false,
                    locator_fallback: None,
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

            // Record tool pairings (`s + 1 + i`), checking ALL candidate paths logically and
            // canonically BEFORE constructing `ToolRef` so sensitive paths are NEVER persisted (M3),
            // masking exemptions are evaluated BEFORE `display_path` is truncated to 160 B, and
            // exact source line locator + `privacy_policy_sha256` are stamped for cross-page
            // re-evaluation on policy tightening (MF3-2).
            let policy_sha: Cow<'_, str> = match opts.privacy_policy_sha256 {
                Some(s) => Cow::Borrowed(s),
                None => Cow::Owned(compute_privacy_policy_sha256(cfg)),
            };
            let (source_byte_offset, source_byte_len) = match opts.source_line_locator {
                Some((off, len)) => (Some(off), Some(len)),
                None => (None, None),
            };
            for (i, tc) in effective_calls.iter().enumerate() {
                let candidates = extract_candidate_paths(tc);
                let is_sensitive = candidates
                    .iter()
                    .any(|p| is_sensitive_candidate_path(p, opts.workspace_root, redact_globs));
                let (display_path, display_path_truncated, line_range, is_masking_exempt) =
                    if is_sensitive {
                        (None, false, None, false)
                    } else {
                        let is_exempt = candidates
                            .iter()
                            .any(|p| is_exempt_read_file_path(p, opts.workspace_root));
                        let (dp, dp_trunc) = candidates
                            .first()
                            .and_then(|p| {
                                format_non_sensitive_display_path_checked(
                                    p,
                                    opts.workspace_root,
                                    redact_globs,
                                )
                            })
                            .map(|(d, t)| (Some(d), t))
                            .unwrap_or((None, false));
                        let lr = extract_tool_line_range(tc);
                        (dp, dp_trunc, lr, is_exempt)
                    };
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
                        display_path,
                        display_path_truncated,
                        line_range,
                        is_masking_exempt,
                        async_kind,
                        async_action,
                        async_target,
                        async_targets,
                        source_byte_offset,
                        source_byte_len,
                        privacy_policy_sha256: Some(policy_sha.as_ref().to_string()),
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
                    masked: false,
                    locator_fallback: None,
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
                    out.push_str(&render_generic_tool_call(
                        tc,
                        opts.workspace_root,
                        redact_globs,
                    ));
                }
            }

            let is_yield = step.status == "DONE" && step.tool_calls.is_empty();
            RenderedStep {
                text: out,
                meaningful: true,
                is_yield_response: is_yield,
                async_events: Vec::new(),
                pairing_evicted,
                masked: false,
                locator_fallback: None,
            }
        }
        "GENERIC" => {
            let tool_name_owned = pairing
                .get(&step_idx)
                .map(|t| t.name.clone())
                .unwrap_or_else(|| "tool".to_string());
            if is_render_meta_tool(&tool_name_owned) {
                return RenderedStep {
                    text: String::new(),
                    meaningful: false,
                    is_yield_response: false,
                    async_events: Vec::new(),
                    pairing_evicted: false,
                    masked: false,
                    locator_fallback: None,
                };
            }
            // Funnel Step 1: Preserve existing async lifecycle event extraction verbatim.
            let async_events = extract_generic_async_events(step, step_idx, pairing.get(&step_idx));

            // Funnel Step 2: Sensitive path redaction + MF3-2 cross-page privacy policy tightening
            // re-evaluation. When `ToolRef.privacy_policy_sha256` differs from the current policy
            // (or is `None` / legacy while `redact_path_globs` is non-empty), re-read the bounded
            // originating `PLANNER_RESPONSE` line from `transcript_path` and check ALL candidate
            // paths (including multi-path calls & >160 B raw paths), failing closed if unreadable!
            let has_redact_globs = cfg.redact_path_globs.iter().any(|g| !g.trim().is_empty());
            let current_policy_sha: Cow<'_, str> = match opts.privacy_policy_sha256 {
                Some(s) => Cow::Borrowed(s),
                None => Cow::Owned(compute_privacy_policy_sha256(cfg)),
            };
            let mut is_sensitive_now = pairing.get(&step_idx).is_some_and(|t| t.is_sensitive);
            if !is_sensitive_now && let Some(tref) = pairing.get(&step_idx) {
                let display_now_sensitive = tref.display_path.as_deref().is_some_and(|p| {
                    is_sensitive_candidate_path(p, opts.workspace_root, redact_globs)
                });
                let policy_mismatch_or_legacy = has_redact_globs
                    && tref.privacy_policy_sha256.as_deref() != Some(current_policy_sha.as_ref());
                if display_now_sensitive {
                    is_sensitive_now = true;
                } else if policy_mismatch_or_legacy {
                    is_sensitive_now = reverify_tool_ref_sensitive_from_source(
                        opts.transcript_path,
                        tref,
                        step_idx,
                        opts.workspace_root,
                        redact_globs,
                    );
                }
                if is_sensitive_now {
                    if let Some(tmut) = pairing.get_mut(&step_idx) {
                        tmut.is_sensitive = true;
                        tmut.summary = "[redacted: sensitive path]".to_string();
                        tmut.display_path = None;
                        tmut.display_path_truncated = false;
                        tmut.line_range = None;
                        tmut.is_masking_exempt = false;
                        tmut.privacy_policy_sha256 = Some(current_policy_sha.into_owned());
                    }
                } else if policy_mismatch_or_legacy && let Some(tmut) = pairing.get_mut(&step_idx) {
                    tmut.privacy_policy_sha256 = Some(current_policy_sha.into_owned());
                }
            }
            let tool_ref = pairing.get(&step_idx);
            let tool_name = tool_name_owned.as_str();
            if is_sensitive_now {
                return RenderedStep {
                    text: format!(
                        "[step {step_idx}] ← {tool_name} [{}]: [redacted: sensitive path]\n",
                        step.status
                    ),
                    meaningful: true,
                    is_yield_response: false,
                    async_events,
                    pairing_evicted: false,
                    masked: false,
                    locator_fallback: None,
                };
            }

            // Funnel Step 3a: RUNNING backgrounded tools verbatim.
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
                    masked: false,
                    locator_fallback: None,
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
            let full_bounded = truncate_tool_output_head_tail(&scrubbed, 2048, 1024);
            let mut full_rendered = if full_bounded.is_empty() {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]\n")
            } else {
                format!("[step {step_idx}] ← {tool_name} [{status_tag}]:\n{full_bounded}\n")
            };
            if stripped.contains("Showing binary file of type image/") {
                full_rendered.push_str(
                    "[image file returned to primary agent; text-only reviewer cannot inspect pixels — do not guess visual content]\n",
                );
            } else if stripped.contains("Showing binary file of type ") {
                full_rendered.push_str("[binary file output not shown to text-only reviewer]\n");
            }
            if !step.media.is_empty() {
                full_rendered.push_str(&format!(
                    "[tool returned {} media item(s) invisible to text-only reviewer]\n",
                    step.media.len()
                ));
            }

            let verbatim = |text: String, async_events: Vec<AsyncStepEvent>| RenderedStep {
                text,
                meaningful: true,
                is_yield_response: false,
                async_events,
                pairing_evicted: false,
                masked: false,
                locator_fallback: None,
            };

            // Funnel Step 3b: Non-DONE (`ERROR`, `INVALID`, `CANCELED`, etc.) or non-empty error -> verbatim.
            if step.status != "DONE" || !raw_err.is_empty() {
                return verbatim(full_rendered, async_events);
            }

            // Funnel Step 4: Exemptions (NEVER bypassed by `in_digest`!):
            // binary/media, upstream-truncated, `/.system_generated/steps/`, rule docs
            // (`AGENTS.md`, `GEMINI.md`, `.agents/rules/`, `WATCHDOG.md`), or unverified/unknown tool
            // (including legacy `ToolRef` missing `display_path` — NEVER guess from 80 B `summary`!).
            let is_binary_or_media =
                !step.media.is_empty() || stripped.contains("Showing binary file of type ");
            let is_upstream_truncated = !step.truncated_fields.is_empty()
                || stripped.contains("truncated by the byte limit");
            let Some(tref) = tool_ref else {
                return verbatim(full_rendered, async_events);
            };
            let Some(display_path) = tref.display_path.as_deref().filter(|p| !p.is_empty()) else {
                return verbatim(full_rendered, async_events);
            };
            // SF7: A legacy pre-upgrade `ToolRef` with a `"..."`-truncated `display_path` and
            // `display_path_truncated == false` never had `is_masking_exempt` evaluated before
            // truncation (so it could have been a deep `AGENTS.md` or spilled output); fall back
            // conservatively to verbatim rendering instead of falsely claiming `exempt = false`.
            let legacy_truncated_unproven =
                !tref.display_path_truncated && display_path.ends_with("...");
            if is_binary_or_media
                || is_upstream_truncated
                || tref.is_masking_exempt
                || legacy_truncated_unproven
                || is_exempt_read_file_path(display_path, opts.workspace_root)
            {
                return verbatim(full_rendered, async_events);
            }
            let path_truncated = tref.display_path_truncated || display_path.ends_with("...");

            // Funnel Step 5: Strict allowlist (`read_file` and `view_file` ONLY).
            if !is_maskable_read_file_tool(&tref.name) || scrubbed.is_empty() {
                return verbatim(full_rendered, async_events);
            }

            // Funnel Steps 6, 7 & 8:
            // - Live `Full`: emit verbatim (`masked = false`).
            // - Live `Compact`: emit compact (1024+600 B + locator header) ONLY if strictly shorter.
            // - Live `Locator` or `in_digest`: emit `Locator` ONLY for eligible verified unchanged
            //   on-disk workspace files (> 512 B observed and shorter than full_rendered), falling
            //   back to `Compact` (strictly shorter) for non-workspace/modified/deleted/missing files.
            let want_locator =
                opts.in_digest || opts.read_file_render == ReadFileRenderMode::Locator;
            let want_compact = opts.in_digest
                || matches!(
                    opts.read_file_render,
                    ReadFileRenderMode::Compact | ReadFileRenderMode::Locator
                );

            if !want_compact {
                return verbatim(full_rendered, async_events);
            }

            let meta = format_read_file_meta(tref.line_range.as_deref(), scrubbed.len());

            // Precompute Step 7 compact-or-full candidate (used directly in `Compact` mode and as
            // fallback when `Locator` is disallowed or later invalidated by an in-turn edit).
            let compact_bounded =
                truncate_tool_output_head_tail(&scrubbed, COMPACT_HEAD_BYTES, COMPACT_TAIL_BYTES);
            let compact_candidate = format!(
                "[step {step_idx}] ← {tool_name} [DONE] {display_path} ({meta}):\n{compact_bounded}\n"
            );
            let compact_is_shorter = compact_candidate.len() < full_rendered.len();
            let (compact_or_full_text, compact_or_full_masked) = if compact_is_shorter {
                (compact_candidate, true)
            } else {
                (full_rendered.clone(), false)
            };

            // SF7: Never feed a truncated 160 B `display_path` into `resolve_confined_workspace_file`
            // or `turn_modified_paths` matching, and disable `Locator` once `modified_paths` overflowed.
            if want_locator
                && !path_truncated
                && !opts.modified_paths_overflowed
                && scrubbed.len() > LOCATOR_MIN_OBSERVED_BYTES
                && let Some(ws_root) = opts.workspace_root
                && let Some(confined) =
                    resolve_confined_workspace_file(display_path, ws_root, redact_globs)
                && !opts.modified_paths.is_some_and(|mp| {
                    is_confined_file_modified(display_path, &confined, ws_root, mp)
                })
            {
                let locator_path = safety::truncate_utf8_strict(
                    &safety::scrub(&confined.rel_path),
                    TOOL_REF_DISPLAY_PATH_MAX_BYTES,
                    "...",
                );
                let locator_text = format!(
                    "[step {step_idx}] ← {tool_name} [DONE] {locator_path} ({meta}) [content omitted — re-read on disk only if needed]\n"
                );
                if locator_text.len() < full_rendered.len() {
                    return RenderedStep {
                        text: locator_text,
                        meaningful: true,
                        is_yield_response: false,
                        async_events,
                        pairing_evicted: false,
                        masked: true,
                        locator_fallback: Some(LocatorFallback {
                            canonical_path: confined.canonical_path,
                            rel_path: confined.rel_path,
                            fallback_text: compact_or_full_text,
                            fallback_masked: compact_or_full_masked,
                        }),
                    };
                }
            }

            RenderedStep {
                text: compact_or_full_text,
                meaningful: true,
                is_yield_response: false,
                async_events,
                pairing_evicted: false,
                masked: compact_or_full_masked,
                locator_fallback: None,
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
                    masked: false,
                    locator_fallback: None,
                };
            }
            let mut async_events = Vec::new();
            let env = parse_background_task_envelope(&step.content);
            match env.update {
                BackgroundTaskUpdate::Running => {
                    // SF3-5: Explicit "still running" / progress update MUST NOT emit
                    // `CloseBySender` (preserves live `pending_async` handle!).
                }
                BackgroundTaskUpdate::Terminal(_) => {
                    if let Some(sender) = env.sender {
                        async_events.push(AsyncStepEvent::CloseBySender(sender));
                    } else {
                        async_events.push(AsyncStepEvent::CloseOldestTask);
                    }
                }
                BackgroundTaskUpdate::Unknown => {
                    if let Some(sender) = env.sender {
                        async_events.push(AsyncStepEvent::CloseBySender(sender));
                    }
                }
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
                    masked: false,
                    locator_fallback: None,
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
                masked: false,
                locator_fallback: None,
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
                masked: false,
                locator_fallback: None,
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
                masked: false,
                locator_fallback: None,
            }
        }
        _ => RenderedStep {
            text: String::new(),
            meaningful: false,
            is_yield_response: false,
            async_events: Vec::new(),
            pairing_evicted: false,
            masked: false,
            locator_fallback: None,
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

        // Pure non-sensitive multi-file apply_patch extracts all targets cleanly
        let clean_patch_tc = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "patch".into(),
                Value::String(
                    "*** Begin Patch\n*** Update File: src/parser.rs\n@@\n*** Add File: src/new_mod.rs\n*** End Patch"
                        .into(),
                ),
            )]),
        };
        assert!(!tool_targets_sensitive_path(&clean_patch_tc, &globs));
        assert_eq!(
            extract_edit_targets(&clean_patch_tc, &globs),
            vec!["src/parser.rs", "src/new_mod.rs"]
        );

        // Mixed sensitive + non-sensitive apply_patch enforces whole-call sensitivity redaction (MF8):
        // sibling paths are NOT leaked in edit targets or extract_non_sensitive_edit_paths!
        let mixed_patch_tc = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "patch".into(),
                Value::String(
                    "*** Begin Patch\n*** Update File: src/parser.rs\n@@\n*** Add File: src/new_mod.rs\n*** Update File: .env.production\n*** End Patch"
                        .into(),
                ),
            )]),
        };
        assert!(tool_targets_sensitive_path(&mixed_patch_tc, &globs));
        assert_eq!(
            extract_edit_targets(&mixed_patch_tc, &globs),
            vec!["[redacted: sensitive path]"]
        );
        assert!(
            extract_non_sensitive_edit_paths(&mixed_patch_tc, None, &globs).is_empty(),
            "whole-call sensitivity redaction must not leak sibling paths"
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
            RenderOptions::digest(None, cfg.read_file_render, None),
        );
        assert!(live_r.text.contains(&"T".repeat(1500)));
        assert!(digest_r.text.contains(&"T".repeat(512)));
        assert!(!digest_r.text.contains(&"T".repeat(513)));
    }

    #[test]
    fn m3_unified_path_arg_keys_and_symlink_redaction_never_persist_sensitive_paths() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let env_file = ws.join(".env");
        fs::write(&env_file, "PLAIN_CUSTOM_KEY=plain_value\n").unwrap();
        let normal_file = ws.join("src/normal.rs");
        fs::write(&normal_file, "fn ok() {}\n").unwrap();

        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();

        // 1. Every key in PATH_ARG_KEYS (including file_path, FilePath, path, DirectoryPath, SearchPath)
        //    must trigger sensitive detection, zero persisted display_path, and full redaction.
        for (i, &key) in PATH_ARG_KEYS.iter().enumerate() {
            let mut pairing = BTreeMap::new();
            let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
            let mut args = BTreeMap::new();
            args.insert(key.to_string(), Value::String("\".env\"".to_string()));
            // Mix a benign DirectoryPath alongside a sensitive file_path to verify ANY sensitive candidate wins!
            if key == "file_path" {
                args.insert(
                    "DirectoryPath".to_string(),
                    Value::String("\"src\"".to_string()),
                );
                args.insert("StartLine".to_string(), Value::String("1".to_string()));
                args.insert("EndLine".to_string(), Value::String("50".to_string()));
            }
            let planner = RawStep {
                step_index: Some(10 + (i as i64) * 2),
                step_type: "PLANNER_RESPONSE".into(),
                status: "DONE".into(),
                tool_calls: vec![RawToolCall {
                    name: "read_file".into(),
                    args,
                }],
                ..Default::default()
            };
            let opts = RenderOptions::live(Some(&ws), ReadFileRenderMode::Locator);
            let pr = render_step_with_options(
                &planner,
                1,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            );
            assert!(
                pr.text.contains("[redacted: sensitive path]"),
                "key {key} must redact call: {}",
                pr.text
            );
            assert!(
                !pr.text.contains(".env"),
                "key {key} leaked .env: {}",
                pr.text
            );

            let tref = pairing.get(&(11 + (i as i64) * 2)).unwrap();
            assert!(tref.is_sensitive, "key {key} must mark ToolRef sensitive");
            assert_eq!(
                tref.display_path, None,
                "key {key} must NOT persist display_path"
            );
            assert_eq!(
                tref.line_range, None,
                "key {key} must NOT persist line_range"
            );
            assert_eq!(tref.summary, "[redacted: sensitive path]");
            let tref_json = serde_json::to_string(tref).unwrap();
            assert!(
                !tref_json.contains(".env"),
                "key {key} leaked into ToolRef JSON: {tref_json}"
            );

            let generic_step = RawStep {
                step_index: Some(11 + (i as i64) * 2),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: "PLAIN_CUSTOM_KEY=plain_value\nOTHER=12345".into(),
                ..Default::default()
            };
            let gr = render_step_with_options(
                &generic_step,
                2,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            );
            assert!(!gr.text.contains("PLAIN_CUSTOM_KEY"));
            assert!(!gr.text.contains("plain_value"));
            assert!(gr.text.contains("[redacted: sensitive path]"));
            assert!(!gr.masked);
        }

        // 2. Logical `..` obfuscation (`/repo/.env/sub/..`) caught even without disk file
        let obf_tc = RawToolCall {
            name: "read_file".into(),
            args: BTreeMap::from([(
                "file_path".into(),
                Value::String("\"/repo/.env/sub/..\"".into()),
            )]),
        };
        assert!(tool_targets_sensitive_path(&obf_tc, &globs));

        // 3. Unix symlink to `.env` (both existing and dangling) caught by canonical + read_link check
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let safe_alias = ws.join("safe_alias.txt");
            symlink(&env_file, &safe_alias).unwrap();
            let dangling_alias = ws.join("dangling_alias.txt");
            symlink(ws.join(".env.uncreated"), &dangling_alias).unwrap();

            for rel_or_abs in [
                "safe_alias.txt".to_string(),
                safe_alias.to_string_lossy().into_owned(),
                "dangling_alias.txt".to_string(),
            ] {
                let mut pairing = BTreeMap::new();
                let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
                let planner = RawStep {
                    step_index: Some(100),
                    step_type: "PLANNER_RESPONSE".into(),
                    status: "DONE".into(),
                    tool_calls: vec![RawToolCall {
                        name: "read_file".into(),
                        args: BTreeMap::from([(
                            "Path".into(),
                            Value::String(serde_json::to_string(&rel_or_abs).unwrap()),
                        )]),
                    }],
                    ..Default::default()
                };
                let opts = RenderOptions::live(Some(&ws), ReadFileRenderMode::Locator);
                let pr = render_step_with_options(
                    &planner,
                    1,
                    None,
                    &mut pairing,
                    &mut full_reader,
                    &cfg,
                    &globs,
                    opts,
                );
                assert!(
                    pr.text.contains("[redacted: sensitive path]"),
                    "{}",
                    pr.text
                );
                assert!(!pr.text.contains("safe_alias.txt"));
                assert!(!pr.text.contains("dangling_alias.txt"));

                let tref = pairing.get(&101).unwrap();
                assert!(tref.is_sensitive);
                assert_eq!(tref.display_path, None);
                let tref_json = serde_json::to_string(tref).unwrap();
                assert!(!tref_json.contains(".env"));
                assert!(!tref_json.contains("safe_alias"));
                assert!(!tref_json.contains("dangling_alias"));

                let generic_step = RawStep {
                    step_index: Some(101),
                    step_type: "GENERIC".into(),
                    status: "DONE".into(),
                    content: "PLAIN_SYMLINK_ENV_DATA=secret_plain".into(),
                    ..Default::default()
                };
                let gr = render_step_with_options(
                    &generic_step,
                    2,
                    None,
                    &mut pairing,
                    &mut full_reader,
                    &cfg,
                    &globs,
                    opts,
                );
                assert!(!gr.text.contains("PLAIN_SYMLINK_ENV_DATA"));
                assert!(gr.text.contains("[redacted: sensitive path]"));
            }
        }

        // 4. Non-sensitive ToolRef: workspace-relativized, capped at 160 B, line_range capped at 24 B
        let deep_name = format!("src/{}.rs", "segment_".repeat(30));
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let planner = RawStep {
            step_index: Some(200),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![
                RawToolCall {
                    name: "read_file".into(),
                    args: BTreeMap::from([
                        (
                            "Path".into(),
                            Value::String(
                                serde_json::to_string(&normal_file.to_string_lossy()).unwrap(),
                            ),
                        ),
                        ("StartLine".into(), Value::String("1".into())),
                        ("EndLine".into(), Value::String("200".into())),
                    ]),
                },
                RawToolCall {
                    name: "read_file".into(),
                    args: BTreeMap::from([
                        (
                            "Path".into(),
                            Value::String(serde_json::to_string(&deep_name).unwrap()),
                        ),
                        (
                            "StartLine".into(),
                            Value::String("123456789012345678".into()),
                        ),
                        ("EndLine".into(), Value::String("987654321098765432".into())),
                    ]),
                },
            ],
            ..Default::default()
        };
        let _ = render_step_with_options(
            &planner,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderOptions::live(Some(&ws), ReadFileRenderMode::Compact),
        );
        let t1 = pairing.get(&201).unwrap();
        assert!(!t1.is_sensitive);
        assert_eq!(t1.display_path.as_deref(), Some("src/normal.rs"));
        assert_eq!(t1.line_range.as_deref(), Some("L1-200"));

        let t2 = pairing.get(&202).unwrap();
        assert!(t2.display_path.as_ref().unwrap().len() <= TOOL_REF_DISPLAY_PATH_MAX_BYTES);
        assert!(t2.line_range.as_ref().unwrap().len() <= TOOL_REF_LINE_RANGE_MAX_BYTES);

        // 5a. Modern policy-matched ToolRef missing display_path NEVER guesses from truncated summary
        let policy_sha = compute_privacy_policy_sha256(&cfg);
        let mut no_display_pairing = BTreeMap::from([(
            301i64,
            ToolRef {
                name: "read_file".into(),
                summary: "src/normal.rs".into(),
                is_sensitive: false,
                is_daemon: false,
                display_path: None,
                line_range: None,
                privacy_policy_sha256: Some(policy_sha),
                ..ToolRef::default()
            },
        )]);
        let gen_legacy = RawStep {
            step_index: Some(301),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content: "L".repeat(3000),
            ..Default::default()
        };
        let gl = render_step_with_options(
            &gen_legacy,
            2,
            None,
            &mut no_display_pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderOptions::digest(Some(&ws), ReadFileRenderMode::Locator, None),
        );
        assert!(
            !gl.masked,
            "ToolRef missing display_path must stay verbatim without guessing from summary"
        );
        assert!(!gl.text.contains("src/normal.rs"));
        assert!(gl.text.contains(&"L".repeat(2000)));

        // 5b. MF3-2: Legacy ToolRef with `privacy_policy_sha256: None` and no source locator
        //     MUST fail closed with `[redacted: sensitive path]` when redact_path_globs is non-empty!
        let mut legacy_pairing = BTreeMap::from([(
            301i64,
            ToolRef {
                name: "read_file".into(),
                summary: "src/normal.rs".into(),
                is_sensitive: false,
                is_daemon: false,
                display_path: None,
                line_range: None,
                privacy_policy_sha256: None,
                ..ToolRef::default()
            },
        )]);
        let gl_legacy = render_step_with_options(
            &gen_legacy,
            2,
            None,
            &mut legacy_pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderOptions::digest(Some(&ws), ReadFileRenderMode::Locator, None),
        );
        assert!(
            gl_legacy.text.contains("[redacted: sensitive path]"),
            "MF3-2: legacy ToolRef without policy hash or source locator must fail closed:\n{}",
            gl_legacy.text
        );
        assert!(!gl_legacy.text.contains(&"L".repeat(100)));
    }

    #[test]
    fn s5_masking_funnel_enforces_exemptions_allowlist_confinement_and_in_digest_parity() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let ws_evil = tmp.path().join("ws-evil");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".agents/rules")).unwrap();
        fs::create_dir_all(&ws_evil).unwrap();

        let big_on_disk = "disk_bytes_padding_".repeat(500); // ~9,500 B on disk
        let confined_file = ws.join("src/service.rs");
        fs::write(&confined_file, &big_on_disk).unwrap();
        let evil_file = ws_evil.join("steal.rs");
        fs::write(&evil_file, "evil sibling content").unwrap();
        let agents_md = ws.join("AGENTS.md");
        fs::write(&agents_md, "RULE_CONTENT").unwrap();
        let rule_md = ws.join(".agents/rules/security.md");
        fs::write(&rule_md, "SECURITY_RULE_CONTENT").unwrap();
        let gemini_md = ws.join("GEMINI.md");
        fs::write(&gemini_md, "GEMINI_RULE_CONTENT").unwrap();
        let watchdog_md = ws.join("WATCHDOG.md");
        fs::write(&watchdog_md, "WATCHDOG_RULE_CONTENT").unwrap();

        #[cfg(unix)]
        let (escape_symlink, agents_symlink) = {
            use std::os::unix::fs::symlink;
            let esc = ws.join("src/escape_link.rs");
            symlink(&evil_file, &esc).unwrap();
            let ag = ws.join("src/doc_alias.txt");
            symlink(&agents_md, &ag).unwrap();
            (esc, ag)
        };

        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let body_3500 = format!("HEAD_MARKER_{}_TAIL_MARKER", "x".repeat(3500));

        let run_tool = |tool: &str,
                        arg_key: &str,
                        arg_val: &str,
                        gen_step: RawStep,
                        opts: RenderOptions<'_>| {
            let mut pairing = BTreeMap::new();
            let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
            let planner = RawStep {
                step_index: Some(10),
                step_type: "PLANNER_RESPONSE".into(),
                status: "DONE".into(),
                tool_calls: vec![RawToolCall {
                    name: tool.into(),
                    args: BTreeMap::from([
                        (
                            arg_key.into(),
                            Value::String(serde_json::to_string(arg_val).unwrap()),
                        ),
                        ("StartLine".into(), Value::String("1".into())),
                        ("EndLine".into(), Value::String("120".into())),
                    ]),
                }],
                ..Default::default()
            };
            let _ = render_step_with_options(
                &planner,
                1,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            );
            render_step_with_options(
                &gen_step,
                2,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            )
        };

        let done_gen = |content: String| RawStep {
            step_index: Some(11),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content,
            ..Default::default()
        };

        let live_locator = RenderOptions::live(Some(&ws), ReadFileRenderMode::Locator);
        let digest_opts = RenderOptions::digest(Some(&ws), ReadFileRenderMode::Compact, None);

        // 1. Eligible confined read_file & view_file -> Locator in BOTH live Locator and in_digest,
        //    reporting observed output bytes (NOT 9,500 B disk file size!).
        for (tool, key, opts) in [
            ("read_file", "Path", live_locator),
            ("view_file", "AbsolutePath", live_locator),
            ("read_file", "Path", digest_opts),
            ("view_file", "AbsolutePath", digest_opts),
        ] {
            let r = run_tool(
                tool,
                key,
                &confined_file.to_string_lossy(),
                done_gen(body_3500.clone()),
                opts,
            );
            assert!(r.masked, "{tool} should be locator-masked: {}", r.text);
            assert!(r.text.contains("content omitted"), "{}", r.text);
            assert!(
                r.text.contains(&format!(
                    "src/service.rs (L1-120, observed {} B)",
                    body_3500.len()
                )),
                "must show workspace-relative path + observed bytes (never disk size): {}",
                r.text
            );
            assert!(!r.text.contains(&big_on_disk.len().to_string()));
            assert!(r.locator_fallback.is_some());
        }

        // 2. Step 3: ERROR / INVALID / CANCELED / non-empty error_text -> verbatim even in digest
        for (status, err_val) in [
            ("ERROR", None),
            ("INVALID", None),
            ("CANCELED", None),
            ("DONE", Some(Value::String("partial failure".into()))),
        ] {
            let mut g = done_gen(body_3500.clone());
            g.status = status.into();
            g.error = err_val;
            let r = run_tool("read_file", "Path", "src/service.rs", g, digest_opts);
            assert!(!r.masked, "status={status} must stay verbatim in digest");
            assert!(r.text.contains("HEAD_MARKER_"));
            assert!(!r.text.contains("content omitted"));
        }

        // 3. Step 4 exemptions (checked under BOTH live Locator AND in_digest == true!):
        //    spilled output.txt, AGENTS.md, GEMINI.md, .agents/rules/*, WATCHDOG.md, upstream-truncated, binary/media
        let exempt_paths = vec![
            "/tmp/host-data/brain/conv-1/.system_generated/steps/42/output.txt".to_string(),
            r"C:\host-data\brain\c\.system_generated\steps\9\output.txt".to_string(),
            "AGENTS.md".to_string(),
            "GEMINI.md".to_string(),
            ".agents/rules/security.md".to_string(),
            "WATCHDOG.md".to_string(),
        ];
        for path in exempt_paths {
            for opts in [live_locator, digest_opts] {
                let r = run_tool(
                    "read_file",
                    "Path",
                    &path,
                    done_gen(body_3500.clone()),
                    opts,
                );
                assert!(
                    !r.masked,
                    "exempt path '{path}' MUST NOT be masked (in_digest={}): {}",
                    opts.in_digest, r.text
                );
                assert!(r.text.contains("HEAD_MARKER_"));
                assert!(!r.text.contains("content omitted"));
            }
        }
        #[cfg(unix)]
        {
            // Symlink inside workspace pointing to AGENTS.md is ALSO exempt!
            let r = run_tool(
                "read_file",
                "Path",
                &agents_symlink.to_string_lossy(),
                done_gen(body_3500.clone()),
                digest_opts,
            );
            assert!(
                !r.masked,
                "symlink to AGENTS.md must stay exempt: {}",
                r.text
            );
        }

        // Upstream truncated (`truncated_fields` or text marker) -> exempt even in digest
        let mut g_trunc = done_gen(body_3500.clone());
        g_trunc.truncated_fields = vec!["content".into()];
        assert!(!run_tool("read_file", "Path", "src/service.rs", g_trunc, digest_opts).masked);
        let g_byte_lim = done_gen(format!(
            "Partial read truncated by the byte limit.\n{body_3500}"
        ));
        assert!(
            !run_tool(
                "read_file",
                "Path",
                "src/service.rs",
                g_byte_lim,
                digest_opts
            )
            .masked
        );

        // Media / binary -> exempt even in digest
        let mut g_media = done_gen(body_3500.clone());
        g_media.media = vec![Value::String("img".into())];
        assert!(!run_tool("read_file", "Path", "src/service.rs", g_media, digest_opts).masked);
        let g_bin = done_gen(format!(
            "Showing binary file of type image/png\n{body_3500}"
        ));
        assert!(!run_tool("read_file", "Path", "src/service.rs", g_bin, digest_opts).masked);

        // 4. Step 5 allowlist: grep_search / find_by_name / list_dir NEVER locator-masked!
        for (tool, key) in [
            ("grep_search", "SearchPath"),
            ("find_by_name", "SearchPath"),
            ("list_dir", "DirectoryPath"),
        ] {
            for opts in [live_locator, digest_opts] {
                let r = run_tool(tool, key, "src", done_gen(body_3500.clone()), opts);
                assert!(!r.masked, "{tool} must NEVER be masked: {}", r.text);
                assert!(!r.text.contains("content omitted"));
                assert!(r.text.contains("HEAD_MARKER_"));
            }
        }

        // 5. Step 6 component-based confinement + missing/deleted/modified/replay(None):
        //    NONE of these may emit Locator (they fall back to Compact when shorter)!
        #[allow(unused_mut)]
        let mut rejected_paths = vec![
            evil_file.to_string_lossy().into_owned(), // sibling prefix `/ws-evil`!
            "../ws-evil/steal.rs".to_string(),
            r"..\ws-evil\steal.rs".to_string(),
            r"C:\ws\src\service.rs".to_string(),
            r"\\server\share\service.rs".to_string(),
            "src/does_not_exist.rs".to_string(),
            "src".to_string(), // directory, not regular file
        ];
        #[cfg(unix)]
        rejected_paths.push(escape_symlink.to_string_lossy().into_owned());

        for bad_path in rejected_paths {
            for opts in [live_locator, digest_opts] {
                let r = run_tool(
                    "read_file",
                    "Path",
                    &bad_path,
                    done_gen(body_3500.clone()),
                    opts,
                );
                assert!(
                    !r.text.contains("content omitted"),
                    "rejected path '{bad_path}' MUST NOT emit Locator (in_digest={}): {}",
                    opts.in_digest,
                    r.text
                );
                // Falls back to Compact (strictly shorter for 3500 B body)
                assert!(r.masked, "should fall back to Compact: {}", r.text);
                assert!(r.text.contains("HEAD_MARKER_"));
                assert!(r.text.contains("_TAIL_MARKER"));
            }
        }

        // Transcript-only replay (`workspace_root = None`) NEVER emits Locator!
        let replay_none = RenderOptions::live(None, ReadFileRenderMode::Locator);
        let r_replay = run_tool(
            "read_file",
            "Path",
            &confined_file.to_string_lossy(),
            done_gen(body_3500.clone()),
            replay_none,
        );
        assert!(!r_replay.text.contains("content omitted"));
        assert!(r_replay.masked);
        assert!(r_replay.text.contains("HEAD_MARKER_"));

        // Modified in same turn (`modified_paths`) NEVER emits Locator (falls back to Compact)!
        let modified = BTreeSet::from(["src/service.rs".to_string()]);
        let mod_opts = live_locator.with_modified_paths(Some(&modified));
        let r_mod = run_tool(
            "read_file",
            "Path",
            &confined_file.to_string_lossy(),
            done_gen(body_3500.clone()),
            mod_opts,
        );
        assert!(!r_mod.text.contains("content omitted"));
        assert!(r_mod.masked);
        assert!(r_mod.text.contains("HEAD_MARKER_"));
    }

    #[test]
    fn s8_compact_only_when_shorter_around_1624_and_evidence_preservation_fixture() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/service.rs"), "short disk placeholder").unwrap();
        fs::write(ws.join("AGENTS.md"), "rule doc placeholder").unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();

        let render_mode = |path: &str, content: &str, mode: ReadFileRenderMode| {
            let mut pairing = BTreeMap::new();
            let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
            let planner = RawStep {
                step_index: Some(20),
                step_type: "PLANNER_RESPONSE".into(),
                status: "DONE".into(),
                tool_calls: vec![RawToolCall {
                    name: "read_file".into(),
                    args: BTreeMap::from([
                        (
                            "Path".into(),
                            Value::String(serde_json::to_string(path).unwrap()),
                        ),
                        ("StartLine".into(), Value::String("1".into())),
                        ("EndLine".into(), Value::String("140".into())),
                    ]),
                }],
                ..Default::default()
            };
            let opts = RenderOptions::live(Some(&ws), mode);
            let _ = render_step_with_options(
                &planner,
                1,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            );
            let generic_step = RawStep {
                step_index: Some(21),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: content.to_string(),
                ..Default::default()
            };
            render_step_with_options(
                &generic_step,
                2,
                None,
                &mut pairing,
                &mut full_reader,
                &cfg,
                &globs,
                opts,
            )
        };

        // 1. Sweep sizes around 1,624 B: Compact MUST NEVER exceed Full byte length!
        for size in [
            100usize, 512, 1000, 1500, 1600, 1624, 1656, 1700, 1740, 1780, 1820, 1900, 2200, 3100,
            4500,
        ] {
            let payload = "a".repeat(size);
            let full_r = render_mode("src/service.rs", &payload, ReadFileRenderMode::Full);
            let compact_r = render_mode("src/service.rs", &payload, ReadFileRenderMode::Compact);
            assert!(
                compact_r.text.len() <= full_r.text.len(),
                "Compact bloated output at size={size}: compact={} > full={}",
                compact_r.text.len(),
                full_r.text.len()
            );
            if size <= 1740 {
                assert!(
                    !compact_r.masked,
                    "size={size} around 1,624 B must stay full (not bloated by marker+header)"
                );
                assert_eq!(compact_r.text, full_r.text);
            }
            if size >= 2200 {
                assert!(
                    compact_r.masked && compact_r.text.len() < full_r.text.len(),
                    "size={size} must activate strictly-shorter Compact mode"
                );
                assert!(compact_r.text.contains(&format!(
                    "← read_file [DONE] src/service.rs (L1-140, observed {size} B):"
                )));
            }
        }

        // 2. Sanitized evidence-preservation regression fixture:
        //    head invariant + elided middle boilerplate + tail defect return path (~4,200 B).
        let head = "// INVARIANT: verify HMAC signature before mutating session state\npub fn handle_request(req: &Request) -> Result<(), Error> {\n";
        let middle = "    let _padding_helper = compute_normalized_header_value(req);\n".repeat(55);
        let tail = "\n    // Final commit path\n    if let Err(_write_err) = persist_record(req) {\n        return Ok(()); // DEFECT: swallows persistence error silently\n    }\n    Ok(())\n}\n";
        let fixture = format!("{head}{middle}{tail}");
        assert!(fixture.len() > 3500);

        let full_fix = render_mode("src/service.rs", &fixture, ReadFileRenderMode::Full);
        let compact_fix = render_mode("src/service.rs", &fixture, ReadFileRenderMode::Compact);
        assert!(compact_fix.masked);
        assert!(compact_fix.text.len() < full_fix.text.len());
        assert!(
            compact_fix
                .text
                .contains("verify HMAC signature before mutating session state")
        );
        assert!(
            compact_fix
                .text
                .contains("DEFECT: swallows persistence error silently")
        );
        assert!(compact_fix.text.contains("omitted text is UNKNOWN"));
        assert!(compact_fix.text.contains(&format!(
            "← read_file [DONE] src/service.rs (L1-140, observed {} B):",
            fixture.trim().len()
        )));

        // 3. Rule doc fixture (`AGENTS.md`): critical rule at ~1,500 B offset stays visible because
        //    rule docs are exempt from Compact 1024+600 B masking (retaining full 2048+1024 B)!
        let rule_mid = format!(
            "{}\nCRITICAL_MID_RULE: never bypass workspace sanitization\n{}",
            "# Project Rules\n".repeat(90), // ~1,440 B
            "- trailing guideline\n".repeat(120),
        );
        let agents_r = render_mode("AGENTS.md", &rule_mid, ReadFileRenderMode::Compact);
        assert!(!agents_r.masked);
        assert!(agents_r.text.contains("CRITICAL_MID_RULE"));
    }

    #[test]
    fn deep_over_160b_exempt_paths_stay_verbatim_and_legacy_tool_ref_deserializes() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let deep_rel_dir = format!(
            "packages/{}",
            (0..12)
                .map(|i| format!("nested_component_{i:02}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        assert!(
            deep_rel_dir.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES,
            "test dir must exceed 160 B: {}",
            deep_rel_dir.len()
        );
        fs::create_dir_all(ws.join(&deep_rel_dir)).unwrap();

        let deep_agents = ws.join(&deep_rel_dir).join("AGENTS.md");
        fs::write(&deep_agents, "DEEP_AGENTS_DISK_CONTENT").unwrap();
        let deep_agents_rel = format!("{deep_rel_dir}/AGENTS.md");
        assert!(deep_agents_rel.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES);

        let deep_spilled = format!(
            "/tmp/antigravity/{}/.system_generated/steps/99/output.txt",
            "conversation_prefix_segment_".repeat(7)
        );
        assert!(deep_spilled.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES);

        let deep_rules = format!("{deep_rel_dir}/.agents/rules/security.md");
        assert!(deep_rules.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES);

        #[cfg(unix)]
        let (symlink_to_deep_agents, deep_dangling_agents_symlink) = {
            use std::os::unix::fs::symlink;
            // Short symlink resolving to a >160 B canonical `AGENTS.md` (so canonicalized
            // `display_path` itself gets truncated to 160 B with "...").
            let short_link = ws.join("alias_to_deep_agents.txt");
            symlink(&deep_agents, &short_link).unwrap();
            // Deep >160 B dangling symlink pointing to `AGENTS.md`.
            let dangling = ws.join(&deep_rel_dir).join("dangling_alias.txt");
            symlink("nonexistent_dir/AGENTS.md", &dangling).unwrap();
            (short_link, dangling)
        };

        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let body = format!(
            "{}\nCRITICAL_DEEP_RULE_AT_MID_OFFSET\n{}",
            "# Deep Rule Header\n".repeat(75), // ~1,425 B (elided under 1024+600 B Compact, visible under 2048+1024 B Full)
            "- trailing item\n".repeat(140),
        );
        assert!(body.len() > 3500);

        let live_compact = RenderOptions::live(Some(&ws), ReadFileRenderMode::Compact);
        let live_locator = RenderOptions::live(Some(&ws), ReadFileRenderMode::Locator);
        let digest_opts = RenderOptions::digest(Some(&ws), ReadFileRenderMode::Locator, None);

        #[allow(unused_mut)]
        let mut cases: Vec<(&str, String)> = vec![
            (
                "deep AGENTS.md (abs)",
                deep_agents.to_string_lossy().into_owned(),
            ),
            ("deep AGENTS.md (rel)", deep_agents_rel),
            ("deep spilled output.txt", deep_spilled),
            ("deep .agents/rules", deep_rules),
        ];
        #[cfg(unix)]
        {
            cases.push((
                "symlink to deep AGENTS.md",
                symlink_to_deep_agents.to_string_lossy().into_owned(),
            ));
            cases.push((
                "deep dangling symlink to AGENTS.md",
                deep_dangling_agents_symlink.to_string_lossy().into_owned(),
            ));
        }

        for (label, path) in cases {
            for opts in [live_compact, live_locator, digest_opts] {
                let mut pairing = BTreeMap::new();
                let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
                let planner = RawStep {
                    step_index: Some(40),
                    step_type: "PLANNER_RESPONSE".into(),
                    status: "DONE".into(),
                    tool_calls: vec![RawToolCall {
                        name: "read_file".into(),
                        args: BTreeMap::from([
                            (
                                "Path".into(),
                                Value::String(serde_json::to_string(&path).unwrap()),
                            ),
                            ("StartLine".into(), Value::String("1".into())),
                            ("EndLine".into(), Value::String("250".into())),
                        ]),
                    }],
                    ..Default::default()
                };
                let _ = render_step_with_options(
                    &planner,
                    1,
                    None,
                    &mut pairing,
                    &mut full_reader,
                    &cfg,
                    &globs,
                    opts,
                );
                let tref = pairing.get(&41).unwrap();
                let dp = tref.display_path.as_deref().unwrap();
                assert!(
                    dp.len() <= TOOL_REF_DISPLAY_PATH_MAX_BYTES && dp.ends_with("..."),
                    "{label}: expected truncated display_path <= 160 B ending in '...', got {dp:?}"
                );
                assert!(
                    tref.is_masking_exempt,
                    "{label}: ToolRef.is_masking_exempt must be computed before 160 B truncation"
                );
                assert!(
                    !is_exempt_read_file_path(dp, opts.workspace_root),
                    "{label}: truncated display_path {dp:?} should no longer match suffix alone"
                );

                let generic_step = RawStep {
                    step_index: Some(41),
                    step_type: "GENERIC".into(),
                    status: "DONE".into(),
                    content: body.clone(),
                    ..Default::default()
                };
                let r = render_step_with_options(
                    &generic_step,
                    2,
                    None,
                    &mut pairing,
                    &mut full_reader,
                    &cfg,
                    &globs,
                    opts,
                );
                assert!(
                    !r.masked,
                    "{label} (in_digest={}, mode={:?}) must stay verbatim (unmasked): {}",
                    opts.in_digest, opts.read_file_render, r.text
                );
                assert!(
                    r.text.contains("CRITICAL_DEEP_RULE_AT_MID_OFFSET"),
                    "{label} (in_digest={}, mode={:?}) lost mid-file content: {}",
                    opts.in_digest,
                    opts.read_file_render,
                    r.text
                );
                assert!(
                    !r.text.contains("content omitted"),
                    "{label} (in_digest={}, mode={:?}) must never emit Locator: {}",
                    opts.in_digest,
                    opts.read_file_render,
                    r.text
                );
            }
        }

        // Backwards compatibility: legacy ToolRef JSON without `is_masking_exempt` deserializes
        // to `false` (and `privacy_policy_sha256` to `None`).
        // - Under MF3-2, when `redact_path_globs` is non-empty and `privacy_policy_sha256` is
        //   `None` without a verifiable source locator, rendering MUST fail closed!
        // - When policy matches (or globs are empty), short exempt `display_path` values still
        //   remain exempt from masking via the fallback check!
        let legacy_json = r#"{"name":"read_file","summary":"AGENTS.md","is_sensitive":false,"is_daemon":false,"display_path":"AGENTS.md"}"#;
        let legacy_ref: ToolRef = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy_ref.is_masking_exempt);
        assert_eq!(legacy_ref.display_path.as_deref(), Some("AGENTS.md"));
        assert!(legacy_ref.privacy_policy_sha256.is_none());
        assert!(
            !serde_json::to_string(&legacy_ref)
                .unwrap()
                .contains("is_masking_exempt")
        );

        let generic_legacy = RawStep {
            step_index: Some(51),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content: body,
            ..Default::default()
        };
        let mut legacy_pairing_fail_closed = BTreeMap::from([(51i64, legacy_ref.clone())]);
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let gl_closed = render_step_with_options(
            &generic_legacy,
            2,
            None,
            &mut legacy_pairing_fail_closed,
            &mut full_reader,
            &cfg,
            &globs,
            digest_opts,
        );
        assert!(
            gl_closed.text.contains("[redacted: sensitive path]"),
            "MF3-2: legacy ToolRef lacking privacy_policy_sha256 + source locator must fail closed: {}",
            gl_closed.text
        );

        let mut policy_matched_ref = legacy_ref;
        policy_matched_ref.privacy_policy_sha256 = Some(compute_privacy_policy_sha256(&cfg));
        let mut matched_pairing = BTreeMap::from([(51i64, policy_matched_ref)]);
        let gl = render_step_with_options(
            &generic_legacy,
            2,
            None,
            &mut matched_pairing,
            &mut full_reader,
            &cfg,
            &globs,
            digest_opts,
        );
        assert!(
            !gl.masked && gl.text.contains("CRITICAL_DEEP_RULE_AT_MID_OFFSET"),
            "policy-matched ToolRef with short AGENTS.md display_path must remain exempt: {}",
            gl.text
        );
    }

    #[test]
    fn sf7_and_mf8_truncated_display_paths_legacy_truncated_overflow_and_distinct_sensitive_keys() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let deep_dir = format!(
            "packages/{}",
            (0..12)
                .map(|i| format!("nested_component_{i:02}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        fs::create_dir_all(ws.join(&deep_dir)).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();

        let deep_a = ws.join(&deep_dir).join("service_alpha.rs");
        let deep_b = ws.join(&deep_dir).join("service_beta.rs");
        let short_file = ws.join("src/normal.rs");
        fs::write(&deep_a, "alpha on disk").unwrap();
        fs::write(&deep_b, "beta on disk").unwrap();
        fs::write(&short_file, "normal on disk").unwrap();
        let deep_a_rel = format!("{deep_dir}/service_alpha.rs");
        let deep_b_rel = format!("{deep_dir}/service_beta.rs");
        assert!(deep_a_rel.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES);
        assert!(deep_b_rel.len() > TOOL_REF_DISPLAY_PATH_MAX_BYTES);

        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let body = format!(
            "{}\nMID_CONTENT_MARKER_FOR_SF7\n{}",
            "H".repeat(1300),
            "T".repeat(2200)
        );

        // 1. New >160 B non-exempt file: sets display_path_truncated=true, NEVER emits Locator
        //    (falls back to Compact without feeding truncated "..." path to resolve_confined_workspace_file!)
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let planner = RawStep {
            step_index: Some(60),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![RawToolCall {
                name: "read_file".into(),
                args: BTreeMap::from([(
                    "Path".into(),
                    Value::String(serde_json::to_string(&deep_a_rel).unwrap()),
                )]),
            }],
            ..Default::default()
        };
        let loc_opts = RenderOptions::live(Some(&ws), ReadFileRenderMode::Locator);
        let _ = render_step_with_options(
            &planner,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            loc_opts,
        );
        let (tref_truncated, tref_exempt, tref_dp) = {
            let tref = pairing.get(&61).unwrap();
            (
                tref.display_path_truncated,
                tref.is_masking_exempt,
                tref.display_path.clone().unwrap(),
            )
        };
        assert!(tref_truncated);
        assert!(!tref_exempt);
        let r_deep = render_step_with_options(
            &RawStep {
                step_index: Some(61),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: body.clone(),
                ..Default::default()
            },
            2,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            loc_opts,
        );
        assert!(
            !r_deep.text.contains("content omitted"),
            "truncated >160 B display_path must NEVER emit Locator: {}",
            r_deep.text
        );
        assert!(
            r_deep.masked,
            "new non-exempt truncated path falls back to Compact"
        );

        // 2a. MF3-2: Legacy pre-upgrade ToolRef with truncated display_path ("..."),
        //     `display_path_truncated=false`, and `privacy_policy_sha256=None` (no source locator)
        //     MUST fail closed with `[redacted: sensitive path]` when `redact_path_globs` is non-empty!
        let legacy_trunc_json = format!(
            r#"{{"name":"read_file","summary":"packages/...","is_sensitive":false,"is_daemon":false,"display_path":{}}}"#,
            serde_json::to_string(&tref_dp).unwrap()
        );
        let legacy_trunc_ref: ToolRef = serde_json::from_str(&legacy_trunc_json).unwrap();
        assert!(!legacy_trunc_ref.display_path_truncated);
        assert!(!legacy_trunc_ref.is_masking_exempt);
        assert!(legacy_trunc_ref.privacy_policy_sha256.is_none());
        let mut legacy_pairing_closed = BTreeMap::from([(71i64, legacy_trunc_ref.clone())]);
        let r_legacy_closed = render_step_with_options(
            &RawStep {
                step_index: Some(71),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: body.clone(),
                ..Default::default()
            },
            2,
            None,
            &mut legacy_pairing_closed,
            &mut full_reader,
            &cfg,
            &globs,
            loc_opts,
        );
        assert!(
            r_legacy_closed.text.contains("[redacted: sensitive path]"),
            "MF3-2: legacy truncated ToolRef without policy/locator must fail closed: {}",
            r_legacy_closed.text
        );

        // 2b. When policy matches (or globs are empty), `display_path_truncated=false` + `"..."`
        //     still refuses masking and falls back conservatively to verbatim!
        let mut policy_matched_trunc = legacy_trunc_ref;
        policy_matched_trunc.privacy_policy_sha256 = Some(compute_privacy_policy_sha256(&cfg));
        let mut legacy_pairing = BTreeMap::from([(71i64, policy_matched_trunc)]);
        let r_legacy = render_step_with_options(
            &RawStep {
                step_index: Some(71),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: body.clone(),
                ..Default::default()
            },
            2,
            None,
            &mut legacy_pairing,
            &mut full_reader,
            &cfg,
            &globs,
            loc_opts,
        );
        assert!(
            !r_legacy.masked && r_legacy.text.contains("MID_CONTENT_MARKER_FOR_SF7"),
            "policy-matched truncated ToolRef without display_path_truncated flag must stay verbatim: {}",
            r_legacy.text
        );

        // 3. `modified_paths_overflowed = true` disables Locator even for short unmodified confined file
        let mut p_short = BTreeMap::new();
        let planner_short = RawStep {
            step_index: Some(80),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![RawToolCall {
                name: "read_file".into(),
                args: BTreeMap::from([("Path".into(), Value::String("\"src/normal.rs\"".into()))]),
            }],
            ..Default::default()
        };
        let ov_opts = loc_opts.with_modified_paths_overflowed(true);
        let _ = render_step_with_options(
            &planner_short,
            1,
            None,
            &mut p_short,
            &mut full_reader,
            &cfg,
            &globs,
            ov_opts,
        );
        let r_ov = render_step_with_options(
            &RawStep {
                step_index: Some(81),
                step_type: "GENERIC".into(),
                status: "DONE".into(),
                content: body,
                ..Default::default()
            },
            2,
            None,
            &mut p_short,
            &mut full_reader,
            &cfg,
            &globs,
            ov_opts,
        );
        assert!(
            !r_ov.text.contains("content omitted"),
            "overflowed modified_paths must disable Locator: {}",
            r_ov.text
        );
        assert!(r_ov.masked, "should fall back to Compact when overflowed");

        // 4. Distinct >160 B edit targets sharing identical 157 B prefix produce distinct
        //    non-truncated sha256 modified keys AND distinct EditLedgerTarget dedup_keys!
        let tc_a = RawToolCall {
            name: "edit_file".into(),
            args: BTreeMap::from([(
                "Path".into(),
                Value::String(serde_json::to_string(&deep_a_rel).unwrap()),
            )]),
        };
        let tc_b = RawToolCall {
            name: "edit_file".into(),
            args: BTreeMap::from([(
                "Path".into(),
                Value::String(serde_json::to_string(&deep_b_rel).unwrap()),
            )]),
        };
        let mod_a = extract_non_sensitive_edit_paths(&tc_a, Some(&ws), &globs);
        let mod_b = extract_non_sensitive_edit_paths(&tc_b, Some(&ws), &globs);
        assert_eq!(mod_a.len(), 1);
        assert_eq!(mod_b.len(), 1);
        assert!(mod_a[0].starts_with("sha256:"));
        assert!(mod_b[0].starts_with("sha256:"));
        assert_ne!(mod_a[0], mod_b[0]);

        let led_a = extract_edit_ledger_targets_in_workspace(&tc_a, Some(&ws), &globs);
        let led_b = extract_edit_ledger_targets_in_workspace(&tc_b, Some(&ws), &globs);
        assert_ne!(led_a[0].dedup_key, led_b[0].dedup_key);
        assert_eq!(led_a[0].display_label, led_b[0].display_label); // same 160 B prefix, distinct keys!

        // 5. Distinct sensitive edit targets (.env vs secrets.pem) produce distinct sensitive dedup_keys
        let sens_a = RawToolCall {
            name: "edit_file".into(),
            args: BTreeMap::from([("Path".into(), Value::String("\".env\"".into()))]),
        };
        let sens_b = RawToolCall {
            name: "edit_file".into(),
            args: BTreeMap::from([("Path".into(), Value::String("\"secrets.pem\"".into()))]),
        };
        let s_led_a = extract_edit_ledger_targets_in_workspace(&sens_a, Some(&ws), &globs);
        let s_led_b = extract_edit_ledger_targets_in_workspace(&sens_b, Some(&ws), &globs);
        assert_eq!(s_led_a[0].display_label, "[redacted: sensitive path]");
        assert_eq!(s_led_b[0].display_label, "[redacted: sensitive path]");
        assert_ne!(s_led_a[0].dedup_key, s_led_b[0].dedup_key);
    }

    #[test]
    fn mf_r4a_apply_patch_extracts_both_unified_diff_old_and_new_paths_even_with_star_headers() {
        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();

        // 1. Sensitive old -> benign new unified diff MUST extract BOTH paths and trigger
        //    whole-call redaction (never dropping `---` old path when `+++` is non-/dev/null).
        let sens_old_to_benign_new = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "patch".into(),
                Value::String(
                    "--- a/.env\n+++ b/src/benign.rs\n@@ -1 +1 @@\n-SECRET=1\n+BENIGN=2\n".into(),
                ),
            )]),
        };
        let extracted = extract_apply_patch_paths(&sens_old_to_benign_new);
        assert!(extracted.contains(&".env".to_string()), "{extracted:?}");
        assert!(
            extracted.contains(&"src/benign.rs".to_string()),
            "{extracted:?}"
        );
        assert!(tool_targets_sensitive_path(&sens_old_to_benign_new, &globs));
        assert_eq!(
            extract_edit_targets(&sens_old_to_benign_new, &globs),
            vec!["[redacted: sensitive path]"]
        );
        assert!(extract_non_sensitive_edit_paths(&sens_old_to_benign_new, None, &globs).is_empty());

        // Rendering the PLANNER_RESPONSE + GENERIC redacts both sides cleanly
        let step_call = RawStep {
            step_index: Some(10),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![sens_old_to_benign_new],
            ..RawStep::default()
        };
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let r_call = render_step_with_options(
            &step_call,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderOptions::live(None, cfg.read_file_render),
        );
        assert!(r_call.text.contains("[redacted: sensitive path]"));
        assert!(!r_call.text.contains("src/benign.rs"));
        assert!(!r_call.text.contains("SECRET=1"));
        assert!(pairing.get(&11).unwrap().is_sensitive);
        assert!(pairing.get(&11).unwrap().display_path.is_none());

        // 2. Mixed `*** Update File:` + unified diff headers MUST NOT skip unified diff scanning!
        let mixed_star_and_udiff = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "patch".into(),
                Value::String(
                    "*** Begin Patch\n*** Update File: src/safe.rs\n@@\n--- a/secrets.pem\n+++ b/src/renamed.rs\n*** End Patch\n"
                        .into(),
                ),
            )]),
        };
        let mixed_paths = extract_apply_patch_paths(&mixed_star_and_udiff);
        assert!(
            mixed_paths.contains(&"src/safe.rs".to_string()),
            "{mixed_paths:?}"
        );
        assert!(
            mixed_paths.contains(&"secrets.pem".to_string()),
            "{mixed_paths:?}"
        );
        assert!(
            mixed_paths.contains(&"src/renamed.rs".to_string()),
            "{mixed_paths:?}"
        );
        assert!(tool_targets_sensitive_path(&mixed_star_and_udiff, &globs));
        assert_eq!(
            extract_edit_targets(&mixed_star_and_udiff, &globs),
            vec!["[redacted: sensitive path]"]
        );
        assert!(extract_non_sensitive_edit_paths(&mixed_star_and_udiff, None, &globs).is_empty());

        // 3. `/dev/null` continues to be omitted cleanly
        let add_only = RawToolCall {
            name: "apply_patch".into(),
            args: BTreeMap::from([(
                "diff".into(),
                Value::String("--- /dev/null\n+++ b/src/brand_new.rs\n".into()),
            )]),
        };
        assert_eq!(
            extract_apply_patch_paths(&add_only),
            vec!["src/brand_new.rs"]
        );
    }

    #[test]
    fn mf_r4b_workspace_relative_glob_matches_absolute_paths_consistently() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(ws.join("vault")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(outside.join("vault")).unwrap();
        let abs_secret = ws.join("vault/secret.txt");
        let abs_future = ws.join("vault/new_secret.txt");
        let abs_safe = ws.join("src/main.rs");
        let abs_outside = outside.join("vault/other.txt");
        fs::write(&abs_secret, "PLAIN_VAULT_TEXT_NOT_REGEX_SECRET").unwrap();
        fs::write(&abs_safe, "fn main() {}").unwrap();
        fs::write(&abs_outside, "outside").unwrap();

        let mut cfg = Config::default();
        cfg.redact_path_globs.push("vault/**".into());
        let globs = cfg.build_redact_globset();

        // Workspace-relative glob `vault/**` MUST match absolute paths inside `ws`
        assert!(is_sensitive_candidate_path(
            &abs_secret.to_string_lossy(),
            Some(&ws),
            &globs
        ));
        assert!(is_sensitive_candidate_path(
            &abs_future.to_string_lossy(),
            Some(&ws),
            &globs
        ));
        assert!(is_sensitive_candidate_path(
            &format!("{}/src/../vault/secret.txt", ws.display()),
            Some(&ws),
            &globs
        ));
        assert!(!is_sensitive_candidate_path(
            &abs_safe.to_string_lossy(),
            Some(&ws),
            &globs
        ));
        assert!(!is_sensitive_candidate_path(
            &abs_outside.to_string_lossy(),
            Some(&ws),
            &globs
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_existing = ws.join("safe_alias.txt");
            symlink(ws.join("vault/secret.txt"), &link_existing).unwrap();
            assert!(is_sensitive_candidate_path(
                &link_existing.to_string_lossy(),
                Some(&ws),
                &globs
            ));
            let link_dangling = ws.join("dangling_alias.txt");
            symlink("vault/nonexistent.txt", &link_dangling).unwrap();
            assert!(is_sensitive_candidate_path(
                &link_dangling.to_string_lossy(),
                Some(&ws),
                &globs
            ));
        }

        // Full render_step_with_options consistency: `is_sensitive = true` AND `display_path = None`
        // AND paired GENERIC output is redacted instead of falling back to verbatim!
        let compact = tmp.path().join("transcript.jsonl");
        let step_call = RawStep {
            step_index: Some(20),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![RawToolCall {
                name: "read_file".into(),
                args: BTreeMap::from([(
                    "Path".into(),
                    Value::String(serde_json::to_string(&abs_secret.to_string_lossy()).unwrap()),
                )]),
            }],
            ..RawStep::default()
        };
        let step_res = RawStep {
            step_index: Some(21),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content: "PLAIN_VAULT_TEXT_NOT_REGEX_SECRET".into(),
            ..RawStep::default()
        };
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let opts = RenderOptions::live(Some(&ws), cfg.read_file_render);
        let r_call = render_step_with_options(
            &step_call,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            opts,
        );
        let tref = pairing.get(&21).expect("paired ToolRef");
        assert!(tref.is_sensitive, "must set is_sensitive = true");
        assert!(tref.display_path.is_none(), "must set display_path = None");
        assert_eq!(tref.summary, "[redacted: sensitive path]");
        assert!(!r_call.text.contains("vault/secret.txt"));

        let r_res = render_step_with_options(
            &step_res,
            2,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            opts,
        );
        assert!(r_res.text.contains("[redacted: sensitive path]"));
        assert!(!r_res.text.contains("PLAIN_VAULT_TEXT_NOT_REGEX_SECRET"));
    }

    #[test]
    fn sf_r8_inline_task_exit_code_ignores_arbitrary_progress_body_mentions() {
        assert_eq!(
            detect_command_body_verdict(
                "[Message] sender=conv/task-4 content=worker progress: helper subprocess exited with code 0; continuing phase 2"
            ),
            CommandBodyVerdict::Inconclusive
        );
        assert_eq!(
            detect_command_body_verdict(
                "[Message] sender=conv/task-4 content=Task finished with result: Exit code: 0"
            ),
            CommandBodyVerdict::ExplicitSuccess
        );
        assert_eq!(
            detect_command_body_verdict(
                "[Message] sender=conv/task-4 content=Task finished with result: Command exited with code 1"
            ),
            CommandBodyVerdict::Failed { exit_code: Some(1) }
        );
    }

    #[cfg(unix)]
    #[test]
    fn mf3_4_reverse_symlink_vault_link_to_public_matches_vault_glob_and_redacts_in_render() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("vault")).unwrap();
        fs::create_dir_all(ws.join("public")).unwrap();
        let public_ok = ws.join("public/ok.txt");
        fs::write(&public_ok, "PUBLIC_OK_THROUGH_VAULT_LINK_SENTINEL").unwrap();
        let reverse_link = ws.join("vault/link");
        symlink(&public_ok, &reverse_link).unwrap();

        let vault_secret = ws.join("vault/secret.txt");
        fs::write(&vault_secret, "VAULT_SECRET_SENTINEL").unwrap();
        let forward_link = ws.join("public/alias");
        symlink(&vault_secret, &forward_link).unwrap();

        let mut cfg = Config::default();
        cfg.redact_path_globs.push("vault/**".into());
        let globs = cfg.build_redact_globset();

        // Both reverse symlink (/ws/vault/link -> /ws/public/ok.txt) AND forward symlink
        // (/ws/public/alias -> /ws/vault/secret.txt) MUST match `vault/**`!
        assert!(is_sensitive_candidate_path(
            &reverse_link.to_string_lossy(),
            Some(&ws),
            &globs
        ));
        assert!(is_sensitive_candidate_path(
            &forward_link.to_string_lossy(),
            Some(&ws),
            &globs
        ));
        assert!(!is_sensitive_candidate_path(
            &public_ok.to_string_lossy(),
            Some(&ws),
            &globs
        ));

        let compact = tmp.path().join("transcript.jsonl");
        let step_call = RawStep {
            step_index: Some(10),
            step_type: "PLANNER_RESPONSE".into(),
            status: "DONE".into(),
            tool_calls: vec![RawToolCall {
                name: "read_file".into(),
                args: BTreeMap::from([(
                    "Path".into(),
                    Value::String(serde_json::to_string(&reverse_link.to_string_lossy()).unwrap()),
                )]),
            }],
            ..RawStep::default()
        };
        let step_res = RawStep {
            step_index: Some(11),
            step_type: "GENERIC".into(),
            status: "DONE".into(),
            content: "PUBLIC_OK_THROUGH_VAULT_LINK_SENTINEL".into(),
            ..RawStep::default()
        };
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let opts = RenderOptions::live(Some(&ws), cfg.read_file_render);
        let r_call = render_step_with_options(
            &step_call,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            opts,
        );
        assert!(r_call.text.contains("[redacted: sensitive path]"));
        assert!(!r_call.text.contains("vault/link"));
        assert!(pairing.get(&11).unwrap().is_sensitive);
        assert!(pairing.get(&11).unwrap().display_path.is_none());

        let r_res = render_step_with_options(
            &step_res,
            2,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            opts,
        );
        assert!(r_res.text.contains("[redacted: sensitive path]"));
        assert!(!r_res.text.contains("PUBLIC_OK_THROUGH_VAULT_LINK_SENTINEL"));
    }

    #[test]
    fn sf3_5_structured_background_task_envelope_prevents_subprocess_override_and_live_premature_close()
     {
        // 1. Parent failed with exit code 1 while body quotes subprocess `Command exited with code 0`
        //    and `Exit code: 0` -> MUST stay Failed(Some(1)), NEVER overridden to ExplicitSuccess!
        let parent_fail_child_ok = "[Message] sender=conv/task-2 content=Task finished with result: Command failed with exit code 1\nsubprocess output:\nCommand exited with code 0\nExit code: 0";
        let env1 = parse_background_task_envelope(parent_fail_child_ok);
        assert_eq!(env1.sender.as_deref(), Some("conv/task-2"));
        assert_eq!(
            env1.update,
            BackgroundTaskUpdate::Terminal(CommandBodyVerdict::Failed { exit_code: Some(1) })
        );

        // 2. Conflicting evidence on the envelope header itself (`failed` + `exit code 0`) -> Unknown
        let conflict = "[Message] sender=conv/task-2 content=Task finished with result: Command failed (exit code 0)";
        let env_conflict = parse_background_task_envelope(conflict);
        assert_eq!(env_conflict.update, BackgroundTaskUpdate::Unknown);

        // 3. Body quoting `Task finished with result: Exit code: 0` on line 2+ (non-anchored!) -> Unknown
        let quoted_body = "[Message] sender=conv/task-2 content=Worker log line:\nTask finished with result: Exit code: 0";
        let env_body = parse_background_task_envelope(quoted_body);
        assert_eq!(env_body.update, BackgroundTaskUpdate::Unknown);

        // 4. Explicit `"still running"` with sender -> Running AND live `render_step_with_options`
        //    emits ZERO `CloseBySender` events!
        let still_running = "[Message] sender=conv/task-2 content=Background command is still running after 30s\nExit code: 0";
        let env_run = parse_background_task_envelope(still_running);
        assert_eq!(env_run.sender.as_deref(), Some("conv/task-2"));
        assert_eq!(env_run.update, BackgroundTaskUpdate::Running);

        let tmp = TempDir::new().unwrap();
        let compact = tmp.path().join("transcript.jsonl");
        let cfg = Config::default();
        let globs = cfg.build_redact_globset();
        let mut pairing = BTreeMap::new();
        let mut full_reader = FullTranscriptReader::for_compact_path(&compact);
        let step_running = RawStep {
            step_index: Some(10),
            step_type: "SYSTEM_MESSAGE".into(),
            source: "SYSTEM".into(),
            status: "DONE".into(),
            content: still_running.into(),
            ..RawStep::default()
        };
        let r_run = render_step_with_options(
            &step_running,
            1,
            None,
            &mut pairing,
            &mut full_reader,
            &cfg,
            &globs,
            RenderOptions::live(None, cfg.read_file_render),
        );
        assert!(
            r_run.async_events.is_empty(),
            "SF3-5: `still running` SYSTEM_MESSAGE with sender MUST NOT emit CloseBySender: {:?}",
            r_run.async_events
        );
    }
}
