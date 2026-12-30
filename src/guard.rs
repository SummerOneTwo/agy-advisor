use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::config::{Severity, create_private_file};

const MAX_GUARD_ENTRIES: usize = 4096;
const MAX_CONFIRMED_SCAN_WINDOW: usize = 256;
const MIN_TRIGRAMS_FOR_FUZZY: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAdvisorNote {
    pub severity: Severity,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardEntryOrigin {
    /// Migrated from pre-v2 `guard.json` where admitted notes were recorded prior to delivery.
    /// Matched strictly by exact normalized key (never fuzzy-suppressed).
    #[default]
    LegacyUnknown,
    /// Recorded ONLY when a `DeliveryAttempt` (or `Stop` continue) confirms delivery.
    ConfirmedDelivered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEntry {
    pub key: String,
    pub severity: Severity,
    #[serde(default)]
    pub origin: GuardEntryOrigin,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note_id: String,
    #[serde(default)]
    pub source_step: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_excerpt: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdvisorEmissionGuard {
    #[serde(default)]
    pub entries: Vec<GuardEntry>,
}

#[derive(Debug, Clone)]
pub struct UndeliveredCandidate {
    pub id: String,
    pub severity: Severity,
    pub source_step: i64,
    pub raw_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Admitted,
    ReplaceUndelivered {
        replaced_id: String,
        merged_severity: Severity,
    },
    DroppedEmptyOrPlatitude,
    DroppedDuplicate(Severity),
    DroppedBudgetOverflow,
}

#[derive(Debug, Clone)]
pub struct GuardedOutcome {
    pub note: RawAdvisorNote,
    pub decision: GuardDecision,
}

/// Normalize a note string following omp's AdvisorEmissionGuard:
/// lowercase -> NFKC -> collapse non-alphanumeric runs to single ASCII space -> trim.
pub fn normalize_note(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.to_lowercase().nfkc() {
        if ch.is_alphanumeric() {
            out.push(ch);
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Build a sorted, deduplicated vector of overlapping character 3-grams for fast O(N+M) similarity.
pub fn trigram_vec(norm: &str) -> Vec<[char; 3]> {
    let chars: Vec<char> = norm.chars().collect();
    if chars.len() < 3 {
        return Vec::new();
    }
    let mut grams: Vec<[char; 3]> = chars.windows(3).map(|w| [w[0], w[1], w[2]]).collect();
    grams.sort_unstable();
    grams.dedup();
    grams
}

fn trigram_similarity(a: &[[char; 3]], b: &[[char; 3]]) -> (f64, f64) {
    if a.is_empty() || b.is_empty() {
        return (0.0, 0.0);
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    let min_len = a.len().min(b.len());
    (inter as f64 / union as f64, inter as f64 / min_len as f64)
}

#[derive(Debug, Clone)]
struct ConflictFeatures {
    /// Case-sensitive file path -> set of explicit `(start_line, end_line)` spans (empty set = path only).
    file_lines: BTreeMap<String, BTreeSet<(u32, u32)>>,
    ticket_ids: BTreeSet<String>,
    task_handles: BTreeSet<String>,
    cmp_sigs: BTreeSet<(Option<String>, &'static str, Option<String>)>,
    typed_codes: BTreeMap<String, BTreeSet<String>>,
    lower_raw: String,
    raw: String,
}

fn file_anchor_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Longest extensions FIRST + trailing word boundary prevents `foo.tsx:42` from matching `foo.ts`.
        Regex::new(
            r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?i:swift|yaml|json|toml|html|java|tsx|jsx|hpp|cpp|yml|css|sql|cc|rs|ts|js|py|go|md|sh|kt|c|h)\b(?::(\d+)(?:-(\d+))?)?",
        )
        .expect("valid file anchor regex")
    })
}

fn ticket_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:pr\s*#\d+|issue\s*#\d+|[a-z]{2,8}-\d{2,})\b")
            .expect("valid ticket regex")
    })
}

fn kv_task_handle_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:task_?id|task\s+id|subagent_?id|subagent|sender|conversation_?id|conv_?id|worker_?id)\s*[:=]\s*["'`]?([a-z0-9][a-z0-9._/-]{1,64})"#,
        )
        .expect("valid kv task handle regex")
    })
}

fn named_task_handle_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:task|subagent|worker)[-_]([a-z0-9]{1,32})\b")
            .expect("valid named task handle regex")
    })
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("valid uuid regex")
    })
}

fn http_status_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:http(?:/[0-9.]+)?|status(?:\s+code)?)\s*[:=]?\s*([1-5]\d{2})\b|\b(400|401|403|404|409|422|429|500|502|503|504)\s+(?:bad\s+request|unauthorized|forbidden|not\s+found|conflict|unprocessable|too\s+many|internal|bad\s+gateway|service\s+unavailable|gateway\s+timeout)\b",
        )
        .expect("valid http status regex")
    })
}

fn compiler_diag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:E\d{4}|TS\d{4}|CS\d{4}|W\d{4}|clippy::[a-z0-9_]+)\b")
            .expect("valid compiler diag regex")
    })
}

fn exit_code_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:exit(?:\s+code|\s+status)?|return\s+code|rc|signal)\s*[:=]?\s*(-?\d+|sig[a-z0-9]+)\b")
            .expect("valid exit code regex")
    })
}

fn byte_char_size_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(\d+)\s*(bytes?|chars?|characters?|kib|mib|kb|mb)\b")
            .expect("valid byte/char size regex")
    })
}

fn kv_numeric_threshold_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z][a-z0-9_]{1,32})\s*[:=]\s*(-?\d+(?:\.\d+)?)\b")
            .expect("valid kv threshold regex")
    })
}

fn telemetry_step_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\b(?:steps?|turn|turns|inv)\s*#?\d+(?:\s*[-–]\s*\d+)?\b|@step\d+|第\s*\d+\s*步)")
            .expect("valid telemetry step regex")
    })
}

fn telemetry_elapsed_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\b\d+(?:\.\d+)?\s*(?:ms|s|sec|secs|seconds?|min|mins|minutes?|hr|hrs|hours?)\b|(?:已等待|等待了?|耗时)\s*\d+(?:\.\d+)?\s*(?:毫秒|秒|分钟|小时))")
            .expect("valid telemetry elapsed regex")
    })
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

fn extract_prev_operand(bytes: &[u8], op_start: usize) -> Option<String> {
    let mut end = op_start;
    while end > 0 && bytes[end - 1] == b' ' {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    if start < end {
        Some(String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_next_operand(bytes: &[u8], op_end: usize) -> Option<String> {
    let mut start = op_end;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    let mut end = start;
    if end < bytes.len() && bytes[end] == b'-' && bytes.get(end + 1).is_some_and(u8::is_ascii_digit)
    {
        end += 1;
    }
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    if start < end {
        Some(String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_cmp_sigs(raw: &str) -> BTreeSet<(Option<String>, &'static str, Option<String>)> {
    let mut sigs = BTreeSet::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        let next = bytes.get(i + 1).copied();
        match b {
            b'>' => {
                if prev == Some(b'-')
                    || prev == Some(b'=')
                    || prev == Some(b'>')
                    || next == Some(b'>')
                {
                    i += 1;
                    continue;
                }
                if next == Some(b'=') {
                    let lhs = extract_prev_operand(bytes, i);
                    let rhs = extract_next_operand(bytes, i + 2);
                    sigs.insert((lhs, ">=", rhs));
                    i += 2;
                    continue;
                }
                let lhs = extract_prev_operand(bytes, i);
                let rhs = extract_next_operand(bytes, i + 1);
                let rhs_is_num = rhs.as_deref().is_some_and(|s| {
                    s.as_bytes()
                        .first()
                        .is_some_and(|c| c.is_ascii_digit() || *c == b'-')
                });
                let spaced = prev == Some(b' ') || next == Some(b' ');
                let compact_ident_cmp = lhs.is_some()
                    && rhs.is_some()
                    && (rhs_is_num || (spaced && !matches!(prev, Some(b'/'))));
                if compact_ident_cmp || (spaced && (lhs.is_some() || rhs.is_some())) {
                    sigs.insert((lhs, ">", rhs));
                }
            }
            b'<' => {
                if prev == Some(b'<') || next == Some(b'<') || next == Some(b'/') {
                    i += 1;
                    continue;
                }
                if next == Some(b'=') {
                    let lhs = extract_prev_operand(bytes, i);
                    let rhs = extract_next_operand(bytes, i + 2);
                    sigs.insert((lhs, "<=", rhs));
                    i += 2;
                    continue;
                }
                let lhs = extract_prev_operand(bytes, i);
                let rhs = extract_next_operand(bytes, i + 1);
                let rhs_is_num = rhs.as_deref().is_some_and(|s| {
                    s.as_bytes()
                        .first()
                        .is_some_and(|c| c.is_ascii_digit() || *c == b'-')
                });
                let looks_like_generic_or_tag = next.is_some_and(|c| c.is_ascii_alphabetic())
                    && bytes[i + 1..].iter().take(48).any(|&c| c == b'>')
                    && prev != Some(b' ')
                    && !rhs_is_num;
                if !looks_like_generic_or_tag {
                    let spaced = prev == Some(b' ')
                        && next.is_some_and(|c| c == b' ' || c.is_ascii_digit() || c == b'-');
                    let compact_num = lhs.is_some() && rhs_is_num;
                    let spaced_ident =
                        prev == Some(b' ') && next == Some(b' ') && lhs.is_some() && rhs.is_some();
                    if compact_num || spaced || spaced_ident {
                        sigs.insert((lhs, "<", rhs));
                    }
                }
            }
            b'=' if next == Some(b'=') && prev != Some(b'=') && bytes.get(i + 2) != Some(&b'=') => {
                let lhs = extract_prev_operand(bytes, i);
                let rhs = extract_next_operand(bytes, i + 2);
                sigs.insert((lhs, "==", rhs));
                i += 2;
                continue;
            }
            b'!' if next == Some(b'=') => {
                let lhs = extract_prev_operand(bytes, i);
                let rhs = extract_next_operand(bytes, i + 2);
                sigs.insert((lhs, "!=", rhs));
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    sigs
}

fn extract_conflict_features(raw: &str) -> ConflictFeatures {
    let lower_raw = raw.to_lowercase();
    let mut file_lines: BTreeMap<String, BTreeSet<(u32, u32)>> = BTreeMap::new();
    for caps in file_anchor_regex().captures_iter(raw) {
        let full = caps.get(0).unwrap().as_str();
        let path_part = match full.find(':') {
            Some(colon) => &full[..colon],
            None => full,
        };
        let entry = file_lines.entry(path_part.to_string()).or_default();
        if let Some(s_m) = caps.get(1)
            && let Ok(start_l) = s_m.as_str().parse::<u32>()
        {
            let end_l = caps
                .get(2)
                .and_then(|e_m| e_m.as_str().parse::<u32>().ok())
                .unwrap_or(start_l);
            entry.insert((start_l, end_l));
        }
    }

    let ticket_ids: BTreeSet<String> = ticket_id_regex()
        .find_iter(&lower_raw)
        .map(|m| m.as_str().split_whitespace().collect::<String>())
        .filter(|tok| {
            !tok.starts_with("task-")
                && !tok.starts_with("subagent-")
                && !tok.starts_with("worker-")
        })
        .collect();

    let mut task_handles = BTreeSet::new();
    for caps in kv_task_handle_regex().captures_iter(raw) {
        if let Some(m) = caps.get(1) {
            let val = m
                .as_str()
                .trim_end_matches(['.', ',', ';', ')', ']', '}'])
                .to_ascii_lowercase();
            if !val.is_empty() {
                task_handles.insert(val);
            }
        }
    }
    for caps in named_task_handle_regex().captures_iter(raw) {
        if let Some(m) = caps.get(0) {
            task_handles.insert(m.as_str().to_ascii_lowercase().replace('_', "-"));
        }
    }
    for m in uuid_regex().find_iter(raw) {
        task_handles.insert(m.as_str().to_ascii_lowercase());
    }

    let cmp_sigs = extract_cmp_sigs(raw);

    let mut typed_codes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for caps in http_status_regex().captures_iter(raw) {
        if let Some(code) = caps.get(1).or_else(|| caps.get(2)) {
            typed_codes
                .entry("http".to_string())
                .or_default()
                .insert(code.as_str().to_string());
        }
    }
    for m in compiler_diag_regex().find_iter(raw) {
        typed_codes
            .entry("diag".to_string())
            .or_default()
            .insert(m.as_str().to_string());
    }
    for caps in exit_code_regex().captures_iter(raw) {
        if let Some(code) = caps.get(1) {
            typed_codes
                .entry("exit".to_string())
                .or_default()
                .insert(code.as_str().to_ascii_lowercase());
        }
    }
    for caps in byte_char_size_regex().captures_iter(raw) {
        if let (Some(n), Some(u)) = (caps.get(1), caps.get(2)) {
            let lower_u = u.as_str().to_ascii_lowercase();
            let norm_u = match lower_u.as_str() {
                "byte" | "bytes" => "bytes",
                "char" | "chars" | "character" | "characters" => "chars",
                "kb" | "kib" => "kib",
                "mb" | "mib" => "mib",
                other => other,
            };
            typed_codes
                .entry(format!("size:{norm_u}"))
                .or_default()
                .insert(n.as_str().to_string());
        }
    }
    for caps in kv_numeric_threshold_regex().captures_iter(raw) {
        if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
            let key = k.as_str().to_ascii_lowercase();
            if !matches!(
                key.as_str(),
                "step"
                    | "steps"
                    | "turn"
                    | "turns"
                    | "inv"
                    | "elapsed"
                    | "elapsed_ms"
                    | "waited_ms"
                    | "id"
                    | "http"
                    | "status"
                    | "rc"
                    | "line"
                    | "lines"
                    | "col"
            ) {
                typed_codes
                    .entry(format!("kv:{key}"))
                    .or_default()
                    .insert(v.as_str().to_string());
            }
        }
    }

    ConflictFeatures {
        file_lines,
        ticket_ids,
        task_handles,
        cmp_sigs,
        typed_codes,
        lower_raw,
        raw: raw.to_string(),
    }
}

const OPPOSITE_POLARITY_PAIRS: &[(&str, &str)] = &[
    ("读锁", "写锁"),
    ("read lock", "write lock"),
    ("read-only", "read-write"),
    ("allow", "deny"),
    ("enable", "disable"),
    ("启用", "禁用"),
    ("开启", "关闭"),
];

/// Hard-conflict veto (B8 / P3): returns `true` when two candidate texts point to distinct
/// locations, task handles, identifiers, comparison signatures, typed codes, or opposite operations
/// and MUST NOT be merged.
pub fn has_hard_semantic_conflict(raw_a: &str, raw_b: &str) -> bool {
    let fa = extract_conflict_features(raw_a);
    let fb = extract_conflict_features(raw_b);
    features_conflict(&fa, &fb)
}

fn shares_concrete_anchor(fa: &ConflictFeatures, fb: &ConflictFeatures) -> bool {
    let shared_file_line = fa
        .file_lines
        .iter()
        .any(|(path, la)| !la.is_empty() && fb.file_lines.get(path).is_some_and(|lb| lb == la));
    if shared_file_line {
        return true;
    }
    if !fa.ticket_ids.is_empty() && !fa.ticket_ids.is_disjoint(&fb.ticket_ids) {
        return true;
    }
    if !fa.task_handles.is_empty() && !fa.task_handles.is_disjoint(&fb.task_handles) {
        return true;
    }
    false
}

fn mask_telemetry_for_secondary_channel(raw: &str) -> String {
    let s1 = telemetry_step_regex().replace_all(raw, " STEP_NUM ");
    let s2 = telemetry_elapsed_regex().replace_all(&s1, " ELAPSED_DUR ");
    normalize_note(&s2)
}

fn features_conflict(fa: &ConflictFeatures, fb: &ConflictFeatures) -> bool {
    // 1. Case-sensitive Path -> LineRangeSet conflict check
    if !fa.file_lines.is_empty() && !fb.file_lines.is_empty() {
        let shared_paths: Vec<&String> = fa
            .file_lines
            .keys()
            .filter(|k| fb.file_lines.contains_key(*k))
            .collect();
        if shared_paths.is_empty() {
            return true;
        }
        let mut shares_explicit_line = false;
        for path in &shared_paths {
            let la = &fa.file_lines[*path];
            let lb = &fb.file_lines[*path];
            if !la.is_empty() && !lb.is_empty() {
                if la != lb {
                    return true;
                }
                shares_explicit_line = true;
            }
        }
        let a_only = fa.file_lines.len() > shared_paths.len();
        let b_only = fb.file_lines.len() > shared_paths.len();
        if (a_only && b_only) || ((a_only || b_only) && !shares_explicit_line) {
            return true;
        }
    }
    // 2. Explicit task/subagent handle conflict veto (overrides even identical file:line!)
    if !fa.task_handles.is_empty()
        && !fb.task_handles.is_empty()
        && fa.task_handles != fb.task_handles
    {
        return true;
    }
    // 3. Disjoint ticket/PR/issue IDs (e.g. `PR #307` vs `PR #313`, `THT-11816` vs `THT-14172`)
    if !fa.ticket_ids.is_empty()
        && !fb.ticket_ids.is_empty()
        && fa.ticket_ids.is_disjoint(&fb.ticket_ids)
    {
        return true;
    }
    // 4. Compact ordered comparison signatures (`x>3` vs `x<3`, `x>3` vs `x>30`, `a<b` vs `b<a`)
    if !fa.cmp_sigs.is_empty() && !fb.cmp_sigs.is_empty() && fa.cmp_sigs != fb.cmp_sigs {
        return true;
    }
    // 5. Typed status / diagnostic / exit / size / kv-threshold codes
    for (cat, vals_a) in &fa.typed_codes {
        if let Some(vals_b) = fb.typed_codes.get(cat)
            && vals_a != vals_b
        {
            return true;
        }
    }
    // 6. Explicit opposite polarity tokens (e.g. `读锁` vs `写锁`)
    for &(left, right) in OPPOSITE_POLARITY_PAIRS {
        let a_l = fa.lower_raw.contains(left);
        let a_r = fa.lower_raw.contains(right);
        let b_l = fb.lower_raw.contains(left);
        let b_r = fb.lower_raw.contains(right);
        if (a_l && !a_r && b_r && !b_l) || (a_r && !a_l && b_l && !b_r) {
            return true;
        }
    }
    false
}

/// Returns `true` when two notes are semantic duplicates:
/// - Hard-conflict veto ALWAYS runs first on raw text; if true, returns `false`.
/// - Exact normalized match, OR
/// - 3-gram candidate match (`jaccard >= 0.35 || (overlap >= 0.55 && jaccard >= 0.30)` with
///   at least `MIN_TRIGRAMS_FOR_FUZZY` trigrams on both sides), OR
/// - Anchor-gated secondary 3-gram channel masking explicitly labeled step numbers & wait durations
///   ONLY when both notes share a concrete anchor (same `file:line`, ticket/PR, or task handle).
fn is_semantic_match(
    norm_a: &str,
    grams_a: &[[char; 3]],
    feat_a: &ConflictFeatures,
    norm_b: &str,
    grams_b: &[[char; 3]],
    feat_b: &ConflictFeatures,
) -> bool {
    if features_conflict(feat_a, feat_b) {
        return false;
    }
    if norm_a == norm_b {
        return true;
    }
    if grams_a.len() >= MIN_TRIGRAMS_FOR_FUZZY && grams_b.len() >= MIN_TRIGRAMS_FOR_FUZZY {
        let (jaccard, overlap) = trigram_similarity(grams_a, grams_b);
        if jaccard >= 0.35 || (overlap >= 0.55 && jaccard >= 0.30) {
            return true;
        }
    }
    if shares_concrete_anchor(feat_a, feat_b) {
        let ma = mask_telemetry_for_secondary_channel(&feat_a.raw);
        let mb = mask_telemetry_for_secondary_channel(&feat_b.raw);
        if ma == mb && !ma.is_empty() {
            return true;
        }
        let mga = trigram_vec(&ma);
        let mgb = trigram_vec(&mb);
        if mga.len() >= MIN_TRIGRAMS_FOR_FUZZY && mgb.len() >= MIN_TRIGRAMS_FOR_FUZZY {
            let (jaccard, overlap) = trigram_similarity(&mga, &mgb);
            if jaccard >= 0.35 || (overlap >= 0.55 && jaccard >= 0.30) {
                return true;
            }
        }
    }
    false
}

/// Compute all undelivered candidate IDs that semantically match any non-platitude proposed note
/// BEFORE severity-downgrade rejection or budget overflow truncation, so `retract_ids` can NEVER
/// delete a protected Blocker or truncated replacement target.
pub fn compute_protected_undelivered_ids(
    notes: &[RawAdvisorNote],
    undelivered: &[UndeliveredCandidate],
) -> BTreeSet<String> {
    if notes.is_empty() || undelivered.is_empty() {
        return BTreeSet::new();
    }
    let prepped_undel: Vec<(&str, String, Vec<[char; 3]>, ConflictFeatures)> = undelivered
        .iter()
        .map(|c| {
            let norm = normalize_note(&c.raw_text);
            let grams = trigram_vec(&norm);
            let feat = extract_conflict_features(&c.raw_text);
            (c.id.as_str(), norm, grams, feat)
        })
        .collect();
    let mut protected = BTreeSet::new();
    for note in notes {
        let norm = normalize_note(&note.note);
        if is_empty_or_platitude(&norm) {
            continue;
        }
        let grams = trigram_vec(&norm);
        let feat = extract_conflict_features(&note.note);
        for (cid, cnorm, cgrams, cfeat) in &prepped_undel {
            if is_semantic_match(&norm, &grams, &feat, cnorm, cgrams, cfeat) {
                protected.insert((*cid).to_string());
            }
        }
    }
    protected
}

pub fn is_empty_or_platitude(norm: &str) -> bool {
    matches!(
        norm,
        "" | "stop"
            | "done"
            | "lgtm"
            | "looks good"
            | "looks good to me"
            | "no issue"
            | "no issues"
            | "no issue continue"
            | "no issues continue"
            | "nothing to add"
            | "nothing to report"
            | "all good"
            | "none"
            | "n a"
            | "na"
            | "ok"
            | "okay"
            | "continue"
            | "on track"
            | "无问题"
            | "没有问题"
            | "没有发现问题"
            | "暂无问题"
            | "一切正常"
            | "继续"
            | "无需修改"
            | "没有需要补充的"
    )
}

impl AdvisorEmissionGuard {
    pub fn load(conv_dir: &Path) -> Self {
        let path = conv_dir.join("guard.json");
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, conv_dir: &Path) -> Result<(), String> {
        let path = conv_dir.join("guard.json");
        let tmp = conv_dir.join(format!("guard.json.tmp.{}", std::process::id()));
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| format!("serialize guard.json: {e}"))?;
        {
            let mut f =
                create_private_file(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        }
        fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }

    pub fn reset(&mut self) {
        self.entries.clear();
    }

    /// Record a confirmed-delivered note into guard history (called ONLY when DeliveryAttempt commits).
    /// Distinct non-empty `note_id`s are stored independently so rewinding a later note never erases
    /// an earlier surviving confirmed delivery with the same normalized key.
    pub fn record_confirmed_delivered(
        &mut self,
        note_id: String,
        severity: Severity,
        source_step: i64,
        raw_text: &str,
    ) {
        let norm = normalize_note(raw_text);
        if is_empty_or_platitude(&norm) {
            return;
        }
        let existing_pos = if !note_id.is_empty() {
            self.entries.iter().position(|e| e.note_id == note_id)
        } else {
            self.entries
                .iter()
                .position(|e| e.note_id.is_empty() && e.key == norm)
        };
        if let Some(pos) = existing_pos {
            let e = &mut self.entries[pos];
            e.severity = e.severity.max(severity);
            e.origin = GuardEntryOrigin::ConfirmedDelivered;
            if !note_id.is_empty() {
                e.note_id = note_id;
            }
            e.source_step = e.source_step.max(source_step);
            if !raw_text.is_empty() {
                e.raw_excerpt = raw_text.to_string();
            }
            return;
        }
        if self.entries.len() >= MAX_GUARD_ENTRIES {
            let excess = self.entries.len() - MAX_GUARD_ENTRIES + 1;
            self.entries.drain(0..excess);
        }
        self.entries.push(GuardEntry {
            key: norm,
            severity,
            origin: GuardEntryOrigin::ConfirmedDelivered,
            note_id,
            source_step,
            raw_excerpt: raw_text.to_string(),
        });
    }

    /// Drop confirmed-delivered entries originating on a rewound dead branch (`source_step >= from_step`).
    pub fn invalidate_from_step(&mut self, from_step: i64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| e.origin == GuardEntryOrigin::LegacyUnknown || e.source_step < from_step);
        before - self.entries.len()
    }

    /// Return a map of active `ConfirmedDelivered` note IDs to their confirmation order index
    /// (higher index = more recently confirmed delivered), strictly excluding `LegacyUnknown`,
    /// unproven entries without a `note_id`, locked inflight IDs, and notes at or after
    /// `batch_first_step` (or above `max_step` when `batch_first_step` is `None`).
    pub fn confirmed_delivered_order_before(
        &self,
        batch_first_step: Option<i64>,
        max_step: i64,
        excluded_ids: &BTreeSet<String>,
    ) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for (order_idx, entry) in self.entries.iter().enumerate() {
            if entry.origin != GuardEntryOrigin::ConfirmedDelivered {
                continue;
            }
            if entry.note_id.is_empty() || excluded_ids.contains(&entry.note_id) {
                continue;
            }
            let step_ok = match batch_first_step {
                Some(first) => entry.source_step < first,
                None => entry.source_step <= max_step,
            };
            if !step_ok {
                continue;
            }
            out.insert(entry.note_id.clone(), order_idx);
        }
        out
    }

    /// Review-time admission with full semantic separation (B7 + B8):
    /// - Does NOT pollute `self.entries` (`ConfirmedDelivered` history) with undelivered notes.
    /// - Deduplicates intra-batch, against locked `inflight` notes, and against `ConfirmedDelivered`
    ///   (using 3-gram screening + hard-conflict veto; `LegacyUnknown` uses exact match only).
    /// - Matches live `undelivered` notes (`pending/` + `cards/`) 1-to-1 for atomic in-place replacement
    ///   without downgrading an existing `Blocker`'s text.
    pub fn admit_for_review(
        &self,
        notes: Vec<RawAdvisorNote>,
        undelivered: &[UndeliveredCandidate],
        inflight: &[UndeliveredCandidate],
        max_non_blockers: usize,
    ) -> Vec<GuardedOutcome> {
        if notes.is_empty() {
            return Vec::new();
        }
        struct PreparedCand {
            id: String,
            severity: Severity,
            norm: String,
            grams: Vec<[char; 3]>,
            feat: ConflictFeatures,
        }

        let prep_cands = |list: &[UndeliveredCandidate]| -> Vec<PreparedCand> {
            list.iter()
                .map(|c| {
                    let norm = normalize_note(&c.raw_text);
                    let grams = trigram_vec(&norm);
                    let feat = extract_conflict_features(&c.raw_text);
                    PreparedCand {
                        id: c.id.clone(),
                        severity: c.severity,
                        norm,
                        grams,
                        feat,
                    }
                })
                .collect()
        };

        let inflight_prepped = prep_cands(inflight);
        let undelivered_prepped = prep_cands(undelivered);

        // Precompute features for at most the most recent MAX_CONFIRMED_SCAN_WINDOW confirmed entries
        let confirmed_tail_start = self.entries.len().saturating_sub(MAX_CONFIRMED_SCAN_WINDOW);
        let confirmed_prepped: Vec<(Severity, &str, Vec<[char; 3]>, ConflictFeatures)> = self
            .entries[confirmed_tail_start..]
            .iter()
            .filter(|e| e.origin == GuardEntryOrigin::ConfirmedDelivered)
            .map(|e| {
                let raw = if e.raw_excerpt.is_empty() {
                    e.key.as_str()
                } else {
                    e.raw_excerpt.as_str()
                };
                (
                    e.severity,
                    e.key.as_str(),
                    trigram_vec(&e.key),
                    extract_conflict_features(raw),
                )
            })
            .collect();

        let mut order: Vec<usize> = (0..notes.len()).collect();
        order.sort_by(|&a, &b| notes[b].severity.cmp(&notes[a].severity).then(a.cmp(&b)));

        let mut decisions: Vec<Option<GuardDecision>> = vec![None; notes.len()];
        let mut admitted_non_blockers = 0usize;
        let mut claimed_undelivered: BTreeSet<String> = BTreeSet::new();
        let mut batch_accepted: Vec<(Severity, String, Vec<[char; 3]>, ConflictFeatures)> =
            Vec::new();

        for idx in order {
            let note = &notes[idx];
            let norm = normalize_note(&note.note);
            if is_empty_or_platitude(&norm) {
                decisions[idx] = Some(GuardDecision::DroppedEmptyOrPlatitude);
                continue;
            }
            let grams = trigram_vec(&norm);
            let feat = extract_conflict_features(&note.note);

            // 1. Intra-batch deduplication (higher-severity note already accepted wins)
            if let Some((prev_sev, _, _, _)) = batch_accepted
                .iter()
                .find(|(_, bn, bg, bf)| is_semantic_match(&norm, &grams, &feat, bn, bg, bf))
            {
                decisions[idx] = Some(GuardDecision::DroppedDuplicate(*prev_sev));
                continue;
            }

            // 2. Locked inflight notes: never duplicate while being shown to primary agent
            if let Some(inf) = inflight_prepped
                .iter()
                .find(|c| is_semantic_match(&norm, &grams, &feat, &c.norm, &c.grams, &c.feat))
                && note.severity <= inf.severity
            {
                decisions[idx] = Some(GuardDecision::DroppedDuplicate(inf.severity));
                continue;
            }

            // 3. Confirmed delivered history (fuzzy + hard-conflict veto; allows severity escalation)
            let mut matched_delivered_sev: Option<Severity> = None;
            for (prev_sev, prev_key, prev_grams, prev_feat) in &confirmed_prepped {
                if is_semantic_match(&norm, &grams, &feat, prev_key, prev_grams, prev_feat) {
                    matched_delivered_sev =
                        Some(matched_delivered_sev.map_or(*prev_sev, |cur| cur.max(*prev_sev)));
                }
            }
            // Also check exact match against LegacyUnknown entries
            for e in &self.entries {
                if e.origin == GuardEntryOrigin::LegacyUnknown && e.key == norm {
                    let prev_raw = if e.raw_excerpt.is_empty() {
                        e.key.as_str()
                    } else {
                        e.raw_excerpt.as_str()
                    };
                    if !has_hard_semantic_conflict(&note.note, prev_raw) {
                        matched_delivered_sev = Some(
                            matched_delivered_sev.map_or(e.severity, |cur| cur.max(e.severity)),
                        );
                    }
                }
            }
            if let Some(prev_sev) = matched_delivered_sev
                && note.severity <= prev_sev
            {
                decisions[idx] = Some(GuardDecision::DroppedDuplicate(prev_sev));
                continue;
            }

            // 4. Undelivered live queue (`pending/` + `cards/`): deterministic 1-to-1 replacement
            if let Some(old) = undelivered_prepped.iter().find(|c| {
                !claimed_undelivered.contains(&c.id)
                    && is_semantic_match(&norm, &grams, &feat, &c.norm, &c.grams, &c.feat)
            }) {
                // Never overwrite an existing Blocker's wording with lower-severity text
                if old.severity == Severity::Blocker && note.severity < Severity::Blocker {
                    decisions[idx] = Some(GuardDecision::DroppedDuplicate(Severity::Blocker));
                    continue;
                }
                let merged_severity = old.severity.max(note.severity);
                if merged_severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers
                {
                    decisions[idx] = Some(GuardDecision::DroppedBudgetOverflow);
                    continue;
                }
                claimed_undelivered.insert(old.id.clone());
                if merged_severity != Severity::Blocker {
                    admitted_non_blockers += 1;
                }
                batch_accepted.push((merged_severity, norm, grams, feat));
                decisions[idx] = Some(GuardDecision::ReplaceUndelivered {
                    replaced_id: old.id.clone(),
                    merged_severity,
                });
                continue;
            }

            // 5. Fresh admission
            if note.severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers {
                decisions[idx] = Some(GuardDecision::DroppedBudgetOverflow);
                continue;
            }
            if note.severity != Severity::Blocker {
                admitted_non_blockers += 1;
            }
            batch_accepted.push((note.severity, norm, grams, feat));
            decisions[idx] = Some(GuardDecision::Admitted);
        }

        notes
            .into_iter()
            .zip(decisions)
            .map(|(note, d)| GuardedOutcome {
                note,
                decision: d.unwrap_or(GuardDecision::DroppedEmptyOrPlatitude),
            })
            .collect()
    }

    /// Filter and deduplicate a batch of advisor notes (legacy standalone helper preserved for unit tests).
    pub fn admit(
        &mut self,
        notes: Vec<RawAdvisorNote>,
        max_non_blockers: usize,
    ) -> Vec<GuardedOutcome> {
        let mut order: Vec<usize> = (0..notes.len()).collect();
        order.sort_by(|&a, &b| notes[b].severity.cmp(&notes[a].severity).then(a.cmp(&b)));

        let mut decisions: Vec<Option<GuardDecision>> = vec![None; notes.len()];
        let mut admitted_non_blockers = 0usize;

        for idx in order {
            let note = &notes[idx];
            let norm = normalize_note(&note.note);
            if is_empty_or_platitude(&norm) {
                decisions[idx] = Some(GuardDecision::DroppedEmptyOrPlatitude);
                continue;
            }

            if let Some(pos) = self.entries.iter().position(|e| e.key == norm) {
                let prev = self.entries[pos].severity;
                if note.severity <= prev {
                    decisions[idx] = Some(GuardDecision::DroppedDuplicate(prev));
                    continue;
                }
                if note.severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers {
                    decisions[idx] = Some(GuardDecision::DroppedBudgetOverflow);
                    continue;
                }
                self.entries[pos].severity = note.severity;
                if note.severity != Severity::Blocker {
                    admitted_non_blockers += 1;
                }
                decisions[idx] = Some(GuardDecision::Admitted);
                continue;
            }

            if note.severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers {
                decisions[idx] = Some(GuardDecision::DroppedBudgetOverflow);
                continue;
            }

            if self.entries.len() >= MAX_GUARD_ENTRIES {
                let excess = self.entries.len() - MAX_GUARD_ENTRIES + 1;
                self.entries.drain(0..excess);
            }
            self.entries.push(GuardEntry {
                key: norm,
                severity: note.severity,
                origin: GuardEntryOrigin::ConfirmedDelivered,
                note_id: String::new(),
                source_step: 0,
                raw_excerpt: note.note.clone(),
            });
            if note.severity != Severity::Blocker {
                admitted_non_blockers += 1;
            }
            decisions[idx] = Some(GuardDecision::Admitted);
        }

        notes
            .into_iter()
            .zip(decisions)
            .map(|(note, d)| GuardedOutcome {
                note,
                decision: d.unwrap_or(GuardDecision::DroppedEmptyOrPlatitude),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_filters_platitudes_dedupes_and_allows_escalation() {
        let mut g = AdvisorEmissionGuard::default();
        let batch1 = vec![
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "  ＬＧＴＭ!!  ".into(),
            },
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "没有发现问题。".into(),
            },
            RawAdvisorNote {
                severity: Severity::Concern,
                note: "Missing error check on src/main.rs:42".into(),
            },
        ];
        let out1 = g.admit(batch1, 4);
        assert_eq!(out1[0].decision, GuardDecision::DroppedEmptyOrPlatitude);
        assert_eq!(out1[1].decision, GuardDecision::DroppedEmptyOrPlatitude);
        assert_eq!(out1[2].decision, GuardDecision::Admitted);

        let batch2 = vec![RawAdvisorNote {
            severity: Severity::Concern,
            note: "Missing error check on src/main.rs:42!".into(),
        }];
        let out2 = g.admit(batch2, 4);
        assert_eq!(
            out2[0].decision,
            GuardDecision::DroppedDuplicate(Severity::Concern)
        );

        // Same batch containing both Concern and escalated Blocker admits Blocker and drops Concern
        let batch3 = vec![
            RawAdvisorNote {
                severity: Severity::Concern,
                note: "Missing error check on src/main.rs:42".into(),
            },
            RawAdvisorNote {
                severity: Severity::Blocker,
                note: "Missing error check on src/main.rs:42".into(),
            },
        ];
        let out3 = g.admit(batch3, 4);
        assert_eq!(
            out3[0].decision,
            GuardDecision::DroppedDuplicate(Severity::Blocker)
        );
        assert_eq!(out3[1].decision, GuardDecision::Admitted);
    }

    #[test]
    fn guard_prioritizes_concerns_over_earlier_nits_and_exempts_blockers() {
        let mut g = AdvisorEmissionGuard::default();
        let batch = vec![
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "Nit A in file1.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "Nit B in file2.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Concern,
                note: "Important Concern C in file3.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Blocker,
                note: "Critical bug D in file4.rs".into(),
            },
        ];
        let out = g.admit(batch, 2);
        // Budget=2 non-blockers: Concern C + Nit A admitted; Nit B overflowed; Blocker D exempt!
        assert_eq!(out[0].decision, GuardDecision::Admitted);
        assert_eq!(out[1].decision, GuardDecision::DroppedBudgetOverflow);
        assert_eq!(out[2].decision, GuardDecision::Admitted);
        assert_eq!(out[3].decision, GuardDecision::Admitted);
    }

    #[test]
    fn trigram_candidate_vetoes_distinct_locations_operators_and_tickets_while_catching_paraphrases()
     {
        // Hard-conflict veto negative samples (Codex B8 counterexamples):
        assert!(has_hard_semantic_conflict(
            "src/foo.rs:100 更新缓存时漏掉读锁，请在访问共享缓存前加锁",
            "src/foo.rs:200 更新缓存时漏掉写锁，请在访问共享缓存前加锁",
        ));
        assert!(has_hard_semantic_conflict(
            "Missing error check on src/main.rs:42",
            "Missing error check on src/main.rs:99",
        ));
        assert!(has_hard_semantic_conflict(
            "Nit A in file1.rs",
            "Nit B in file2.rs",
        ));
        assert!(has_hard_semantic_conflict(
            "Guard condition checks retry_count > 3 instead of retry_count >= 5",
            "Guard condition checks retry_count < 3 instead of retry_count >= 5",
        ));
        assert!(has_hard_semantic_conflict(
            "Unverified claim on PR #307 merge status",
            "Unverified claim on PR #313 merge status",
        ));

        // Real Chinese paraphrase duplicate MUST replace undelivered note 1-to-1!
        let g = AdvisorEmissionGuard::default();
        let undel = vec![UndeliveredCandidate {
            id: "n_old1".into(),
            severity: Severity::Concern,
            source_step: 51,
            raw_text: "step 51 把 52 张未投递 card 归因于 stop_wait=off 不准确：src/hook.rs:1118-1140 在 Stop 仍投递 pending blocker 与 final review 完成后的 concern".into(),
        }];
        let res = g.admit_for_review(
            vec![
                RawAdvisorNote {
                    severity: Severity::Concern,
                    note: "step 60 把 52 条未送卡片归因于 stop_wait=off + wip_concern=defer 未核实：src/hook.rs:1118-1140 在 Stop 仍投递 pending blocker 与 done 后的 concern".into(),
                },
                // Distinct location in same file MUST NOT merge
                RawAdvisorNote {
                    severity: Severity::Concern,
                    note: "src/foo.rs:200 更新缓存时漏掉写锁，请在访问共享缓存前加锁".into(),
                },
            ],
            &undel,
            &[],
            4,
        );
        assert_eq!(
            res[0].decision,
            GuardDecision::ReplaceUndelivered {
                replaced_id: "n_old1".into(),
                merged_severity: Severity::Concern,
            }
        );
        assert_eq!(res[1].decision, GuardDecision::Admitted);

        // Undelivered Blocker MUST NOT be overwritten by a lower-severity paraphrase
        let undel_blocker = vec![UndeliveredCandidate {
            id: "n_blk1".into(),
            severity: Severity::Blocker,
            source_step: 10,
            raw_text: "step 51 把 52 张未投递 card 归因于 stop_wait=off 不准确：src/hook.rs:1118-1140 在 Stop 仍投递 pending blocker 与 final review 完成后的 concern".into(),
        }];
        let res_blk = g.admit_for_review(
            vec![RawAdvisorNote {
                severity: Severity::Concern,
                note: "step 60 把 52 条未送卡片归因于 stop_wait=off + wip_concern=defer 未核实：src/hook.rs:1118-1140 在 Stop 仍投递 pending blocker 与 done 后的 concern".into(),
            }],
            &undel_blocker,
            &[],
            4,
        );
        assert_eq!(
            res_blk[0].decision,
            GuardDecision::DroppedDuplicate(Severity::Blocker)
        );
    }

    #[test]
    fn guard_confirmed_delivered_allows_escalation_and_rewind_invalidation() {
        let mut g = AdvisorEmissionGuard::default();
        g.record_confirmed_delivered(
            "n_1".into(),
            Severity::Concern,
            20,
            "src/hook.rs:1124 在 Stop 仍投递 pending blocker 与 done 后的 concern，需要核对 card 生成路径",
        );

        // Same severity paraphrase against confirmed delivered -> suppressed
        let r1 = g.admit_for_review(
            vec![RawAdvisorNote {
                severity: Severity::Concern,
                note: "src/hook.rs:1124 在 Stop 仍投递 pending blocker 与 done 后的 concern，建议核对 card 生成路径".into(),
            }],
            &[],
            &[],
            4,
        );
        assert_eq!(
            r1[0].decision,
            GuardDecision::DroppedDuplicate(Severity::Concern)
        );

        // Escalation to Blocker -> admitted!
        let r2 = g.admit_for_review(
            vec![RawAdvisorNote {
                severity: Severity::Blocker,
                note: "src/hook.rs:1124 在 Stop 仍投递 pending blocker 与 done 后的 concern，建议核对 card 生成路径".into(),
            }],
            &[],
            &[],
            4,
        );
        assert_eq!(r2[0].decision, GuardDecision::Admitted);

        // Rewind to step 18 invalidates step-20 confirmed entry -> fresh admission allowed again!
        assert_eq!(g.invalidate_from_step(18), 1);
        let r3 = g.admit_for_review(
            vec![RawAdvisorNote {
                severity: Severity::Concern,
                note: "src/hook.rs:1124 在 Stop 仍投递 pending blocker 与 done 后的 concern，需要核对 card 生成路径".into(),
            }],
            &[],
            &[],
            4,
        );
        assert_eq!(r3[0].decision, GuardDecision::Admitted);
    }

    #[test]
    fn hardened_conflict_vetoes_protected_ids_and_note_id_independent_history() {
        // 1. Task handle conflict overrides identical file:line even with high trigram Jaccard!
        assert!(has_hard_semantic_conflict(
            "src/foo.rs:42 polling background task_id=alpha returned error status on retry loop",
            "src/foo.rs:42 polling background task_id=bravo returned error status on retry loop",
        ));
        // 2. Longest-extension-first fixes foo.tsx:42 vs foo.tsx:99 & case-sensitive paths
        assert!(has_hard_semantic_conflict(
            "Missing null check in src/foo.tsx:42 before rendering",
            "Missing null check in src/foo.tsx:99 before rendering",
        ));
        assert!(has_hard_semantic_conflict(
            "Mismatch in src/Foo.rs:10 handler",
            "Mismatch in src/foo.rs:10 handler",
        ));
        // 3. Compact unspaced comparison signatures (`x>3` vs `x<3`, `x>3` vs `x>30`, `a<b` vs `b<a`)
        assert!(has_hard_semantic_conflict(
            "Loop guard uses x>3 which skips boundary",
            "Loop guard uses x<3 which skips boundary",
        ));
        assert!(has_hard_semantic_conflict(
            "Loop guard uses x>3 which skips boundary",
            "Loop guard uses x>30 which skips boundary",
        ));
        // 4. Typed status & compiler diagnostic codes
        assert!(has_hard_semantic_conflict(
            "Endpoint returns HTTP 403 when token is missing",
            "Endpoint returns HTTP 404 when token is missing",
        ));
        assert!(has_hard_semantic_conflict(
            "Build fails with E0308 type mismatch in handler",
            "Build fails with E0502 borrow conflict in handler",
        ));

        // 5. Protected IDs protect an undelivered Blocker even when incoming note is downgraded Concern!
        let undel = vec![UndeliveredCandidate {
            id: "n_blk".into(),
            severity: Severity::Blocker,
            source_step: 10,
            raw_text: "src/hook.rs:120 skips generation check before mutating outbox pending files"
                .into(),
        }];
        let proposed = vec![RawAdvisorNote {
            severity: Severity::Concern,
            note: "src/hook.rs:120 skips generation check before mutating outbox pending files"
                .into(),
        }];
        let protected = compute_protected_undelivered_ids(&proposed, &undel);
        assert!(
            protected.contains("n_blk"),
            "downgraded Concern paraphrase must still protect n_blk from retract_ids"
        );

        // 6. Anchor-gated telemetry-masked channel merges step/elapsed drift on same file:line
        let g = AdvisorEmissionGuard::default();
        let undel_step = vec![UndeliveredCandidate {
            id: "n_wait".into(),
            severity: Severity::Concern,
            source_step: 15,
            raw_text: "step 15 src/worker.rs:88 awaited 30s without checking exit status".into(),
        }];
        let res = g.admit_for_review(
            vec![RawAdvisorNote {
                severity: Severity::Concern,
                note: "step 28 src/worker.rs:88 awaited 120s without checking exit status".into(),
            }],
            &undel_step,
            &[],
            4,
        );
        assert!(matches!(
            res[0].decision,
            GuardDecision::ReplaceUndelivered { ref replaced_id, .. } if replaced_id == "n_wait"
        ));

        // 7. Distinct note_ids with identical normalized text keep separate source_steps on rewind!
        let mut g2 = AdvisorEmissionGuard::default();
        g2.record_confirmed_delivered(
            "n_early".into(),
            Severity::Concern,
            10,
            "Verify lock order in src/ctl.rs:50 before committing",
        );
        g2.record_confirmed_delivered(
            "n_late".into(),
            Severity::Blocker,
            50,
            "Verify lock order in src/ctl.rs:50 before committing",
        );
        assert_eq!(g2.invalidate_from_step(40), 1);
        assert_eq!(g2.entries.len(), 1);
        assert_eq!(g2.entries[0].note_id, "n_early");
        assert_eq!(g2.entries[0].source_step, 10);
    }

    #[test]
    fn m5_confirmed_delivered_order_before_excludes_legacy_rewound_reset_inflight_and_future() {
        let mut g = AdvisorEmissionGuard::default();
        // LegacyUnknown entry (unproven delivery origin) -> MUST be excluded
        g.entries.push(GuardEntry {
            key: "legacy key".into(),
            severity: Severity::Concern,
            origin: GuardEntryOrigin::LegacyUnknown,
            note_id: "n_legacy".into(),
            source_step: 1,
            raw_excerpt: "legacy note".into(),
        });
        // Confirmed entry without note_id -> MUST be excluded
        g.record_confirmed_delivered(String::new(), Severity::Concern, 2, "no id note");
        // Valid confirmed entries in confirmation order
        g.record_confirmed_delivered("n_1".into(), Severity::Concern, 5, "first delivered note");
        g.record_confirmed_delivered("n_2".into(), Severity::Blocker, 8, "second delivered note");
        g.record_confirmed_delivered("n_3".into(), Severity::Concern, 12, "inflight locked note");
        g.record_confirmed_delivered("n_4".into(), Severity::Concern, 15, "at batch first step");
        g.record_confirmed_delivered("n_5".into(), Severity::Concern, 25, "future rewound note");

        // Rewind to step 20 drops n_5
        assert_eq!(g.invalidate_from_step(20), 1);

        let locked = BTreeSet::from(["n_3".to_string()]);
        let map = g.confirmed_delivered_order_before(Some(15), 15, &locked);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("n_1"));
        assert!(map.contains_key("n_2"));
        assert!(
            map["n_2"] > map["n_1"],
            "later confirmation order must have higher index"
        );
        assert!(!map.contains_key("n_legacy"));
        assert!(!map.contains_key("n_3"));
        assert!(!map.contains_key("n_4"));
        assert!(!map.contains_key("n_5"));

        // ctl reset clears all entries
        g.reset();
        assert!(
            g.confirmed_delivered_order_before(Some(100), 100, &BTreeSet::new())
                .is_empty()
        );
    }
}
