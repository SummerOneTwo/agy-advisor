use std::collections::BTreeSet;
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

struct ConflictFeatures {
    file_anchors: BTreeSet<String>,
    ticket_ids: BTreeSet<String>,
    cmp_ops: BTreeSet<&'static str>,
    lower_raw: String,
}

fn file_anchor_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:[a-z0-9_.-]+/)*[a-z0-9_.-]+\.(?:rs|ts|tsx|js|jsx|py|go|md|toml|json|yaml|yml|sh|swift|html|css|sql|c|cc|cpp|h|hpp|java|kt)(?::\d+(?:-\d+)?)?",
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

fn extract_cmp_ops(raw: &str) -> BTreeSet<&'static str> {
    let mut ops = BTreeSet::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        let next = bytes.get(i + 1).copied();
        match b {
            b'>' => {
                // Skip arrows (`->`, `=>`) and XML closing tags (`</tag>`, `tag>`)
                if prev == Some(b'-') || prev == Some(b'=') {
                    i += 1;
                    continue;
                }
                if next == Some(b'=') {
                    ops.insert(">=");
                    i += 2;
                    continue;
                }
                if prev == Some(b' ') || next == Some(b' ') {
                    ops.insert(">");
                }
            }
            b'<' => {
                if next == Some(b'=') {
                    ops.insert("<=");
                    i += 2;
                    continue;
                }
                if prev == Some(b' ')
                    && (next == Some(b' ') || next.is_some_and(|c| c.is_ascii_digit()))
                {
                    ops.insert("<");
                }
            }
            b'=' if next == Some(b'=') => {
                ops.insert("==");
                i += 2;
                continue;
            }
            b'!' if next == Some(b'=') => {
                ops.insert("!=");
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    ops
}

fn extract_conflict_features(raw: &str) -> ConflictFeatures {
    let lower_raw = raw.to_lowercase();
    let file_anchors: BTreeSet<String> = file_anchor_regex()
        .find_iter(&lower_raw)
        .map(|m| m.as_str().to_string())
        .collect();
    let ticket_ids: BTreeSet<String> = ticket_id_regex()
        .find_iter(&lower_raw)
        .map(|m| m.as_str().split_whitespace().collect::<String>())
        .collect();
    let cmp_ops = extract_cmp_ops(raw);
    ConflictFeatures {
        file_anchors,
        ticket_ids,
        cmp_ops,
        lower_raw,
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

/// Hard-conflict veto (B8): returns `true` when two candidate texts point to distinct locations,
/// identifiers, comparison directions, or opposite operations and MUST NOT be merged.
pub fn has_hard_semantic_conflict(raw_a: &str, raw_b: &str) -> bool {
    let fa = extract_conflict_features(raw_a);
    let fb = extract_conflict_features(raw_b);
    features_conflict(&fa, &fb)
}

fn features_conflict(fa: &ConflictFeatures, fb: &ConflictFeatures) -> bool {
    // 1. Disjoint file paths / file:line anchors (e.g. `src/foo.rs:100` vs `:200`, `file1.rs` vs `file2.rs`)
    if !fa.file_anchors.is_empty()
        && !fb.file_anchors.is_empty()
        && fa.file_anchors.is_disjoint(&fb.file_anchors)
    {
        return true;
    }
    // 2. Disjoint ticket/PR/issue IDs (e.g. `PR #307` vs `PR #313`, `THT-11816` vs `THT-14172`)
    if !fa.ticket_ids.is_empty()
        && !fb.ticket_ids.is_empty()
        && fa.ticket_ids.is_disjoint(&fb.ticket_ids)
    {
        return true;
    }
    // 3. Conflicting comparison operators (e.g. `retry_count > 3` vs `retry_count < 3`)
    if !fa.cmp_ops.is_empty() && !fb.cmp_ops.is_empty() && fa.cmp_ops != fb.cmp_ops {
        return true;
    }
    // 4. Explicit opposite polarity tokens (e.g. `读锁` vs `写锁`)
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
/// - Exact normalized match (when raw texts don't have a hard comparison/polarity conflict), OR
/// - 3-gram candidate match (`jaccard >= 0.35 || (overlap >= 0.55 && jaccard >= 0.30)` with
///   at least `MIN_TRIGRAMS_FOR_FUZZY` trigrams on both sides) AND no hard semantic conflict.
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
    if grams_a.len() < MIN_TRIGRAMS_FOR_FUZZY || grams_b.len() < MIN_TRIGRAMS_FOR_FUZZY {
        return false;
    }
    let (jaccard, overlap) = trigram_similarity(grams_a, grams_b);
    jaccard >= 0.35 || (overlap >= 0.55 && jaccard >= 0.30)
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
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| (!note_id.is_empty() && e.note_id == note_id) || e.key == norm)
        {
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
}
