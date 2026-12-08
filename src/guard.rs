use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::config::{Severity, set_private_file_perms};

const MAX_GUARD_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAdvisorNote {
    pub severity: Severity,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEntry {
    pub key: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdvisorEmissionGuard {
    #[serde(default)]
    pub entries: Vec<GuardEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Admitted,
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
            let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        }
        set_private_file_perms(&tmp);
        fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }

    pub fn reset(&mut self) {
        self.entries.clear();
    }

    /// Filter and deduplicate a batch of advisor notes, returning every note with its exact disposition.
    /// Non-blockers are capped at `max_non_blockers`; blockers are always exempt from budget caps.
    pub fn admit(
        &mut self,
        notes: Vec<RawAdvisorNote>,
        max_non_blockers: usize,
    ) -> Vec<GuardedOutcome> {
        let mut results = Vec::with_capacity(notes.len());
        let mut admitted_non_blockers = 0usize;

        for note in notes {
            let norm = normalize_note(&note.note);
            if is_empty_or_platitude(&norm) {
                results.push(GuardedOutcome {
                    note,
                    decision: GuardDecision::DroppedEmptyOrPlatitude,
                });
                continue;
            }

            if let Some(pos) = self.entries.iter().position(|e| e.key == norm) {
                let prev = self.entries[pos].severity;
                if note.severity <= prev {
                    results.push(GuardedOutcome {
                        note,
                        decision: GuardDecision::DroppedDuplicate(prev),
                    });
                    continue;
                }
                // Severity escalated: enforce budget on non-blockers before admitting
                if note.severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers {
                    results.push(GuardedOutcome {
                        note,
                        decision: GuardDecision::DroppedBudgetOverflow,
                    });
                    continue;
                }
                self.entries[pos].severity = note.severity;
                if note.severity != Severity::Blocker {
                    admitted_non_blockers += 1;
                }
                results.push(GuardedOutcome {
                    note,
                    decision: GuardDecision::Admitted,
                });
                continue;
            }

            if note.severity != Severity::Blocker && admitted_non_blockers >= max_non_blockers {
                results.push(GuardedOutcome {
                    note,
                    decision: GuardDecision::DroppedBudgetOverflow,
                });
                continue;
            }

            if self.entries.len() >= MAX_GUARD_ENTRIES {
                let excess = self.entries.len() - MAX_GUARD_ENTRIES + 1;
                self.entries.drain(0..excess);
            }
            self.entries.push(GuardEntry {
                key: norm,
                severity: note.severity,
            });
            if note.severity != Severity::Blocker {
                admitted_non_blockers += 1;
            }
            results.push(GuardedOutcome {
                note,
                decision: GuardDecision::Admitted,
            });
        }

        results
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

        // Same note at same or lower severity -> duplicate
        let batch2 = vec![
            RawAdvisorNote {
                severity: Severity::Concern,
                note: "Missing error check on src/main.rs:42!".into(),
            },
            RawAdvisorNote {
                severity: Severity::Blocker,
                note: "Missing error check on src/main.rs:42".into(),
            },
        ];
        let out2 = g.admit(batch2, 4);
        assert_eq!(
            out2[0].decision,
            GuardDecision::DroppedDuplicate(Severity::Concern)
        );
        assert_eq!(out2[1].decision, GuardDecision::Admitted);
    }

    #[test]
    fn guard_enforces_non_blocker_budget_while_exempting_blockers() {
        let mut g = AdvisorEmissionGuard::default();
        let batch = vec![
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "Issue A in file1.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Concern,
                note: "Issue B in file2.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Nit,
                note: "Issue C in file3.rs".into(),
            },
            RawAdvisorNote {
                severity: Severity::Blocker,
                note: "Critical bug D in file4.rs".into(),
            },
        ];
        let out = g.admit(batch, 2);
        assert_eq!(out[0].decision, GuardDecision::Admitted);
        assert_eq!(out[1].decision, GuardDecision::Admitted);
        assert_eq!(out[2].decision, GuardDecision::DroppedBudgetOverflow);
        assert_eq!(out[3].decision, GuardDecision::Admitted);
    }
}
