use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{Config, Severity, WipConcern, create_private_file, ensure_private_dir};
use crate::state::{State, now_ms};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxNote {
    pub id: String,
    pub generation: u64,
    pub source_step: i64,
    pub created_inv: u64,
    pub seq: u64,
    pub severity: Severity,
    pub note: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub is_card: bool,
}

#[derive(Debug, Clone)]
pub struct SelectedNote {
    pub note: OutboxNote,
    pub path: PathBuf,
}

pub struct Outbox {
    pending_dir: PathBuf,
    cards_dir: PathBuf,
    delivered_dir: PathBuf,
}

impl Outbox {
    pub fn new(conv_dir: &Path) -> Self {
        let base = conv_dir.join("outbox");
        Self {
            pending_dir: base.join("pending"),
            cards_dir: base.join("cards"),
            delivered_dir: base.join("delivered"),
        }
    }

    pub fn ensure_dirs(&self) -> Result<(), String> {
        for d in [&self.pending_dir, &self.cards_dir, &self.delivered_dir] {
            ensure_private_dir(d).map_err(|e| format!("create {}: {e}", d.display()))?;
        }
        Ok(())
    }

    fn note_filename(note: &OutboxNote) -> String {
        format!(
            "{:08}-{}-{:08}-{}.json",
            note.created_inv,
            note.severity.priority_digit(),
            note.seq,
            note.id
        )
    }

    fn write_note_atomic(dir: &Path, note: &OutboxNote) -> Result<PathBuf, String> {
        ensure_private_dir(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let final_path = dir.join(Self::note_filename(note));
        let tmp_path = dir.join(format!(
            ".{}.tmp.{}",
            Self::note_filename(note),
            std::process::id()
        ));
        let bytes = serde_json::to_vec_pretty(note).map_err(|e| format!("serialize note: {e}"))?;
        {
            let mut f = create_private_file(&tmp_path)
                .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp_path.display()))?;
        }
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| format!("rename {}: {e}", final_path.display()))?;
        Ok(final_path)
    }

    pub fn make_note(
        state: &mut State,
        generation: u64,
        source_step: i64,
        severity: Severity,
        note_text: String,
        is_card: bool,
    ) -> OutboxNote {
        state.outbox_seq = state.outbox_seq.saturating_add(1);
        let short_id = Uuid::new_v4().simple().to_string();
        let id = format!("n_{}", &short_id[..8]);
        OutboxNote {
            id,
            generation,
            source_step,
            created_inv: state.invocation_count,
            seq: state.outbox_seq,
            severity,
            note: note_text,
            created_at_ms: now_ms(),
            is_card,
        }
    }

    pub fn enqueue_pending(&self, note: &OutboxNote) -> Result<PathBuf, String> {
        Self::write_note_atomic(&self.pending_dir, note)
    }

    pub fn enqueue_card(&self, note: &OutboxNote) -> Result<PathBuf, String> {
        let mut card = note.clone();
        card.is_card = true;
        Self::write_note_atomic(&self.cards_dir, &card)
    }

    fn read_dir_notes(dir: &Path) -> Vec<SelectedNote> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path)
                && let Ok(note) = serde_json::from_str::<OutboxNote>(&text)
            {
                out.push(SelectedNote { note, path });
            }
        }
        // Latest source_step first; within same step: Blocker -> Concern -> Nit; then ascending seq.
        out.sort_by(|a, b| {
            b.note
                .source_step
                .cmp(&a.note.source_step)
                .then_with(|| b.note.severity.cmp(&a.note.severity))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
        out
    }

    pub fn list_pending(&self, generation: u64) -> Vec<SelectedNote> {
        Self::read_dir_notes(&self.pending_dir)
            .into_iter()
            .filter(|s| s.note.generation == generation)
            .collect()
    }

    pub fn list_all_pending(&self) -> Vec<SelectedNote> {
        Self::read_dir_notes(&self.pending_dir)
    }

    pub fn list_cards(&self) -> Vec<SelectedNote> {
        Self::read_dir_notes(&self.cards_dir)
    }

    pub fn list_delivered(&self) -> Vec<SelectedNote> {
        Self::read_dir_notes(&self.delivered_dir)
    }

    /// List all undelivered notes visible to the current branch: current-generation `pending/`
    /// plus any `cards/` still awaiting delivery (deduplicated by `note.id`).
    pub fn list_undelivered(&self, generation: u64) -> Vec<SelectedNote> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for item in self
            .list_pending(generation)
            .into_iter()
            .chain(self.list_cards())
        {
            if seen.insert(item.note.id.clone()) {
                out.push(item);
            }
        }
        out.sort_by(|a, b| {
            b.note
                .source_step
                .cmp(&a.note.source_step)
                .then_with(|| b.note.severity.cmp(&a.note.severity))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
        out
    }

    /// Select all pending cards plus any current-generation pending blockers for a fresh human turn.
    pub fn select_cards_and_blockers(
        &self,
        generation: u64,
        max_non_blockers: usize,
    ) -> (Vec<SelectedNote>, Vec<SelectedNote>) {
        let mut combined = self.list_cards();
        for p in self.list_pending(generation) {
            if p.note.severity == Severity::Blocker {
                combined.push(p);
            }
        }
        split_by_budget(combined, max_non_blockers)
    }

    /// Select mid-turn notes: NEVER flush cards/; always include blockers (immune-exempt),
    /// and include concerns only when `wip_concern == Steer` and not immune.
    pub fn select_mid_turn(
        &self,
        generation: u64,
        state: &State,
        cfg: &Config,
    ) -> Vec<SelectedNote> {
        let immune = state.is_immune(cfg.immune_turns);
        let eligible: Vec<SelectedNote> = self
            .list_pending(generation)
            .into_iter()
            .filter(|s| {
                s.note.severity == Severity::Blocker
                    || (s.note.severity == Severity::Concern
                        && cfg.wip_concern == WipConcern::Steer
                        && !immune)
            })
            .collect();
        let (selected, _overflow) = split_by_budget(eligible, cfg.max_notes_per_update);
        selected
    }

    /// Two-phase helper: find all undelivered notes (`pending/` and `cards/`) at
    /// `source_step >= from_step` WITHOUT deleting them yet, so callers can `persist_state`
    /// first and invoke `drop_files` after (Invariant 5).
    pub fn find_pending_from_step(&self, from_step: i64) -> Vec<SelectedNote> {
        self.list_all_pending()
            .into_iter()
            .chain(self.list_cards())
            .filter(|item| item.note.source_step >= from_step)
            .collect()
    }

    pub fn retract_by_ids(&self, generation: u64, ids: &[String]) -> Vec<OutboxNote> {
        if ids.is_empty() {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        let mut retracted = Vec::new();
        for item in self
            .list_pending(generation)
            .into_iter()
            .chain(self.list_cards())
        {
            if ids.iter().any(|id| id == &item.note.id)
                && fs::remove_file(&item.path).is_ok()
                && seen.insert(item.note.id.clone())
            {
                retracted.push(item.note);
            }
        }
        retracted
    }

    /// Phase 2 commit: move files to `delivered/` ONLY AFTER `persist_state` succeeded.
    pub fn commit_delivered(&self, items: &[SelectedNote]) {
        if items.is_empty() {
            return;
        }
        let _ = ensure_private_dir(&self.delivered_dir);
        for item in items {
            let Some(fname) = item.path.file_name() else {
                continue;
            };
            let dst = self.delivered_dir.join(fname);
            if item.path == dst {
                continue;
            }
            if fs::rename(&item.path, &dst).is_err()
                && Self::write_note_atomic(&self.delivered_dir, &item.note).is_ok()
            {
                let _ = fs::remove_file(&item.path);
            }
        }
    }

    /// Phase 2 commit: move items into `cards/` with `is_card = true`.
    /// Safe and idempotent even if an item is already inside `cards/`.
    pub fn move_to_cards(&self, items: &[SelectedNote]) {
        if items.is_empty() {
            return;
        }
        for item in items {
            if let Ok(dst) = Self::write_note_atomic(
                &self.cards_dir,
                &OutboxNote {
                    is_card: true,
                    ..item.note.clone()
                },
            ) && item.path != dst
            {
                let _ = fs::remove_file(&item.path);
            }
        }
    }

    pub fn drop_files(&self, items: &[SelectedNote]) {
        for item in items {
            let _ = fs::remove_file(&item.path);
        }
    }

    pub fn prune_delivered(&self, keep_max: usize) {
        Self::prune_json_dir_by_mtime(&self.delivered_dir, keep_max);
    }

    /// Cap `cards/` under `state.lock` while strictly preserving higher-severity notes:
    /// evicts lowest-severity / oldest cards (`severity ASC, created_at_ms ASC, seq ASC`)
    /// so `Nit`s can NEVER evict undelivered `Concern` or `Blocker` cards!
    pub fn prune_cards(&self, keep_max: usize) {
        let mut cards = self.list_cards();
        if cards.len() <= keep_max {
            return;
        }
        cards.sort_by(|a, b| {
            a.note
                .severity
                .cmp(&b.note.severity)
                .then_with(|| a.note.created_at_ms.cmp(&b.note.created_at_ms))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
        let to_remove = cards.len() - keep_max;
        for item in cards.into_iter().take(to_remove) {
            let _ = fs::remove_file(&item.path);
        }
    }

    fn prune_json_dir_by_mtime(dir: &Path, keep_max: usize) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<(u64, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) != Some("json") {
                    return None;
                }
                let mtime = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                Some((mtime, p))
            })
            .collect();
        if files.len() <= keep_max {
            return;
        }
        files.sort_by_key(|(mtime, _)| *mtime);
        let to_remove = files.len() - keep_max;
        for (_, p) in files.into_iter().take(to_remove) {
            let _ = fs::remove_file(p);
        }
    }
}

/// Split notes into `(selected, overflow)`:
/// Allocates `max_non_blockers` strictly in `(severity DESC, source_step DESC, seq ASC)` order
/// so lower-severity `Nit`s from a later step can NEVER evict a `Concern` from an earlier step.
/// All `Blocker`s are always exempt from budget caps.
pub fn split_by_budget(
    mut notes: Vec<SelectedNote>,
    max_non_blockers: usize,
) -> (Vec<SelectedNote>, Vec<SelectedNote>) {
    notes.sort_by(|a, b| {
        b.note
            .severity
            .cmp(&a.note.severity)
            .then_with(|| b.note.source_step.cmp(&a.note.source_step))
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });
    let mut selected = Vec::new();
    let mut overflow = Vec::new();
    let mut non_blockers = 0usize;
    for item in notes {
        if item.note.severity == Severity::Blocker {
            selected.push(item);
        } else if non_blockers < max_non_blockers {
            non_blockers += 1;
            selected.push(item);
        } else {
            overflow.push(item);
        }
    }
    (selected, overflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn outbox_ordering_retract_idempotent_cards_and_severity_budget() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();

        let mut st = State::default();
        let cfg = Config::default();

        // Step 19 concern + two Step 20 nits: budget=2 must keep the concern over a nit!
        let c19 = Outbox::make_note(&mut st, 0, 19, Severity::Concern, "c19".into(), false);
        let nit20_a = Outbox::make_note(&mut st, 0, 20, Severity::Nit, "n20a".into(), false);
        let nit20_b = Outbox::make_note(&mut st, 0, 20, Severity::Nit, "n20b".into(), false);
        let b18 = Outbox::make_note(&mut st, 0, 18, Severity::Blocker, "b18".into(), false);
        ob.enqueue_pending(&c19).unwrap();
        ob.enqueue_pending(&nit20_a).unwrap();
        ob.enqueue_pending(&nit20_b).unwrap();
        ob.enqueue_pending(&b18).unwrap();

        let pend = ob.list_pending(0);
        let (sel, ovf) = split_by_budget(pend, 2);
        assert_eq!(sel.len(), 3); // 1 blocker + 1 concern + 1 nit
        assert_eq!(sel[0].note.severity, Severity::Blocker);
        assert_eq!(sel[1].note.severity, Severity::Concern);
        assert_eq!(sel[2].note.severity, Severity::Nit);
        assert_eq!(ovf.len(), 1);
        assert_eq!(ovf[0].note.severity, Severity::Nit);

        // move_to_cards called on an item ALREADY in cards/ must NOT delete it
        let card = Outbox::make_note(&mut st, 0, 2, Severity::Nit, "old card".into(), true);
        ob.enqueue_card(&card).unwrap();
        let cards_before = ob.list_cards();
        assert_eq!(cards_before.len(), 1);
        ob.move_to_cards(&cards_before);
        assert_eq!(ob.list_cards().len(), 1);

        // Mid-turn default (wip_concern=defer): only blocker selected, card NOT flushed
        let mid = ob.select_mid_turn(0, &st, &cfg);
        assert_eq!(mid.len(), 1);
        assert_eq!(mid[0].note.id, b18.id);

        // Retract c19 removes c19
        let retracted = ob.retract_by_ids(0, std::slice::from_ref(&c19.id));
        assert_eq!(retracted.len(), 1);

        // Fresh turn selects cards + blockers
        let (fresh, overflow) = ob.select_cards_and_blockers(0, 4);
        assert!(overflow.is_empty());
        assert_eq!(fresh.len(), 2);
        assert_eq!(fresh[0].note.severity, Severity::Blocker);
        assert!(fresh[1].note.is_card);

        ob.commit_delivered(&fresh);
        assert!(ob.list_cards().is_empty());
        assert_eq!(ob.list_delivered().len(), 2);

        // prune_cards MUST evict Nit cards before older Blocker/Concern cards!
        let old_blocker = Outbox::make_note(
            &mut st,
            0,
            1,
            Severity::Blocker,
            "keep blocker".into(),
            true,
        );
        let new_nit1 = Outbox::make_note(&mut st, 0, 2, Severity::Nit, "drop nit 1".into(), true);
        let new_nit2 = Outbox::make_note(&mut st, 0, 3, Severity::Nit, "drop nit 2".into(), true);
        ob.enqueue_card(&old_blocker).unwrap();
        ob.enqueue_card(&new_nit1).unwrap();
        ob.enqueue_card(&new_nit2).unwrap();
        ob.prune_cards(1);
        let remaining = ob.list_cards();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].note.id, old_blocker.id);
    }

    #[test]
    fn retract_and_rewind_lookup_cover_cards_as_well_as_pending() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();

        let mut st = State::default();
        let card_early =
            Outbox::make_note(&mut st, 0, 5, Severity::Concern, "early card".into(), true);
        let card_late =
            Outbox::make_note(&mut st, 0, 12, Severity::Concern, "late card".into(), true);
        let pend_late =
            Outbox::make_note(&mut st, 0, 14, Severity::Concern, "late pend".into(), false);
        ob.enqueue_card(&card_early).unwrap();
        ob.enqueue_card(&card_late).unwrap();
        ob.enqueue_pending(&pend_late).unwrap();

        let undelivered = ob.list_undelivered(0);
        assert_eq!(undelivered.len(), 3);

        // History rewind to step 10 must find both late card and late pending note, keeping step 5.
        let rewound = ob.find_pending_from_step(10);
        let rewound_ids: BTreeSet<String> = rewound.iter().map(|n| n.note.id.clone()).collect();
        assert!(rewound_ids.contains(&card_late.id));
        assert!(rewound_ids.contains(&pend_late.id));
        assert!(!rewound_ids.contains(&card_early.id));

        // Retracting a note that Stop already moved into cards/ must remove it from cards/.
        let retracted = ob.retract_by_ids(0, std::slice::from_ref(&card_late.id));
        assert_eq!(retracted.len(), 1);
        assert_eq!(retracted[0].id, card_late.id);
        let cards_after = ob.list_cards();
        assert_eq!(cards_after.len(), 1);
        assert_eq!(cards_after[0].note.id, card_early.id);
    }
}
