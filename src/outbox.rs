use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{Config, Severity, WipConcern, ensure_private_dir, set_private_file_perms};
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
            let mut f = File::create(&tmp_path)
                .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp_path.display()))?;
        }
        set_private_file_perms(&tmp_path);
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
        combined.sort_by(|a, b| {
            b.note
                .severity
                .cmp(&a.note.severity)
                .then_with(|| b.note.source_step.cmp(&a.note.source_step))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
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

    pub fn invalidate_pending_from_step(&self, from_step: i64) -> Vec<OutboxNote> {
        let mut removed = Vec::new();
        for item in self.list_all_pending() {
            if item.note.source_step >= from_step {
                let _ = fs::remove_file(&item.path);
                removed.push(item.note);
            }
        }
        removed
    }

    pub fn retract_by_ids(&self, generation: u64, ids: &[String]) -> Vec<OutboxNote> {
        if ids.is_empty() {
            return Vec::new();
        }
        let mut retracted = Vec::new();
        for item in self.list_pending(generation) {
            if ids.iter().any(|id| id == &item.note.id) && fs::remove_file(&item.path).is_ok() {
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
            if fs::rename(&item.path, &dst).is_err()
                && Self::write_note_atomic(&self.delivered_dir, &item.note).is_ok()
            {
                let _ = fs::remove_file(&item.path);
            }
        }
    }

    /// Phase 2 commit: move pending items into `cards/` with `is_card = true`.
    pub fn move_to_cards(&self, items: &[SelectedNote]) {
        if items.is_empty() {
            return;
        }
        for item in items {
            if Self::write_note_atomic(
                &self.cards_dir,
                &OutboxNote {
                    is_card: true,
                    ..item.note.clone()
                },
            )
            .is_ok()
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
        let Ok(entries) = fs::read_dir(&self.delivered_dir) else {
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

/// Split notes into `(selected, overflow)`: all `Blocker`s are always included;
/// non-blockers are capped at `max_non_blockers`.
pub fn split_by_budget(
    notes: Vec<SelectedNote>,
    max_non_blockers: usize,
) -> (Vec<SelectedNote>, Vec<SelectedNote>) {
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
    fn outbox_ordering_retract_invalidation_and_card_isolation() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();

        let mut st = State::default();
        let cfg = Config::default();

        let n1 = Outbox::make_note(&mut st, 0, 5, Severity::Concern, "c1".into(), false);
        let n2 = Outbox::make_note(&mut st, 0, 8, Severity::Blocker, "b1".into(), false);
        let c1 = Outbox::make_note(&mut st, 0, 2, Severity::Nit, "old card".into(), true);
        ob.enqueue_pending(&n1).unwrap();
        ob.enqueue_pending(&n2).unwrap();
        ob.enqueue_card(&c1).unwrap();

        // Mid-turn default (wip_concern=defer): only blocker selected, card NOT flushed
        let mid = ob.select_mid_turn(0, &st, &cfg);
        assert_eq!(mid.len(), 1);
        assert_eq!(mid[0].note.id, n2.id);

        // Retract c1 doesn't touch pending; retract n1 removes n1
        let retracted = ob.retract_by_ids(0, std::slice::from_ref(&n1.id));
        assert_eq!(retracted.len(), 1);
        assert_eq!(ob.list_pending(0).len(), 1);

        // Fresh turn selects cards + blockers
        let (fresh, overflow) = ob.select_cards_and_blockers(0, 4);
        assert!(overflow.is_empty());
        assert_eq!(fresh.len(), 2);
        assert_eq!(fresh[0].note.severity, Severity::Blocker);
        assert!(fresh[1].note.is_card);

        ob.commit_delivered(&fresh);
        assert!(ob.list_cards().is_empty());
        assert!(ob.list_pending(0).is_empty());
        assert_eq!(ob.list_delivered().len(), 2);
    }
}
