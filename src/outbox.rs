use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{
    Config, Severity, WipConcern, create_private_file_exclusive, ensure_private_dir,
};
use crate::state::{AttemptItem, NoteProvenance, State, now_ms};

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
    /// Human turn sequence where the reviewed steps originated (`None` for pre-v2 legacy cards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_turn: Option<u64>,
    /// Origin boundary provenance for cumulative WIP concern budgeting and card TTL.
    #[serde(default)]
    pub provenance: NoteProvenance,
    /// True when `created_turn` was synthesized during legacy migration so the card is never
    /// mistaken for a real same-turn card during `SettledWake` rescue.
    #[serde(default)]
    pub unknown_origin_turn: bool,
}

#[derive(Debug, Clone)]
pub struct SelectedNote {
    pub note: OutboxNote,
    pub path: PathBuf,
}

pub struct Outbox {
    conv_dir: PathBuf,
    base_dir: PathBuf,
    pending_dir: PathBuf,
    cards_dir: PathBuf,
    inflight_dir: PathBuf,
    delivered_dir: PathBuf,
}

impl Outbox {
    pub fn new(conv_dir: &Path) -> Self {
        let base = conv_dir.join("outbox");
        Self {
            conv_dir: conv_dir.to_path_buf(),
            base_dir: base.clone(),
            pending_dir: base.join("pending"),
            cards_dir: base.join("cards"),
            inflight_dir: base.join("inflight"),
            delivered_dir: base.join("delivered"),
        }
    }

    fn ensure_safe_child_dir(child: &Path, canon_root: &Path) -> Result<PathBuf, String> {
        match fs::symlink_metadata(child) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or non-directory outbox path: {}",
                        child.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(child).map_err(|ce| format!("create {}: {ce}", child.display()))?;
                let meta = fs::symlink_metadata(child)
                    .map_err(|se| format!("stat {}: {se}", child.display()))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or non-directory outbox path after create: {}",
                        child.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(child, fs::Permissions::from_mode(0o700));
                }
            }
            Err(e) => return Err(format!("stat {}: {e}", child.display())),
        }
        let canon = fs::canonicalize(child)
            .map_err(|e| format!("canonicalize {}: {e}", child.display()))?;
        if !canon.starts_with(canon_root) {
            return Err(format!(
                "refusing outbox dir escaping conversation root: {}",
                child.display()
            ));
        }
        Ok(canon)
    }

    /// Safely ensure `conv_dir/outbox/<leaf>` exists without following symlinks at any component
    /// or changing permissions on any symlink target (Invariant 4).
    fn ensure_safe_outbox_dir(&self, target_dir: &Path) -> Result<PathBuf, String> {
        match fs::symlink_metadata(&self.conv_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or non-directory conv_dir: {}",
                        self.conv_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure_private_dir(&self.conv_dir)
                    .map_err(|ce| format!("create {}: {ce}", self.conv_dir.display()))?;
            }
            Err(e) => return Err(format!("stat {}: {e}", self.conv_dir.display())),
        }
        let canon_root = fs::canonicalize(&self.conv_dir)
            .map_err(|e| format!("canonicalize {}: {e}", self.conv_dir.display()))?;
        let base_canon = Self::ensure_safe_child_dir(&self.base_dir, &canon_root)?;
        if target_dir == self.base_dir {
            return Ok(base_canon);
        }
        Self::ensure_safe_child_dir(target_dir, &canon_root)
    }

    fn verify_existing_dir_safe(&self, dir: &Path) -> Result<bool, String> {
        for ancestor in [&self.conv_dir, &self.base_dir, dir] {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!(
                            "refusing non-directory/symlink outbox dir: {}",
                            ancestor.display()
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(format!("stat {}: {e}", ancestor.display())),
            }
        }
        let canon_root = fs::canonicalize(&self.conv_dir)
            .map_err(|e| format!("canonicalize {}: {e}", self.conv_dir.display()))?;
        let canon_dir =
            fs::canonicalize(dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
        if !canon_dir.starts_with(&canon_root) {
            return Err(format!(
                "refusing outbox dir escaping conversation root: {}",
                dir.display()
            ));
        }
        Ok(true)
    }

    pub fn ensure_dirs(&self) -> Result<(), String> {
        for d in [
            &self.pending_dir,
            &self.cards_dir,
            &self.inflight_dir,
            &self.delivered_dir,
        ] {
            self.ensure_safe_outbox_dir(d)?;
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

    fn write_note_atomic(&self, dir: &Path, note: &OutboxNote) -> Result<PathBuf, String> {
        let canon_dir = self.ensure_safe_outbox_dir(dir)?;
        let fname = Self::note_filename(note);
        let final_path = dir.join(&fname);
        if let Ok(meta) = fs::symlink_metadata(&final_path)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing symlink outbox destination: {}",
                final_path.display()
            ));
        }
        let tmp_path = canon_dir.join(format!(
            ".{}.tmp.{}.{}",
            fname,
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let bytes = serde_json::to_vec_pretty(note).map_err(|e| format!("serialize note: {e}"))?;
        let write_res = (|| -> Result<(), String> {
            let mut f = create_private_file_exclusive(&tmp_path)
                .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", tmp_path.display()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        let canon_final = canon_dir.join(&fname);
        if let Ok(meta) = fs::symlink_metadata(&canon_final)
            && meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "refusing symlink outbox destination: {}",
                final_path.display()
            ));
        }
        if let Err(e) = fs::rename(&tmp_path, &canon_final) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename {}: {e}", final_path.display()));
        }
        Ok(final_path)
    }

    /// Safely unlink an outbox note file after verifying it is not a symlink and stays within `conv_dir`.
    pub fn remove_note_file_checked(&self, path: &Path) -> Result<(), String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("stat {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing to unlink non-regular/symlink outbox path: {}",
                path.display()
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| format!("missing parent for {}", path.display()))?;
        let canon_root = fs::canonicalize(&self.conv_dir)
            .map_err(|e| format!("canonicalize {}: {e}", self.conv_dir.display()))?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("canonicalize {}: {e}", parent.display()))?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(format!(
                "refusing to unlink file outside conversation root: {}",
                path.display()
            ));
        }
        if let Err(e) = fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("unlink {}: {e}", path.display()));
        }
        Ok(())
    }

    pub fn make_note(
        state: &mut State,
        generation: u64,
        source_step: i64,
        severity: Severity,
        note_text: String,
        is_card: bool,
    ) -> OutboxNote {
        Self::make_note_for_turn(
            state,
            generation,
            source_step,
            Some(state.human_turn_seq),
            severity,
            note_text,
            is_card,
        )
    }

    pub fn make_note_for_turn(
        state: &mut State,
        generation: u64,
        source_step: i64,
        created_turn: Option<u64>,
        severity: Severity,
        note_text: String,
        is_card: bool,
    ) -> OutboxNote {
        let provenance = if created_turn.is_none() {
            NoteProvenance::Legacy
        } else {
            NoteProvenance::WipOrPaused
        };
        Self::make_note_with_provenance(
            state,
            generation,
            source_step,
            created_turn,
            provenance,
            severity,
            note_text,
            is_card,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn make_note_with_provenance(
        state: &mut State,
        generation: u64,
        source_step: i64,
        created_turn: Option<u64>,
        provenance: NoteProvenance,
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
            created_turn,
            provenance,
            unknown_origin_turn: created_turn.is_none(),
        }
    }

    pub fn enqueue_pending(&self, note: &OutboxNote) -> Result<PathBuf, String> {
        self.write_note_atomic(&self.pending_dir, note)
    }

    pub fn enqueue_card(&self, note: &OutboxNote) -> Result<PathBuf, String> {
        let mut card = note.clone();
        card.is_card = true;
        self.write_note_atomic(&self.cards_dir, &card)
    }

    /// Strict directory enumeration for generation-closing migrations (`Stop -> continue`,
    /// `ctl off`, `ctl reset`, zero-wait settlement). Propagates any per-entry IO, symlink,
    /// or JSON decode failure instead of silently skipping unreadable note files.
    fn read_dir_notes_strict(&self, dir: &Path) -> Result<Vec<SelectedNote>, String> {
        if !self.verify_existing_dir_safe(dir)? {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let mut out = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?;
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
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing symlink or non-regular outbox file: {}",
                    path.display()
                ));
            }
            let text =
                fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let note = serde_json::from_str::<OutboxNote>(&text)
                .map_err(|e| format!("decode {}: {e}", path.display()))?;
            out.push(SelectedNote { note, path });
        }
        out.sort_by(|a, b| {
            b.note
                .source_step
                .cmp(&a.note.source_step)
                .then_with(|| b.note.severity.cmp(&a.note.severity))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
        Ok(out)
    }

    pub fn list_pending_for_gen_close_checked(
        &self,
        generation: u64,
    ) -> Result<Vec<SelectedNote>, String> {
        Ok(self
            .read_dir_notes_strict(&self.pending_dir)?
            .into_iter()
            .filter(|s| s.note.generation == generation)
            .collect())
    }

    fn read_dir_notes_checked(&self, dir: &Path) -> Result<Vec<SelectedNote>, String> {
        if !self.verify_existing_dir_safe(dir)? {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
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
            // Invariant 4: never follow symlinks inside outbox directories
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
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
        Ok(out)
    }

    fn read_dir_notes(&self, dir: &Path) -> Vec<SelectedNote> {
        self.read_dir_notes_checked(dir).unwrap_or_default()
    }

    pub fn list_pending(&self, generation: u64) -> Vec<SelectedNote> {
        self.read_dir_notes(&self.pending_dir)
            .into_iter()
            .filter(|s| s.note.generation == generation)
            .collect()
    }

    pub fn list_all_pending(&self) -> Vec<SelectedNote> {
        self.read_dir_notes(&self.pending_dir)
    }

    pub fn list_cards(&self) -> Vec<SelectedNote> {
        self.read_dir_notes(&self.cards_dir)
    }

    pub fn list_inflight(&self) -> Vec<SelectedNote> {
        self.read_dir_notes(&self.inflight_dir)
    }

    pub fn list_delivered(&self) -> Vec<SelectedNote> {
        self.read_dir_notes(&self.delivered_dir)
    }

    /// List all undelivered notes visible to the current branch: current-generation `pending/`
    /// plus any `cards/` still awaiting delivery (deduplicated by `note.id`).
    pub fn list_undelivered(&self, generation: u64) -> Vec<SelectedNote> {
        self.list_undelivered_excluding(generation, &BTreeSet::new())
    }

    pub fn list_undelivered_excluding(
        &self,
        generation: u64,
        excluded_ids: &BTreeSet<String>,
    ) -> Vec<SelectedNote> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for item in self
            .list_pending(generation)
            .into_iter()
            .chain(self.list_cards())
        {
            if !excluded_ids.contains(&item.note.id) && seen.insert(item.note.id.clone()) {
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
        select_turn_start_candidates(
            self.list_cards(),
            self.list_pending(generation),
            max_non_blockers,
        )
    }

    /// Select mid-turn notes: NEVER flush cards/; always include blockers (immune-exempt),
    /// and include same-turn concerns only when `wip_concern == Steer`, not immune, and within
    /// both single-update and cumulative per-turn WIP concern budgets. NEVER includes `Nit`.
    pub fn select_mid_turn(
        &self,
        generation: u64,
        state: &State,
        cfg: &Config,
    ) -> Vec<SelectedNote> {
        let (sel, _) = select_mid_turn_candidates(
            self.list_pending(generation),
            state.human_turn_seq,
            cfg.wip_concern,
            state.is_immune(cfg.immune_turns),
            state.remaining_wip_concerns(cfg.max_wip_concerns_per_turn),
            cfg.max_mid_turn_concerns,
            cfg.max_notes_per_update,
        );
        sel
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

    fn move_note_checked(
        &self,
        src: &SelectedNote,
        dst_dir: &Path,
        note_to_write: &OutboxNote,
    ) -> Result<(), String> {
        let dst = self.write_note_atomic(dst_dir, note_to_write)?;
        if src.path != dst {
            self.remove_note_file_checked(&src.path)?;
        }
        Ok(())
    }

    fn remove_copies_by_id(&self, dir: &Path, note_id: &str) -> Result<(), String> {
        for item in self.read_dir_notes_checked(dir)? {
            if item.note.id == note_id {
                self.remove_note_file_checked(&item.path)?;
            }
        }
        Ok(())
    }

    /// Idempotently stage all attempt items from `pending/` or `cards/` into `inflight/`.
    /// Returns `Err` on any filesystem failure without swallowing errors.
    pub fn stage_attempt_to_inflight(&self, items: &[AttemptItem]) -> Result<(), String> {
        self.ensure_safe_outbox_dir(&self.inflight_dir)?;
        let inflight = self.read_dir_notes_checked(&self.inflight_dir)?;
        let pending = self.read_dir_notes_checked(&self.pending_dir)?;
        let cards = self.read_dir_notes_checked(&self.cards_dir)?;

        for item in items {
            if inflight.iter().any(|n| n.note.id == item.note_id) {
                self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
                self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
                continue;
            }
            let src = pending
                .iter()
                .chain(cards.iter())
                .find(|n| n.note.id == item.note_id)
                .ok_or_else(|| format!("attempt item '{}' missing before staging", item.note_id))?;
            self.move_note_checked(src, &self.inflight_dir, &src.note)?;
            // Clean any duplicate copy in the other source directory
            self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
            self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
        }
        Ok(())
    }

    /// Idempotently commit all attempt items into `delivered/` and clean all non-delivered copies.
    pub fn commit_attempt_to_delivered(&self, items: &[AttemptItem]) -> Result<(), String> {
        self.ensure_safe_outbox_dir(&self.delivered_dir)?;
        let delivered = self.read_dir_notes_checked(&self.delivered_dir)?;
        let inflight = self.read_dir_notes_checked(&self.inflight_dir)?;
        let pending = self.read_dir_notes_checked(&self.pending_dir)?;
        let cards = self.read_dir_notes_checked(&self.cards_dir)?;

        for item in items {
            if delivered.iter().any(|n| n.note.id == item.note_id) {
                self.remove_copies_by_id(&self.inflight_dir, &item.note_id)?;
                self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
                self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
                continue;
            }
            if let Some(src) = inflight
                .iter()
                .chain(pending.iter())
                .chain(cards.iter())
                .find(|n| n.note.id == item.note_id)
            {
                self.move_note_checked(src, &self.delivered_dir, &src.note)?;
            }
            self.remove_copies_by_id(&self.inflight_dir, &item.note_id)?;
            self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
            self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
        }
        Ok(())
    }

    /// Idempotently roll back all attempt items from `inflight/`:
    /// - Items marked `invalidated_by_rewind` are deleted (never resurrected).
    /// - Valid items return to `cards/` if `orig_is_card || force_cards` (e.g. turn_settled / off / gen mismatch),
    ///   otherwise back to `pending/`.
    pub fn rollback_attempt(&self, items: &[AttemptItem], force_cards: bool) -> Result<(), String> {
        let inflight = self.read_dir_notes_checked(&self.inflight_dir)?;
        let pending = self.read_dir_notes_checked(&self.pending_dir)?;
        let cards = self.read_dir_notes_checked(&self.cards_dir)?;

        for item in items {
            if item.invalidated_by_rewind {
                self.remove_copies_by_id(&self.inflight_dir, &item.note_id)?;
                self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
                self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
                continue;
            }
            let to_cards = item.orig_is_card || force_cards;
            if let Some(src) = inflight
                .iter()
                .chain(cards.iter())
                .chain(pending.iter())
                .find(|n| n.note.id == item.note_id)
            {
                let mut restored = src.note.clone();
                restored.is_card = to_cards;
                let dst_dir = if to_cards {
                    &self.cards_dir
                } else {
                    &self.pending_dir
                };
                self.move_note_checked(src, dst_dir, &restored)?;
                self.remove_copies_by_id(&self.inflight_dir, &item.note_id)?;
                if to_cards {
                    self.remove_copies_by_id(&self.pending_dir, &item.note_id)?;
                } else {
                    self.remove_copies_by_id(&self.cards_dir, &item.note_id)?;
                }
            }
        }
        Ok(())
    }

    /// Phase 2 commit: move files to `delivered/` ONLY AFTER `persist_state` succeeded.
    pub fn commit_delivered(&self, items: &[SelectedNote]) {
        if items.is_empty() {
            return;
        }
        if self.ensure_safe_outbox_dir(&self.delivered_dir).is_err() {
            return;
        }
        for item in items {
            let Some(fname) = item.path.file_name() else {
                continue;
            };
            let dst = self.delivered_dir.join(fname);
            if item.path == dst {
                continue;
            }
            if self
                .write_note_atomic(&self.delivered_dir, &item.note)
                .is_ok()
            {
                let _ = self.remove_note_file_checked(&item.path);
            }
        }
    }

    /// Phase 2 commit: move items into `cards/` with `is_card = true`.
    /// Safe and idempotent even if an item is already inside `cards/`.
    pub fn move_to_cards(&self, items: &[SelectedNote]) {
        let _ = self.move_to_cards_checked(items);
    }

    /// Strict error-propagating variant of `move_to_cards` used by generation-closing paths.
    pub fn move_to_cards_checked(&self, items: &[SelectedNote]) -> Result<(), String> {
        if items.is_empty() {
            return Ok(());
        }
        for item in items {
            let dst = self.write_note_atomic(
                &self.cards_dir,
                &OutboxNote {
                    is_card: true,
                    ..item.note.clone()
                },
            )?;
            if item.path != dst {
                self.remove_note_file_checked(&item.path)?;
            }
        }
        Ok(())
    }

    /// Idempotently ensure notes identified by `ids` are safely materialized in `cards/`
    /// (cleaning any residual `pending/` or `inflight/` duplicates), propagating errors.
    pub fn move_ids_to_cards_checked(&self, ids: &[String]) -> Result<(), String> {
        if ids.is_empty() {
            return Ok(());
        }
        let cards = self.read_dir_notes_checked(&self.cards_dir)?;
        let pending = self.read_dir_notes_checked(&self.pending_dir)?;
        let inflight = self.read_dir_notes_checked(&self.inflight_dir)?;
        for id in ids {
            if cards.iter().any(|n| n.note.id == *id) {
                self.remove_copies_by_id(&self.pending_dir, id)?;
                self.remove_copies_by_id(&self.inflight_dir, id)?;
                continue;
            }
            if let Some(src) = pending
                .iter()
                .chain(inflight.iter())
                .find(|n| n.note.id == *id)
            {
                let mut card = src.note.clone();
                card.is_card = true;
                self.move_note_checked(src, &self.cards_dir, &card)?;
                self.remove_copies_by_id(&self.pending_dir, id)?;
                self.remove_copies_by_id(&self.inflight_dir, id)?;
            }
        }
        Ok(())
    }

    pub fn drop_files(&self, items: &[SelectedNote]) {
        for item in items {
            let _ = self.remove_note_file_checked(&item.path);
        }
    }

    pub fn prune_delivered(&self, keep_max: usize) {
        if self
            .verify_existing_dir_safe(&self.delivered_dir)
            .unwrap_or(false)
        {
            Self::prune_json_dir_by_mtime(&self.delivered_dir, keep_max);
        }
    }

    /// Replace an existing undelivered note atomically: write the replacement note FIRST;
    /// ONLY if the write succeeds, unlink the old file so a write failure never drops the old note.
    pub fn replace_undelivered_atomic(
        &self,
        old_path: &Path,
        new_note: &OutboxNote,
    ) -> Result<PathBuf, String> {
        let dst_dir = if new_note.is_card {
            &self.cards_dir
        } else {
            &self.pending_dir
        };
        let written = self.write_note_atomic(dst_dir, new_note)?;
        if old_path != written {
            self.remove_note_file_checked(old_path)?;
        }
        Ok(written)
    }

    /// Migrate any legacy pre-v2 cards (`created_turn == None`) to `Some(current_turn)` on disk
    /// (marking `unknown_origin_turn = true` BEFORE writing the synthetic anchor), then partition
    /// `cards` into `(live_cards, expired_cards)` by human turn age:
    /// - `Blocker`: never expires by turn TTL.
    /// - `Concern`: when `card_ttl_turns == 0`, disabled for ALL provenances; when `card_ttl_turns > 0`,
    ///   expires when `age_turns > 1` for `WipOrPaused` or `age_turns > card_ttl_turns` for `Final`/`Legacy`.
    /// - `Nit`: expires when `age_turns > 1`.
    pub fn partition_expired_cards(
        &self,
        cards: Vec<SelectedNote>,
        current_turn: u64,
        card_ttl_turns: u64,
    ) -> (Vec<SelectedNote>, Vec<SelectedNote>) {
        let mut live = Vec::new();
        let mut expired = Vec::new();
        for mut item in cards {
            if item.note.created_turn.is_none() {
                // Mark synthetic origin BEFORE writing created_turn so SettledWake never mistakes
                // a migrated legacy card for a real same-turn card.
                item.note.unknown_origin_turn = true;
                item.note.created_turn = Some(current_turn);
                if let Ok(new_path) = self.write_note_atomic(&self.cards_dir, &item.note) {
                    if new_path != item.path {
                        let _ = self.remove_note_file_checked(&item.path);
                    }
                    item.path = new_path;
                }
            }
            if is_card_live_readonly(&item.note, current_turn, card_ttl_turns) {
                live.push(item);
            } else {
                expired.push(item);
            }
        }
        (live, expired)
    }

    /// Cap `cards/` under `state.lock` while strictly preserving higher-severity notes:
    /// evicts lowest-severity / oldest cards (`severity ASC, created_at_ms ASC, seq ASC`)
    /// so `Nit`s can NEVER evict undelivered `Concern` or `Blocker` cards!
    /// Returns the pruned notes so callers can record `"pruned_capacity"` receipts.
    pub fn prune_cards(&self, keep_max: usize) -> Vec<OutboxNote> {
        let mut cards = self.list_cards();
        if cards.len() <= keep_max {
            return Vec::new();
        }
        cards.sort_by(|a, b| {
            a.note
                .severity
                .cmp(&b.note.severity)
                .then_with(|| a.note.created_at_ms.cmp(&b.note.created_at_ms))
                .then_with(|| a.note.seq.cmp(&b.note.seq))
        });
        let to_remove = cards.len() - keep_max;
        let mut pruned = Vec::new();
        for item in cards.into_iter().take(to_remove) {
            if fs::remove_file(&item.path).is_ok() {
                pruned.push(item.note);
            }
        }
        pruned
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

/// Pure read-only card liveness check (zero disk writes; shared by `partition_expired_cards`
/// and read-only CLI inspection in `ctl list` / `ctl status`).
pub fn is_card_live_readonly(note: &OutboxNote, current_turn: u64, card_ttl_turns: u64) -> bool {
    match note.severity {
        Severity::Blocker => true,
        Severity::Concern => {
            if card_ttl_turns == 0 {
                return true;
            }
            let Some(created) = note.created_turn else {
                return true;
            };
            let age_turns = current_turn.saturating_sub(created);
            let ttl = match note.provenance {
                NoteProvenance::WipOrPaused => 1,
                NoteProvenance::Final | NoteProvenance::Legacy => card_ttl_turns,
            };
            age_turns <= ttl
        }
        Severity::Nit => match note.created_turn {
            None => true,
            Some(created) => current_turn.saturating_sub(created) <= 1,
        },
    }
}

/// Pure unified turn-start selector (shared by production hooks and unit tests):
/// combines live (TTL-filtered, non-invalidated) cards with live pending blockers, strictly
/// prioritizing `Blocker > Concern > Nit` so `Nit` ONLY piggybacks onto higher-severity notes
/// and is NEVER injected standalone.
pub fn select_turn_start_candidates(
    mut live_cards: Vec<SelectedNote>,
    live_pending: Vec<SelectedNote>,
    max_non_blockers: usize,
) -> (Vec<SelectedNote>, Vec<SelectedNote>) {
    for p in live_pending {
        if p.note.severity == Severity::Blocker {
            live_cards.push(p);
        }
    }
    let (selected, mut overflow) = split_by_budget(live_cards, max_non_blockers);
    if !selected.is_empty() && selected.iter().all(|s| s.note.severity == Severity::Nit) {
        overflow.extend(selected);
        return (Vec::new(), overflow);
    }
    (selected, overflow)
}

/// Pure unified mid-turn selector (shared by production hooks and unit tests):
/// - `Blocker`: always eligible (exempt from immunity, turn scope, and non-blocker caps).
/// - `Concern`: eligible when `!immune`, `wip_concern == Steer`, within single-update cap,
///   same-turn real origin for non-`Final` provenance, and per-item `remaining_wip_concerns > 0`.
/// - `Nit`: NEVER eligible mid-turn.
pub fn select_mid_turn_candidates(
    mut live_pending: Vec<SelectedNote>,
    current_human_turn: u64,
    wip_concern: WipConcern,
    immune: bool,
    remaining_wip_concerns: usize,
    max_mid_turn_concerns: usize,
    max_notes_per_update: usize,
) -> (Vec<SelectedNote>, &'static str) {
    let has_any_live = !live_pending.is_empty();
    let has_same_turn_concern = live_pending.iter().any(|s| {
        s.note.severity == Severity::Concern
            && (s.note.provenance == NoteProvenance::Final
                || (!s.note.unknown_origin_turn && s.note.created_turn == Some(current_human_turn)))
    });
    let has_same_turn_wip_concern = live_pending.iter().any(|s| {
        s.note.severity == Severity::Concern
            && s.note.provenance != NoteProvenance::Final
            && !s.note.unknown_origin_turn
            && s.note.created_turn == Some(current_human_turn)
    });

    live_pending.sort_by(|a, b| {
        b.note
            .severity
            .cmp(&a.note.severity)
            .then_with(|| {
                (b.note.provenance == NoteProvenance::Final)
                    .cmp(&(a.note.provenance == NoteProvenance::Final))
            })
            .then_with(|| b.note.source_step.cmp(&a.note.source_step))
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });

    let cap = max_mid_turn_concerns.min(max_notes_per_update);
    let mut sel = Vec::new();
    let mut non_blockers_taken = 0usize;
    let mut wip_rem = remaining_wip_concerns;

    for item in live_pending {
        match item.note.severity {
            Severity::Blocker => sel.push(item),
            Severity::Concern => {
                if wip_concern != WipConcern::Steer || immune || non_blockers_taken >= cap {
                    continue;
                }
                if item.note.provenance == NoteProvenance::Final {
                    non_blockers_taken += 1;
                    sel.push(item);
                } else if !item.note.unknown_origin_turn
                    && item.note.created_turn == Some(current_human_turn)
                    && wip_rem > 0
                {
                    wip_rem -= 1;
                    non_blockers_taken += 1;
                    sel.push(item);
                }
            }
            Severity::Nit => {}
        }
    }

    let reason = if !sel.is_empty() {
        "delivered"
    } else if !has_any_live {
        "outbox_empty"
    } else if wip_concern == WipConcern::Steer && immune && has_same_turn_concern {
        "immune_active"
    } else if wip_concern == WipConcern::Steer
        && !immune
        && remaining_wip_concerns == 0
        && has_same_turn_wip_concern
    {
        "wip_concern_budget_exhausted"
    } else {
        "mid_turn_deferred"
    };
    (sel, reason)
}

/// Pure selector for post-settlement same-turn wake-up card rescue (`FlushKind::SettledWake`):
/// - Rescues ALL live `Blocker` notes (cards + pending, exempt from all caps/immunity/turn scope).
/// - Rescues real same-turn (`!unknown_origin_turn && created_turn == Some(current_human_turn)`)
///   `Concern` notes: `Final` provenance is exempt from `wip_concern`/WIP cap (still counts toward
///   `max_notes_per_update`); non-`Final` provenance obeys `wip_concern == Steer`, `!immune`, and
///   per-item `remaining_wip_concerns` countdown.
/// - NEVER injects `Nit`.
pub fn select_settled_wake_candidates(
    live_cards: Vec<SelectedNote>,
    live_pending: Vec<SelectedNote>,
    current_human_turn: u64,
    wip_concern: WipConcern,
    immune: bool,
    remaining_wip_concerns: usize,
    max_notes_per_update: usize,
) -> (Vec<SelectedNote>, &'static str) {
    let mut seen = BTreeSet::new();
    let mut pool = Vec::new();
    for item in live_pending.into_iter().chain(live_cards) {
        if seen.insert(item.note.id.clone()) {
            pool.push(item);
        }
    }
    let has_any = !pool.is_empty();
    pool.sort_by(|a, b| {
        b.note
            .severity
            .cmp(&a.note.severity)
            .then_with(|| {
                (b.note.provenance == NoteProvenance::Final)
                    .cmp(&(a.note.provenance == NoteProvenance::Final))
            })
            .then_with(|| b.note.source_step.cmp(&a.note.source_step))
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });

    let mut sel = Vec::new();
    let mut non_blockers_taken = 0usize;
    let mut wip_rem = remaining_wip_concerns;

    for item in pool {
        match item.note.severity {
            Severity::Blocker => sel.push(item),
            Severity::Concern => {
                if item.note.unknown_origin_turn
                    || item.note.created_turn != Some(current_human_turn)
                    || non_blockers_taken >= max_notes_per_update
                {
                    continue;
                }
                if item.note.provenance == NoteProvenance::Final {
                    non_blockers_taken += 1;
                    sel.push(item);
                } else if wip_concern == WipConcern::Steer && !immune && wip_rem > 0 {
                    wip_rem -= 1;
                    non_blockers_taken += 1;
                    sel.push(item);
                }
            }
            Severity::Nit => {}
        }
    }

    let reason = if !sel.is_empty() {
        "delivered"
    } else if !has_any {
        "outbox_empty"
    } else {
        "settled_wake_deferred"
    };
    (sel, reason)
}

/// Pure unified Stop-continue selector (shared by production hooks and unit tests):
/// - `Severity::Nit` NEVER triggers or piggybacks onto `Stop` `continue`; always held for `turn_start` cards.
/// - `Severity::Blocker` is always sendable (exempt from immunity, turn scope, and budget caps).
/// - `Severity::Concern`:
///   - `NoteProvenance::Final`: sendable when `!immune && (done || allow_ready_concern_continue)`
///     and `non_blockers_taken < cfg.max_notes_per_update` (does NOT consume `remaining_wip_concerns`).
///   - Non-`Final`: additionally requires `!unknown_origin_turn && created_turn == Some(current_human_turn)`
///     and decrements `remaining_wip_concerns` per selected item.
/// - Derives `has_trigger` strictly from the actually selected batch so `max_notes_per_update == 0`
///   can never emit an empty `continue`.
pub fn select_stop_continue_candidates(
    mut pending: Vec<SelectedNote>,
    cfg: &Config,
    current_human_turn: u64,
    done: bool,
    immune: bool,
    allow_ready_concern_continue: bool,
    remaining_wip_concerns: usize,
) -> (Vec<SelectedNote>, Vec<SelectedNote>, bool) {
    pending.sort_by(|a, b| {
        b.note
            .severity
            .cmp(&a.note.severity)
            .then_with(|| {
                (b.note.provenance == NoteProvenance::Final)
                    .cmp(&(a.note.provenance == NoteProvenance::Final))
            })
            .then_with(|| b.note.source_step.cmp(&a.note.source_step))
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });

    let mut selected = Vec::new();
    let mut hold_for_cards = Vec::new();
    let mut non_blockers_taken = 0usize;
    let mut wip_rem = remaining_wip_concerns;
    let concern_gate = !immune && (done || allow_ready_concern_continue);

    for item in pending {
        match item.note.severity {
            Severity::Blocker => selected.push(item),
            Severity::Concern => {
                if !concern_gate || non_blockers_taken >= cfg.max_notes_per_update {
                    hold_for_cards.push(item);
                    continue;
                }
                if item.note.provenance == NoteProvenance::Final {
                    non_blockers_taken += 1;
                    selected.push(item);
                } else if !item.note.unknown_origin_turn
                    && item.note.created_turn == Some(current_human_turn)
                    && wip_rem > 0
                {
                    wip_rem -= 1;
                    non_blockers_taken += 1;
                    selected.push(item);
                } else {
                    hold_for_cards.push(item);
                }
            }
            Severity::Nit => hold_for_cards.push(item),
        }
    }

    let effective_min_trigger = cfg.continue_severity.max(Severity::Concern);
    let has_trigger = selected
        .iter()
        .any(|n| n.note.severity >= effective_min_trigger);
    (selected, hold_for_cards, has_trigger)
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

        // Explicit defer mode: only blocker selected mid-turn, card NOT flushed
        let mut defer_cfg = cfg.clone();
        defer_cfg.wip_concern = WipConcern::Defer;
        let mid_defer = ob.select_mid_turn(0, &st, &defer_cfg);
        assert_eq!(mid_defer.len(), 1);
        assert_eq!(mid_defer[0].note.id, b18.id);

        // Default steer mode: blocker + concern selected mid-turn (nit still excluded!)
        let mid_steer = ob.select_mid_turn(0, &st, &cfg);
        assert_eq!(mid_steer.len(), 2);
        assert_eq!(mid_steer[0].note.id, b18.id);
        assert_eq!(mid_steer[1].note.id, c19.id);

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

    #[test]
    fn card_ttl_expires_by_human_turns_migrates_legacy_and_preserves_long_single_turn_refactors() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let mut st = State::default();

        // Turn 0 legitimate final concern (step 150!) vs legacy card (None) vs Turn 1 nit & blocker
        let c_t0 = Outbox::make_note_with_provenance(
            &mut st,
            0,
            150,
            Some(0),
            NoteProvenance::Final,
            Severity::Concern,
            "Long turn-0 refactor concern".into(),
            true,
        );
        let n_t1 = Outbox::make_note_for_turn(
            &mut st,
            0,
            155,
            Some(1),
            Severity::Nit,
            "Turn-1 nit".into(),
            true,
        );
        let b_t0 = Outbox::make_note_for_turn(
            &mut st,
            0,
            10,
            Some(0),
            Severity::Blocker,
            "Turn-0 blocker".into(),
            true,
        );
        let legacy = Outbox::make_note_for_turn(
            &mut st,
            0,
            5,
            None,
            Severity::Concern,
            "Legacy pre-v2 card".into(),
            true,
        );
        ob.enqueue_card(&c_t0).unwrap();
        ob.enqueue_card(&n_t1).unwrap();
        ob.enqueue_card(&b_t0).unwrap();
        ob.enqueue_card(&legacy).unwrap();

        // At human turn 1: age(c_t0)=1 (live despite 150 steps!), age(n_t1)=0 (live), legacy migrated to Some(1)
        let (live1, exp1) = ob.partition_expired_cards(ob.list_cards(), 1, 2);
        assert_eq!(live1.len(), 4);
        assert!(exp1.is_empty());
        assert_eq!(
            live1
                .iter()
                .find(|c| c.note.id == legacy.id)
                .unwrap()
                .note
                .created_turn,
            Some(1)
        );

        // At human turn 3: age(c_t0)=3 > 2 -> EXPIRED; age(n_t1)=2 > 1 -> EXPIRED;
        // age(legacy)=2 <= 2 -> LIVE; b_t0 (Blocker) -> LIVE!
        let (live3, exp3) = ob.partition_expired_cards(ob.list_cards(), 3, 2);
        assert_eq!(live3.len(), 2);
        assert_eq!(exp3.len(), 2);
        assert!(live3.iter().any(|c| c.note.id == b_t0.id));
        assert!(live3.iter().any(|c| c.note.id == legacy.id));
        assert!(exp3.iter().any(|c| c.note.id == c_t0.id));
        assert!(exp3.iter().any(|c| c.note.id == n_t1.id));
    }

    #[test]
    fn stop_selector_excludes_nits_and_prevents_empty_continue_when_budget_zero() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let mut st = State::default();

        let n = Outbox::make_note(&mut st, 0, 5, Severity::Nit, "minor nit".into(), false);
        let c = Outbox::make_note(
            &mut st,
            0,
            6,
            Severity::Concern,
            "real concern".into(),
            false,
        );
        ob.enqueue_pending(&n).unwrap();
        ob.enqueue_pending(&c).unwrap();

        // Even if continue_severity=Nit and done=true, Nit MUST NOT enter selected or trigger continue
        let mut cfg = Config {
            continue_severity: Severity::Nit,
            ..Config::default()
        };
        let (sel, held, trig) =
            select_stop_continue_candidates(ob.list_pending(0), &cfg, 0, true, false, false, 2);
        assert!(trig);
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].note.severity, Severity::Concern);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].note.severity, Severity::Nit);

        // With max_notes_per_update = 0 and only Concern+Nit, selected is empty -> has_trigger MUST be false!
        cfg.max_notes_per_update = 0;
        let (sel0, held0, trig0) =
            select_stop_continue_candidates(ob.list_pending(0), &cfg, 0, true, false, true, 2);
        assert!(sel0.is_empty());
        assert!(!trig0);
        assert_eq!(held0.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn outbox_rejects_symlink_directories_and_never_touches_targets() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().unwrap();
        let conv_dir = tmp.path().join("conv");
        let outside = tmp.path().join("outside_target");
        fs::create_dir_all(conv_dir.join("outbox")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();

        symlink(&outside, conv_dir.join("outbox/pending")).unwrap();

        let ob = Outbox::new(&conv_dir);
        let mut st = State::default();
        let note = Outbox::make_note(
            &mut st,
            0,
            1,
            Severity::Concern,
            "Must never escape via symlink".into(),
            false,
        );

        let err = ob
            .enqueue_pending(&note)
            .expect_err("symlinked outbox/pending MUST be rejected");
        assert!(err.contains("symlink"));
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "outside symlink target MUST remain empty"
        );
        let mode = fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "symlink target directory permissions MUST NOT be modified"
        );
    }

    #[test]
    fn standalone_nit_suppressed_card_ttl_zero_provenance_and_settled_wake_per_item_cap() {
        let tmp = TempDir::new().unwrap();
        let ob = Outbox::new(tmp.path());
        ob.ensure_dirs().unwrap();
        let mut st = State {
            human_turn_seq: 5,
            ..State::default()
        };

        // 1. Standalone Nit card at HumanStart MUST NOT be selected (zero standalone Nit injection!)
        let nit_only = Outbox::make_note_with_provenance(
            &mut st,
            0,
            10,
            Some(5),
            NoteProvenance::Final,
            Severity::Nit,
            "Minor style nit".into(),
            true,
        );
        ob.enqueue_card(&nit_only).unwrap();
        let (sel_nit, ovf_nit) = select_turn_start_candidates(ob.list_cards(), Vec::new(), 4);
        assert!(sel_nit.is_empty(), "standalone Nit must never inject");
        assert_eq!(ovf_nit.len(), 1);

        // 2. card_ttl_turns = 0 disables expiry for ALL Concern provenances (WipOrPaused, Final, Legacy)
        let wip_c = Outbox::make_note_with_provenance(
            &mut st,
            0,
            11,
            Some(1),
            NoteProvenance::WipOrPaused,
            Severity::Concern,
            "Wip concern".into(),
            true,
        );
        let fin_c = Outbox::make_note_with_provenance(
            &mut st,
            0,
            12,
            Some(1),
            NoteProvenance::Final,
            Severity::Concern,
            "Final concern".into(),
            true,
        );
        assert!(is_card_live_readonly(&wip_c, 10, 0));
        assert!(is_card_live_readonly(&fin_c, 10, 0));
        // With card_ttl_turns = 2: WipOrPaused expires at age > 1 (age 2), Final lives at age 2 and expires at age 3!
        assert!(is_card_live_readonly(&wip_c, 2, 2));
        assert!(!is_card_live_readonly(&wip_c, 3, 2));
        assert!(is_card_live_readonly(&fin_c, 3, 2));
        assert!(!is_card_live_readonly(&fin_c, 4, 2));

        // 3. Legacy card migration sets unknown_origin_turn = true BEFORE synthetic created_turn,
        //    so SettledWake will NOT mistake it for a real same-turn card!
        let legacy_c = Outbox::make_note_for_turn(
            &mut st,
            0,
            2,
            None,
            Severity::Concern,
            "Legacy card".into(),
            true,
        );
        ob.enqueue_card(&legacy_c).unwrap();
        let (live_after_mig, _) = ob.partition_expired_cards(ob.list_cards(), 5, 2);
        let mig = live_after_mig
            .iter()
            .find(|c| c.note.id == legacy_c.id)
            .unwrap();
        assert!(mig.note.unknown_origin_turn);
        assert_eq!(mig.note.created_turn, Some(5));

        // 4. SettledWake with remaining_wip_concerns = 1 strictly admits 1 WIP concern (not 2),
        //    plus any same-turn Final concern and any Blocker, while skipping legacy unknown_origin_turn!
        let wip1 = Outbox::make_note_with_provenance(
            &mut st,
            0,
            20,
            Some(5),
            NoteProvenance::WipOrPaused,
            Severity::Concern,
            "Same-turn WIP #1".into(),
            true,
        );
        let wip2 = Outbox::make_note_with_provenance(
            &mut st,
            0,
            21,
            Some(5),
            NoteProvenance::WipOrPaused,
            Severity::Concern,
            "Same-turn WIP #2".into(),
            true,
        );
        let final_same = Outbox::make_note_with_provenance(
            &mut st,
            0,
            22,
            Some(5),
            NoteProvenance::Final,
            Severity::Concern,
            "Same-turn Final".into(),
            true,
        );
        let old_blocker = Outbox::make_note_with_provenance(
            &mut st,
            0,
            1,
            Some(2),
            NoteProvenance::Final,
            Severity::Blocker,
            "Prior-turn blocker".into(),
            true,
        );
        ob.enqueue_card(&wip1).unwrap();
        ob.enqueue_card(&wip2).unwrap();
        ob.enqueue_card(&final_same).unwrap();
        ob.enqueue_card(&old_blocker).unwrap();

        let (wake_sel, _) = select_settled_wake_candidates(
            ob.list_cards(),
            Vec::new(),
            5,
            WipConcern::Steer,
            false,
            1,
            4,
        );
        let ids: BTreeSet<String> = wake_sel.iter().map(|s| s.note.id.clone()).collect();
        assert!(ids.contains(&old_blocker.id), "prior-turn blocker rescued");
        assert!(
            ids.contains(&final_same.id),
            "same-turn Final concern rescued"
        );
        assert!(
            !ids.contains(&legacy_c.id),
            "unknown_origin_turn legacy card MUST NOT masquerade as same-turn card"
        );
        assert!(
            !ids.contains(&nit_only.id),
            "Nit never rescued on SettledWake"
        );
        let wip_selected_count = wake_sel
            .iter()
            .filter(|s| s.note.id == wip1.id || s.note.id == wip2.id)
            .count();
        assert_eq!(
            wip_selected_count, 1,
            "remaining_wip_concerns == 1 must admit strictly 1 WIP concern"
        );
    }
}
