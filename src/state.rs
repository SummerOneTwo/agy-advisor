use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Config, ConfinedDir, Severity, ensure_private_dir};

pub const PAUSE_DURATION_MS: u64 = 30 * 60 * 1000;
pub const MAX_STEP_OFFSETS: usize = 2000;
pub const MAX_PENDING_ASYNC_HANDLES: usize = 32;
pub const MAX_TURN_MODIFIED_PATHS: usize = 128;
pub const MAX_SESSION_CLEANUP_ATTEMPTS: u32 = 3;
pub const MAX_SESSIONS_TO_CLEANUP_QUEUE: usize = 32;
pub const TOOL_REF_DISPLAY_PATH_MAX_BYTES: usize = 160;
pub const TOOL_REF_LINE_RANGE_MAX_BYTES: usize = 24;
/// Unified digest history lookback and dead-range retention window (256 KiB).
pub const DIGEST_HISTORY_WINDOW_BYTES: u64 = 256 * 1024;
/// Pre-P1-A legacy dead-range retention window (`6 * 16_384` = 96 KiB).
pub const LEGACY_DIGEST_HISTORY_WINDOW_BYTES: u64 = 98_304;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn sanitize_conv_id(raw: &str) -> String {
    let mut prefix: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if prefix.is_empty() {
        prefix.push_str("unknown_conv");
    }
    format!("{prefix}_{:016x}", fnv1a_64(raw.as_bytes()))
}

pub fn conversation_dir(data_dir: &Path, raw_conv_id: &str) -> PathBuf {
    data_dir
        .join("conversations")
        .join(sanitize_conv_id(raw_conv_id))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelPref {
    pub model: Option<String>,
    pub allow_unlisted: bool,
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ByteCursor {
    pub byte_offset: u64,
    pub line_no: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    pub fn contains_offset(self, offset: u64) -> bool {
        offset >= self.start && offset < self.end
    }

    pub fn intersects(self, start: u64, end: u64) -> bool {
        start < end && self.start < self.end && self.start < end && start < self.end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncToolKind {
    RunCommand,
    Schedule,
    InvokeSubagent,
    SendMessage,
    ManageTask,
    ManageSubagents,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AsyncHandle {
    pub kind: AsyncToolKind,
    pub opened_step: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timer_condition: Option<String>,
}

impl Default for AsyncHandle {
    fn default() -> Self {
        Self {
            kind: AsyncToolKind::RunCommand,
            opened_step: 0,
            timer_condition: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostAsyncKind {
    NotFullyIdle,
    IdleConfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostAsyncSignal {
    pub seq: u64,
    pub kind: HostAsyncKind,
    #[serde(default)]
    pub generation: u64,
    pub branch_epoch: u64,
    pub human_turn_seq: u64,
    pub transcript_offset: u64,
}

impl Default for HostAsyncSignal {
    fn default() -> Self {
        Self {
            seq: 0,
            kind: HostAsyncKind::IdleConfirmed,
            generation: 0,
            branch_epoch: 0,
            human_turn_seq: 0,
            transcript_offset: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteProvenance {
    #[default]
    Legacy,
    WipOrPaused,
    Final,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushKind {
    HumanStart,
    SettledWake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingFlush {
    pub kind: FlushKind,
    pub turn_seq: u64,
    pub loop_seq: u64,
}

impl Default for PendingFlush {
    fn default() -> Self {
        Self {
            kind: FlushKind::HumanStart,
            turn_seq: 0,
            loop_seq: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WipConcernCharge {
    pub note_id: String,
    pub human_turn_seq: u64,
    pub source_step: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FinalTarget {
    pub generation: u64,
    pub branch_epoch: u64,
    pub human_turn_seq: u64,
    pub loop_seq: u64,
    pub through_byte_offset: u64,
    pub through_step: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalStatus {
    #[default]
    Pending,
    Verified,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FinalSlot {
    pub target: FinalTarget,
    pub status: FinalStatus,
    pub had_skipped_prefix: bool,
}

impl Default for FinalSlot {
    fn default() -> Self {
        Self {
            target: FinalTarget::default(),
            status: FinalStatus::Pending,
            had_skipped_prefix: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetiredFinalReason {
    ReopenedOrSuperseded,
    AgeExpired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredFinalRecord {
    pub target: FinalTarget,
    pub reason: RetiredFinalReason,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewSignals {
    pub last_substantive_end: u64,
    pub last_non_read_only_end: u64,
    pub last_edit_end: u64,
    pub last_priority_end: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AwaitingHostStop {
    pub generation: u64,
    pub branch_epoch: u64,
    pub human_turn_seq: u64,
    pub loop_seq: u64,
    pub through_byte_offset: u64,
    pub step: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StepMeta {
    pub start_offset: u64,
    pub end_offset: u64,
    pub human_turn_seq: u64,
    pub substantive_tool_count: u32,
    pub is_substantive: bool,
    pub is_non_read_only: bool,
    pub is_edit: bool,
    pub is_priority: bool,
    /// True ONLY when `!in_control_turn` was proven from file offset 0 or a verified
    /// non-control `USER_INPUT` prior to this step (never set for mid-file tail-seeded rows
    /// preceding the first `USER_INPUT` — MF-R3).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ctrl_verified: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Three-state control-turn tracking for `ReviewCursor` and `State` (MF3-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlTurnState {
    Unknown,
    Control,
    VerifiedNonControl,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolRef {
    pub name: String,
    pub summary: String,
    pub is_sensitive: bool,
    pub is_daemon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_path: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub display_path_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_range: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_masking_exempt: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_kind: Option<AsyncToolKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub async_targets: Vec<String>,
    /// Exact byte offset of the originating `PLANNER_RESPONSE` line in `transcript.jsonl`
    /// so cross-page privacy policy tightening can re-verify all candidate paths without
    /// persisting any raw or sensitive paths in `state.json` (MF3-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_byte_offset: Option<u64>,
    /// Exact byte length of the originating `PLANNER_RESPONSE` JSONL line (MF3-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_byte_len: Option<u64>,
    /// Canonical `privacy_policy_sha256` active when this `ToolRef` was created (MF3-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewCursor {
    pub byte_offset: u64,
    pub line_no: u64,
    pub max_reviewed_step: i64,
    pub in_control_turn: bool,
    /// Three-state control-turn verification bit (MF3-3):
    /// - `in_control_turn == true` -> `Control`
    /// - `in_control_turn == false && ctrl_verified == true` -> `VerifiedNonControl`
    /// - `in_control_turn == false && ctrl_verified == false` -> `Unknown`
    ///
    /// Fresh cursors at byte_offset 0 start with `ctrl_verified = true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub ctrl_verified: bool,
    pub pairing: BTreeMap<i64, ToolRef>,
    /// Monotonically incremented on any cursor reset/rewind so stale reviewer writebacks can
    /// never overwrite a rewound or re-seeded cursor.
    pub cursor_version: u64,
    /// Human turn index tracked strictly in transcript order by the reviewer.
    pub current_turn_seq: u64,
    /// Open async handles tracked exclusively by the reviewer in transcript order.
    pub pending_async: BTreeMap<String, AsyncHandle>,
    /// Set conservatively if more than `MAX_PENDING_ASYNC_HANDLES` concurrent async handles open.
    pub async_overflow: bool,
    /// Non-sensitive paths edited within the current human turn (cleared on new `USER_INPUT`),
    /// used to disable `Locator` masking for files modified in the same turn across batches.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub turn_modified_paths: BTreeSet<String>,
    /// Set conservatively when `turn_modified_paths` exceeds `MAX_TURN_MODIFIED_PATHS` (128) or
    /// when a sensitive edit call occurs in this turn whose targets cannot be persisted; disables
    /// `Locator` masking for the remainder of the current human turn (cleared on new `USER_INPUT`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub turn_modified_paths_overflowed: bool,
}

impl Default for ReviewCursor {
    fn default() -> Self {
        Self {
            byte_offset: 0,
            line_no: 0,
            max_reviewed_step: -1,
            in_control_turn: false,
            ctrl_verified: true,
            pairing: BTreeMap::new(),
            cursor_version: 0,
            current_turn_seq: 0,
            pending_async: BTreeMap::new(),
            async_overflow: false,
            turn_modified_paths: BTreeSet::new(),
            turn_modified_paths_overflowed: false,
        }
    }
}

impl ReviewCursor {
    pub fn control_state(&self) -> ControlTurnState {
        if self.in_control_turn {
            ControlTurnState::Control
        } else if self.ctrl_verified {
            ControlTurnState::VerifiedNonControl
        } else {
            ControlTurnState::Unknown
        }
    }

    pub fn set_control_state(&mut self, st: ControlTurnState) {
        match st {
            ControlTurnState::Control => {
                self.in_control_turn = true;
                self.ctrl_verified = true;
            }
            ControlTurnState::VerifiedNonControl => {
                self.in_control_turn = false;
                self.ctrl_verified = true;
            }
            ControlTurnState::Unknown => {
                self.in_control_turn = false;
                self.ctrl_verified = false;
            }
        }
    }
    pub fn record_turn_modified_path(&mut self, path: String) {
        if path.is_empty() {
            return;
        }
        if self.turn_modified_paths.contains(&path) {
            return;
        }
        if self.turn_modified_paths.len() < MAX_TURN_MODIFIED_PATHS {
            self.turn_modified_paths.insert(path);
        } else {
            self.turn_modified_paths_overflowed = true;
        }
    }

    pub fn clear_turn_modified_paths(&mut self) {
        self.turn_modified_paths.clear();
        self.turn_modified_paths_overflowed = false;
    }

    pub fn has_open_async(&self) -> bool {
        self.async_overflow || !self.pending_async.is_empty()
    }

    pub fn open_async_count(&self) -> usize {
        if self.pending_async.is_empty() && self.async_overflow {
            1
        } else {
            self.pending_async.len()
        }
    }

    pub fn clear_async(&mut self) {
        self.pending_async.clear();
        self.async_overflow = false;
    }

    pub fn insert_async(&mut self, key: String, handle: AsyncHandle) {
        if self.pending_async.contains_key(&key)
            || self.pending_async.len() < MAX_PENDING_ASYNC_HANDLES
        {
            self.pending_async.insert(key, handle);
        } else {
            self.async_overflow = true;
        }
    }

    pub fn close_async_by_sender(&mut self, sender: &str) {
        let trimmed = sender.trim();
        if trimmed.is_empty() {
            return;
        }
        let task_key = format!("task:{trimmed}");
        let sub_key = format!("subagent:{trimmed}");
        let sched_key = format!("schedule:{trimmed}");
        self.pending_async.remove(trimmed);
        self.pending_async.remove(&task_key);
        self.pending_async.remove(&sub_key);
        self.pending_async.remove(&sched_key);
        // If sender ends with `task-<step>` (e.g. `<conv-id>/task-42`), also close fallback
        // `task:step-42` / `schedule:step-42` handles opened when the tool result lacked a task id.
        let tail = trimmed.rsplit('/').next().unwrap_or(trimmed);
        if let Some(step_num) = tail.strip_prefix("task-")
            && !step_num.is_empty()
            && step_num.chars().all(|c| c.is_ascii_digit())
        {
            self.pending_async.remove(&format!("task:step-{step_num}"));
            self.pending_async
                .remove(&format!("schedule:step-{step_num}"));
        }
        // Also close any schedule timer whose TimerCondition matches this sender or "any"
        self.pending_async.retain(|_, h| {
            if h.kind != AsyncToolKind::Schedule {
                return true;
            }
            match h.timer_condition.as_deref() {
                Some("any") => false,
                Some(cond) if cond == trimmed => false,
                _ => true,
            }
        });
    }

    pub fn close_oldest_task(&mut self) {
        let oldest = self
            .pending_async
            .iter()
            .filter(|(_, h)| h.kind == AsyncToolKind::RunCommand)
            .min_by_key(|(_, h)| h.opened_step)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.pending_async.remove(&k);
        }
    }

    pub fn close_all_subagents(&mut self) {
        self.pending_async
            .retain(|_, h| h.kind != AsyncToolKind::InvokeSubagent);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Boundary {
    pub generation: u64,
    pub transcript_size: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rewind {
    pub to_step: i64,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionHandle {
    pub backend: String,
    pub session_id: String,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub last_review_at_ms: u64,
    pub reviews: u32,
    pub last_input_tokens: u64,
    pub raw_cum_input_tokens: u64,
    pub raw_cum_cached_tokens: u64,
    pub raw_cum_output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub usage_gap_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub usage_gap_reviews: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub usage_gap_tools: u32,
    pub prompt_version: u32,
}

impl SessionHandle {
    /// Returns the last authoritative activity timestamp in milliseconds, falling back to
    /// `created_at_ms` for freshly created or legacy `SessionHandle` records where
    /// `last_review_at_ms == 0`.
    pub fn effective_last_activity_ms(&self) -> u64 {
        if self.last_review_at_ms > 0 {
            self.last_review_at_ms
        } else {
            self.created_at_ms
        }
    }
}

/// Requested model/effort selection intent bound to the active `backend_session`, enabling the
/// reviewer to distinguish transient catalog outages from explicit user `ctl model` / `ctl effort`
/// or config overrides (SF5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSelectionIntent {
    pub backend: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_model: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requested_allow_unlisted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub model_was_fallback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_effort: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub effort_was_clamped: bool,
}

/// Persistent last catalog-verified effective model/effort selection decoupled from
/// `backend_session` lifecycle (SF3-3). Survives cold-start failures and post-review
/// `token_budget`/`max_reviews` rotations during catalog outages until either a fresh trusted
/// catalog resolves or the user/config explicitly changes the requested model/effort/backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustedSelection {
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_model: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requested_allow_unlisted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_effort: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub model_was_fallback: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub effort_was_clamped: bool,
}

pub fn session_cleanup_key(backend: &str, session_id: &str) -> String {
    format!("{backend}:{session_id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOrigin {
    #[default]
    MidTurn,
    TurnStartCards,
    DisabledCardsFlush,
    StopContinue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptPhase {
    #[default]
    Staging,
    AwaitingEvidence,
    Committing,
    RollingBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttemptItem {
    pub note_id: String,
    pub orig_is_card: bool,
    pub severity: Severity,
    pub source_step: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_turn: Option<u64>,
    #[serde(default)]
    pub provenance: NoteProvenance,
    #[serde(default)]
    pub unknown_origin_turn: bool,
    pub norm_key: String,
    pub raw_excerpt: String,
    pub invalidated_by_rewind: bool,
}

impl Default for AttemptItem {
    fn default() -> Self {
        Self {
            note_id: String::new(),
            orig_is_card: false,
            severity: Severity::Concern,
            source_step: 0,
            created_turn: None,
            provenance: NoteProvenance::Legacy,
            unknown_origin_turn: false,
            norm_key: String::new(),
            raw_excerpt: String::new(),
            invalidated_by_rewind: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryAttempt {
    pub attempt_id: String,
    pub origin: AttemptOrigin,
    pub phase: AttemptPhase,
    pub generation: u64,
    pub branch_epoch: u64,
    pub human_turn_seq: u64,
    pub loop_seq: u64,
    pub inv: u64,
    pub execution_num: u64,
    pub invocation_num: u64,
    pub anchor_byte_offset: u64,
    pub anchor_step: i64,
    pub immune_eligible: bool,
    pub immune_inv: u64,
    pub items: Vec<AttemptItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_card_ids: Vec<String>,
    pub receipts_recorded: bool,
    pub guard_recorded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Receipt {
    pub note_id: String,
    pub action: String,
    pub step: i64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Paused { until_ms: u64, reason: String },
    Halted { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Health {
    pub status: HealthStatus,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_error_at_ms: Option<u64>,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            status: HealthStatus::Healthy,
            consecutive_failures: 0,
            last_error: None,
            last_error_at_ms: None,
        }
    }
}

impl Health {
    pub fn can_run(&self, now: u64) -> bool {
        match &self.status {
            HealthStatus::Healthy => true,
            HealthStatus::Paused { until_ms, .. } => now >= *until_ms,
            HealthStatus::Halted { .. } => false,
        }
    }

    pub fn record_success(&mut self) {
        self.status = HealthStatus::Healthy;
        self.consecutive_failures = 0;
    }

    pub fn record_failure(&mut self, now: u64, reason: String, is_rate_limit: bool) {
        self.last_error = Some(reason.clone());
        self.last_error_at_ms = Some(now);
        if is_rate_limit {
            self.status = HealthStatus::Paused {
                until_ms: now.saturating_add(PAUSE_DURATION_MS),
                reason,
            };
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= 3 {
            self.status = HealthStatus::Halted { reason };
        }
    }

    pub fn reset(&mut self) {
        self.status = HealthStatus::Healthy;
        self.consecutive_failures = 0;
        self.last_error = None;
        self.last_error_at_ms = None;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub total_reviews: u64,
    pub input_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcRef {
    pub pid: u32,
    pub start_time_secs: u64,
}

fn deserialize_sessions_to_cleanup<'de, D>(deserializer: D) -> Result<Vec<SessionHandle>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct SessionsToCleanupVisitor;

    impl<'de> serde::de::Visitor<'de> for SessionsToCleanupVisitor {
        type Value = Vec<SessionHandle>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null, a single SessionHandle object, or an array of SessionHandle objects")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Vec::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Vec::new())
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let handle =
                SessionHandle::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            if handle.session_id.trim().is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![handle])
            }
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            while let Some(handle) = seq.next_element::<SessionHandle>()? {
                if handle.session_id.trim().is_empty() {
                    continue;
                }
                if seen.insert((handle.backend.clone(), handle.session_id.clone())) {
                    out.push(handle);
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(SessionsToCleanupVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub conv_id: String,
    pub enabled_override: Option<bool>,
    pub show_ui_override: Option<bool>,
    pub is_subagent: Option<bool>,
    pub workspace_root: String,
    pub transcript_path: String,

    pub backend_override: Option<String>,
    pub model_overrides: BTreeMap<String, ModelPref>,

    pub meta: ByteCursor,
    pub branch_max_step: i64,
    pub branch_epoch: u64,
    pub step_offsets: BTreeMap<i64, u64>,
    #[serde(default)]
    pub step_meta: BTreeMap<i64, StepMeta>,
    /// Set when `step_meta` has evicted entries at the `MAX_STEP_OFFSETS` (2,000) cap (SF9).
    #[serde(default, skip_serializing_if = "is_false")]
    pub step_meta_truncated: bool,
    #[serde(default)]
    pub step_offsets_floor_step: i64,
    #[serde(default)]
    pub trusted_dead_range_floor_offset: u64,
    #[serde(default)]
    pub trusted_floor_initialized: bool,
    #[serde(default)]
    pub digest_window_bytes: u64,
    pub dead_ranges: Vec<ByteRange>,
    pub user_turn_steps: Vec<i64>,
    /// Step indices of observed `/advisor` control `USER_INPUT` anchors, retained alongside
    /// `user_turn_steps` so rewinds can accurately restore the last surviving control anchor (MF3-3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_turn_steps: Vec<i64>,
    pub pre_counted_user_hash: Option<String>,
    pub in_control_turn: bool,
    /// Three-state control-turn verification bit for `meta` (MF3-3): false only when tail-seeded
    /// mid-file before seeing any `USER_INPUT` anchor.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub ctrl_verified: bool,
    pub in_plan_mode: bool,
    pub two_phase_plan_mode: bool,
    pub turn_substantive_tools: u32,
    pub turn_has_mutations: bool,
    #[serde(default)]
    pub turn_first_substantive_step: Option<i64>,
    #[serde(default)]
    pub turn_first_mutation_step: Option<i64>,
    #[serde(default)]
    pub turn_first_edit_step: Option<i64>,
    pub transcript_size: u64,
    /// Legacy pre-v0.3 boolean flush marker; migrated to `pending_flush` in `migrate_legacy`.
    #[serde(default)]
    pub pending_card_flush: bool,
    #[serde(default)]
    pub pending_flush: Option<PendingFlush>,
    pub rewind: Option<Rewind>,
    pub needs_context_digest: bool,
    pub needs_guard_reset: bool,
    /// Durable queue of outbox files (`"pending/<name>"` or `"cards/<name>"`) invalidated by a
    /// rewind whose filesystem unlink is pending or recovering from a crash between state persist
    /// and unlink (MF3-5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_rewind_invalidated_files: Vec<String>,
    /// Monotonically incremented when large rewinds or resets invalidate any in-flight backend
    /// session independently of `guard.json` history preservation.
    #[serde(default)]
    pub session_epoch: u64,

    pub human_turn_seq: u64,
    pub loop_seq: u64,
    pub invocation_count: u64,
    pub last_review_trigger_inv: u64,
    pub reviews_this_turn: u32,
    pub run_seq: u64,
    pub outbox_seq: u64,
    pub last_user_input_sha256: String,
    pub last_boundary_guidance_loop: u64,

    pub continuation_pending: bool,
    pub continuations_this_turn: u32,
    pub auto_resume_suppressed: bool,
    pub immune_start_inv: Option<u64>,
    #[serde(default)]
    pub immune_generation: Option<u64>,
    #[serde(default)]
    pub immune_branch_epoch: Option<u64>,
    #[serde(default)]
    pub immune_turn_seq: Option<u64>,
    #[serde(default)]
    pub wip_concern_charges: Vec<WipConcernCharge>,
    pub turn_settled: bool,
    pub generation: u64,
    /// Legacy pre-v0.3 single final boundary; migrated to `final_targets` in `migrate_legacy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_reviewed: Option<Boundary>,
    #[serde(default)]
    pub final_targets: Vec<FinalSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_retired_final: Option<RetiredFinalRecord>,
    #[serde(default)]
    pub signals: ReviewSignals,
    #[serde(default)]
    pub signals_need_rescan: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awaiting_host_stop: Option<AwaitingHostStop>,
    pub last_reviewed_was_wip: bool,
    pub host_async_seq: u64,
    pub host_async_signal: Option<HostAsyncSignal>,
    pub active_attempt: Option<DeliveryAttempt>,
    pub reset_target_generation: Option<u64>,

    pub review_cursor: ReviewCursor,
    pub backend_session: Option<SessionHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_selection_intent: Option<SessionSelectionIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_trusted_selection: Option<TrustedSelection>,
    #[serde(
        default,
        alias = "session_to_cleanup",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_sessions_to_cleanup"
    )]
    pub sessions_to_cleanup: Vec<SessionHandle>,
    /// Failed cleanup attempt counters keyed by `session_cleanup_key(backend, session_id)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_cleanup_attempts: BTreeMap<String, u32>,
    pub reconcile_note: Option<String>,
    pub receipts: Vec<Receipt>,
    pub consecutive_quarantines: u32,

    pub health: Health,
    pub usage: Usage,
    pub reviewer_proc: Option<ProcRef>,
    pub backend_proc: Option<ProcRef>,
    pub updated_at_ms: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            conv_id: String::new(),
            enabled_override: None,
            show_ui_override: None,
            is_subagent: None,
            workspace_root: String::new(),
            transcript_path: String::new(),
            backend_override: None,
            model_overrides: BTreeMap::new(),
            meta: ByteCursor::default(),
            branch_max_step: -1,
            branch_epoch: 0,
            step_offsets: BTreeMap::new(),
            step_meta: BTreeMap::new(),
            step_meta_truncated: false,
            step_offsets_floor_step: 0,
            trusted_dead_range_floor_offset: 0,
            trusted_floor_initialized: true,
            digest_window_bytes: DIGEST_HISTORY_WINDOW_BYTES,
            dead_ranges: Vec::new(),
            user_turn_steps: Vec::new(),
            control_turn_steps: Vec::new(),
            pre_counted_user_hash: None,
            in_control_turn: false,
            ctrl_verified: true,
            in_plan_mode: false,
            two_phase_plan_mode: false,
            turn_substantive_tools: 0,
            turn_has_mutations: false,
            turn_first_substantive_step: None,
            turn_first_mutation_step: None,
            turn_first_edit_step: None,
            transcript_size: 0,
            pending_card_flush: false,
            pending_flush: None,
            rewind: None,
            needs_context_digest: false,
            needs_guard_reset: false,
            pending_rewind_invalidated_files: Vec::new(),
            session_epoch: 0,
            human_turn_seq: 0,
            loop_seq: 0,
            invocation_count: 0,
            last_review_trigger_inv: 0,
            reviews_this_turn: 0,
            run_seq: 0,
            outbox_seq: 0,
            last_user_input_sha256: String::new(),
            last_boundary_guidance_loop: 0,
            continuation_pending: false,
            continuations_this_turn: 0,
            auto_resume_suppressed: false,
            immune_start_inv: None,
            immune_generation: None,
            immune_branch_epoch: None,
            immune_turn_seq: None,
            wip_concern_charges: Vec::new(),
            turn_settled: false,
            generation: 0,
            final_boundary: None,
            final_reviewed: None,
            final_targets: Vec::new(),
            last_retired_final: None,
            signals: ReviewSignals::default(),
            signals_need_rescan: false,
            awaiting_host_stop: None,
            last_reviewed_was_wip: false,
            host_async_seq: 0,
            host_async_signal: None,
            active_attempt: None,
            reset_target_generation: None,
            review_cursor: ReviewCursor::default(),
            backend_session: None,
            session_selection_intent: None,
            last_trusted_selection: None,
            sessions_to_cleanup: Vec::new(),
            session_cleanup_attempts: BTreeMap::new(),
            reconcile_note: None,
            receipts: Vec::new(),
            consecutive_quarantines: 0,
            health: Health::default(),
            usage: Usage::default(),
            reviewer_proc: None,
            backend_proc: None,
            updated_at_ms: 0,
        }
    }
}

impl State {
    pub fn effective_enabled(&self, cfg: &Config) -> bool {
        self.enabled_override.unwrap_or(cfg.enabled)
    }

    pub fn effective_show_ui(&self, cfg: &Config) -> bool {
        self.show_ui_override.unwrap_or(cfg.show_ui)
    }

    pub fn active_backend_id<'a>(&'a self, cfg: &'a Config) -> &'a str {
        self.backend_override
            .as_deref()
            .unwrap_or(cfg.backend.as_str())
    }

    pub fn is_final_review_done(&self, fb: Boundary) -> bool {
        self.final_targets.iter().any(|slot| {
            slot.status == FinalStatus::Verified
                && slot.target.generation == fb.generation
                && slot.target.through_byte_offset >= fb.transcript_size
        }) || self.final_reviewed.is_some_and(|fr| {
            fr.generation == fb.generation && fr.transcript_size >= fb.transcript_size
        })
    }

    /// Upgrade pre-v0.3 `state.json` fields (`pending_card_flush`, `final_boundary`,
    /// `final_reviewed`, uninitialized `trusted_dead_range_floor_offset`) conservatively on load.
    pub fn migrate_legacy(&mut self) {
        if self.pending_card_flush {
            if self.pending_flush.is_none() {
                self.pending_flush = Some(PendingFlush {
                    kind: FlushKind::HumanStart,
                    turn_seq: self.human_turn_seq,
                    loop_seq: self.loop_seq,
                });
            }
            self.pending_card_flush = false;
        }

        if self.final_targets.is_empty()
            && let Some(fb) = self.final_boundary.take()
        {
            let max_off = self.transcript_size.max(self.meta.byte_offset);
            if fb.generation == self.generation && fb.transcript_size <= max_off {
                let status = if self.final_reviewed.is_some_and(|fr| {
                    fr.generation == fb.generation && fr.transcript_size >= fb.transcript_size
                }) {
                    FinalStatus::Verified
                } else if self.final_reviewed.is_some() {
                    FinalStatus::Unverified
                } else {
                    FinalStatus::Pending
                };
                self.final_targets.push(FinalSlot {
                    target: FinalTarget {
                        generation: fb.generation,
                        branch_epoch: self.branch_epoch,
                        human_turn_seq: self.human_turn_seq,
                        loop_seq: self.loop_seq,
                        through_byte_offset: fb.transcript_size,
                        through_step: self.branch_max_step.max(0),
                    },
                    status,
                    had_skipped_prefix: false,
                });
            }
            self.final_reviewed = None;
        }

        if !self.trusted_floor_initialized {
            if self.meta.byte_offset > 0 || self.review_cursor.byte_offset > 0 {
                self.trusted_dead_range_floor_offset =
                    self.review_cursor.byte_offset.max(self.meta.byte_offset);
            }
            self.trusted_floor_initialized = true;
        }

        // Legacy state safety (M1): if this state.json predates the unified 256 KiB retention
        // window, conservatively advance `trusted_dead_range_floor_offset` to at least
        // `review_cursor.byte_offset - legacy_window` so pre-upgrade pruned dead branches
        // can never resurrect on subsequent rotations or cursor advances.
        let conservative_floor = self.effective_trusted_digest_floor();
        self.trusted_dead_range_floor_offset =
            self.trusted_dead_range_floor_offset.max(conservative_floor);

        // Normalize cleanup queue (dedup by (backend, session_id) and never include active session)
        let existing = std::mem::take(&mut self.sessions_to_cleanup);
        for handle in existing {
            let _ = self.enqueue_session_cleanup_returning_evicted(handle);
        }
        self.prune_stale_cleanup_attempts();

        // MF3-3: Conservative legacy upgrade when mid-file tail-seeded state predates `ctrl_verified`
        // and never observed any `USER_INPUT` anchor.
        if self.trusted_dead_range_floor_offset > 0
            && self.user_turn_steps.is_empty()
            && self.control_turn_steps.is_empty()
        {
            if !self.in_control_turn {
                self.ctrl_verified = false;
            }
            if !self.review_cursor.in_control_turn && self.review_cursor.byte_offset > 0 {
                self.review_cursor.ctrl_verified = false;
            }
        }
    }

    pub fn control_state(&self) -> ControlTurnState {
        if self.in_control_turn {
            ControlTurnState::Control
        } else if self.ctrl_verified {
            ControlTurnState::VerifiedNonControl
        } else {
            ControlTurnState::Unknown
        }
    }

    pub fn set_control_state(&mut self, st: ControlTurnState) {
        match st {
            ControlTurnState::Control => {
                self.in_control_turn = true;
                self.ctrl_verified = true;
            }
            ControlTurnState::VerifiedNonControl => {
                self.in_control_turn = false;
                self.ctrl_verified = true;
            }
            ControlTurnState::Unknown => {
                self.in_control_turn = false;
                self.ctrl_verified = false;
            }
        }
    }

    /// Record a rewind-invalidated outbox note's confined relative path (`"pending/<file>"` or
    /// `"cards/<file>"`) into `pending_rewind_invalidated_files`, deduplicating cleanly (MF3-5).
    pub fn record_pending_rewind_invalidated_file(&mut self, rel: String) {
        if rel.is_empty() {
            return;
        }
        if !self.pending_rewind_invalidated_files.contains(&rel) {
            self.pending_rewind_invalidated_files.push(rel);
        }
    }

    fn prune_stale_cleanup_attempts(&mut self) {
        if self.session_cleanup_attempts.is_empty() {
            return;
        }
        let valid_keys: BTreeSet<String> = self
            .sessions_to_cleanup
            .iter()
            .map(|h| session_cleanup_key(&h.backend, &h.session_id))
            .collect();
        self.session_cleanup_attempts
            .retain(|k, _| valid_keys.contains(k));
    }

    /// Enqueue a superseded backend session handle for deferred best-effort cleanup, returning any
    /// `(evicted_handle, attempt_count)` entries evicted at `MAX_SESSIONS_TO_CLEANUP_QUEUE` so
    /// callers can never silently drop evicted handles (SF-R7 / SF3-8).
    /// Deduplicates by `(backend, session_id)`, never enqueues the active `backend_session`, and
    /// prefers to evict the highest-attempt-count handle first (tie-breaking oldest).
    pub fn enqueue_session_cleanup_returning_evicted(
        &mut self,
        handle: SessionHandle,
    ) -> Vec<(SessionHandle, u32)> {
        let mut evicted = Vec::new();
        if handle.session_id.trim().is_empty() {
            return evicted;
        }
        if self.backend_session.as_ref().is_some_and(|active| {
            active.backend == handle.backend && active.session_id == handle.session_id
        }) {
            return evicted;
        }
        if self
            .sessions_to_cleanup
            .iter()
            .any(|c| c.backend == handle.backend && c.session_id == handle.session_id)
        {
            return evicted;
        }
        while self.sessions_to_cleanup.len() >= MAX_SESSIONS_TO_CLEANUP_QUEUE {
            let victim_idx = self
                .sessions_to_cleanup
                .iter()
                .enumerate()
                .max_by(|(idx_a, a), (idx_b, b)| {
                    let att_a = self.session_cleanup_attempt_count(&a.backend, &a.session_id);
                    let att_b = self.session_cleanup_attempt_count(&b.backend, &b.session_id);
                    att_a.cmp(&att_b).then_with(|| idx_b.cmp(idx_a))
                })
                .map(|(i, _)| i)
                .unwrap_or(0);
            let dropped = self.sessions_to_cleanup.remove(victim_idx);
            let dropped_attempts = self
                .session_cleanup_attempts
                .remove(&session_cleanup_key(&dropped.backend, &dropped.session_id))
                .unwrap_or(0);
            evicted.push((dropped, dropped_attempts));
        }
        self.sessions_to_cleanup.push(handle);
        evicted
    }

    /// Snapshot queued sessions for cleanup, deduplicated by `(backend, session_id)` and
    /// excluding the currently active `backend_session`, without removing them from state.
    pub fn pending_sessions_to_cleanup(&self) -> Vec<SessionHandle> {
        let active = self
            .backend_session
            .as_ref()
            .map(|s| (s.backend.as_str(), s.session_id.as_str()));
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for h in &self.sessions_to_cleanup {
            if h.session_id.trim().is_empty() {
                continue;
            }
            let key = (h.backend.as_str(), h.session_id.as_str());
            if active == Some(key) {
                continue;
            }
            if seen.insert(key) {
                out.push(h.clone());
            }
        }
        out
    }

    pub fn session_cleanup_attempt_count(&self, backend: &str, session_id: &str) -> u32 {
        self.session_cleanup_attempts
            .get(&session_cleanup_key(backend, session_id))
            .copied()
            .unwrap_or(0)
    }

    /// Remove specific `(backend, session_id)` entries from `sessions_to_cleanup` after cleanup
    /// succeeds, preserving any newly enqueued concurrent entries and clearing attempt counters.
    pub fn remove_cleaned_sessions(&mut self, cleaned: &[(String, String)]) -> bool {
        if cleaned.is_empty() {
            return false;
        }
        let before = self.sessions_to_cleanup.len();
        let before_attempts = self.session_cleanup_attempts.len();
        self.sessions_to_cleanup.retain(|h| {
            !cleaned
                .iter()
                .any(|(b, id)| h.backend == *b && h.session_id == *id)
        });
        for (b, id) in cleaned {
            self.session_cleanup_attempts
                .remove(&session_cleanup_key(b, id));
        }
        self.sessions_to_cleanup.len() != before
            || self.session_cleanup_attempts.len() != before_attempts
    }

    /// Increment failed cleanup retry counters for `failed` handles. Retains entries below
    /// `max_attempts` for subsequent retries and drops handles that reach `max_attempts`,
    /// returning `(changed, dropped_handles)`.
    pub fn record_failed_session_cleanups(
        &mut self,
        failed: &[(String, String)],
        max_attempts: u32,
    ) -> (bool, Vec<(String, String)>) {
        if failed.is_empty() {
            return (false, Vec::new());
        }
        let mut changed = false;
        let mut dropped = Vec::new();
        for (b, id) in failed {
            let exists = self
                .sessions_to_cleanup
                .iter()
                .any(|h| h.backend == *b && h.session_id == *id);
            if !exists {
                continue;
            }
            let key = session_cleanup_key(b, id);
            let next_attempts = self
                .session_cleanup_attempts
                .get(&key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            changed = true;
            if next_attempts >= max_attempts {
                self.sessions_to_cleanup
                    .retain(|h| !(h.backend == *b && h.session_id == *id));
                self.session_cleanup_attempts.remove(&key);
                dropped.push((b.clone(), id.clone()));
            } else {
                self.session_cleanup_attempts.insert(key, next_attempts);
            }
        }
        self.prune_stale_cleanup_attempts();
        (changed, dropped)
    }

    /// Take all queued sessions for cleanup, deduplicated and excluding the active `backend_session`.
    pub fn take_sessions_to_cleanup(&mut self) -> Vec<SessionHandle> {
        let out = self.pending_sessions_to_cleanup();
        self.sessions_to_cleanup.clear();
        self.session_cleanup_attempts.clear();
        out
    }

    pub fn earliest_pending_final(&self) -> Option<&FinalSlot> {
        self.final_targets
            .iter()
            .filter(|s| s.status == FinalStatus::Pending && s.target.generation == self.generation)
            .min_by_key(|s| (s.target.through_byte_offset, s.target.human_turn_seq))
    }

    pub fn find_final_slot(&self, target: FinalTarget) -> Option<&FinalSlot> {
        self.final_targets.iter().find(|s| s.target == target)
    }

    pub fn find_final_slot_mut(&mut self, target: FinalTarget) -> Option<&mut FinalSlot> {
        self.final_targets.iter_mut().find(|s| s.target == target)
    }

    /// Idempotently upsert `target` into the 2-slot sliding window `[current-1, current]`.
    /// Duplicate identical targets preserve their existing status; a newer `loop_seq` or larger
    /// offset for the same human turn supersedes the prior slot (`ReopenedOrSuperseded`).
    pub fn upsert_final_target(&mut self, target: FinalTarget) -> FinalSlot {
        if let Some(existing) = self
            .final_targets
            .iter()
            .find(|s| s.target == target)
            .copied()
        {
            return existing;
        }
        if let Some(pos) = self
            .final_targets
            .iter()
            .position(|s| s.target.human_turn_seq == target.human_turn_seq)
        {
            let old = self.final_targets[pos];
            // Coalesce same generation/epoch/turn/loop by max offset when already Pending
            if old.target.generation == target.generation
                && old.target.branch_epoch == target.branch_epoch
                && old.target.loop_seq == target.loop_seq
                && old.target.through_byte_offset >= target.through_byte_offset
            {
                return old;
            }
            self.last_retired_final = Some(RetiredFinalRecord {
                target: old.target,
                reason: RetiredFinalReason::ReopenedOrSuperseded,
            });
            let slot = FinalSlot {
                target,
                status: FinalStatus::Pending,
                had_skipped_prefix: false,
            };
            self.final_targets[pos] = slot;
            self.enforce_final_window_bounds();
            return slot;
        }
        let slot = FinalSlot {
            target,
            status: FinalStatus::Pending,
            had_skipped_prefix: false,
        };
        self.final_targets.push(slot);
        self.enforce_final_window_bounds();
        slot
    }

    /// Enforce `[current.saturating_sub(1), current]` window bounds sorted chronologically.
    /// Returns any evicted `Pending` targets (`AgeExpired`).
    pub fn enforce_final_window_bounds(&mut self) -> Vec<FinalTarget> {
        let min_turn = self.human_turn_seq.saturating_sub(1);
        let max_turn = self.human_turn_seq;
        let mut evicted_pending = Vec::new();
        self.final_targets.retain(|slot| {
            let keep =
                slot.target.human_turn_seq >= min_turn && slot.target.human_turn_seq <= max_turn;
            if !keep && slot.status == FinalStatus::Pending {
                evicted_pending.push(slot.target);
                self.last_retired_final = Some(RetiredFinalRecord {
                    target: slot.target,
                    reason: RetiredFinalReason::AgeExpired,
                });
            }
            keep
        });
        self.final_targets
            .sort_by_key(|s| (s.target.human_turn_seq, s.target.through_byte_offset));
        evicted_pending
    }

    /// Retire any existing `FinalSlot` for `self.human_turn_seq` when a settled turn reopens.
    pub fn reopen_current_turn_final_slot(&mut self) -> bool {
        let mut removed = false;
        let cur_turn = self.human_turn_seq;
        self.final_targets.retain(|slot| {
            if slot.target.human_turn_seq == cur_turn {
                self.last_retired_final = Some(RetiredFinalRecord {
                    target: slot.target,
                    reason: RetiredFinalReason::ReopenedOrSuperseded,
                });
                removed = true;
                false
            } else {
                true
            }
        });
        removed
    }

    /// On `Stop -> continue` in `self.human_turn_seq`, supersede the current turn's slot and
    /// rebind any surviving `T_{n-1}` `Pending` slot to `new_gen` so it is not dropped.
    pub fn rebind_finals_on_continuation(&mut self, new_gen: u64) {
        let cur_turn = self.human_turn_seq;
        self.final_targets.retain(|slot| {
            if slot.target.human_turn_seq == cur_turn {
                self.last_retired_final = Some(RetiredFinalRecord {
                    target: slot.target,
                    reason: RetiredFinalReason::ReopenedOrSuperseded,
                });
                false
            } else {
                true
            }
        });
        for slot in &mut self.final_targets {
            if slot.status == FinalStatus::Pending {
                slot.target.generation = new_gen;
            }
        }
    }

    /// On rewind to `(rewind_to_step, dead_start_opt)`, invalidate intersecting slots and rebind
    /// any fully surviving previous-turn `Pending` slot to `self.branch_epoch`.
    pub fn invalidate_and_rebind_finals_on_rewind(
        &mut self,
        rewind_to_step: i64,
        dead_start_opt: Option<u64>,
    ) {
        let new_epoch = self.branch_epoch;
        let max_turn = self.human_turn_seq;
        self.final_targets.retain(|slot| {
            let intersects = slot.target.human_turn_seq > max_turn
                || slot.target.through_step >= rewind_to_step
                || dead_start_opt.is_none_or(|ds| slot.target.through_byte_offset > ds);
            if intersects {
                self.last_retired_final = Some(RetiredFinalRecord {
                    target: slot.target,
                    reason: RetiredFinalReason::ReopenedOrSuperseded,
                });
                false
            } else {
                true
            }
        });
        for slot in &mut self.final_targets {
            if slot.status == FinalStatus::Pending {
                slot.target.branch_epoch = new_epoch;
            }
        }
        self.enforce_final_window_bounds();
    }

    pub fn clear_final_targets(&mut self) {
        self.final_targets.clear();
        self.final_boundary = None;
        self.final_reviewed = None;
    }

    pub fn clear_immunity(&mut self) {
        self.immune_start_inv = None;
        self.immune_generation = None;
        self.immune_branch_epoch = None;
        self.immune_turn_seq = None;
    }

    pub fn latch_immunity(
        &mut self,
        inv: u64,
        generation: u64,
        branch_epoch: u64,
        human_turn_seq: u64,
    ) {
        if generation != self.generation
            || branch_epoch != self.branch_epoch
            || human_turn_seq != self.human_turn_seq
        {
            return;
        }
        let same_scope = self.immune_generation == Some(generation)
            && self.immune_branch_epoch == Some(branch_epoch)
            && self.immune_turn_seq == Some(human_turn_seq);
        if !same_scope || self.immune_start_inv.is_none_or(|cur| inv >= cur) {
            self.immune_start_inv = Some(inv);
            self.immune_generation = Some(generation);
            self.immune_branch_epoch = Some(branch_epoch);
            self.immune_turn_seq = Some(human_turn_seq);
        }
    }

    /// Remaining confirmed+reserved WIP `Concern` budget for `self.human_turn_seq`.
    pub fn remaining_wip_concerns(&self, max_wip_concerns_per_turn: usize) -> usize {
        let committed = self
            .wip_concern_charges
            .iter()
            .filter(|c| c.human_turn_seq == self.human_turn_seq)
            .count();
        let reserved = self
            .active_attempt
            .as_ref()
            .filter(|a| {
                matches!(
                    a.phase,
                    AttemptPhase::Staging | AttemptPhase::AwaitingEvidence
                ) && a.human_turn_seq == self.human_turn_seq
                    && matches!(
                        a.origin,
                        AttemptOrigin::MidTurn | AttemptOrigin::StopContinue
                    )
            })
            .map(|a| {
                a.items
                    .iter()
                    .filter(|item| {
                        item.severity == Severity::Concern
                            && item.provenance != NoteProvenance::Final
                            && !item.invalidated_by_rewind
                    })
                    .count()
            })
            .unwrap_or(0);
        max_wip_concerns_per_turn
            .saturating_sub(committed)
            .saturating_sub(reserved)
    }

    pub fn record_wip_concern_charge(
        &mut self,
        note_id: String,
        human_turn_seq: u64,
        source_step: i64,
    ) {
        if self
            .wip_concern_charges
            .iter()
            .any(|c| c.note_id == note_id && c.human_turn_seq == human_turn_seq)
        {
            return;
        }
        self.wip_concern_charges.push(WipConcernCharge {
            note_id,
            human_turn_seq,
            source_step,
        });
    }

    pub fn invalidate_wip_charges_on_rewind(&mut self, rewind_to_step: i64) {
        let cur_turn = self.human_turn_seq;
        self.wip_concern_charges
            .retain(|c| c.human_turn_seq <= cur_turn && c.source_step < rewind_to_step);
    }

    /// Shared per-turn reset called exactly once on genuine human turn advancement.
    pub fn reset_for_new_human_turn(&mut self) -> Vec<FinalTarget> {
        self.continuations_this_turn = 0;
        self.auto_resume_suppressed = false;
        self.turn_settled = false;
        self.turn_substantive_tools = 0;
        self.turn_has_mutations = false;
        self.turn_first_substantive_step = None;
        self.turn_first_mutation_step = None;
        self.turn_first_edit_step = None;
        self.reviews_this_turn = 0;
        self.signals = ReviewSignals::default();
        self.signals_need_rescan = false;
        self.awaiting_host_stop = None;
        self.host_async_signal = None;
        self.wip_concern_charges.clear();
        self.clear_immunity();
        self.final_boundary = None;
        self.final_reviewed = None;
        self.enforce_final_window_bounds()
    }

    pub fn has_pending_human_start_flush(&self) -> bool {
        self.pending_flush
            .is_some_and(|pf| pf.kind == FlushKind::HumanStart)
    }

    pub fn set_pending_flush(&mut self, kind: FlushKind) {
        self.pending_flush = Some(PendingFlush {
            kind,
            turn_seq: self.human_turn_seq,
            loop_seq: self.loop_seq,
        });
        self.pending_card_flush = false;
    }

    pub fn record_step_meta(&mut self, step: i64, meta: StepMeta) {
        self.step_meta.insert(step, meta);
        while self.step_meta.len() > MAX_STEP_OFFSETS {
            if let Some(&oldest) = self.step_meta.keys().next() {
                self.step_meta.remove(&oldest);
                self.step_meta_truncated = true;
            } else {
                break;
            }
        }
    }

    pub fn clear_matching_awaiting_host_stop(&mut self, covered_offset: u64) -> bool {
        let matches = self.awaiting_host_stop.is_some_and(|aw| {
            aw.generation == self.generation
                && aw.branch_epoch == self.branch_epoch
                && aw.human_turn_seq == self.human_turn_seq
                && aw.loop_seq == self.loop_seq
                && covered_offset >= aw.through_byte_offset
        });
        if matches {
            self.awaiting_host_stop = None;
        }
        matches
    }

    /// Effective lower byte bound from which `dead_ranges` is guaranteed complete.
    /// When reading legacy states where `digest_window_bytes < DIGEST_HISTORY_WINDOW_BYTES`,
    /// conservatively clamps to the pre-upgrade retention window (96 KiB = 98,304 B) behind
    /// `review_cursor.byte_offset` so previously pruned dead branches can never resurrect.
    pub fn effective_trusted_digest_floor(&self) -> u64 {
        if self.digest_window_bytes < DIGEST_HISTORY_WINDOW_BYTES {
            let legacy_win = if self.digest_window_bytes > 0 {
                self.digest_window_bytes
            } else {
                LEGACY_DIGEST_HISTORY_WINDOW_BYTES
            };
            if self.review_cursor.byte_offset > legacy_win {
                return self
                    .trusted_dead_range_floor_offset
                    .max(self.review_cursor.byte_offset.saturating_sub(legacy_win));
            }
        }
        self.trusted_dead_range_floor_offset
    }

    /// Resolve the exact `human_turn_seq` for a live non-control `USER_INPUT` step index using
    /// `user_turn_steps`. Returns `None` if `user_turn_steps` is empty or does not contain
    /// `user_step_idx` (no proven step-to-turn mapping), or if turn counting would underflow
    /// (pre-attach tail-seeded turns before turn numbering started), preventing mismatched turns
    /// from being misattributed or colliding at `0`.
    pub fn exact_turn_seq_for_user_step(&self, user_step_idx: i64) -> Option<u64> {
        if user_step_idx < 0 || !self.user_turn_steps.contains(&user_step_idx) {
            return None;
        }
        let latest_scanned_turn = if self.pre_counted_user_hash.is_some() {
            self.human_turn_seq.saturating_sub(1)
        } else {
            self.human_turn_seq
        };
        let newer_turns = self
            .user_turn_steps
            .iter()
            .filter(|&&u| u > user_step_idx)
            .count() as u64;
        latest_scanned_turn.checked_sub(newer_turns)
    }

    /// Resolve the authoritative `human_turn_seq` for a step on the live branch using
    /// `user_turn_steps`, eliminating drift when pre-v0.2.0 states lacked `current_turn_seq`.
    pub fn turn_seq_for_step(&self, step_idx: i64) -> u64 {
        let latest_scanned_turn = if self.pre_counted_user_hash.is_some() {
            self.human_turn_seq.saturating_sub(1)
        } else {
            self.human_turn_seq
        };
        if step_idx < 0 {
            return latest_scanned_turn;
        }
        let newer_turns = self
            .user_turn_steps
            .iter()
            .filter(|&&u| u > step_idx)
            .count() as u64;
        latest_scanned_turn.saturating_sub(newer_turns)
    }

    /// Resolve the authoritative `human_turn_seq` for a scanned batch, handling both upgraded
    /// cursors and the race where a brand-new `USER_INPUT` hits disk between `sync_transcript`
    /// and `read_batch`.
    pub fn resolve_batch_turn_seq(
        &self,
        batch_max_step: i64,
        batch_last_user_step: Option<i64>,
    ) -> u64 {
        let last_known_user = self.user_turn_steps.last().copied();
        let batch_saw_unsynced_user =
            batch_last_user_step.is_some_and(|u| last_known_user.is_none_or(|lk| u > lk));
        if batch_saw_unsynced_user {
            return if self.pre_counted_user_hash.is_some() {
                self.human_turn_seq
            } else {
                self.human_turn_seq.saturating_add(1)
            };
        }
        self.turn_seq_for_step(batch_max_step)
    }

    /// True during the `immune_turns` invocations following an injection or continuation within
    /// the matching `(generation, branch_epoch, human_turn_seq)` scope.
    pub fn is_immune(&self, immune_turns: u64) -> bool {
        if immune_turns == 0 {
            return false;
        }
        let scope_ok = self.immune_generation.is_none_or(|g| g == self.generation)
            && self
                .immune_branch_epoch
                .is_none_or(|e| e == self.branch_epoch)
            && self
                .immune_turn_seq
                .is_none_or(|t| t == self.human_turn_seq);
        scope_ok
            && self
                .immune_start_inv
                .is_some_and(|start| self.invocation_count.saturating_sub(start) <= immune_turns)
    }

    pub fn immune_invocations_left(&self, immune_turns: u64) -> u64 {
        if !self.is_immune(immune_turns) {
            return 0;
        }
        match self.immune_start_inv {
            Some(start) => {
                let elapsed = self.invocation_count.saturating_sub(start);
                if elapsed <= immune_turns {
                    immune_turns - elapsed + 1
                } else {
                    0
                }
            }
            None => 0,
        }
    }

    pub fn record_step_offset(&mut self, step: i64, offset: u64) {
        self.step_offsets.insert(step, offset);
        while self.step_offsets.len() > MAX_STEP_OFFSETS {
            if let Some(&oldest) = self.step_offsets.keys().next() {
                self.step_offsets.remove(&oldest);
                self.step_offsets_floor_step =
                    self.step_offsets_floor_step.max(oldest.saturating_add(1));
            } else {
                break;
            }
        }
    }

    /// Insert `[start, end)` into `dead_ranges`, coalescing overlapping or adjacent intervals.
    pub fn add_dead_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.dead_ranges.push(ByteRange { start, end });
        self.dead_ranges.sort_by_key(|r| (r.start, r.end));
        let mut merged: Vec<ByteRange> = Vec::with_capacity(self.dead_ranges.len());
        for r in self.dead_ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && r.start <= last.end
            {
                last.end = last.end.max(r.end);
            } else {
                merged.push(r);
            }
        }
        self.dead_ranges = merged;
    }

    pub fn prune_dead_ranges_before(&mut self, offset: u64) {
        self.dead_ranges.retain(|r| r.end > offset);
        self.trusted_dead_range_floor_offset = self.trusted_dead_range_floor_offset.max(offset);
    }

    pub fn first_intersecting_dead_range(&self, start: u64, end: u64) -> Option<ByteRange> {
        self.dead_ranges
            .iter()
            .copied()
            .find(|r| r.intersects(start, end))
    }

    pub fn locked_inflight_ids(&self) -> BTreeSet<String> {
        self.active_attempt
            .as_ref()
            .map(|a| a.items.iter().map(|i| i.note_id.clone()).collect())
            .unwrap_or_default()
    }

    pub fn record_host_async_signal(&mut self, kind: HostAsyncKind) {
        self.host_async_seq = self.host_async_seq.saturating_add(1);
        self.host_async_signal = Some(HostAsyncSignal {
            seq: self.host_async_seq,
            kind,
            generation: self.generation,
            branch_epoch: self.branch_epoch,
            human_turn_seq: self.human_turn_seq,
            transcript_offset: self.meta.byte_offset,
        });
    }

    pub fn record_receipt(
        &mut self,
        note_id: String,
        action: &str,
        step: i64,
        detail: Option<String>,
    ) {
        self.receipts.push(Receipt {
            note_id,
            action: action.to_string(),
            step,
            detail,
        });
        if self.receipts.len() > 64 {
            let excess = self.receipts.len() - 64;
            self.receipts.drain(0..excess);
        }
    }
}

/// Open (and optionally create) a conversation directory strictly through verified dirfds
/// (MF3-7): refuses symlinks or non-directories on `conv_dir` itself AND, when `conv_dir` resides
/// under `<data_dir>/conversations/<id>`, refuses symlinks/non-dirs on `conversations` and
/// verifies canonical confinement inside `<data_dir>`.
fn open_confined_conv_dir(conv_dir: &Path, create: bool) -> Result<Option<ConfinedDir>, String> {
    let parent_is_conversations = conv_dir
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|n| n == OsStr::new("conversations"));

    if parent_is_conversations
        && let Some(convs_dir) = conv_dir.parent()
        && let Some(data_dir) = convs_dir.parent()
        && !data_dir.as_os_str().is_empty()
        && let Some(conv_name) = conv_dir.file_name().and_then(OsStr::to_str)
    {
        let canon_data_dir = if create {
            if !data_dir.exists() {
                ensure_private_dir(data_dir)
                    .map_err(|e| format!("create {}: {e}", data_dir.display()))?;
            }
            fs::canonicalize(data_dir)
                .map_err(|e| format!("canonicalize {}: {e}", data_dir.display()))?
        } else {
            match fs::canonicalize(data_dir) {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("canonicalize {}: {e}", data_dir.display())),
            }
        };

        let data_fd = ConfinedDir::open_existing(&canon_data_dir)
            .map_err(|e| format!("open {}: {e}", data_dir.display()))?;

        let convs_fd = if create {
            data_fd
                .open_or_create_private_subdir("conversations")
                .map_err(|e| format!("open {}: {e}", convs_dir.display()))?
        } else {
            match data_fd
                .open_subdir_if_exists("conversations")
                .map_err(|e| format!("open {}: {e}", convs_dir.display()))?
            {
                Some(d) => d,
                None => return Ok(None),
            }
        };

        let conv_fd = if create {
            convs_fd
                .open_or_create_private_subdir(conv_name)
                .map_err(|e| format!("create {}: {e}", conv_dir.display()))?
        } else {
            match convs_fd
                .open_subdir_if_exists(conv_name)
                .map_err(|e| format!("open {}: {e}", conv_dir.display()))?
            {
                Some(d) => d,
                None => return Ok(None),
            }
        };

        let canon_conv = fs::canonicalize(conv_dir)
            .map_err(|e| format!("canonicalize {}: {e}", conv_dir.display()))?;
        if !canon_conv.starts_with(&canon_data_dir) {
            return Err(format!(
                "refusing conversation directory escaping data root: {}",
                conv_dir.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (fd_dev, fd_ino) = conv_fd
                .dev_ino()
                .map_err(|e| format!("fstat {}: {e}", conv_dir.display()))?;
            let lmeta = fs::symlink_metadata(&canon_conv)
                .map_err(|e| format!("stat {}: {e}", canon_conv.display()))?;
            if lmeta.file_type().is_symlink()
                || !lmeta.file_type().is_dir()
                || lmeta.dev() != fd_dev
                || lmeta.ino() != fd_ino
            {
                return Err(format!(
                    "refusing concurrently replaced conversation directory: {}",
                    conv_dir.display()
                ));
            }
        }
        return Ok(Some(conv_fd));
    }

    if create {
        let dir = ConfinedDir::open_or_create_private(conv_dir)
            .map_err(|e| format!("create {}: {e}", conv_dir.display()))?;
        Ok(Some(dir))
    } else {
        ConfinedDir::open_existing_if_exists(conv_dir)
            .map_err(|e| format!("open {}: {e}", conv_dir.display()))
    }
}

pub fn load_state(conv_dir: &Path) -> Result<Option<State>, String> {
    let Some(conv_fd) = open_confined_conv_dir(conv_dir, false)? else {
        return Ok(None);
    };
    let path = conv_dir.join("state.json");
    let Some(bytes) = conv_fd
        .read_regular_file("state.json", None)
        .map_err(|e| format!("read {}: {e}", path.display()))?
    else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut state: State =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    state.migrate_legacy();
    Ok(Some(state))
}

pub fn persist_state(conv_dir: &Path, state: &mut State) -> Result<(), String> {
    let conv_fd = open_confined_conv_dir(conv_dir, true)?
        .ok_or_else(|| format!("create {}: missing directory", conv_dir.display()))?;
    state.updated_at_ms = now_ms();
    let bytes =
        serde_json::to_vec_pretty(state).map_err(|e| format!("serialize state.json: {e}"))?;
    conv_fd
        .write_private_file_atomic("state.json", &bytes)
        .map_err(|e| format!("persist {}: {e}", conv_dir.join("state.json").display()))
}

/// Atomic 8-byte little-endian generation barrier file published via private temp file + rename.
pub fn write_generation_file(conv_dir: &Path, generation: u64) -> Result<(), String> {
    let conv_fd = open_confined_conv_dir(conv_dir, true)?
        .ok_or_else(|| format!("create {}: missing directory", conv_dir.display()))?;
    conv_fd
        .write_private_file_atomic("generation", &generation.to_le_bytes())
        .map_err(|e| format!("write {}: {e}", conv_dir.join("generation").display()))
}

/// Self-heal the generation barrier file from durable `state.generation` if a prior post-commit
/// barrier write failed. Must be called under `state.lock`.
pub fn sync_generation_file_if_stale(conv_dir: &Path, durable_generation: u64) {
    if read_generation_file(conv_dir) != Some(durable_generation) {
        let _ = write_generation_file(conv_dir, durable_generation);
    }
}

/// Returns `Some(generation)` when the 8-byte file is readable, or `None` on missing/transient error
/// so callers never confuse transient read errors with generation `0`.
pub fn read_generation_file(conv_dir: &Path) -> Option<u64> {
    let conv_fd = open_confined_conv_dir(conv_dir, false).ok()??;
    let bytes = conv_fd.read_regular_file("generation", Some(8)).ok()??;
    let buf: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(buf))
}

pub fn touch_heartbeat(conv_dir: &Path) {
    if let Ok(Some(conv_fd)) = open_confined_conv_dir(conv_dir, false) {
        let line = format!("{}\n", now_ms());
        let _ = conv_fd.write_private_file_atomic("reviewer.heartbeat", line.as_bytes());
    }
}

pub fn remove_heartbeat(conv_dir: &Path) {
    if let Ok(Some(conv_fd)) = open_confined_conv_dir(conv_dir, false) {
        let _ = conv_fd.unlink_file_if_exists("reviewer.heartbeat");
    }
}

/// Level-2 lock guard (`state.lock`). Always acquired AFTER `reviewer.lock` (if both are needed).
pub struct StateLockGuard {
    file: File,
}

impl StateLockGuard {
    pub fn acquire(conv_dir: &Path, timeout: Duration) -> Result<Self, String> {
        let conv_fd = open_confined_conv_dir(conv_dir, true)?
            .ok_or_else(|| format!("create {}: missing directory", conv_dir.display()))?;
        let path = conv_dir.join("state.lock");
        let file = conv_fd
            .open_private_rw("state.lock")
            .map_err(|e| format!("open {}: {e}", path.display()))?;

        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "state.lock timed out after {}ms",
                            timeout.as_millis()
                        ));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("lock {}: {e}", path.display()));
                }
            }
        }
    }
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Level-1 lock guard (`reviewer.lock`). Exclusive holder for the single-instance reviewer daemon.
pub struct ReviewerLockGuard {
    file: File,
}

impl ReviewerLockGuard {
    pub fn try_acquire(
        conv_dir: &Path,
        max_attempts: u32,
        retry_delay: Duration,
    ) -> Result<Option<Self>, String> {
        let conv_fd = open_confined_conv_dir(conv_dir, true)?
            .ok_or_else(|| format!("create {}: missing directory", conv_dir.display()))?;
        let path = conv_dir.join("reviewer.lock");
        let file = conv_fd
            .open_private_rw("reviewer.lock")
            .map_err(|e| format!("open {}: {e}", path.display()))?;

        let attempts = max_attempts.max(1);
        for i in 0..attempts {
            match file.try_lock() {
                Ok(()) => return Ok(Some(Self { file })),
                Err(TryLockError::WouldBlock) => {
                    if i + 1 < attempts {
                        thread::sleep(retry_delay);
                    }
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("lock {}: {e}", path.display()));
                }
            }
        }
        Ok(None)
    }

    pub fn acquire_blocking(conv_dir: &Path, timeout: Duration) -> Result<Self, String> {
        let conv_fd = open_confined_conv_dir(conv_dir, true)?
            .ok_or_else(|| format!("create {}: missing directory", conv_dir.display()))?;
        let path = conv_dir.join("reviewer.lock");
        let file = conv_fd
            .open_private_rw("reviewer.lock")
            .map_err(|e| format!("open {}: {e}", path.display()))?;

        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "reviewer.lock timed out after {}ms",
                            timeout.as_millis()
                        ));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("lock {}: {e}", path.display()));
                }
            }
        }
    }
}

impl Drop for ReviewerLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Lock-order-safe non-blocking shared probe (`try_lock_shared`) to detect an active reviewer.
/// Must ONLY be called OUTSIDE `state.lock` to preserve `reviewer.lock -> state.lock`.
pub fn is_reviewer_running(conv_dir: &Path) -> bool {
    let Ok(Some(conv_fd)) = open_confined_conv_dir(conv_dir, false) else {
        return false;
    };
    let Ok(Some(file)) = conv_fd.open_readonly_file_if_exists("reviewer.lock") else {
        return false;
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

/// Fetch OS-level process start time for PID-reuse-safe termination.
/// Returns `None` if process is gone OR is already a zombie.
pub fn proc_start_time_secs(pid: u32) -> Option<u64> {
    if pid <= 1 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        if pid > libc::pid_t::MAX as u32 {
            return None;
        }
        unsafe {
            let mut info: libc::proc_bsdinfo = std::mem::zeroed();
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let ret = libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            );
            // SZOMB on macOS XNU is 5; treat zombies as dead so cleanup doesn't stall 2s
            const SZOMB: u32 = 5;
            if ret == size && info.pbi_status != SZOMB && info.pbi_start_tvsec > 0 {
                Some(info.pbi_start_tvsec)
            } else {
                None
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = stat.rsplit_once(')')?.1;
        let mut fields = after_comm.split_whitespace();
        let state_ch = fields.next()?;
        if state_ch == "Z" || state_ch == "X" {
            return None;
        }
        // Field 22 in /proc/<pid>/stat is index 18 after consuming field 3 (state)
        let start_ticks: u64 = fields.nth(18)?.parse().ok()?;
        (start_ticks > 0).then_some(start_ticks)
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut exit_code: u32 = 0;
            let alive =
                GetExitCodeProcess(handle, &mut exit_code) != 0 && exit_code == STILL_ACTIVE as u32;
            let zero_ft = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut creation, mut exit, mut kernel, mut user) =
                (zero_ft, zero_ft, zero_ft, zero_ft);
            let got_times = alive
                && GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) != 0;
            CloseHandle(handle);
            if !got_times {
                return None;
            }
            let ticks = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            (ticks > 0).then_some(ticks)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

pub fn current_proc_ref() -> ProcRef {
    let pid = std::process::id();
    ProcRef {
        pid,
        start_time_secs: proc_start_time_secs(pid).unwrap_or(0),
    }
}

/// Safely terminate a tracked process/process group ONLY if:
/// - Unix: `pid > 1 && pid <= pid_t::MAX`, `start_time_secs != 0`, OS start time matches, and `getpgid(pid) == pid`
/// - Windows: `pid > 1`, `start_time_secs != 0`, `GetExitCodeProcess == STILL_ACTIVE`, and `GetProcessTimes` creation ticks match
pub fn safe_kill_proc_group(proc_ref: ProcRef) -> bool {
    #[cfg(unix)]
    {
        if proc_ref.pid <= 1
            || proc_ref.pid > libc::pid_t::MAX as u32
            || proc_ref.start_time_secs == 0
        {
            return false;
        }
        let pid_t = proc_ref.pid as libc::pid_t;
        let Some(live_start) = proc_start_time_secs(proc_ref.pid) else {
            return false;
        };
        if live_start != proc_ref.start_time_secs {
            return false;
        }
        let pgid = unsafe { libc::getpgid(pid_t) };
        if pgid != pid_t {
            return false;
        }

        let term_rc = unsafe { libc::killpg(pid_t, libc::SIGTERM) };
        if term_rc != 0 {
            return false;
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if proc_start_time_secs(proc_ref.pid) != Some(live_start) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }

        // Re-verify PID identity and process group leadership immediately before SIGKILL
        if proc_start_time_secs(proc_ref.pid) != Some(live_start) {
            return true;
        }
        if unsafe { libc::getpgid(pid_t) } != pid_t {
            return false;
        }
        unsafe { libc::killpg(pid_t, libc::SIGKILL) == 0 }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_TERMINATE, TerminateProcess,
        };

        if proc_ref.pid <= 1 || proc_ref.start_time_secs == 0 {
            return false;
        }
        unsafe {
            let handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                proc_ref.pid,
            );
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let alive =
                GetExitCodeProcess(handle, &mut exit_code) != 0 && exit_code == STILL_ACTIVE as u32;
            let zero_ft = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut creation, mut exit, mut kernel, mut user) =
                (zero_ft, zero_ft, zero_ft, zero_ft);
            let got_times = alive
                && GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) != 0;
            let ticks = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            if !got_times || ticks != proc_ref.start_time_secs {
                CloseHandle(handle);
                return false;
            }

            let killed = TerminateProcess(handle, 1) != 0;
            if killed {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    let mut code: u32 = 0;
                    if GetExitCodeProcess(handle, &mut code) == 0 || code != STILL_ACTIVE as u32 {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            CloseHandle(handle);
            killed
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = proc_ref;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dead_ranges_coalesce_and_reject_empty_interval_intersection() {
        let mut s = State::default();
        s.add_dead_range(100, 200);
        s.add_dead_range(150, 260);
        s.add_dead_range(260, 300);
        s.add_dead_range(50, 80);
        assert_eq!(
            s.dead_ranges,
            vec![
                ByteRange { start: 50, end: 80 },
                ByteRange {
                    start: 100,
                    end: 300
                },
            ]
        );
        assert_eq!(
            s.first_intersecting_dead_range(80, 120),
            Some(ByteRange {
                start: 100,
                end: 300
            })
        );
        // Empty interval [150, 150) must NEVER intersect [100, 300)
        assert_eq!(s.first_intersecting_dead_range(150, 150), None);
        s.prune_dead_ranges_before(100);
        assert_eq!(
            s.dead_ranges,
            vec![ByteRange {
                start: 100,
                end: 300
            }]
        );
    }

    #[test]
    fn immune_window_honors_exact_invocation_count() {
        let mut s = State {
            invocation_count: 1,
            immune_start_inv: Some(1),
            ..State::default()
        };
        assert!(!s.is_immune(0));
        assert!(s.is_immune(1));
        s.invocation_count = 2;
        assert!(s.is_immune(1));
        s.invocation_count = 3;
        assert!(!s.is_immune(1));

        s.invocation_count = 1;
        // immune_turns = 3 protects inv 2, 3, 4 (3 subsequent invocations) and expires at inv 5
        for inv in 2..=4 {
            s.invocation_count = inv;
            assert!(s.is_immune(3), "expected immune at inv {inv}");
        }
        s.invocation_count = 5;
        assert!(!s.is_immune(3));
    }

    #[test]
    fn safe_kill_refuses_pid_zero_one_overflow_and_zero_start_time() {
        assert!(!safe_kill_proc_group(ProcRef {
            pid: 0,
            start_time_secs: 100
        }));
        assert!(!safe_kill_proc_group(ProcRef {
            pid: 1,
            start_time_secs: 100
        }));
        assert!(!safe_kill_proc_group(ProcRef {
            pid: u32::MAX,
            start_time_secs: 100
        }));
        assert!(!safe_kill_proc_group(ProcRef {
            pid: std::process::id(),
            start_time_secs: 0
        }));
    }

    #[cfg(windows)]
    #[test]
    fn safe_kill_proc_group_verifies_start_time_and_terminates_live_child_on_windows() {
        use std::os::windows::process::CommandExt;
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let ps_exe = std::env::var_os("SystemRoot")
            .map(|sr| {
                Path::new(&sr)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe")
            })
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("powershell.exe"));

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let child = Command::new(ps_exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[System.Threading.Thread]::Sleep(30000)",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn sleeping child");
        let mut guard = ChildGuard(child);
        let pid = guard.0.id();
        let start = proc_start_time_secs(pid).expect("live child must report start time");

        // 启动时间不匹配时拒绝终止，子进程必须保持运行
        assert!(!safe_kill_proc_group(ProcRef {
            pid,
            start_time_secs: start.wrapping_add(1),
        }));
        assert!(guard.0.try_wait().unwrap().is_none());
        assert_eq!(proc_start_time_secs(pid), Some(start));

        // 精确匹配 ProcRef 时终止子进程
        assert!(safe_kill_proc_group(ProcRef {
            pid,
            start_time_secs: start,
        }));
        let status = guard.0.wait().unwrap();
        assert!(!status.success());
        assert_eq!(proc_start_time_secs(pid), None);

        // 进程退出后再次调用应返回 false
        assert!(!safe_kill_proc_group(ProcRef {
            pid,
            start_time_secs: start,
        }));
    }

    #[test]
    fn locks_generation_and_atomic_state_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let conv = tmp.path();

        assert!(!is_reviewer_running(conv));
        let guard = ReviewerLockGuard::try_acquire(conv, 3, Duration::from_millis(2))
            .unwrap()
            .expect("acquired reviewer lock");
        assert!(is_reviewer_running(conv));
        assert!(
            ReviewerLockGuard::try_acquire(conv, 2, Duration::from_millis(2))
                .unwrap()
                .is_none()
        );
        drop(guard);
        assert!(!is_reviewer_running(conv));

        assert_eq!(read_generation_file(conv), None);
        write_generation_file(conv, 42).unwrap();
        assert_eq!(read_generation_file(conv), Some(42));
        write_generation_file(conv, 43).unwrap();
        assert_eq!(read_generation_file(conv), Some(43));

        let mut st = State {
            conv_id: "test-conv".into(),
            human_turn_seq: 3,
            ..State::default()
        };
        persist_state(conv, &mut st).unwrap();
        let loaded = load_state(conv).unwrap().unwrap();
        assert_eq!(loaded.conv_id, "test-conv");
        assert_eq!(loaded.human_turn_seq, 3);
        assert!(proc_start_time_secs(std::process::id()).is_some());
    }

    #[test]
    fn health_halts_after_three_failures_and_pauses_on_rate_limit() {
        let mut h = Health::default();
        assert!(h.can_run(1000));
        h.record_failure(1000, "err1".into(), false);
        assert!(h.can_run(1001));
        h.record_failure(2000, "err2".into(), false);
        assert!(h.can_run(2001));
        h.record_failure(3000, "err3".into(), false);
        assert!(!h.can_run(3001));

        h.reset();
        h.record_failure(5000, "429 quota".into(), true);
        assert!(!h.can_run(5001));
        assert!(h.can_run(5000 + PAUSE_DURATION_MS));
    }

    #[test]
    fn resolve_batch_turn_seq_handles_drifted_cursor_late_turns_and_pre_counted_turn() {
        let mut st = State {
            human_turn_seq: 23,
            user_turn_steps: vec![650, 670, 685],
            ..State::default()
        };
        // Live turn 23 step (even if review_cursor.current_turn_seq drifted to 5)
        assert_eq!(st.resolve_batch_turn_seq(705, None), 23);
        assert_eq!(st.resolve_batch_turn_seq(705, Some(685)), 23);
        // Real late batch belonging to turn 22 (before USER_INPUT at step 685)
        assert_eq!(st.resolve_batch_turn_seq(684, None), 22);
        // Real late batch belonging to turn 21 (before step 670 and step 685)
        assert_eq!(st.resolve_batch_turn_seq(660, None), 21);

        // PreInvocation(0) pre-counted turn 24 before step 720 hit disk
        st.human_turn_seq = 24;
        st.pre_counted_user_hash = Some("abc".into());
        // Batch from turn 23 is legitimately late (< 24)
        assert_eq!(st.resolve_batch_turn_seq(711, None), 23);
        // Batch that raced ahead and read unsynced turn 24 USER_INPUT at step 720 resolves to 24
        assert_eq!(st.resolve_batch_turn_seq(722, Some(720)), 24);
    }

    #[test]
    fn legacy_state_migrates_pending_card_flush_final_boundary_and_trusted_floor() {
        let legacy_json = r#"{
            "conv_id": "legacy-1",
            "human_turn_seq": 5,
            "loop_seq": 9,
            "generation": 2,
            "branch_epoch": 1,
            "branch_max_step": 40,
            "meta": {"byte_offset": 12000, "line_no": 40},
            "review_cursor": {"byte_offset": 8000, "line_no": 25, "max_reviewed_step": 25},
            "transcript_size": 12000,
            "pending_card_flush": true,
            "final_boundary": {"generation": 2, "transcript_size": 12000}
        }"#;
        let mut st: State = serde_json::from_str(legacy_json).unwrap();
        st.migrate_legacy();
        assert!(!st.pending_card_flush);
        assert_eq!(
            st.pending_flush,
            Some(PendingFlush {
                kind: FlushKind::HumanStart,
                turn_seq: 5,
                loop_seq: 9,
            })
        );
        assert_eq!(st.final_targets.len(), 1);
        assert_eq!(st.final_targets[0].status, FinalStatus::Pending);
        assert_eq!(st.final_targets[0].target.through_byte_offset, 12000);
        assert!(st.trusted_floor_initialized);
        assert_eq!(st.trusted_dead_range_floor_offset, 12000);
    }

    #[test]
    fn session_handle_legacy_json_defaults_and_skips_zero_gap_fields() {
        let legacy = r#"{
            "backend": "codex",
            "session_id": "019b0000-0000-7000-8000-000000000001",
            "model": "acme/model-x",
            "effort": "high",
            "created_at_ms": 1700000000000,
            "reviews": 3,
            "last_input_tokens": 23318,
            "raw_cum_input_tokens": 86671,
            "raw_cum_cached_tokens": 60000,
            "raw_cum_output_tokens": 3000,
            "prompt_version": 3
        }"#;
        let mut h: SessionHandle = serde_json::from_str(legacy).unwrap();
        assert_eq!(h.last_review_at_ms, 0);
        assert_eq!(h.usage_gap_turns, 0);
        assert_eq!(h.usage_gap_reviews, 0);
        assert_eq!(h.usage_gap_tools, 0);
        assert_eq!(h.effective_last_activity_ms(), 1700000000000);

        // Zero gap fields are omitted from serialized state.json
        let serialized_zero = serde_json::to_string(&h).unwrap();
        assert!(!serialized_zero.contains("usage_gap_turns"));
        assert!(!serialized_zero.contains("usage_gap_reviews"));
        assert!(!serialized_zero.contains("usage_gap_tools"));

        // Non-zero last_review_at_ms takes precedence over created_at_ms, and non-zero gaps serialize
        h.last_review_at_ms = 1700000090000;
        h.usage_gap_turns = 2;
        h.usage_gap_reviews = 1;
        h.usage_gap_tools = 3;
        assert_eq!(h.effective_last_activity_ms(), 1700000090000);
        let serialized_nonzero = serde_json::to_string(&h).unwrap();
        assert!(serialized_nonzero.contains("\"usage_gap_turns\":2"));
        assert!(serialized_nonzero.contains("\"usage_gap_reviews\":1"));
        assert!(serialized_nonzero.contains("\"usage_gap_tools\":3"));
        let roundtrip: SessionHandle = serde_json::from_str(&serialized_nonzero).unwrap();
        assert_eq!(roundtrip, h);
    }

    #[test]
    fn two_slot_final_targets_rebind_evict_and_scope_immunity_and_wip_charges() {
        let mut st = State {
            generation: 1,
            branch_epoch: 1,
            human_turn_seq: 30,
            loop_seq: 1,
            invocation_count: 5,
            ..State::default()
        };

        let f30 = FinalTarget {
            generation: 1,
            branch_epoch: 1,
            human_turn_seq: 30,
            loop_seq: 1,
            through_byte_offset: 1000,
            through_step: 10,
        };
        st.upsert_final_target(f30);
        assert_eq!(st.earliest_pending_final().unwrap().target, f30);

        // Advance to T31: T30 stays pending in window [30, 31], T31 added behind it
        st.human_turn_seq = 31;
        st.reset_for_new_human_turn();
        let f31 = FinalTarget {
            generation: 1,
            branch_epoch: 1,
            human_turn_seq: 31,
            loop_seq: 2,
            through_byte_offset: 2000,
            through_step: 20,
        };
        st.upsert_final_target(f31);
        assert_eq!(st.final_targets.len(), 2);
        assert_eq!(st.earliest_pending_final().unwrap().target, f30);

        // Stop -> continue in T31 supersedes T31 and rebinds surviving T30 to new_gen = 2!
        st.generation = 2;
        st.rebind_finals_on_continuation(2);
        assert_eq!(st.final_targets.len(), 1);
        assert_eq!(st.final_targets[0].target.human_turn_seq, 30);
        assert_eq!(st.final_targets[0].target.generation, 2);

        // Rewind to step 15 (after T30's step 10 / offset 1000): rebinds T30 to branch_epoch = 2!
        st.branch_epoch = 2;
        st.invalidate_and_rebind_finals_on_rewind(15, Some(1200));
        assert_eq!(st.final_targets.len(), 1);
        assert_eq!(st.final_targets[0].target.branch_epoch, 2);

        // Advance to T32: T30 ages out (AgeExpired)
        st.human_turn_seq = 32;
        let evicted = st.reset_for_new_human_turn();
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].human_turn_seq, 30);
        assert_eq!(
            st.last_retired_final.unwrap().reason,
            RetiredFinalReason::AgeExpired
        );

        // Scoped immunity ignores late reconciliation from an older turn (31 != 32)
        st.latch_immunity(5, 2, 2, 31);
        assert!(!st.is_immune(1));
        st.latch_immunity(5, 2, 2, 32);
        assert!(st.is_immune(1));

        // WIP concern charges restore on rewind
        st.record_wip_concern_charge("c1".into(), 32, 25);
        st.record_wip_concern_charge("c2".into(), 32, 30);
        assert_eq!(st.remaining_wip_concerns(2), 0);
        st.invalidate_wip_charges_on_rewind(28);
        assert_eq!(st.remaining_wip_concerns(2), 1);
    }

    #[test]
    fn sessions_to_cleanup_deserializes_legacy_field_dedups_and_protects_active_session() {
        // 1. Legacy single-slot `session_to_cleanup` object migrates into `sessions_to_cleanup`
        let legacy_single = r#"{
            "conv_id": "legacy-clean-1",
            "session_to_cleanup": {
                "backend": "codex",
                "session_id": "019b0000-0000-7000-8000-000000000001"
            }
        }"#;
        let mut st1: State = serde_json::from_str(legacy_single).unwrap();
        st1.migrate_legacy();
        assert_eq!(st1.sessions_to_cleanup.len(), 1);
        assert_eq!(
            st1.sessions_to_cleanup[0].session_id,
            "019b0000-0000-7000-8000-000000000001"
        );

        // 2. Legacy `"session_to_cleanup": null` deserializes to empty Vec
        let legacy_null = r#"{"conv_id":"legacy-null","session_to_cleanup":null}"#;
        let st_null: State = serde_json::from_str(legacy_null).unwrap();
        assert!(st_null.sessions_to_cleanup.is_empty());

        // 3. `enqueue_session_cleanup` deduplicates by (backend, session_id) and never enqueues active
        let h_active = SessionHandle {
            backend: "codex".into(),
            session_id: "019b0000-0000-7000-8000-0000000000aa".into(),
            ..SessionHandle::default()
        };
        let h_old_1 = SessionHandle {
            backend: "codex".into(),
            session_id: "019b0000-0000-7000-8000-000000000001".into(),
            ..SessionHandle::default()
        };
        let h_old_2 = SessionHandle {
            backend: "codex".into(),
            session_id: "019b0000-0000-7000-8000-000000000002".into(),
            ..SessionHandle::default()
        };
        let mut st = State {
            backend_session: Some(h_active.clone()),
            ..State::default()
        };
        let _ = st.enqueue_session_cleanup_returning_evicted(h_active.clone());
        let _ = st.enqueue_session_cleanup_returning_evicted(h_old_1.clone());
        let _ = st.enqueue_session_cleanup_returning_evicted(h_old_1.clone());
        let _ = st.enqueue_session_cleanup_returning_evicted(h_old_2.clone());
        let _ = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "   ".into(),
            ..SessionHandle::default()
        });
        assert_eq!(st.sessions_to_cleanup.len(), 2);
        assert_eq!(
            st.pending_sessions_to_cleanup()
                .iter()
                .map(|s| s.session_id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "019b0000-0000-7000-8000-000000000001",
                "019b0000-0000-7000-8000-000000000002"
            ]
        );

        // 4. `remove_cleaned_sessions` removes only targeted entries and preserves concurrent additions
        assert!(st.remove_cleaned_sessions(&[(
            "codex".into(),
            "019b0000-0000-7000-8000-000000000001".into()
        )]));
        assert_eq!(st.sessions_to_cleanup.len(), 1);
        assert_eq!(
            st.sessions_to_cleanup[0].session_id,
            "019b0000-0000-7000-8000-000000000002"
        );
    }

    #[test]
    fn m1_legacy_state_clamps_effective_trusted_floor_to_96k_and_prune_advances_floor() {
        // Legacy state from P0-B (trusted_floor_initialized=true, digest_window_bytes absent -> 0,
        // review_cursor.byte_offset = 200_000 > 98_304): must clamp conservatively to cursor - 98_304!
        let legacy_json = r#"{
            "conv_id": "legacy-m1",
            "trusted_floor_initialized": true,
            "trusted_dead_range_floor_offset": 0,
            "review_cursor": {"byte_offset": 200000, "line_no": 400, "max_reviewed_step": 399},
            "meta": {"byte_offset": 210000, "line_no": 420}
        }"#;
        let mut st: State = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(st.digest_window_bytes, 0);
        assert_eq!(
            st.effective_trusted_digest_floor(),
            200_000 - LEGACY_DIGEST_HISTORY_WINDOW_BYTES
        );
        st.migrate_legacy();
        assert_eq!(
            st.trusted_dead_range_floor_offset,
            200_000 - LEGACY_DIGEST_HISTORY_WINDOW_BYTES
        );

        // Legacy state with cursor <= 98_304 never pruned anything -> floor stays 0
        let small_legacy = r#"{
            "conv_id": "legacy-small",
            "trusted_floor_initialized": true,
            "trusted_dead_range_floor_offset": 0,
            "review_cursor": {"byte_offset": 50000, "line_no": 80}
        }"#;
        let mut st_small: State = serde_json::from_str(small_legacy).unwrap();
        assert_eq!(st_small.effective_trusted_digest_floor(), 0);
        st_small.migrate_legacy();
        assert_eq!(st_small.trusted_dead_range_floor_offset, 0);

        // prune_dead_ranges_before monotonically advances trusted_dead_range_floor_offset
        st_small.add_dead_range(1000, 2000);
        st_small.add_dead_range(100_000, 110_000);
        st_small.prune_dead_ranges_before(50_000);
        assert_eq!(st_small.trusted_dead_range_floor_offset, 50_000);
        assert_eq!(
            st_small.dead_ranges,
            vec![ByteRange {
                start: 100_000,
                end: 110_000
            }]
        );

        // exact_turn_seq_for_user_step never saturates mismatched earlier turns into 0
        let mut turn_st = State {
            human_turn_seq: 1,
            user_turn_steps: vec![10, 20, 30],
            ..State::default()
        };
        assert_eq!(turn_st.exact_turn_seq_for_user_step(30), Some(1));
        assert_eq!(turn_st.exact_turn_seq_for_user_step(20), Some(0));
        assert_eq!(turn_st.exact_turn_seq_for_user_step(10), None);
        assert_eq!(turn_st.exact_turn_seq_for_user_step(25), None);
        turn_st.pre_counted_user_hash = Some("abc".into());
        assert_eq!(turn_st.exact_turn_seq_for_user_step(30), Some(0));
        assert_eq!(turn_st.exact_turn_seq_for_user_step(20), None);

        // Empty user_turn_steps (legacy / unpopulated mapping) MUST return None!
        let empty_turns = State {
            human_turn_seq: 2,
            user_turn_steps: Vec::new(),
            ..State::default()
        };
        assert_eq!(empty_turns.exact_turn_seq_for_user_step(0), None);
        assert_eq!(empty_turns.exact_turn_seq_for_user_step(10), None);
    }

    #[test]
    fn tool_ref_and_cursor_legacy_json_compat_and_optional_field_omission() {
        let legacy_ref =
            r#"{"name":"read_file","summary":"src/lib.rs","is_sensitive":false,"is_daemon":false}"#;
        let parsed: ToolRef = serde_json::from_str(legacy_ref).unwrap();
        assert_eq!(parsed.display_path, None);
        assert_eq!(parsed.line_range, None);
        assert!(!parsed.is_masking_exempt);
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("display_path"));
        assert!(!serialized.contains("line_range"));
        assert!(!serialized.contains("is_masking_exempt"));

        let modern = ToolRef {
            name: "read_file".into(),
            summary: "src/lib.rs".into(),
            is_sensitive: false,
            is_daemon: false,
            display_path: Some("src/lib.rs".into()),
            line_range: Some("L1-200".into()),
            is_masking_exempt: false,
            ..ToolRef::default()
        };
        let encoded = serde_json::to_string(&modern).unwrap();
        assert!(encoded.contains("\"display_path\":\"src/lib.rs\""));
        assert!(encoded.contains("\"line_range\":\"L1-200\""));
        assert!(!encoded.contains("is_masking_exempt"));
        let decoded: ToolRef = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, modern);

        let exempt = ToolRef {
            is_masking_exempt: true,
            ..modern.clone()
        };
        let exempt_encoded = serde_json::to_string(&exempt).unwrap();
        assert!(exempt_encoded.contains("\"is_masking_exempt\":true"));
        let exempt_decoded: ToolRef = serde_json::from_str(&exempt_encoded).unwrap();
        assert_eq!(exempt_decoded, exempt);

        let legacy_cursor = r#"{"byte_offset":42,"line_no":3,"max_reviewed_step":2}"#;
        let parsed_cur: ReviewCursor = serde_json::from_str(legacy_cursor).unwrap();
        assert!(parsed_cur.turn_modified_paths.is_empty());
        assert!(!parsed_cur.turn_modified_paths_overflowed);
        assert!(
            !serde_json::to_string(&parsed_cur)
                .unwrap()
                .contains("turn_modified_paths")
        );
    }

    #[test]
    fn sf9_step_meta_truncation_sf7_overflow_flag_and_sf4_cleanup_retries() {
        // 1. SF9: step_meta eviction at MAX_STEP_OFFSETS (2,000) sets `step_meta_truncated`
        let mut st = State::default();
        assert!(!st.step_meta_truncated);
        for i in 0..=(MAX_STEP_OFFSETS as i64) {
            st.record_step_meta(
                i,
                StepMeta {
                    start_offset: (i as u64) * 10,
                    end_offset: (i as u64) * 10 + 10,
                    human_turn_seq: 1,
                    ..StepMeta::default()
                },
            );
        }
        assert_eq!(st.step_meta.len(), MAX_STEP_OFFSETS);
        assert!(st.step_meta_truncated);
        let encoded = serde_json::to_string(&st).unwrap();
        assert!(encoded.contains("\"step_meta_truncated\":true"));
        let decoded: State = serde_json::from_str(&encoded).unwrap();
        assert!(decoded.step_meta_truncated);
        // Legacy state without field defaults to false
        let legacy_st: State = serde_json::from_str(r#"{"conv_id":"old"}"#).unwrap();
        assert!(!legacy_st.step_meta_truncated);

        // 2. SF7: recording 129 unique turn_modified_paths sets turn_modified_paths_overflowed
        let mut cur = ReviewCursor::default();
        for i in 0..MAX_TURN_MODIFIED_PATHS {
            cur.record_turn_modified_path(format!("src/file_{i:03}.rs"));
        }
        assert_eq!(cur.turn_modified_paths.len(), MAX_TURN_MODIFIED_PATHS);
        assert!(!cur.turn_modified_paths_overflowed);
        // Duplicate of existing path does NOT trigger overflow
        cur.record_turn_modified_path("src/file_000.rs".into());
        assert!(!cur.turn_modified_paths_overflowed);
        // 129th unique path triggers overflow!
        cur.record_turn_modified_path("src/file_128_overflow.rs".into());
        assert!(cur.turn_modified_paths_overflowed);
        assert_eq!(cur.turn_modified_paths.len(), MAX_TURN_MODIFIED_PATHS);
        cur.clear_turn_modified_paths();
        assert!(cur.turn_modified_paths.is_empty());
        assert!(!cur.turn_modified_paths_overflowed);

        // 3. SF4: record_failed_session_cleanups retains below max_attempts and drops at cap
        let mut st_clean = State::default();
        let _ = st_clean.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "019b0000-0000-7000-8000-0000000000a1".into(),
            ..SessionHandle::default()
        });
        let _ = st_clean.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "019b0000-0000-7000-8000-0000000000a2".into(),
            ..SessionHandle::default()
        });
        let pair1 = (
            "codex".to_string(),
            "019b0000-0000-7000-8000-0000000000a1".to_string(),
        );
        let pair2 = (
            "codex".to_string(),
            "019b0000-0000-7000-8000-0000000000a2".to_string(),
        );

        let (ch1, drop1) = st_clean.record_failed_session_cleanups(
            std::slice::from_ref(&pair1),
            MAX_SESSION_CLEANUP_ATTEMPTS,
        );
        assert!(ch1 && drop1.is_empty());
        assert_eq!(
            st_clean.session_cleanup_attempt_count(&pair1.0, &pair1.1),
            1
        );
        assert_eq!(st_clean.sessions_to_cleanup.len(), 2);

        let (ch2, drop2) = st_clean.record_failed_session_cleanups(
            std::slice::from_ref(&pair1),
            MAX_SESSION_CLEANUP_ATTEMPTS,
        );
        assert!(ch2 && drop2.is_empty());
        assert_eq!(
            st_clean.session_cleanup_attempt_count(&pair1.0, &pair1.1),
            2
        );
        assert_eq!(st_clean.sessions_to_cleanup.len(), 2);

        // Attempt 3 hits cap -> dropped cleanly along with its attempt counter
        let (ch3, drop3) = st_clean.record_failed_session_cleanups(
            std::slice::from_ref(&pair1),
            MAX_SESSION_CLEANUP_ATTEMPTS,
        );
        assert!(ch3 && drop3 == vec![pair1.clone()]);
        assert_eq!(
            st_clean.session_cleanup_attempt_count(&pair1.0, &pair1.1),
            0
        );
        assert_eq!(st_clean.sessions_to_cleanup.len(), 1);
        assert_eq!(st_clean.sessions_to_cleanup[0].session_id, pair2.1);

        // Succeeding on pair2 removes it and clears any attempt count
        let _ = st_clean.record_failed_session_cleanups(
            std::slice::from_ref(&pair2),
            MAX_SESSION_CLEANUP_ATTEMPTS,
        );
        assert_eq!(
            st_clean.session_cleanup_attempt_count(&pair2.0, &pair2.1),
            1
        );
        assert!(st_clean.remove_cleaned_sessions(std::slice::from_ref(&pair2)));
        assert!(st_clean.sessions_to_cleanup.is_empty());
        assert!(st_clean.session_cleanup_attempts.is_empty());
    }

    #[test]
    fn sf_r7_cleanup_queue_cap_evicts_highest_attempt_handle_first_and_preserves_attempt_counts() {
        let mut st = State::default();
        for i in 0..MAX_SESSIONS_TO_CLEANUP_QUEUE {
            let _ = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
                backend: "codex".into(),
                session_id: format!("sess-{i:02}"),
                ..SessionHandle::default()
            });
        }
        assert_eq!(st.sessions_to_cleanup.len(), MAX_SESSIONS_TO_CLEANUP_QUEUE);

        // Give sess-05 and sess-10 two failed attempts each, and sess-15 one failed attempt;
        // sess-00 stays fresh with 0 attempts.
        let p5 = ("codex".to_string(), "sess-05".to_string());
        let p10 = ("codex".to_string(), "sess-10".to_string());
        let p15 = ("codex".to_string(), "sess-15".to_string());
        for _ in 0..2 {
            let _ = st.record_failed_session_cleanups(&[p5.clone(), p10.clone()], 5);
        }
        let _ = st.record_failed_session_cleanups(std::slice::from_ref(&p15), 5);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-05"), 2);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-10"), 2);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-15"), 1);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-00"), 0);

        // 33rd enqueue MUST evict sess-05 (oldest among highest attempt count 2), NOT sess-00!
        let ev1 = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "sess-new-1".into(),
            ..SessionHandle::default()
        });
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].0.session_id, "sess-05");
        assert_eq!(ev1[0].1, 2);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-05"), 0);
        assert!(
            st.sessions_to_cleanup
                .iter()
                .any(|h| h.session_id == "sess-00")
        );
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-10"), 2);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-15"), 1);

        // 34th enqueue evicts sess-10 (remaining attempt count 2)
        let ev2 = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "sess-new-2".into(),
            ..SessionHandle::default()
        });
        assert_eq!(ev2[0].0.session_id, "sess-10");
        assert_eq!(ev2[0].1, 2);
        assert_eq!(st.session_cleanup_attempt_count("codex", "sess-10"), 0);

        // 35th enqueue evicts sess-15 (attempt count 1)
        let ev3 = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "sess-new-3".into(),
            ..SessionHandle::default()
        });
        assert_eq!(ev3[0].0.session_id, "sess-15");
        assert_eq!(ev3[0].1, 1);

        // 36th enqueue (all remaining handles have 0 attempts) evicts oldest index 0 (sess-00)
        let ev4 = st.enqueue_session_cleanup_returning_evicted(SessionHandle {
            backend: "codex".into(),
            session_id: "sess-new-4".into(),
            ..SessionHandle::default()
        });
        assert_eq!(ev4[0].0.session_id, "sess-00");
        assert_eq!(ev4[0].1, 0);
        assert_eq!(st.sessions_to_cleanup.len(), MAX_SESSIONS_TO_CLEANUP_QUEUE);
    }

    #[cfg(unix)]
    #[test]
    fn mf3_7_state_load_and_persist_refuse_symlinked_conversations_conv_dir_and_state_json() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_state = outside.join("victim.json");
        fs::write(&outside_state, r#"{"conv_id":"outside"}"#).unwrap();

        // 1. Symlinked `state.json` inside real conv_dir must be refused on BOTH load and persist
        let conv_dir = conversation_dir(&data, "conv-state-sym");
        fs::create_dir_all(&conv_dir).unwrap();
        symlink(&outside_state, conv_dir.join("state.json")).unwrap();
        let mut st = State {
            conv_id: "conv-state-sym".into(),
            ..State::default()
        };
        assert!(load_state(&conv_dir).is_err());
        assert!(persist_state(&conv_dir, &mut st).is_err());
        assert_eq!(
            fs::read_to_string(&outside_state).unwrap(),
            r#"{"conv_id":"outside"}"#
        );

        // 2. Symlinked `conv_dir` escaping `conversations/` must be refused
        let sym_conv = data.join("conversations/symlinked_conv");
        symlink(&outside, &sym_conv).unwrap();
        assert!(load_state(&sym_conv).is_err());
        assert!(persist_state(&sym_conv, &mut st).is_err());

        // 3. Symlinked `conversations` root escaping `data_dir` must be refused
        let data2 = tmp.path().join("data2");
        fs::create_dir_all(&data2).unwrap();
        symlink(&outside, data2.join("conversations")).unwrap();
        let escaped_conv = conversation_dir(&data2, "conv-escaped");
        assert!(load_state(&escaped_conv).is_err());
        assert!(persist_state(&escaped_conv, &mut st).is_err());
    }
}
