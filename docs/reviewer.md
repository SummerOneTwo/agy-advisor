# Reviewer engine

The reviewer is a detached background process, `agy-advisor review --conv-id <id>`, with at most one instance per conversation. It reads new transcript steps in batches, sends each batch to the configured backend, and turns the backend's JSON reply into outbox notes. Implementation: [src/reviewer.rs](../src/reviewer.rs), with rendering in [src/render.rs](../src/render.rs) and prompts in [src/prompt.rs](../src/prompt.rs) / [src/prompts/](../src/prompts/).

## Process model

- **Single instance**: on startup the reviewer takes an exclusive `reviewer.lock` (3 attempts, 2 ms apart, to avoid racing a hook's shared-lock probe). If it cannot get the lock, it exits immediately because another reviewer owns the conversation.
- **Lock order** is always `reviewer.lock → state.lock` (state lock timeout 500 ms). The reviewer never spawns processes or does heavy I/O while holding `state.lock`.
- **Startup housekeeping**: record its PID, reap backend processes left over by a crashed predecessor, and end any backend session marked for cleanup.
- **Idle exit**: when there is nothing to review it polls every 200 ms and exits after 8 idle ticks (about 1.6 s).
- **Unified lock handoff**: every exclusive holder of `reviewer.lock` (daemon exits, `ctl ask`, `ctl reset` Phase 2, and `ctl gc` when abandoning deletion of a refreshed live conversation) releases via `release_reviewer_lock_and_handoff`, which compares a full `ExitSnapshot` after dropping `reviewer.lock` and always hands off any valid unserviced `Pending FinalTarget` even when exit and post-unlock snapshots are identical. Non-lock-holders (`PostInvocation`, `Stop`) use `kick_reviewer_if_eligible` ([ADR 0011](./adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md)).
- **Failure backoff**: a failed backend call sleeps 1 s, then 3 s, so network blips are not counted three times in a row within milliseconds.
- Panics are caught and written to both `reviewer.jsonl` and `global-error.jsonl`.

## Batch selection and scheduling

Each loop runs the shared four-tier `evaluate_schedule` policy ([src/reviewer.rs](../src/reviewer.rs)), reads from `review_cursor` up to the canonical byte horizon (`min(meta.byte_offset, earliest_pending_final.through_byte_offset)` when a `Pending FinalTarget` exists, else `meta.byte_offset`) via `read_batch_with_ceiling` (checking the byte ceiling before the 64 KiB soft cap), skips dead ranges ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)), and re-validates both the 4-field snapshot `(generation, branch_epoch, cursor_offset, cursor_version)` and page-local `PageFacts` under `state.lock` before invoking the backend. Automatic `BatchBoundary::Final` (`AuthoritativeMode::LiveHost`) strictly requires an exact matching `Pending FinalTarget` at `batch.end_offset == target.through_byte_offset` with `!batch.capped_mid_stream`.

| Tier / Condition | Cadence & Quota | Notes |
|---|---|---|
| `MandatoryFinal` (earliest `Pending FinalTarget` in 2-slot `[current-1, current]` window) | `dist ≥ 0`, `min_steps = 0`, exempt from `max_reviews_per_turn` and `last_review_trigger_inv` | Drains ordered 64 KiB prefixes first; `ctl ask` boundedly drains blocking targets before running a manual review. |
| `PriorityImmediate` (page-local `ERROR_MESSAGE`, failed `GENERIC`, `SYSTEM` task completion / `sender=` report, or scoped `NotFullyIdle` pause) | `dist ≥ 0`, `min_steps = 1`, quota `< M` | Head-of-line prefix draining for later-page priority signals stays within ordinary quota `< M − R`. |
| `StandardSubstantive` (page-local non-read-only or edit tool) | Ordinary `< M − R` at `dist ≥ I`; edit reserve `R = min(2, floor(M/4))` strictly requires page-local `has_edit` at `dist ≥ 2I` | Requires `meaningful_steps ≥ min_batch_steps`. |
| `ReadOnlyObservation` (read-only steps only) | Ordinary `< M − R` at `dist ≥ 3I` | Requires `meaningful_steps ≥ min_batch_steps`. |

All three cursor-advancement sites use `advance_review_cursor`, retaining the unified `DIGEST_HISTORY_WINDOW_BYTES` (256 KiB) of `dead_ranges` behind the cursor while monotonically advancing `trusted_dead_range_floor_offset` and recording `digest_window_bytes`. Legacy states persisted before the 256 KiB window conservatively clamp `effective_trusted_digest_floor()` to the prior 96 KiB retention floor (`LEGACY_DIGEST_HISTORY_WINDOW_BYTES`) so already-pruned ranges cannot resurrect rewound steps; `build_structured_digest` scans strictly above that trusted floor.

## What the backend sees

### Rendering

[src/render.rs](../src/render.rs) turns transcript rows into a compact text log:

- `/advisor` control turns are skipped entirely. Meta tools (`update_focus`, `update_steps`) are folded and do not count as meaningful steps.
- `USER_INPUT`: the user request and `@[...]` paths, with host metadata blocks removed.
- `PLANNER_RESPONSE`: thinking (bounded, only when `include_reasoning = true`), text, and tool calls. Arguments are double-decoded; locator keys (`Path`, `CommandLine`, `toolSummary`, …) come first and other values are truncated. Candidate paths are extracted via unified `PATH_ARG_KEYS` (plus `apply_patch` patch headers) and checked logically, canonically, and across symlink targets **before** constructing `ToolRef`, so sensitive paths are never persisted ([security.md](./security.md#outbound-secret-scrubbing)).
- `edit_file` / `write_file` (and other explicit edit tools): if the compact row was truncated, the hunks are taken from the matching line of `transcript_full.jsonl` (bounded per file). Sensitive paths are replaced by `[redacted: sensitive path]`.
- Tool results are labeled `← <tool> [status]` using step-index pairing. Backgrounded results (`RUNNING`, excluding `IsDaemon = true`) and async tools (`invoke_subagent`, `send_message`, `schedule`, `manage_task`, `manage_subagents`) emit async lifecycle events for `pending_async`. Long `GENERIC` / `SYSTEM_MESSAGE` outputs keep head + tail (`2048` + `1024` bytes) with an explicit `[elided ... — UNKNOWN]` marker; `RawStep.media` and binary outputs emit explicit `[image/media: ...]` annotations.
- **Observation masking (`read_file_render`)**: controlled by `read_file_render` ([configuration.md](./configuration.md), [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md)) and allowlisted strictly to `DONE` non-error `read_file` / `view_file` results (never search/directory tools). In `compact` mode, outputs use a `1024` + `600` B head+tail excerpt with a path, line-range, and observed-byte header only when strictly shorter than the verbatim rendering. In `locator` mode (and inside digests), unchanged workspace-confined files over 512 B emit a content-omitted on-disk pointer, automatically falling back to compact/verbatim rendering if the file is outside the workspace, missing, or modified in-turn. Strict non-blinding exemptions keep sensitive redactions, errors, `RUNNING` results, binary/media, upstream-truncated reads, spilled `.system_generated/steps/` outputs, and standing rule/watchdog docs (`AGENTS.md`, `GEMINI.md`, `.agents/rules/`, `WATCHDOG.md`) exempt from masking.
- `SYSTEM_MESSAGE` from background tasks and subagents is rendered like a tool result. The advisor's own `<advisor-feedback>` injections are dropped.
- `CHECKPOINT` is rendered with a reminder to check that earlier constraints survived compaction.

All outbound text passes through `safety::scrub()` ([security.md](./security.md#outbound-secret-scrubbing)).

### Prompt composition

- **System prompt** — [src/prompts/system.md](../src/prompts/system.md), rendered by `render_system_prompt` and versioned by `PROMPT_PROTOCOL_VERSION` (currently `4`, [src/prompt.rs](../src/prompt.rs)). It is sent whenever the unified pre-review `EffectiveSessionMode` is `New` or `Ephemeral` (never on a verified warm `Resume`). It includes `<project-context>` (AGENTS.md / GEMINI.md / `.agents/rules`, with current-turn user instructions explicitly taking precedence over legacy docs) and `WATCHDOG.md` focus items, both scrubbed, plus rules for the offline credential-less sandbox, bounded `read_file` headers, cross-checking untrusted `<thinking>` against diffs and tool outputs, structured `[Context digest]` sections on rotated threads, `[paused — awaiting ...]` async waits, built-in `browser` subagent and umbrella workspaces, and `[elided]`/`[image/media]` evidence limits.
- **Structured context digest** — on fresh, rotated, or ephemeral invocations with prior history or prior advice, `build_structured_digest` ([src/transcript.rs](../src/transcript.rs)) runs a single forward pass over live non-dead rows in `[effective_trusted_digest_floor(), before_offset)` (up to 256 KiB, with bounded `FullTranscriptReader` I/O caps) and emits a strictly 16 KiB-capped (`DIGEST_MAX_BYTES`) structured digest containing:
  1. `[User Goal]` (omitted when the live batch already includes `USER_INPUT`, recovered from tracked `user_turn_steps`);
  2. `[Artifact & Verification Ledger]` (outcome-paired edit targets including `apply_patch`, plus recent `run_command` verdicts including background task completions while preserving `running` status on progress notifications);
  3. `[Previously delivered advice]` (strictly `ConfirmedDelivered`-scoped, branch-valid, re-scrubbed notes from `outbox/delivered/` intersected with `AdvisorEmissionGuard`, excluding `LegacyUnknown`, rewound, `ctl reset`-cleared, locked inflight, and future-turn notes — and excluded from output-only quarantine evidence; see [security.md](./security.md#inbound-advice-handling));
  4. `[Recent Steps]` (masked recent tail consuming the remaining budget within the 16 KiB cap, with safe `[history boundary — content omitted]` placeholders for unverified pre-boundary or unpaired `GENERIC` rows in clipped/evicted windows).
- **Update message** — `render_update_prompt` builds a `### Session update` block containing:
  - turn and step range;
  - `[delivery receipts: …]` for earlier notes (delivered / carded / retracted / expired / pruned / suppressed);
  - `[Host note: …]` for reconcile messages and rewinds;
  - the optional structured `[Context digest]` (on `New` / `Ephemeral` runs or when `needs_context_digest` is set) and an optional `ctl ask` focus;
  - the rendered steps;
  - `[undelivered deferred notes …]` (excluding inflight notes) with ids the reviewer may retract, plus `[currently inflight …]` notes already injected and awaiting execution confirmation;
  - on current-turn final batches only (omitted for historical turns where `prepared_source_turn < state.human_turn_seq`), a bounded `git --no-optional-locks status --porcelain` with `redact_path_globs` redaction;
  - a four-branch `[delivery policy]` line (`boundary`, `wip_concern`, `remaining_live_concerns` / `silence_ordinary_wip_concerns`, `max_notes`, `blockers_exempt=true`), followed by a one-line **reply-contract reminder**, then the three-state boundary marker.

Resumed sessions carry the system prompt only in their first message, and the reminder line keeps the reply contract visible in every update.

### Reply contract

The backend must reply with a single JSON object:

```json
{"retract_ids": ["<pending-note-id>"], "notes": [{"severity": "nit|concern|blocker", "note": "…"}]}
```

- All verification (read-only shell / file inspection) must happen **before** the reply. The reply ends the review.
- `notes: []` means "no concrete issue found", never "skipped the checks".
- Schema: [src/prompts/notes.schema.json](../src/prompts/notes.schema.json). It is passed to the backend only when the backend opts in (`[backends.codex] output_schema`; see [backends.md](./backends.md#structured-output-output_schema)). Otherwise the prompt contract defines the shape.
- Parsing (`parse_model_output_text` in [src/backend/mod.rs](../src/backend/mod.rs)) accepts strict JSON, a fenced code block, or a JSON object at the end of prose. Anything else fails as `InvalidOutput`.

## Applying an outcome

Under `state.lock`, `apply_outcome` commits the result of each backend call:

| Outcome | Effect |
|---|---|
| `Preempted` (generation bumped, for example by `Stop → continue` or `ctl off`) | Cursor not advanced. Receipts, rewind and digest flags are restored. If the process was killed mid-flight (`killed_mid_flight`), the session is rotated (queued in `sessions_to_cleanup`) and `needs_context_digest` is set while **preserving** `ConfirmedDelivered` guard entries (the guard is not reset). |
| `Failed` | Health records the failure: rate limits pause for 30 min; 3 consecutive failures halt the conversation until `ctl reset`. Context overflow or an invalid session rotates the backend session; otherwise, failed/timed-out resumed runs with partial JSONL output apply `SessionWatermarkUpdate` (`AdvanceRawCumulative` or `AccumulateUsageGap`) when `session_epoch` matches. |
| `Succeeded`, but the generation changed meanwhile | Keep the new session, do not advance the cursor, and send a reconcile note next time ("your previous reply was not delivered; re-raise what still applies"). |
| `Succeeded`, but the batch overlaps a newly dead branch | Keep the session, drop the notes, and advance the cursor only up to the dead range. |
| `Succeeded`, but `Stop(fullyIdle = false)` intervened on an optimistic `Final` | Keep the session, drop the notes as `DiscardedAsyncPause`, leave `final_reviewed` unset, and send a reconcile note next time. |
| `Succeeded`, but an in-flight `FinalTarget` retired (`ReopenedOrSuperseded` vs `AgeExpired`) | On `ReopenedOrSuperseded` (e.g. `SettledWake` or continuation), discard all notes/retractions without advancing `review_cursor` and attach a reconcile note; on `AgeExpired` (advanced past `[current-1, current]`), advance the surviving cursor prefix and keep only Guard-admitted historical `blocker`s in `cards/` with zero retractions/replacements. |
| `Succeeded` and valid | Compute `protected_ids` before downgrade/budget checks so `retract_ids` can never delete a protected `blocker` or truncated replacement → apply independent retractions scoped to `prepared_eligible ∩ live − protected − inflight` → output-only quarantine check against watched-trajectory-only evidence (`render_quarantine_evidence`; double quarantine taints `had_skipped_prefix` → `FinalStatus::Unverified`) → semantic emission guard (raw case-sensitive `Path → LineRangeSet`, task-handle, comparison-signature, typed-code vetoes + anchor-gated telemetry masking) → write to `pending/` or `cards/` with `NoteProvenance` → `advance_review_cursor` → mark `FinalSlot` `Verified` (unless `had_skipped_prefix`) → check rotation. |

Every run appends one audit line to `advisor.jsonl`: model, effort, step range, boundary, tool calls, tokens, shadow metrology (`api_turns_est`, `tool_waves`, `usage_mode`, `est_context_tokens`, `idle_ms`, `rotation_reason`, `digest_bytes`, `goal_recovered`, `masked_count`, `live_bytes`), raw notes, and what happened to each note.

## Sessions and rotation

- Persistent sessions resume the same backend thread across batches, so the reviewer remembers its earlier advice. Before composing a prompt, `evaluate_pre_review_session_decision` determines the unified `EffectiveSessionMode` (`New` / `Resume` / `Ephemeral`) so prompt framing and backend invocation never disagree.
- A session is rotated (old one queued for cleanup, new one primed with the system prompt and structured digest) when:
  - estimated per-call context occupancy exceeds `min(rotate_input_tokens, 0.4 × context window)` (`token_budget`);
  - the session reaches `rotate_max_reviews` reviews (`max_reviews`);
  - the session has been idle for at least `idle_rotate_secs` (`idle_cache_ttl`, gated to sessions with `>= 2` reviews or substantial prior context to avoid churning fresh single-review threads, with future clock-skew protection; [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md));
  - `SessionHandle.prompt_version` lags `PROMPT_PROTOCOL_VERSION` (`prompt_version_upgrade`, preserving `ConfirmedDelivered` guard entries);
  - the user switched backend (`backend_switch`, which resets the guard), switched to ephemeral mode (`ephemeral_mode_switch`), held an invalid session ID (`invalid_session_id`), or changed model or effort on a backend that cannot hot-switch on resume (`model_switch_no_hot_resume` / `effort_switch_no_hot_resume`, such as Codex; when the model catalog is transiently unavailable and the model is unchanged, the session's existing effort is preserved to prevent rotation flapping);
  - the reviewer was killed mid-flight (`killed_mid_flight`, preserving `ConfirmedDelivered` guard entries), hit context overflow (`context_overflow`), hit quarantine (`quarantine_hit`, resetting the guard), rewound 6 or more already-reviewed steps (bumping `session_epoch` to reject even first-time in-flight sessions while keeping `source_step < rewind_to_step` `ConfirmedDelivered` guard history intact), or the user ran `ctl reset` (clearing the guard).
- **Deferred deduplicated cleanup**: superseded sessions are pushed onto `state.sessions_to_cleanup` (deduplicated by `(backend, session_id)` and excluding the active `backend_session`) and drained best-effort outside `state.lock` **after** the current review finishes (`drain_session_cleanup_queue`), keeping backend deletion off the review startup path. `uninstall` and `gc` also drain queued sessions.
- Quarantine hits on 2 consecutive batches skip the batch so the reviewer cannot get stuck in a loop. Routine rotations preserve `ConfirmedDelivered` guard history ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)).
