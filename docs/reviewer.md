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

All three cursor-advancement sites use `advance_review_cursor`, retaining `digest_scan_window(16 KiB) = 96 KiB` of `dead_ranges` behind the cursor; `build_tail_digest_from` clips strictly above `trusted_dead_range_floor_offset`.

## What the backend sees

### Rendering

[src/render.rs](../src/render.rs) turns transcript rows into a compact text log:

- `/advisor` control turns are skipped entirely. Meta tools (`update_focus`, `update_steps`) are folded and do not count as meaningful steps.
- `USER_INPUT`: the user request and `@[...]` paths, with host metadata blocks removed.
- `PLANNER_RESPONSE`: thinking (bounded, only when `include_reasoning = true`), text, and tool calls. Arguments are double-decoded; locator keys (`Path`, `CommandLine`, `toolSummary`, …) come first and other values are truncated.
- `edit_file` / `write_file`: if the compact row was truncated, the hunks are taken from the matching line of `transcript_full.jsonl` (bounded per file). Sensitive paths are replaced by `[redacted: sensitive path]`.
- Tool results are labeled `← <tool> [status]` using step-index pairing. Backgrounded results (`RUNNING`, excluding `IsDaemon = true`) and async tools (`invoke_subagent`, `send_message`, `schedule`, `manage_task`, `manage_subagents`) emit async lifecycle events for `pending_async`. Long `GENERIC` / `SYSTEM_MESSAGE` outputs keep head + tail (`2048` + `1024` bytes) with an explicit `[elided ... — UNKNOWN]` marker; `RawStep.media` and binary outputs emit explicit `[image/media: ...]` annotations.
- `SYSTEM_MESSAGE` from background tasks and subagents is rendered like a tool result. The advisor's own `<advisor-feedback>` injections are dropped.
- `CHECKPOINT` is rendered with a reminder to check that earlier constraints survived compaction.

All outbound text passes through `safety::scrub()` ([security.md](./security.md#outbound-secret-scrubbing)).

### Prompt composition

- **System prompt** — [src/prompts/system.md](../src/prompts/system.md), rendered by `render_system_prompt` and versioned by `PROMPT_PROTOCOL_VERSION` ([src/prompt.rs](../src/prompt.rs)). It is sent only as part of the **first message of a backend session**. It includes `<project-context>` (AGENTS.md / GEMINI.md / `.agents/rules`, with current-turn user instructions explicitly taking precedence over legacy docs) and `WATCHDOG.md` focus items, both scrubbed, plus rules for the offline credential-less sandbox, `[paused — awaiting ...]` async waits, built-in `browser` subagent and umbrella workspaces, and `[elided]`/`[image/media]` evidence limits.
- **Update message** — `render_update_prompt` builds a `### Session update` block containing:
  - turn and step range;
  - `[delivery receipts: …]` for earlier notes (delivered / carded / retracted / expired / pruned / suppressed);
  - `[Host note: …]` for reconcile messages and rewinds;
  - an optional context digest (on first attach, after rotation, and in ephemeral sessions) and an optional `ctl ask` focus;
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
| `Preempted` (generation bumped, for example by `Stop → continue` or `ctl off`) | Cursor not advanced. Receipts, rewind and digest flags are restored. If the process was killed mid-flight, the session is rotated and the guard reset. |
| `Failed` | Health records the failure: rate limits pause for 30 min; 3 consecutive failures halt the conversation until `ctl reset`. Context overflow or an invalid session rotates the backend session. |
| `Succeeded`, but the generation changed meanwhile | Keep the new session, do not advance the cursor, and send a reconcile note next time ("your previous reply was not delivered; re-raise what still applies"). |
| `Succeeded`, but the batch overlaps a newly dead branch | Keep the session, drop the notes, and advance the cursor only up to the dead range. |
| `Succeeded`, but `Stop(fullyIdle = false)` intervened on an optimistic `Final` | Keep the session, drop the notes as `DiscardedAsyncPause`, leave `final_reviewed` unset, and send a reconcile note next time. |
| `Succeeded`, but an in-flight `FinalTarget` retired (`ReopenedOrSuperseded` vs `AgeExpired`) | On `ReopenedOrSuperseded` (e.g. `SettledWake` or continuation), discard all notes/retractions without advancing `review_cursor` and attach a reconcile note; on `AgeExpired` (advanced past `[current-1, current]`), advance the surviving cursor prefix and keep only Guard-admitted historical `blocker`s in `cards/` with zero retractions/replacements. |
| `Succeeded` and valid | Compute `protected_ids` before downgrade/budget checks so `retract_ids` can never delete a protected `blocker` or truncated replacement → apply independent retractions scoped to `prepared_eligible ∩ live − protected − inflight` → output-only quarantine check (double quarantine taints `had_skipped_prefix` → `FinalStatus::Unverified`) → semantic emission guard (raw case-sensitive `Path → LineRangeSet`, task-handle, comparison-signature, typed-code vetoes + anchor-gated telemetry masking) → write to `pending/` or `cards/` with `NoteProvenance` → `advance_review_cursor` → mark `FinalSlot` `Verified` (unless `had_skipped_prefix`) → check rotation. |

Every run appends one audit line to `advisor.jsonl`: model, effort, step range, boundary, tool calls, tokens, raw notes, and what happened to each note.

## Sessions and rotation

- Persistent sessions resume the same backend thread across batches, so the reviewer remembers its earlier advice.
- A session is rotated (old one ended, new one primed with the system prompt and a digest) when:
  - estimated per-call input exceeds `min(rotate_input_tokens, 0.4 × context window)`;
  - the session reaches `rotate_max_reviews` reviews;
  - `SessionHandle.prompt_version` lags `PROMPT_PROTOCOL_VERSION` (`prompt_version_upgrade`, preserving `ConfirmedDelivered` guard entries);
  - the reviewer was killed mid-flight, quarantine hit, or a rewind went back 6 or more already-reviewed steps (which bumps `session_epoch` to reject even first-time in-flight sessions while keeping `source_step < rewind_to_step` `ConfirmedDelivered` guard history intact);
  - the user ran `ctl reset`, or switched backend (or switched model or effort on a backend that cannot switch on resume).
- Quarantine hits on 2 consecutive batches skip the batch so the reviewer cannot get stuck in a loop. Routine rotations preserve `ConfirmedDelivered` guard history ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)).
