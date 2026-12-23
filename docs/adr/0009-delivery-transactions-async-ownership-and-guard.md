# 0009. Delivery transactions, single-owner async boundaries, and semantic guard

- Status: Accepted
- Date: 2026-12-23

## Context

Three reliability gaps appeared in real multi-step trajectories:

1. **False "final" reviews during async waits**: when the primary agent yields while waiting for background commands (`run_command` returning `RUNNING`), subagents (`invoke_subagent`), or timers (`schedule`), the last `PLANNER_RESPONSE` has no tool calls. Treating that turn yield as a final boundary caused premature "you forgot to finish / verify" advisories.
2. **Non-recoverable delivery moves**: moving notes straight to `outbox/delivered/` before the host finished committing the step lost cards if the user canceled or edited-and-resent the turn before any `PLANNER_RESPONSE` ran.
3. **Brittle deduplication and stale snapshots**: normalized exact-string matching missed paraphrased repeats, whereas naive similarity risks conflating distinct bugs in the same file. Meanwhile, a reviewer that prepared a batch under an older `generation` or `branch_epoch` could inadvertently endorse a stale batch after a concurrent rewind or continuation.

## Decision

1. **Single-owner async state and three-state boundaries** ([src/transcript.rs](../../src/transcript.rs), [src/prompt.rs](../../src/prompt.rs), [src/reviewer.rs](../../src/reviewer.rs)):
   - The reviewer cursor (`ReviewCursor.pending_async`) is the single owner of open background tasks, subagents, and timers; hooks record only monotonic host signals (`HostAsyncSignal` from `Stop.fullyIdle`).
   - `classify_batch_boundary` emits one of three states: `InProgress`, `PausedAwaitingAsync`, or `Final`. If `Stop(fullyIdle = false)` arrives while an optimistic `Final` review is in flight, its notes are discarded (`DiscardedAsyncPause`) and `final_reviewed` stays false.
   - Reviewers snapshot `(generation, branch_epoch, cursor_offset, cursor_version)` before reading a batch and abort with `stale_snapshot` if the snapshot is superseded.
2. **Recoverable `DeliveryAttempt` over `outbox/inflight/`** ([src/outbox.rs](../../src/outbox.rs), [src/hook.rs](../../src/hook.rs)):
   - Injections transition `Staging → AwaitingEvidence → Committing / RollingBack`. Notes stay in `outbox/inflight/` until either ordered transcript evidence confirms a `DONE` `PLANNER_RESPONSE` for the attempt's own `(branch_epoch, human_turn_seq)` (advancing `USER_INPUT` or a newer turn/branch's `DONE` never commits) or `Stop(NO_TOOL_CALL)` independently confirms delivery while `(generation, branch_epoch, loop_seq, human_turn_seq, execution_num)` still match with no post-anchor cancel. On cancel, rewind, or crash, attempts roll back cleanly to `cards/` or `pending/`.
   - Outbox directory creation and atomic note writes reject symlinks at every path component and verify confinement inside the conversation root; the reviewer materializes new note files before persisting the advanced `review_cursor` (rolling back written files on error) so a write failure never silently drops reviewed notes.
   - `ctl reset` records `reset_target_generation` so Phase 2 cleanup never rolls back an attempt created by a newer generation.
3. **Split guard semantics with 3-gram + conflict veto** ([src/guard.rs](../../src/guard.rs), [src/outbox.rs](../../src/outbox.rs)):
   - `AdvisorEmissionGuard` records entries only after confirmed delivery (`ConfirmedDelivered`), retains them across routine session rotations (including controlled `PROMPT_PROTOCOL_VERSION` upgrades), and invalidates entries on history rewind.
   - Paraphrase matching combines character 3-gram similarity with a hard-conflict veto (disjoint file/line anchors, ticket IDs, comparison operators, opposite lock/mode polarity). Undelivered matches perform atomic write-before-unlink replacement without downgrading a `blocker`.

## Consequences

- Async pauses no longer trigger false premature-completion warnings, and canceled/edited turns no longer lose queued cards.
- Guard admission remains deterministic and bounded while tolerating paraphrasing without collapsing distinct findings on the same file.
- Hooks and reviewers must preserve the `outbox/inflight/` transaction invariants and keep `ReviewCursor` ownership strictly inside the reviewer daemon (see [lifecycle.md](../lifecycle.md) and [reviewer.md](../reviewer.md)).
