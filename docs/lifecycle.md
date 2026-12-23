# Turn lifecycle and note delivery

This page follows one agent turn through the three hooks and explains when the reviewer's notes reach the agent or the user. Implementation: [src/hook.rs](../src/hook.rs) (hooks), [src/transcript.rs](../src/transcript.rs) (incremental scan), [src/outbox.rs](../src/outbox.rs) and [src/delivery.rs](../src/delivery.rs) (outbox and rendering), [src/state.rs](../src/state.rs) (state and locks).

```mermaid
sequenceDiagram
  participant H as Antigravity
  participant K as agy-advisor hook
  participant R as reviewer daemon
  participant B as backend (codex)
  H->>K: PreInvocation
  K-->>H: deliver pending blockers or cards (injectSteps) or {}
  H->>K: PostInvocation
  K->>R: spawn if unreviewed steps and cadence allow
  R->>B: review batch (read-only, may run checks)
  B-->>R: JSON notes
  R->>R: guard, quarantine, enqueue to outbox/pending
  H->>K: Stop (agent idle)
  K->>R: ensure final review is running
  K->>K: wait up to stop_wait for final review
  K-->>H: {"decision":"continue"} with notes, or {} (rest become cards)
```

## Common preamble (all hooks)

1. Install the silent panic hook. If `AGY_ADVISOR_CHILD` is set, print `{}` and exit.
2. Parse stdin and resolve the workspace root ([host-integration.md](./host-integration.md#hook-io-contract)).
3. If the last user input is an `/advisor …` command, print `{}` immediately.
4. Load the layered config ([configuration.md](./configuration.md)).
5. **First attach / `ctl on`**: seed the cursor at the end of the transcript, recover branch, plan-mode and control-turn state from a bounded tail scan, and schedule a context digest for the first review.
6. **Subagent filter**: subagent conversations are skipped unless `subagents = true`.
7. **Disabled**: when off, `PostInvocation` and `Stop` print `{}`. `PreInvocation` still flushes leftover cards once, at the start of a new human turn.
8. **Logging**: after `state.lock` is released, append one structured event to `hook.jsonl` with `action`, `reason`, `elapsed_ms` and details. Errors raised before the conversation is known go to `global-error.jsonl`.

`sync_transcript` runs under `state.lock` at the start of each hook. It reads new complete rows and updates turn counters, plan mode (`enter_plan_mode` / `exit_plan_mode`), substantive-tool and mutation flags, ordered `PLANNER_RESPONSE` evidence for inflight reconciliation, rewind / dead ranges ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)), and the step→offset index. It also invalidates `ConfirmedDelivered` guard entries from rewound branches.

## PreInvocation

Lock timeout 300 ms. No network calls (target p99 < 25 ms).

- Before selecting new notes, `reconcile_active_attempt` reconciles any active `DeliveryAttempt` in `outbox/inflight/` using ordered transcript evidence ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)). Expired cards are pruned by elapsed human turns (`nit > 1` turn, `concern > card_ttl_turns`, `blocker` never expires by turn TTL).
- A **fresh execution loop** is `invocationNum == 0` and not the resume after a `Stop → continue`. If the new `USER_INPUT` row is not flushed yet, a change in the hash of `lastUserInput` still counts as a new human turn. The hash is remembered so the row is not counted again when it does appear.
- **Cards are flushed only when a fresh loop starts a new human turn.** This keeps cards from appearing in the first step after a continue, in a step woken by a background task, or in the middle of a turn after a queued message.
- What gets delivered (via unified selectors in [src/outbox.rs](../src/outbox.rs)):

| Situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Fresh loop of a new human turn | `cards/` (piggybacks behind higher-severity notes, within `max_notes_per_update`; expires after 1 turn) | `cards/` (up to `max_notes_per_update`; expires after `card_ttl_turns`) | all `cards/` + pending blockers |
| Mid-turn, continuation, background wake (not plan mode) | stays pending | injected up to `max_mid_turn_concerns` when `wip_concern = "steer"` (default) and not immune; stays pending when `"defer"` | injected immediately (immune-exempt) |
| Plan mode | stays pending | stays pending | stays pending |

- Non-blocker notes are capped at `max_notes_per_update` at turn start and `max_mid_turn_concerns` mid-turn; overflow remains queued. Delivering a `concern` or `blocker` latches an **immunity window** of `immune_turns` invocations (only when the attempt commits), during which further concerns do not interrupt.
- Delivery uses a recoverable `DeliveryAttempt` transaction (`Staging → AwaitingEvidence → Committing / RollingBack`): `state.json` is persisted before moving notes to `outbox/inflight/`, and notes move to `outbox/delivered/` (and enter `ConfirmedDelivered` guard history) only after either a `DONE` `PLANNER_RESPONSE` matching the attempt's `(branch_epoch, human_turn_seq)` confirms execution or `Stop(NO_TOOL_CALL)` independently confirms the matching execution without post-anchor cancellation; cancel, edit-resend, or crash rolls them back without loss ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)).
- Output is `injectSteps` with each note tagged `origin="mid-turn|prior-turn|stop-continue"` and wrapped as untrusted advice ([security.md](./security.md#inbound-advice-handling)): a `systemMessage` (collapsible System Message row in the UI, no `metadata`) when `show_ui = true`, or an `ephemeralMessage` (hidden from the UI) when `show_ui = false` ([ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md)).

## PostInvocation

Lock timeout 200 ms. Spawns the reviewer only when all of these hold:

- advisor enabled, `review_mode = "turn"`, health allows a run;
- the transcript has unreviewed bytes;
- at least `review_interval` invocations since the last trigger (`cadence_throttled` otherwise);
- fewer than `max_reviews_per_turn` reviews this turn (`max_reviews_per_turn_reached` otherwise).

Before spawning, the hook checks whether a reviewer is already running, using a non-blocking shared-lock probe on `reviewer.lock` taken outside `state.lock` (`reviewer_already_running`). It then spawns a detached `agy-advisor review` ([reviewer.md](./reviewer.md)).

## Stop

Lock timeout 400 ms. Always reconciles any active `DeliveryAttempt` first. When `terminationReason == "NO_TOOL_CALL"` and `fullyIdle == false`, `Stop` records a monotonic `HostAsyncKind::NotFullyIdle` signal (so in-flight optimistic final reviews discard cleanly) and allows (`not_fully_idle`). When `fullyIdle == true`, it records `HostAsyncKind::IdleConfirmed` and continues:

1. Record the final boundary (generation + transcript size).
2. If `terminationReason != "NO_TOOL_CALL"` (for example the user canceled), mark the turn settled, move all pending notes to cards, and allow. A user cancel also suppresses auto-resume for the rest of the turn.
3. Decide whether to wait for a final review:
   - by default (`stop_wait = "off"`), `Stop` does zero wait so it never blocks sending the next message, while still spawning the detached background final review ([ADR 0008](./adr/0008-default-stop-wait-off.md));
   - pure-chat turns (no substantive tools) and plan-mode turns always get zero wait;
   - when `stop_wait` is `"<n>s"` or `"strict"`, `stop_wait_on` selects which turns qualify: `tools` (any substantive tool), `mutations` (writes or commands), or `all`;
   - `review_pure_chat` controls whether a background review still runs for pure chat.
4. Ensure a reviewer is running for the final batch, then poll the state every 80 ms until the final review is done, health stops allowing runs, or the deadline passes. The deadline is `min(stop_wait, Stop hook timeout − 5 s)`, which keeps the hook from being hard-killed while it writes state ([ADR 0003](./adr/0003-bounded-stop-wait.md)). Phase 2 re-validates `generation`, `branch_epoch`, and `human_turn_seq` under `state.lock`.
5. Partition the pending notes using `select_stop_continue_candidates` (`nit` is strictly excluded from triggering or piggybacking `Stop → continue`):
   - if the final review is **done**: blockers, plus concerns when `continue_severity ≤ concern` and not immune, may trigger a continue;
   - if it is **not done**: blockers always qualify; ready concerns already in `pending/` also qualify specifically when `stop_wait = "off"`, `wip_concern = "steer"`, not immune, and the turn is normal zero-wait (`stop_wait_off`) ([ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). On a wait timeout (`wait_timeout_allow`), only blockers may resume and unconfirmed concerns become cards.
6. **Continue** only when: there is a trigger within budget, not in plan mode, auto-resume not suppressed, and `continuations_this_turn < max_continuations`. A continue stages a `StopContinue` `DeliveryAttempt` in `outbox/inflight/`, bumps `generation` (preempting in-flight reviews), and returns `{"decision":"continue","reason":…}`, which Antigravity injects directly as a system message.
7. Otherwise mark the turn settled, move pending notes to cards, and allow. A review that finishes after the turn settled writes its notes straight to `cards/`.

| `Stop` situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Final review done | card (never triggers or piggybacks `continue`) | continue if `continue_severity ≤ concern`, not immune, under continuation cap; else card | continue under cap (immune-exempt); else card |
| Zero-wait (`stop_wait = "off"`) with `wip_concern = "steer"` | card | ready pending concern continues if not immune and under cap; else card | continue under cap; else card |
| Final review not done (`wait_timeout_allow` or `wip_concern = "defer"`) | card | card | continue under cap; else card |
| Not `NO_TOOL_CALL`, or plan mode | card | card | card (never auto-continue) |

## Outbox

Per conversation under `outbox/`:

- `pending/` — notes from the reviewer that have not been shown yet, tagged with generation, source step, and `created_turn`. Notes from an older generation, or from a rewound branch, are invalidated.
- `inflight/` — notes currently staged by an active `DeliveryAttempt` awaiting ordered `DONE` `PLANNER_RESPONSE` confirmation. Locked against reviewer retraction, replacement, and guard duplication until committed or rolled back ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)).
- `cards/` — notes held for the next human turn (over budget, deferred, or late). Participate in `retract_ids`, semantic replacement, reviewer `[undelivered deferred notes]` context, history-rewind invalidation, and human-turn TTL expiry (`nit > 1`, `concern > card_ttl_turns`; `blocker` exempt). Pruned by severity when over capacity.
- `delivered/` — notes confirmed delivered, kept for audit and `ctl status`.

Every transition persists `state.json` before moving files, and records receipts (`delivered`, `delivered_continue`, `carded`, `retracted`, `expired_ttl`, `pruned_capacity`, `suppressed_*`) for the reviewer's next update.

## Reading `hook.jsonl`

Each line has `hook`, `inv`, `action`, `reason`, `elapsed_ms` and `detail`. Common pairs:

| action / reason | Meaning |
|---|---|
| `init` / `seed_tail` | First attach: cursor seeded at the end of the transcript. |
| `no_delivery` / `outbox_empty` | Nothing to deliver. |
| `deliver` / `delivered` | Notes or cards injected. |
| `no_spawn` / `cadence_throttled` | `review_interval` not reached. |
| `no_spawn` / `max_reviews_per_turn_reached` | Per-turn review cap hit; the backlog goes to the final review. |
| `no_spawn` / `reviewer_already_running` | A daemon is already working. |
| `spawn` / `spawned_reviewer` | Reviewer started (`child_pid`). |
| `allow` / `final_review_clean` | Final review finished without triggering notes. |
| `allow` / `wait_timeout_allow` | `stop_wait` ran out before the final review finished. |
| `allow` / `stop_wait_off` | `stop_wait = "off"`: returned immediately while the background final review finishes asynchronously. |
| `allow` / `pure_chat_zero_wait`, `plan_mode_zero_wait` | Zero-wait turns. |
| `continue` / `continued_on_notes` | Stop resumed the agent with notes. |
| `skip` / `skip_subagent`, `skip_control_turn`, `skip_disabled` | Hook short-circuited. |

See [operations.md](./operations.md#logs) for the merged timeline (`ctl logs`).
