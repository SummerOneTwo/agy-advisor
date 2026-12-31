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
  K->>K: check ready notes for immediate continuation
  opt Eligible for final review and no immediate continuation
    K->>R: schedule final review
    opt Synchronous wait enabled for this turn
      K->>K: wait up to the capped review budget
    end
  end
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
8. **Logging**: after `state.lock` is released, append one structured event to `hook.jsonl` with `action`, `reason`, `elapsed_ms` and details. Errors raised before the conversation is known, panics, and out-of-lock reviewer diagnostics go to `global-error.jsonl`.

`sync_transcript` runs under `state.lock` at the start of each hook. It reads new complete rows and updates turn counters, plan mode (`enter_plan_mode` / `exit_plan_mode`), substantive-tool / mutation / explicit-edit watermarks, structured `ReviewSignals`, `AwaitingHostStop`, ordered `PLANNER_RESPONSE` evidence for inflight reconciliation, segmented maximal contiguous dead ranges for out-of-order history rewinds ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)), and the step→offset/meta index. On rewind it resets `turn_settled = false`, restores physical `review_cursor.current_turn_seq` and the last surviving control-turn anchor, rebuilds unread `ReviewSignals` and surviving turn watermarks, rebinds surviving `FinalTarget` slots, restores invalidated WIP concern charges, and on large rewinds (`≥ 6` reviewed steps) bumps `session_epoch` while invalidating only `source_step ≥ rewind_to_step` `ConfirmedDelivered` guard entries. Rewind commit ordering in [src/hook.rs](../src/hook.rs) reconciles any active `DeliveryAttempt` (`invalidated_by_rewind`), records invalidated pending filenames in `state.pending_rewind_invalidated_files` and retains `needs_guard_reset` (if `guard.save` fails), persists the rewound `State` atomically **before** unlinking invalidated pending files, and drains any leftover `pending_rewind_invalidated_files` on subsequent hook or reviewer entries so an interruption mid-rewind recovers cleanly.

## PreInvocation

Lock timeout 300 ms. No network calls (target p99 < 25 ms).

- Before selecting new notes, `reconcile_active_attempt` reconciles any active `DeliveryAttempt` in `outbox/inflight/` using ordered transcript evidence ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)). Committed non-`Final` concerns from `MidTurn` or `StopContinue` charge `state.wip_concern_charges` for the current turn, and immunity latches strictly within `(generation, branch_epoch, human_turn_seq)`.
- Lifecycle edges (`FlushKind::HumanStart` on a new human turn, `FlushKind::SettledWake` when a background task or timer wakes an already-settled turn on the same human turn) are consumed once even if an `active_attempt` temporarily defers injection, preserving `pending_flush` until the attempt settles.
- **`HumanStart`** flushes live `cards/` + pending `blocker`s; standalone `nit` cards are suppressed (`nit` only piggybacks behind a `concern` or `blocker` in both enabled and disabled paths).
- **`SettledWake`** (tracked under `AttemptOrigin::MidTurn`) rescues all live `blocker`s plus real same-turn (`!unknown_origin_turn && created_turn == Some(human_turn_seq)`) `concern` cards (subject to `wip_concern`, immunity, and per-item `remaining_wip_concerns` countdown for non-`Final` concerns), and retires the prior `loop_seq` `FinalSlot` as `ReopenedOrSuperseded` ([ADR 0011](./adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md)).
- What gets delivered (via unified selectors in [src/outbox.rs](../src/outbox.rs)):

| Situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Fresh loop of a new human turn (`HumanStart`) | `cards/` (piggybacks behind higher-severity notes only; never standalone; expires after 1 turn) | `cards/` (up to `max_notes_per_update`; expires by provenance TTL) | all `cards/` + pending blockers |
| Post-settlement same-turn wake (`SettledWake`) | never injected | same-turn real-origin `Final` (single-update cap) + non-`Final` (obeys `wip_concern`, immunity, and `remaining_wip_concerns`) | all live `cards/` + pending blockers |
| Mid-turn / continuation (not plan mode) | stays pending | same-turn `pending/` up to `max_mid_turn_concerns` and remaining `max_wip_concerns_per_turn` when `wip_concern = "steer"` and not immune | injected immediately (immune-exempt) |
| Plan mode | stays pending | stays pending | stays pending |

- Delivery uses a recoverable `DeliveryAttempt` transaction (`Staging → AwaitingEvidence → Committing / RollingBack`), and renders each note with exact `origin` precedence (`stop-continue`, then real `created_turn` vs `human_turn_seq`, then `is_card`), optional `turns_ago`, and severity-specific prior-turn `guidance` ([src/delivery.rs](../src/delivery.rs), [ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md)).

## PostInvocation

Lock timeout 200 ms. Uses the shared four-tier `evaluate_schedule(state, cfg, inv_watermark, None)` hint ([reviewer.md](./reviewer.md#batch-selection-and-scheduling)):

- When a bare `PLANNER_RESPONSE` (`tool_calls = []`) sets `AwaitingHostStop` on the current turn and no earlier `T_{n-1}` `Pending FinalTarget` is waiting, `PostInvocation` returns `{}` immediately (`awaiting_host_stop`) without spawning a speculative final review.
- Otherwise, if the scheduler indicates runnable work (`MandatoryFinal`, `PriorityImmediate`, `StandardSubstantive`, or `ReadOnlyObservation`), `PostInvocation` probes `reviewer.lock` outside `state.lock` via `kick_reviewer_if_eligible` and spawns a detached `agy-advisor review`.

## Stop

Lock timeout 400 ms. Always verifies physical transcript coverage before clearing matching `AwaitingHostStop` (across **all** normal `Stop` paths) or recording `HostAsyncKind::NotFullyIdle` (no fallback write on failed sync).

- **Async pause (`fullyIdle == false` on normal/empty termination)**: clears matching `AwaitingHostStop`, records scoped `NotFullyIdle`, and immediately calls `kick_reviewer_if_eligible` if `evaluate_schedule` indicates runnable work (bypassing `min_batch_steps` under `PriorityImmediate`).
- **Duplicate original `Stop`**: never self-confirms an in-flight `AttemptOrigin::StopContinue` without post-anchor `DONE` `PLANNER_RESPONSE` evidence, and never registers a competing `FinalTarget`.
- **Three-way decoupled normal `Stop` (`NO_TOOL_CALL`)**:
  1. Check immediate zero-wait ready continuation first (blockers, verified final concerns, or ready same-turn concerns under `stop_wait = "off"` + `wip_concern = "steer"`, honoring per-item `remaining_wip_concerns`). A continue executes the **State-First 5-step atomic transaction** (`Staging` with `held_card_ids` → strict checked move to `inflight/` & `cards/` → atomic `persist_state` bumping `attempt.generation` and `state.generation` + rebinding surviving `T_{n-1}` `FinalTarget` → atomic `generation` barrier file; any failure through Step 4 reloads disk state, recovers items to `cards/`, and settles).
  2. When reviewer health and transcript coverage permit, register a final target for substantive tool use, enabled pure-chat review or active waiting on all turns. Plan mode requires pure-chat review to be enabled for background review. Repeated calls reuse the same target in the two-slot window.
  3. **Zero-wait settlement** persists the settled turn, any final target and the pending-to-card transition under one lock. Only eligible or previously pending work wakes the reviewer after lock release. The `Stop` event records the wait time and scheduling decision in `waited_ms` and `kick_bg`.
  4. **Positive wait** (`synchronous_wait_eligible`, when `stop_wait` is `"<n>s"` or `"strict"` and `stop_wait_on` matches): persists `Pending FinalTarget` while keeping `turn_settled = false` and `pending/` candidates intact, kicks the reviewer, polls bounded by `min(stop_wait, Stop hook timeout − 5 s)`, exits immediately as `{}` without mutating newer turns if execution identity changes mid-wait, and on completion/timeout re-verifies exact target identity (`FinalStatus::Verified` for final-concern privilege; `Unverified` falls back to blocker-only) before continuing or settling ([ADR 0011](./adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md)).

| `Stop` situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Verified final review | card | outside immunity and within budget, can trigger continuation if `continue_severity` allows or accompany a blocker | continue under cap, exempt from immunity |
| Waiting disabled with live concern steering | card | ready same-turn concerns can trigger continuation under the same checks, including remaining WIP budget | continue under cap, exempt from immunity |
| Final review not done (`wait_timeout_allow` or `wip_concern = "defer"`) | card | card | continue under cap; else card |
| Not `NO_TOOL_CALL`, or plan mode | card | card | card (never auto-continue) |

## Outbox

Per conversation under `outbox/`:

- `pending/` — notes from the reviewer that have not been shown yet, tagged with generation, source step, and `created_turn`. Notes from an older generation, or from a rewound branch, are invalidated.
- `inflight/` — notes staged by an active `DeliveryAttempt`. A matching post-anchor `DONE` planner response confirms delivery. A matching `Stop(NO_TOOL_CALL)` can also confirm `PreInvocation` notes. A repeated `Stop` cannot confirm its own continuation. Notes stay locked against retraction, replacement and duplication until commit or rollback. [Reconciliation logic](../src/hook.rs)
- `cards/` — deferred, over-budget or late notes available at a same-turn wake-up or a later human turn. They participate in retraction, semantic replacement, reviewer context, rewind invalidation and [expiry by severity and provenance](./configuration.md#top-level). Capacity pruning removes lower-severity cards first.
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
