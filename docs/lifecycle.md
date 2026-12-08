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

`sync_transcript` runs under `state.lock` at the start of each hook. It reads new complete rows and updates turn counters, plan mode (`enter_plan_mode` / `exit_plan_mode`), substantive-tool and mutation flags, rewind / dead ranges ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)), and the step→offset index.

## PreInvocation

Lock timeout 300 ms. No network calls (target p99 < 25 ms).

- A **fresh execution loop** is `invocationNum == 0` and not the resume after a `Stop → continue`. If the new `USER_INPUT` row is not flushed yet, a change in the hash of `lastUserInput` still counts as a new human turn. The hash is remembered so the row is not counted again when it does appear.
- **Cards are flushed only when a fresh loop starts a new human turn.** This keeps cards from appearing in the first step after a continue, in a step woken by a background task, or in the middle of a turn after a queued message.
- What gets delivered:

| Situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Fresh loop of a new human turn | all `cards/` | all `cards/` | all `cards/` + pending blockers |
| Mid-turn, continuation, background wake (not plan mode) | stays pending | stays pending, unless `wip_concern = "steer"` and not immune | injected immediately (immune-exempt) |
| Plan mode | stays pending | stays pending | stays pending |

- Non-blocker notes are capped at `max_notes_per_update`; the rest stay cards. Delivering a `concern` or `blocker` starts an **immunity window** of `immune_turns` invocations, during which further concerns do not interrupt.
- Delivery is two-phase: record receipts and persist `state.json` first, then move the files to `outbox/delivered/` ([Invariant 5](./architecture.md#system-invariants)).
- Output is `injectSteps` with the model-facing text wrapped as untrusted advice ([security.md](./security.md#inbound-advice-handling)): a `systemMessage` (collapsible System Message row in the UI, no `metadata`) when `show_ui = true`, or an `ephemeralMessage` (hidden from the UI) when `show_ui = false` ([ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md)).

## PostInvocation

Lock timeout 200 ms. Spawns the reviewer only when all of these hold:

- advisor enabled, `review_mode = "turn"`, health allows a run;
- the transcript has unreviewed bytes;
- at least `review_interval` invocations since the last trigger (`cadence_throttled` otherwise);
- fewer than `max_reviews_per_turn` reviews this turn (`max_reviews_per_turn_reached` otherwise).

Before spawning, the hook checks whether a reviewer is already running, using a non-blocking shared-lock probe on `reviewer.lock` taken outside `state.lock` (`reviewer_already_running`). It then spawns a detached `agy-advisor review` ([reviewer.md](./reviewer.md)).

## Stop

Lock timeout 400 ms. Only acts when the agent is `fullyIdle` (`not_fully_idle` otherwise).

1. Record the final boundary (generation + transcript size).
2. If `terminationReason != "NO_TOOL_CALL"` (for example the user canceled), mark the turn settled, move all pending notes to cards, and allow. A user cancel also suppresses auto-resume for the rest of the turn.
3. Decide whether to wait for a final review:
   - by default (`stop_wait = "off"`), `Stop` does zero wait so it never blocks sending the next message, while still spawning the detached background final review ([ADR 0008](./adr/0008-default-stop-wait-off.md));
   - pure-chat turns (no substantive tools) and plan-mode turns always get zero wait;
   - when `stop_wait` is `"<n>s"` or `"strict"`, `stop_wait_on` selects which turns qualify: `tools` (any substantive tool), `mutations` (writes or commands), or `all`;
   - `review_pure_chat` controls whether a background review still runs for pure chat.
4. Ensure a reviewer is running for the final batch, then poll the state every 80 ms until the final review is done, health stops allowing runs, or the deadline passes. The deadline is `min(stop_wait, Stop hook timeout − 5 s)`, which keeps the hook from being hard-killed while it writes state ([ADR 0003](./adr/0003-bounded-stop-wait.md)).
5. Partition the pending notes:
   - if the final review is **done**: blockers, plus notes at or above `continue_severity` when not immune, may trigger a continue;
   - if it is **not done**: only blockers may trigger a continue. Unconfirmed concerns and nits become cards (`wait_timeout_allow`).
6. **Continue** only when: there is a trigger, not in plan mode, auto-resume not suppressed, and `continuations_this_turn < max_continuations`. A continue bumps `generation` (which preempts in-flight reviews) and returns `{"decision":"continue","reason":…}`, which Antigravity injects directly as a system message.
7. Otherwise mark the turn settled, move pending notes to cards, and allow. A review that finishes after the turn settled writes its notes straight to `cards/`.

| `Stop` situation | `nit` | `concern` | `blocker` |
|---|---|---|---|
| Final review done | continue if `continue_severity = nit`, not immune, within budget; else card | continue if `continue_severity ≤ concern`, not immune, under continuation cap; else card | continue under cap (immune-exempt); else card |
| Final review not done | card | card | continue under cap; else card |
| Not `NO_TOOL_CALL`, or plan mode | card | card | card (never auto-continue) |

## Outbox

Per conversation under `outbox/`:

- `pending/` — notes from the reviewer that have not been shown yet, tagged with generation and source step. Notes from an older generation, or from a rewound branch, are invalidated.
- `cards/` — notes held for the next human turn (over budget, deferred, or late). Because they have not been shown to the agent yet, `cards/` participate in `retract_ids`, reviewer pending-note context, and history-rewind invalidation alongside `pending/`. The directory is pruned by severity.
- `delivered/` — notes already shown, kept for audit and `ctl status`.

Every move goes atomic file write → persist state → rename. A failed state write leaves the files where they were. Receipts (`delivered`, `carded`, `retracted`, `suppressed_*`) go back to the reviewer in the next update, so it knows what the agent actually saw.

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
