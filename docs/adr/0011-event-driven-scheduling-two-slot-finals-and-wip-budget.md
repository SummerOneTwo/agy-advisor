# 0011. Event-driven scheduling, two-slot final targets, cumulative WIP budget, and read-only Blocker surfacing

- Status: Accepted
- Date: 2026-12-29

## Context

Real-session telemetry under `stop_wait = "off"` + `wip_concern = "steer"` exposed five non-model bottlenecks:
1. Speculative `PostInvocation` reviews on bare `PLANNER_RESPONSE` yields raced with `Stop(fullyIdle=false)` async pauses or final handoffs, wasting backend calls.
2. A single `final_boundary` slot dropped a prior turn's pending final review as soon as the user sent a quick follow-up, and `Stop → continue` mutated generation before staging `inflight/` and `cards/`.
3. Fixed invocation intervals wasted mid-turn budget on long read-only exploration streaks while failing to react immediately to tool errors or subagent/task completions.
4. Repeated mid-turn `concern` deliveries across a long turn could still interrupt too often, and prompt updates lacked a dynamic per-update policy line or strong protection against `retract_ids` + downgrade collisions and task-handle conflation.
5. Desktop notifications are undesirable in host workflows, yet unresolved terminal-turn `Blocker` cards still need clear visibility without breaking zero-wait `Stop`.

## Decision

- **Structured `AwaitingHostStop` & four-tier `evaluate_schedule`** ([src/reviewer.rs](../../src/reviewer.rs), [src/hook.rs](../../src/hook.rs)): defer speculative automatic reviews on bare yields until authoritative `Stop`, and schedule via shared dual-mode tiers (`MandatoryFinal`, `PriorityImmediate`, `StandardSubstantive` with `R = min(2, floor(M/4))` edit-only reserve slots verified by page-local `PageFacts`, and `ReadOnlyObservation` at `3I`).
- **Two-slot `FinalTarget` window with `loop_seq` & unified lock handoff** ([src/state.rs](../../src/state.rs), [src/reviewer.rs](../../src/reviewer.rs), [src/ctl.rs](../../src/ctl.rs)): retain at most two chronological final targets (`[current-1, current]`), require exact `Pending FinalTarget` authorization for online `BatchBoundary::Final`, handle `ReopenedOrSuperseded` vs `AgeExpired` cleanly, and route every exclusive `reviewer.lock` release (daemon, `ctl ask`, `ctl reset`, abandoned `ctl gc`) through `release_reviewer_lock_and_handoff`.
- **State-First `Stop → continue` & segmented out-of-order rewinds** ([src/hook.rs](../../src/hook.rs), [src/transcript.rs](../../src/transcript.rs), [src/outbox.rs](../../src/outbox.rs)): strictly enumerate pending files and persist `Staging` (with `held_card_ids`) before bumping `generation`; emit maximal contiguous dead ranges preserving interleaved surviving out-of-order rows; decouple large-rewind session invalidation (`session_epoch`) from `ConfirmedDelivered` guard retention.
- **Prompt Protocol v3, cumulative `max_wip_concerns_per_turn = 2`, and hardened Guard** ([src/prompts/system.md](../../src/prompts/system.md), [src/prompt.rs](../../src/prompt.rs), [src/guard.rs](../../src/guard.rs)): add one user-facing numeric knob (`max_wip_concerns_per_turn = 2`), suppress standalone `Nit` injections, defend undelivered targets with `protected_ids` before downgrade/budget filtering, and veto raw path/line, task-handle, comparison-signature, and typed-code conflicts.
- **Remove `notify_desktop`; add `SettledWake`, `stop_wait_on = "file_edits"`, and read-only Blocker CLI** ([src/config.rs](../../src/config.rs), [src/ctl.rs](../../src/ctl.rs), [src/model.rs](../../src/model.rs)): remove all product-side `notify_desktop` config while keeping legacy TOML tolerance and Codex `notify = []`; rescue cards on same-turn post-settlement wake-ups (`SettledWake`); allow opt-in `stop_wait_on = "file_edits"` (narrowing-only in workspace overlays); and surface live `Blocker`s first in zero-write, zero-subprocess `ctl list` / `ctl status`.

## Consequences

- Fewer wasted speculative reviews, bounded mid-turn interruptions, preserved `T_{n-1}` final coverage, and zero desktop popups while keeping default `stop_wait = "off"`.
- Truly terminal turns with zero subsequent host hook events remain an explicit zero-wait boundary, covered by mid-turn/async-pause left-shift, read-only `ctl list` / `ctl status` Blocker surfacing, and opt-in `stop_wait` + `stop_wait_on = "file_edits"`.
- Watch `hook.jsonl` / `advisor.jsonl` for `discarded_reopened_final`, `mandatory_final`, `wip_concern_budget_exhausted`, and `head_of_line_deferred` to tune empirical thresholds if needed.
