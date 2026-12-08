# 0008. Default `stop_wait` to `"off"`

- Status: Accepted
- Date: 2026-12-08

## Context

Antigravity runs `Stop` hooks synchronously and blocks the user from sending the next message while a `Stop` hook is waiting. Once the primary agent's final response is already visible on screen, waiting 20–60 s in `Stop` locks the input box right when the user is ready to follow up.

Meanwhile, two other properties hold:

- With `stop_wait = "off"`, `Stop` still spawns the detached background reviewer (`agy-advisor review`) for the completed turn (bounded only by the backend timeout) and still triggers an immediate `continue` if an already-detected blocker is sitting in `outbox/pending/`.
- Now that `PreInvocation` injection works reliably without triggering a host panic ([ADR 0007](./0007-avoid-host-system-message-metadata-panic.md)), notes completed after `Stop` settles land in `outbox/cards/` and are delivered cleanly at the start of the next human turn.

## Decision

- Change the built-in default `stop_wait` in [src/config.rs](../../src/config.rs) (and [examples/advisor.toml](../../examples/advisor.toml)) to `"off"` (`StopWait::Off`, `Stop` hook timeout `15 s` on `install`).
- Keep the bounded synchronous wait mechanism from [ADR 0003](./0003-bounded-stop-wait.md) intact as an opt-in setting (`stop_wait = "<n>s"` or `"strict"` followed by `agy-advisor install`) for users who prefer in-turn final-review gating over zero send latency.

## Consequences

- Turns unlock immediately (`< 10 ms`) once the primary agent finishes replying; users are never blocked from sending follow-up messages by slow read-only verification runs.
- Final reviews that finish asynchronously after `Stop` settles are delivered on the next human turn via `PreInvocation` rather than automatically resuming the previous turn, unless the user opts into a non-zero `stop_wait`.
- Mid-turn blockers and blockers already queued before `Stop` still interrupt immediately.
