# 0010. Default live concern steering, turn-based card TTL, and low Codex effort

- Status: Accepted
- Date: 2026-12-23

## Context

With `stop_wait = "off"` ([ADR 0008](./0008-default-stop-wait-off.md)) and the previous defaults (`wip_concern = "defer"`, `immune_turns = 3`, `backends.codex.effort = "inherit"`):

- Mid-turn `concern` findings sat deferred until `Stop`, where zero-wait `Stop` only continued on `blocker`s. Most valid concerns therefore landed as next-turn cards—often after the user had already moved to a different task—and could linger indefinitely in `outbox/cards/`.
- Inheriting a user's interactive Codex reasoning effort (often `high` or `xhigh`) caused background review latencies to exceed the length of normal agent turns, making live mid-turn steering arrive too late.
- Production Codex invocations lacked `--strict-config` (unlike `doctor`), leaving a configuration parity gap between health checks and live runs.

## Decision

1. **Live mid-turn steering and zero-wait `Stop` closure** ([src/config.rs](../../src/config.rs), [src/outbox.rs](../../src/outbox.rs), [src/hook.rs](../../src/hook.rs)):
   - Change built-in defaults to `wip_concern = "steer"`, `immune_turns = 1`, `max_mid_turn_concerns = 2`, and `card_ttl_turns = 2`.
   - Under `stop_wait = "off"` with `wip_concern = "steer"`, ready `concern` notes already in `outbox/pending/` may trigger `Stop → continue` (when not immune and under `max_continuations`), using the same pure candidate selectors shared across `PreInvocation` and `Stop`.
   - Keep `nit` strictly lowest priority: never delivered mid-turn, never triggers or piggybacks on `Stop → continue`, only piggybacks at turn start behind higher-severity notes, and expires after 1 human turn.
   - Tag injected items with `origin="mid-turn|prior-turn|stop-continue"` ([src/delivery.rs](../../src/delivery.rs)).
2. **Human-turn card TTL**:
   - Expire undelivered cards by elapsed human turns (`nit > 1`, `concern > card_ttl_turns`), never by step count, so long single-turn refactors do not lose valid cards. `blocker` cards do not expire by turn TTL.
3. **Default Codex effort and `--strict-config` parity** ([src/config.rs](../../src/config.rs), [src/model.rs](../../src/model.rs), [src/backend/codex.rs](../../src/backend/codex.rs)):
   - Default `[backends.codex] effort` to `"low"` (via `Config::backend_default_effort`) when unset across all config layers, while preserving explicit `"inherit"` if configured by the user.
   - Always pass `--strict-config` to `codex exec` / `codex exec resume`, and resolve `doctor`'s model and effort through the same `model::resolve_for_backend` path used by live reviews.
   - Cap workspace `.agents/advisor.toml` `max_continuations` against the global config in `sanitize_workspace_overlay`.

## Consequences

- Actionable `concern` findings reach the primary agent while the relevant files are still active, with tighter latency from `"low"` default effort and bounded noise via `max_mid_turn_concerns` and `immune_turns = 1`.
- Existing users who already set `effort` or `wip_concern` in their global `advisor.toml` keep their explicit choices unchanged.
- Users who prefer silent mid-turn execution can restore the previous behavior with `wip_concern = "defer"` (see [configuration.md](../configuration.md) and [lifecycle.md](../lifecycle.md)).
