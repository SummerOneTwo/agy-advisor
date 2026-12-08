# 0003. Bounded Stop wait decoupled from review timeout

- Status: Superseded by 0008
- Date: 2026-12-08

## Context

The most valuable moment to review is when the agent declares it is done. Antigravity offers no API to wake an idle agent later, so the only way to act on a final review is for the `Stop` hook to wait for it. Waiting has costs:

- every turn would feel slower, including pure question-and-answer turns where there is nothing to verify;
- if the hook overruns its configured timeout, the host kills it, possibly in the middle of a state write;
- backend reviews can legitimately take longer than a user is willing to wait.

## Decision

- Turns with no substantive tool calls, and plan-mode turns, get **zero wait**. By default they do not even run a background review (`review_pure_chat = false`).
- Other turns wait up to `stop_wait` (default 20 s; `stop_wait_on` selects which turns qualify). The effective budget is `min(stop_wait, Stop hook timeout − 5 s)`. `install` sets the hook timeout to `stop_wait + 15 s` (300 s for `strict`), and a workspace config cannot raise `stop_wait` above the global value.
- The wait is **decoupled** from the backend timeout (default 180 s). If time runs out, `Stop` allows the turn; when the review finishes later, its notes go to `cards/` and are shown at the start of the next human turn.
- If the final review has not finished, only blockers may trigger `continue`. Unconfirmed concerns and nits become cards.

## Consequences

- Chat turns cost nothing. Work turns cost at most `stop_wait`, and that budget is visible in `ctl logs` (`wait_timeout_allow`).
- Slow models may often miss the window, which turns final reviews into next-turn cards. The fixes are a faster model or effort, or a lower `stop_wait`.
- Changing `stop_wait` requires re-running `install` so the hook timeout follows.
