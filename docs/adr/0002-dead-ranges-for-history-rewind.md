# 0002. Dead byte ranges for history rewind

- Status: Accepted
- Date: 2026-12-08

## Context

When the user cancels, edits and resends, or rewinds to a checkpoint, Antigravity keeps the abandoned rows in the transcript and appends the new branch after them, reusing step indices. The reviewer can lag behind the hooks. For example, steps 780–789 may still be unreviewed when the user rewinds and abandons steps 790–803.

Two simpler approaches were rejected:

- **Fast-forward the review cursor to the new branch.** This would silently skip the still-unreviewed steps of the surviving prefix (780–789 above).
- **Bump `generation` on every rewind.** This would kill the in-flight backend process and its warm session for an ordinary edit-and-resend, which is expensive and frequent.

## Decision

- On rewind, the hook records the abandoned bytes `[dead_start, rewind_offset)` as a *dead range* (nested ranges merge). It also pops the human-turn counters of the abandoned branch and invalidates pending notes from it. The review cursor does not move.
- Batch reads skip dead ranges, so the surviving prefix is still reviewed exactly once.
- A `branch_epoch` counter marks the rewind. When an in-flight review returns and its batch overlaps a new dead range, its notes are dropped, the warm session is kept, and the cursor advances only to the dead range.
- `generation` stays reserved for `Stop → continue` and `ctl off`.
- The reviewer is told about small rewinds through a host note. Rewinds that go back 6 or more already-reviewed steps rotate the session instead.

## Consequences

- No missed steps and no killed sessions on ordinary rewinds.
- State becomes more complex: `dead_ranges`, `step_offsets` (bounded) and `user_turn_steps` must stay consistent. This is covered by unit tests in the transcript and state modules.
- If a rewind goes back past the point where the advisor first attached, the cursor jumps to the new branch and a context digest is sent.
