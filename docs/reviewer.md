# Reviewer engine

The reviewer is a detached background process, `agy-advisor review --conv-id <id>`, with at most one instance per conversation. It reads new transcript steps in batches, sends each batch to the configured backend, and turns the backend's JSON reply into outbox notes. Implementation: [src/reviewer.rs](../src/reviewer.rs), with rendering in [src/render.rs](../src/render.rs) and prompts in [src/prompt.rs](../src/prompt.rs) / [src/prompts/](../src/prompts/).

## Process model

- **Single instance**: on startup the reviewer takes an exclusive `reviewer.lock` (3 attempts, 2 ms apart, to avoid racing a hook's shared-lock probe). If it cannot get the lock, it exits immediately because another reviewer owns the conversation.
- **Lock order** is always `reviewer.lock → state.lock` (state lock timeout 500 ms). The reviewer never spawns processes or does heavy I/O while holding `state.lock`.
- **Startup housekeeping**: record its PID, reap backend processes left over by a crashed predecessor, and end any backend session marked for cleanup.
- **Idle exit**: when there is nothing to review it polls every 200 ms and exits after 8 idle ticks (about 1.6 s).
- **No lost wake-ups**: after releasing `reviewer.lock`, the reviewer re-checks state. If new work or a pending final review appeared in the meantime, it loops back and tries to take the lock again (`double_check_reenter`). If a hook already spawned a fresh reviewer, the lock attempt fails and this process exits.
- **Failure backoff**: a failed backend call sleeps 1 s, then 3 s, so network blips are not counted three times in a row within milliseconds.
- Panics are caught and written to both `reviewer.jsonl` and `global-error.jsonl`.

## Batch selection

Each loop reads from `review_cursor` to the last complete line, skipping dead ranges ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)).

| Condition | Result |
|---|---|
| No meaningful steps and no final review needed | Advance the cursor over control/meta steps; idle tick. |
| Final review needed (a `Stop` boundary for the current generation is not reviewed yet) | Always review, regardless of step count or per-turn cap. |
| Batch reaches the final boundary, or ends with the agent's yield response | `is_final = true` (`final_batch`). |
| Otherwise (`wip_batch`) | Stop if `review_mode = "agent-end"`, fewer than `min_batch_steps` meaningful steps (`min_batch_steps_not_met`), or `reviews_this_turn >= max_reviews_per_turn`. |

Large batches are capped mid-stream (`capped_mid_stream`). The remainder is picked up by the next loop.

## What the backend sees

### Rendering

[src/render.rs](../src/render.rs) turns transcript rows into a compact text log:

- `/advisor` control turns are skipped entirely. Meta tools (`update_focus`, `update_steps`) are folded and do not count as meaningful steps.
- `USER_INPUT`: the user request and `@[...]` paths, with host metadata blocks removed.
- `PLANNER_RESPONSE`: thinking (bounded, only when `include_reasoning = true`), text, and tool calls. Arguments are double-decoded; locator keys (`Path`, `CommandLine`, `toolSummary`, …) come first and other values are truncated.
- `edit_file` / `write_file`: if the compact row was truncated, the hunks are taken from the matching line of `transcript_full.jsonl` (bounded per file). Sensitive paths are replaced by `[redacted: sensitive path]`.
- Tool results are labeled `← <tool> [status]` using step-index pairing. Backgrounded results are marked as arriving later. Long outputs keep their head and tail.
- `SYSTEM_MESSAGE` from background tasks and subagents is rendered like a tool result. The advisor's own `<advisor-feedback>` injections are dropped.
- `CHECKPOINT` is rendered with a reminder to check that earlier constraints survived compaction.

All outbound text passes through `safety::scrub()` ([security.md](./security.md#outbound-secret-scrubbing)).

### Prompt composition

- **System prompt** — [src/prompts/system.md](../src/prompts/system.md), rendered by `render_system_prompt`. It is sent only as part of the **first message of a backend session**. It includes the project context (AGENTS.md / GEMINI.md / `.agents/rules`) and `WATCHDOG.md` focus items, both scrubbed.
- **Update message** — `render_update_prompt` builds a `### Session update` block containing:
  - turn and step range;
  - `[delivery receipts: …]` for earlier notes (delivered / carded / retracted / suppressed);
  - `[Host note: …]` for reconcile messages and rewinds;
  - an optional context digest (on first attach, after rotation, and in ephemeral sessions) and an optional `ctl ask` focus;
  - the rendered steps;
  - `[pending deferred notes …]` with ids the reviewer may retract;
  - on final batches only, a bounded `git status --porcelain`;
  - a one-line **reply-contract reminder**, then the boundary marker: `[in progress — more steps follow]` or `[final boundary — agent yielded]`.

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
| `Succeeded` and valid | Apply `retract_ids` → output-only quarantine check → emission guard (dedupe, budget) → write to `pending/` (or `cards/` if the turn already settled) → advance the cursor → mark the final boundary reviewed if `is_final` → check rotation. |

Every run appends one audit line to `advisor.jsonl`: model, effort, step range, tool calls, tokens, raw notes, and what happened to each note.

## Sessions and rotation

- Persistent sessions resume the same backend thread across batches, so the reviewer remembers its earlier advice.
- A session is rotated (old one ended, new one primed with the system prompt and a digest) when:
  - estimated per-call input exceeds `min(rotate_input_tokens, 0.4 × context window)`;
  - the session reaches `rotate_max_reviews` reviews;
  - the reviewer was killed mid-flight, quarantine hit, or a rewind went back 6 or more already-reviewed steps;
  - the user ran `ctl reset`, or switched backend (or switched model or effort on a backend that cannot switch on resume).
- Quarantine hits on 2 consecutive batches skip the batch so the reviewer cannot get stuck in a loop.
