# 0006. Make Codex `--output-schema` opt-in

- Status: Accepted
- Date: 2026-12-08

## Context

The Codex adapter used to always pass `--output-schema` with the notes schema, so that replies were guaranteed to match `{"retract_ids":[],"notes":[…]}`. Codex sends this as a strict JSON-schema text format on the Responses API request, alongside the shell tool.

With a custom gateway model, field data showed dozens of consecutive successful reviews with **zero tool calls and zero notes**. The reviewer's reasoning repeatedly ended with "let me verify with read-only inspection…", and then the turn ended with an empty JSON reply. Controlled probes with the same model confirmed the cause:

- **Schema on**: the model never called a tool. When asked to report the contents of a file holding a random token, it produced a plausible but invented value. Replaying a false "done, all tests pass" claim produced `notes: []` every time.
- **Schema off, JSON requested in the prompt**: the model ran `cat` / `pytest`, reported the real blockers, and still produced valid JSON.

The most likely explanation is that the gateway applies the strict schema to the entire response rather than only the final message, which leaves no room for a tool call. Another gateway model ignored the schema entirely. The existing write-refusal canary also passed falsely, because a model that never calls tools never writes.

## Decision

- Add `[backends.codex] output_schema` (bool, default `false`). The schema file is passed only when it is `true`.
- The system prompt states the reply contract by itself: run all checks before replying; the reply is only one JSON object; `notes: []` means "no issue found", not "checks skipped". Every update ends with a one-line reminder of this contract.
- `parse_model_output_text` remains tolerant (strict JSON, fenced block, or trailing object).
- `doctor` adds `codex_tool_call_canary`: using the production model, effort and `output_schema`, the model must echo a random token that it can only get from a shell command. The write-refusal canary now requires an observed tool call.
- `ctl status` reports tool calls across recent reviews and warns after a streak of successful reviews with zero tool calls.

## Consequences

- The reviewer can verify claims on gateways that implement strict schemas as whole-response constraints.
- JSON shape is no longer guaranteed by the API. Malformed replies fail as `InvalidOutput` and count toward health.
- Users with native models can still opt in, but should confirm with `doctor` that tool calls keep working.
- A reviewer that silently stops verifying is now visible (`doctor`, `ctl status`, `tools=` in `ctl logs`) instead of looking healthy.
