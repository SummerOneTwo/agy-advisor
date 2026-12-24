# Host integration

agy-advisor runs inside Antigravity as a plugin. It relies on two things the host provides: **lifecycle hooks**, which run the `agy-advisor` binary at fixed points in the agent loop, and the **conversation transcript**, which the reviewer reads to see what the agent did. This page describes both. The hook contract is documented by Antigravity. The transcript format is not, so all parsing of it is isolated in [src/transcript.rs](../src/transcript.rs) and [src/render.rs](../src/render.rs).

## Plugin layout and hooks

`agy-advisor install` ([src/install.rs](../src/install.rs)) writes the plugin into the Antigravity plugins directory:

- `plugin.json` — manifest containing only the fields Antigravity allows.
- `hooks.json` — registers three hooks, using the flat handler arrays Antigravity expects:

| Hook | Command | Timeout |
|---|---|---|
| `PreInvocation` | `agy-advisor hook pre-invocation` | 5 s |
| `PostInvocation` | `agy-advisor hook post-invocation` | 5 s |
| `Stop` | `agy-advisor hook stop` | `15 s` when `stop_wait = "off"` (default); `stop_wait + 15 s` for `"<n>s"`; `300 s` for `"strict"` |

  The command is `./bin/agy-advisor …` on macOS/Linux and `bin\agy-advisor.exe …` on Windows. The `Stop` timeout is derived from config when you install. Re-run `install` after changing `stop_wait`; see [lifecycle.md](./lifecycle.md#stop) for how the wait budget stays below this timeout.
- `skills/advisor/SKILL.md` — the `/advisor` skill, which calls `agy-advisor ctl …` ([operations.md](./operations.md)).
- `bin/agy-advisor` — the binary.

No `PreToolUse` / `PostToolUse` hooks are registered, so agy-advisor never takes part in permission decisions.

## Hook I/O contract

- **Input**: one JSON object on stdin, which includes the conversation id, workspace paths, `cwd`, `invocationNum`, `lastUserInput`, and (for `Stop`) `fullyIdle` and `terminationReason`.
- **Output**: always exactly one valid JSON object on stdout:
  - `{}` means no action;
  - `PreInvocation` may return `injectSteps` with either `{"systemMessage": {"systemMessage": "…"}}` (when `show_ui = true`, default: delivers `<advisor-feedback>` to the model and renders a collapsible System Message row in the UI) or `{"ephemeralMessage": "…"}` (when `show_ui = false`: converted to a hidden system message for the model without showing a UI row). `systemMessage.metadata` is intentionally omitted to avoid a host reflection panic ([ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md));
  - `Stop` may return `{"decision": "continue", "reason": "…"}` to resume the agent.
- **Fail-open**: a silent panic hook and `catch_unwind` wrap every hook ([src/main.rs](../src/main.rs)). Any error or panic is recorded (scrubbed) and the hook prints `{}`. A broken advisor must never break the host.
- **Workspace root**: the entry of `workspacePaths` that contains `cwd`, else `workspacePaths[0]`, else `cwd`.

## Environment variables

| Variable | Used for |
|---|---|
| `ANTIGRAVITY_CONVERSATION_ID` | Selects the conversation for `ctl` commands run from the agent's own terminal. |
| `PLUGIN_DATA` | Data directory provided to hooks (highest-precedence source after `--data-dir`). |
| `ANTIGRAVITY_APP_DATA_DIR` | Fallback for locating `<app_data>/plugin_data/agy-advisor` from `run_command` shells. |
| `PLUGIN_ROOT` | Plugin install directory, when provided by the host. |
| `AGY_ADVISOR_CHILD` | Set to `1` on every child process the advisor spawns. `hook` short-circuits to `{}` when it is set, which prevents recursion; `review` and `ctl` ignore it. |

Data directory resolution is described in [configuration.md](./configuration.md#data-directory).

## Transcript contract

Each conversation has two append-only JSONL files with one row per step:

- `transcript.jsonl` — compact. Long fields such as edit arguments may be truncated.
- `transcript_full.jsonl` — full content.

### Alignment and lag

- Both files have the same rows in the same order: row *n* in one file has the same `step_index` as row *n* in the other.
- The two files are flushed separately. The reader follows the compact file and fetches full arguments from the same line of the full file only when needed. If that line is not written yet, or its `step_index` does not match, the reader falls back to the compact row instead of waiting.
- Rows are appended in place (the inode does not change). The reader keeps a byte offset and only reads up to the last complete `\n`.
- When the advisor first attaches to a conversation, or after `/advisor on`, the cursor starts at the end of the file. A bounded tail scan recovers branch, plan-mode and control-turn state, and the first review gets a short context digest instead of the whole history.

### Row types

| `type` | Relevant fields | Notes |
|---|---|---|
| `USER_INPUT` | `content`, `source` | A human message has `source = "USER_EXPLICIT"`. |
| `PLANNER_RESPONSE` | `content`, `thinking`, `tool_calls[{name,args}]`, `status` | Every value inside `args` is itself a JSON-encoded string and must be decoded a second time. Rows with `status` `CANCELED` or `INVALID` are skipped. Async tool calls (`invoke_subagent`, `send_message`, `schedule`, `manage_task`, `manage_subagents`, and `run_command` `IsDaemon`) drive the reviewer's `pending_async` lifecycle tracking ([ADR 0009](./adr/0009-delivery-transactions-async-ownership-and-guard.md)). |
| `GENERIC` | `content`, `status`, optional `error` / `media` | A tool result, which does not include the tool name. A `status = "RUNNING"` row is never updated: the tool moved to the background, and its real output arrives later as a `SYSTEM_MESSAGE` (non-daemon tasks open a `pending_async` handle until completed or killed). `media` (nullable) and binary payloads are annotated explicitly as `[image/media: ...]`; long outputs retain head + tail with an explicit `[elided ... — UNKNOWN]` marker. |
| `SYSTEM_MESSAGE` | `content`, `source` | `SYSTEM_SDK` is static hook/SDK injection. `SYSTEM` carries background `run_command` completions (`finished with result:`) and subagent reports (`[Message] … sender=`), and these are rendered in full. |
| `CHECKPOINT` | `content` | Context-compaction summary. Append-only; old rows are never rewritten. |
| `ERROR_MESSAGE` | `content` | Runtime error. |

### Pairing tool calls with results

If step `s` is a `PLANNER_RESPONSE` with `n` tool calls, the result of call `i` (0-based) is the row with `step_index == s + 1 + i`. **Never pair by file order**: parallel tools can finish, and be written, out of order.

### History rewind

When the user cancels or edits and resends a message, or rewinds to a checkpoint, the old rows stay in the file and new rows are appended starting again from the rewind target `step_index`. A rewind is detected when a newly read `USER_INPUT`, `PLANNER_RESPONSE`, or `CHECKPOINT` row has `step_index <= branch_max_step`. `GENERIC` rows can arrive out of order and never trigger rewind detection. The bytes of the abandoned branch are recorded as *dead ranges* and skipped by later scans ([ADR 0002](./adr/0002-dead-ranges-for-history-rewind.md)).

### Turns, loops and queued messages

- **Human turn**: a new `USER_INPUT` that is not an `/advisor` command. It resets the per-turn counters (continuations, reviews, substantive tools).
- **Execution loop**: a `PreInvocation` with `invocationNum == 0` that is not a resume after `Stop → continue`. A loop can start because of a human turn, a finished background task, or a timer wake-up.
- **Queued user message**: a message inserted while the agent is running (`invocationNum > 0`). It starts a new human turn without starting a new loop.
- **`/advisor` control turns** (`^\s*/advisor(\s|$)`) are skipped by all hooks and by the transcript scanner. This keeps the reviewer from reviewing its own status output.

### Subagent detection

A conversation spawned by another agent starts with a `SYSTEM_MESSAGE` row (`source == "SYSTEM"`) containing `[Message]` and `sender=`, and has no `USER_INPUT` before it. Conversations that start with `SYSTEM_SDK` rows are normal conversations. Subagents are not reviewed unless `subagents = true`.
