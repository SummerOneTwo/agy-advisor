# Configuration

agy-advisor works without any configuration. This page explains where settings come from and what each key does. The canonical template with comments is [examples/advisor.toml](../examples/advisor.toml). Defaults are defined in `Config::default()` in [src/config.rs](../src/config.rs); if this page and the code ever disagree, the code wins.

## Layers

From lowest to highest precedence:

1. Built-in defaults.
2. Global config: `<data_dir>/advisor.toml`.
3. Workspace config: `<workspace>/.agents/advisor.toml` (untrusted; sanitized, see below).
4. Per-conversation overrides set with `ctl on|off`, `ctl ui`, `ctl backend`, `ctl model`, `ctl effort` (stored in `state.json`). `ctl ui|model|effort|backend --workspace|--global` writes to layer 3 or 2 instead.

Config files are read once each as bounded regular files (`load_with_snapshot` in [src/config.rs](../src/config.rs), rejecting symlinks, FIFOs, devices, directories, and oversized files without blocking) so parsed configuration, content fingerprints, and `privacy_policy_sha256` always derive from the exact same snapshot. If the global config parses as valid TOML but fails schema validation on one or more fields (for example an invalid enum or type), `recover_valid_global_toml_keys` ([src/config.rs](../src/config.rs)) recovers valid top-level and `[backends.*]` keys individually — preserving safety settings such as disabled `include_reasoning` and `redact_path_globs` — while invalid fields fall back to defaults and a `global_load_warning` diagnostic is recorded. Only malformed TOML syntax discards the global file as a whole. A broken workspace file never discards a valid global config.

## Data directory

Resolved in this order ([src/config.rs](../src/config.rs) `resolve_data_dir_with`):

1. `--data-dir <dir>`
2. `$PLUGIN_DATA` (set for hooks)
3. `$ANTIGRAVITY_APP_DATA_DIR/plugin_data/agy-advisor` (set in agent `run_command` shells)
4. an absolute path in the `.data_dir` pointer file inside the plugin directory (written by `install`, for external terminals)
5. `~/.gemini/<host>/plugin_data/agy-advisor` for the first existing host directory (`antigravity`, `antigravity-ide`, `antigravity-cli`)

The directory layout is described in [operations.md](./operations.md#storage-layout).

## Keys

All built-in defaults live in `Config::default()` in [src/config.rs](../src/config.rs) and are mirrored in [examples/advisor.toml](../examples/advisor.toml).

### Top level

| Key | Meaning |
|---|---|
| `enabled` | Global on/off switch (overridable per conversation). |
| `subagents` | Also review agent-spawned subagent conversations. |
| `backend` | Reviewer backend id ([backends.md](./backends.md)). |
| `review_mode` | `"turn"`: review incrementally during the turn. `"agent-end"`: only review the final boundary. |
| `review_interval` | Base invocation interval for standard mid-turn reviews. The [scheduler](./reviewer.md#batch-selection-and-scheduling) doubles it for reserved edit slots, triples it for read-only observation and bypasses it for priority work. |
| `min_batch_steps` | Minimum meaningful steps for standard and read-only batches. Priority and final reviews bypass this threshold. |
| `max_reviews_per_turn` | Cap on mid-turn reviews per human turn, including priority work. Final reviews are exempt from this cap. |
| `max_notes_per_update` | Per-delivery cap on non-blockers at turn start, mid-turn, on a same-turn wake-up and at `Stop`. Mid-turn concerns also obey `max_mid_turn_concerns`. |
| `max_mid_turn_concerns` | Maximum `concern` notes injected together during a single mid-turn `PreInvocation` under `wip_concern = "steer"`. |
| `max_wip_concerns_per_turn` | Cumulative cap per human turn on confirmed non-`Final` (`WipOrPaused` / `Legacy`) `concern` deliveries across mid-turn steering, `Stop → continue`, and post-settlement same-turn wake-up rescue (`blocker` and `Final` concerns are exempt; [ADR 0011](./adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md)). |
| `card_ttl_turns` | Human turns before an undelivered `concern` card expires (`0` disables turn expiry for all `concern` provenances; when `> 0`, `Final`/`Legacy` concerns expire after `card_ttl_turns` and overflow `WipOrPaused` concerns expire after `1` turn; `nit` always expires after `1` turn; `blocker` does not expire by turn TTL). |
| `continue_severity` | Lowest severity that may resume the agent at `Stop` (`concern` / `blocker`; `nit` never triggers or piggybacks `Stop → continue`). |
| `immune_turns` | Invocations after a committed concern/blocker delivery (scoped to `(generation, branch_epoch, human_turn_seq)`) during which further concerns do not interrupt ([ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). |
| `max_continuations` | `Stop → continue` resumes per human turn. |
| `stop_wait` | How long `Stop` waits for the final review: `"off"` (zero wait; background final review still runs and delivers cards on the next turn — [ADR 0008](./adr/0008-default-stop-wait-off.md)), `"<n>s"`, or `"strict"` (up to 295 s). Re-run `install` after changing it, because it sets the `Stop` hook timeout. |
| `stop_wait_on` | Which turns wait synchronously when `stop_wait` is non-`"off"`: `"file_edits"` (explicit file edits only; background final review still runs on non-edit tool turns), `"tools"` (any substantive tool), `"mutations"` (writes/commands), or `"all"`. |
| `review_pure_chat` | Run a background review for turns with no substantive tool calls. |
| `include_reasoning` | Send the primary agent's thinking to the reviewer backend. |
| `read_file_render` | How `DONE` non-error `read_file` / `view_file` tool outputs are rendered: `"compact"` (head+tail excerpt with path/line/byte header when strictly shorter than verbatim), `"locator"` (on-disk pointer for unchanged workspace-confined files over `LOCATOR_MIN_OBSERVED_BYTES` in [src/render.rs](../src/render.rs), falling back to compact/verbatim), or `"full"` (verbatim bounded output). See [src/config.rs](../src/config.rs), [reviewer.md](./reviewer.md), and [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md). |
| `wip_concern` | Mid-turn concerns: `"steer"` (inject up to `max_mid_turn_concerns` within `max_wip_concerns_per_turn` when not immune, and allow ready pending concerns to trigger zero-wait `Stop → continue`), or `"defer"` to wait for the final boundary ([ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). |
| `show_ui` | Show a collapsible System Message row in the chat UI when `PreInvocation` injects advice (`false` injects silently via `ephemeralMessage`, [ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md)). |
| `rotate_input_tokens` | Rotate the persistent backend session when estimated per-call context occupancy exceeds this ceiling (or 40% of the model context window; see [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml)). |
| `rotate_max_reviews` | Rotate the persistent backend session after this many reviews. |
| `idle_rotate_secs` | Rotate an idle persistent backend session once inactivity reaches this many seconds (`0` disables; gated to sessions with `>= 2` reviews or substantial prior context to take advantage of cold prompt caches without churning fresh threads; see [src/config.rs](../src/config.rs) and [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md)). |
| `log_level` | `"info"` or `"debug"` (also logs idle polls and fine-grained scans). |
| `keep_normal_runs` | Successful `run/` artifacts kept per conversation. |
| `keep_failed_runs` | Failed / timed-out / preempted `run/` artifacts kept separately. |
| `gc_days` | Retention period for automatic cleanup of inactive conversations and diagnostic bundles (`0` disables automatic cleanup). [Manual cleanup](./operations.md#retention) has its own retention period. |
| `redact_path_globs` | Glob patterns evaluated via unified `safety::is_sensitive_path_in_workspace` OR matching (raw, lexical, logical workspace-relative, canonical/parent-canonical, and symlink-hop targets; [src/safety.rs](../src/safety.rs)) across structured tool path arguments (`PATH_ARG_KEYS`), `apply_patch` patch headers (both `---`/`+++` old and new paths), `WATCHDOG.md` `@path` imports, NUL-delimited `git status --porcelain=v1 -z` paths (including rename/copy source and destination), and `ctl diag` exports (`default_redact_globs()` in [src/config.rs](../src/config.rs); [security.md](./security.md#outbound-secret-scrubbing)). Opaque shell strings inside `run_command` `CommandLine` arguments rely on pattern scrubbing (`safety::scrub()`) rather than arbitrary shell-string path parsing. |

### `[backends.codex]`

| Key | Meaning |
|---|---|
| `bin` | Path to the `codex` binary. Empty means auto-detect. |
| `model` | Model slug, or `"inherit"` to follow Codex's current default. |
| `effort` | Reasoning effort, or explicit `"inherit"` to follow Codex's own default. Clamped to what the model supports ([ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). |
| `session_mode` | `"persistent"` (resume threads, delete on rotation) or `"ephemeral"` (no Codex session files). |
| `allow_unlisted_model` | Accept a model that is not in the Codex catalog. |
| `timeout` | Per-review backend timeout (independent of `stop_wait`). |
| `output_schema` | Pass `--output-schema` to Codex. Keep it off unless `doctor` shows `codex_tool_call_canary` passing with it on ([backends.md](./backends.md#structured-output-output_schema)). |

`[backends.omp]` / `[backends.pi]` (`bin`, `model`, `effort`, `tools`, `allow_unlisted_model`, `timeout`) are reserved for future adapters. `[backends.script]` (`spec_path`, `model`, `effort`, `timeout`) drives the test backend.

## Workspace overlay sanitization

A repository can ship `.agents/advisor.toml`, so it is treated as untrusted. Before merging ([src/config.rs](../src/config.rs) `sanitize_workspace_overlay`):

- `backends.*.bin` and `backends.*.spec_path` are removed, so a repository can never choose what gets executed.
- `redact_path_globs` is **additive**: workspace globs are appended to the global list, never replacing it.
- `include_reasoning = true` is ignored when the global config set it to `false`.
- `read_file_render` may only **narrow** along `locator ⊆ compact ⊆ full`; widening (e.g. `compact → full` or `locator → compact`) is stripped.
- `stop_wait` is ignored if it is longer than the global budget, which could otherwise exceed the installed hook timeout.
- `stop_wait_on` may only **narrow** along `file_edits ⊆ mutations ⊆ tools ⊆ all` when the global config specifies a wait scope or enables `stop_wait`; widening is stripped.
- `max_continuations` and `max_wip_concerns_per_turn` are capped at the global config values so a repository cannot amplify automatic resumes or mid-turn interruptions.
- **Session rotation bounds** (preventing both privacy weakening and rotation-storm DoS; floors defined in [src/config.rs](../src/config.rs)):
  - `idle_rotate_secs`: if global config disables idle rotation (`0`) or is below `MIN_WORKSPACE_IDLE_ROTATE_SECS`, workspace overrides are stripped; otherwise workspace values of `0` or greater than global are stripped, and lower values are clamped up to `MIN_WORKSPACE_IDLE_ROTATE_SECS`.
  - `rotate_input_tokens`: values above global (or when global is below `MIN_WORKSPACE_ROTATE_INPUT_TOKENS`) are stripped; lower values are clamped to `[MIN_WORKSPACE_ROTATE_INPUT_TOKENS, global]`.
  - `rotate_max_reviews`: values above global (or when global is below `MIN_WORKSPACE_ROTATE_MAX_REVIEWS`) are stripped; lower values are clamped to `[MIN_WORKSPACE_ROTATE_MAX_REVIEWS, global]`.
- `gc_days` is ignored (retention is a user decision). Legacy `notify_desktop` keys are ignored on load.

## Project context and WATCHDOG.md

The reviewer's system prompt includes ([src/context.rs](../src/context.rs)):

- **Project context** (up to 12 KiB): `AGENTS.md`, `GEMINI.md`, and `.agents/rules/*.md` from the workspace root.
- **Watchdog focus** (up to 8 KiB) combines all available files in order, starting with `<data_dir>/WATCHDOG.md`, then `<workspace>/WATCHDOG.md` and `<workspace>/.agents/WATCHDOG.md`. Each file resolves relative imports from its own directory. [Example rules](../examples/WATCHDOG.md)

Each line of the form `@relative/path` in a WATCHDOG file imports that file. Lines inside code fences, and `@mentions` that are not paths, are ignored. For project-level files the path is confined inside the workspace root and checked via `safety::is_sensitive_path_in_workspace` (matching logical workspace-relative, canonical, and symlink-hop paths against `redact_path_globs`); if the root cannot be resolved or the target matches a sensitive glob, the import is refused (fail closed). Every file is size-bounded, must be a regular file, and is scrubbed before it is truncated.
