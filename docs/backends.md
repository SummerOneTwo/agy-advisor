# Reviewer backends

A backend is the agent that actually reads a batch and answers with notes. Backends are pluggable behind the `AdvisorBackend` trait ([src/backend/mod.rs](../src/backend/mod.rs); [ADR 0001](./adr/0001-pluggable-reviewer-backends.md)). Implemented backends:

| id | Purpose |
|---|---|
| `codex` | Production backend: the OpenAI Codex CLI in an isolated read-only profile ([src/backend/codex.rs](../src/backend/codex.rs)). |
| `script` | Deterministic scripted backend for tests ([src/backend/script.rs](../src/backend/script.rs)). |

`[backends.omp]` and `[backends.pi]` config tables are reserved for future adapters. `create_backend` currently rejects any id other than `codex` and `script`.

## The trait

A backend provides:

- `id()` and `caps()` (`BackendCaps`): persistent sessions; structured-output support; whether model / effort can change on resume; and a short phrase describing its verification tools, which is inserted into the system prompt.
- `detect()`: locate the binary and report its version.
- `list_models()`: the model catalog with supported efforts and context windows. `current_defaults()` reads the backend's own current model and effort, used for `inherit`.
- `review(ReviewRequest) -> ReviewOutcome`: run one batch (`Succeeded` / `Failed` / `Preempted`) within the timeout, and abort when the generation file shows the review was preempted.
- `end_session()`: best-effort cleanup of a rotated session.
- `doctor()`: health checks, including live canaries ([operations.md](./operations.md#doctor)).

## Codex adapter

### Binary resolution

`backends.codex.bin` if set; otherwise `codex` on a `PATH` extended with common user install locations (Homebrew, `~/.local/bin`, `~/.cargo/bin`, npm / bun / volta / nvm on Unix; `%APPDATA%\npm`, `%LOCALAPPDATA%\pnpm`, `%LOCALAPPDATA%\Volta\bin`, `%USERPROFILE%\scoop\shims`, `~/.cargo/bin`, `~/.bun/bin`, and `~/.local/bin` on Windows). If the hit is a Node wrapper (`.js` / `.mjs` / `.cjs`) or shell shim (`.cmd` / `.bat` / `.ps1` or extensionless script), the adapter resolves and runs the bundled native binary directly (`vendor/<triple>/bin/codex[.exe]`, falling back to legacy `vendor/<triple>/codex/codex[.exe]`, across nested, hoisted sibling, and package-root `vendor/` directories, with any Windows `\\?\` prefix stripped). This avoids `env: node` failures in GUI-launched hosts and `cmd.exe` argument parsing on Windows.

### Isolated profile

The adapter uses the user's real `CODEX_HOME`, so provider settings, catalogs and credentials (keychain / `auth.json`) apply unchanged and are never copied ([ADR 0004](./adr/0004-isolated-codex-profile.md)). On top of that it maintains a strictly **static minimal** overlay profile, `$CODEX_HOME/agy-advisor.config.toml` (mode `0600`, written atomically only when content differs, removed on `uninstall`; exact profile contents live in [src/backend/codex.rs](../src/backend/codex.rs)), selected with `-p agy-advisor`, enforcing:

- non-interactive approval and strictly read-only sandboxing;
- suppressed user notification hooks so background reviews never fire local scripts;
- disabled automatic `AGENTS.md` loading (the advisor injects scrubbed project context itself);
- disabled web search.

Keeping the profile version-invariant ensures concurrent processes running different Codex CLI versions against a shared `CODEX_HOME` never race on `--strict-config` profile deserialization ([ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md)). MCP server disables are never placed in the profile file (standalone partial `[mcp_servers.<k>]` tables fail `--strict-config` validation) and are passed per invocation via one inline override instead.

### Per-binary capability probing

Version-dependent CLI isolation and cache-stability capabilities are probed once per `(binary, CODEX_HOME)` by `load_or_probe_codex_caps_verified` ([src/backend/codex.rs](../src/backend/codex.rs)) and persisted atomically under a file lock to `<data_dir>/backends/codex-caps.cache.json` using a strict `v4` disk schema (`CachedCodexCliCapabilities` / `CODEX_CAPS_CACHE_VERSION`, requiring every capability boolean and `version_raw` explicitly with no defaulted fields so partial or legacy `v2`/`v3` files cannot deserialize as all-`false` and instead trigger re-probing). Entries are keyed by canonical binary identity, high-precision mtime, file size, Unix device/inode, and `CODEX_HOME` hash, re-verifying identity under lock before committing and again immediately before spawning production `codex exec` or live doctor canaries (`verify_codex_identity_before_spawn`). Probing is never invoked by read-only `ctl status`; failed or inconclusive probes are never written to disk, cause production `CodexBackend::review()` to fail closed with a retryable error, and cause `doctor` to skip resume and live provider canaries with failing checks and zero live spawns ([operations.md](./operations.md#doctor)):

- `parse_codex_features_list` strictly validates `<feature-name> <known-stage> <true|false>` rows from `codex features list` (rejecting arbitrary multi-word prose ending in a boolean, malformed or truncated tables, empty output, and removed-only tables as `ProbeFailed`) to detect optional memory and multi-agent feature disables.
- Offline `--strict-config` resume probes verify support for memory-isolation and environment-timestamp config overrides (exact flag names live in [src/backend/codex.rs](../src/backend/codex.rs)).

### Invocation

`build_codex_exec_args_with_caps` ([src/backend/codex.rs](../src/backend/codex.rs)) builds the command line:

- `codex exec` in strict-config isolated-profile mode for a new session, or `resume <thread-id>` for a persistent one (strict-config and profile flags precede `resume`, matching `doctor`).
- Read-only sandbox, non-interactive approval policy, JSONL stdout, git-repo/rules bypass flags, plus working-directory and optional ephemeral flags for new sessions.
- When a custom model provider is active, its request and stream retries are capped via provider overrides so an offline gateway fails within seconds instead of minutes.
- One inline `mcp_servers` override that disables every discovered MCP key from global and trusted ancestor `.codex/config.toml` files, including dotted and scoped names.
- Static baseline feature disables (hooks, plugins, apps, browser/computer use, image generation, multi-agent, retries, daemon) plus the per-binary probed isolation and cache-stability flags ([src/backend/codex.rs](../src/backend/codex.rs)).
- Model, reasoning effort (unless `inherit`), optional structured-output schema (only when `output_schema` is enabled in [src/config.rs](../src/config.rs)), and final-message output path with the prompt on stdin.

The child runs with `current_dir = workspace`, `AGY_ADVISOR_CHILD=1`, and `CODEX_THREAD_ID` removed. On Unix it runs in its own process group; on Windows Codex child processes spawn with `CREATE_NO_WINDOW` and are assigned to a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, falling back to `Child::kill` if assignment fails) so timeouts and preemptions terminate the full process tree without flashing console windows. Its stdio is redirected to `run/<seq>-<pid>.{prompt.md,stdout.jsonl,stderr.log}`, which avoids pipe deadlocks.

### Wave-based `api_turns` & usage-gap metrology

The Codex adapter's current metrology assumes `codex exec resume --json` reports thread-cumulative token usage in `turn.completed.usage` — pending controlled provider-specific multi-resume verification tracked under `SF-R10` in [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md#open-empirical-verification-sf-r10) — while handling multi-wave parallel tool calls per API round-trip, counter resets, thread changes, omitted usage, and partial streams on failed or preempted runs. `parse_codex_stdout_jsonl_str`, `compute_codex_turn_usage_and_session`, `build_failed_stream_telemetry`, and `parse_preempted_stream_telemetry` ([src/backend/codex.rs](../src/backend/codex.rs)) interpret the raw event stream into per-invocation deltas and heuristic single-call context occupancy estimates (verify provider-specific behavior via `agy-advisor probe` and `advisor.jsonl`):

- **Tool waves & API turns**: tracks active named and anonymous tool items (using an explicit tool `item.type` allowlist) across parallel waves (`tool_waves`), `reasoning` items, and `unmatched_events` (closing orphaned tools on `turn.started` and EOF), estimating `api_turns_est = max(tool_waves + 1, reasoning_items, 1)`. Each `turn.completed` replaces the usage snapshot atomically and clamps anomalous `cached_input_tokens > input_tokens`.
- **Usage modes & failed/preempted telemetry**: classifies every completed turn as `NewThread`, `CumulativeDelta`, `CounterReset`, `ThreadChanged`, or `MissingUsage` (`UsageMode`). On failed, timed-out, or preempted runs (settled in [src/reviewer.rs](../src/reviewer.rs)), three distinct telemetry behaviors apply:
  1. **Observed valid usage on a resumed session (`SessionWatermarkUpdate::AdvanceRawCumulative` with matching session ID)**: settles the provable token delta from the frozen pre-run session snapshot into `state.usage` and audit (even if `session_epoch` rotated concurrently due to a rewind), and when `session_epoch` still matches the active handle, updates its raw cumulative watermark (or resets it on `CounterReset`) and **clears** accumulated usage-gap counters.
  2. **Observed provider activity without usable token counts (`SessionWatermarkUpdate::AccumulateUsageGap`)**: increments the usage-gap counters (`usage_gap_turns`, `usage_gap_reviews`, `usage_gap_tools`) on the active `SessionHandle` (when `session_epoch` matches) so the next cumulative delta divides across the bounded gap-aware effective divisor to compute `est_context_tokens`.
  3. **Unbound, non-resumed, or preempted runs with observed usage** (`NewThread`, `Ephemeral`, `ThreadChanged`, or preempted/post-rotation runs with an empty or superseded session ID): billed directly once into `state.usage` and audit from the frozen pre-run session snapshot or empty session ID without mutating any unrelated active `SessionHandle`.
- **Shadow telemetry split (`advisor.jsonl` vs `reviewer.jsonl`)**: `advisor.jsonl` (`AdvisorAudit` in [src/obs.rs](../src/obs.rs)) records the full flattened `ReviewMetrology` (including `rotation_reason`) **plus** the four top-level digest/masking metrics (`digest_bytes`, `goal_recovered`, `masked_count`, `live_bytes`). `reviewer.jsonl` (`backend_invoke_end` in [src/reviewer.rs](../src/reviewer.rs)) records flattened `ReviewMetrology` **excluding `rotation_reason`** (emitted on dedicated `session_rotate` events instead) and does not duplicate the four digest/masking audit fields; see [operations.md](./operations.md#logs).

### Structured output (`output_schema`)

Codex maps `--output-schema` to a strict JSON-schema text format on the Responses API request (named `codex_output_schema`) and still sends the shell tool in the same request.

- **Native models** apply the schema only to the final message, so they can run tools first and then answer in JSON.
- **Some gateways / inference servers** apply it to the whole response. The model then cannot emit a tool call at all: it skips verification and writes a schema-valid answer straight away, sometimes made up. For a reviewer this is the worst failure mode, because it looks healthy while returning `notes: []` for everything.
- Other gateways ignore the schema entirely.

Structured output is therefore opt-in (see `backends.codex.output_schema` in [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml)). The reply shape comes from the prompt contract ([reviewer.md](./reviewer.md#reply-contract)) and the tolerant parser. Enable the schema only if `agy-advisor doctor` still reports `codex_tool_call_canary` as OK with it on. `ctl status` warns when recent reviews made zero tool calls. See [ADR 0006](./adr/0006-output-schema-opt-in.md).

### Sessions and health checks

- Persistent mode (see `backends.codex.session_mode` in [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml)): threads are resumed across batches. Rotated, re-enabled, and reset threads are enqueued on `sessions_to_cleanup` and drained under `reviewer.lock` via `drain_session_cleanup_queue` (post-review, on `ctl on`, and on `ctl reset`) using `codex delete --force <uuid>` (only after validating the UUID) with bounded total attempts; `ctl gc` and `uninstall` perform direct best-effort deletion of validated UUIDs.
- Ephemeral mode: every call passes `--ephemeral`, so no Codex session files are written (nothing appears in Codex history). The advisor supplies a structured `[Context digest]` (including branch-valid confirmed-delivered prior advice) on each update.
- **Offline resume canary (`codex_resume_strict_config_canary`)**: runs on every `doctor` invocation once `codex_capabilities` succeeds (including `--skip-live-canary` and `ctl diag`; skipped with a failing check if capability probing fails) in an isolated throwaway `CODEX_HOME` using production `build_codex_exec_args_with_caps`, a dummy resume UUID, zero retries, and canary MCP servers. It verifies profile presence, zero MCP spawns, zero config/feature/profile/argument rejections, and tightened positive evidence of reaching session/provider lookup (rejecting generic `failed` text or bare `thread.started`; [operations.md](./operations.md#doctor)).
- **Live persistent roundtrip probe (`probe_codex_persistent_roundtrip`)**: `agy-advisor probe` ([src/probe.rs](../src/probe.rs)) honors `backends.codex.bin`, executes a live single `exec → resume → delete --force` cycle in an isolated temp directory, validates UUID continuity, and reports `usage_mode` alongside delta `cached_tokens` and `input_tokens` (controlled 3+ consecutive resume verification is tracked under `SF-R10` in [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md#open-empirical-verification-sf-r10)).

### Model catalog

`codex debug models` output is cached via file-locked read-modify-write in `<data_dir>/backends/codex/models.cache.json`. The cache is invalidated by the mtimes of `config.toml` and `model_catalog_json`, as well as binary identity (`canonical_bin_path`, mtime, file size, Unix device/inode), `CODEX_HOME` identity hash, and provider identity hash (`model_provider`, `base_url`, `model_catalog_json`). If binary, `CODEX_HOME`, or provider identity changes once during discovery, `list_models()` retries; if identity changes a second consecutive time, `list_models()` fails closed (`Err`, catalog unavailable) rather than returning a stale model list.

## Model and effort selection

Model and effort are resolved **per backend id**, because model names from different backends are not interchangeable ([src/model.rs](../src/model.rs)). Precedence, highest first:

1. per-conversation override (`ctl model` / `ctl effort`);
2. workspace config `[backends.<id>]`;
3. global config `[backends.<id>]`;
4. built-in backend defaults defined in [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml) (following the backend's current model by default, with lower-latency Codex effort per [ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). Setting `"inherit"` explicitly at any layer follows the backend's own `model_reasoning_effort` live from `config.toml`.

**Model validation**: a model listed in the catalog is used together with its supported efforts and context window. An unlisted model is rejected by `ctl model` unless `--allow-unlisted` is given. If a previously saved model disappears from the catalog (for example after switching gateways), the advisor falls back to `inherit` and reports this in `ctl status`.

**Effort matching** against the model's published efforts:

1. An exact (case-insensitive) match wins. `off` / `none` / `no_think` are treated as equivalent.
2. Otherwise the requested effort is clamped to the nearest supported rung on the ladder `off < minimal < low < medium < high < xhigh < ultra < persistent/max`; ties go to the higher rung. `ctl status` then shows `effort: high (clamped from medium)`.
3. If the model publishes no efforts, an explicit effort is passed through as-is and `inherit` passes nothing.

Switching backend always rotates the session. Switching model or effort rotates it when `BackendCaps` disallows hot model or effort switching on resume (`CodexBackend::caps()` in [src/backend/codex.rs](../src/backend/codex.rs) disables both so model and effort switches start a clean cold thread instead of invalidating or mis-applying mid-thread prompt caches; [ADR 0012](./adr/0012-cache-aware-rotation-and-observation-masking.md)). To prevent rotation flapping when the model catalog is temporarily unavailable, `ResolvedModelSelection::catalog_available` ([src/model.rs](../src/model.rs)), `session_selection_intent`, and decoupled `last_trusted_selection` ([src/state.rs](../src/state.rs)) preserve verified fallback models and clamped efforts even across failed cold rotations and post-review budget rotations until a fresh catalog resolves or an explicit `ctl model`, `ctl effort`, or config change takes effect.

## Adding a backend

1. Implement `AdvisorBackend` and register it in `create_backend`.
2. Enforce read-only verification with the backend's native mechanism (sandbox or a read-only tool allowlist) and disable its extensions / MCP / nested advisors.
3. Set `AGY_ADVISOR_CHILD=1` on the child, run it in the workspace, and redirect its stdio to files under `run/`.
4. Return the reply contract and use `parse_model_output_text`.
5. Implement `doctor()` with live canaries:
   - a write attempt that must be refused;
   - a tool-call canary proving that tools actually run under the production model and output settings;
   - JSON output validation.
6. Add a `[backends.<id>]` config table, document it in [configuration.md](./configuration.md), and write an ADR if the isolation approach is new.
