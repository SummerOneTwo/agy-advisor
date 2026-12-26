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

The adapter uses the user's real `CODEX_HOME`, so provider settings, catalogs and credentials (keychain / `auth.json`) apply unchanged and are never copied ([ADR 0004](./adr/0004-isolated-codex-profile.md)). On top of that it maintains an overlay profile, `$CODEX_HOME/agy-advisor.config.toml` (mode `0600`, removed on `uninstall`), selected with `-p agy-advisor`:

- `approval_policy = "never"`, `sandbox_mode = "read-only"`;
- `notify = []` so the user's notification scripts never fire for background reviews;
- `project_doc_max_bytes = 0` so Codex does not load AGENTS.md again (the advisor injects scrubbed project context itself);
- `web_search = "disabled"`;
- `enabled = false` for every MCP server found in the user's global config and in workspace `.codex/config.toml` files.

The profile is regenerated only when those source configs change (an mtime check).

### Invocation

`build_codex_exec_args` builds the command line. In summary:

- `codex exec --strict-config -p agy-advisor …` for a new session, or `codex exec --strict-config -p agy-advisor resume <thread-id> …` for a persistent one. `--strict-config` and `-p` come before `resume`, matching `doctor`.
- `--json`, `--skip-git-repo-check`, `--ignore-rules`, read-only sandbox, `approval_policy="never"`. For new sessions also `-C <workspace>` and `--ephemeral` when `session_mode = "ephemeral"`.
- When a custom model provider is active, its request / stream retries are capped through `-c model_providers.<provider>.…` overrides, so an offline gateway fails within seconds instead of minutes.
- One inline `mcp_servers={…}` override that disables every discovered MCP key, including dotted and scoped names.
- `--disable` for hooks, plugins, apps, browser / computer use, image generation, multi-agent, connection-retry and daemon features.
- `-m <model>` and `-c model_reasoning_effort=…` unless `inherit`.
- `--output-schema <schema>` **only** when `output_schema = true` (next section).
- `-o <run>.last.json` (the last agent message) and the prompt on stdin.

The child runs with `current_dir = workspace`, `AGY_ADVISOR_CHILD=1`, and `CODEX_THREAD_ID` removed. On Unix it runs in its own process group; on Windows Codex child processes spawn with `CREATE_NO_WINDOW` and are assigned to a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, falling back to `Child::kill` if assignment fails) so timeouts and preemptions terminate the full process tree without flashing console windows. Its stdio is redirected to `run/<seq>-<pid>.{prompt.md,stdout.jsonl,stderr.log}`, which avoids pipe deadlocks. The adapter parses the JSONL event stream for the thread id, token usage (converted from thread-cumulative to per-call), tool-call count and errors.

### Structured output (`output_schema`)

Codex maps `--output-schema` to a strict JSON-schema text format on the Responses API request (named `codex_output_schema`) and still sends the shell tool in the same request.

- **Native models** apply the schema only to the final message, so they can run tools first and then answer in JSON.
- **Some gateways / inference servers** apply it to the whole response. The model then cannot emit a tool call at all: it skips verification and writes a schema-valid answer straight away, sometimes made up. For a reviewer this is the worst failure mode, because it looks healthy while returning `notes: []` for everything.
- Other gateways ignore the schema entirely.

The default is therefore `output_schema = false`. The reply shape comes from the prompt contract ([reviewer.md](./reviewer.md#reply-contract)) and the tolerant parser. Enable the schema only if `agy-advisor doctor` still reports `codex_tool_call_canary` as OK with it on. `ctl status` warns when recent reviews made zero tool calls. See [ADR 0006](./adr/0006-output-schema-opt-in.md).

### Sessions

- `session_mode = "persistent"` (default): threads are resumed. When rotated, reset or garbage-collected they are deleted with `codex delete --force <uuid>` (only after validating the UUID).
- `session_mode = "ephemeral"`: every call passes `--ephemeral`, so no Codex session files are written (nothing appears in Codex history). The advisor makes up for the lost memory by adding a recent-transcript digest and the list of advice already delivered to each update.

### Model catalog

`codex debug models` output is cached in `<data_dir>/backends/codex/models.cache.json`. The cache is invalidated by the mtimes of `config.toml` and of the configured `model_catalog_json`.

## Model and effort selection

Model and effort are resolved **per backend id**, because model names from different backends are not interchangeable ([src/model.rs](../src/model.rs)). Precedence, highest first:

1. per-conversation override (`ctl model` / `ctl effort`);
2. workspace config `[backends.<id>]`;
3. global config `[backends.<id>]`;
4. built-in backend default: model defaults to `inherit` (following the backend's current model), while Codex effort defaults to `"low"` for lower mid-turn review latency ([ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)). Setting `"inherit"` explicitly at any layer follows the backend's own `model_reasoning_effort` live from `config.toml`.

**Model validation**: a model listed in the catalog is used together with its supported efforts and context window. An unlisted model is rejected by `ctl model` unless `--allow-unlisted` is given. If a previously saved model disappears from the catalog (for example after switching gateways), the advisor falls back to `inherit` and reports this in `ctl status`.

**Effort matching** against the model's published efforts:

1. An exact (case-insensitive) match wins. `off` / `none` / `no_think` are treated as equivalent.
2. Otherwise the requested effort is clamped to the nearest supported rung on the ladder `off < minimal < low < medium < high < xhigh < ultra < persistent/max`; ties go to the higher rung. `ctl status` then shows `effort: high (clamped from medium)`.
3. If the model publishes no efforts, an explicit effort is passed through as-is and `inherit` passes nothing.

Switching backend always rotates the session. Switching model or effort rotates it only when the backend cannot change them on resume.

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
