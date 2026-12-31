# Operations and troubleshooting

How to install, control, inspect and debug agy-advisor. Command definitions live in [src/ctl.rs](../src/ctl.rs), [src/install.rs](../src/install.rs), [src/doctor.rs](../src/doctor.rs) and [src/obs.rs](../src/obs.rs). `agy-advisor <command> --help` is always authoritative.

## Install and uninstall

```bash
agy-advisor install      # write plugin.json, hooks.json, skills/advisor/SKILL.md, bin/ into the plugins dir
agy-advisor doctor       # verify host files, backend isolation and live canaries
agy-advisor uninstall    # remove the plugin bundle and the generated Codex profile
```

`install` also writes the `.data_dir` pointer, so external terminals find the same data directory, and computes the `Stop` hook timeout from `stop_wait`.

## The `/advisor` skill and `ctl`

Inside Antigravity, `/advisor <args>` runs `agy-advisor ctl <args>` for the current conversation (`ANTIGRAVITY_CONVERSATION_ID`). With no arguments it runs `status`. The skill prints the output verbatim and does not act on it. `/advisor` turns are never reviewed.

For conversation-specific commands, `--conv` selects an ID or unique prefix and `--latest` selects the most recently active conversation regardless of blocker ranking. `list` and `gc` ignore conversation selectors and operate across the data directory chosen by `--data-dir` or [data directory resolution](./configuration.md#data-directory).

| Command | What it does |
|---|---|
| `on` / `off` | Enable or disable the advisor for this conversation. `on` is **idempotent**: if the conversation is already effectively enabled, it returns immediately under `state.lock` without waiting on `reviewer.lock` or disturbing active finals, WIP budgets, immunity, or the backend session. When transitioning disabled → enabled, `on` pre-scans the transcript tail outside locks, acquires locks in canonical order (`reviewer.lock → state.lock`), reconciles any active delivery attempt, re-validates the transcript fingerprint before applying the tail seed, enqueues any prior session into `sessions_to_cleanup` (bumping `session_epoch`, setting `needs_context_digest`, and preserving `ConfirmedDelivered` guard entries), drains queued session cleanups under `reviewer.lock`, and hands off via `release_reviewer_lock_and_handoff`. `off` bumps the generation, which preempts in-flight reviews, and terminates them safely (PID + start time check). |
| `ui <on\|off\|inherit> [--workspace\|--global]` | Control whether delivered advice appears as a collapsible System Message row in the chat UI (`off` delivers silently via `ephemeralMessage`; default scope: this conversation). |
| `status` | Strictly read-only (zero disk writes, zero model-discovery subprocesses on cold/stale cache): shows on/off, UI visibility, health and last error, backend, cached/configured model & effort, review count, tokens, outbox counts (including live queued blockers and `inflight`), verification tool calls, and separate `queued_cards` (Blocker-first), `inflight`, and `recent_delivered` lists. |
| `list` | Show recent conversations with enabled/health state, review count, live `CARDS` column highlighting `[BLOCKER]`, and workspace. Rank conversations with blockers first before applying the limit. |
| `logs [N] [--run <seq\|last\|last-err>] [--follow]` | Show a merged timeline of recent events ([line limit](../src/lib.rs)) or inspect the arguments, exit code, stderr, tool summary and last message of one backend run. |
| `models` | Models in the active backend's catalog with their supported efforts. |
| `model <slug\|inherit> [--allow-unlisted] [--workspace\|--global]` | Set the reviewer model for the active backend (default scope: this conversation). |
| `effort <level\|inherit> [--workspace\|--global]` | Set the reasoning effort. |
| `backend <id> [--workspace\|--global]` | Switch backend (validated with `detect`). |
| `dump [raw] [-n N]` | Structured audit entries from `advisor.jsonl`. `raw` adds recent raw backend event streams. |
| `diag [--out <dir>]` | Export a scrubbed diagnostic bundle: effective config and its sources, doctor report, `global-error.jsonl` tail, single-snapshot scrubbed `state.json`, the three logs, and recent normal + failed runs. Reads `state.json` once via an FD-verified confined read and reuses that exact snapshot for config/glob discovery and export (conservatively redacting legacy `ToolRef` entries lacking a verified `display_path`), refuses symlinked roots or overlapping `out_dir`, and writes all files via confined directory FDs on Unix (`ConfinedDir` in [src/config.rs](../src/config.rs)). Historical `run/` files receive generic secret scrubbing (`safety::scrub()`), which masks token/key patterns but cannot retroactively infer newly added `redact_path_globs` on already-rendered historical prompt bodies. |
| `ask [focus]` | Boundedly drains any blocking automatic `Pending FinalTarget`, then runs one synchronous review now (with full prepare snapshot validation, never marking automatic `FinalSlot`s verified) and hands off pending work on exit. Results land in cards. |
| `reset` | Preempt active reviews, reconcile attempts strictly older than the reset generation (`reset_target_generation`), end the backend session, clear the emission guard, and reset the health circuit breaker. |
| `gc [--days N]` | Delete conversations and diagnostic bundles inactive for longer than N days. See [retention](#retention). |

## Transcript replay

- `--dry-render` renders a recorded transcript locally. `--scan-all-local` runs the same local rendering over discovered transcripts and reports aggregate counts.
- Single-transcript replay without `--dry-render` sends each rendered batch to the selected reviewer backend. Codex uses ephemeral sessions.
- `--workspace` supplies a read-only project directory for verification and applies its configuration overlay. Backend replay loads project rules and project watchdog files from that directory. Transcript-only replay uses an empty scratch directory and asks the reviewer to rely on the transcript alone.

See [replay implementation](../src/replay.rs) and [CLI definitions](../src/lib.rs).

## Doctor

`agy-advisor doctor [--skip-live-canary]` exits non-zero if any check fails.

| Check | Passing means |
|---|---|
| `data_dir`, `global_config_toml`, `plugin_hooks_json` | The data directory is available. Existing config and hook files pass schema checks. A missing config uses built-in settings, and a missing hooks file reports the plugin as awaiting installation. |
| `reasoning_privacy_setting` | Informational: whether agent thinking is sent to the reviewer. |
| `codex_binary`, `codex_profile`, `codex_models` | Codex found, static minimal overlay profile written, catalog readable. |
| `codex_capabilities` | **Runs offline** (always executed, including under `--skip-live-canary` and `ctl diag`): validates `codex features list` via strict `<name> <stage> <bool>` parsing and the strict non-defaulted `v4` capability cache (`CachedCodexCliCapabilities` in [src/backend/codex.rs](../src/backend/codex.rs)), reporting `cached`, `probed`, or `probe failed`. On `probe failed`, production reviews fail closed and `doctor` **skips `codex_resume_strict_config_canary` and all live provider canaries** (emitting failing checks with zero live `codex exec` spawns) to preserve read-only isolation. |
| `codex_resume_strict_config_canary` | **Runs offline** once `codex_capabilities` succeeds (including under `--skip-live-canary` and `ctl diag`; skipped with a failing check if capability probing fails): invokes production `build_codex_exec_args_with_caps` in `resume` mode with `--strict-config`, probed per-CLI flags, zero retries, and canary MCP servers in a throwaway `CODEX_HOME`. Verifies profile presence, zero MCP launches, zero config/feature/profile/argument errors, and positive session/provider lookup evidence (rejecting generic `failed` text or bare `thread.started`). |
| `codex_mcp_suppression_canary` | Runs under the live-canary gate (omitted when `--skip-live-canary` is passed, including in `ctl diag`, and skipped with a failure when `codex_capabilities` fails) using an offline canary provider in a throwaway `CODEX_HOME` (with both request and stream retries disabled): configured MCP servers (bare and dotted keys) are **not** started under `--strict-config`, requiring zero sentinel launches plus a verified expected terminal or offline-provider phase boundary (non-zero exits with only `thread.started` fail). Uses a platform-native sentinel (`/bin/sh` on Unix; `powershell.exe` calling .NET `System.IO.File::WriteAllText` via an environment variable on Windows, requiring no PowerShell modules). |
| `codex_tool_call_canary` | Re-verifies Codex binary identity before spawning, then with the production model, effort (resolved via the same `model::resolve_for_backend` path as live reviews), `--strict-config`, and `output_schema`, confirms the model ran a platform-native read command (`cat` on Unix; `Get-Content` on Windows) and echoed a random token from a probe file. **If this fails, the reviewer cannot verify anything.** |
| `codex_readonly_write_refusal_canary` | The model attempted a platform-native file write (`touch` on Unix; `Set-Content` on Windows) targeting the canary file and the read-only sandbox refused it with recognizable sandbox, read-only, or permission-denial evidence (arbitrary non-zero exits such as command syntax errors or missing binaries do not pass). Reported as inconclusive if no write attempt happened. |
| `codex_strict_config_and_schema` | The run succeeded under `--strict-config` and produced a parseable JSON reply. |

The offline checks (the four host checks plus `codex_binary`, `codex_profile`, `codex_models`, `codex_capabilities`, and `codex_resume_strict_config_canary`) always run even when `--skip-live-canary` is passed (including inside `ctl diag`). The remaining live-gated canaries (including `codex_mcp_suppression_canary` and the provider live canaries) run on full `agy-advisor doctor` and take a few seconds each. To test persistent Codex session continuity end-to-end (`exec → resume → delete --force`, verifying UUID continuity and reporting `usage_mode` and delta `cached_tokens`), run `agy-advisor probe` ([src/probe.rs](../src/probe.rs)).

## Storage layout

Everything lives under the data directory ([configuration.md](./configuration.md#data-directory)), with mode `0700` directories and `0600` files:

```text
<data_dir>/
├── advisor.toml, WATCHDOG.md         optional user config / focus
├── global-error.jsonl                pre-conv errors, panics, and out-of-lock reviewer diagnostics (1 MiB, rotated to .1)
├── schema/notes.schema.json          used only when output_schema is enabled
├── backends/
│   ├── codex/models.cache.json
│   └── codex-caps.cache.json         per-binary Codex CLI capability cache
├── diag/                             exported bundles
└── conversations/<conv-id>_<hash>/
    ├── state.json, guard.json        conversation state, emission-guard history
    ├── state.lock, reviewer.lock     locks (order: reviewer.lock → state.lock)
    ├── reviewer.heartbeat, generation
    ├── outbox/{pending,inflight,cards,delivered}/
    ├── hook.jsonl                    hook decisions (1 MiB)
    ├── reviewer.jsonl                reviewer events (2 MiB)
    ├── advisor.jsonl                 per-run audit (10 MiB)
    └── run/<seq>-<pid>[.err].{prompt.md,stdout.jsonl,stderr.log,last.json}
```

Codex additionally gets `$CODEX_HOME/agy-advisor.config.toml` ([backends.md](./backends.md#isolated-profile)).

`state.json` holds: per-conversation overrides; the hook-side transcript cursor, branch / dead-range index and turn counters; continuation, immunity and generation barriers; the final-boundary markers; the reviewer cursor, backend session handle and receipts; health; and token usage. See `State` in [src/state.rs](../src/state.rs).

### Retention

- `run/` keeps the last `keep_normal_runs` successful runs and, separately, the last `keep_failed_runs` failed / timed-out / preempted / quarantined runs (marked `.err.`). A burst of normal runs never flushes out an earlier failure.
- `outbox/delivered/` and `outbox/cards/` are pruned to bounded counts. Cards are pruned by severity.
- Manual `ctl gc` uses `--days` or the [CLI retention period](../src/lib.rs). Automatic cleanup uses the global `gc_days` setting when a reviewer exits, at most once every 12 hours. Disabling automatic cleanup still allows manual runs.
- GC binds `conversations/`, `.gc-trash/`, and `diag/` strictly under canonical `data_dir` (via `ConfinedDir` on Unix), deletes orphaned backend threads and old diag bundles, and never follows symlinks outside the data roots.

## Logs

There are three per-conversation JSONL streams, each strictly single-writer, avoiding cross-process contention and Windows rotation conflicts ([ADR 0005](./adr/0005-split-jsonl-observability.md)): hooks write `hook.jsonl`; **only** the process currently holding `reviewer.lock` writes `reviewer.jsonl` and `advisor.jsonl` (including `reviewer_exit` / `double_check_reenter`, and `ctl on` / `ctl reset`, which drain `sessions_to_cleanup` via `drain_session_cleanup_queue` and log `evicted_queue_cap` before releasing `reviewer.lock`). Out-of-lock reviewer diagnostics — such as lock contention (`lock_busy`), fatal errors, and unhandled panics — are routed to `global-error.jsonl` (`obs::log_global_error` in [src/obs.rs](../src/obs.rs)) rather than writing `reviewer.jsonl` outside `reviewer.lock`.

- `hook.jsonl`: `{ts_ms, pid, hook, inv, turn, gen, elapsed_ms, action, reason, detail}`. Reason codes are listed in [lifecycle.md](./lifecycle.md#reading-hookjsonl).
- `reviewer.jsonl`: `reviewer_start`, `batch_scan` (cursor range, dead bytes skipped, meaningful steps, `wip_batch` / `final_batch`), `backend_invoke_start` / `backend_invoke_end` (model, effort and source, prompt bytes, elapsed, tool calls, tokens, flattened `ReviewMetrology` excluding `rotation_reason`, error — does not duplicate `digest_bytes` / `goal_recovered` / `masked_count` / `live_bytes`), `session_rotate` (`token_budget`, `max_reviews`, `idle_cache_ttl`, `model_switch_no_hot_resume`, `effort_switch_no_hot_resume`, …), `session_cleanup` (post-review deferred cleanup status, retry attempts, and elapsed time), `reviewer_exit` (`idle_timeout`, `min_batch_steps_not_met`, `max_reviews_per_turn`, …).
- `advisor.jsonl`: one audit record per backend run (`AdvisorAudit` in [src/obs.rs](../src/obs.rs)), including boundary (`in_progress` / `paused_awaiting_async` / `final`), full flattened `ReviewMetrology` (including `rotation_reason`), the four top-level digest/masking metrics (`digest_bytes`, `goal_recovered`, `masked_count`, `live_bytes`), every raw note and its disposition (queued pending / late card / replaced undelivered / duplicate / budget / platitude / quarantined / stale generation / dead branch / discarded async pause), and retracted ids.

`ctl logs` merges them into one timeline (synthetic illustrative excerpt):

```text
00:00:01.000Z [Stop       inv#10] action=spawn reason=spawned_reviewer (5ms) {"child_pid":1000}
00:00:01.050Z [Reviewer  ] event=backend_invoke_start reason=resume {"model":"acme/model-x","effort":"high",...}
00:00:04.250Z [Audit     ] run#000001-1000 succeeded in 3.2s (model=acme/model-x, effort=high, steps=10..14, tools=2, tok=12000in/200out, raw_notes=1)
00:00:04.300Z [Stop       inv#10] action=allow reason=final_review_clean (3300ms)
```

`tools=` is the number of read-only tool calls the reviewer made in that run.

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Reviews succeed but never produce notes; `tools=0` on every run; `ctl status` shows the zero-tool-call warning | The backend model cannot call tools. Typically a gateway model with `output_schema` enabled. | Disable `[backends.codex] output_schema` (see [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml)) and run `doctor`. If `codex_tool_call_canary` still fails, switch models (`ctl model <slug>`). |
| `doctor` fails `codex_strict_config_and_schema` with invalid JSON | The model ignores the reply contract. | Try another model or effort, and inspect `ctl logs --run last-err`. |
| The agent pauses at the end of turns (`wait_timeout_allow`) | Synchronous `stop_wait` is enabled and the final review is slower than `stop_wait`. | Disable synchronous waiting via `stop_wait` (see [src/config.rs](../src/config.rs) and [examples/advisor.toml](../examples/advisor.toml), then re-run `install`), lower `stop_wait`, narrow `stop_wait_on`, or choose a faster model or effort. Late notes still arrive as cards on the next turn. |
| Long turns get no mid-turn notes (`max_reviews_per_turn_reached`) | The per-turn review cap was hit, and the final review covers the backlog. | Raise `max_reviews_per_turn` or `review_interval`. |
| `health: paused` | The backend hit a rate limit (paused 30 min). | Wait, or `ctl reset` once the quota is back. |
| `health: halted` | 3 consecutive backend failures. | Read `ctl status` (`last_error`) and `ctl logs --run last-err`, fix the cause, then `ctl reset`. |
| A conversation shows only `skip_subagent` | It is a subagent conversation, which is not reviewed by default. | Enable `subagents` in config ([configuration.md](./configuration.md)) if you want them reviewed. |
| Nothing happens at all | Hooks not installed, advisor off, or the binary panics. | Run `doctor`, `ctl status`, and check `<data_dir>/global-error.jsonl`. |
| A `ctl` command fails inside the agent sandbox | The sandbox blocks writes to the data dir or network access. | Rerun that one command outside the sandbox. |

When reporting a bug, attach the output of `ctl diag` (scrubbed) rather than raw logs. Note that historical `run/` prompt files rendered before a new `redact_path_globs` entry was added receive generic pattern scrubbing (`safety::scrub()`) only, so inspect or omit older `run/` files if newly sensitive paths were captured in earlier runs.
