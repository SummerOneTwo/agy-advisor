# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-29

### Added
- **scheduling**: shared dual-mode four-tier `evaluate_schedule` (`MandatoryFinal`, `PriorityImmediate`, `StandardSubstantive` with edit-only reserve slots verified by page-local `PageFacts`, and `ReadOnlyObservation`), structured `AwaitingHostStop` to prevent speculative reviews on bare `PLANNER_RESPONSE` yields, and unified lock-holder handoff (`release_reviewer_lock_and_handoff` across daemon exits, `ctl ask`, `ctl reset`, and abandoned `ctl gc` deletions). See [ADR 0011](docs/adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md).
- **final-targets**: two-slot chronological `FinalTarget` window (`[current-1, current]`, keyed with `loop_seq`) with canonical `read_batch_with_ceiling` byte horizons, strict online `AuthoritativeMode::LiveHost` final authorization, `ReopenedOrSuperseded` vs `AgeExpired` commit handling, bounded automatic drain in `ctl ask`, and post-settlement same-turn wake-up card rescue (`FlushKind::SettledWake`).
- **config & budget**: added `max_wip_concerns_per_turn` (default `2`, workspace-capped) with per-item cumulative WIP concern charging and rewind restoration, opt-in `stop_wait_on = "file_edits"` (narrowing-only in workspace overlays, decoupled from background final review), provenance-aware card TTL (`card_ttl_turns = 0` disables expiry for all concern provenances), and severity-specific prior-turn delivery guidance with `turns_ago`.
- **cli**: `ctl list` now ranks conversations with live unresolved `Blocker` cards first (before `--limit` truncation) with a `CARDS` column while keeping `--latest` chronological; `ctl status` renders separate `queued_cards` (Blocker-first), `inflight`, and `recent_delivered` sections using strictly read-only model cache lookup (zero subprocesses, zero disk writes on cold/stale caches).

### Changed
- **prompt & guard**: bumped `PROMPT_PROTOCOL_VERSION` to `3`, synchronized retraction vs update/replace rules across system and incremental prompts, added the External Waits Rule and four-branch `[delivery policy]` line, protected matched undelivered targets with `protected_ids` prior to downgrade/budget filtering, hardened raw semantic conflict vetoes (longest-extension case-sensitive `Path -> LineRangeSet`, explicit task/subagent handles, compact ordered comparison signatures, HTTP/compiler/exit/size/kv-threshold codes, anchor-gated telemetry-masked 3-gram channel), made `record_confirmed_delivered` `note_id`-independent, and suppressed standalone `Nit` injections at turn start.
- **config**: removed unused product-side `notify_desktop` configuration while continuing to ignore legacy `notify_desktop` keys in existing TOML files and keeping Codex `notify = []` / Windows `CREATE_NO_WINDOW`.

### Fixed
- **transactions & rewinds**: hardened `Stop -> continue` with a State-First 5-step atomic transaction (`held_card_ids`, strict error-propagating directory enumeration, disk-reload pre-commit recovery, atomic `generation` barrier file self-healing, and non-self-confirmation of duplicate original `Stop` hooks); fixed positive `stop_wait` to pre-wait upsert `Pending FinalTarget` while keeping `turn_settled = false`; fixed out-of-order parallel rewinds (`12 -> 11 -> rewind(12)`) with segmented maximal contiguous dead ranges, physical `review_cursor.current_turn_seq` restoration, 96 KiB dead-range retention + `trusted_dead_range_floor_offset` digest clipping, and `session_epoch` decoupling so large rewinds reject in-flight new sessions while preserving surviving `ConfirmedDelivered` guard entries.

## [0.2.2] - 2026-12-26

### Fixed
- **codex**: `codex_mcp_suppression_canary` now disables both `request_max_retries` and `stream_max_retries` on the offline canary provider to prevent Windows loopback retry timeouts, and uses a Windows-native `powershell.exe` sentinel invoking .NET `System.IO.File::WriteAllText` via an environment variable (with no `PSModulePath` dependency) so MCP suppression failures are reliably detected.
- **codex**: `try_unwrap_native_codex_binary` now unwraps Windows `.cmd` / `.bat` / `.ps1` and extensionless shims alongside `.js` wrappers across nested, hoisted sibling, and package-root `vendor/` layouts (`vendor/<triple>/bin/codex[.exe]` and legacy `vendor/<triple>/codex/codex[.exe]`, stripping Windows `\\?\` prefixes), and `hydrated_path_env` includes standard Windows user bin directories (`%APPDATA%\npm`, `%LOCALAPPDATA%\pnpm`, `%LOCALAPPDATA%\Volta\bin`, `%USERPROFILE%\scoop\shims`, Cargo, Bun, and `.local/bin`).
- **codex**: live `doctor` tool-call and read-only write-refusal canaries now use PowerShell `Get-Content` and `Set-Content` (with normalized non-verbatim paths) on Windows; all Windows Codex child processes spawn with `CREATE_NO_WINDOW` and attach to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object (with `Child::kill` fallback) for process-tree termination on timeout or preemption.
- **install**: `agy-advisor install` strips Windows `\\?\` verbatim prefixes, writes PowerShell-safe `& '...'` call syntax in `SKILL.md` with native path separators in output, sweeps stale `agy-advisor.old*.exe` backups, rotates running binaries to unique `agy-advisor.old.<pid>.<uuid8>.exe` names for repeatable hot-upgrades, and removes temporary `.tmp.*` files on write or rename failure.
- **state**: implemented Windows `safe_kill_proc_group` using `OpenProcess`, `GetExitCodeProcess`, and `GetProcessTimes` verification before `TerminateProcess` so `reap_stale_backend`, `ctl off`, and `ctl reset` reap orphaned processes without terminating recycled PIDs.
- **config & hooks**: `user_home_dir` (`resolve_home_dir`) skips empty environment variables and prefers `USERPROFILE` over `HOME` on Windows; `resolve_workspace_root` matches multi-workspace roots case-insensitively on Windows.
- **probe**: implemented a Windows detached child survival check (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`, with non-breakaway fallback) in `agy-advisor probe`.

## [0.2.1] - 2026-12-24

### Fixed
- **reviewer**: anchored `batch.source_turn` and `review_cursor.current_turn_seq` to `state.user_turn_steps` (`State::resolve_batch_turn_seq`) so pre-`v0.2.0` conversations whose `current_turn_seq` defaulted to `0` self-heal immediately instead of misrouting live mid-turn `blocker`/`concern` notes to `cards/`, breaking `NotFullyIdle` turn matching, or expiring newly emitted cards under `card_ttl_turns`.
- **async-boundary**: `send_message` to an existing idle subagent now re-opens its `subagent:<Recipient>` handle in `pending_async` until the subagent replies (`[Message] sender=<Recipient>`) or is closed, preventing premature `final` boundary classification while awaiting a resumed subagent.

## [0.2.0] - 2026-12-23

### Added
- **async-boundary**: single-owner `ReviewCursor.pending_async` lifecycle tracking across `run_command` (`RUNNING`, excluding `IsDaemon = true`), `invoke_subagent`, `schedule`, `manage_task`, and `manage_subagents`, paired with monotonic `HostAsyncSignal` (`Stop.fullyIdle`), three-state `BatchBoundary` (`in_progress`, `paused_awaiting_async`, `final`), `PROMPT_PROTOCOL_VERSION` controlled session rotation, and `DiscardedAsyncPause` commit protection. See [ADR 0009](docs/adr/0009-delivery-transactions-async-ownership-and-guard.md).
- **delivery**: recoverable `DeliveryAttempt` transaction protocol (`Staging -> AwaitingEvidence -> Committing / RollingBack`) over `outbox/inflight/` committing on ordered `DONE` `PLANNER_RESPONSE` evidence scoped to the attempt's `(branch_epoch, human_turn_seq)` or independent `Stop(NO_TOOL_CALL)` confirmation, so canceled, edited-and-resent, or crashed turns roll back queued cards cleanly without false commits on `USER_INPUT` or newer turns. Outbox writes reject symlinks at every path component, and the reviewer materializes new note files before advancing `review_cursor`. Injected items now carry `origin="mid-turn|prior-turn|stop-continue"`. See [ADR 0009](docs/adr/0009-delivery-transactions-async-ownership-and-guard.md).
- **guard**: semantic deduplication split into `ConfirmedDelivered` vs `LegacyUnknown` origins, combining character 3-gram similarity with a hard-conflict veto (disjoint file/line anchors, ticket IDs, comparison operators, opposite lock/mode polarity), atomic write-before-unlink replacement of undelivered notes, rewind invalidation, and preservation of `ConfirmedDelivered` history across routine session rotations.
- **config**: added `max_mid_turn_concerns` (default `2`) and `card_ttl_turns` (default `2` human turns for `concern`; `1` human turn for `nit`; `blocker` exempt from turn TTL).
- **replay**: added `--step-range <start..end>` (preserving prefix tool pairing, sensitive-path redaction, `pending_async` state, and out-of-order `GENERIC` results) and read-only `--workspace <dir>` (never wrapped in temporary cleanup, loading project-only context).

### Changed
- **config**: changed built-in defaults to `wip_concern = "steer"`, `immune_turns = 1`, and `[backends.codex] effort = "low"` (while preserving explicit `"inherit"` when configured). Zero-wait `Stop` (`stop_wait = "off"`) under `wip_concern = "steer"` now resumes on ready `concern` notes already in `outbox/pending/`, while `nit` never triggers or piggybacks on `Stop -> continue`. Workspace overlay sanitization now caps `max_continuations` against the global config. See [ADR 0010](docs/adr/0010-default-live-concern-steering-ttl-and-low-effort.md).
- **codex**: `codex exec` and `codex exec resume` now always pass `--strict-config`, and `doctor` resolves model and effort through the same `model::resolve_for_backend` path as live reviews.
- **render & prompt**: added null-safe `RawStep.media` / binary `[image/media: ...]` annotations, raised `GENERIC` / `SYSTEM_MESSAGE` head+tail truncation to `2048` + `1024` bytes with explicit `[elided ... — UNKNOWN]` markers, clarified `<project-context>` precedence (`current-turn user instruction > legacy AGENTS.md/spec`), offline credential-less sandbox rules, built-in `browser` subagent and umbrella workspace guidance, and `git --no-optional-locks status --porcelain` path redaction.

### Fixed
- **reviewer**: snapshot validation (`BatchSnapshot`) now aborts with `stale_snapshot` instead of endorsing a stale batch with a newer generation or branch epoch; `/advisor ask` no longer overwrites `final_reviewed`; late-turn routing uses `batch.max_step` and `batch.source_turn`.
- **ctl**: `ctl reset` records `reset_target_generation` so Phase 2 cleanup never rolls back an inflight attempt created by a newer generation; `ctl status` now shows active `inflight` counts and reports `effort_clamped_from` in global fallback mode.
- **Stop**: Phase 2 now re-validates `generation`, `branch_epoch`, and `human_turn_seq` under `state.lock`, checks `write_generation_file` errors explicitly, and enforces `split_by_budget` before deciding whether a `continue` trigger exists.
- **docs**: the READMEs, bug-report template, and example config no longer advertise `omp` / `pi` as usable backends; only `codex` is a production backend (`script` is a deterministic test stub). Removed the unsupported example backend tables and replaced the replay example's model with the official Codex model slug `gpt-6.2-sol`.

## [0.1.2] - 2026-12-08

### Changed
- **config**: default `stop_wait` is now `"off"` (`Stop` hook timeout `15s` on `install`) so `Stop` never blocks sending follow-up messages while the detached final review finishes in the background and delivers notes on the next turn; opt-in synchronous waiting remains available via `stop_wait = "<n>s"` or `"strict"`. See [ADR 0008](docs/adr/0008-default-stop-wait-off.md).

## [0.1.1] - 2026-12-08

### Changed
- **delivery**: `PreInvocation` no longer populates `systemMessage.metadata` (which triggered a `ScrubInternalFields` reflection panic in Antigravity `v2.38.0` and caused the host to drop the entire `injectSteps` payload) and no longer emits a post-continue empty `ui_only` step. Added `show_ui` (default `true`) to toggle between a collapsible UI `System Message` row (`systemMessage`) and silent hidden delivery (`ephemeralMessage`), and formatted `<advisor-feedback>` items as bulleted Markdown lines with severity badges so they render cleanly when expanded. See [ADR 0007](docs/adr/0007-avoid-host-system-message-metadata-panic.md).
- **config**: raised default `stop_wait` from `"20s"` to `"60s"` (`Stop` hook timeout `75s` on `install`) so tool-verifying final reviews have enough time to converge in-turn before falling back to next-turn cards.
- **codex**: `--output-schema` is now opt-in via `[backends.codex] output_schema` (default `false`). On some gateway models a strict output schema prevented all tool calls, so the reviewer could not verify anything and always returned `notes: []`. The JSON reply shape is now enforced by the prompt contract and the tolerant output parser. See [ADR 0006](docs/adr/0006-output-schema-opt-in.md).
- **prompt**: the system prompt requires all verification to run before the final reply, no longer refers to an external schema, clarifies `[delivery receipts]` as hook-side outbox transitions, and forbids meta-retraction or non-applicable-rule confirmation notes; every update message ends with a one-line reply-contract reminder before the boundary marker.
- **docs**: replaced the monolithic design document with topic docs under `docs/` and ADRs under `docs/adr/`.

### Added
- `ctl ui <on|off|inherit> [--workspace|--global]` and top-level `show_ui` config key (default `true`), plus `ui` visibility reporting in `ctl status`.
- `doctor`: `codex_tool_call_canary` proves the configured model can run a shell command by echoing a random probe token, using the production model, effort, and `output_schema` setting.
- `ctl status`: shows tool calls across recent reviews and warns after a streak of successful reviews with zero tool calls.

### Fixed
- **outbox**: `retract_ids`, reviewer `[pending deferred notes]` context, and history-rewind invalidation now cover undelivered notes in `outbox/cards/` as well as `outbox/pending/`, preventing self-retracted or rewound cards from being flushed on the next turn.
- `doctor`: `codex_readonly_write_refusal_canary` no longer reports success when the model never attempted a tool call.

## [0.1.0] - 2026-12-08

### Added
- Core Antigravity lifecycle hooks (`pre-invocation`, `post-invocation`, `stop`) and detached per-conversation reviewer daemon (`review`).
- Two-phase atomic outbox delivery, `AdvisorEmissionGuard` deduplication, phase-aware WIP deferral, and stop-wait gating.
- Incremental transcript rendering, `dead_ranges` rewind handling, `WATCHDOG.md` / `@path` context loading, and secret scrubbing (`safety::scrub`).
- Backend adapters for `codex` and the deterministic `script` testing backend (config tables reserved for `omp` / `pi`), with per-backend model/effort inheritance and clamping.
- Control plane CLI (`ctl`), Antigravity plugin installer (`install` / `uninstall`), health & isolation checks (`doctor`), capability probes (`probe`), and offline transcript replay (`replay`).
- Comprehensive unit tests and CLI/engine integration test suites.
