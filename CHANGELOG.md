# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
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
