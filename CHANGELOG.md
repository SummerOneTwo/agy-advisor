# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **codex**: `--output-schema` is now opt-in via `[backends.codex] output_schema` (default `false`). On some gateway models a strict output schema prevented all tool calls, so the reviewer could not verify anything and always returned `notes: []`. The JSON reply shape is now enforced by the prompt contract and the tolerant output parser. See [ADR 0006](docs/adr/0006-output-schema-opt-in.md).
- **prompt**: the system prompt requires all verification to run before the final reply and no longer refers to an external schema; every update message ends with a one-line reply-contract reminder before the boundary marker.
- **docs**: replaced the monolithic design document with topic docs under `docs/` and ADRs under `docs/adr/`.

### Added
- `doctor`: `codex_tool_call_canary` proves the configured model can run a shell command by echoing a random probe token, using the production model, effort, and `output_schema` setting.
- `ctl status`: shows tool calls across recent reviews and warns after a streak of successful reviews with zero tool calls.

### Fixed
- `doctor`: `codex_readonly_write_refusal_canary` no longer reports success when the model never attempted a tool call.

## [0.1.0] - 2026-12-08

### Added
- Core Antigravity lifecycle hooks (`pre-invocation`, `post-invocation`, `stop`) and detached per-conversation reviewer daemon (`review`).
- Two-phase atomic outbox delivery, `AdvisorEmissionGuard` deduplication, phase-aware WIP deferral, and stop-wait gating.
- Incremental transcript rendering, `dead_ranges` rewind handling, `WATCHDOG.md` / `@path` context loading, and secret scrubbing (`safety::scrub`).
- Backend adapters for `codex` and the deterministic `script` testing backend (config tables reserved for `omp` / `pi`), with per-backend model/effort inheritance and clamping.
- Control plane CLI (`ctl`), Antigravity plugin installer (`install` / `uninstall`), health & isolation checks (`doctor`), capability probes (`probe`), and offline transcript replay (`replay`).
- Comprehensive unit tests and CLI/engine integration test suites.
