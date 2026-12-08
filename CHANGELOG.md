# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added
- Core Antigravity lifecycle hooks (`pre-invocation`, `post-invocation`, `stop`) and detached per-conversation reviewer daemon (`review`).
- Two-phase atomic outbox delivery, `AdvisorEmissionGuard` deduplication, phase-aware WIP deferral, and stop-wait gating.
- Incremental transcript rendering, `dead_ranges` rewind handling, `WATCHDOG.md` / `@path` context loading, and secret scrubbing (`safety::scrub`).
- Backend adapters for `codex`, `omp`, `pi`, and deterministic `script` testing backend, with per-backend model/effort inheritance and clamping.
- Control plane CLI (`ctl`), Antigravity plugin installer (`install` / `uninstall`), health & isolation checks (`doctor`), capability probes (`probe`), and offline transcript replay (`replay`).
- Comprehensive unit tests and CLI/engine integration test suites.
