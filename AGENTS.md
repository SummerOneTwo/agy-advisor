# AGENTS.md

Repository guidance for AI coding agents working in `agy-advisor`.

## 1. Project Overview

`agy-advisor` is a Rust (2024 edition) background read-only trajectory advisor plugin for Antigravity.
Design and operations docs live in [docs/](docs/README.md); start with [docs/architecture.md](docs/architecture.md).

### Module Map

- **Entry & CLI**: [src/main.rs](src/main.rs), [src/lib.rs](src/lib.rs)
- **Lifecycle Hooks & Daemon**: [src/hook.rs](src/hook.rs), [src/reviewer.rs](src/reviewer.rs)
- **Outbox & Delivery**: [src/outbox.rs](src/outbox.rs), [src/delivery.rs](src/delivery.rs), [src/guard.rs](src/guard.rs)
- **Transcript & Prompting**: [src/transcript.rs](src/transcript.rs), [src/render.rs](src/render.rs), [src/context.rs](src/context.rs), [src/prompt.rs](src/prompt.rs), [src/prompts/](src/prompts)
- **Backends & Models**: [src/backend/mod.rs](src/backend/mod.rs), [src/backend/codex.rs](src/backend/codex.rs), [src/backend/script.rs](src/backend/script.rs), [src/model.rs](src/model.rs)
- **Config, State, Safety & Observability**: [src/config.rs](src/config.rs), [src/state.rs](src/state.rs), [src/safety.rs](src/safety.rs), [src/obs.rs](src/obs.rs)
- **Control Plane & Tooling**: [src/ctl.rs](src/ctl.rs), [src/install.rs](src/install.rs), [src/doctor.rs](src/doctor.rs), [src/probe.rs](src/probe.rs), [src/replay.rs](src/replay.rs)
- **Integration Tests**: [tests/cli_integration.rs](tests/cli_integration.rs), [tests/engine_integration.rs](tests/engine_integration.rs)

## 2. Build, Lint, and Test Commands

Always run these checks after editing Rust code:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 3. Critical Invariants (Do Not Break)

1. **Recursion Guard (`AGY_ADVISOR_CHILD`)**:
   - Backend child processes receive `AGY_ADVISOR_CHILD=1`.
   - `hook` mode in [src/main.rs](src/main.rs) short-circuits (`{}`) when `AGY_ADVISOR_CHILD` is set; `review` and `ctl` commands must **never** short-circuit on it.
2. **Read-Only Isolation**:
   - Reviewer backends must remain strictly read-only (`--sandbox read-only` / `--strict-config` / read-only tools) and disable untrusted workspace/global MCP servers.
3. **Workspace Config Sanitization**:
   - Untrusted `<workspace>/.agents/advisor.toml` overlays in [src/config.rs](src/config.rs) must continue stripping executable overrides (`backends.*.bin`, `backends.script.spec_path`), merging `redact_path_globs` additively, and respecting global `include_reasoning = false`.
4. **Secret Scrubbing & Symlink Safety**:
   - Any outbound transcript, context, `WATCHDOG.md` expansion, or `ctl diag` export must pass through [src/safety.rs](src/safety.rs) (`scrub()` and path redaction).
   - File operations in `gc` / `diag` / state persistence must never follow symlinks outside conversation/data roots.
5. **Atomic State & Two-Phase Outbox**:
   - State and outbox transitions (`pending` -> `inflight` -> `done`) rely on atomic temp-file write + sync + rename and flock locks ([src/state.rs](src/state.rs), [src/outbox.rs](src/outbox.rs)). Keep lock ordering consistent to avoid deadlocks.
6. **Hook JSON Contract**:
   - `hook` subcommands must always emit valid JSON on stdout and avoid panicking to stdout/stderr ungracefully (see `install_silent_panic_hook` in [src/main.rs](src/main.rs)).

## 4. Git & Privacy Hygiene

- Never commit work/internal email addresses, real API tokens, credentials, or personal local filesystem paths in code, tests, fixtures, or documentation.
- Check repository-local git identity (`git config user.name && git config user.email`) before committing.

## 5. Documentation

Follow the conventions in [docs/README.md](docs/README.md#documentation-conventions). In short:

- Update the matching topic doc in `docs/` in the same change as the behavior; record non-obvious decisions as a new ADR in `docs/adr/`; add user-visible changes to the `Unreleased` section of `CHANGELOG.md`.
- Never paste prompts, schemas, config templates, defaults, or CLI argument lists into docs — link the source file.
- Code comments reference docs by file (e.g. `see docs/lifecycle.md`), never by section number.
- Docs and fixtures must not contain internal gateway/provider/model names, local machine statistics, conversation ids, or ports; use placeholders (`gateway`, `acme/model-x`, `<conv-id>`).
