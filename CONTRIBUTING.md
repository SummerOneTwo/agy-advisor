# Contributing to agy-advisor

Thank you for your interest in contributing to `agy-advisor`!

## Development Setup

1. Install a recent Rust toolchain (supports Rust 2024 edition).
2. Clone the repository:
   ```bash
   git clone https://github.com/SummerOneTwo/agy-advisor.git
   cd agy-advisor
   ```
3. Run the full verification suite:
   ```bash
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```

## Guidelines

- **Design alignment**: Review [docs/architecture.md](docs/architecture.md), the relevant topic doc in [docs/](docs/README.md), and [AGENTS.md](AGENTS.md) before making architectural changes. Record non-obvious decisions as an ADR in [docs/adr/](docs/adr/README.md).
- **Documentation**: Update the matching doc and the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) with behavior changes; follow the [documentation conventions](docs/README.md#documentation-conventions).
- **Formatting & lints**: All PRs must pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- **Security & privacy**:
  - Maintain workspace config sanitization in `src/config.rs` and secret scrubbing in `src/safety.rs`.
  - Never include real credentials, tokens, or personal/internal paths in fixtures or documentation.
- **Tests**: Add unit tests or integration tests (`tests/cli_integration.rs` / `tests/engine_integration.rs`) for behavioral changes. Prefer the deterministic `script` backend for integration tests.
- **Commit style**: Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g., `feat(ctl): ...`, `fix(codex): ...`, `docs: ...`).
