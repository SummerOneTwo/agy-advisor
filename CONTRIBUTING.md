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

- **Design alignment**: Review [docs/DESIGN.md](docs/DESIGN.md) and [AGENTS.md](AGENTS.md) before making architectural changes.
- **Formatting & lints**: All PRs must pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- **Security & privacy**:
  - Maintain workspace config sanitization in `src/config.rs` and secret scrubbing in `src/safety.rs`.
  - Never include real credentials, tokens, or personal/internal paths in fixtures or documentation.
- **Tests**: Add unit tests or integration tests (`tests/cli_integration.rs` / `tests/engine_integration.rs`) for behavioral changes. Prefer the deterministic `script` backend for integration tests.
- **Commit style**: Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g., `feat(ctl): ...`, `fix(codex): ...`, `docs: ...`).
