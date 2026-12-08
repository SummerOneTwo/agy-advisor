# agy-advisor

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml/badge.svg)](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`agy-advisor`** is a background, read-only trajectory advisor plugin for **Antigravity**. It monitors an active coding agent's execution trajectory asynchronously via lifecycle hooks, detects regressions, incomplete verifications, or `WATCHDOG.md` violations, steers mid-turn blockers, and gates premature completion without modifying workspace files.

---

## Key Features

- **Zero-Interference Read-Only Reviewer**: Runs as a detached background daemon (`review`) per conversation with output-only quarantine, strict `--strict-config` / tool-restriction isolation, and `AGY_ADVISOR_CHILD=1` recursion protection.
- **Phase-Aware Delivery & Stop Gating**:
  - `PreInvocation` / `PostInvocation` hooks surface relevant findings at step boundaries via an atomic two-phase outbox (`pending` -> `inflight` -> `done`).
  - `Stop` hook waits briefly (`stop_wait = "20s"` by default) for in-flight reviews on tool/mutation turns and blocks premature exits when findings meet `continue_severity` (default: `concern`).
- **Deduplication & Noise Control**: `AdvisorEmissionGuard` normalizes and deduplicates repeated advisories, defers work-in-progress concerns (`wip_concern = "defer"`), and enforces `max_continuations` and `immune_turns`.
- **Multi-Backend & Inherit-First Models**: Supports `codex`, `omp`, `pi`, and deterministic `script` backends. Defaults to `inherit` so model and reasoning effort follow your backend's live configuration, with per-backend overrides at global, workspace, and session layers.
- **Secret Scrubbing & Workspace Sandboxing**: Redacts API keys, tokens, PEM blocks, and sensitive paths (`redact_path_globs`) before sending transcripts or exporting diagnostics; strips executable overrides (`backends.*.bin`, `backends.script.spec_path`) from untrusted workspace configs.
- **Observability, Doctor & Offline Replay**: Built-in timeline logs, scrubbed diagnostic bundle export (`ctl diag`), end-to-end isolation checks (`doctor`), and offline transcript replay (`replay`).

---

## Architecture Overview

```text
Antigravity Host
  ├── PreInvocation Hook  ──► agy-advisor hook pre-invocation  ──► deliver outbox cards
  ├── PostInvocation Hook ──► agy-advisor hook post-invocation ──► spawn/wake detached reviewer
  └── Stop Hook           ──► agy-advisor hook stop            ──► wait & gate premature completion
                                       │
                                       ▼ (detached per-conversation daemon)
                           agy-advisor review --conv-id <id>
                                       │
                  ┌────────────────────┴────────────────────┐
                  ▼                                         ▼
        Transcript & Context                      Isolated Read-Only Backend
   (incremental render + scrub)                 (codex / omp / pi / script)
                  └────────────────────┬────────────────────┘
                                       ▼
                        AdvisorEmissionGuard + Outbox
```

For full architectural details, see [docs/DESIGN.md](docs/DESIGN.md).

---

## Installation

### Prerequisites

- Rust toolchain (`rustc` / `cargo`, Rust 2024 edition)
- At least one supported reviewer backend installed on `PATH` (default: `codex`)

### Build & Install Plugin Bundle

```bash
git clone https://github.com/SummerOneTwo/agy-advisor.git
cd agy-advisor
cargo build --release

# Install binary, hooks.json, plugin.json, and /advisor skill into Antigravity plugins dir
./target/release/agy-advisor install
```

Or install directly via Cargo:

```bash
cargo install --git https://github.com/SummerOneTwo/agy-advisor.git
agy-advisor install
```

Verify installation and backend isolation:

```bash
agy-advisor doctor
```

To uninstall (add `--purge-data` to also remove conversation state and logs):

```bash
agy-advisor uninstall
```

---

## Quick Usage (`/advisor` & CLI)

Inside Antigravity, use the installed `/advisor` skill, or invoke `agy-advisor ctl` directly:

| Command | Description |
| --- | --- |
| `agy-advisor ctl on` / `off` | Enable or disable advisor for the active conversation |
| `agy-advisor ctl status` | Show health state, active backend, effective model/effort, token usage, and recent findings |
| `agy-advisor ctl ask [focus]` | Trigger an immediate synchronous review (optionally scoped to `focus`) |
| `agy-advisor ctl models` | List available models for the active backend |
| `agy-advisor ctl model <slug>` | Override model (`--workspace`, `--global`, or session-only; add `--allow-unlisted` for custom gateways) |
| `agy-advisor ctl effort <level>` | Override reasoning effort (`inherit`, `low`, `medium`, `high`, etc.) |
| `agy-advisor ctl backend <id>` | Switch backend (`codex`, `omp`, `pi`, `script`) |
| `agy-advisor ctl logs [limit]` | View merged chronological timeline (`--run <id>` or `--follow`) |
| `agy-advisor ctl dump [raw]` | Dump structured audit entries (pass `raw` or `--raw` for backend event streams) |
| `agy-advisor ctl diag [--out path]` | Export a secret-scrubbed diagnostic archive |
| `agy-advisor ctl reset` | Reset backend session, emission guard, and circuit breaker |
| `agy-advisor ctl gc [--days 14]` | Clean up inactive conversations and old diagnostic bundles |
| `agy-advisor ctl list` | List recent advisor conversations (`--conv <prefix>` / `--latest` supported on all `ctl` commands) |

### Offline Replay & Host Probes

```bash
# Dry-render transcript without calling an LLM backend
agy-advisor replay --transcript /path/to/transcript.jsonl --dry-render

# Evaluate a different backend/model offline
agy-advisor replay --transcript /path/to/transcript.jsonl --backend codex --model openai/gpt-5

# Inspect host/backend capabilities
agy-advisor probe
```

---

## Configuration

Configuration is layered (highest precedence first):
1. **Session overrides** (`state.json`, managed via `ctl model` / `ctl effort` / `ctl backend`)
2. **Workspace config**: `<workspace>/.agents/advisor.toml`
3. **Global config**: `<plugin_data>/advisor.toml`
4. **Built-in defaults**

See [examples/advisor.toml](examples/advisor.toml) for a documented configuration template and [examples/WATCHDOG.md](examples/WATCHDOG.md) for custom project watchdog rules (place at `<workspace>/.agents/WATCHDOG.md` or `<plugin_data>/WATCHDOG.md`).

> [!NOTE]
> For security, workspace `.agents/advisor.toml` files cannot override executable paths (`backends.*.bin`, `backends.script.spec_path`) or re-enable `include_reasoning` if globally disabled.

---

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for contributor guidelines and repository invariants.

---

## License & Acknowledgments

- Licensed under the [MIT License](LICENSE).
- Prompt architecture, phase-aware delivery semantics, `AdvisorEmissionGuard` deduplication, and read-only quarantine design are adapted from [`can1357/oh-my-pi`](https://github.com/can1357/oh-my-pi) — see [NOTICE](NOTICE).
