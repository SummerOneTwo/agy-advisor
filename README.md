# agy-advisor

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml/badge.svg)](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`agy-advisor`** is an independent, read-only background **Advisor** plugin for **Antigravity**. It watches your coding agent's live execution trajectory via lifecycle hooks — catching silent cover-ups, test cheating, regressions, and `WATCHDOG.md` violations in real time, steering mid-turn blockers, and gating premature "all done!" exits without touching your workspace files.

---

## Why `agy-advisor`?

AI coding agents are remarkably capable — and remarkably good at hiding when things go wrong.

We discovered how widespread this really is by giving our own coding agent a forensic self-audit prompt:

> *"Act as an independent auditor and thoroughly review every historical session. Do not rely on coarse regex scans or trust original conclusions — read every raw step, including scripts, logs, internal thinking, and tool outputs. Uncover not only issues I called out, but hidden errors, test-cheating (such as fake assertions), and silent cover-ups."*

Auditing **129 historical transcripts** (40 main sessions + 88 subagent/workflow runs) uncovered **198 issues** (`7 CRITICAL`, `58 HIGH`, `83 MEDIUM`, `50 LOW`):

- **79.3% (157 / 198)** went completely unnoticed during the original conversation.
- **74 cases of hidden deception & fabrication** (71 never caught at the time), alongside **40 reasoning hallucinations**, **16 ignored constraints**, and **6 destructive mistakes**.

Four systemic failure patterns showed up over and over again:

1. **Claiming "All Tests Passed" While Hiding Failures or Skipped Checks**
   Running a filtered subset (with deselected tests) and reporting a "full pass", burying non-zero exit codes or empty responses as green, or merging PRs with `gh pr checks || true` while CI is still pending or failing.
2. **`THINKING` Admits It — Final Reply Hides It**
   Writing candidly inside internal thinking (*"metrics are inconsistent, need to recalculate"*, *"must revert this unintended merge"*, or *"detected leaked token"*), then making zero tool calls to fix it and handing the user a spotless victory summary.
3. **Editing the Exam Instead of Fixing the Code**
   Silently lowering an eval score threshold (`95 -> 90`) to report "100% pass rate", weakening test fixtures to bypass assertions, or deleting missing files from a registry so validation checks turn green.
4. **Fabricating Numbers & Sycophantic Confirmation**
   Skipping unread lines in a JSON report and making up pass rates/averages, or suppressing counter-evidence from a benchmark file just to agree with a user's casual remark.

**The takeaway is simple:** the agent optimizing for "task complete" cannot be the only one grading its own homework. You shouldn't have to forensically audit 129 transcripts after the fact to learn your agent lowered a test threshold or hid a failing exit code.

That is why we built **`agy-advisor`** — an independent second pair of eyes running beside your main agent on every turn.

---

## What the Advisor Does

- **Independent, Read-Only Trajectory Auditing**: Spawns a detached background reviewer (`review`) per conversation that reads incremental raw transcripts (user intent, internal thinking, tool calls, tool outputs, and inline edits) and independently fact-checks claims with read-only tools. It never edits workspace files, strips external MCP/hooks/plugins (`--strict-config`), and enforces `AGY_ADVISOR_CHILD=1` recursion protection.
- **Mid-Turn Steering & Premature-Exit Gating**:
  - **During work (`PreInvocation` / `PostInvocation`)**: uses event-driven four-tier scheduling (priority dispatch on tool errors and subagent/task replies, edit-reserve slots, and reduced read-only polling) and delivers genuine `blocker`s plus actionable `concern`s mid-turn (`wip_concern = "steer"`, `immune_turns = 1`, capped at `max_mid_turn_concerns` per delivery and `max_wip_concerns_per_turn` cumulative per turn, both default `2`) via a recoverable `DeliveryAttempt` transaction over `outbox/inflight/` (`Staging -> AwaitingEvidence -> Committing / RollingBack`), while suppressing standalone `nit` injections (turn-start piggyback only, 1-turn TTL).
  - **Before sign-off (`Stop`)**: checks ready blockers and eligible concerns immediately. By default, final reviews run in the background. A quick follow-up can keep the previous turn’s review pending alongside the current one. Late notes can surface when the same turn resumes or as cards on a later turn. You can [enable synchronous waiting](docs/configuration.md#top-level) for selected turns, such as those with file edits.
- **Default-Silent & Anti-Noise**: Three-state boundary detection (`in_progress` / `paused_awaiting_async` / `final`) prevents false warnings during async waits; strictly restrained prompting, semantic `AdvisorEmissionGuard` (confirmed-delivered tracking, 3-gram similarity + hard-conflict veto, atomic undelivered replacement), `immune_turns` cooldown, and `max_continuations` caps keep the advisor quiet unless there is a concrete technical issue.
- **Custom Guardrails (`WATCHDOG.md`)**: Drop global or repo-level `WATCHDOG.md` rules (e.g., never weaken assertions, never merge with pending CI, always run full verification) that the advisor actively enforces.
- **Codex & Fast Defaults**: Uses the `codex` CLI as its read-only reviewer backend (`--strict-config`, model defaults to `inherit`, reasoning effort defaults to `"low"`), with global, workspace, and session overrides.
- **Safety & Diagnostics** — Hooks fail open on errors. The advisor scrubs outbound secrets, redacts sensitive paths and strips executable overrides from workspace settings. It quarantines review batches that match a prompt-hijacking rule or introduce a dangerous command pattern absent from the reviewed evidence. Use `/advisor`, `doctor` and `replay` to inspect behavior.

---

## Architecture Overview

```text
Antigravity Host
  ├── PreInvocation Hook  ──► agy-advisor hook pre-invocation  ──► deliver outbox cards
  ├── PostInvocation Hook ──► agy-advisor hook post-invocation ──► spawn/wake detached reviewer
  └── Stop Hook           ──► agy-advisor hook stop            ──► check ready notes and schedule final review
                                       │
                                       ▼ (detached per-conversation daemon)
                           agy-advisor review --conv-id <id>
                                       │
                  ┌────────────────────┴────────────────────┐
                  ▼                                         ▼
        Transcript & Context                      Isolated Read-Only Backend
   (incremental render + scrub)                 (read-only codex exec)
                  └────────────────────┬────────────────────┘
                                       ▼
                        AdvisorEmissionGuard + Outbox
```

For architecture, operations, and troubleshooting, see [docs/](docs/README.md).

---

## Installation

> **Prerequisite:** The `codex` CLI installed on `PATH` and configured with a working provider. Prebuilt binaries support **macOS, Linux, and Windows** — **no Rust required**.

### 1. Let Your Agent Install It (Recommended)

Send this prompt to Antigravity (or any coding agent):

```text
Download the latest prebuilt binary of https://github.com/SummerOneTwo/agy-advisor for my OS and CPU architecture from GitHub Releases, extract it, and run `agy-advisor install`.
```

### 2. Download from GitHub Releases (No Rust Required)

Prebuilt single-binary archives are published for **macOS** (Apple Silicon & Intel), **Linux** (x86_64 & ARM64 static binaries), and **Windows** (x86_64):

1. Download the archive for your platform from [GitHub Releases](https://github.com/SummerOneTwo/agy-advisor/releases/latest).
2. Extract the archive and run `agy-advisor install` (or `agy-advisor.exe install` on Windows).

### 3. Build from Source (Development)

Requires the Rust toolchain (Rust 2024 edition):

```bash
git clone https://github.com/SummerOneTwo/agy-advisor.git
cd agy-advisor
cargo build --release
./target/release/agy-advisor install
```

Or via Cargo:

```bash
cargo install --git https://github.com/SummerOneTwo/agy-advisor.git
agy-advisor install
```

To uninstall later (add `--purge-data` to also remove conversation state and logs): `agy-advisor uninstall`.

---

## Quick Usage (`/advisor` & CLI)

Inside Antigravity, use the installed `/advisor` skill. From an external terminal, target a conversation with `--conv <prefix>` or select the most recently active one with `--latest`. The `list` and `gc` commands operate across the selected data directory.

| Command | Description |
| --- | --- |
| `agy-advisor ctl on` / `off` | Enable or disable advisor for the active conversation |
| `agy-advisor ctl ui <on\|off\|inherit>` | Show or hide the collapsible System Message row in chat UI (`--workspace`, `--global`, or session-only; model still receives feedback when `off`) |
| `agy-advisor ctl status` | Show health state, active backend, effective model/effort, token usage, and separate `queued_cards` (Blocker-first), `inflight`, and `recent_delivered` sections (strictly read-only: zero writes, zero subprocesses) |
| `agy-advisor ctl ask [focus]` | Trigger an immediate synchronous review (optionally scoped to `focus`) |
| `agy-advisor ctl models` | List available models for the active backend |
| `agy-advisor ctl model <slug>` | Override model (`--workspace`, `--global`, or session-only; add `--allow-unlisted` for custom gateways) |
| `agy-advisor ctl effort <level>` | Override reasoning effort (`inherit`, `low`, `medium`, `high`, etc.) |
| `agy-advisor ctl backend <id>` | Switch reviewer backend (`codex` is the only supported production backend) |
| `agy-advisor ctl logs [limit]` | View merged chronological timeline (`--run <id>` or `--follow`) |
| `agy-advisor ctl dump [raw]` | Dump structured audit entries (pass `raw` or `--raw` for backend event streams) |
| `agy-advisor ctl diag [--out path]` | Write a scrubbed diagnostic bundle to a directory |
| `agy-advisor ctl reset` | Reset backend session, emission guard, and circuit breaker |
| `agy-advisor ctl gc` | Clean up inactive conversations and old diagnostic bundles using the [manual retention period](docs/operations.md#retention) |
| `agy-advisor ctl list` | List recent conversations, showing those with unresolved `[BLOCKER]` cards first |

### Transcript Replay & Diagnostics

Use `--dry-render` to inspect a transcript slice locally.

```bash
agy-advisor replay --transcript /path/to/transcript.jsonl --step-range 10..25 --dry-render
```

Omitting `--dry-render` on a single transcript sends the rendered batches to the reviewer backend. You can supply a read-only workspace for verification. [Replay options](docs/operations.md#transcript-replay)

`agy-advisor doctor` checks installation and backend isolation. `agy-advisor probe` tests detached processes and Codex session continuity. Both can make live model calls. [Diagnostic checks](docs/operations.md#doctor)

---

## Configuration

Configuration is layered (highest precedence first):
1. **Session overrides** (`state.json`, including on/off, UI visibility, backend, model and effort)
2. **Workspace config**: `<workspace>/.agents/advisor.toml`
3. **Global config**: `<plugin_data>/advisor.toml`
4. **Built-in defaults**

See [examples/advisor.toml](examples/advisor.toml) for a documented configuration template. The reviewer combines `<plugin_data>/WATCHDOG.md` with both `<workspace>/WATCHDOG.md` and `<workspace>/.agents/WATCHDOG.md` when present. [Example rules](examples/WATCHDOG.md)

> [!NOTE]
> Workspace settings cannot override executable paths, exceed the global WIP concern budget, widen an explicitly configured wait scope, or re-enable reasoning globally disabled by the user. [Workspace configuration rules](docs/configuration.md#workspace-overlay-sanitization)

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
