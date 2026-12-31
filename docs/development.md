# Development

How to build, test and release agy-advisor, plus the platform-specific details contributors need. Contribution rules are in [CONTRIBUTING.md](../CONTRIBUTING.md); invariants and the authoritative module map are in [AGENTS.md](../AGENTS.md).

## Build and required checks

Rust 2024 edition, single synchronous binary.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All three must pass before a change is merged. [CI](../.github/workflows/ci.yml) checks formatting once and runs Clippy and tests against the lockfile on Linux, macOS and Windows. A new revision cancels the previous run for the same PR. Each push to the main branch gets its own run. CI skips debug symbols and keeps debug assertions enabled.

To try a local build against a real Antigravity install:

```bash
cargo build --release
./target/release/agy-advisor install
./target/release/agy-advisor doctor
```

Use `doctor --data-dir <tmp>` with a copied `advisor.toml` to test config variants without touching your real data directory.

## Binary and dependencies

Each hook starts a new process. Check startup cost and release size when adding dependencies. The [manifest](../Cargo.toml) selects the Unicode features used by the built-in regexes and optimizes the matching engine for throughput. Check both the executable and the compressed release archive when adjusting the build profile. [ADR 0013](./adr/0013-release-size-and-replay-throughput.md)

## Tests

| Layer | Where | Covers |
|---|---|---|
| Unit | `#[cfg(test)]` in each module | Transcript decoding and pairing, dead-range rewind, rendering, guard / quarantine / scrubbing, WATCHDOG confinement, model and effort clamping, config layering and sanitization, outbox two-phase moves, run retention, prompt rendering, codex argument building and canary verdicts. |
| CLI integration | [tests/cli_integration.rs](../tests/cli_integration.rs) | Control commands, retention, diagnostic exports, replay and installation layout. |
| Engine integration | [tests/engine_integration.rs](../tests/engine_integration.rs) | Hook JSON and full lifecycle sequences using the deterministic script backend and an isolated plugin directory. |
| Live checks | `agy-advisor doctor` | Real backend isolation: MCP suppression, tool-call canary, write refusal, JSON output. |
| Transcript replay | [src/replay.rs](../src/replay.rs) | Dry rendering and the local sweep run offline. Single-file evaluation sends rendered batches to the reviewer backend. [Replay modes](./operations.md#transcript-replay) |

Guidelines:
- Use the `script` backend (`AGY_ADVISOR_SCRIPT_SPEC` / `[backends.script] spec_path`) for anything that needs a reviewer in tests. Never call a real model from `cargo test`.
- For concurrency tests, wait for observable markers such as a review prompt or lock release. Verify zero-wait decisions through the hook events that record reviewer scheduling and wait time. Set fixture timestamps directly for retention and ordering tests. The single-threaded admission test measures thread CPU time and checks both sides of the history window. [Engine tests](../tests/engine_integration.rs)
- Fixtures must use neutral data ([docs conventions](./README.md#privacy)).
- The [seeded replay test](../src/replay.rs) generates multilingual transcripts with edits and checks each requested range against the surviving revisions in order. The failing seed and range identify the case to reproduce.

### Quality bar for prompt and delivery changes

Changes to the system prompt, delivery rules or the guard affect noise and usefulness more than correctness. Check them with `replay` on representative transcripts and with a deliberately broken scenario (for example a false completion claim the reviewer can only catch by reading files). Track:
- interrupting notes per human turn (keep it low; silence is preferred);
- the share of concern / blocker notes that are actually valid;
- wrongful `Stop → continue` resumes;
- reviewer tool calls per run: zero across many runs means the reviewer is not verifying ([ADR 0006](./adr/0006-output-schema-opt-in.md)).

## Platform notes

| Concern | macOS / Linux | Windows |
|---|---|---|
| Detached reviewer spawn | `setsid`, stdio to null | `CREATE_NO_WINDOW \| CREATE_NEW_PROCESS_GROUP \| CREATE_BREAKAWAY_FROM_JOB`; std handles are made non-inheritable before spawning so the hook's pipes are not held open |
| Backend process tree | Own process group; terminated with `killpg` (SIGTERM, then SIGKILL) | Spawned with `CREATE_NO_WINDOW` and assigned to a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, falling back to `Child::kill` if assignment fails) so timeouts and preemptions terminate the full process tree |
| PID reuse protection | Process start time via `proc_pidinfo` (macOS) or `/proc/<pid>/stat` (Linux) | Process start time via Win32 `GetProcessTimes` (verified with `GetExitCodeProcess` before `TerminateProcess`) |
| Codex binary | Bundled native binary (`vendor/<triple>/bin/codex` or legacy `codex/codex`) resolved behind the Node wrapper; GUI `PATH` extended | Extended `PATH` covers npm, pnpm, Volta, Scoop, Cargo, Bun, and `.local/bin`; `.cmd` / `.bat` / `.ps1` / `.js` shims resolve directly to native `codex.exe` (`vendor/<triple>/bin/codex.exe` or legacy `codex/codex.exe`) with `\\?\` stripped so arguments never pass through `cmd.exe` |
| Binary upgrade on `install` | Atomic rename of a new inode (overwriting a signed Mach-O in place can get it killed) | Stale `agy-advisor.old*.exe` files are swept best-effort; running `.exe` is renamed to a unique `agy-advisor.old.<pid>.<uuid8>.exe`, the new binary is written via temp-file + `rename` (cleaning up `.tmp.*` on error), and the backup is removed best-effort. `SKILL.md` strips `\\?\` and uses PowerShell `& '...'` call syntax |
| Locks and atomic writes | `flock`-style file locks; temp file + `rename` | Equivalent file locking; file handles closed before `rename` to avoid sharing violations |

Hooks use relative commands (`./bin/agy-advisor` / `bin\agy-advisor.exe`) from the plugin directory. Never assume the host's `cwd` or `PATH` when spawning other tools.

## Packaging and release

- `plugin.json` uses only the fields Antigravity allows (`name`, `displayName`, `version`, `description`). The plugin is installed once globally; workspaces only add `.agents/advisor.toml` and `WATCHDOG.md`.
- The [release workflow](../.github/workflows/release.yml) builds the target matrix on a version tag matching [Cargo.toml](../Cargo.toml). Manual runs produce dry-run artifacts. Native runners check the binary version and both Linux targets undergo static-link checks. Unix archives omit extended attributes and owner names. The workflow uploads the compressed archives directly and verifies checksums before publication.
- Before tagging, move the `Unreleased` entries in [CHANGELOG.md](../CHANGELOG.md) under the new version.

## Host and backend assumptions

The code depends on these external behaviors. If one changes, the listed check should catch it:

| Assumption | Checked by |
|---|---|
| Compact and full transcripts stay line-aligned; tool results pair by `step_index` | transcript / render unit tests; `replay --dry-render` |
| Detached reviewers survive the hook process exiting | engine integration tests (all CI platforms) |
| `Stop` honours `{"decision":"continue"}` and fails open on timeout | engine integration tests; the wait budget is always below the hook timeout |
| Codex accepts `-p <profile>` before `resume`, inline MCP disables, `--strict-config` | `doctor` (`codex_mcp_suppression_canary`, `codex_strict_config_and_schema`) |
| The configured model can call tools under the production output settings | `doctor` (`codex_tool_call_canary`) |
| The read-only sandbox refuses writes | `doctor` (`codex_readonly_write_refusal_canary`) |

## Documentation

Behavior changes update the matching doc in `docs/` and the `Unreleased` changelog in the same PR. Non-obvious decisions get an ADR ([adr/README.md](./adr/README.md)). See the [documentation conventions](./README.md#documentation-conventions).
