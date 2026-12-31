# Architecture

agy-advisor brings an [oh-my-pi](https://github.com/can1357/oh-my-pi) (omp) style **advisor** to Antigravity. An independent, read-only reviewer agent watches the primary agent's trajectory: user requests, reasoning, tool calls and results, edit excerpts, background-task output. It can check suspicions in a read-only sandbox, and it sends short, actionable notes back by severity. Notes arrive as step-level interjections, as a completion gate at `Stop`, or as cards for the next turn. Project rules (`AGENTS.md`) and `WATCHDOG.md` focus items steer what it looks for.

## Goals and non-goals

**Goals**
- Catch premature "done", thin verification, drift from the user's ask, and wrong-direction work while the agent is still working.
- Never harm the host: hooks are fast, fail open, and never take part in permission decisions.
- Stay quiet by default: speak only about concrete technical risk, with deduplication and a budget on how many notes go out.
- Pluggable reviewer backends, with independent model and effort selection that inherits the backend's own defaults.
- Usable on macOS, Windows and Linux.

**Non-goals**
- Enforcing anything. Notes are advice that the primary agent weighs.
- Writing code or changing files. The reviewer is strictly read-only.
- Interrupting a single running tool. Notes land between steps.
- Reviewing subagent conversations (off by default).

## How omp concepts map onto Antigravity

| omp advisor | agy-advisor | Gap and mitigation |
|---|---|---|
| Trajectory deltas at each loop boundary | Incremental reads of `transcript.jsonl` (full edit args taken from `transcript_full.jsonl` by line) | The format is undocumented, so it is isolated in one adapter with lag and corruption fallbacks ([host-integration.md](./host-integration.md)). |
| Reviewer with persistent, append-only context | Backend `SessionHandle` (Codex: `exec -p agy-advisor resume <thread>`) | Receipts, reconcile notes and rotation keep its memory consistent. |
| Read-only evidence gathering | Backend-native read-only mode (Codex read-only sandbox) | `doctor` proves writes are refused and tools actually run. |
| Blocker interjection + visible notice | `PreInvocation` `injectSteps` (`systemMessage` collapsible row, or `ephemeralMessage` when `show_ui = false`) | A running tool cannot be aborted; steps are seconds apart ([ADR 0007](./adr/0007-avoid-host-system-message-metadata-panic.md)). |
| Resume on final notes | `Stop` returns `{"decision":"continue","reason":…}` | `Stop` injects `reason` directly as a system message. |
| Wake an idle loop | No public API | `Stop` can optionally wait for final review. Late notes become cards for a same-turn wake-up or a later human turn. |
| `/advisor` command | Skill + `agy-advisor ctl` | `/advisor` turns are skipped by hooks and by the reviewer. |

## Topology

```mermaid
flowchart LR
  subgraph AGY["Antigravity"]
    PI["PreInvocation"]
    PO["PostInvocation"]
    ST["Stop"]
    SK["/advisor skill"]
  end
  subgraph BIN["agy-advisor (single sync Rust binary)"]
    H["hook"]
    R["review (single-instance daemon)"]
    C["ctl / install / doctor / replay / probe"]
    BE["AdvisorBackend: codex | script"]
  end
  subgraph DATA["data dir"]
    S["state.json, guard.json"]
    O["outbox: pending, inflight, cards, delivered"]
    L["hook / reviewer / advisor .jsonl, run/"]
  end
  T[("transcript.jsonl + transcript_full.jsonl")]
  PI & PO & ST --> H
  SK --> C
  H -- "probe lock, spawn" --> R
  H <--> S
  H -- "two-phase delivery" --> O
  R --> T
  R --> BE
  R -- "guard + quarantine" --> O
  R <--> S
  R --> L
  C <--> S
  C --> BE
```

### Components

| Area | Modules |
|---|---|
| Entry and CLI | [main.rs](../src/main.rs), [lib.rs](../src/lib.rs) |
| Hooks and daemon | [hook.rs](../src/hook.rs) ([lifecycle.md](./lifecycle.md)), [reviewer.rs](../src/reviewer.rs) ([reviewer.md](./reviewer.md)) |
| Outbox and delivery | [outbox.rs](../src/outbox.rs), [delivery.rs](../src/delivery.rs), [guard.rs](../src/guard.rs) |
| Transcript and prompting | [transcript.rs](../src/transcript.rs), [render.rs](../src/render.rs), [context.rs](../src/context.rs), [prompt.rs](../src/prompt.rs), [prompts/](../src/prompts/) |
| Backends and models | [backend/](../src/backend/) ([backends.md](./backends.md)), [model.rs](../src/model.rs) |
| Config, state, safety, logs | [config.rs](../src/config.rs) ([configuration.md](./configuration.md)), [state.rs](../src/state.rs), [safety.rs](../src/safety.rs) ([security.md](./security.md)), [obs.rs](../src/obs.rs) |
| Control plane and tooling | [ctl.rs](../src/ctl.rs), [install.rs](../src/install.rs), [doctor.rs](../src/doctor.rs), [probe.rs](../src/probe.rs), [replay.rs](../src/replay.rs) ([operations.md](./operations.md)) |

### Data flow in one turn

1. `PostInvocation` scans new steps (`sync_transcript`), updates structured `ReviewSignals` and `AwaitingHostStop`, and wakes the detached reviewer via the shared four-tier `evaluate_schedule` policy when eligible.
2. The reviewer reads up to the canonical byte horizon (earliest `Pending FinalTarget` or `meta.byte_offset`), renders new steps with a dynamic `[delivery policy]` line, and invokes the backend.
3. Notes pass `protected_ids`-guarded retraction, output-only quarantine, and semantic emission-guard checks (with raw hard-conflict vetoes and anchor-gated telemetry masking), then land in `outbox/pending/` (or `cards/` if the turn settled or the batch belongs to a prior turn).
4. The next `PreInvocation` injects blockers immediately and steers same-turn concerns under `wip_concern = "steer"` (bounded by `max_mid_turn_concerns`, cumulative `max_wip_concerns_per_turn`, and scoped `immune_turns`); post-settlement same-turn wake-ups rescue live blockers and same-turn cards (`SettledWake`); `nit` only piggybacks at `HumanStart` behind higher-severity notes.
5. At `Stop`, the hook clears matching `AwaitingHostStop`, returns immediately by default (`stop_wait = "off"`), runs a State-First `Stop → continue` transaction on ready blockers or eligible concerns (never on `nit`), and registers a `Pending FinalTarget` in the two-slot window while remaining notes become cards (with provenance-aware turn TTL).

## System invariants

These are enforced in code and must not be broken. [AGENTS.md](../AGENTS.md) lists the ones most relevant to contributors.

1. **Host safety**: every hook fails open (`{}`) behind a silent panic hook. No `PreToolUse` / `PostToolUse`. No network calls in `PreInvocation` / `PostInvocation`. The `Stop` wait is capped at `min(stop_wait, hook timeout − 5 s)`.
2. **Reviewer has no side effects**: read-only backend proven by `doctor`; MCP, hooks, plugins and heavy tools disabled; children get `AGY_ADVISOR_CHILD=1`, which short-circuits `hook` and prevents recursion.
3. **Secrets stay put**: credentials are never copied or passed on argv. All outbound text is scrubbed. Inbound advice is treated as untrusted ([security.md](./security.md)).
4. **Bounded autonomy** limits the advisor to `max_continuations` resumes per human turn, only on normal termination outside plan mode and without a user cancellation. With waiting disabled, eligible ready concerns can trigger continuation under live steering. If a synchronous wait ends without a verified final review, only blockers can trigger it. [Stop rules](./lifecycle.md#stop)
5. **Recoverable delivery** starts with the hook persisting a `DeliveryAttempt` atomically in `state.json` before staging notes in `outbox/inflight/`. A matching `DONE` planner response confirms delivery. A matching normal `Stop` can also confirm a `PreInvocation` delivery. A `Stop` continuation requires its own subsequent planner evidence. [Delivery lifecycle](./lifecycle.md#outbox)
6. **Single reviewer, fixed lock order**: `reviewer.lock → state.lock`. No process spawns or heavy I/O while holding `state.lock`. Hooks probe with a shared non-blocking lock. The reviewer re-checks state after releasing its lock, so wake-ups are never lost.
7. **Causally consistent reviewer memory**: delivery receipts in every update; reconcile notes when a reply was discarded; snapshot validation prevents endorsing stale batches; async pauses (`PausedAwaitingAsync`) avoid false final reviews; rewinds are reported or rotate the session; a review killed mid-flight always rotates the session.

## Key product decisions

- **Stop wait, event-driven scheduling & live steering** ([ADR 0003](./adr/0003-bounded-stop-wait.md), [ADR 0008](./adr/0008-default-stop-wait-off.md), [ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md), [ADR 0011](./adr/0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md)): `stop_wait = "off"` by default, paired with four-tier event-driven scheduling, a two-slot `FinalTarget` window, cumulative `max_wip_concerns_per_turn = 2`, post-settlement wake-up card rescue, opt-in `stop_wait_on = "file_edits"`, and read-only Blocker surfacing in `ctl list` / `ctl status` (no desktop notifications).
- **Subagents** are skipped by default (`subagents = false`). They are detected from their first transcript row.
- **Per-conversation isolation**: all state is keyed by conversation id. Edit excerpts come from the conversation's own transcript, not the shared working tree, so several conversations can work in one workspace.
- **Model & effort selection**: model defaults to `inherit` (following the backend's current model), while Codex reasoning effort defaults to `"low"` for responsive mid-turn reviews (explicit `"inherit"` or any supported rung remains configurable per conversation, workspace, or globally; [backends.md](./backends.md#model-and-effort-selection), [ADR 0010](./adr/0010-default-live-concern-steering-ttl-and-low-effort.md)).
- **No strict output schema by default** ([ADR 0006](./adr/0006-output-schema-opt-in.md)): verification ability matters more than API-enforced JSON.

## Status and future work

Implemented: the three hooks, the reviewer daemon, the Codex and script backends, the full `ctl` surface, `install` / `doctor` / `replay` / `probe`, and CI on all three platforms.

Possible future work:
- additional backends (`omp`, `pi`) using their read-only tool allowlists;
- a long-lived backend process instead of one process per review;
- multiple reviewers driven by a watchdog roster;
- `replay` against a git worktree at a past revision.

Acknowledgements: prompt structure, phase-aware delivery, the emission guard and output-only quarantine are adapted from oh-my-pi (MIT); see [NOTICE](../NOTICE).
