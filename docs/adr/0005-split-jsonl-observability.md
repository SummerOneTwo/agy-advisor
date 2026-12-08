# 0005. Single-writer split JSONL logs

- Status: Accepted
- Date: 2026-12-08

## Context

Most questions about the advisor are forensic: why didn't a review run, why did `Stop` wait (or not) or resume (or not), why was a note never delivered, why is the backend slow or failing. Hooks and the reviewer daemon run as separate processes at the same time. A single shared log file would need cross-process locking on the hook hot path, and renaming it for rotation on Windows fails with sharing violations while another process has it open.

## Decision

- Split logs by writer. Each conversation has:
  - `hook.jsonl`, written only by hook processes (one append per hook, after `state.lock` is released);
  - `reviewer.jsonl` (events) and `advisor.jsonl` (per-run audit with the disposition of every raw note), written only by the process holding `reviewer.lock`.
  
  `global-error.jsonl` in the data dir catches failures that happen before a conversation is known, and panics from any subcommand.
- Each stream rotates once to `.1` at a size cap. Every hook branch records an `action` and a `reason` code; nothing returns silently.
- Backend run artifacts in `run/` keep two retention rings: the last N normal runs and, separately, the last M failed / timed-out / preempted / quarantined runs. A burst of successes never erases the last failure.
- `ctl logs` merges the streams into one timeline. `ctl diag` exports a scrubbed bundle.

## Consequences

- No locks on the logging path, and no Windows rotation conflicts.
- Readers must merge by timestamp; `ctl logs` does that.
- Reason codes are an informal contract with users debugging from logs. Renaming one should be noted in the changelog.
