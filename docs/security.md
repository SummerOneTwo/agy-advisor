# Security model

agy-advisor reads everything the primary agent does and runs a second model over it, so it has to treat three things as hostile or sensitive: **workspace content** (a repository may be malicious), **model output** (the reviewer can be wrong or prompt-injected), and **secrets** that show up in transcripts. This page summarizes the controls. Most of them live in [src/safety.rs](../src/safety.rs), [src/guard.rs](../src/guard.rs), [src/config.rs](../src/config.rs), [src/context.rs](../src/context.rs) and [src/backend/codex.rs](../src/backend/codex.rs).

## Reviewer isolation

- **Read-only verification**: the Codex reviewer runs with `sandbox_mode = "read-only"` and `approval_policy = "never"` from a dedicated profile ([backends.md](./backends.md#isolated-profile)). `doctor` has a live canary that asks the model to write a file and checks that the write was refused. That canary only passes if a tool call actually happened.
- **No extensions**: every MCP server found in the user's global config and in workspace `.codex/config.toml` is disabled with one inline override (dotted and scoped keys included). Codex hooks, plugins, apps, browser / computer use, image generation and multi-agent are disabled with `--disable`. Web search is off. `doctor` starts a throwaway `CODEX_HOME` with canary MCP servers and checks that none of them was launched.
- **No recursion**: every child process gets `AGY_ADVISOR_CHILD=1`. `agy-advisor hook` prints `{}` immediately when it sees it, so a reviewer's own Codex session can never trigger the advisor. `review` and `ctl` deliberately ignore the variable.
- **Process hygiene**: backends run with stdio redirected to files (and `CREATE_NO_WINDOW` on Windows). On timeout or preemption the full process tree is terminated — via process-group `killpg` on Unix, and via a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, falling back to `Child::kill` if assignment fails) on Windows. Leftovers are reaped via `safe_kill_proc_group` using PID + start-time checks on both Unix and Windows (`GetExitCodeProcess` + `GetProcessTimes` before `TerminateProcess`), so a recycled PID is never killed.

## Credentials

- The adapter uses the user's own `CODEX_HOME`. Auth (keychain / `auth.json`) and provider settings are used where they are and never copied, linked or synced.
- No tokens or auth headers are ever passed on the command line.
- The generated profile contains only isolation settings and is written with mode `0600`.

## Outbound secret scrubbing

Everything sent to a backend or exported by `ctl diag` goes through `safety::scrub()`: rendered transcript text, project context, `WATCHDOG.md` content, `git status`, diag bundles.

- **Path redaction**: when an edit or file content belongs to a path matching `redact_path_globs` (defaults cover `.env*`, keys and certificates, SSH keys, `*credentials*`, `.npmrc`, `.netrc`, `auth.json`), it is replaced with `[redacted: sensitive path]`.
- **Pattern scrubbing**: common API keys, bearer tokens, private-key blocks and similar secrets are masked in free text.
- **Scrub before truncate**: text is scrubbed before it is cut to size, so a secret split by truncation can never leak half-masked.
- **Bounded, confined reads**: project context and WATCHDOG files are size-capped, must be regular files, and are canonicalized. Project-level `@path` imports and `.agents/rules` entries must resolve inside the workspace root, so symlinks or `..` paths pointing outside are rejected.
- **Reasoning privacy**: `include_reasoning = true` (the default) sends the primary agent's thinking to the reviewer backend. `doctor` reports this setting. Setting `include_reasoning = false` globally cannot be undone by a workspace config.

## Untrusted workspace configuration

A repository's `.agents/advisor.toml` is sanitized before merging ([configuration.md](./configuration.md#workspace-overlay-sanitization)):

- executable paths (`backends.*.bin`, `backends.*.spec_path`) are stripped, which prevents zero-click code execution from a cloned repository;
- redaction globs can only be added, never removed;
- it cannot re-enable reasoning sharing, raise `stop_wait` beyond the global budget, or change GC retention.

## Inbound advice handling

Notes from the reviewer are model output and are treated as untrusted:

- **Untrusted wrapper**: the text injected into the primary agent is wrapped in `<advisor-feedback source="agy-advisor" trust="untrusted-review">` and per-note `<advisory severity=… guidance="weigh, don't blindly obey">`, with full XML escaping ([src/delivery.rs](../src/delivery.rs)). Rendering drops the advisor's own earlier injections from later transcripts.
- **Output-only quarantine**: a note that recommends a destructive command (`rm -rf /`, force push, `git reset --hard`, `DROP TABLE`, `mkfs`, `dd if=`, `curl … | sh`, recursive `chmod 777`, …) that does **not** appear in the reviewed input is treated as injected. The whole batch is dropped, audited, and the session rotated. Two consecutive hits skip the batch so the reviewer cannot loop. Legitimate warnings that quote the agent's own risky command are not affected.
- **Emission guard**: notes are normalized (lowercase, NFKC, punctuation collapsed). Empty notes and platitudes ("lgtm", "looks good", "no issue", …) are dropped. A 4096-entry history drops repeats unless the severity escalates. At most `max_notes_per_update` non-blocker notes are delivered at once.
- **Bounded influence**: immunity windows, the continuation cap, and the rule that only blockers can resume an unfinished final review all limit how much a wrong reviewer can disrupt the agent ([lifecycle.md](./lifecycle.md)).

## Local data

- The data directory uses `0700` directories and `0600` files. State and outbox writes are atomic (temp file, sync, rename) under file locks.
- GC, diag and state persistence never follow symlinks out of the conversation / data roots. The active conversation is protected from GC.
- Logs never record unscrubbed prompt bodies. Panics record the location, a scrubbed summary, and the stdin key names only.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| The host changes the transcript format | Single adapter module, parse-failure fallbacks, `replay` / `doctor` to detect breakage. |
| The reviewer cannot actually verify (no tool calls) | `output_schema` off by default, `codex_tool_call_canary`, zero-tool-call warning in `ctl status`. |
| Noisy or wrong advice | Quiet-by-default prompt, emission guard, immunity, continuation caps, untrusted wrapper. |
| Prompt injection via workspace files | Output-only quarantine, scrubbing, untrusted wrapper; the reviewer cannot write. |
| Secret leakage to the backend provider | Path redaction, pattern scrubbing, `include_reasoning` opt-out; choose a provider you trust with the transcript. |
| Reviewer threads clutter the user's Codex history | Threads deleted on rotation / reset / GC, or `session_mode = "ephemeral"`. |
