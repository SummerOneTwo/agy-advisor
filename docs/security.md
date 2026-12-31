# Security model

agy-advisor reads everything the primary agent does and runs a second model over it, so it has to treat three things as hostile or sensitive: **workspace content** (a repository may be malicious), **model output** (the reviewer can be wrong or prompt-injected), and **secrets** that show up in transcripts. This page summarizes the controls. Most of them live in [src/safety.rs](../src/safety.rs), [src/guard.rs](../src/guard.rs), [src/config.rs](../src/config.rs), [src/context.rs](../src/context.rs) and [src/backend/codex.rs](../src/backend/codex.rs).

## Reviewer isolation

- **Read-only verification**: the Codex reviewer runs with `sandbox_mode = "read-only"` and `approval_policy = "never"` from a dedicated profile ([backends.md](./backends.md#isolated-profile)). `doctor` has a live canary that asks the model to write a file and checks that the write was refused. That canary only passes if a tool call actually happened.
- **No extensions**: every MCP server found in the user's global config and in trusted ancestor workspace `.codex/config.toml` files is disabled with one inline override (dotted and scoped keys included). Codex extensions, hooks, plugins, apps, browser/computer use, image generation, multi-agent, and per-binary probed memory/timestamp isolation controls are disabled per invocation over a static minimal profile (exact flags and probing logic live in [src/backend/codex.rs](../src/backend/codex.rs); see [backends.md](./backends.md#isolated-profile)). Web search is off. `doctor` runs both an offline `codex_resume_strict_config_canary` (always, including under `--skip-live-canary` and `ctl diag`) and `codex_mcp_suppression_canary` in throwaway `CODEX_HOME` directories to prove none of the canary MCP servers launch.
- **No recursion**: every child process gets `AGY_ADVISOR_CHILD=1`. `agy-advisor hook` prints `{}` immediately when it sees it, so a reviewer's own Codex session can never trigger the advisor. `review` and `ctl` deliberately ignore the variable.
- **Process hygiene**: backends run with stdio redirected to files (and `CREATE_NO_WINDOW` on Windows). On timeout or preemption the full process tree is terminated — via process-group `killpg` on Unix, and via a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, falling back to `Child::kill` if assignment fails) on Windows. Leftovers are reaped via `safe_kill_proc_group` using PID + start-time checks on both Unix and Windows (`GetExitCodeProcess` + `GetProcessTimes` before `TerminateProcess`), so a recycled PID is never killed.

## Credentials

- The adapter uses the user's own `CODEX_HOME`. Auth (keychain / `auth.json`) and provider settings are used where they are and never copied, linked or synced.
- No tokens or auth headers are ever passed on the command line.
- The generated profile contains only isolation settings and is written with mode `0600`.

## Outbound secret scrubbing

Everything sent to a backend or exported by `ctl diag` goes through `safety::scrub()`: rendered transcript text, project context, `WATCHDOG.md` content, `git status`, re-injected pending/inflight notes and delivery receipt details ([src/prompt.rs](../src/prompt.rs)), and diag bundles.

- **Unified whole-call path redaction & sensitive path protection**: candidate paths are extracted across unified `PATH_ARG_KEYS` plus `apply_patch` patch headers (including both `---` old and `+++` new unified diff paths, even when `***` headers also appear) in [src/render.rs](../src/render.rs) and evaluated by `is_sensitive_candidate_path` **before** constructing `ToolRef` or ledger/modified-path metadata — checking the raw logical path, lexically normalized path (collapsing `..` and slashes), workspace-relativized path (so workspace-relative globs match absolute workspace paths consistently), canonicalized path (or canonicalized parent), and symlink target chains (up to 8 hops, catching dangling symlinks) against `redact_path_globs` (`default_redact_globs()` in [src/config.rs](../src/config.rs)). Sensitivity is enforced **per tool call** (if any target in an edit or `apply_patch` call is sensitive, the entire call is redacted to `[redacted: sensitive path]` with error snippets suppressed and zero sibling paths persisted in `ToolRef.display_path`, `ToolRef.summary`, `ReviewCursor.turn_modified_paths`, or newly written `state.json`). `display_path` is re-checked on render in case globs or symlinks changed after the tool call, opaque `run_command` shell strings rely on pattern scrubbing (`safety::scrub()`), and `ctl diag` re-scrubs copied `state.json` fields against current `redact_path_globs`.
- **Digest boundary safety placeholders**: when `build_structured_digest` scans a clipped history window (or encounters a pairing eviction), raw step content is emitted only once non-control state is proven by one of three trusted sources: a `USER_INPUT` inside the window, verified single-turn continuity at `before_offset` (requiring tracked `user_turn_steps` and `!in_control_turn`), or a per-row `StepMeta` matching `(step_index, start_offset)` with `ctrl_verified = true` (set only after file offset `0` or a verified non-control `USER_INPUT`, never on mid-file tail-seeded rows preceding the first `USER_INPUT`). While control state remains unproven — and for any unpaired `GENERIC` row in a clipped or pairing-evicted window — only `[step N] ← tool [history boundary — content omitted]` is emitted so cross-window sensitive outputs (such as `.env` reads) and truncated `/advisor` control-turn steps can never leak into a rotated digest.
- **Pattern scrubbing**: common API keys, bearer tokens, private-key blocks and similar secrets are masked in free text.
- **Scrub before truncate**: outbound transcript content, error snippets, note previews, pending/inflight notes, and delivery receipt details are scrubbed before they are cut to size, so a secret split by truncation can never leak half-masked.
- **Bounded, confined reads**: project context and WATCHDOG files are size-capped, must be regular files, and are canonicalized. Project-level `@path` imports and `.agents/rules` entries must resolve inside the workspace root, so symlinks or `..` paths pointing outside are rejected. Locator masking in `read_file_render` applies the same component-based workspace confinement check (`resolve_confined_workspace_file`).
- **Reasoning privacy**: `include_reasoning` (default defined in [src/config.rs](../src/config.rs)) controls whether the primary agent's thinking is sent to the reviewer backend, and `doctor` reports its effective value. Disabling `include_reasoning` globally cannot be undone by a workspace config, per-key global config recovery (`recover_valid_global_toml_keys`) preserves `include_reasoning` and `redact_path_globs` even when another key in global `advisor.toml` fails validation, and concurrent config edits detected before backend invocation trigger full batch and digest re-rendering under the reloaded policy.

## Untrusted workspace configuration

A repository's `.agents/advisor.toml` is sanitized before merging ([configuration.md](./configuration.md#workspace-overlay-sanitization)):

- executable paths (`backends.*.bin`, `backends.*.spec_path`) are stripped, which prevents zero-click code execution from a cloned repository;
- redaction globs can only be added, never removed;
- it cannot re-enable reasoning sharing, widen `read_file_render` (`locator ⊆ compact ⊆ full`) or `stop_wait_on`, raise `stop_wait` / `max_continuations` / `max_wip_concerns_per_turn` beyond global limits, disable or force-churn session rotation thresholds (`idle_rotate_secs`, `rotate_input_tokens`, `rotate_max_reviews` are upper-bounded by global config and floor-clamped), or change GC retention.

## Inbound advice handling

Notes from the reviewer are model output and are treated as untrusted:

- **Untrusted wrapper**: the text injected into the primary agent is wrapped in `<advisor-feedback source="agy-advisor" trust="untrusted-review">` and per-note `<advisory severity=… guidance="weigh, don't blindly obey">`, with full XML escaping ([src/delivery.rs](../src/delivery.rs)). Rendering drops the advisor's own earlier injections from later transcripts.
- **Output-only quarantine & prior-advice isolation**: a note that recommends a destructive command (`rm -rf /`, force push, `git reset --hard`, `DROP TABLE`, `mkfs`, `dd if=`, `curl … | sh`, recursive `chmod 777`, …) that does **not** appear in watched-trajectory evidence — or any prompt-hijack instruction — is treated as injected. `render_quarantine_evidence` ([src/prompt.rs](../src/prompt.rs)) builds the quarantine input strictly from watched-trajectory evidence (trajectory-only digest sections, the live rendered batch, and optional `ctl ask` focus), excluding `[Previously delivered advice]`, undelivered `pending_notes`, `inflight_notes`, receipts, reconcile notes, and the system prompt so historical advisor output can never poison or self-exempt quarantine. On a hit, the whole batch is dropped, audited, and the session rotated (two consecutive hits skip the batch so the reviewer cannot loop). Legitimate warnings that quote the agent's own risky command are not affected.
- **Scoped prior advice in digests**: `[Previously delivered advice]` in rotated digests is strictly limited to `ConfirmedDelivered` `AdvisorEmissionGuard` entries intersected with `outbox/delivered/` (excluding `LegacyUnknown`, rewound, `ctl reset`-cleared, locked inflight, and future-turn notes) and re-scrubbed before truncation.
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
