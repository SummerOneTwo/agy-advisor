# 0004. Isolated Codex profile on the user's CODEX_HOME

- Status: Accepted
- Date: 2026-12-08

## Context

The Codex reviewer must be strictly read-only and must not load the user's MCP servers, hooks, plugins or notification scripts. At the same time it should use the user's configured model provider, catalog and credentials, which may be maintained by external tools and refreshed through OAuth.

Alternatives considered:

- **A separate `CODEX_HOME`** with copied config and credentials. Rejected: copies drift, OAuth refreshes fork, and copying credentials widens exposure.
- **`--ignore-user-config` with everything passed on the command line.** Rejected: provider settings and auth headers would end up on argv.

## Decision

- Keep the user's real `CODEX_HOME`. Generate a minimal overlay profile, `agy-advisor.config.toml` (mode `0600`), and select it with `-p agy-advisor`. The overlay sets `approval_policy = "never"`, `sandbox_mode = "read-only"`, `notify = []`, `project_doc_max_bytes = 0` and `web_search = "disabled"`, and disables every MCP server key it discovers.
- Regenerate the overlay only when the user's global config or a workspace `.codex/config.toml` changes (mtime check).
- Also pass per-invocation flags: one inline `mcp_servers={…}` override (which handles dotted and scoped keys under `--strict-config`), `--disable` for hooks / plugins / apps / heavy tools, and capped retries for a custom provider so an offline gateway fails fast.
- Never copy credentials and never put tokens on argv.
- `doctor` verifies the result with a throwaway `CODEX_HOME` MCP canary and a live write-refusal canary.

## Consequences

- Provider and model changes made by the user take effect on the next review with no advisor change.
- The isolation relies on Codex's config merge semantics and flag names, so a Codex upgrade could weaken it silently. The `doctor` canaries are the guard; run `doctor` after upgrading Codex.
- `uninstall` removes the overlay profile.
