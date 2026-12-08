# Project Watchdog Rules (`WATCHDOG.md`)

Place this file at `<workspace>/.agents/WATCHDOG.md` (or `<plugin_data>/WATCHDOG.md` for global rules).
The background advisor enforces these rules while reviewing the agent's trajectory.

## Verification & Quality
- Never mark a bug fix or refactor complete without running the relevant test suite after the final edit.
- Keep public API changes backwards-compatible unless explicitly requested.

## Security & Hygiene
- Never commit `.env` files, private keys, tokens, or internal credentials.
- Validate untrusted paths against symlink traversal before deleting or exporting files.
