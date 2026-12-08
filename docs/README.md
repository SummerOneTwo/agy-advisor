# agy-advisor documentation

User-facing setup and usage live in the top-level [README](../README.md) ([中文](../README.zh-CN.md)). This directory is for people who operate, debug, or change agy-advisor.

## Reading map

| If you want to… | Read |
|---|---|
| Understand what the advisor is and how the pieces fit | [architecture.md](./architecture.md) |
| Know what agy-advisor relies on from Antigravity (hooks, transcript format) | [host-integration.md](./host-integration.md) |
| Follow a turn through `PreInvocation` / `PostInvocation` / `Stop` and note delivery | [lifecycle.md](./lifecycle.md) |
| See how the reviewer daemon batches, prompts, and parses results | [reviewer.md](./reviewer.md) |
| Configure or add a reviewer backend; pick models and effort | [backends.md](./backends.md) |
| Look up a config key or the config layering rules | [configuration.md](./configuration.md) |
| Run `ctl` / `doctor`, read logs, troubleshoot | [operations.md](./operations.md) |
| Review the security model and isolation guarantees | [security.md](./security.md) |
| Build, test, release, or contribute | [development.md](./development.md) |
| Learn why a design decision was made | [adr/](./adr/README.md) |

Release notes are in [CHANGELOG.md](../CHANGELOG.md). Rules for AI coding agents are in [AGENTS.md](../AGENTS.md).

## Documentation conventions

These rules keep the docs short, correct, and safe to publish. They apply to every file in `docs/`, the READMEs, examples, and code comments.

### Where things go

| Content | Home |
|---|---|
| Install, quick start, feature overview | `README.md` + `README.zh-CN.md` (keep both in sync) |
| How the system works *now* | the topic doc in `docs/` |
| *Why* a non-obvious choice was made, and what was rejected | a new ADR in `docs/adr/` |
| What changed in a release | `CHANGELOG.md` (`Unreleased` section until tagged) |
| Agent / contributor rules | `AGENTS.md`, `CONTRIBUTING.md` |
| Plans, experiments, measurements, scratch notes | issues / PR descriptions — not the repo |

### Single source of truth

- Never paste code-owned artifacts into docs: prompts (`src/prompts/`), the output schema, the config template ([examples/advisor.toml](../examples/advisor.toml)), defaults (`src/config.rs`), or CLI argument lists. Link the file and summarize the contract in a few bullets.
- Docs describe current behavior in the present tense. When behavior changes, update the topic doc in the same PR; when a decision changes, add a new ADR that supersedes the old one instead of rewriting history.
- Code comments link to the topic doc (for example `see docs/lifecycle.md`), not to section numbers.

### Privacy

Docs, examples, fixtures, and test data must be publishable as-is. Do not include:

- personal or internal names: usernames, home paths, emails, hostnames, internal gateway / provider / model names;
- local measurements or statistics from a developer's machine (session counts, log excerpts, conversation ids, ports);
- credentials of any kind, even expired.

Use neutral placeholders instead: provider `gateway`, model `acme/model-x`, conversation `<conv-id>`, path `<workspace>` / `<plugin_data>`.

### Style

- English, concise, reference-style: short intro, then headings, lists, and small tables.
- Prefer one diagram over three paragraphs (Mermaid `flowchart` / `sequenceDiagram`).
- Aim for 100–300 lines per topic doc; split by audience when a doc grows past that.
