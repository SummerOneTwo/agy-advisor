# Architecture Decision Records

Short records of decisions that are not obvious from the code: the context, what was decided, and what it costs. Topic docs describe *how* things work now; ADRs explain *why*.

| ADR | Title | Status |
|---|---|---|
| [0001](./0001-pluggable-reviewer-backends.md) | Pluggable reviewer backends | Accepted |
| [0002](./0002-dead-ranges-for-history-rewind.md) | Dead byte ranges for history rewind | Accepted |
| [0003](./0003-bounded-stop-wait.md) | Bounded Stop wait decoupled from review timeout | Superseded by 0008 |
| [0004](./0004-isolated-codex-profile.md) | Isolated Codex profile on the user's CODEX_HOME | Accepted |
| [0005](./0005-split-jsonl-observability.md) | Single-writer split JSONL logs | Accepted |
| [0006](./0006-output-schema-opt-in.md) | Make Codex `--output-schema` opt-in | Accepted |
| [0007](./0007-avoid-host-system-message-metadata-panic.md) | Avoid `systemMessage.metadata` panic in Antigravity hooks and add `show_ui` toggle | Accepted |
| [0008](./0008-default-stop-wait-off.md) | Default `stop_wait` to `"off"` | Accepted |
| [0009](./0009-delivery-transactions-async-ownership-and-guard.md) | Delivery transactions, single-owner async boundaries, and semantic guard | Accepted |
| [0010](./0010-default-live-concern-steering-ttl-and-low-effort.md) | Default live concern steering, turn-based card TTL, and low Codex effort | Accepted |
| [0011](./0011-event-driven-scheduling-two-slot-finals-and-wip-budget.md) | Event-driven scheduling, two-slot final targets, cumulative WIP budget, and read-only Blocker surfacing | Accepted |
| [0012](./0012-cache-aware-rotation-and-observation-masking.md) | Cache-aware session rotation, structured digests, and safe compact observation masking | Accepted |
| [0013](./0013-release-size-and-replay-throughput.md) | Release size and replay throughput | Accepted |

## Adding an ADR

1. Copy the template below to `NNNN-short-kebab-title.md` using the next number.
2. Keep it under about 60 lines. Link code and topic docs instead of repeating them.
3. Never edit the decision of an accepted ADR. To change it, write a new ADR and set the old one's status to `Superseded by NNNN`.
4. Add a row to the table above.

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
What forces are at play; what problem needs a decision.

## Decision
What we do, stated plainly.

## Consequences
What becomes easier or harder; follow-up work; how we will notice if it was wrong.
```
