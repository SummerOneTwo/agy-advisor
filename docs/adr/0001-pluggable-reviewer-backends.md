# 0001. Pluggable reviewer backends

- Status: Accepted
- Date: 2026-12-08

## Context

The advisor needs an agent that can read a trajectory, run read-only checks, and answer in a fixed format. Several agent CLIs could do this (Codex, omp, pi), and each has its own invocation flags, session model, isolation mechanism and model namespace. Hard-coding one would tie the hooks, the reviewer loop and the configuration to that CLI.

## Decision

- All backend-specific behavior sits behind the `AdvisorBackend` trait ([src/backend/mod.rs](../../src/backend/mod.rs)): detect, list models / current defaults, review, end session, doctor. `BackendCaps` describes what a backend supports.
- Codex is the first production backend. A deterministic `script` backend exists so engine and hook behavior can be tested without any model.
- Model and effort settings are stored per backend id, because model names are not portable across backends.
- Every backend must prove read-only isolation and working tool calls through `doctor` canaries before it is trusted.

## Consequences

- The hooks, outbox, delivery and reviewer loop do not depend on any specific backend.
- Integration tests are deterministic and run on all CI platforms.
- New backends need an adapter plus canaries. `omp` / `pi` config tables are reserved, but `create_backend` only accepts `codex` and `script` until those adapters exist.
- The trait is synchronous and runs one process per review. A long-lived backend process would need a trait extension.
