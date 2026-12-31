# 0013. Release size and replay throughput

- Status: Accepted
- Date: 2026-12-31

## Context

Hooks start a fresh copy of the executable on every invocation. Transcript rendering also scans each step repeatedly for redaction and classification. Optimizing the entire binary for size slowed long transcript replays.

## Decision

Use a size-oriented release profile with a speed override for the regex matching engine. Select the Unicode tables needed for case folding, word boundaries and Perl character classes. Keep panic unwinding available so the [hook entry point](../../src/main.rs) can catch a panic and emit a valid JSON response. [Build settings](../../Cargo.toml)

## Consequences

The matching engine adds some bytes to each archive. When changing dependency features or profiles, check that built-in patterns compile and compare dry-render output and latency on both short and multi-page transcripts. The [safety module](../../src/safety.rs) checks the complete rule sets in debug builds.
