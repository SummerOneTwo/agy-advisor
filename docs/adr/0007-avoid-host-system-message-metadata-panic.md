# 0007. Avoid `systemMessage.metadata` panic in Antigravity hooks and add `show_ui` toggle

- Status: Accepted
- Date: 2026-12-08

## Context

`PreInvocation` hooks previously emitted `injectSteps` using `systemMessage` with `metadata.user_markdown`, following the documented Antigravity hooks contract so the model would read `systemMessage` while the UI rendered an inline Markdown card.

In practice, Antigravity `v2.38.0` panics after `protojson.Unmarshal` succeeds whenever any hook response populates `systemMessage.metadata` (`map<string, string>`): the host's `ScrubInternalFields` walker enters its `fd.IsMap()` branch and calls `protoreflect.Value.Message()` on map values without checking whether the map value kind is a message, triggering `type mismatch: cannot convert string to message`. The hook runner recovers from the panic fail-open and discards the entire `injectSteps` response, so neither the UI card nor the `<advisor-feedback>` system message reaches the trajectory while the plugin has already marked the notes delivered.

When `metadata` is omitted, protobuf reflection skips the unpopulated map field and `PreInvocation` injection succeeds cleanly:

- `{"systemMessage": {"systemMessage": "..."}}` injects a persisted `SYSTEM_MESSAGE` (`source: "SYSTEM_SDK"`) that reaches the primary model and renders as a collapsible "System Message" row in the chat UI.
- `{"ephemeralMessage": "..."}` (a scalar string field, also free of populated maps) is converted by the host into a hidden system message that reaches the primary model without showing a UI row.

## Decision

- Never populate `systemMessage.metadata` in [src/hook.rs](../../src/hook.rs) `PreInvocation` responses, and remove the post-continue empty `ui_only` step (`Stop` already injects `reason` as a system message).
- Add a boolean `show_ui` setting (default `true`, overridable globally, per workspace, or per conversation via `ctl ui on|off|inherit` — see [configuration.md](../configuration.md) and [operations.md](../operations.md)):
  - `show_ui = true`: emit `{"injectSteps": [{"systemMessage": {"systemMessage": model_msg}}]}` so the primary model receives `<advisor-feedback>` and the UI displays a collapsible System Message row.
  - `show_ui = false`: emit `{"injectSteps": [{"ephemeralMessage": model_msg}]}` so the primary model still receives `<advisor-feedback>` silently without showing a row in the UI.

## Consequences

- `PreInvocation` advice delivery reaches the primary model reliably on Antigravity `v2.38.0` instead of being silently dropped by a host reflection panic.
- Users see a compact collapsible System Message row by default and can switch to silent background delivery at any time via `/advisor ui off`.
- Inline `user_markdown` cards are deferred until Antigravity fixes map-value kind checking in `ScrubInternalFields`.
