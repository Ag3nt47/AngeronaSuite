# Desktop and local AI changes between 1.17.3 and 1.17.4

These changes followed the [1.17.3 source update](v1.17.3.md). See the
[1.17.4 source notes](v1.17.4.md) for detector coverage, Red Team evidence
and replay. Native Windows validation and packaged release approval are pending.

## Operator changes

- Settings Find routes to individual controls and consumes Enter without silently saving. Recovery storage, logs and recorder integrity open under System. The SpywareGuard push link opens ARIA. Filtering Suite Map clears a selection that is no longer visible.
- Contextual Info covers UGCAP, Fleet Center, DetectionForge, AegisPath and GitHub Tools. Setup validates newly entered Signal PINs and explains the separate rearm step.
- Ask ARIA for “security guide” to see the included local checklists. Exact guide questions need no model. For other conversations, ARIA separates system instructions from untrusted context and omits raw event messages. Guardrail refusals and withheld replies do not trigger a cloud retry. The guarded Ollama client and AI Triage require explicit completion and withhold truncated or blocked replies. Incompatible providers may produce fewer explanations.
- AI Triage can request up to four optional explanations per poll, critical first. It sends selected categorical facts, reports skipped and unavailable explanations and keeps original observations separate. Check local evidence for detail. The guide and explanations have no response authority.
- Consilium’s new analysis read returns bounded aggregate counts and a review label after local approval. See [operator review](../operator-review.md). Pairing remains a session-level mechanism.

## Engineering changes

- Failed module bindings are reported and kept out of runnable discovery. Rejected owners lose direct bound-method subscriptions. In-flight work and other callback patterns need separate lifecycle management.
- Contract exports reuse immutable values and keep mutable output isolated. A new inventory gate checks contract drift, tracked SQLite files and publisher approval for shipped Python drop-ins.

## Desktop appearance

- Settings → General → Appearance and the setup wizard offer GlassOS, Retro '84 and Netrunner alongside Modern Cyber, Retro CRT Terminal and Dark Slate. Existing theme IDs and custom accents are preserved. Choose a swatch and save to apply it.
- The shared Qt theme adds visible keyboard focus, selected tabs and disabled controls. Native high contrast takes priority where Qt reports it. The Consilium styles use local gradients, borders and progress segments. They require no browser, extra compositor or network fetch.
- The Settings configuration map gives Purpose and Privacy equal space. Both descriptions wrap, and the complete text is available on hover.

## How to check this update

- From a fresh test profile, open Settings, switch a theme, save and reopen the window. Check both the saved choice and the keyboard focus indicator. Cancel a second change and verify the previous choice remains active.
- Enter `security guide` in ARIA. With local inference unavailable this exact phrase should still return a checklist. Incomplete or held model replies should never appear as completed answers.
- Use the inert fixtures in `tests/test_consilium_bridge.py` to check the scope, consent and denial paths. Session pairing does not establish per-agent identity. No new live response authority is granted.
- Validate the module registry with `tests/test_suite_inventory_gate.py`. Report discovery errors and platform holds separately from active detection coverage.

Windows execution, native services, signed installers and model quality require independent testing on supported hosts. The connection collector retains the previous waiting behavior. No suite-wide performance improvement is claimed.
