# External review packet

**Open for independent reproduction.** The [defensive architecture review](architecture-review.md) and [separate scoring check](detection/verification.md) were performed by AI reviewers. An independent person or laboratory has yet to attest to the source, workload or labels.

The fixed review target is [c88c278](https://github.com/Ag3nt47/AngeronaSuite/commit/c88c278fc78262605ae7f4fc6390fd4768fe8910). For follow-up fixes, also record the exact commit containing this packet. Keep those results separate. The reviewed tree, line references and original findings remain in the review.

## Corrections submitted with this packet

| Review finding | Change | Verification |
| --- | --- | --- |
| Registration failures were missing from health totals | The health response now reports registered modules and the number of discovery error records separately when discovery records exist. Raw exception details stay local. An error count is not a count of distinct failed modules. | [Three failed binding stages and the clean-response contract](../../tests/test_review_disclosures.py) |
| ARIA cloud payload disclosure omitted fields | The settings panel, setup wizard and [privacy notice](../../PRIVACY.md) now disclose score and the optional bounded Defense Memory excerpt. Cloud fallback remains disabled by default. | The same test file checks the rendered notice, mocked payload, operator-note exclusion, refusal and held output. |

Explicit module authority, egress and retention declarations, in-flight subscription retirement, native deployment evidence and first-run network behavior still need review. Check those against handlers and deployment records before changing any status to verified.

## Reproduction request

1. Record reviewer affiliation, conflicts, date, Git commit and tree, OS, interpreter, dependency versions and workload provenance. Work from clean checkouts. Distinguish source review, automated tests and installed-host observations.
2. Use the test selections in the [architecture review](architecture-review.md). Trace approval, scope and audit state from the actual caller to the response broker. Reconcile declared capabilities with registered modules. Use only isolated fixtures for privileged effects. Record inconclusive checks and skipped tests.
3. Repeat the [performance measurements](performance/method.md) with both orders and all raw pairs. Note hardware, co-tenancy, cold starts and workload differences. Report decreases in throughput and increases in latency or resource usage as well as improvements.
4. For field estimates, assemble an independently labeled and authorized test set before looking at predictions. Use two raters, a written definition of a positive and adjudication of disagreements. Keep users, machines and time windows disjoint from development data. Report missing telemetry, excluded cases, prevalence, per-rule confusion counts and alerts per endpoint-day. Keep sensitive source data private. Published synthetic examples are now public and unsuitable as a future blind test.
5. Repeat the [controlled investigation](consilium/incident-walkthrough.md) on the supported desktop. Test the approved aggregate read, explicit refusal and disconnection using inert data. Separately review a complete [continuous run](30-day-soak.md). Record the exact versions and any monitoring gaps.

Return a dated, independently signed conclusion with evidence references, severity, scope, exclusions, residual risks and per-finding retest outcomes. Share only reviewed aggregates. Use the repository's [security reporting guidance](../../SECURITY.md) for sensitive concerns. Do not publish endpoint logs, account names, session values or raw metrics.
