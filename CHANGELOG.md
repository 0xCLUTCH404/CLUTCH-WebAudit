# Changelog

## 30 December 2026 — current Studio preview

- Inventory local HAR entries, compare responses across snapshots by origin, flag context-dependent transport/header/cookie observations, and inspect a single authorized TLS endpoint with certificate verification.
- Added regression checks and an operator guide.
- Added a self-contained printable HTML report export with explicit display limits and escaped evidence.
- Added a grouped remediation review register with stable IDs, deduplicated evidence references, contextual verification and bounded observations.

## Earlier development

- Add an optional HEAD request method for CLI response inspection, without fallback or redirect traversal.

- Add opt-in cookie attribute findings alongside header findings, with redaction and regression tests.

- Document the current architecture, contribution workflow, security boundaries and verification procedure.
- Strengthen automated validation and track dependency updates.

## Existing functionality (baseline, no new release)

- Initial-response inspection, cookie attributes and contextual header findings.

This records the current development baseline rather than inventing release dates or tags.
