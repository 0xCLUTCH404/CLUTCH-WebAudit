# CLUTCH Studio — HTTP evidence workspace

## Workflow

Inventory local HAR entries, compare responses across snapshots by origin, flag context-dependent transport/header/cookie observations, and inspect a single authorized TLS endpoint with certificate verification.

Open examples/before.har under HTTP traffic inventory and Security observations; compare with examples/after.har.

The analysis workspace runs in a worker thread. Search or sort the result table, navigate its pages, select an evidence row and review the chart/graph and explanatory notes. JSON exports use the versioned clutch-report/v1 schema; CSV exports contain result rows. The printable HTML report includes metrics, explanatory notes, metadata and up to 2,000 available evidence rows and relationships; the limits are shown explicitly. Open the HTML locally in a browser and use Print to save PDF. The presentation contains no scripts or external resources; sensitive text remains sensitive. Export destinations must not exist. Review outputs before sharing.

## Boundaries

HAR files can contain secrets: inputs stay local; reports omit URL paths/queries, credentials, cookie names/values and bodies. Findings are observations, not vulnerability confirmation. TLS is one explicitly approved handshake, not an active scanning proxy.

Use only permitted data and trusted local directories. The desktop preview requires a successful platform build and further user acceptance testing.

## Verification

Run `python -m unittest discover -v` after installing the supported Python/Tk runtime.

## Remediation review register

Choose this operation with an authorized, sanitized HAR. The register groups observations by origin and rule, assigns a stable review identifier, deduplicates affected capture entries and records both the affected count and total captured entries. The reference column links each group to up to 12 numbered entries in your local HAR. Review order is an operator workflow aid, not a severity score, CVSS rating, or confirmation of a vulnerability. Each group offers a contextual review action and a verification approach. Filter by exact origin or review order, then export the structured or printable report.

The percentage denominator is **all captured entries for the origin**, not all endpoints or applicable responses. The capture input is capped at 20,000 entries and 100,000 observations; oversize captures are rejected with an explicit instruction to split them. The report never copies cookie names/values, raw request paths, query strings or bodies.
