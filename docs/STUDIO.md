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
