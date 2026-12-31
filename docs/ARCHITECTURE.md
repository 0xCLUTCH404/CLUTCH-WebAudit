# Architecture

## Data flow

`validate_url()` accepts HTTP(S) without credentials. A urllib opener with `InspectRedirectResponse` retrieves one initial response using GET or, when explicitly selected, HEAD; neither follows redirects. `audit()` selects response headers; `audit_cookies()` excludes cookie values and `header_findings()` adds contextual observations.

## Runtime and trust boundaries

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

Use only authorized URLs; local or private hosts are allowed for authorized lab testing. This is a CLI, not a hardened public URL-fetching service. No redirect traversal or active exploitation. Header findings are not confirmed vulnerabilities. Avoid URLs with sensitive query parameters; selected header values and cookie names can still contain sensitive details.

## Verification

Use the loopback HTTP fixture in the test suite. Verify credentials and invalid ports are rejected, redirect target is not fetched, cookie values excluded and scheme/status/content-type rules respected.

See [technical guide](technical-guide.md) and [security policy](../SECURITY.md).

## Studio workspace (development preview)

Inventory local HAR entries, compare responses across snapshots by origin, flag context-dependent transport/header/cookie observations, and inspect a single authorized TLS endpoint with certificate verification.

The UI in src/studio_ui.py consumes Operation/Field/Report contracts in studio_common.py. Module-specific analysis is in src/studio_core.py; src/desktop.py preserves the original engine and classic view. Workers return structured results, without executing shell commands.
