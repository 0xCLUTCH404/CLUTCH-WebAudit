# Architecture

## Data flow

`validate_url()` accepts HTTP(S) without credentials. A urllib opener with `InspectRedirectResponse` retrieves one initial response using GET or, when explicitly selected, HEAD; neither follows redirects. `audit()` selects response headers; `audit_cookies()` excludes cookie values and `header_findings()` adds contextual observations.

## Runtime and trust boundaries

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

Use only authorized URLs; local or private hosts are allowed for authorized lab testing. This is a CLI, not a hardened public URL-fetching service. No redirect traversal or active exploitation. Header findings are not confirmed vulnerabilities. Avoid URLs with sensitive query parameters; selected header values and cookie names can still contain sensitive details.

## Verification

Use the loopback HTTP fixture in the test suite. Verify credentials and invalid ports are rejected, redirect target is not fetched, cookie values excluded and scheme/status/content-type rules respected.

See [technical guide](docs/technical-guide.md) and [security policy](SECURITY.md).
