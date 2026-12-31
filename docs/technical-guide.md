# Technical guide

## Prerequisites

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

## Reproducible example

```sh
python -m http.server 8000 # in a separate terminal
python src/main.py http://localhost:8000 --cookies --findings
```

Use the loopback HTTP fixture in the test suite. Verify credentials and invalid ports are rejected, redirect target is not fetched, cookie values excluded and scheme/status/content-type rules respected.

## Validation and CI

```sh
python -m unittest discover -v
python -m compileall -q src/main.py
python src/main.py --help
```

CI runs on Python 3.10 and 3.12, checks syntax, unit tests and CLI startup, and uses Ruff and Bandit for a focused static check. Bandit gates high severity findings with at least medium confidence; this does not establish that lower-severity findings are absent. No third-party Python runtime dependencies are declared.

## Operational limitations

Use only authorized URLs; local or private hosts are allowed for authorized lab testing. This is a CLI, not a hardened public URL-fetching service. No redirect traversal or active exploitation. Header findings are not confirmed vulnerabilities. Avoid URLs with sensitive query parameters; selected header values and cookie names can still contain sensitive details.

See [architecture](ARCHITECTURE.md), [security](../SECURITY.md) and [contribution workflow](../CONTRIBUTING.md).
