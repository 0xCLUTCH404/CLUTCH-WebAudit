# Contributing

1. Read [README](README.md), [architecture](docs/ARCHITECTURE.md) and [security policy](SECURITY.md).
2. Discuss substantial changes before implementation. For a bug, include expected and actual behavior and a sanitized reproduction.
3. Create a focused branch from the default branch. Keep changes and tests in the same PR where practical; do not split changes solely to inflate contribution counts.
4. Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

Run from the repository root:

```sh
python -m unittest discover -v
python -m compileall -q src/main.py
python src/main.py --help
```

Use the loopback HTTP fixture in the test suite. Verify credentials and invalid ports are rejected, redirect target is not fetched, cookie values excluded and scheme/status/content-type rules respected.

5. In your PR describe scope, test evidence, known limitations and any AI assistance. Never commit secrets, private data or unauthorized third-party material. Keep the existing license and credits intact; if licensing is unclear, discuss before submitting copied material.
6. Wait for CI and review. A passing run is not an independent security audit.
