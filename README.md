# CLUTCH-WebAudit

## Current release — 1 January 2027 · Reference catalog preview

**Windows x64 (desktop and laptop):** [Download CLUTCH-WebAudit.exe](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/releases/download/desktop-preview-2027-01-01-seclists/CLUTCH-WebAudit.exe) · [SHA256SUMS.txt](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/releases/download/desktop-preview-2027-01-01-seclists/SHA256SUMS.txt) · [Release details](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/releases/tag/desktop-preview-2027-01-01-seclists). Verify the checksum before running. The portable executable is unsigned; source files are for developers.

## CLUTCH Studio — development preview

**HTTP evidence workspace.** Inventory local HAR entries, compare responses across snapshots by origin, flag context-dependent transport/header/cookie observations, and inspect a single authorized TLS endpoint with certificate verification.

Open examples/before.har under HTTP traffic inventory and Security observations; compare with examples/after.har.

See [Studio operator guide](docs/STUDIO.md) for workflow, limitations and verification. This is an experimental local workspace, not a production security product.
For development, launch the current Studio workspace with `python src/desktop.py`. The command-line interface remains supported.

## Windows desktop

For development from source, download and extract the repository, then double-click `scripts/Launch-Windows.cmd` (Python 3.10+ with Tk and the Windows Python launcher required), or run `python src/desktop.py`. The red, white and black interface uses the same CLI engine, runs analysis in a worker thread and supports copying and exporting reports. The terminal commands below remain available.

To build locally, run `scripts/Build-Windows.cmd` (installs PyInstaller 6.14.2 and creates `dist/CLUTCH-WebAudit.exe`). The Windows Actions workflow builds and validates developer artifacts. Use the published executable above for normal installation. Review reports before sharing.

[![Voir la démo](https://img.shields.io/badge/Voir%20la%20d%C3%A9mo-WebAudit-70B9AE?style=for-the-badge)](#démo)

### 🇬🇧 English · Read a response header

Try a local web server and look at the first response. For example, check whether it sends `Content-Security-Policy`. If you want to inspect cookies, add `--cookies` to see options such as Secure and HttpOnly.

### 🇫🇷 French · Que renvoie le serveur ?

Le rapport affiche les en-têtes repérés dans la première réponse. Avec l’option cookies, il montre leurs paramètres de sécurité sans afficher leurs valeurs. Une redirection reste visible comme première réponse.

## Démo

Depuis le dossier du dépôt, démarre un serveur HTTP de test accessible uniquement depuis ton ordinateur.

```sh
python -m http.server 8000 --bind 127.0.0.1
```

Dans un autre terminal, depuis le même dossier, inspecte la première réponse.

```sh
python src/main.py http://127.0.0.1:8000/ --status
```

```json
{
  "headers": {
    "Content-Security-Policy": null,
    "Strict-Transport-Security": null,
    "X-Content-Type-Options": null,
    "Referrer-Policy": null
  },
  "status": 200
}
```

Le statut `200` indique que le serveur a répondu. Les valeurs `null` indiquent que ce serveur de test ne fournit pas ces quatre en-têtes.

## Usage
```sh
python src/main.py http://localhost:8000
python src/main.py http://localhost:8000 --cookies
python src/main.py http://localhost:8000 --method HEAD --status
python src/main.py https://example.com --findings
```

Python 3.10 or later. Supply an absolute HTTP or HTTPS URL without embedded
credentials. The CLI reports headers from the initial response, including
redirect and error responses. Redirects require a separate, explicitly
authorized invocation. Missing headers appear as `null`.

Use `--status` to include the numeric HTTP status alongside the `headers`
object. This reports the initial response even when it is a redirect or an
HTTP error.

Use `--timeout SECONDS` to set the socket timeout between 1 and 300 seconds.
The default is 10 seconds.

The CLI uses GET by default. Use `--method HEAD` to request the selected
headers without a response body. Servers can return different headers or
an error (such as 405) for HEAD; there is no automatic GET fallback and no
redirect traversal. Findings describe only the observed response.

Exit status 1 indicates that an HTTP response could not be retrieved. Exit
status 2 indicates invalid arguments. Run the tests with
`python -m unittest -v`.

The cookie option adds a list of cookie names with Secure, HttpOnly, SameSite,
and domain-scope attributes. The report excludes cookie values and does not
send additional requests. Malformed cookie headers are counted separately.

`--findings` adds rule identifiers for missing or inactive HSTS on HTTPS,
missing `nosniff` and Referrer-Policy, and missing enforcing CSP on a successful
response explicitly declared as HTML or XHTML and eligible to carry a body.
It checks only the first response and does not prove that a
missing header is exploitable. HSTS is not assessed for HTTP URLs, and CSP is
not assessed for redirects or non-HTML responses. Review each finding in the
context of the application.

Combine `--cookies --findings` to include a separate `cookie_findings` list.
It identifies invalid SameSite values, SameSite=None without Secure, and
attribute conflicts for Secure/Host cookie name prefixes (including missing
explicit Path=/ or a Domain attribute on Host cookies). It reports only cookie
names and fixed explanations, not cookie values or attribute values. These are
observations of response syntax, not a browser conformance test or evidence of
exploitation. See [MDN Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).


— **CLUTCH0x**

## Documentation and contributing

- [Architecture](docs/ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/actions)


### Advanced Studio workflow

Passive HAR origin grouping accepts absolute HTTP(S) URLs with valid DNS names, IPv4 or unscoped IPv6 and valid ports; invalid or ambiguous authorities are not grouped. HSTS disabled by max-age=0, empty CSP and ineffective framing headers are reported as observations where applicable. HTTP 204/205 responses are excluded from HTML-specific checks, and non-finite or out-of-range durations are omitted. These are conservative capture interpretations, not a browser conformance assessment or proof of a vulnerability.

Use **Remediation follow-up** with before/after HAR files. Stable review identifiers, eligible sample rates and entry references make changes reviewable. Missing comparable traffic is not a fix. Cookie absence is treated conservatively; the process never fetches URLs or exports raw cookies.

## Local reference catalog

From the Windows executable, run `.\CLUTCH-WebAudit.exe --reference-catalog` in PowerShell to open the offline catalog. The normal launch mode is unchanged.

Inventory a locally installed SecLists-compatible reference library by file metadata and SHA-256, with duplicate detection and JSON comparison. See the [catalog guide](docs/SECLISTS.md). No data is bundled or transmitted.
