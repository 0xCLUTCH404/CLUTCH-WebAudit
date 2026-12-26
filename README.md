# CLUTCH-WebAudit

### 🇬🇧 English · Read a response header

Try a local web server and look at the first response. For example, check whether it sends `Content-Security-Policy`. If you want to inspect cookies, add `--cookies` to see options such as Secure and HttpOnly.

### 🇫🇷 French · Que renvoie le serveur ?

Le rapport affiche les en-têtes repérés dans la première réponse. Avec l’option cookies, il montre leurs paramètres de sécurité sans afficher leurs valeurs. Une redirection reste visible comme première réponse.

## Usage
```sh
python main.py http://localhost:8000
python main.py http://localhost:8000 --cookies
python main.py https://example.com --findings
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

— **CLUTCH0x**

## Documentation and contributing

- [Architecture](ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/actions)
