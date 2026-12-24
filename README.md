# CLUTCH-WebAudit

Inspect HTTP security headers on an authorized URL.

## Usage
```sh
python main.py http://localhost:8000
python main.py http://localhost:8000 --cookies
```

Python 3.10 or later. Supply an absolute HTTP or HTTPS URL without embedded
credentials. The CLI reports headers from the initial response, including
redirect and error responses. Redirects require a separate, explicitly
authorized invocation. Missing headers appear as `null`.

Exit status 1 indicates that an HTTP response could not be retrieved. Exit
status 2 indicates invalid arguments. Run the tests with
`python -m unittest -v`.

The cookie option adds a list of cookie names with Secure, HttpOnly, SameSite,
and domain-scope attributes. The report excludes cookie values and does not
send additional requests. Malformed cookie headers are counted separately.
