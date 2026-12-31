import argparse
import json
import re
from collections.abc import Mapping
from email.message import Message
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "Referrer-Policy",
)
COOKIE_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


class InspectRedirectResponse(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl) -> None:
        return None


def audit(headers: Mapping[str, str] | Message) -> dict[str, str | None]:
    normalized: dict[str, str] = {}
    for name, value in headers.items():
        normalized.setdefault(name.lower(), value)
    return {name: normalized.get(name.lower()) for name in HEADERS}


def _parse_cookie(header: str) -> tuple[str, dict[str, str]] | None:
    pair, *attributes = header.split(";")
    name, separator, _ = pair.strip().partition("=")
    if not separator or COOKIE_NAME.fullmatch(name) is None:
        return None
    fields = {}
    for attribute in attributes:
        key, _, value = attribute.strip().partition("=")
        fields[key.strip().lower()] = value.strip()
    return name, fields


def audit_cookies(headers: Message) -> dict:
    cookies = []
    malformed = 0
    for header in headers.get_all("Set-Cookie", []):
        parsed = _parse_cookie(header)
        if parsed is None:
            malformed += 1
            continue
        name, fields = parsed
        same_site = fields.get("samesite")
        if same_site is not None:
            same_site = same_site.lower()
            if same_site not in {"strict", "lax", "none"}:
                same_site = "invalid"
        cookies.append({
            "name": name,
            "secure": "secure" in fields,
            "http_only": "httponly" in fields,
            "same_site": same_site,
            "domain_scoped": bool(fields.get("domain")),
        })
    return {"cookies": cookies, "malformed_set_cookie": malformed}


def cookie_findings(headers: Message) -> list[dict[str, str]]:
    """Identify observable cookie attribute conflicts without reporting values."""
    findings = []
    for header in headers.get_all("Set-Cookie", []):
        parsed = _parse_cookie(header)
        if parsed is None:
            continue
        name, fields = parsed

        def add(rule: str, detail: str) -> None:
            findings.append({"rule": rule, "cookie": name, "detail": detail})

        same_site = fields.get("samesite")
        if same_site is not None:
            same_site = same_site.lower()
            if same_site == "none" and "secure" not in fields:
                add("cookie-samesite-none-without-secure",
                    "SameSite=None is present without the Secure attribute.")
            elif same_site not in {"strict", "lax", "none"}:
                add("cookie-samesite-invalid",
                    "The SameSite attribute is not Strict, Lax, or None.")

        prefix = name.lower()
        if prefix.startswith(("__secure-", "__host-")) and "secure" not in fields:
            add("cookie-prefix-without-secure",
                "A Secure or Host cookie prefix is present without Secure.")
        if prefix.startswith("__host-"):
            if "domain" in fields:
                add("cookie-host-prefix-domain",
                    "A Host cookie prefix is present with a Domain attribute.")
            if fields.get("path") != "/":
                add("cookie-host-prefix-path",
                    "A Host cookie prefix lacks an explicit Path=/ attribute.")
    return findings


def header_findings(url: str, status: int, headers: Message) -> list[dict[str, str]]:
    """Report a small set of observable header gaps, without claiming exploitability."""
    findings: list[dict[str, str]] = []

    def add(rule: str, detail: str) -> None:
        findings.append({"rule": rule, "detail": detail})

    if urlsplit(url).scheme == "https":
        hsts = headers.get("Strict-Transport-Security")
        if hsts is None:
            add("hsts-missing", "HTTPS response has no Strict-Transport-Security header.")
        else:
            match = re.search(r'(?:^|;)\s*max-age\s*=\s*("?)([0-9]+)\1\s*(?:;|$)', hsts, re.I)
            if match is None or not match.group(2).strip("0"):
                add("hsts-inactive", "HSTS has no positive max-age directive.")

    if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
        add("nosniff-missing", "X-Content-Type-Options is not set to nosniff.")

    if not any(value.strip() for value in headers.get_all("Referrer-Policy", [])):
        add("referrer-policy-missing", "No nonblank Referrer-Policy header is present.")

    content_type = headers.get("Content-Type", "").partition(";")[0].strip().lower()
    if 200 <= status < 300 and status not in {204, 205} and content_type in {
        "text/html", "application/xhtml+xml",
    }:
        if not any(value.strip() for value in headers.get_all("Content-Security-Policy", [])):
            add("csp-missing", "HTML response has no nonblank Content-Security-Policy header.")
    return findings


def validate_url(url: str) -> str:
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise argparse.ArgumentTypeError("URL contains whitespace or control characters")
    try:
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.hostname and parts.username is None:
            if parts.port != 0:
                return url
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected an absolute HTTP(S) URL without credentials")


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect HTTP response headers for one authorized URL.")
    parser.add_argument("url", type=validate_url)
    parser.add_argument("--cookies", action="store_true", help="Include cookie attributes without their values")
    parser.add_argument("--findings", action="store_true", help="Include contextual header findings (and cookie attribute findings with --cookies)")
    parser.add_argument("--status", action="store_true", help="Include the initial HTTP response status")
    parser.add_argument("--method", choices=("GET", "HEAD"), default="GET",
                        help="HTTP method for the initial response (default: GET)")
    parser.add_argument("--timeout", type=int, default=10, metavar="SECONDS",
                        help="Socket timeout in seconds (1 to 300, default: 10)")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 300:
        parser.error("--timeout must be between 1 and 300 seconds")
    opener = build_opener(InspectRedirectResponse)
    try:
        target = Request(args.url, method="HEAD") if args.method == "HEAD" else args.url
        response = opener.open(target, timeout=args.timeout)
    except HTTPError as exc:
        response = exc
    except (OSError, HTTPException, ValueError):
        parser.exit(1, "Could not retrieve an HTTP response for the requested URL.\n")
    with response:
        headers = audit(response.headers)
        report = {"headers": headers} if args.cookies or args.findings or args.status else headers
        if args.status:
            report["status"] = response.status
        if args.cookies:
            report.update(audit_cookies(response.headers))
        if args.findings:
            report["findings"] = header_findings(args.url, response.status, response.headers)
            if args.cookies:
                report["cookie_findings"] = cookie_findings(response.headers)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
