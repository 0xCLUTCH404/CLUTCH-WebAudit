import argparse
import json
from collections.abc import Mapping
from email.message import Message
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener


HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "Referrer-Policy",
)


class InspectRedirectResponse(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl) -> None:
        return None


def audit(headers: Mapping[str, str] | Message) -> dict[str, str | None]:
    normalized: dict[str, str] = {}
    for name, value in headers.items():
        normalized.setdefault(name.lower(), value)
    return {name: normalized.get(name.lower()) for name in HEADERS}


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
    args = parser.parse_args()
    opener = build_opener(InspectRedirectResponse)
    try:
        response = opener.open(args.url, timeout=10)
    except HTTPError as exc:
        response = exc
    except (OSError, HTTPException, ValueError):
        parser.exit(1, "Could not retrieve an HTTP response for the requested URL.\n")
    with response:
        print(json.dumps(audit(response.headers), indent=2))


if __name__ == "__main__":
    main()
