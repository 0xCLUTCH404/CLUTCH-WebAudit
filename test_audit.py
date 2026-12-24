import json
import subprocess
import sys
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from main import audit, audit_cookies


SCRIPT = Path(__file__).with_name("main.py")


def run_cli(url: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), url],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


class AuditTests(unittest.TestCase):
    def test_extracts_supported_headers_case_insensitively(self) -> None:
        result = audit({"cOnTeNt-SeCuRiTy-PoLiCy": "default-src 'self'", "Cookie": "secret"})
        self.assertEqual(result["Content-Security-Policy"], "default-src 'self'")
        self.assertIsNone(result["Referrer-Policy"])
        self.assertNotIn("Cookie", result)

    def test_cookie_audit_preserves_separate_headers_and_never_outputs_values(self) -> None:
        headers = Message()
        headers.add_header("Set-Cookie", "session=fixture-secret; Secure; HttpOnly; v=1; SameSite=Lax")
        headers.add_header("Set-Cookie", "config=hidden; Expires=Wed, 01 Jan 2030 00:00:00 GMT; Domain=example.test")
        headers.add_header("Set-Cookie", "invalid name=x")
        headers.add_header("Set-Cookie", "flag=hidden; secure; samesite=unknown")
        self.assertEqual(audit_cookies(headers), {
            "cookies": [
                {"name": "session", "secure": True, "http_only": True, "same_site": "lax", "domain_scoped": False},
                {"name": "config", "secure": False, "http_only": False, "same_site": None, "domain_scoped": True},
                {"name": "flag", "secure": True, "http_only": False, "same_site": "invalid", "domain_scoped": False},
            ],
            "malformed_set_cookie": 1,
        })

    def test_rejects_non_http_urls_credentials_and_invalid_ports(self) -> None:
        for url in (
            "file:///example",
            "ftp://localhost/item",
            "localhost",
            "http://name:secret@localhost/",
            "http://localhost:65536/",
            "http://local\nhost/",
        ):
            with self.subTest(url=url):
                result = run_cli(url)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("name:secret", result.stderr)

    def test_returns_first_response_headers_without_following_redirect(self) -> None:
        requests: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requests.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/different-target")
                    self.send_header("referrer-policy", "no-referrer")
                    self.send_header("Set-Cookie", "demo=fixture-secret; HttpOnly")
                else:
                    self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args) -> None:
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/start"
                result = run_cli(url)
                cookie_report = subprocess.run(
                    [sys.executable, str(SCRIPT), url, "--cookies"],
                    capture_output=True, text=True, check=False, timeout=15,
                )
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["Referrer-Policy"], "no-referrer")
        self.assertEqual(cookie_report.returncode, 0, cookie_report.stderr)
        self.assertEqual(json.loads(cookie_report.stdout)["cookies"][0]["http_only"], True)
        self.assertNotIn("fixture-secret", cookie_report.stdout)
        self.assertEqual(requests, ["/start", "/start"])
