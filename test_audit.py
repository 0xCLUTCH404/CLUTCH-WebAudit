import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from main import audit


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
                else:
                    self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args) -> None:
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                result = run_cli(f"http://127.0.0.1:{server.server_port}/start")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["Referrer-Policy"], "no-referrer")
        self.assertEqual(requests, ["/start"])
