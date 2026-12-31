import json
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from main import audit, audit_cookies, cookie_findings, header_findings, main


SCRIPT = (Path(__file__).resolve().parents[1] / "src" / "main.py")


def run_cli(url: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), url],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


class AuditTests(unittest.TestCase):
    def test_csp_finding_requires_a_successful_html_representation(self) -> None:
        for status, content_type, expected in (
            (200, "Text/HTML; charset=utf-8", True),
            (200, "application/xhtml+xml", True),
            (200, "application/json", False),
            (200, None, False),
            (200, "text", False),
            (103, "text/html", False),
            (204, "text/html", False),
            (205, "text/html", False),
        ):
            with self.subTest(status=status, content_type=content_type):
                headers = Message()
                if content_type is not None:
                    headers["Content-Type"] = content_type
                findings = header_findings("http://example.test/", status, headers)
                self.assertEqual(any(item["rule"] == "csp-missing" for item in findings), expected)

    def test_blank_csp_header_counts_as_missing(self) -> None:
        headers = Message()
        headers["Content-Type"] = "text/html"
        headers["Content-Security-Policy"] = "  "
        url = "https://example.test/"
        self.assertIn("csp-missing", {item["rule"] for item in header_findings(url, 200, headers)})
        headers.add_header("Content-Security-Policy", "default-src 'self'")
        self.assertNotIn("csp-missing", {item["rule"] for item in header_findings(url, 200, headers)})

    def test_blank_referrer_policy_does_not_count_as_present(self) -> None:
        headers = Message()
        headers["Referrer-Policy"] = "  "
        url = "https://example.test/"
        self.assertIn("referrer-policy-missing",
                      {item["rule"] for item in header_findings(url, 200, headers)})
        headers.add_header("Referrer-Policy", "no-referrer")
        self.assertNotIn("referrer-policy-missing",
                         {item["rule"] for item in header_findings(url, 200, headers)})

    def test_findings_use_scheme_status_and_content_type(self) -> None:
        headers = Message()
        headers.add_header("Content-Type", "text/html; charset=utf-8")
        rules = {item["rule"] for item in header_findings("https://example.test/", 200, headers)}
        self.assertEqual(rules, {
            "hsts-missing", "nosniff-missing", "referrer-policy-missing", "csp-missing",
        })
        rules = {item["rule"] for item in header_findings("http://example.test/", 302, headers)}
        self.assertEqual(rules, {"nosniff-missing", "referrer-policy-missing"})

    def test_findings_accept_active_headers_and_flag_disabled_hsts(self) -> None:
        headers = Message()
        for key, value in (
            ("Content-Type", "application/xhtml+xml"),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Content-Security-Policy", "default-src 'self'"),
        ):
            headers.add_header(key, value)
        self.assertEqual(header_findings("https://example.test/", 200, headers), [])
        headers.replace_header("Strict-Transport-Security", "max-age=0")
        self.assertEqual([x["rule"] for x in header_findings("https://example.test/", 200, headers)],
                         ["hsts-inactive"])

    def test_hsts_max_age_handles_quoted_and_large_values(self) -> None:
        for value, inactive in (
            ('"31536000"', False),
            ('"000"', True),
            ("0" * 5000, True),
            ("9" * 5000, False),
            ("١", True),
            ('"42', True),
        ):
            with self.subTest(length=len(value), prefix=value[:8]):
                headers = Message()
                headers["Strict-Transport-Security"] = f"max-age={value}; includeSubDomains"
                findings = header_findings("https://example.test/", 204, headers)
                self.assertEqual(any(item["rule"] == "hsts-inactive" for item in findings), inactive)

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

    def test_cookie_findings_are_scoped_and_do_not_disclose_values(self) -> None:
        headers = Message()
        for value in (
            "ordinary=fixture-secret; SameSite=None",
            "invalid=fixture-secret; SameSite=secret-attribute",
            "__Host-bad=fixture-secret; Path=/private-path; Domain=private.example",
            "__sEcUrE-bad=fixture-secret",
            "__Host-good=fixture-secret; Path=/; Secure; SameSite=None",
            "preference=fixture-secret",
            "invalid name=fixture-secret; SameSite=None",
        ):
            headers.add_header("Set-Cookie", value)
        result = cookie_findings(headers)
        grouped = {}
        for item in result:
            grouped.setdefault(item["cookie"], set()).add(item["rule"])
        self.assertEqual(grouped, {
            "ordinary": {"cookie-samesite-none-without-secure"},
            "invalid": {"cookie-samesite-invalid"},
            "__Host-bad": {
                "cookie-prefix-without-secure", "cookie-host-prefix-domain",
                "cookie-host-prefix-path",
            },
            "__sEcUrE-bad": {"cookie-prefix-without-secure"},
        })
        serialized = json.dumps(result)
        for secret in ("fixture-secret", "secret-attribute", "private-path", "private.example"):
            self.assertNotIn(secret, serialized)

    def test_cookie_findings_are_opt_in_with_both_flags(self) -> None:
        headers = Message()
        headers["Set-Cookie"] = "demo=fixture-secret; SameSite=None"
        url = "https://example.test/"
        with patch("main.build_opener") as build_opener:
            response = build_opener.return_value.open.return_value
            response.headers = headers
            response.status = 200
            for flags in ([], ["--cookies"], ["--findings"], ["--cookies", "--findings"]):
                with self.subTest(flags=flags), patch("sys.argv", ["main.py", url, *flags]), patch("builtins.print") as output:
                    main()
                    report = json.loads(output.call_args.args[0])
                    self.assertEqual("cookie_findings" in report, len(flags) == 2)
                    if len(flags) == 2:
                        self.assertEqual(report["cookie_findings"][0]["rule"],
                                         "cookie-samesite-none-without-secure")
                    self.assertNotIn("fixture-secret", json.dumps(report))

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

    def test_timeout_is_validated_and_forwarded(self) -> None:
        url = "https://example.test/"
        with patch("main.build_opener") as build_opener, patch("sys.stderr"):
            with patch("sys.argv", ["main.py", url, "--timeout", "0"]):
                with self.assertRaises(SystemExit) as failure:
                    main()
                self.assertEqual(failure.exception.code, 2)
                build_opener.assert_not_called()
            opener = build_opener.return_value
            opener.open.side_effect = TimeoutError
            with patch("sys.argv", ["main.py", url, "--timeout", "3"]):
                with self.assertRaises(SystemExit) as failure:
                    main()
                self.assertEqual(failure.exception.code, 1)
                opener.open.assert_called_once_with(url, timeout=3)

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
                findings_report = subprocess.run(
                    [sys.executable, str(SCRIPT), url, "--findings", "--status"],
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
        self.assertEqual(findings_report.returncode, 0, findings_report.stderr)
        self.assertEqual(json.loads(findings_report.stdout)["status"], 302)
        self.assertEqual([x["rule"] for x in json.loads(findings_report.stdout)["findings"]],
                         ["nosniff-missing"])
        self.assertEqual(requests, ["/start", "/start", "/start"])

    def test_head_requests_never_fall_back_to_get_or_follow_redirects(self) -> None:
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self) -> None:
                requests.append(("HEAD", self.path))
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/different-target")
                else:
                    self.send_response(405)
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()

            def do_GET(self) -> None:
                requests.append(("GET", self.path))
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args) -> None:
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                for path, status in (("/redirect", 302), ("/unsupported", 405)):
                    with self.subTest(path=path):
                        url = f"http://127.0.0.1:{server.server_port}{path}"
                        result = subprocess.run(
                            [sys.executable, str(SCRIPT), url, "--method", "HEAD", "--status"],
                            capture_output=True, text=True, check=False, timeout=15,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["status"], status)
                        self.assertEqual(report["headers"]["Referrer-Policy"], "no-referrer")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(requests, [("HEAD", "/redirect"), ("HEAD", "/unsupported")])

    def test_rejects_unsupported_request_method(self) -> None:
        with patch("main.build_opener") as build_opener, patch("sys.stderr"):
            with patch("sys.argv", ["main.py", "https://example.test/", "--method", "POST"]):
                with self.assertRaises(SystemExit) as failure:
                    main()
            self.assertEqual(failure.exception.code, 2)
            build_opener.assert_not_called()
