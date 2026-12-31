import json
from pathlib import Path
import tempfile
import unittest
from studio_common import Report, strict_json, csv_records, export_report, read_local, html_report


class ReportSafetyTests(unittest.TestCase):
    def test_strict_json(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":1e999}', '[x]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                strict_json(raw)
        self.assertEqual(strict_json('{"x":1}'), {"x":1})

    def test_export_is_exclusive_and_csv_formula_is_neutralized(self):
        report=Report("test",("name","detail"),[{"name":"=1+2","detail":"hello"}])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);csv=root/"out.csv";j=root/"out.json"
            export_report(csv,report,"csv");export_report(j,report)
            self.assertIn("'=1+2",csv.read_text())
            self.assertEqual(json.loads(j.read_text())["rows"][0]["name"],"=1+2")
            with self.assertRaises(FileExistsError): export_report(j,report)
            self.assertIn("clutch-report/v1",j.read_text())

    def test_csv_and_file_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.csv";p.write_text("name,name\nfoo,bar\n")
            with self.assertRaises(ValueError): csv_records(p,("name",))
            p.write_text("name,address\nfoo\n")
            with self.assertRaises(ValueError): csv_records(p,("name","address"))
            with self.assertRaises(ValueError): read_local(p,2)

    def test_inert_html_report_and_visible_limits(self):
        hostile = '<img src="https://example.test/secret" onerror="alert(1)">'
        report = Report(hostile, ("evidence",), [{"evidence": hostile} for _ in range(2001)],
                        {"Rows": 2001}, {"Review": 42}, [hostile], [(hostile, "B", "supports")], {"truncated": True})
        html = html_report(report)
        self.assertIn("2,000 of 2,001", html)
        self.assertIn("default-src 'none'", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("<a href=", html)
        self.assertIn("&lt;img", html)
        self.assertIn("Result metadata", html)
        self.assertIn("Documented relationships", html)
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/"report.html"
            export_report(target, report, "html")
            self.assertTrue(target.read_text(encoding="utf-8").startswith("<!doctype html>"))
            with self.assertRaises(FileExistsError):
                export_report(target, report, "html")
