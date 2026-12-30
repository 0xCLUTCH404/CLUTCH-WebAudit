import json
from pathlib import Path
import tempfile
import unittest
from studio_common import Report, strict_json, csv_records, export_report, read_local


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
