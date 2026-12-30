import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from studio_core import capture,findings,compare,tls

class WebStudioTests(unittest.TestCase):
    def fixture(self,p,status=200):
        p.write_text(json.dumps({"log":{"entries":[{"request":{"url":"https://example.test/private?token=SYNTHETIC_SECRET","method":"GET","headers":[{"name":"Authorization","value":"SYNTHETIC_SECRET"}]},"response":{"status":status,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Set-Cookie","value":"SYNTHETIC_COOKIE=SYNTHETIC_SECRET; SameSite=None"}],"content":{"text":"SYNTHETIC_BODY"}},"time":12.5}]}}))
    def test_passive_capture_redaction_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/"a.har";self.fixture(a)
            r=capture({"file":a});f=findings({"file":a})
            self.assertEqual(r.rows[0]["origin"],"https://example.test")
            self.assertTrue(any(x['signal']=="CSP not observed" for x in f.rows))
            self.assertTrue(any(x['signal']=="cookie-samesite-none-without-secure" for x in f.rows))
            payload=json.dumps(r.as_dict())+json.dumps(f.as_dict())
            for marker in ("SYNTHETIC_SECRET","SYNTHETIC_COOKIE","SYNTHETIC_BODY","/private"):
                self.assertNotIn(marker,payload)
    def test_compare_and_unauthorized_tls(self):
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/"a.har",Path(d)/"b.har";self.fixture(a);self.fixture(b,500)
            rows=compare(dict(baseline=a,current=b)).rows
            self.assertTrue(any(r['metric']=="HTTP 5xx" and r['delta']==1 for r in rows))
        with patch("studio_core.socket.create_connection") as conn:
            with self.assertRaises(ValueError): tls(dict(host="example.test",port="443",consent="Confirm scope"))
            conn.assert_not_called()
    def test_invalid_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.har";p.write_text('{"log":{"entries":[{"request":{},"response":{}}]}}')
            with self.assertRaises(ValueError): capture(dict(file=p))

    def test_remediation_register_groups_and_redacts(self):
        from studio_core import remediation_register
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.har"
            self.fixture(p)
            doc=json.loads(p.read_text())
            entry=doc["log"]["entries"][0]
            entry["response"]["headers"].append({"name":"Set-Cookie","value":"SECOND_PRIVATE=SECRET; SameSite=None"})
            doc["log"]["entries"].append(json.loads(json.dumps(entry)))
            p.write_text(json.dumps(doc))
            report=remediation_register(dict(file=p,review="Review first"))
            group=next(r for r in report.rows if r["observation"]=="cookie-samesite-none-without-secure")
            self.assertEqual(group["occurrences"],4)
            self.assertEqual(group["affected_entries"],2)
            self.assertEqual(group["sample_percent"],100)
            self.assertEqual(group["evidence_entries"],"1, 2")
            self.assertEqual(group["id"],remediation_register(dict(file=p,review="All")).rows[0]["id"])
            payload=json.dumps(report.as_dict())
            self.assertNotIn("SECOND_PRIVATE",payload)
            self.assertNotIn("SYNTHETIC_SECRET",payload)
            self.assertNotIn("/private",payload)
            self.assertEqual(remediation_register(dict(file=p,review="All",origin="https://other.example")).rows,[])
    def test_limits_and_invalid_url_control(self):
        from studio_core import inspect, origin
        with self.assertRaises(ValueError): origin("https://example.test/\npath")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.har";self.fixture(p)
            with patch("studio_core.MAX_FINDINGS",1),self.assertRaises(ValueError):
                inspect(p)
