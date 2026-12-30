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
