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

    def test_origin_rejects_ambiguous_authorities_and_normalizes_ipv6(self):
        from studio_core import origin
        for value in ('https://@example.test/', 'https://:@example.test/',
                      'https://example.test:0/', 'https://example.test:/',
                      'https://example.test\\PRIVATE_MARKER/', 'https://[::1]junk/',
                      'https://[fe80::1%25PRIVATE_MARKER]/', 'https://a%2fb.test/',
                      'https://-bad.test/', 'https://bad..test/'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                origin(value)
        self.assertEqual(origin('https://[2001:0db8:0:0::1]:443/private?secret=x'), 'https://[2001:db8::1]')
        self.assertEqual(origin('https://BÜCHER.example:8443/path'), 'https://xn--bcher-kva.example:8443')
        self.assertEqual(origin('http://LocalHost:80/'), 'http://localhost')

    def test_hsts_inactive_blank_csp_invalid_frame_policy_and_duration(self):
        from studio_core import remediation_followup
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/'before.har',Path(d)/'after.har';self.fixture(a)
            doc=json.loads(a.read_text());e=doc['log']['entries'][0]
            e['response']['headers']=[{'name':'Content-Type','value':'text/html'},
                {'name':'Strict-Transport-Security','value':'max-age=0'},
                {'name':'Content-Security-Policy','value':'   '},
                {'name':'X-Frame-Options','value':'ALLOW-FROM https://PRIVATE_MARKER.example'}]
            e['time']=10**400
            extra=json.loads(json.dumps(e));extra['response']['status']=204
            extra['response']['headers']=[{'name':'Content-Type','value':'text/html'},
                {'name':'Strict-Transport-Security','value':'max-age=123'}]
            e2=json.loads(json.dumps(e));e2['response']['headers'][2]['value']='default-src https://frame-ancestors.example'
            doc['log']['entries']=[e,extra,e2];a.write_text(json.dumps(doc))
            r=findings({'file':a});signals={(x['entry'],x['signal']) for x in r.rows}
            self.assertIn((1,'HSTS inactive'),signals);self.assertNotIn((1,'HSTS not observed'),signals)
            self.assertIn((1,'CSP not observed'),signals);self.assertIn((1,'Framing policy not observed'),signals)
            self.assertIn((3,'Framing policy not observed'),signals)
            self.assertNotIn((2,'CSP not observed'),signals);self.assertNotIn((2,'Framing policy not observed'),signals)
            self.assertIsNone(capture({'file':a}).rows[0]['milliseconds'])
            self.assertNotIn('PRIVATE_MARKER',json.dumps(r.as_dict()))
            for entry in (e,e2):
                entry['response']['headers'][1]['value']='max-age=31536000'
                entry['response']['headers'][2]['value']="default-src 'self'; frame-ancestors 'none'"
                entry['response']['headers'][3]['value']='DENY'
            b.write_text(json.dumps(doc))
            follow=remediation_followup({'baseline':a,'current':b})
            rows={x['observation']:x for x in follow.rows}
            self.assertEqual((rows['HSTS inactive']['baseline_sample'],rows['HSTS inactive']['status']),(3,'Not re-observed'))
            self.assertEqual((rows['Framing policy not observed']['baseline_sample'],rows['Framing policy not observed']['baseline_affected']),(2,2))
