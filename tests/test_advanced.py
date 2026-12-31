import json,tempfile,unittest
from pathlib import Path
from studio_core import remediation_followup,remediation_register
class FollowupTests(unittest.TestCase):
    def test_context_rates_and_redaction(self):
        def entry(html=True,csp=False,cookie=False):
            headers=[dict(name="Content-Type",value="text/html" if html else "application/json")]
            if csp:headers.append(dict(name="Content-Security-Policy",value="default-src 'self'"))
            if cookie:headers.extend([dict(name="Set-Cookie",value="secret=value; SameSite=None")]*2)
            return dict(request=dict(url="https://example.test/PRIVATE?token=SECRET"),response=dict(status=200,headers=headers))
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/"a.har",Path(d)/"b.har"
            def write(p,entries):p.write_text(json.dumps(dict(log=dict(entries=entries))))
            write(a,[entry(cookie=True),entry(False)])
            write(b,[entry(csp=True),entry(csp=False),entry(False)])
            result=remediation_followup(dict(baseline=a,current=b))
            rows={r["observation"]:r for r in result.rows}
            c=rows["CSP not observed"]
            self.assertEqual((c["baseline_sample"],c["current_sample"],c["baseline_percent"],c["current_percent"],c["delta_pp"]),(1,2,100,50,-50))
            self.assertEqual(c["id"],next(r["id"] for r in remediation_register(dict(file=a)).rows if r["observation"]=="CSP not observed"))
            cookie=rows["cookie-samesite-none-without-secure"]
            self.assertEqual((cookie["baseline_affected"],cookie["status"]),(1,"Incomparable"))
            self.assertNotIn("SECRET",json.dumps(result.as_dict()))
            write(b,[entry(False)])
            c=next(r for r in remediation_followup(dict(baseline=a,current=b)).rows if r["observation"]=="CSP not observed")
            self.assertEqual((c["status"],c["current_percent"]),("Incomparable",None))
