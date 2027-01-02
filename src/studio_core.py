"""Passive HTTP capture review and single authorized TLS handshake."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email.message import Message
import hashlib
import ipaddress
import math
import re
import socket
import ssl
from urllib.parse import urlsplit
from studio_common import Field, Operation, Report, read_local, strict_json, checked_text
import main as legacy

MAX_ENTRIES=20000
MAX_FINDINGS=100000
METHODS={"GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","TRACE","CONNECT"}
COLS=("entry","origin","method","status","media","milliseconds","signal","detail")


def origin(url):
    if not isinstance(url,str) or len(url)>8192 or url!=url.strip() or any(ord(c)<32 or ord(c)==127 for c in url): raise ValueError("Invalid capture URL")
    try:
        u=urlsplit(url); host=u.hostname
        if u.scheme not in ("http","https") or not host or u.username is not None or u.password is not None: raise ValueError()
        port=u.port
        if port==0: raise ValueError()
        if u.netloc.startswith("["):
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?",u.netloc) or "%" in host: raise ValueError()
            host=f"[{ipaddress.IPv6Address(host).compressed}]"
        else:
            if ":" in u.netloc and not re.fullmatch(r"[^:]+:[0-9]+",u.netloc): raise ValueError()
            host=host.encode("idna").decode("ascii").lower()
            labels=(host[:-1] if host.endswith(".") else host).split(".")
            if len(host)>253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in labels): raise ValueError()
        default=443 if u.scheme=="https" else 80
        return f"{u.scheme}://{host}"+(f":{port}" if port is not None and port!=default else "")
    except (ValueError,UnicodeError) as exc: raise ValueError("Invalid HTTP(S) capture origin") from exc


def header_map(headers):
    if not isinstance(headers,list) or len(headers)>512: raise ValueError("Invalid response header list")
    out=Message()
    for h in headers:
        if not isinstance(h,dict): raise ValueError("Invalid response header record")
        name=h.get("name");value=h.get("value")
        if not isinstance(name,str) or not isinstance(value,str) or len(name)>128 or len(value)>16384 or any(c in name+value for c in "\r\n\x00"):
            raise ValueError("Malformed response header")
        # Only header values needed for local policy evaluation; no other header data retained.
        if name.lower() in {"content-type","content-security-policy","strict-transport-security","x-content-type-options","referrer-policy","x-frame-options","set-cookie","permissions-policy"}:
            out[name]=value
    return out


def inspect(path):
    doc=strict_json(read_local(path,48*1024*1024).decode("utf-8-sig"))
    log=doc.get("log") if isinstance(doc,dict) else None
    entries=log.get("entries") if isinstance(log,dict) else None
    if not isinstance(entries,list) or len(entries)>MAX_ENTRIES:
        raise ValueError(f"HAR requires log.entries, at most {MAX_ENTRIES:,} entries")
    observed=[]; findings=[]
    for i,entry in enumerate(entries,1):
        if not isinstance(entry,dict): raise ValueError(f"Entry {i}: expected object")
        req=entry.get("request");res=entry.get("response")
        if not isinstance(req,dict) or not isinstance(res,dict): raise ValueError(f"Entry {i}: invalid request/response")
        org=origin(req.get("url")); method=req.get("method")
        if not isinstance(method,str) or method.upper() not in METHODS: method="OTHER"
        else: method=method.upper()
        status=res.get("status")
        if type(status) is not int or status<0 or status>599: raise ValueError(f"Entry {i}: invalid HTTP status")
        duration=entry.get("time")
        duration=round(duration,2) if isinstance(duration,(int,float)) and not isinstance(duration,bool) and 0<=duration<=86400000 and math.isfinite(duration) else None
        headers=header_map(res.get("headers",[]))
        content=headers.get("Content-Type","").split(";",1)[0].strip().lower()
        # Restrict media labels to known classes instead of arbitrary header values.
        media="HTML" if content in ("text/html","application/xhtml+xml") else "JSON" if content=="application/json" or content.endswith("+json") else "Other"
        base={"entry":i,"origin":org,"method":method,"status":status,"media":media,"milliseconds":duration}
        observed.append(base)
        def add(rule, detail):
            if len(findings)>=MAX_FINDINGS:
                raise ValueError("Capture exceeds the 100,000-observation limit; split the authorized capture")
            findings.append(dict(base,signal=rule,detail=detail))
        if status and status>=500: add("Server error","HTTP 5xx observed; investigate server logs.")
        if org.startswith("http://"): add("Plain HTTP","Capture used unencrypted HTTP; assess intended deployment.")
        rules={f["rule"] for f in legacy.header_findings(org,status,headers)}
        if status:
            if "hsts-missing" in rules:
                add("HSTS not observed","Review transport policy for this HTTPS origin; a single response is not a complete assessment.")
            elif "hsts-inactive" in rules:
                add("HSTS inactive","The observed HSTS header has no positive max-age directive; verify intended policy in context.")
            if "nosniff-missing" in rules:
                add("No nosniff observed","Review MIME sniffing policy in context.")
        if "csp-missing" in rules:
            add("CSP not observed","Review browser content policy for rendered HTML.")
        if media=="HTML" and 200<=status<300 and status not in (204,205):
            xfo=any(value.strip().upper() in ("DENY","SAMEORIGIN") for value in headers.get_all("X-Frame-Options",[]))
            # Inspect directive names, not substrings in URLs or other directive values.
            frame=any(parts[0].lower()=="frame-ancestors" for policy in headers.get_all("Content-Security-Policy",[])
                      for directive in re.split(r"[;,]",policy) if (parts:=directive.split()))
            if not xfo and not frame:
                add("Framing policy not observed","No recognized X-Frame-Options value or frame-ancestors directive was observed; review intended framing allowance.")
        for f in legacy.cookie_findings(headers):
            add(f["rule"],f["detail"])  # no cookie name or value exported
        malformed=legacy.audit_cookies(headers)["malformed_set_cookie"]
        if malformed: add("Malformed cookie attributes",f"{malformed} cookie records could not be parsed.")
    return observed,findings


def capture(v):
    obs,findings=inspect(v["file"])
    rows=[dict(x,signal="Response",detail="Observed HTTP metadata; bodies, paths and query strings excluded") for x in obs]
    return Report("HAR response inventory",COLS,rows,{"Responses":len(obs),"Origins":len({x['origin'] for x in obs}),"Signals":len(findings),"Server errors":sum(x['status']>=500 for x in obs)},dict(Counter(str(x['status']//100)+"xx" for x in obs)),["Passive review only. No capture body, credentials, cookie name/value, request URL path or query is exported. Imported origins may be sensitive."])


def findings(v):
    obs,signals=inspect(v["file"])
    return Report("HTTP security observations",COLS,signals,{"Responses":len(obs),"Observations":len(signals),"Kinds":len({x['signal'] for x in signals})},dict(Counter(x['signal'] for x in signals).most_common(6)),["Contextual policy observations are not confirmed vulnerabilities. Only authorized, sanitized captures; no automatic testing or requests."])


def compare(v):
    def summarize(path):
        obs,fs=inspect(path); result=defaultdict(Counter)
        for x in obs: result[x["origin"]]["Responses"]+=1;result[x["origin"]]["HTTP 5xx"]+=x["status"]>=500
        for x in fs: result[x["origin"]][x["signal"]]+=1
        return result
    a,b=summarize(v["baseline"]),summarize(v["current"])
    rows=[]
    for org in sorted(set(a)|set(b)):
        for metric in sorted(set(a[org])|set(b[org])):
            before,after=a[org][metric],b[org][metric]
            rows.append({"origin":org,"metric":metric,"baseline":before,"current":after,"delta":after-before})
    return Report("Capture comparison",("origin","metric","baseline","current","delta"),rows,{"Origins":len(set(a)|set(b)),"Changes":sum(r['delta']!=0 for r in rows)},dict(Counter("Increased" if r['delta']>0 else "Decreased" if r['delta']<0 else "Unchanged" for r in rows)),["Absolute counts depend on the sampled traffic volume; no change is automatically labeled a fix or vulnerability."])

# Workflow order, not a vulnerability rating or CVSS score.
REVIEW_GUIDANCE = {
    "Plain HTTP": ("Review first", "Confirm which endpoints are intended to require protected transport and review the HTTPS redirect policy.", "Review a fresh authorized capture for intended HTTPS use; do not infer success from one response."),
    "HSTS not observed": ("Policy review", "Review HSTS deployment requirements and compatibility with the actual domain architecture.", "Compare HTTPS responses after the owner validates the policy."),
    "HSTS inactive": ("Policy review", "Review the observed max-age directive and the intended HSTS deployment.", "Compare authorized HTTPS responses after the owner validates the policy; do not infer browser state from a capture alone."),
    "CSP not observed": ("Policy review", "Review the application's content security policy in the context of its rendered HTML and dependencies.", "Validate the owner-approved policy with a fresh capture and application regression tests."),
    "Framing policy not observed": ("Policy review", "Confirm which trusted contexts, if any, should embed the application before choosing a framing policy.", "Review the intended framing policy on the relevant HTML responses."),
    "No nosniff observed": ("Policy review", "Review response content types and the intended MIME sniffing policy.", "Compare response headers and correct content types in a fresh capture."),
    "Server error": ("Operational review", "Correlate the observed server error with authorized service-side logs and release history.", "Repeat approved regression tests and review the relevant service logs."),
    "Malformed cookie attributes": ("Policy review", "Review cookie syntax in the application and its framework; do not copy private cookie values into reports.", "Check new sanitized captures and regression tests."),
    "cookie-samesite-none-without-secure": ("Review first", "Review whether cross-site behavior is intended and confirm compatible Secure attributes.", "Review sanitized Set-Cookie policy after the application owner tests relevant flows."),
    "cookie-samesite-invalid": ("Policy review", "Review supported SameSite values in the application and framework configuration.", "Verify corrected policy in a fresh sanitized capture."),
    "cookie-prefix-without-secure": ("Review first", "Review cookie prefix requirements together with the intended transport and cookie configuration.", "Confirm the relevant owner-approved cookie attributes without retaining cookie names or values."),
    "cookie-host-prefix-domain": ("Policy review", "Review the cookie's intended host scope and prefix requirements.", "Review sanitized cookie attributes after owner-approved changes."),
    "cookie-host-prefix-path": ("Policy review", "Review the intended cookie path together with the prefix requirements.", "Review sanitized attributes and affected browser behavior in a test deployment.")
}
ORDER = {"Review first": 0, "Policy review": 1, "Operational review": 2}

def remediation_register(v):
    responses, observations = inspect(v["file"])
    totals = Counter(row["origin"] for row in responses)
    groups = {}
    for obs in observations:
        org, signal = obs["origin"], obs["signal"]
        bucket = groups.setdefault((org, signal), {"occurrences": 0, "entries": set()})
        bucket["occurrences"] += 1
        bucket["entries"].add(obs["entry"])
    rows = []
    requested = v.get("review", "All")
    if requested not in ("All", *ORDER):
        raise ValueError("Invalid review filter")
    requested_origin = origin(v["origin"]) if v.get("origin") else None
    for (org, signal), bucket in groups.items():
        review, action, validation = REVIEW_GUIDANCE.get(signal, (
            "Policy review", "Review the observed policy in context with the maintainer.", "Validate with authorized regression evidence."))
        if requested != "All" and review != requested:
            continue
        if requested_origin and org != requested_origin:
            continue
        entries = sorted(bucket["entries"])
        count = len(entries)
        rows.append({"id": "WA-" + hashlib.sha256((org + "\n" + signal).encode()).hexdigest()[:16],
                     "origin": org, "review_order": review, "observation": signal,
                     "occurrences": bucket["occurrences"], "affected_entries": count, "origin_entries": totals[org],
                     "sample_percent": round(100 * count / totals[org], 2),
                     "evidence_entries": ", ".join(map(str, entries[:12])) + (" …" if count > 12 else ""),
                     "review_action": action, "verification": validation})
    rows.sort(key=lambda r: (ORDER[r["review_order"]], -r["affected_entries"], r["origin"], r["observation"]))
    return Report("Remediation review register", ("id", "origin", "review_order", "observation", "occurrences",
                  "affected_entries", "origin_entries", "sample_percent", "evidence_entries", "review_action", "verification"),
                  rows, {"Responses": len(responses), "Review groups": len(rows),
                          "Review first": sum(r["review_order"] == "Review first" for r in rows)},
                  dict(Counter(r["review_order"] for r in rows)),
                  ["Groups are deterministic origin/observation pairs, not verified vulnerabilities or CVSS ratings. Affected entries are deduplicated; repeated cookie observations may have more occurrences than entries. Percentages use all captured entries for that origin, not eligible response coverage. Evidence entry numbers refer to the supplied HAR (one-based); at most 12 references per group. No raw cookie data, URLs paths/queries or bodies are copied."],
                  metadata={"max_evidence_references_per_group": 12, "finding_bound": MAX_FINDINGS})


def tls(v):
    host=checked_text(v["host"],"hostname",253)
    if v["consent"]!="I am authorized": raise ValueError("Confirm authorization before a TLS connection")
    if any(c in host for c in "/\\@?#[] ") or host.startswith("-"): raise ValueError("Enter only a DNS hostname or IP address, not a URL")
    try: host=str(ipaddress.ip_address(host))
    except ValueError:
        host=host.encode("idna").decode("ascii").lower().rstrip(".")
        if not host or any(not part or part.startswith("-") or part.endswith("-") or not all(c.isascii() and (c.isalnum() or c=="-") for c in part) for part in host.split(".")): raise ValueError("Invalid hostname")
    port=int(v["port"])
    if not 1<=port<=65535: raise ValueError("Invalid TLS port")
    ctx=ssl.create_default_context()
    with socket.create_connection((host,port),timeout=7) as conn:
        with ctx.wrap_socket(conn,server_hostname=host) as wrapped:
            cert=wrapped.getpeercert();der=wrapped.getpeercert(binary_form=True)
            expires=cert.get("notAfter"); days=math.floor((ssl.cert_time_to_seconds(expires)-datetime.now(timezone.utc).timestamp())/86400) if expires else None
            rows=[{"property":"Hostname","value":host},{"property":"Verified TLS","value":wrapped.version()},{"property":"Negotiated cipher","value":wrapped.cipher()[0]},{"property":"Certificate SHA-256","value":hashlib.sha256(der).hexdigest()},{"property":"Not after","value":expires},{"property":"Days remaining","value":days},{"property":"SAN count","value":len(cert.get("subjectAltName",()))}]
    return Report("Authorized TLS handshake",("property","value"),rows,{"Verification":"Passed","Days remaining":days if days is not None else "Unknown"},notes=["One direct TLS handshake using the operating trust store and hostname validation. No fallback to unverified TLS, HTTP requests, replay or cipher probing."])


def remediation_followup(v):
    def summarize(path):
        responses, observations = inspect(path)
        eligible=defaultdict(Counter)
        affected=defaultdict(set)
        for row in responses:
            org, status, media=row["origin"],row["status"],row["media"]
            eligible[org]["all"] += 1
            if status: eligible[org]["response"] += 1
            if org.startswith("https://") and status: eligible[org]["https"] += 1
            if media=="HTML" and 200<=status<300 and status not in (204,205): eligible[org]["html"] += 1
        for row in observations:
            affected[(row["origin"],row["signal"])].add(row["entry"])
        return eligible,affected
    a,old=summarize(v["baseline"]); b,new=summarize(v["current"])
    rows=[]
    for org,signal in sorted(old.keys()|new.keys()):
        category={"HSTS not observed":"https","HSTS inactive":"https","CSP not observed":"html","Framing policy not observed":"html","No nosniff observed":"response","Server error":"response"}.get(signal,"all")
        x,y=old.get((org,signal),set()),new.get((org,signal),set())
        n,m=a[org][category],b[org][category]
        # Cookie denominators are capture entries, never inferred cookie-policy eligibility.
        before,after=(round(100*len(x)/n,2) if n else None),(round(100*len(y)/m,2) if m else None)
        status="Incomparable" if not n or not m else "Persistent" if x and y else "Not re-observed" if x else "Newly observed"
        if signal.startswith("cookie-") or signal=="Malformed cookie attributes":
            if not x or not y: status="Incomparable"
        review,action,verification=REVIEW_GUIDANCE.get(signal,("Policy review","Review in context.","Validate with authorized regression evidence."))
        refs=lambda items:", ".join(str(i) for i in sorted(items)[:12])+(" …" if len(items)>12 else "")
        rows.append(dict(id="WA-"+hashlib.sha256((org+"\n"+signal).encode()).hexdigest()[:16],origin=org,observation=signal,status=status,
            baseline_affected=len(x),baseline_sample=n,current_affected=len(y),current_sample=m,baseline_percent=before,current_percent=after,
            delta_pp=round(after-before,2) if before is not None and after is not None else None,baseline_entries=refs(x),current_entries=refs(y),review_action=action,verification=verification))
    statuses=Counter(r["status"] for r in rows)
    columns=("id","origin","observation","status","baseline_affected","baseline_sample","current_affected","current_sample","baseline_percent","current_percent","delta_pp","baseline_entries","current_entries","review_action","verification")
    return Report("Remediation follow-up",columns,rows[:MAX_ENTRIES],{"Review groups":len(rows),"Displayed":min(len(rows),MAX_ENTRIES)},dict(statuses),
        ["Sample-normalized rates are not proof of remediation. HTML and HTTPS checks use eligible responses; cookie rates use all capture entries and cannot establish absence of a comparable cookie. One-based evidence references are capped at twelve per capture. No requests or private header values."],
        metadata={"truncated":len(rows)>MAX_ENTRIES})


def operations(_backend=None):
    har=Field("file","Local HAR capture","file")
    return [Operation("HTTP traffic inventory","Inspect a local HAR capture without retaining credentials or response content.",(har,),capture),Operation("Security observations","Review contextual transport, header and cookie-policy observations from the capture.",(har,),findings),Operation("Compare audit captures","Compare security observations and traffic counts by origin.",(Field("baseline","Baseline HAR","file"),Field("current","Current HAR","file")),compare),Operation("TLS certificate review","Make one verified TLS connection to an explicitly authorized server; no probing or requests.",(Field("host","Authorized hostname"),Field("port","Port",default="443"),Field("consent","Authorization","choice","Confirm scope",("Confirm scope","I am authorized"))),tls),Operation("Remediation register","Group contextual observations, prioritize review and document verification options; no CVSS or exploitability assertions.",(har,Field("review","Review order","choice","All",("All","Review first","Policy review","Operational review")),Field("origin","Exact HTTP(S) origin",optional=True)),remediation_register), Operation("Remediation follow-up","Compare two local captures with contextual sample coverage and evidence references.",(Field("baseline","Baseline HAR","file"),Field("current","Current HAR","file")),remediation_followup)]
