"""Passive HTTP capture review and single authorized TLS handshake."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email.message import Message
import hashlib
import ipaddress
import math
import socket
import ssl
from urllib.parse import urlsplit
from studio_common import Field, Operation, Report, read_local, strict_json, checked_text
import main as legacy

MAX_ENTRIES=20000
METHODS={"GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","TRACE","CONNECT"}
COLS=("entry","origin","method","status","media","milliseconds","signal","detail")


def origin(url):
    if not isinstance(url,str) or len(url)>8192: raise ValueError("Invalid capture URL")
    try:
        u=urlsplit(url); host=u.hostname
        if u.scheme not in ("http","https") or not host or u.username or u.password: raise ValueError()
        host=host.encode("idna").decode("ascii").lower()
        port=u.port
        if not host or any(c in host for c in " \r\n\t") or len(host)>253: raise ValueError()
        if ":" in host: host=f"[{host}]"
        default=443 if u.scheme=="https" else 80
        return f"{u.scheme}://{host}"+(f":{port}" if port and port!=default else "")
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
        duration=round(duration,2) if isinstance(duration,(int,float)) and not isinstance(duration,bool) and math.isfinite(duration) and 0<=duration<=86400000 else None
        headers=header_map(res.get("headers",[]))
        content=headers.get("Content-Type","").split(";",1)[0].strip().lower()
        # Restrict media labels to known classes instead of arbitrary header values.
        media="HTML" if content in ("text/html","application/xhtml+xml") else "JSON" if content=="application/json" or content.endswith("+json") else "Other"
        base={"entry":i,"origin":org,"method":method,"status":status,"media":media,"milliseconds":duration}
        observed.append(base)
        def add(rule, detail): findings.append(dict(base,signal=rule,detail=detail))
        if status and status>=500: add("Server error","HTTP 5xx observed; investigate server logs.")
        if org.startswith("http://"): add("Plain HTTP","Capture used unencrypted HTTP; assess intended deployment.")
        if org.startswith("https://") and status and not headers.get("Strict-Transport-Security"):
            add("HSTS not observed","Review transport policy for this HTTPS origin; a single response is not a complete assessment.")
        if media=="HTML" and 200<=status<300 and not headers.get("Content-Security-Policy"):
            add("CSP not observed","Review browser content policy for rendered HTML.")
        if media=="HTML" and 200<=status<300 and not headers.get("X-Frame-Options") and "frame-ancestors" not in headers.get("Content-Security-Policy","").lower():
            add("Framing policy not observed","Review intended framing allowance.")
        if status and headers.get("X-Content-Type-Options","").lower().strip()!="nosniff":
            add("No nosniff observed","Review MIME sniffing policy in context.")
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


def operations(_backend=None):
    har=Field("file","Local HAR capture","file")
    return [Operation("HTTP traffic inventory","Inspect a local HAR capture without retaining credentials or response content.",(har,),capture),Operation("Security observations","Review contextual transport, header and cookie-policy observations from the capture.",(har,),findings),Operation("Compare audit captures","Compare security observations and traffic counts by origin.",(Field("baseline","Baseline HAR","file"),Field("current","Current HAR","file")),compare),Operation("TLS certificate review","Make one verified TLS connection to an explicitly authorized server; no probing or requests.",(Field("host","Authorized hostname"),Field("port","Port",default="443"),Field("consent","Authorization","choice","Confirm scope",("Confirm scope","I am authorized"))),tls)]
