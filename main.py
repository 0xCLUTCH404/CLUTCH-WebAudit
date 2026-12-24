import urllib.request,sys,json
HEADERS=['Content-Security-Policy','Strict-Transport-Security','X-Content-Type-Options','Referrer-Policy']
def audit(headers): return {h:headers.get(h) for h in HEADERS}
if __name__=='__main__':
 with urllib.request.urlopen(sys.argv[1],timeout=10) as r: print(json.dumps(audit(r.headers),indent=2))
