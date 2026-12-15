from __future__ import annotations
import asyncio, base64, hashlib, hmac, ipaddress, json, os, re, socket, sqlite3, time, uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
import dns.resolver, httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator

ROOT=Path(__file__).resolve().parent.parent
DB_PATH=Path(os.getenv("DATABASE_PATH",str(ROOT/"traceosint.db")))
VERSION="0.1.0"
app=FastAPI(title="TraceOSINT",version=VERSION,description="Evidence-first OSINT workspace")
limiter=defaultdict(deque); lock=asyncio.Lock()

@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(DB_PATH,timeout=5); con.row_factory=sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON"); con.execute("PRAGMA busy_timeout=5000")
    try:
        yield con; con.commit()
    except Exception:
        con.rollback(); raise
    finally: con.close()

def stamp(): return datetime.now(timezone.utc).isoformat()
def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT DEFAULT '',status TEXT DEFAULT 'open',created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,entity_type TEXT NOT NULL,query TEXT NOT NULL,observation TEXT NOT NULL,source_url TEXT DEFAULT '',source_name TEXT NOT NULL,collected_at TEXT NOT NULL,sha256 TEXT NOT NULL,confidence TEXT DEFAULT 'lead',raw_json TEXT DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,case_id TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL,created_at TEXT NOT NULL);
        """)
@asynccontextmanager
async def lifespan(_):
    init_db(); yield
app.router.lifespan_context=lifespan
app.mount("/static",StaticFiles(directory=str(ROOT/"app"/"static")),name="static")
templates=Jinja2Templates(directory=str(ROOT/"app"/"templates"))

@app.middleware("http")
async def rate_limit(request:Request,call_next):
    if request.url.path.startswith("/api/"):
        client=request.client.host if request.client else "unknown"
        kind="run" if request.url.path.endswith("/run") else "write" if request.method in {"POST","PUT","DELETE"} else "read"
        key=f"{client}:{kind}"; limit={"run":8,"write":12,"read":100}[kind]
        async with lock:
            q=limiter[key]; now=time.monotonic()
            while q and now-q[0]>60: q.popleft()
            if len(q)>=limit: return JSONResponse({"detail":"Rate limit reached; wait before retrying."},status_code=429)
            q.append(now)
    return await call_next(request)

@app.middleware("http")
async def basic_auth(request:Request,call_next):
    user=os.getenv("APP_USERNAME",""); password=os.getenv("APP_PASSWORD","")
    if user and password and request.url.path!="/health" and not (request.method=="HEAD" and request.url.path=="/"):
        try:
            scheme,token=request.headers.get("authorization","").split(" ",1)
            supplied=base64.b64decode(token,validate=True).decode().split(":",1)
            valid=scheme.lower()=="basic" and hmac.compare_digest(supplied[0],user) and hmac.compare_digest(supplied[1],password)
        except Exception: valid=False
        if not valid: return Response(status_code=401,headers={"WWW-Authenticate":'Basic realm="TraceOSINT"'})
    return await call_next(request)

class CaseIn(BaseModel):
    title:str=Field(min_length=2,max_length=120)
    description:str=Field(default="",max_length=1000)
    @field_validator("title")
    @classmethod
    def trim(cls,v): return v.strip()
class RunIn(BaseModel):
    entity_type:str
    query:str=Field(min_length=2,max_length=253)
    @field_validator("entity_type")
    @classmethod
    def type_ok(cls,v):
        if v not in {"domain","username","ip","email"}: raise ValueError("Use domain, username, ip or email")
        return v
    @field_validator("query")
    @classmethod
    def query_ok(cls,v):
        v=v.strip()
        if any(ord(c)<32 for c in v): raise ValueError("Control characters are not allowed")
        return v

def save(case_id,kind,query,observation,source,source_url="",confidence="lead",raw=None):
    raw=raw or {}; collected=stamp()
    payload={"case_id":case_id,"entity_type":kind,"query":query,"observation":observation,"source_name":source,"source_url":source_url,"collected_at":collected,"raw":raw}
    canonical=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False)
    digest=hashlib.sha256(canonical.encode()).hexdigest(); eid=str(uuid.uuid4())
    with db() as c:
        c.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,?)",(eid,case_id,kind,query,observation,source_url,source,collected,digest,confidence,json.dumps(raw,sort_keys=True)))
    return {"id":eid,"entity_type":kind,"query":query,"observation":observation,"source_url":source_url,"source_name":source,"collected_at":collected,"sha256":digest,"confidence":confidence,"raw":raw}

def domain_name(value):
    value=value.lower().strip().rstrip(".")
    if "://" in value: value=urlparse(value).hostname or ""
    if "/" in value or "@" in value or not re.fullmatch(r"[a-z0-9.-]{1,253}",value) or "." not in value or value.startswith(".") or ".." in value:
        raise HTTPException(400,"Enter a valid domain name, not a URL or email.")
    return value

async def run_domain(cid,domain):
    out=[]
    try:
        ips=sorted({x[4][0] for x in socket.getaddrinfo(domain,None,proto=socket.IPPROTO_TCP)})
        out.append(save(cid,"domain",domain,"A/AAAA addresses: "+(", ".join(ips) if ips else "none"),"System DNS resolver",confidence="observed",raw={"addresses":ips}))
    except socket.gaierror as e: out.append(save(cid,"domain",domain,f"Address lookup unavailable ({type(e).__name__}).","System DNS resolver",raw={"error":type(e).__name__}))
    for typ in ("MX","NS","TXT"):
        try:
            vals=[str(x).strip('"')[:500] for x in dns.resolver.resolve(domain,typ,lifetime=3)][:12]
            out.append(save(cid,"domain",domain,f"{typ} records: "+("; ".join(vals) if vals else "none"),"System DNS resolver",confidence="observed",raw={"record_type":typ,"records":vals}))
        except Exception as e: out.append(save(cid,"domain",domain,f"{typ} lookup unavailable ({type(e).__name__}).","System DNS resolver",raw={"record_type":typ,"error":type(e).__name__}))
    url=f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(timeout=8,follow_redirects=False,headers={"User-Agent":"TraceOSINT/0.1"}) as client: r=await client.get(url)
        if r.status_code==200:
            data=r.json(); registrar="Unknown"
            for ent in data.get("entities",[]):
                if "registrar" in ent.get("roles",[]):
                    vc=ent.get("vcardArray",[None,[]])[1]; registrar=next((x[3] for x in vc if len(x)>3 and x[0]=="fn"),registrar)
            statuses=data.get("status",[])
            out.append(save(cid,"domain",domain,f"RDAP record found. Registrar: {registrar}. Status: {', '.join(statuses) or 'not listed'}.","RDAP public registry",url,"observed",{"registrar":registrar,"status":statuses}))
        else: out.append(save(cid,"domain",domain,f"RDAP returned HTTP {r.status_code}.","RDAP public registry",url,raw={"status_code":r.status_code}))
    except Exception as e: out.append(save(cid,"domain",domain,f"RDAP unavailable ({type(e).__name__}).","RDAP public registry",url,raw={"error":type(e).__name__}))
    return out

async def run_ip(cid,value):
    try: ip=ipaddress.ip_address(value)
    except ValueError: raise HTTPException(400,"Enter a valid IPv4 or IPv6 address.")
    if not ip.is_global: raise HTTPException(400,"Only globally routable public IP addresses can be queried.")
    url=f"https://rdap.org/ip/{ip.compressed}"
    try:
        async with httpx.AsyncClient(timeout=8,follow_redirects=False) as client: r=await client.get(url)
        if r.status_code==200:
            d=r.json(); name=d.get("name","Not provided"); country=d.get("country","Not provided")
            return [save(cid,"ip",ip.compressed,f"RDAP network: {name}; country: {country}.","RDAP public registry",url,"observed",{"name":name,"country":country,"handle":d.get("handle"),"startAddress":d.get("startAddress"),"endAddress":d.get("endAddress")})]
        return [save(cid,"ip",ip.compressed,f"RDAP returned HTTP {r.status_code}.","RDAP public registry",url,raw={"status_code":r.status_code})]
    except Exception as e: return [save(cid,"ip",ip.compressed,f"RDAP unavailable ({type(e).__name__}).","RDAP public registry",url,raw={"error":type(e).__name__})]

async def run_username(cid,user):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,30}",user): raise HTTPException(400,"Username must be 2–30 letters, numbers, dot, underscore or hyphen.")
    targets=[("GitHub",f"https://github.com/{user}"),("GitLab",f"https://gitlab.com/{user}"),("Reddit",f"https://www.reddit.com/user/{user}/")]
    out=[]
    async with httpx.AsyncClient(timeout=6,follow_redirects=False,headers={"User-Agent":"TraceOSINT/0.1 public profile check"}) as client:
        for name,url in targets:
            try:
                r=await client.get(url)
                msg=f"Public profile URL responded on {name}; manual verification required." if r.status_code==200 else f"{name} returned HTTP {r.status_code}; result is inconclusive."
                out.append(save(cid,"username",user,msg,f"{name} public profile URL",url,raw={"http_status":r.status_code}))
            except Exception as e: out.append(save(cid,"username",user,f"{name} check unavailable ({type(e).__name__}).",f"{name} public profile URL",url,raw={"error":type(e).__name__}))
    return out

async def run_email(cid,email):
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): raise HTTPException(400,"Enter a valid email address.")
    domain=domain_name(email.rsplit("@",1)[1])
    return [save(cid,"email",email,f"Syntax valid; domain component: {domain}. Mailbox existence and ownership are not verified.","Local format validation",confidence="observed",raw={"domain":domain,"mailbox_verified":False})]

@app.head("/")
async def health_head(): return Response(status_code=200)
@app.get("/",response_class=HTMLResponse)
async def home(request:Request): return templates.TemplateResponse(request=request,name="index.html",context={"version":VERSION})
@app.get("/health")
async def health(): return {"status":"ok","service":"TraceOSINT","version":VERSION}
@app.get("/api/cases")
async def cases():
    with db() as c: rows=c.execute("SELECT c.*,COUNT(e.id) evidence_count FROM cases c LEFT JOIN evidence e ON e.case_id=c.id GROUP BY c.id ORDER BY c.updated_at DESC").fetchall()
    return [dict(x) for x in rows]
@app.post("/api/cases",status_code=201)
async def create_case(p:CaseIn):
    cid=str(uuid.uuid4()); t=stamp()
    with db() as c:
        c.execute("INSERT INTO cases VALUES(?,?,?,'open',?,?)",(cid,p.title,p.description,t,t))
        c.execute("INSERT INTO audit_log(case_id,action,details,created_at) VALUES(?,?,?,?)",(cid,"case_created",p.title,t))
    return {"id":cid,"title":p.title,"description":p.description,"status":"open","created_at":t,"updated_at":t,"evidence_count":0}
@app.get("/api/cases/{cid}")
async def get_case(cid):
    with db() as c:
        case=c.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone()
        if not case: raise HTTPException(404,"Case not found")
        evidence=c.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY collected_at DESC",(cid,)).fetchall()
        logs=c.execute("SELECT * FROM audit_log WHERE case_id=? ORDER BY created_at DESC",(cid,)).fetchall()
    ev=[]
    for row in evidence:
        item=dict(row); item["raw"]=json.loads(item.pop("raw_json")); ev.append(item)
    return {"case":dict(case),"evidence":ev,"audit":[dict(x) for x in logs]}
@app.post("/api/cases/{cid}/run")
async def run(cid,p:RunIn):
    with db() as c:
        if not c.execute("SELECT id FROM cases WHERE id=?",(cid,)).fetchone(): raise HTTPException(404,"Case not found")
    q=p.query
    result=await (run_domain(cid,domain_name(q)) if p.entity_type=="domain" else run_ip(cid,q) if p.entity_type=="ip" else run_username(cid,q) if p.entity_type=="username" else run_email(cid,q))
    t=stamp()
    with db() as c:
        c.execute("UPDATE cases SET updated_at=? WHERE id=?",(t,cid))
        c.execute("INSERT INTO audit_log(case_id,action,details,created_at) VALUES(?,?,?,?)",(cid,"investigation_run",f"{p.entity_type}:{q}; {len(result)} observations",t))
    return {"count":len(result),"evidence":result,"notice":"Observations are leads, not identity attribution. Independently verify."}
@app.get("/api/graph/{cid}")
async def graph(cid):
    with db() as c:
        if not c.execute("SELECT id FROM cases WHERE id=?",(cid,)).fetchone(): raise HTTPException(404,"Case not found")
        rows=c.execute("SELECT entity_type,query,source_name FROM evidence WHERE case_id=?",(cid,)).fetchall()
    nodes={}
    for r in rows:
        k=f"{r['entity_type']}:{r['query']}"; nodes.setdefault(k,{"id":k,"label":r["query"],"type":r["entity_type"],"evidence":0,"sources":[]})
        nodes[k]["evidence"]+=1
        if r["source_name"] not in nodes[k]["sources"]: nodes[k]["sources"].append(r["source_name"])
    return {"nodes":list(nodes.values()),"edges":[],"note":"No relationship is inferred from shared identifiers alone."}
@app.get("/api/catalog")
async def catalog():
    tools=[("Maigret","username","MIT","https://github.com/soxoj/maigret"),("Sherlock","username","MIT","https://github.com/sherlock-project/sherlock"),("Blackbird","username","Upstream licence","https://github.com/p1ngul1n0/blackbird"),("Social Analyzer","username","AGPL-3.0","https://github.com/qeeqbox/social-analyzer"),("Amass","domain","Apache-2.0","https://github.com/owasp-amass/amass"),("Subfinder","domain","MIT","https://github.com/projectdiscovery/subfinder"),("DNSrecon","domain","GPL-2.0","https://github.com/darkoperator/dnsrecon"),("ExifTool","file","GPL/Artistic","https://exiftool.org/"),("YARA","file","BSD-3-Clause","https://github.com/VirusTotal/yara"),("oletools","file","BSD","https://github.com/decalage2/oletools"),("MISP","threat intelligence","AGPL-3.0","https://github.com/MISP/MISP"),("ArchiveBox","evidence","AGPL-3.0","https://github.com/ArchiveBox/ArchiveBox")]
    return {"free_local":[{"name":n,"category":c,"license":l,"api_key_required":False,"url":u,"mode":"local/self-hosted candidate; not bundled in this MVP"} for n,c,l,u in tools],"social_recognition_engines":engine_catalog(),"free_public_sources":[{"name":"System DNS","api_key_required":False},{"name":"Public RDAP","api_key_required":False},{"name":"Public profile URL checks","api_key_required":False}],"optional_providers":[{"name":"OpenRouter","env":"OPENROUTER_API_KEY","url":"https://openrouter.ai/","purpose":"Optional AI; quotas/pricing vary"},{"name":"Google Gemini","env":"GEMINI_API_KEY","url":"https://ai.google.dev/","purpose":"Optional AI; free quotas vary"},{"name":"Tavily","env":"TAVILY_API_KEY","url":"https://tavily.com/","purpose":"Optional search; free quota varies"}]}


# Phase 1: social username recognition. Third-party engines are optional executables.
from app.social_recognition import engine_catalog, run_recognition

class SocialSearchIn(BaseModel):
    username: str = Field(min_length=2, max_length=30)
    engines: list[str] | None = None

    @field_validator("username")
    @classmethod
    def valid_username(cls, value):
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{2,30}", value):
            raise ValueError("Username must be 2–30 letters, numbers, dot, underscore or hyphen.")
        return value

    @field_validator("engines")
    @classmethod
    def valid_engines(cls, value):
        if value is not None and (not value or len(value) > 5 or len(set(value)) != len(value)):
            raise ValueError("Select one or more unique recognition engines.")
        return value

@app.get("/api/social-recognition/tools")
async def social_recognition_tools():
    return {"engines": engine_catalog(),
            "execution": "Third-party engines run sequentially to limit memory use.",
            "notice": "Findings are leads, not proof of identity."}

@app.post("/api/cases/{cid}/social-search")
async def social_search(cid: str, payload: SocialSearchIn):
    with db() as c:
        if not c.execute("SELECT id FROM cases WHERE id=?", (cid,)).fetchone():
            raise HTTPException(404, "Case not found")
    try:
        result = await run_recognition(payload.username, payload.engines)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    stored = []
    for item in result["findings"]:
        engine = item.get("engine", "unknown")
        platform = item.get("platform", "public profile")
        url = item.get("url", "")
        stored.append(save(
            cid, "username", payload.username,
            f"Candidate public profile on {platform}, reported by {engine}. "
            "This is not identity confirmation.",
            f"Social recognition · {engine}", url, "lead",
            {"engine": engine, "platform": platform, "status": item.get("status"),
             "http_status": item.get("http_status"), "note": item.get("note")}
        ))
    now = stamp()
    with db() as c:
        c.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, cid))
        c.execute("INSERT INTO audit_log(case_id,action,details,created_at) VALUES(?,?,?,?)",
                  (cid, "social_recognition", f"{payload.username}; {len(result['engines'])} engines; {len(stored)} leads", now))
    return {**result, "stored_count": len(stored), "evidence": stored}
