"""Ordinary PyPI packages for training: newest release file (the one the model reads: sdist first, 20 MB or less) and its PyPI JSON, in three groups,
then the dependencies the guard would scan in full (released within 30 days, or source only). Stored, never run. venv/bin/python -I collect_benign.py <per_group> [folder under AEGIS_PYPI_DATA, default benign]"""
import json,random,re,sys,time,os,subprocess,hashlib,threading,urllib.request,urllib.error,xmlrpc.client
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone,timedelta
from pathlib import Path
from packaging.requirements import Requirement
from packaging.version import Version,InvalidVersion
import sys;sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent));from common import ROOT,GUARD_ML,D,OLD,REPO,norm
B=OLD;O=D/(sys.argv[2] if len(sys.argv)>2 else "benign");O.mkdir(parents=True,exist_ok=True);want=int(sys.argv[1])
UA={"User-Agent":"aegis-ml-training (research)"};MAXF=20<<20
def get(u,t=60,lim=64<<20):
    for k in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=t) as r: d=r.read(lim+1)
            if len(d)>lim: raise ValueError("too large")
            return d
        except urllib.error.HTTPError as e:
            if e.code not in(429,502,503) or k==4: raise
            time.sleep(5*2**k)
bn={norm(json.loads(l)["name"]) for l in open(B/"lists/ben_pypi.jsonl")}
dd={norm(n) for n in json.loads((B/"lists/dd_manifest_pypi.json").read_text())}
mr={norm(x) for x in subprocess.run(["git","-C",str(REPO["malregistry"]),"ls-tree","--name-only","HEAD"],capture_output=True,text=True).stdout.split()}
bad=bn|dd|mr;print("left out",len(bad),flush=True)
now=datetime.now(timezone.utc);T=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"));lock=threading.Lock()
IDX=O/"index.jsonl";done={}
if IDX.exists():
    for l in open(IDX): r=json.loads(l);done[r["key"]]=r
def osv_mal(n):
    q=urllib.request.Request("https://api.osv.dev/v1/query",data=json.dumps({"package":{"name":n,"ecosystem":"PyPI"}}).encode(),headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(q,timeout=60) as r: return any(v["id"].startswith("MAL-") for v in json.loads(r.read()).get("vulns",[]))
    except Exception: return True
ENV={"python_version":"3.12","python_full_version":"3.12.3","sys_platform":"linux","platform_system":"Linux","os_name":"posix","platform_machine":"x86_64","implementation_name":"cpython","platform_python_implementation":"CPython","extra":""}
def best(d,spec=None):
    v=[]
    for s,fs in d["releases"].items():
        fs=[f for f in fs if not f.get("yanked")]
        if not fs: continue
        try: x=Version(s)
        except InvalidVersion: continue
        if spec is not None and not spec.contains(x,prereleases=False): continue
        v.append((x.is_prerelease,x,s))
    if not v: return None
    st=[x for x in v if not x[0]] or v;return max(st,key=lambda x:x[1])[2]
cache={}
def proj(n):
    k=norm(n)
    if k not in cache:
        try:
            j=json.loads(get(f"https://pypi.org/pypi/{n}/json"));i=j["info"]
            cache[k]={"info":{x:i.get(x) for x in("name","version","yanked","requires_dist")},"releases":{v:[{x:f.get(x) for x in("yanked","upload_time_iso_8601","packagetype")} for f in fs] for v,fs in j["releases"].items()}}
        except Exception: cache[k]=None
    return cache[k]
def save(name,ver,group,d):
    key=f"{norm(name)}@{ver}"
    with lock:
        if key in done: return done[key]
    try:
        rel=json.loads(get(f"https://pypi.org/pypi/{name}/{ver}/json"));fs=sorted(rel["urls"],key=lambda f:f["packagetype"]!="sdist");fs=[f for f in fs if (f.get("size") or 0)<=MAXF]
        if not fs: return None
        f=fs[0];b=get(f["url"],120,MAXF);dd=O/group;dd.mkdir(exist_ok=True);p=dd/(hashlib.sha1(key.encode()).hexdigest()[:16]+"__"+f["filename"][-80:]);p.write_bytes(b)
        mini={"releases":{v:[{"upload_time_iso_8601":x["upload_time_iso_8601"]} for x in xs] for v,xs in d["releases"].items()},"info":{"version":d["info"]["version"]}}
        for x in(rel["info"],): x.pop("description",None)
        rel={"info":rel["info"],"urls":rel["urls"]};(Path(str(p)+".json")).write_text(json.dumps({"proj":mini,"rel":rel}))
        r={"key":key,"name":d["info"]["name"],"version":ver,"group":group,"file":str(p),"published":min(x["upload_time_iso_8601"] for x in rel["urls"]),"sdist_only":all(x["packagetype"]=="sdist" for x in rel["urls"]),"requires":rel["info"].get("requires_dist") or []}
    except Exception as e: return None
    with lock:
        if key not in done: done[key]=r; IDX.open("a").write(json.dumps(r)+"\n")
    return r
def one(n,group,days):
    d=proj(n)
    if not d or d["info"].get("yanked"): return None
    v=best(d)
    if not v: return None
    ups=[T(f["upload_time_iso_8601"]) for fs in d["releases"].values() for f in fs]
    if days and now-min(ups)>timedelta(days=days): return None
    if osv_mal(d["info"]["name"]): return None
    return save(d["info"]["name"],v,group,d)
def take(group,names,days=None):
    have=sum(r["group"]==group for r in done.values());dn={k.split("@")[0] for k in done};names=[n for n in names if norm(n) not in bad and norm(n) not in dn]
    with ThreadPoolExecutor(8) as p:
        for i in range(0,len(names),64):
            if have>=want: break
            have+=sum(bool(r) for r in p.map(lambda n:one(n,group,days),names[i:i+64]));print(group,have,time.strftime("%T"),flush=True)
rnd=random.Random(20261213)
rows=json.loads(get("https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"))["rows"];top=[r["project"] for r in rows];ts={norm(x) for x in top}
t5=top[:6000];rnd.shuffle(t5);take("top",t5)
with urllib.request.urlopen(urllib.request.Request("https://pypi.org/simple/",headers={**UA,"Accept":"application/vnd.pypi.simple.v1+json"}),timeout=180) as r: alln=[p["name"] for p in json.loads(r.read())["projects"]]
take("longtail",[x for x in rnd.sample(alln,want*7) if norm(x) not in ts])
c=xmlrpc.client.ServerProxy("https://pypi.org/pypi");last=c.changelog_last_serial();s=last;new=[];seen=set()
while len(new)<want*6 and last-s<4_000_000:
    s-=50_000
    for n,_v,t,a,_s in c.changelog_since_serial(s)[:50_000]:
        if a=="create" and norm(n) not in seen and now.timestamp()-t<30*86400: seen.add(norm(n));new.append(n)
    time.sleep(1)
print("new names",len(new),flush=True);rnd.shuffle(new);take("new",new,30)
# dependencies of each collected package: newest release that fits, breadth first; kept when the guard would scan them in full
tree={}
def deps(r):
    out=[];todo=[(r["requires"],0)];seen={norm(r["name"])};n=0
    while todo and n<150:
        reqs,dep=todo.pop(0)
        for q in reqs:
            try: q=Requirement(q)
            except Exception: continue
            if (q.marker and not q.marker.evaluate(ENV)) or q.url or norm(q.name) in seen: continue
            seen.add(norm(q.name));n+=1;d=proj(q.name)
            if not d: continue
            v=best(d,q.specifier)
            if not v: continue
            fs=d["releases"][v];pub=min(T(f["upload_time_iso_8601"]) for f in fs)
            if now-pub<=timedelta(days=30) or all(f["packagetype"]=="sdist" for f in fs): out.append((d["info"]["name"],v))
            rq=d["info"].get("requires_dist") if v==d["info"]["version"] else None
            if rq is None and v!=d["info"]["version"]:
                try: rq=json.loads(get(f"https://pypi.org/pypi/{q.name}/{v}/json"))["info"].get("requires_dist")
                except Exception: rq=[]
            if dep<9: todo.append((rq or [],dep+1))
    return r["key"],out
cmds=[r for r in list(done.values()) if r["group"]!="dep"]
with ThreadPoolExecutor(8) as p:
    for i,(k,o) in enumerate(p.map(deps,cmds)):
        tree[k]=[f"{norm(a)}@{b}" for a,b in o]
        for a,b in o:
            if norm(a) not in mr|dd: tree.setdefault("_want",{})[f"{norm(a)}@{b}"]=(a,b)
        if i%200==0: print("deps",i,"/",len(cmds),len(tree.get("_want",{})),time.strftime("%T"),flush=True)
w=tree.pop("_want",{});json.dump(tree,open(O/"tree.json","w"))
with ThreadPoolExecutor(8) as p: g=list(p.map(lambda x:bool(save(x[0],x[1],"dep",proj(x[0]))),w.values()))
print("deps in scope",len(w),"saved",sum(g));print("COLLECT DONE")
