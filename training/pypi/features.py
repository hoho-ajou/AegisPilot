"""Features of the training rows with the guard code itself (guard/ml). Samples are read in memory as data, never unpacked to disk or run.
python3 -I features.py mal|old|benign <out.jsonl> [benign folder]"""
import io,json,multiprocessing as mp,os,re,resource,signal,subprocess,sys,tarfile,time,zipfile
from pathlib import Path
import sys;sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent));from common import ROOT,GUARD_ML,D,OLD,REPO,norm
B=OLD;G=GUARD_ML;sys.path[:0]=[str(G),str(G.parent)]
import features as F, code_features as CF
def iso(s): return s.replace(" ","T")+"+00:00"
def records(fs,ver):
    """PyPI-JSON-shaped project and release built from the upload records of ClickHouse (first uploaded file = the release metadata)."""
    rel={}
    for x in fs: rel.setdefault(x[0],[]).append({"upload_time_iso_8601":iso(x[3]),"packagetype":x[1],"size":int(x[2])})
    x=min((x for x in fs if x[0]==ver),key=lambda x:x[3])
    return {"releases":rel},{"info":{"author":x[4],"author_email":x[5],"maintainer":x[6],"maintainer_email":x[7],"summary":x[8],"home_page":x[9],"license":x[10],"classifiers":["c"]*int(x[11]),"requires_dist":["r"]*int(x[12])},"urls":rel[ver]}
def repack(b,name,ver):
    z=zipfile.ZipFile(io.BytesIO(b));z.setpassword(b"infected");ns=[n for n in z.namelist() if not n.endswith("/")]
    roots=sorted({n[:n.rindex("/")] for n in ns if n.endswith(("/PKG-INFO","/setup.py","/pyproject.toml")) and ".egg-info/" not in n},key=lambda x:x.count("/"));dist=[n for n in ns if ".dist-info/METADATA" in n];buf=io.BytesIO()
    if not roots and dist:
        root=dist[0].split("/"+[p for p in dist[0].split("/") if p.endswith(".dist-info")][0])[0]
        with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as o:
            for n in ns:
                if n.startswith(root+"/"): o.writestr(n[len(root)+1:],z.read(n))
        return buf.getvalue()
    root=roots[0]
    with tarfile.open(fileobj=buf,mode="w:gz") as o:
        for n in ns:
            if n.startswith(root+"/"): d=z.read(n);t=tarfile.TarInfo(f"{name}-{ver}/"+n[len(root)+1:]);t.size,t.mode=len(d),0o644;o.addfile(t,io.BytesIO(d))
    return buf.getvalue()
def alarm(*_): raise TimeoutError()
def work(t):
    signal.signal(signal.SIGALRM,alarm);signal.alarm(300)
    try:
        if t.get("local"):                                    # a sample of the earlier benchmark, already on disk
            b=Path(t["local"]).read_bytes();proj,rel=records(t["files"],t["version"])
        elif t["label"]:
            b=subprocess.run(["git","-C",str(REPO[t["source"]]),"cat-file","blob",t["oid"]],capture_output=True,check=True,timeout=120).stdout
            if t["source"]=="datadog": b=repack(b,t["name"],t["version"])
            proj,rel=records(t["files"],t["version"])
        else:
            b=Path(t["file"]).read_bytes();j=json.loads(Path(t["file"]+".json").read_text());proj,rel=j["proj"],j["rel"]
        raw={**F.upload_features(proj,rel),**F.pack_features(rel)};raw.update(CF.code_features(b))
        pub=min(f["upload_time_iso_8601"] for f in rel["urls"])
        return {"label":t["label"],"kind":t["kind"],"name":norm(t["name"]),"version":t["version"],"published":pub,"raw":raw,"src":t.get("source") or t["kind"],"reg_ok":t.get("reg_ok",True)}
    except BaseException as e: return {"error":f"{type(e).__name__}: {str(e)[:100]}","name":t["name"],"version":t["version"],"kind":t["kind"]}
    finally: signal.alarm(0)
def init(): resource.setrlimit(resource.RLIMIT_AS,(3<<30,3<<30)); sys.setrecursionlimit(5000)
if __name__=="__main__":
    if sys.argv[1]=="mal":
        U=json.load(open(D/"uploads_by_name.json"));T=[{**r,"label":1,"kind":"malicious","files":[x for v in U[norm(r["name"])].values() for x in v]} for r in map(json.loads,open(D/"mal_keep.jsonl"))];del U
    elif sys.argv[1]=="old":                                 # the earlier benchmark malware, with an upload record (2026-12-13: old benchmarks may train)
        U=json.load(open(D/"uploads_by_name.json"));OL=B/"lists";T=[]
        idx=json.load(open(OL/"mal_index.json"))["pypi"]
        for f in("mal_pypi.jsonl","mal_pypi_1170.jsonl"):
            for r in map(json.loads,open(OL/f)):
                fs=U.get(norm(r["name"]),{})
                if r["version"] not in fs: continue
                loc=r.get("local") or idx[norm(r["name"])][r["version"]]["file"]
                T.append({"name":r["name"],"version":r["version"],"label":1,"kind":"malicious","source":"old-"+f.split(".")[0],"local":loc,"files":[x for v in fs.values() for x in v]})
        del U
    else: T=[{**r,"label":0,"kind":r["group"]} for r in map(json.loads,open(D/(sys.argv[3] if len(sys.argv)>3 else "benign")/"index.jsonl"))]
    ok=bad=0;t0=time.time()
    with open(sys.argv[2],"w") as fh,mp.Pool(8,init,maxtasksperchild=60) as p:
        for i,r in enumerate(p.imap_unordered(work,T,chunksize=4),1):
            if "error" in r: bad+=1;fh.write(json.dumps({"skipped":r})+"\n")
            else: ok+=1;fh.write(json.dumps(r)+"\n")
            if i%500==0: print(i,"/",len(T),f"{time.time()-t0:.0f}s",flush=True)
    print(sys.argv[1],"rows",ok,"skipped",bad,f"{time.time()-t0:.0f}s");print("FEAT DONE")
