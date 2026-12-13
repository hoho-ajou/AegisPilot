"""Download the pool samples that have an upload record (git objects of two public datasets). Read as data: nothing is unpacked to disk or run."""
import json,re,os,sys,collections,subprocess,time
from pathlib import Path
import sys;sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent));from common import ROOT,GUARD_ML,D,OLD,REPO,norm
U=collections.defaultdict(dict)
for f in ("uploads.jsonl","uploads2.jsonl"):
    for l in open(D/f):
        for n,c,fs in json.loads(l)["rows"]:
            for x in fs: U[norm(n)].setdefault(x[0],[]).append(x)
rows=[json.loads(l) for l in open(D/"mal_pool.jsonl")]
keep=[r for r in rows if r["version"] in U.get(norm(r["name"]),{})]
for r in keep: r["uploaded"]=min(x[3] for x in U[norm(r["name"])][r["version"]])
print("pool",len(rows),"with an upload record",len(keep),"uploaded before 2026-03-01",sum(r["uploaded"]<"2026-03-01" for r in keep),collections.Counter(r["uploaded"][:4] for r in keep),flush=True)
open(D/"mal_keep.jsonl","w").writelines(json.dumps(r)+"\n" for r in keep)
json.dump({n:v for n,v in U.items()},open(D/"uploads_by_name.json","w"))
for s in REPO:
    o=[r["oid"] for r in keep if r["source"]==s]
    for i in range(0,len(o),200):
        for t in range(4):
            p=subprocess.run(["git","-C",str(REPO[s]),"-c","fetch.negotiationAlgorithm=noop","fetch","-q","origin","--no-tags","--no-write-fetch-head","--recurse-submodules=no","--filter=blob:none","--stdin"],input="\n".join(o[i:i+200])+"\n",text=True,capture_output=True,timeout=1800)
            if p.returncode==0: break
            print("retry",s,i,p.stderr[-200:],flush=True); time.sleep(15)
        else: sys.exit("fetch failed")
        print(s,min(i+200,len(o)),"/",len(o),time.strftime("%T"),flush=True)
print("FETCH DONE")
