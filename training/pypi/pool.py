"""Malicious PyPI samples for training: names and git ids only. Names of the earlier benchmark (OLD) left out here (features.py old adds its samples); compromised_lib left out; at most 3 versions per name.
Also writes the earlier benchmark names, so their upload records are asked for in the same step."""
import json,os,random,re,subprocess,collections
from pathlib import Path
import sys;sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent));from common import ROOT,GUARD_ML,D,OLD,REPO,norm
B=OLD;O=D;ARC=re.compile(r"\.(tar\.gz|tgz|tar\.bz2|zip|whl|egg)$",re.I)
def tree(repo,ref,*p):
    o=subprocess.run(["git","-C",str(repo),"ls-tree","-r","-z",ref,*p],capture_output=True,check=True).stdout.decode("utf-8","replace")
    for l in o.split("\0"):
        if l: m,path=l.split("\t",1); yield m.split()[2],path
old=[json.loads(l) for f in("mal_pypi.jsonl","mal_pypi_1170.jsonl") for l in open(B/"lists"/f)]
bn={norm(r["name"]) for r in old};bb={norm(json.loads(l)["name"]) for l in open(B/"lists/ben_pypi.jsonl")}
pool=collections.defaultdict(dict);comp=set()
for oid,p in tree(REPO["datadog"],"HEAD","samples/pypi"):
    q=p.split("/")
    if not p.endswith(".zip"): continue
    if q[2]!="malicious_intent": comp.add(norm(q[3])); continue
    d=re.match(r"(\d{4}-\d\d-\d\d)-(.*)\.zip$",q[-1]); ver=q[4] if len(q)==6 else ((re.search(r"-v([^-]+)$",d.group(2)) or [0,None])[1] if d else None)
    if ver: pool[norm(q[3])].setdefault(ver,{"name":q[3],"version":ver,"source":"datadog","path":p,"oid":oid,"file":q[-1],"date":d.group(1) if d else ""})
for oid,p in tree(REPO["malregistry"],"HEAD"):
    q=p.split("/")
    if len(q)==3 and ARC.search(p):
        old=pool[norm(q[0])].get(q[1]) or {}                     # the original archive is better than the repacked zip
        pool[norm(q[0])][q[1]]={"name":q[0],"version":q[1],"source":"malregistry","path":p,"oid":oid,"file":q[-1],"date":old.get("date","")}
n0=len(pool);drop=collections.Counter()
for n in list(pool):
    if n in bn: drop["benchmark malicious"]+=1; del pool[n]
    elif n in comp: drop["compromised_lib"]+=1; del pool[n]
    elif n in bb: drop["benchmark benign"]+=1; del pool[n]
rng=random.Random(20261213);out=[];seen=set()
for n in sorted(pool):
    vs=sorted(pool[n].values(),key=lambda r:r["version"]);rng.shuffle(vs);k=0
    for r in vs:
        if r["oid"] in seen: drop["same file"]+=1; continue
        if k==3: break
        seen.add(r["oid"]);out.append(r);k+=1
open(O/"mal_pool.jsonl","w").writelines(json.dumps(r)+"\n" for r in out)
raw={r["name"] for r in out}|{r["name"] for r in old};raw|={norm(x) for x in raw}|{norm(x).replace("-","_") for x in raw}
(O/"ch_names.txt").write_text("\n".join(sorted(raw)))
print("names",n0,"left",len(pool),dict(drop),"samples",len(out),collections.Counter(r["source"] for r in out),"query names",len(raw))
