"""PyPI model on the same terms as npm model 7: no age, no version count, threshold from out-of-fold scores of the training rows, each package once
(3%, direct packages and dependencies apart), a REVIEW needs a code behavior signal. venv/bin/python train.py <mal.jsonl> <benign.jsonl> <tree.json> <out dir>"""
import gzip,hashlib,json,math,sys,zlib,datetime
from collections import Counter,defaultdict
from pathlib import Path
import numpy as np, shap
import sys;sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent));from common import ROOT,GUARD_ML,D,OLD,REPO,norm
G=GUARD_ML;sys.path.insert(0,str(G))
import convert, forest, scan
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
FEATS=['total_size', 'n_py', 'code_lines', 'max_line_len', 'obfuscation_rate', 'exec_cnt', 'decode_cnt', 'long_blob_cnt', 'process_cnt', 'network_cnt', 'sensitive_cnt', 'setup_exec', 'setup_decode', 'setup_process', 'setup_network', 'setup_sensitive', 'install_hook', 'auto_process', 'auto_network', 'auto_exec', 'decode_exec_chain']   # size and code only: no author or other package metadata, no features.NOT_MODEL_INPUTS (age_days, n_versions)
LOGS=['total_size', 'n_py', 'code_lines', 'max_line_len', 'obfuscation_rate', 'exec_cnt', 'decode_cnt', 'long_blob_cnt', 'process_cnt', 'network_cnt', 'sensitive_cnt', 'auto_process', 'auto_network', 'auto_exec', 'decode_exec_chain']
CAP=5   # a behavior counted more often than this counts as this many: a large honest library has hundreds of network calls. The split
        # thresholds then all lie below CAP, so the guard gives the model the uncapped counts and gets the same score
CAPPED=[f for f in FEATS if f not in ('total_size','n_py','code_lines','max_line_len','obfuscation_rate')]
GOALS={"direct":.03,"dependency":.03}           # false REVIEWs per distinct ordinary package, out-of-fold (2026-12-14)
TIME_CUT="2025-07"   # detection is measured on malware published after this, by a model trained on the earlier malware
SEED=20261213
load=lambda p:[{**r,"uncapped":r["raw"],"raw":{k:min(v,CAP) if k in CAPPED else v for k,v in r["raw"].items()}} for r in map(json.loads,open(p)) if "raw" in r]
loads=lambda a:[r for p in a.split(",") for r in load(p)]
BENCH=set(json.load(open(D/"bench15_mal_names.json"))["names"])     # set aside for the fresh benchmark
mal,ben=[r for r in loads(sys.argv[1]) if r["name"] not in BENCH],loads(sys.argv[2]);tree={k:v for p in sys.argv[3].split(",") for k,v in json.load(open(p)).items()}
seen=set();ben=[r for r in ben if not (f"{r["name"]}@{r["version"]}@{r["kind"]}" in seen or seen.add(f"{r["name"]}@{r["version"]}@{r["kind"]}"))];out=Path(sys.argv[4]);out.mkdir(parents=True,exist_ok=True)
held=lambda n:zlib.crc32(n.encode())%100<25
def dedupe(rows):
    c=Counter();o=[]
    for r in rows:
        k=tuple(r["raw"][f] for f in FEATS);c[k]+=1
        if c[k]<=3: o.append(r)
    return o
mtr=dedupe(mal);mte=[]
btr=[r for r in ben if r["kind"]=="dep" or not held(r["name"])];bte=[r for r in ben if r["kind"]!="dep" and held(r["name"])]
train=mtr+btr;y=np.array([r["label"] for r in train])
print("malicious",len(mal),"train",len(mtr),"later",len(mte),"| benign",Counter(r["kind"] for r in ben),"train",len(btr),"held out",len(bte),"| features",len(FEATS),flush=True)
def X(rows,feats=FEATS,logs=LOGS): return np.array([[math.log1p(r["raw"][f]) if f in logs else float(r["raw"][f]) for f in feats] for r in rows],dtype=np.float32)
def fit(x,y):
    w=np.ones(len(y))
    for c in(0,1): w[y==c]*=len(y)/(2*max((y==c).sum(),1))
    return RandomForestClassifier(n_estimators=300,min_samples_leaf=2,n_jobs=12,random_state=SEED).fit(x,y,sample_weight=w)
def flags(m,x,rows,p):
    f=np.array([any(scan._present(k,r["raw"]) for k in scan.SEVERE) for r in rows]);o=[k for k in scan.BEHAVIOR if k not in scan.SEVERE]
    todo=np.array([i for i in np.where(~f&(p>=.05))[0] if any(scan._present(k,rows[i]["raw"]) for k in o)],dtype=int)
    if len(todo):
        sv=shap.TreeExplainer(m).shap_values(x[todo]);sv=sv[1] if isinstance(sv,list) else sv[...,1]
        for j,i in enumerate(todo): f[i]=any(scan._present(k,rows[i]["raw"]) and sv[j,FEATS.index(k)]>0 for k in o)
    return f
def cmds(rows,p,f,thr):
    hit={f"{r['name']}@{r['version']}":bool(a>=thr and b) for r,a,b in zip(rows,p,f) if r["label"]==0};c=defaultdict(lambda:[0,0])
    for r in rows:
        if r["label"] or r["kind"]=="dep": continue
        k=f"{r['name']}@{r['version']}";h=hit[k] or any(hit.get(d,False) for d in tree.get(k,()))
        for g in(r["kind"],"all"): c[g][0]+=h;c[g][1]+=1
    return {g:a/b for g,(a,b) in c.items()}
x=X(train);p=np.zeros(len(train));f=np.zeros(len(train),bool)
for tr,te in GroupKFold(5).split(x,y,[r["name"] for r in train]):
    m=fit(x[tr],y[tr]);p[te]=m.predict_proba(x[te])[:,1];f[te]=flags(m,x[te],[train[i] for i in te],p[te]);print("fold",len(te),flush=True)
def pkgs(rows,p,f,thr):
    o={}
    for g in GOALS:
        k=[i for i,r in enumerate(rows) if r["label"]==0 and (r["kind"]=="dep")==(g=="dependency")]
        o[g]=float(np.mean([(p[i]>=thr) and f[i] for i in k]))
    return o
thr=next(t for t in [round(.05+i*1e-4,4) for i in range(9400)] if all(v<=GOALS[g] for g,v in pkgs(train,p,f,t).items()))
rec=lambda a,b,t:round(float((np.asarray(a)>=t)[np.asarray(b)].sum()/len(a)),4)
np.savez(out/"oof.npz",p=p,f=f,y=y)
# time split: the earlier malware and the training ordinary rows of each fold-free model; later malware scored with the real REVIEW gate
early=[i for i,r in enumerate(train) if r["label"]==0 or r["published"]<TIME_CUT];late=[r for r in train if r["label"]==1 and r["published"]>=TIME_CUT]
mt=fit(x[early],y[early]);pl=mt.predict_proba(X(late))[:,1];fl_=flags(mt,X(late),late,pl)
T=[round(.1+.025*i,3) for i in range(21)]
res={"time_split":{"cut":TIME_CUT,"later_malware":len(late)},"tradeoff":[{"threshold":t,"later_malware":round(float(((pl>=t)&fl_).mean()),4),"name_cv_malware":round(float(((p>=t)&f)[y==1].mean()),4),**{g:round(v,4) for g,v in pkgs(train,p,f,t).items()},"per_command":{g:round(v,4) for g,v in cmds(train,p,f,t).items()}} for t in T]}
res.update({"goals":GOALS,"features":FEATS,"threshold":thr,"oof_pkg":{g:round(v,4) for g,v in pkgs(train,p,f,thr).items()},"oof_cmd":{g:round(v,4) for g,v in cmds(train,p,f,thr).items()},"name_cv_recall":round(float(((p>=thr)&f)[y==1].mean()),4),"later_malware_recall":round(float(((pl>=thr)&fl_).mean()),4)})
m=fit(x,y)
def measure(rows):
    q=m.predict_proba(X(rows))[:,1];fl=flags(m,X(rows),rows,q);return q,fl
alld=bte+[r for r in ben if r["kind"]=="dep"];q,fl=measure(bte);res["held_out_benign_alone"]={g:[int(sum((a>=thr and b) for r,a,b in zip(bte,q,fl) if g in(r["kind"],"all"))),sum(g in(r["kind"],"all") for r in bte)] for g in("all","top","longtail","new")}
res["importance"]=[(a,round(float(b),4)) for a,b in sorted(zip(FEATS,m.feature_importances_),key=lambda t:-t[1])[:12]]
d=convert.convert({"model":m,"features":FEATS,"variant":"full","trained_at":str(datetime.date.today()),"age_definition":None},LOGS,thr,thr,f"{len(mtr)} malicious (pypi_malregistry and DataDog with an upload record, earlier benchmark included, 0.1.5 benchmark names left out), {len(btr)} benign rows")
d["age_definition"]=None
with open(out/"aegis-ml-full-3.json.gz","wb") as raw,gzip.GzipFile(fileobj=raw,mode="wb",mtime=0,filename="") as g: g.write(json.dumps(d,separators=(",",":")).encode())
b=(out/"aegis-ml-full-3.json.gz").read_bytes();res["file"]={"size":len(b),"sha256":hashlib.sha256(b).hexdigest()}
pf=forest.Forest(d);s=train[::max(1,len(train)//400)];res["parity"]=max(abs(pf.predict(pf.vector(r["uncapped"]))-z) for r,z in zip(s,m.predict_proba(X(s))[:,1]))
rng=np.random.default_rng(SEED);pick=[train[i] for i in rng.choice(len(train),24,replace=False)];pr=m.predict_proba(X(pick))[:,1]
(out/"pinned.json").write_text(json.dumps({"about":"scikit-learn predict_proba of the PyPI model (before conversion to JSON) for 24 training rows; the pure forest must give the same (|diff| < 1e-12). raw: feature values before log1p.","models":{"full":"aegis-ml-full-3.json.gz"},"items":[{"model":"full","source":r["kind"],"raw":{f:float(r["uncapped"][f]) for f in FEATS},"sklearn":float(z),"name":r["kind"]+" "+str(i)} for i,(r,z) in enumerate(zip(pick,pr))]},indent=1)+"\n")
import joblib;joblib.dump({"model":m,"features":FEATS,"threshold":thr},out/"full.joblib")
(out/"metrics.json").write_text(json.dumps(res,indent=1));print(json.dumps(res,indent=1));print("TRAIN DONE")
