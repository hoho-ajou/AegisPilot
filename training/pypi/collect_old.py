"""The ordinary PyPI packages of an earlier benchmark (OLD/lists/ben_pypi.jsonl, now training data), at the version it used, and their
in-scope dependencies. Same code as collect_benign.py; stored, never run. venv/bin/python -I collect_old.py"""
import json,sys
from pathlib import Path
src=(Path(__file__).parent/"collect_benign.py").read_text()
head,rest=src.split("rnd=random.Random(20261213)",1);deps=rest[rest.index("# dependencies of each"):]
head=head.replace("bad=bn|dd|mr","bad=dd|mr")
sys.argv=["x","0","benign_old"];exec(compile(head,"collect_benign.py","exec"))
OB=[json.loads(l) for l in open(OLD/"lists/ben_pypi.jsonl")]
def one_old(r):
    d=proj(r["name"])
    if not d or r["version"] not in d["releases"]: return None
    return save(d["info"]["name"],r["version"],r["group"],d)
with ThreadPoolExecutor(8) as p: got=list(p.map(one_old,OB))
print("earlier benchmark ordinary saved",sum(bool(g) for g in got),"of",len(OB),flush=True)
exec(compile(deps,"collect_benign.py","exec"))
