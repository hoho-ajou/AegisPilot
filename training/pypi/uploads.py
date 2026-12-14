"""Upload records (also of deleted projects) from the public PyPI metadata table of ClickHouse. One row per project name. Names only are sent.
Stays inside the demo quota. python3 -I uploads.py <names.txt> <out.jsonl>"""
import json,sys,time,os,urllib.request
names=open(sys.argv[1]).read().split("\n");out=sys.argv[2];done=set()
if os.path.exists(out): done={json.loads(l)["batch"] for l in open(out)}
N=950
q="""SELECT name, count() AS n_files, arraySort(x -> x.4, groupArray(tuple(version, packagetype, size, toString(upload_time), author, author_email, maintainer, maintainer_email,
 summary, home_page, substring(license,1,60), length(classifiers), length(requires_dist), filename, sha256_digest))) AS files
 FROM pypi.projects WHERE name IN (%s) GROUP BY name HAVING n_files <= 400 FORMAT JSONCompactEachRow"""
with open(out,"a") as fh:
    for b in range(0,len(names),N):
        if b in done: continue
        s=",".join("\x27"+n.replace("\\","\\\\").replace("\x27","\\\x27")+"\x27" for n in names[b:b+N])
        for t in range(4):
            try:
                r=urllib.request.urlopen(urllib.request.Request("https://sql-clickhouse.clickhouse.com/?user=demo",data=(q%s).encode()),timeout=120).read().decode(); break
            except urllib.error.HTTPError as e: print(b,e.code,e.read()[:300],flush=True); time.sleep(20)
            except Exception as e: print(b,e,flush=True); time.sleep(20)
        else: sys.exit("failed at %d"%b)
        rows=[json.loads(l) for l in r.split("\n") if l.strip()]
        fh.write(json.dumps({"batch":b,"rows":rows})+"\n"); fh.flush(); print(b,len(rows),len(r)//1000,"KB",flush=True); time.sleep(4)
