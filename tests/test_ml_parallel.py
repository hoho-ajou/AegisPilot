"""ML code features read by worker processes (many files) equal the features read one by one
(run: python3 tests/test_ml_parallel.py)."""
import io
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard" / "ml"))
import code_features as CF  # noqa: E402


def archive(n: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for i in range(n):
            src = (f"import os, base64\nX{i} = '{'A' * (i * 7)}'\n"
                   f"def f():\n    exec(base64.b64decode('cHJpbnQoMSk='))\n    os.system('echo {i}')\n").encode()
            if i == 3:
                src = b"from setuptools import setup\nimport subprocess\nsubprocess.call(['id'])\nsetup(cmdclass={})\n"
            info = tarfile.TarInfo(f"pkg-1.0/{'setup' if i == 3 else f'mod{i}'}.py")
            info.size = len(src)
            tar.addfile(info, io.BytesIO(src))
    return buf.getvalue()


data = archive(CF.PARALLEL_MIN_FILES + 25)
files = list(CF._iter_py(data, 0, [0, 0]))
par = CF.workers.run_parallel(CF._file_features, files)
if par is None:
    print("no fork or no free worker slots here: the files are read one by one (same function)")
else:
    seq = [CF._file_features(x) for x in files]
    assert sorted(map(repr, par)) == sorted(map(repr, seq))
saved = CF.PARALLEL_MIN_FILES
try:
    a = CF.code_features(data)                     # parallel (if possible)
    CF.PARALLEL_MIN_FILES = 10 ** 9
    b = CF.code_features(data)                     # one by one
finally:
    CF.PARALLEL_MIN_FILES = saved
assert a == b, {k: (a[k], b[k]) for k in a if a[k] != b[k]}
assert a["n_py"] == CF.PARALLEL_MIN_FILES + 25 and a["install_hook"] == 1 and a["setup_process"] == 1, a
print("ok")

# the faster per-file counting gives the visitor's and the regexes' own results
import ast  # noqa: E402
samples = ["import os\nos.system('x')\ndef f():\n    os.system('y')\nif __name__ == '__main__':\n    exec(base64.b64decode('a'))\n",
           "@deco(subprocess.run('x'))\ndef g(a=urllib.request.urlopen('u')):\n    pass\nlambda: eval('1')\n",
           "x = " + "(" * 250 + "1" + ")" * 250 + "\nsubprocess.call('a')\n",            # deeper than the iterative walk goes
           "URL = 'https://DISCORD.com/api/webhooks/1'\nopen('~/.ssh/id_rsa')\np = 'Chrome/Login Data'\n"]
for src in samples:
    for setup in (False, True):
        try:
            tree = ast.parse(src)
        except (SyntaxError, RecursionError):
            continue
        v = CF._AutoVisitor(setup)
        try:
            v.visit(tree)
            want = v.c
        except RecursionError:
            want = None
        got = CF._auto_counts(tree, setup)
        assert got is None or want is None or got == want, (src[:40], got, want)
        assert CF.auto_features(src, setup) is not None
    assert CF._pat_counts(src) == {k: len(p.findall(src)) for k, p in CF.PAT.items()}, src[:40]
print("ok (counts)")
# non-ASCII letters the case-insensitive regex folds (U+017F long s, U+0131 dotless i) are still counted
for src in ["u = 'https://paſtebin.com/raw/x'\n", "h = 'https://dıscord.com/api/webhooks/1'\n"]:
    assert CF._pat_counts(src) == {k: len(p.findall(src)) for k, p in CF.PAT.items()}, src
    assert CF._pat_counts(src)["sensitive"] == 1

# npm: the same per-file prefilter, and features read by workers equal those read one by one
import workers  # noqa: E402
import js_code_features as JS  # noqa: E402
js_samples = ["const cp = require('child_process'); cp.exec('id');\n", "eval(Buffer.from('aWQ=', 'base64').toString())\n",
              "fetch('https://paſtebin.com/x'); os.homedir();\n", "prefetch(x); const internet = 1;\n",
              "var _0x1a2b = 1; JSON.stringify(process.env)\n", "// eval(x)\nconst a = 1;\n"]
for src in js_samples:
    for inst in (False, True):
        got = JS.file_counts(src, inst)
        code, _ = JS._scan(src)
        assert got["sensitive_cnt"] == len(JS.PAT["sensitive"].findall(code)), src
        assert got["exec_cnt"] == len(JS.PAT["exec"].findall(code)), src
        assert got["network_cnt"] == len(JS.PAT["network_mod"].findall(code)) + len(JS.PAT["network_call"].findall(code)), src
js_files = [(f"lib/m{i}.js", js_samples[i % len(js_samples)] + "x" * (i * 3000)) for i in range(JS.PARALLEL_MIN_FILES + 30)]
saved = (workers.usable_cpus, JS.PARALLEL_MIN_CHARS)
try:
    workers.usable_cpus = lambda: 5                # a pool of 4 even on a small machine
    JS.PARALLEL_MIN_CHARS = 0
    par = workers.run_parallel(JS._job_counts, [(t, False) for _, t in js_files])
    a = JS.code_features(js_files, install_files=["lib/m1.js"])
    JS.PARALLEL_MIN_FILES = 10 ** 9
    b = JS.code_features(js_files, install_files=["lib/m1.js"])
finally:
    workers.usable_cpus, JS.PARALLEL_MIN_CHARS = saved
    JS.PARALLEL_MIN_FILES = 40
assert a == b, {k: (a[k], b[k]) for k in a if a[k] != b[k]}
assert par is None or len(par) == len(js_files)
print("ok (npm)")

# the worker pool: the usable CPUs minus one, at most MAX_WORKERS, shared between claims (file locks)
saved = workers.usable_cpus
try:
    workers.usable_cpus = lambda: 2
    assert workers.pool_size() == 1 and workers.claim(4).n == 0          # 2 CPUs: no split
    workers.usable_cpus = lambda: 16
    assert workers.pool_size() == workers.MAX_WORKERS
    workers.usable_cpus = lambda: 4
    with workers.claim(4) as first:
        assert first.n in (0, 3)                   # 0: no locks on this system
        if first.n:
            assert workers.claim(4).n == 0         # all slots taken by the first install
    with workers.claim(2) as one, workers.claim(4) as two:
        assert one.n + two.n <= 3
finally:
    workers.usable_cpus = saved
assert workers.usable_cpus() >= 1
print("ok (pool)")
