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
par = CF._parallel(files)
if par is None:
    print("no fork here: the files are read one by one (same function)")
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
