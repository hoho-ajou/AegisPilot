"""
AegisPilot ML - random forest prediction and explanations with the Python standard library only.

    from forest import load
    f = load(path, sha256)                  # refuses a file whose SHA-256 differs, before it is parsed
    x = f.vector(raw)                       # raw feature dict -> model input (log1p, then float32 as scikit-learn)
    p = f.predict(x)                        # = model.predict_proba(X)[0, 1]
    base, phi = f.shap(x)                   # exact TreeSHAP (path-dependent), as shap.TreeExplainer on this forest

The JSON is made once by convert.py (needs scikit-learn). Each tree: left, right, feature, threshold, p1 (malicious
fraction at every node), cover (weighted_n_node_samples, used by TreeSHAP).

Important: scikit-learn casts X to float32 before walking the trees. vector() does the same; skipping it changes the
result for inputs near a split threshold.
Based on pure_forest.py (checked against scikit-learn and shap, 2026-11-02).
"""
import array
import gzip
import hashlib
import io
import json
import math
import os
import struct
import sys
from pathlib import Path

FORMAT = "aegis-forest/2"
MAX_FILE_BYTES = 64 * 1024 * 1024        # the file as downloaded
MAX_JSON_BYTES = 64 * 1024 * 1024        # after gunzip: a small file must not inflate without bound
_F32 = struct.Struct("f")


class ModelError(Exception):
    """The model file is missing, too large, has another SHA-256, or is not a forest of this format."""


def f32(x):
    """Round a Python float to float32."""
    return _F32.unpack(_F32.pack(x))[0]


def _read_checked(path, sha256):
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise ModelError(f"cannot read {path}: {type(e).__name__}")
    if len(data) > MAX_FILE_BYTES:
        raise ModelError(f"{path}: larger than {MAX_FILE_BYTES >> 20}MB")
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ModelError(f"{path}: SHA-256 differs from models.json")
    return data


def _gunzip(data):
    if data[:2] != b"\x1f\x8b":
        return data
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
        while True:
            chunk = g.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            if out.tell() > MAX_JSON_BYTES:
                raise ModelError(f"inflates to more than {MAX_JSON_BYTES >> 20}MB")
    return out.getvalue()


INTS, FLOATS = ("left", "right", "feature"), ("threshold", "p1", "cover")


def npz_path(path) -> Path:
    """Where the model of `path` (a downloaded .json.gz) is kept once read: the same name with .npz."""
    p = Path(path)
    return p.with_name(p.name[:-len(".json.gz")] + ".npz" if p.name.endswith(".json.gz") else p.name + ".npz")


def _npy(a) -> bytes:
    """One array as a .npy member (NumPy's documented format 1.0; little-endian int32 / float64)."""
    if sys.byteorder == "big":
        a = array.array(a.typecode, a)
        a.byteswap()
    head = "{'descr': '%s', 'fortran_order': False, 'shape': (%d,), }" % ("<i4" if a.typecode == "i" else "<f8", len(a))
    head += " " * (64 - (10 + len(head) + 1) % 64) + "\n"
    return b"\x93NUMPY\x01\x00" + len(head).to_bytes(2, "little") + head.encode("latin1") + a.tobytes()


def _from_npy(b: bytes, typecode: str):
    if b[:8] != b"\x93NUMPY\x01\x00":
        raise ModelError("not a .npy array")
    n = int.from_bytes(b[8:10], "little")
    want = "'<i4'" if typecode == "i" else "'<f8'"
    if want not in b[10:10 + n].decode("latin1"):
        raise ModelError("unexpected array type")
    a = array.array(typecode)
    if a.itemsize != (4 if typecode == "i" else 8):
        raise ModelError("this platform's array sizes differ")
    a.frombytes(b[10 + n:])
    if sys.byteorder == "big":
        a.byteswap()
    return a


def write_npz(d: dict, path, source_sha256: str) -> None:
    """The model as NPZ (a zip of .npy arrays, compressed; meta.json holds the rest and the SHA-256 of the model file
    it was read from). Written to a temporary name, then moved into place."""
    import zipfile
    meta = {k: v for k, v in d.items() if k != "trees"}
    meta["sizes"] = [len(t["left"]) for t in d["trees"]]
    meta["source_sha256"] = source_sha256
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("meta.json", json.dumps(meta))
            for k in INTS + FLOATS:
                z.writestr(k + ".npy", _npy(array.array("i" if k in INTS else "d", (x for t in d["trees"] for x in t[k]))))
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def npz_source(path) -> str | None:
    """The SHA-256 of the model file an NPZ was made from (its meta.json), None when it is not a readable model NPZ."""
    import zipfile
    try:
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            return None
        with zipfile.ZipFile(p) as z:
            meta = json.loads(z.read("meta.json"))
        return str(meta.get("source_sha256") or "") or None
    except (OSError, ValueError, KeyError, zipfile.BadZipFile):
        return None


def read_npz(path) -> dict:
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            meta = json.loads(z.read("meta.json"))
            cols = {k: _from_npy(z.read(k + ".npy"), "i" if k in INTS else "d").tolist() for k in INTS + FLOATS}
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        raise ModelError(f"{path}: not a readable model ({type(e).__name__})")
    sizes = meta.pop("sizes")
    meta.pop("source_sha256", None)
    if any(len(c) != sum(sizes) for c in cols.values()):
        raise ModelError(f"{path}: arrays of different lengths")
    trees, i = [], 0
    for n in sizes:
        trees.append({k: cols[k][i:i + n] for k in cols})
        i += n
    meta["trees"] = trees
    return meta


def load(path, sha256):
    """The forest of the model file `path` (a .json.gz named in models.json with `sha256`).

    The first time: the file is read only after its bytes match `sha256`, then kept as NPZ (npz_path, which records
    `sha256`) and the .json.gz removed. After that the NPZ is read: its numbers need no parsing (npm model 0.98 -> about
    0.25 s). An NPZ made from another model file (a new model in models.json) is not used. The model folder is the
    guard's own (~/.aegis/ml, a protected path); a process able to rewrite it already runs code as the user."""
    npz = npz_path(path)
    if npz_source(npz) == sha256:
        try:
            return Forest(read_npz(npz))
        except ModelError:
            pass                                       # damaged: read the model file, if it is still there
    data = _read_checked(path, sha256)
    try:
        d = json.loads(_gunzip(data))
    except (OSError, EOFError, ValueError) as e:
        raise ModelError(f"{path}: not a readable model ({type(e).__name__})")
    forest = Forest(d)
    try:                                               # best effort: a read-only model folder keeps the .json.gz
        write_npz(d, npz, sha256)
        if npz_source(npz) == sha256 and Forest(read_npz(npz)).trees == forest.trees:
            os.unlink(path)
    except (OSError, ValueError, ModelError):
        pass
    return forest


class Forest:
    def __init__(self, d):
        try:
            if d.get("format") != FORMAT:
                raise ModelError(f"format {d.get('format')!r}, expected {FORMAT}")
            self.features = list(d["features"])
            self.log_features = set(d["log_features"])
            self.thresholds = {"alert": float(d["thresholds"]["alert"]), "review": float(d["thresholds"]["review"])}
            self.age_definition = d.get("age_definition")
            self.source = d.get("source", {})
            self.trees = [(t["left"], t["right"], t["feature"], t["threshold"], t["p1"], t["cover"]) for t in d["trees"]]
        except (KeyError, TypeError, AttributeError) as e:
            raise ModelError(f"not a forest of format {FORMAT} ({type(e).__name__}: {e})")
        if not self.trees:
            raise ModelError("no trees")
        self.base = sum(t[4][0] for t in self.trees) / len(self.trees)

    def vector(self, raw):
        return [f32(math.log1p(raw[f]) if f in self.log_features else float(raw[f])) for f in self.features]

    def predict(self, x):
        s = 0.0
        for left, right, feat, thr, p1, _ in self.trees:
            n = 0
            while left[n] != -1:
                n = left[n] if x[feat[n]] <= thr[n] else right[n]
            s += p1[n]
        return s / len(self.trees)

    def shap_approx(self, x):
        """Approximate contributions (Saabas; shap.TreeExplainer(...).shap_values(approximate=True)): along the path x
        takes in each tree, the change of the malicious fraction at a split goes to the split's feature. One walk per
        tree instead of exact TreeSHAP's many (about 6 s -> well under 0.1 s for an npm alert); base + sum(phi) ==
        predict(x) as for the exact values. The ML owner's choice for the reasons of a decision (2026-12-05); the
        exact values stay for the detailed report (shap)."""
        phi = [0.0] * len(self.features)
        for left, right, feat, thr, p1, _ in self.trees:
            n = 0
            while left[n] != -1:
                c = left[n] if x[feat[n]] <= thr[n] else right[n]
                phi[feat[n]] += p1[c] - p1[n]
                n = c
        k = len(self.trees)
        return self.base, [p / k for p in phi]

    def shap(self, x):
        """Exact TreeSHAP (Lundberg et al. 2018, Algorithm 2), averaged over the trees.
        base + sum(phi) == predict(x) up to float rounding."""
        phi = [0.0] * len(self.features)
        for tree in self.trees:
            _tree_shap(tree, x, phi)
        k = len(self.trees)
        return self.base, [p / k for p in phi]


def _extend(path, pz, po, pi):
    path = [e[:] for e in path]
    l = len(path)
    path.append([pi, pz, po, 1.0 if l == 0 else 0.0])
    for i in range(l - 1, -1, -1):
        path[i + 1][3] += po * path[i][3] * (i + 1) / (l + 1)
        path[i][3] = pz * path[i][3] * (l - i) / (l + 1)
    return path


def _unwind(path, i):
    path = [e[:] for e in path]
    l = len(path) - 1
    n = path[l][3]
    z, o = path[i][1], path[i][2]
    for j in range(l - 1, -1, -1):
        if o != 0:
            tmp = path[j][3]
            path[j][3] = n * (l + 1) / ((j + 1) * o)
            n = tmp - path[j][3] * z * (l - j) / (l + 1)
        else:
            path[j][3] = path[j][3] * (l + 1) / (z * (l - j))
    for j in range(i, l):
        path[j][0], path[j][1], path[j][2] = path[j + 1][0], path[j + 1][1], path[j + 1][2]
    path.pop()
    return path


def _unwound_sum(path, i):
    l = len(path) - 1
    z, o = path[i][1], path[i][2]
    total, n = 0.0, path[l][3]
    for j in range(l - 1, -1, -1):
        if o != 0:
            tmp = n * (l + 1) / ((j + 1) * o)
            total += tmp
            n = path[j][3] - tmp * z * (l - j) / (l + 1)
        else:
            total += path[j][3] / (z * (l - j) / (l + 1))
    return total


def _tree_shap(tree, x, phi):
    L, R, Fe, T, V, W = tree

    def recurse(j, path, pz, po, pi):
        path = _extend(path, pz, po, pi)
        if L[j] == -1:
            for i in range(1, len(path)):
                phi[path[i][0]] += _unwound_sum(path, i) * (path[i][2] - path[i][1]) * V[j]
            return
        f = Fe[j]
        hot, cold = (L[j], R[j]) if x[f] <= T[j] else (R[j], L[j])
        iz = io_ = 1.0
        k = next((i for i in range(1, len(path)) if path[i][0] == f), None)
        if k is not None:
            iz, io_ = path[k][1], path[k][2]
            path = _unwind(path, k)
        recurse(hot, path, iz * W[hot] / W[j], io_, f)
        recurse(cold, path, iz * W[cold] / W[j], 0.0, f)

    recurse(0, [], 1.0, 1.0, -1)
