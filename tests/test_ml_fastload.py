"""ML models are kept as NPZ after their first read (ml/forest.load): the same forest as from the downloaded .json.gz,
the .json.gz removed, a new model in models.json not served from an old NPZ, a damaged NPZ never used, and the model
check (ml_install.check_models) passing on the NPZ alone (run: python3 tests/test_ml_fastload.py)."""
import gzip
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "guard"))
sys.path.insert(0, str(ROOT / "guard" / "ml"))
import forest  # noqa: E402
import ml_install  # noqa: E402

model = {"format": forest.FORMAT, "features": ["a", "b"], "log_features": ["b"], "thresholds": {"alert": 0.3, "review": 0.4},
         "trees": [{"left": [1, -1, -1], "right": [2, -1, -1], "feature": [0, -2, -2], "threshold": [0.5, -2.0, -2.0],
                    "p1": [0.2, 0.1, 0.9], "cover": [10.0, 6.0, 4.0]},
                   {"left": [-1], "right": [-1], "feature": [-2], "threshold": [-2.0], "p1": [0.4], "cover": [10.0]}]}


def model_file(d, data):
    f = Path(d) / "m.json.gz"
    f.write_bytes(gzip.compress(json.dumps(data).encode()))
    return f, hashlib.sha256(f.read_bytes()).hexdigest()


with tempfile.TemporaryDirectory() as d:
    f, sha = model_file(d, model)
    reference = forest.Forest(model)
    a = forest.load(f, sha)                              # checks the file, keeps it as NPZ, removes the .json.gz
    npz = forest.npz_path(f)
    assert npz.name == "m.npz" and npz.is_file() and not f.exists()
    assert forest.npz_source(npz) == sha
    b = forest.load(f, sha)                              # from the NPZ alone
    assert vars(a) == vars(b) == vars(reference)

    # the model check passes on the NPZ (the .json.gz is gone)
    keep = ml_install.group_models
    ml_install.group_models = lambda group="pypi": {"full": {"file": "m.json.gz", "sha256": sha}}
    try:
        assert ml_install.check_models(Path(d)) is None
        # a new model in models.json: the old NPZ does not count, the model is missing (to be downloaded)
        ml_install.group_models = lambda group="pypi": {"full": {"file": "m.json.gz", "sha256": "f" * 64}}
        assert "missing" in ml_install.check_models(Path(d))
    finally:
        ml_install.group_models = keep
    try:
        forest.load(f, "f" * 64)
        raise AssertionError("an NPZ of another model file must not be used")
    except forest.ModelError:
        pass

with tempfile.TemporaryDirectory() as d:                 # a damaged NPZ: the .json.gz (if still there) is read again
    f, sha = model_file(d, model)
    forest.npz_path(f).write_bytes(b"not a zip")
    assert vars(forest.load(f, sha)) == vars(forest.Forest(model))
    assert forest.npz_source(forest.npz_path(f)) == sha   # and the NPZ made again

with tempfile.TemporaryDirectory() as d:                 # the downloaded file is still checked before its first use
    f, sha = model_file(d, model)
    try:
        forest.load(f, "0" * 64)
        raise AssertionError("a model that differs from models.json must not load")
    except forest.ModelError:
        pass
    assert not forest.npz_path(f).exists()
print("ok")
