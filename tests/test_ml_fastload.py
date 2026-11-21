"""ML models read from their parsed copy (forest._fast_path) are the same forests as read from the model file, and a
damaged or missing copy falls back to the model file (run: python3 tests/test_ml_fastload.py)."""
import gzip
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard" / "ml"))
import forest  # noqa: E402

model = {"format": forest.FORMAT, "features": ["a", "b"], "log_features": ["b"], "thresholds": {"alert": 0.3, "review": 0.4},
         "trees": [{"left": [1, -1, -1], "right": [2, -1, -1], "feature": [0, -2, -2], "threshold": [0.5, -2, -2],
                    "p1": [0.2, 0.1, 0.9], "cover": [10, 6, 4]}]}
with tempfile.TemporaryDirectory() as d:
    f = Path(d) / "m.json.gz"
    f.write_bytes(gzip.compress(json.dumps(model).encode()))
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    a = forest.load(f, sha)                              # parses the file, writes the copy
    fast = forest._fast_path(f, sha)
    assert fast.is_file()
    b = forest.load(f, sha)                              # from the copy
    assert vars(a) == vars(b), "the copy must give the same forest"
    fast.write_bytes(b"not marshal")                     # damaged: the model file is read again
    c = forest.load(f, sha)
    assert vars(a) == vars(c)
    try:                                                 # the model file is still checked every time
        forest.load(f, "0" * 64)
        raise AssertionError("a model that differs from models.json must not load")
    except forest.ModelError:
        pass
print("ok")
