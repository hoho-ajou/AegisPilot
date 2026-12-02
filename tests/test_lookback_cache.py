"""The version comparison (look-back) of a release file is reused within 6 hours (checks/pypi._look_back, per-user
cache; run: python3 tests/test_lookback_cache.py). Offline: PyPI and the comparison are fakes."""
import os
import sys
import tempfile
from pathlib import Path

os.environ["HOME"] = tempfile.mkdtemp(prefix="lookback-home-")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
from sources import pypi  # noqa: E402

OLD = "2024-01-01T00:00:00Z"
WHEEL = {"filename": "good-2.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/w",
         "size": 10, "upload_time_iso_8601": OLD, "yanked": False, "digests": {"sha256": "a" * 64}}
META = {"info": {"name": "good", "version": "2.0"}, "releases": {"2.0": [WHEEL]}}

# the version comparison (look-back) of the same release file is reused within 6 hours, when both releases were read
import version_diff  # noqa: E402
import verdict_cache as VC  # noqa: E402
from checks import pypi as cp  # noqa: E402
calls = []
saved_vd, saved_meta = version_diff.check, pypi.metadata


def fake_check(name, version, meta=None, features_out=None, **k):
    calls.append((name, version))
    if features_out is not None:
        features_out["files_changed"] = 1
    return {"previous": "1.9", "signals": [], "since": None, "safe_version": None}


try:
    version_diff.check = fake_check
    pypi.metadata = lambda n: META
    with tempfile.TemporaryDirectory() as proj:
        for _ in range(2):
            VC.begin(proj)
            vd, _late, vf, ths = cp._look_back([("good", "2.0")])
            for th in ths:
                th.join(10)
            VC.end()
            assert vd[("good", "2.0")]["previous"] == "1.9" and vf[("good", "2.0")] == {"files_changed": 1}, (vd, vf)
        assert calls == [("good", "2.0")], calls                  # compared once, reused the second time
finally:
    version_diff.check, pypi.metadata = saved_vd, saved_meta

print("ok")
