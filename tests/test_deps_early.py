"""PyPI dependencies are checked beside the scans of the packages the command names, not after them
(run: python3 tests/test_deps_early.py). Offline: PyPI, OSV and the scans are fakes."""
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import _offline  # noqa: E402,F401
import collect  # noqa: E402
import guard_core  # noqa: E402
import post_rules  # noqa: E402
import scan_engine as se  # noqa: E402
import transitive  # noqa: E402
from sources import pypi  # noqa: E402

META = {"info": {"name": "app", "version": "1.0"},
        "releases": {"1.0": [{"filename": "app-1.0-py3-none-any.whl", "packagetype": "bdist_wheel",
                              "upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": False}]}}
DEPS = [{"name": "lib", "spec": ">=1", "extras": []}]
events = {}
saved = (guard_core.scan_packages, pypi.metadata, collect.fetch_release, collect.fetch_requires, transitive.walk,
         transitive.osv_malicious, post_rules.osv_reachable, se.scan_packages)
dep_scans = []


def dep_scan(items, budget=None, workers=None):
    """The dependency stage's scans (none here: the dependency is old and has no install-time code)."""
    dep_scans.extend(items)
    return [se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True))
            for n, v in items]


def slow_scan(items, budget=None, workers=None):
    time.sleep(1.0)                                           # the direct package's scan (download, rules, ML)
    events["scan_done"] = time.monotonic()
    out = []
    for n, v in items:
        f = se.ScanFeatures(name=n, version=v, resolved_version=v or "1.0", fetch_ok=True)
        f.dependencies = list(DEPS)
        out.append(se.Verdict("ALLOW", 0.0, [], f))
    return out


def walk(direct, fetch, pins, deadline=None):
    events.setdefault("walk_started", time.monotonic())
    events["direct"] = direct
    return [{"name": "lib", "version": "2.0", "via": ["app"], "recent": False, "builds": False}], []


try:
    guard_core.scan_packages = slow_scan
    se.scan_packages = dep_scan
    pypi.metadata = lambda name: META
    collect.fetch_release = lambda *a, **k: {"info": {"requires_dist": ["lib>=1"]}}
    collect.fetch_requires = lambda *a, **k: list(DEPS)
    transitive.walk = walk
    transitive.osv_malicious = lambda found: {}
    post_rules.osv_reachable = lambda *a, **k: True
    with tempfile.TemporaryDirectory() as d:
        r = guard_core.check_command("pip install app==1.0", d)
    assert r.action == "allow", r.action
    assert dep_scans == [], dep_scans                                         # old, no install-time code: OSV only
    # the dependency walk started while the direct scan was still running
    assert events["walk_started"] < events["scan_done"], events
    assert events["direct"][0]["name"] == "app" and events["direct"][0]["dependencies"] == DEPS

    # the scan read other dependency lists than PyPI's release information (here: none): the early stage is not used
    events.clear()
    collect.fetch_requires = lambda *a, **k: [{"name": "other", "spec": "", "extras": []}]
    with tempfile.TemporaryDirectory() as d:
        guard_core.check_command("pip install app==1.0", d)
    assert events["direct"][0]["dependencies"] == DEPS, events["direct"]     # walked again on the scan's list
finally:
    (guard_core.scan_packages, pypi.metadata, collect.fetch_release, collect.fetch_requires, transitive.walk,
     transitive.osv_malicious, post_rules.osv_reachable, se.scan_packages) = saved
print("ok")
