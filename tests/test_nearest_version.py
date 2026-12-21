"""A version that is not on PyPI or npm: the guard names the nearest one that is, checked (run: python3 tests/test_nearest_version.py)."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import scan_engine as se  # noqa: E402
from output import render  # noqa: E402
from output import text_format  # noqa: E402

NOW = datetime(2026, 11, 16, tzinfo=timezone.utc)


def rel(hours_ago, yanked=False):
    return [{"upload_time_iso_8601": (NOW - timedelta(hours=hours_ago)).isoformat(), "yanked": yanked}]


META = {"releases": {"1.0": rel(900), "2.32.4": rel(500), "2.32.5": rel(400), "2.33.0": rel(300, yanked=True),
                     "2.34.0rc1": rel(200), "2.34.1": rel(100), "2.34.2": rel(3), "3.0.0": []}}
near = se.pypi_nearest_version
assert near(META, "2.32.6", 24, NOW) == "2.32.5"            # the highest release below
assert near(META, "2.99.0", 24, NOW) == "2.34.1"            # 2.34.2 is under a day old, 2.34.0rc1 a pre-release
assert near(META, "2.33.0", 24, NOW) == "2.32.5"            # a yanked version is not offered
assert near(META, "0.1", 24, NOW) == "1.0"                  # nothing below: the lowest above
assert near(META, "2.34.0rc2", 24, NOW) == "2.34.0rc1"      # a pre-release asked for: pre-releases count
assert near({"releases": {}}, "1.0", 24, NOW) is None

rec = {"package": "requests", "version": "2.99.0", "verdict": "NEEDS_HUMAN_REVIEW", "evidence": [{"rule": "fetch_error"}],
       "coverage": {"analyzed": False, "failure_kind": "version_missing"},
       "advice": {"failure_kind": "version_missing", "nearest_version": "2.34.1", "nearest_verdict": "ALLOW", "nearest_rules": []}}
t = render.auto_reason(rec)
assert "suggested: requests==2.34.1 (the nearest version that exists, checked: passed)" in t, t
assert "Nearest on PyPI: 2.34.1 (checked: passed)" in text_format.popup_line(rec), text_format.popup_line(rec)
held = {**rec, "advice": {**rec["advice"], "nearest_verdict": "NEEDS_HUMAN_REVIEW", "nearest_rules": ["known_vulnerability"]}}
assert "checked: held too" in render.auto_reason(held)
assert "checked: held" in text_format.popup_line(held)
late = {**rec, "advice": {k: v for k, v in rec["advice"].items() if k == "failure_kind" or k == "nearest_version"}}
assert "that exists, not checked" in render.auto_reason(late) and "2.34.1 (not checked)" in text_format.popup_line(late)

# npm: the same choice, and the same check of the version named
from unittest import mock  # noqa: E402
from sources import npm  # noqa: E402
TIMES = {"1.0.0": 900, "2.1.0": 500, "2.2.0": 400, "3.0.0-rc.1": 200, "3.0.0": 100, "3.0.1": 3}
NPM_META = {"dist-tags": {"latest": "3.0.1"}, "versions": {v: {} for v in TIMES}}
with mock.patch.object(npm, "_publish_times", lambda name: {v: (NOW - timedelta(hours=h)).isoformat() for v, h in TIMES.items()}):
    def npm_near(spec):
        return npm.nearest_version("pkg", spec, NPM_META, 24, NOW)
    assert npm_near("2.1.5") == npm_near("=2.1.5") == "2.1.0"      # the highest release below
    assert npm_near("9.0.0") == npm_near("^9.0.0") == "3.0.0"      # 3.0.1 is under a day old
    assert npm_near("0.1.0") == "1.0.0"                            # nothing below: the lowest above
    assert npm_near("3.0.0-rc.2") == "3.0.0-rc.1"                  # a pre-release asked for: pre-releases count
    assert npm_near(">2") == "2.2.0" and npm_near(">2.1.0") == "2.1.0" and npm_near("^1.0.0 || ^9.0.0") == "3.0.0"   # the newest 2.x; the highest alternative
    assert npm_near("^" + "9" * 5000) in (None, "3.0.0")
    assert npm_near("no-such-tag") == "3.0.0"
    assert npm.nearest_version("pkg", "1.0.0", {"versions": {}}, 24, NOW) is None

assert npm.pick_version(NPM_META, "2.1.0+build-5") == "2.1.0"        # build metadata does not count
assert npm.readable_spec("^9.0.0") and npm.readable_spec("next") and not npm.readable_spec("1.2.3.4") and not npm.readable_spec("a b")

import tempfile  # noqa: E402
import guard_core  # noqa: E402
import post_rules  # noqa: E402
from checks import npm as check_npm  # noqa: E402
with mock.patch.object(npm, "metadata", lambda name: NPM_META), mock.patch.object(npm, "_publish_times", lambda name: {}), \
        mock.patch.object(se, "scan_replacements", lambda items, **k: [se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(
            name=n, version=v, resolved_version=v, ecosystem=e, fetch_ok=True)) for e, n, v in items]) as _s, \
        mock.patch.object(se, "query_osv", lambda *a, **k: []), mock.patch.object(check_npm, "script_deps", lambda *a: None), \
        mock.patch.object(post_rules, "osv_reachable", lambda *a, **k: True), tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install pkg@9.0.0", d)
    assert r.action != "allow" and "version not on npm" in r.reason and "Nearest on npm: 3.0.1 (checked: passed)" in r.reason, r
    assert "npm fails: nothing installs" in r.reason, r
import time  # noqa: E402
with mock.patch.object(se, "scan_npm_package", lambda n, v: time.sleep(1.5)):       # a stuck suggestion does not hold the answer up
    t = time.monotonic()
    late, = se.scan_replacements([("npm", "pkg", "1.0.0")], seconds=0.1)
    assert late.verdict == "NEEDS_HUMAN_REVIEW" and "timed out" in late.features.fetch_error and time.monotonic() - t < 1, late
print("nearest_version: all cases passed")
