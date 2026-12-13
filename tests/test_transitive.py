"""Transitive dependencies (run: python3 tests/test_transitive.py). No network: PyPI and OSV are replaced."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

GUARD = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(GUARD))
import collect  # noqa: E402
import guard_core  # noqa: E402,F401  (loads the guard modules the checks use)
from checks import pypi as check_pypi  # noqa: E402
from checks.base import Outcome  # noqa: E402
import scan_engine as se  # noqa: E402
import transitive  # noqa: E402

NOW = datetime(2026, 10, 23, tzinfo=timezone.utc)


def release(days_ago: float, yanked=False):
    t = (NOW - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return [{"upload_time_iso_8601": t, "yanked": yanked}]


META = {
    "lib-a": {"info": {"version": "2.0"}, "releases": {"1.0": release(900), "2.0": release(3), "3.0b1": release(1)}},
    "lib-b": {"info": {"version": "1.5"}, "releases": {"1.4": release(400), "1.5": release(200, yanked=True)}},
    "lib-c": {"info": {"version": "0.9"}, "releases": {"0.9": release(10)}},
}
REQUIRES = {("lib-a", "2.0"): [{"name": "lib-c", "spec": ""}], ("lib-a", "1.0"): [], ("lib-b", "1.4"): [],
            ("lib-c", "0.9"): [{"name": "lib-a", "spec": ""}]}       # a cycle back to lib-a


class Walk(unittest.TestCase):
    def setUp(self):
        self._req = collect.fetch_requires
        collect.fetch_requires = lambda name, version, meta, **k: REQUIRES.get((name, version), [])

    def tearDown(self):
        collect.fetch_requires = self._req

    def test_pick_version_like_pip(self):
        self.assertEqual(transitive.pick_version(META["lib-a"], ""), "2.0")          # newest final, not the beta
        self.assertEqual(transitive.pick_version(META["lib-a"], "<2"), "1.0")
        self.assertEqual(transitive.pick_version(META["lib-a"], ">=3.0b1"), "3.0b1")  # a range naming a pre-release
        self.assertEqual(transitive.pick_version(META["lib-b"], ""), "1.4")          # yanked 1.5 is skipped
        self.assertIsNone(transitive.pick_version(META["lib-b"], ">5"))

    def test_walk_follows_the_tree_marks_recent_and_stops_on_cycles(self):
        direct = [{"name": "app", "version": "1", "dependencies": [{"name": "lib-a", "spec": ""}, {"name": "lib-b", "spec": ""}]}]
        found, notes = transitive.walk(direct, lambda n: META[n], now=NOW)
        got = {r["name"]: (r["version"], r["recent"], " → ".join(r["via"])) for r in found}
        self.assertEqual(got, {"lib-a": ("2.0", True, "app"), "lib-b": ("1.4", False, "app"),
                               "lib-c": ("0.9", True, "app → lib-a")})
        self.assertEqual(notes, [])

    def test_lock_pins_win_and_limits_are_reported(self):
        direct = [{"name": "app", "version": "1", "dependencies": [{"name": "lib-a", "spec": ""}, {"name": "lib-b", "spec": ""}]}]
        found, _ = transitive.walk(direct, lambda n: META[n], lock_pins={"lib-a": "1.0"}, now=NOW)
        self.assertEqual({r["name"]: r["version"] for r in found}["lib-a"], "1.0")
        cfg = dict(transitive.settings())
        try:
            transitive.settings().update(max_packages=1)
            found, notes = transitive.walk(direct, lambda n: META[n], now=NOW)
            self.assertEqual(len(found), 1)
            self.assertTrue(any("not checked" in n for n in notes), notes)
        finally:
            transitive.settings().update(cfg)


class GuardCore(unittest.TestCase):
    def test_a_malicious_dependency_blocks_with_its_path(self):
        saved = (transitive.walk, transitive.osv_malicious, se.scan_packages)
        try:
            transitive.walk = lambda direct, fetch, pins, deadline=None: (
                [{"name": "evil-dep", "version": "6.6.6", "via": ["app"], "recent": False}], [])
            transitive.osv_malicious = lambda found: {("evil-dep", "6.6.6"): ["MAL-2026-1"]}

            def fake_scan(items, budget=None):
                out = []
                for n, v in items:
                    f = se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True)
                    f.osv_vulns = [{"id": "MAL-2026-1", "summary": "Malicious code in evil-dep"}]
                    out.append(se.Verdict("ALLOW", 0.0, [], f))
                return out
            se.scan_packages = fake_scan
            app = se.ScanFeatures(name="app", version="1", resolved_version="1", fetch_ok=True)
            app.dependencies = [{"name": "evil-dep", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            out = Outcome()
            info = check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, out)
            blocked = [rec for rec, verdict in out.dependencies if verdict == "BLOCK"]
            self.assertEqual(info["malicious"], 1)
            self.assertEqual(len(blocked), 1)
            self.assertEqual(blocked[0]["via"], "app → evil-dep")
            self.assertEqual(blocked[0]["evidence"][0]["rule"], "known_malicious")
        finally:
            transitive.walk, transitive.osv_malicious, se.scan_packages = saved

    def test_a_dependency_built_from_source_is_scanned(self):
        # without all_ages (the rule before 2026-12-09): pip builds it from its sdist (its setup.py runs at install), so
        # it is scanned whatever its age, like npm's install-script dependencies, and not when max_build_scans is 0
        cfg = transitive.settings()
        saved = (transitive.walk, transitive.osv_malicious, se.scan_packages, cfg["max_build_scans"], cfg["all_ages"])
        cfg["all_ages"] = 0
        try:
            transitive.walk = lambda direct, fetch, pins, deadline=None: (
                [{"name": "old-sdist", "version": "0.1", "via": ["app"], "recent": False, "builds": True},
                 {"name": "wheel-dep", "version": "2.0", "via": ["app"], "recent": False, "builds": False}], [])
            transitive.osv_malicious = lambda found: {}
            asked = []

            def fake_scan(items, budget=None):
                asked.extend(items)
                return [se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True))
                        for n, v in items]
            se.scan_packages = fake_scan
            app = se.ScanFeatures(name="app", version="1", resolved_version="1", fetch_ok=True)
            app.dependencies = [{"name": "old-sdist", "spec": ""}, {"name": "wheel-dep", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            cfg["max_build_scans"] = 0
            check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, Outcome())
            self.assertEqual(asked, [])                              # turned off
            cfg["max_build_scans"] = saved[3]
            self.assertGreater(cfg["max_build_scans"], 0)            # on by default
            out = Outcome()
            check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, out)
            self.assertEqual(asked, [("old-sdist", "0.1")])          # the wheel dependency (old, not malicious) is not
            self.assertTrue(out.dependencies[0][0].get("builds_from_source"))
        finally:
            transitive.walk, transitive.osv_malicious, se.scan_packages, cfg["max_build_scans"], cfg["all_ages"] = saved

    def test_every_dependency_is_scanned_whatever_its_age(self):
        # all_ages 1 (tried 2026-12-09, off by default): an old wheel dependency OSV does not list is scanned too,
        # judged like a named package - its own verdict (here the ML's review) holds the command
        cfg = transitive.settings()
        self.assertEqual(cfg["all_ages"], 0)                     # off by default (owner's decision 2026-12-10)
        saved = (transitive.walk, transitive.osv_malicious, se.scan_packages)
        cfg["all_ages"] = 1
        try:
            transitive.walk = lambda direct, fetch, pins, deadline=None: (
                [{"name": "old-wheel", "version": "2.0", "via": ["app"], "recent": False, "builds": False,
                  "uploaded_at": "2019-01-01T00:00:00+00:00"},
                 {"name": "old-sdist", "version": "0.1", "via": ["app"], "recent": False, "builds": True}], [])
            transitive.osv_malicious = lambda found: {}
            asked = []

            def fake_scan(items, budget=None):
                asked.extend(items)
                out = []
                for n, v in items:
                    f = se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True)
                    out.append(se.Verdict("NEEDS_HUMAN_REVIEW" if n == "old-wheel" else "ALLOW", 0.4,
                                          ["[ML review] score 0.40 >= 0.30"] if n == "old-wheel" else [], f))
                return out
            se.scan_packages = fake_scan
            app = se.ScanFeatures(name="app", version="1", resolved_version="1", fetch_ok=True)
            app.dependencies = [{"name": "old-wheel", "spec": ""}, {"name": "old-sdist", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            out = Outcome()
            info = check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, out)
            self.assertEqual(asked, [("old-sdist", "0.1"), ("old-wheel", "2.0")])     # install-time code first
            self.assertEqual(info["scanned"], 2)
            held = [rec for rec, verdict in out.dependencies if verdict == "NEEDS_HUMAN_REVIEW"]
            self.assertEqual([rec["package"] for rec in held], ["old-wheel"])
            self.assertEqual(held[0]["via"], "app → old-wheel")
        finally:
            transitive.walk, transitive.osv_malicious, se.scan_packages = saved
            cfg["all_ages"] = 0

    def test_scan_order_and_limits(self):
        found = [{"name": "old", "version": "1", "uploaded_at": "2019-01-01"},
                 {"name": "newer-old", "version": "1", "uploaded_at": "2023-01-01"},
                 {"name": "recent", "version": "1", "recent": True, "uploaded_at": "2026-10-20"},
                 {"name": "recent2", "version": "1", "recent": True, "uploaded_at": "2026-10-22"},
                 {"name": "sdist", "version": "1", "builds": True, "uploaded_at": "2015-01-01"},
                 {"name": "bad", "version": "1", "uploaded_at": "2018-01-01"},
                 {"name": "unresolved", "version": None, "error": "no matching version"}]
        mal = {("bad", "1"): ["MAL-1"]}
        base = dict(transitive.settings())
        todo, notes = transitive.scan_targets(found, mal, {**base, "all_ages": 1, "max_scans": 100})
        self.assertEqual([r["name"] for r in todo], ["bad", "sdist", "recent2", "recent", "newer-old", "old"])
        self.assertEqual(notes, [])
        todo, notes = transitive.scan_targets(found, mal, {**base, "all_ages": 1, "max_scans": 3})
        self.assertEqual([r["name"] for r in todo], ["bad", "sdist", "recent2"])
        self.assertIn("only 3 of 6 dependencies checked", notes[0])                  # named, never a silent pass
        todo, notes = transitive.scan_targets(found, mal, {**base, "all_ages": 0, "max_scans": 1, "max_build_scans": 5})
        self.assertEqual([r["name"] for r in todo], ["bad", "sdist", "recent2"])     # the rule before: no old ones
        self.assertIn("only 1 of 2 latest-version", notes[0])

    def test_builds_from_source_follows_pips_choice(self):
        sdist = {"filename": "x-1.0.tar.gz", "packagetype": "sdist", "url": "u", "size": 10}
        wheel = {"filename": "x-1.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "u", "size": 10}
        self.assertTrue(transitive.builds_from_source({"releases": {"1.0": [sdist]}}, "1.0"))
        self.assertFalse(transitive.builds_from_source({"releases": {"1.0": [sdist, wheel]}}, "1.0"))
        self.assertFalse(transitive.builds_from_source({"releases": {}}, "1.0"))

    def test_a_dependency_pinned_in_the_command_keeps_that_version(self):
        """`pip install app idna==3.21`: pip installs 3.21 only, so the newest 3.22 is not checked (nor held for its
        age), although idna itself has no dependencies."""
        from sources import pypi
        wheel = lambda n, v: [{"filename": f"{n}-{v}-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "u",   # noqa: E731
                               "size": 10, "upload_time_iso_8601": "2024-01-01T00:00:00Z"}]
        metas = {"app": {"info": {"version": "1"}, "releases": {"1": wheel("app", "1")}},
                 "idna": {"info": {"version": "3.22"}, "releases": {v: wheel("idna", v) for v in ("3.21", "3.22")}}}
        needs = {"app": [{"name": "idna", "spec": ">=2.5,<4", "extras": []}], "idna": []}
        saved = (pypi.metadata, collect.fetch_release, collect.fetch_requires)
        try:
            pypi.metadata = lambda n: metas[n]
            collect.fetch_release = lambda *a, **k: {}
            collect.fetch_requires = lambda n, *a, **k: list(needs[n])

            def walked(*packages):
                class P:
                    lock_pins = {}
                P.packages = list(packages)
                results = []
                for n, v in packages:
                    f = se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True)
                    f.dependencies = list(needs[n])
                    results.append(se.Verdict("ALLOW", 0.0, [], f))
                early, scanned = check_pypi._early_direct(P), check_pypi._direct_list(P, results)
                self.assertTrue(check_pypi._same_direct(early, scanned))
                return [[(r["name"], r["version"]) for r in transitive.walk(d, pypi.metadata)[0]] for d in (early, scanned)]
            self.assertEqual(walked(("app", "1")), [[("idna", "3.22")]] * 2)
            self.assertEqual(walked(("app", "1"), ("idna", "3.21")), [[]] * 2)
        finally:
            pypi.metadata, collect.fetch_release, collect.fetch_requires = saved

    def test_failure_never_raises(self):
        saved = transitive.walk
        try:
            def boom(*a, **k):
                raise RuntimeError("network down")
            transitive.walk = boom
            app = se.ScanFeatures(name="app", version="1", fetch_ok=True)
            app.dependencies = [{"name": "x", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            info = check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, Outcome())
            self.assertIn("RuntimeError", info["error"])
        finally:
            transitive.walk = saved


if __name__ == "__main__":
    unittest.main()
