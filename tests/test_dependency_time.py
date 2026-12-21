"""Dependency checks that reach their time limit (run: python3 tests/test_dependency_time.py). No network.
What was not looked at is one REVIEW that says so, never a silent pass, for PyPI and npm alike."""
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import _offline  # noqa: E402,F401
import collect  # noqa: E402
import guard_core  # noqa: E402
import post_rules  # noqa: E402
import scan_engine as se  # noqa: E402
import transitive  # noqa: E402
from checks import ecosystems, npm as check_npm, pypi as check_pypi  # noqa: E402
from checks.base import Outcome  # noqa: E402
from sources import npm, pypi  # noqa: E402

META = {"info": {"name": "app", "version": "1.0"},
        "releases": {"1.0": [{"filename": "app-1.0-py3-none-any.whl", "packagetype": "bdist_wheel",
                              "upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": False}]}}


def held(out: Outcome) -> list:
    return [rec for rec, verdict in out.dependencies
            if verdict == "NEEDS_HUMAN_REVIEW" and (rec.get("source") or {}).get("kind") == "dependency_time"]


class PyPI(unittest.TestCase):
    def check(self, budget):
        def scan(items, budget=None, workers=None):
            f = [se.ScanFeatures(name=n, version=v, resolved_version=v or "1.0", fetch_ok=True) for n, v in items]
            for x in f:
                x.dependencies = [{"name": "lib", "spec": "", "extras": []}]
            return [se.Verdict("ALLOW", 0.0, [], x) for x in f]

        def requires(name, *a, **k):
            return [{"name": "lib", "spec": "", "extras": []}] if name == "app" else []
        with mock.patch.dict(transitive.settings(), {"budget_seconds": budget}), \
                mock.patch.object(guard_core, "scan_packages", scan), \
                mock.patch.object(pypi, "metadata", lambda name: META), \
                mock.patch.object(collect, "fetch_release", lambda *a, **k: {"info": {"requires_dist": ["lib"]}}), \
                mock.patch.object(collect, "fetch_requires", requires), \
                mock.patch.object(transitive, "osv_malicious", lambda found: {}), \
                mock.patch.object(post_rules, "osv_reachable", lambda *a, **k: True), \
                tempfile.TemporaryDirectory() as d:
            return guard_core.check_command("pip install app==1.0", d)

    def test_limit_reached_asks(self):
        r = self.check(-1)
        self.assertNotEqual(r.action, "allow")
        self.assertIn("before all dependencies were checked", r.reason)

    def test_finished_passes(self):
        self.assertEqual(self.check(60).action, "allow")

    def test_an_error_in_the_stage_asks(self):
        with mock.patch.object(transitive, "walk", side_effect=RuntimeError("broken")):
            r = self.check(60)
        self.assertNotEqual(r.action, "allow")
        self.assertIn("internal error stopped the dependency check", r.reason)

    def test_stage_still_running_is_one_review(self):
        stop = threading.Event()
        th = threading.Thread(target=stop.wait, daemon=True)
        th.start()
        out = Outcome()
        try:
            with mock.patch.dict(transitive.settings(), {"budget_seconds": 0}), \
                    mock.patch.object(check_pypi, "EARLY_DEPS_EXTRA_WAIT", 0.05):
                check_pypi._finish_dependencies({"thread": th, "out": Outcome()}, SimpleNamespace(packages=[]), [], True, out)
        finally:
            stop.set()
        self.assertEqual(len(held(out)), 1)


class Npm(unittest.TestCase):
    def ctx(self):
        return SimpleNamespace(parsed=SimpleNamespace(ecosystem_packages=[("npm", "app", "1.0.0")], npm_lock_scripts=None),
                               osv_ok=lambda: True, policy=lambda rec, name, version, verdict: verdict)

    def run_deps(self, budget=30, recent=([], [])):
        def metadata(name):
            time.sleep(0.05)
            return {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"dependencies": {"lib": "1.0.0"} if name == "app" else {}}}}
        out = Outcome()
        with mock.patch.dict(transitive.settings(), {"budget_seconds": budget}), mock.patch.object(npm, "metadata", metadata), \
                mock.patch.object(npm, "malicious_releases", lambda pairs: {}), \
                mock.patch.object(npm, "recent_releases", lambda *a, **k: recent):
            check_npm.script_deps(self.ctx(), out)
        return out

    def test_tree_limit_is_one_review(self):
        out = self.run_deps(budget=0, recent=([], [npm.DATES_TIME_NOTE]))
        self.assertEqual([r.get("ecosystem") for r in held(out)], ["npm"])

    def test_publish_times_limit_is_one_review(self):
        self.assertEqual(len(held(self.run_deps(recent=([], [npm.DATES_TIME_NOTE])))), 1)

    def test_finished_adds_no_review(self):
        self.assertEqual(held(self.run_deps()), [])

    def test_dependency_not_downloaded_is_a_review(self):          # as for a PyPI dependency; it used to be a note only
        import scan_engine
        import scan_parallel
        def failed(items, **kw):
            return [scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, ["fetch/analysis failed: HTTP 404"],
                                        scan_engine.ScanFeatures(name=n, version=v, ecosystem="npm", fetch_error="HTTP 404"))
                    for n, v, _eco in items]
        lib = {"name": "lib", "version": "1.0.0", "via": "app", "published": "2026-12-20T00:00:00+00:00"}
        with mock.patch.object(scan_parallel, "scan_packages", failed):
            out = self.run_deps(recent=([lib], []))
        self.assertEqual([(rec.get("package"), verdict) for rec, verdict in out.dependencies], [("lib", "NEEDS_HUMAN_REVIEW")])

    def test_same_limits_as_pypi(self):
        import scan_engine
        self.assertFalse([n for n in vars(check_npm) if n.endswith("_SECONDS")])       # budget_seconds is the only one
        for name in ("VDIFF_MAX_PACKAGES", "VDIFF_WAIT_SECONDS", "EARLY_DEPS_EXTRA_WAIT"):
            self.assertEqual(getattr(ecosystems, name), getattr(check_pypi, name))
        self.assertFalse([n for n in vars(ecosystems) if n.startswith("ECOSYSTEM_")])

    def test_checks_out_of_time(self):
        lock_only = SimpleNamespace(parsed=SimpleNamespace(ecosystem_packages=[], npm_lock_scripts=[]))
        self.assertEqual(len(held(ecosystems.on_timeout(lock_only))), 1)
        self.assertEqual(len(held(check_npm.LOCK_MALICIOUS.on_timeout(lock_only))), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
