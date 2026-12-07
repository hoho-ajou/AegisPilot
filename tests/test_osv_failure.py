"""OSV lookups that fail (run: python3 tests/test_osv_failure.py). No network: the requests are replaced.
A failed lookup is asked again once; when it still fails the package, or the command's dependencies, are held for
review instead of passing as "nothing known"."""
import sys
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(GUARD))
import guard_core  # noqa: E402,F401  (loads the guard modules the checks use)
from checks import npm as check_npm  # noqa: E402
from checks import pypi as check_pypi  # noqa: E402
from checks.base import Outcome  # noqa: E402
import osv_batch  # noqa: E402
import post_rules  # noqa: E402
import scan_engine as se  # noqa: E402
import transitive  # noqa: E402
from sources import npm as src_npm  # noqa: E402


class _Resp:
    def __init__(self, body: bytes):
        self.body = body

    def read(self, *a):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class SingleLookup(unittest.TestCase):
    def setUp(self):
        self.saved = se.net.urlopen

    def tearDown(self):
        se.net.urlopen = self.saved

    def test_a_timeout_is_asked_again(self):
        calls = []

        def flaky(req, timeout=None):
            calls.append(1)
            if len(calls) == 1:
                raise TimeoutError("timed out")
            return _Resp(b'{"vulns": [{"id": "GHSA-1"}]}')
        se.net.urlopen = flaky
        vulns = se.query_osv("lib", "1.0")
        self.assertEqual(len(calls), 2)
        self.assertEqual([v["id"] for v in vulns], ["GHSA-1"])
        self.assertFalse(se.osv_failed(vulns))

    def test_two_failures_are_a_failed_lookup_not_an_empty_answer(self):
        def down(req, timeout=None):
            raise TimeoutError("timed out")
        se.net.urlopen = down
        vulns = se.query_osv("lib", "1.0")
        self.assertEqual(list(vulns), [])
        self.assertTrue(se.osv_failed(vulns))
        se.net.urlopen = lambda req, timeout=None: _Resp(b"{}")
        self.assertFalse(se.osv_failed(se.query_osv("lib", "1.0")))     # nothing known is not a failure


class PostRule(unittest.TestCase):
    def _allow(self, failed: bool):
        f = se.ScanFeatures(name="lib", version="1.0", resolved_version="1.0", fetch_ok=True)
        f.osv_failed = failed
        return se.Verdict("ALLOW", 0.0, [], f)

    def test_a_package_whose_lookup_failed_is_held(self):
        verdict, fired = post_rules.apply(self._allow(True), "1.0", osv_ok=True)
        self.assertEqual(verdict, "NEEDS_HUMAN_REVIEW")
        self.assertEqual(fired["rule"], "osv_unavailable")

    def test_a_package_whose_lookup_answered_passes(self):
        verdict, fired = post_rules.apply(self._allow(False), "1.0", osv_ok=True)
        self.assertEqual((verdict, fired), ("ALLOW", None))


class CachedScan(unittest.TestCase):
    def test_a_cached_scan_is_held_when_osv_fails_now(self):
        import verdict_cache
        saved = (verdict_cache.get, se.query_osv)
        try:
            def cached(k):                    # a fresh entry each time, as the cache file gives
                f = se.ScanFeatures(name="lib", version="1.0", resolved_version="1.0", fetch_ok=True)
                f.osv_vulns = [{"id": "GHSA-1"}]
                return se.Verdict("ALLOW", 0.0, [], f)
            verdict_cache.get = cached
            se.query_osv = lambda *a, **k: se.OsvFailed()
            now = se.ScanFeatures(name="lib", version="1.0")
            hit = se._from_cache("key", now, "pypi", "1.0")
            self.assertIsNotNone(hit)
            self.assertTrue(hit.features.osv_failed)
            self.assertEqual(hit.features.osv_vulns, [])
            self.assertEqual(post_rules.apply(hit, "1.0", osv_ok=True)[0], "NEEDS_HUMAN_REVIEW")
            se.query_osv = lambda *a, **k: [{"id": "GHSA-1"}]
            hit = se._from_cache("key", now, "pypi", "1.0")
            self.assertFalse(hit.features.osv_failed)
            self.assertEqual(post_rules.apply(hit, "1.0", osv_ok=True)[0], "ALLOW")
        finally:
            verdict_cache.get, se.query_osv = saved


class Batch(unittest.TestCase):
    def setUp(self):
        self.saved = osv_batch._post

    def tearDown(self):
        osv_batch._post = self.saved

    def test_a_failed_batch_is_asked_again_in_pieces(self):
        sizes = []

        def post(queries, timeout):
            sizes.append(len(queries))
            if len(queries) > osv_batch.RETRY_CHUNK:
                raise TimeoutError("timed out")
            return [{} for _ in queries]
        osv_batch._post = post
        out = osv_batch.query([{"n": i} for i in range(450)])
        self.assertEqual(len(out), 450)
        self.assertEqual(sizes, [450, 200, 200, 50])

    def test_a_piece_that_still_fails_raises(self):
        def post(queries, timeout):
            raise TimeoutError("timed out")
        osv_batch._post = post
        with self.assertRaises(TimeoutError):
            osv_batch.query([{"n": i} for i in range(10)])


def _osv_reviews(out: Outcome):
    return [rec for rec, verdict in out.dependencies
            if verdict == "NEEDS_HUMAN_REVIEW" and (rec.get("source") or {}).get("kind") == "dependency_osv"]


def _down(*a, **k):
    raise TimeoutError("timed out")


class Dependencies(unittest.TestCase):
    def test_npm_lock_file_lookup_failure_is_one_review(self):
        saved = src_npm.malicious_releases
        try:
            src_npm.malicious_releases = _down

            class Ctx:
                class parsed:
                    npm_lock = [("a", "1.0.0"), ("b", "2.0.0")]
            out = check_npm.run_lock(Ctx)
            self.assertEqual(len(_osv_reviews(out)), 1)
        finally:
            src_npm.malicious_releases = saved

    def test_npm_tree_lookup_failure_is_one_review(self):
        saved = src_npm.malicious_releases
        try:
            src_npm.malicious_releases = _down
            out, notes = Outcome(), []
            tree = [{"name": "a", "version": "1.0.0", "via": "app"}, {"name": "b", "version": "2.0.0", "via": "app"}]
            found = check_npm._tree_malicious(None, out, tree, set(), True, notes)
            self.assertEqual(found, set())
            self.assertEqual(len(_osv_reviews(out)), 1)
            self.assertTrue(any("failed" in n for n in notes), notes)
        finally:
            src_npm.malicious_releases = saved

    def test_npm_tree_lookup_answered_adds_no_review(self):
        saved = src_npm.malicious_releases
        try:
            src_npm.malicious_releases = lambda pairs: {}
            out = Outcome()
            check_npm._tree_malicious(None, out, [{"name": "a", "version": "1.0.0", "via": "app"}], set(), True, [])
            self.assertEqual(_osv_reviews(out), [])
        finally:
            src_npm.malicious_releases = saved

    def test_pypi_dependency_lookup_failure_is_one_review(self):
        saved = (transitive.walk, transitive.osv_malicious, se.scan_packages)
        try:
            transitive.walk = lambda direct, fetch, pins, deadline=None: (
                [{"name": "dep", "version": "1.0", "via": ["app"], "recent": False}], [])
            transitive.osv_malicious = _down
            se.scan_packages = lambda items, budget=None: []
            app = se.ScanFeatures(name="app", version="1", resolved_version="1", fetch_ok=True)
            app.dependencies = [{"name": "dep", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            out = Outcome()
            info = check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, out)
            self.assertEqual(len(_osv_reviews(out)), 1)
            self.assertTrue(any("failed" in n for n in info["notes"]), info)
        finally:
            transitive.walk, transitive.osv_malicious, se.scan_packages = saved


if __name__ == "__main__":
    unittest.main(verbosity=1)
