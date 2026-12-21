"""Dependencies compared with their previous release beside their scan (vdiff_run) and the import-time ctypes calls
that count - run: python3 tests/test_vdiff_deps.py. Offline: downloads and comparisons are fakes."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(GUARD))
import guard_core  # noqa: E402,F401  (loads the guard modules the checks use)
from checks import pypi as check_pypi  # noqa: E402
from checks.base import Outcome  # noqa: E402
import scan_engine as se  # noqa: E402
import transitive  # noqa: E402
import vdiff_handoff as H  # noqa: E402
import vdiff_run  # noqa: E402
import version_diff as V  # noqa: E402

FOUND = {"previous": "1.0", "since": None, "safe_version": "1.0",
         "signals": [{"kind": "import_time", "file": "dep/__init__.py", "detail": "subprocess.Popen"}]}


def allow(name, version, eco="pypi"):
    return se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name=name, version=version, resolved_version=version,
                                                        fetch_ok=True, ecosystem=eco))


class ScanItemDiff(unittest.TestCase):
    def setUp(self):
        self.saved = (se.scan_item, vdiff_run.compare_pypi, vdiff_run.compare_npm, vdiff_run.DEP_WAIT_SECONDS)

    def tearDown(self):
        se.scan_item, vdiff_run.compare_pypi, vdiff_run.compare_npm, vdiff_run.DEP_WAIT_SECONDS = self.saved

    def test_finding_rides_on_the_verdict(self):
        se.scan_item = lambda item: allow(*item)
        vdiff_run.compare_pypi = lambda n, v, slot=None, feats=None: FOUND
        vdiff_run.compare_npm = lambda n, v, slot=None: dict(FOUND, previous="0.9")
        self.assertEqual(se.scan_item_diff(("dep", "2.0")).vdiff, FOUND)
        self.assertEqual(se.scan_item_diff(("dep", "2.0", "npm")).vdiff["previous"], "0.9")

    def test_nothing_new_failure_or_too_slow_is_no_opinion(self):
        se.scan_item = lambda item: allow(*item)
        for fake in (lambda n, v, slot=None, feats=None: None,
                     lambda n, v, slot=None, feats=None: {"previous": "1.0", "signals": []},
                     lambda n, v, slot=None, feats=None: 1 / 0):
            vdiff_run.compare_pypi = fake
            self.assertIsNone(se.scan_item_diff(("dep", "2.0")).vdiff)
        vdiff_run.DEP_WAIT_SECONDS = 0.2
        vdiff_run.compare_pypi = lambda n, v, slot=None, feats=None: (time.sleep(2), FOUND)[1]
        t = time.monotonic()
        self.assertIsNone(se.scan_item_diff(("dep", "2.0")).vdiff)
        self.assertLess(time.monotonic() - t, 1.5)

    def test_the_scans_copy_is_reused_and_then_forgotten(self):
        got = {}
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "dep" / "__init__.py"
            f.parent.mkdir()
            f.write_text("import os\n")

            def scan(item):
                H.offer(item[0], item[1], [f])
                H.join(item[0], item[1])
                return allow(*item)
            se.scan_item = scan

            def compare(n, v, slot=None, feats=None):
                got["code"] = H.wait(slot) if slot is not None else None
                return FOUND
            vdiff_run.compare_pypi = compare
            self.assertEqual(se.scan_item_diff(("dep", "2.0")).vdiff, FOUND)
        self.assertTrue(got["code"], "the comparison read the scan's copy")
        self.assertNotIn(("dep", "2.0"), H._SLOTS)

    def test_only_the_items_asked_are_compared(self):
        asked = []
        se.scan_item = lambda item: allow(*item)
        vdiff_run.compare_pypi = lambda n, v, slot=None, feats=None: (asked.append(n), FOUND)[1]
        out = se.scan_packages([("a", "1"), ("b", "1")], budget=10, diff={("b", "1")})
        self.assertEqual([o.vdiff is not None for o in out], [False, True])
        self.assertEqual(asked, ["b"])


class DependencyStage(unittest.TestCase):
    def test_new_risky_code_in_a_dependency_is_a_review_with_a_pin(self):
        saved = (transitive.walk, transitive.osv_malicious, se.scan_packages)
        try:
            transitive.walk = lambda direct, fetch, pins, deadline=None: (
                [{"name": "dep", "version": "2.0", "via": ["app"], "recent": True}], [])
            transitive.osv_malicious = lambda found: {}

            def fake_scan(items, budget=None):
                out = [allow(n, v) for n, v in items]
                for o in out:
                    o.vdiff = FOUND
                return out
            se.scan_packages = fake_scan
            app = se.ScanFeatures(name="app", version="1", resolved_version="1", fetch_ok=True)
            app.dependencies = [{"name": "dep", "spec": ""}]

            class P:
                packages, lock_pins = [("app", "1")], {}
            out = Outcome()
            check_pypi.transitive(P, [se.Verdict("ALLOW", 0.0, [], app)], True, out)
            (rec, verdict), = out.dependencies
            self.assertEqual(verdict, "NEEDS_HUMAN_REVIEW")
            self.assertEqual(rec["evidence"][0]["rule"], "new_risky_code")
            self.assertEqual(rec["new_risky_code"]["previous"], "1.0")
            self.assertEqual(rec["advice"]["pin_version"], "1.0")
            self.assertTrue(rec["advice"]["pin_dependency"])
        finally:
            transitive.walk, transitive.osv_malicious, se.scan_packages = saved


class CtypesAtImport(unittest.TestCase):
    def test_type_declarations_and_system_libraries_do_not_count(self):
        src = ("import ctypes\nfrom ctypes import wintypes\nP = ctypes.POINTER(ctypes.c_void_p)\n"
               "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\nlibc = ctypes.CDLL('libc.so.6')\n"
               "h = ctypes.c_void_p(0)\nclass S(ctypes.Structure):\n    _fields_ = [('a', ctypes.c_int)]\n")
        self.assertEqual(V.import_time_calls(src), set())

    def test_loading_a_computed_path_or_calling_in_counts(self):
        src = ("import ctypes, os\nlib = ctypes.CDLL(os.path.join(d, 'x.so'))\n"
               "m = ctypes.windll.kernel32.VirtualAlloc(0, n, 0x3000, 0x40)\nctypes.memmove(m, buf, n)\n")
        self.assertEqual(V.import_time_calls(src),
                         {"ctypes.CDLL", "ctypes.windll.kernel32.VirtualAlloc", "ctypes.memmove"})


if __name__ == "__main__":
    unittest.main(verbosity=1)
