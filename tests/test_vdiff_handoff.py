"""version_diff with the scan's copy of the release (vdiff_handoff) and its import-time walk on the Rust tree
(aegis_native.vd_import_time) - run: python3 tests/test_vdiff_handoff.py. Offline: downloads are fakes."""
import ast
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import vdiff_handoff as H  # noqa: E402
import version_diff as V  # noqa: E402
from native_rx import NATIVE  # noqa: E402

MINOR = sys.version_info[1]
SOURCES = [
    "import os\nos.system('id')\n",
    "import subprocess as sp\nfrom os import system as s\nsp.Popen(['x'])\ns(cmd)\n",
    "import os\nfrom x import os\nos.system(1)\n",                         # the same alias twice: the walk's order
    "try:\n    import a as os\nexcept ImportError:\n    import os\nelse:\n    from b import os\nfinally:\n    import c as os\nos.popen(x)\n",
    "if x:\n    import a as k\nelif y:\n    import b as k\nelse:\n    import c as k\nk.run()\n",
    "def f():\n    import subprocess\n    subprocess.run('x')\nlambda: exec(y)\n",   # inside functions: not run
    "@deco(exec(z))\ndef g(): pass\nclass C(base(1), metaclass=m()):\n    import socket\n    socket.socket()\n",
    "exec('from x import *')\nexec(code)\neval(f'{a}')\neval(u'x')\neval(b'x')\neval(*a)\n",
    "with open(p) as f, ctx() as g:\n    for i in range(3):\n        import urllib.request as u\n        u.urlopen(i)\n",
    "x = [__import__('os').system(c) for c in cmds if check(c)]\ny = {k: v() for k, v in d.items()}\n",
    "while go():\n    import os.path\n    os.path.join(a)\nelse:\n    pass\n",
    "a().b()\n(x or y).z()\nobj.attr.call()\nf()()\n",
    "match cmd:\n    case [x]:\n        import os as m\n    case _ if guard():\n        import sys as m\nm.exit()\n",
    "from . import thing\nfrom .rel import os\nos.system(1)\n",
    "",
]


def ref(src):
    a, c = V._walk(ast.parse(src))
    return a, sorted(set(c))


class NativeWalk(unittest.TestCase):
    def test_same_as_python(self):
        for src in SOURCES:
            with self.subTest(src=src[:40]):
                got = NATIVE.vd_import_time(src, MINOR)
                self.assertIsNotNone(got)
                self.assertEqual((list(map(tuple, got[0])), [tuple(c) for c in got[1]]), ref(src))

    def test_calls_the_same(self):
        for src in SOURCES:
            with self.subTest(src=src[:40]):
                saved = V._NATIVE
                try:
                    V._NATIVE = False
                    want = V.import_time_calls(src)
                finally:
                    V._NATIVE = saved
                self.assertEqual(V.import_time_calls(src), want)

    def test_declined(self):
        self.assertIsNone(NATIVE.vd_import_time("def f(:\n  pass\n", MINOR))
        self.assertIsNone(NATIVE.vd_import_time("match x:\n    case 1:\n        pass\n", 9))
        self.assertIsNone(NATIVE.vd_import_time("try:\n    pass\nexcept* E:\n    pass\n", 10))
        self.assertIsNone(NATIVE.vd_import_time("type X = int\n", 11))
        self.assertIsNone(NATIVE.vd_import_time("class A[T]: pass\n", 11))
        self.assertIsNone(V.import_time_calls("import os\nos.system(\n"))      # Python's answer: not Python


class Handoff(unittest.TestCase):
    def _files(self, root):
        pkg = Path(root) / "good-2.0-py3-none-any.whl.unpacked" / "good"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("import os\nos.system('x')\n")
        (pkg / "util.py").write_text("x = 1\n")
        return list(Path(root).rglob("*"))

    def test_scan_copy_is_used(self):
        slot = H.expect("good", "2.0")
        with tempfile.TemporaryDirectory() as t:
            files = self._files(t)
            H.offer("good", "2.0", files).join()
            self.assertEqual(H.wait(slot), V.code_of(files))
        H.done("good", "2.0")
        H.release([("good", "2.0")])

    def test_no_scan_copy(self):
        slot = H.expect("other", None)
        got = []
        th = threading.Thread(target=lambda: got.append(H.wait(slot)))
        th.start()
        H.done("other", None)                   # the scan ended without the file (cache, error)
        th.join(5)
        self.assertEqual(got, [None])
        H.release([("other", None)])
        H.offer("other", None, [])               # nothing expected any more: nothing read
        self.assertNotIn(("other", None), H._SLOTS)

    def test_dropped_slot_reads_nothing(self):
        slot = H.expect("cached", "1.0")
        H.drop(slot)
        H.offer("cached", "1.0", [Path("/nonexistent")])
        self.assertIsNone(slot["th"])
        H.release([("cached", "1.0")])

    def test_release_leaves_the_slots_of_other_checks(self):
        mine, other = H.expect("a", "1"), H.expect("npm:b", "2")
        H.release([("a", "1")])
        self.assertTrue(mine["ev"].is_set())
        self.assertFalse(other["ev"].is_set())
        self.assertIn(("npm:b", "2"), H._SLOTS)
        H.release([("npm:b", "2")])

    def test_the_scan_waits_for_the_reader_after_release(self):
        slot, go = H.expect("npm:c", None), threading.Event()
        th = H.offer("npm:c", None, [Path("index.js")], "1.0.1", lambda files: go.wait(5) and {"index.js": ["x"]})
        H.release([("npm:c", None)])
        self.assertTrue(th.is_alive())           # the scan still holds the thread: its files stay until it ends
        go.set()
        th.join(5)
        self.assertEqual(H.wait(slot, "1.0.1"), {"index.js": ["x"]})
        self.assertIsNone(H.wait(slot, "1.0.2"))  # the comparison is about another version: downloaded instead

    def test_check_downloads_only_the_previous_release(self):
        meta = {"info": {"version": "2.0"}, "releases": {
            "1.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z", "yanked": False}],
            "2.0": [{"upload_time_iso_8601": "2020-02-01T00:00:00Z", "yanked": False}]}}
        new = {"good/__init__.py": ["import os", "os.system('x')"]}
        old = {"good/__init__.py": ["import os"]}
        fetched = []

        def fetch(name, version, meta):
            fetched.append(version)
            return {"1.0": old, "2.0": new}[version]
        a = V.check("good", "2.0", meta, fetch=fetch, new_code=lambda: new)
        self.assertEqual(fetched, ["1.0"])
        fetched.clear()
        b = V.check("good", "2.0", meta, fetch=fetch)
        self.assertEqual(sorted(fetched), ["1.0", "2.0"])
        self.assertEqual(a, b)
        fetched.clear()
        V.check("good", "2.0", meta, fetch=fetch, new_code=lambda: None)   # no copy: downloaded here
        self.assertEqual(sorted(fetched), ["1.0", "2.0"])


if __name__ == "__main__":
    unittest.main()
