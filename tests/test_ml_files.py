"""The ML model's per-file code numbers from the compiled module (aegis_native.ml_file_features, used by ml_files and
ml/code_features) must be ml/code_features._file_features' numbers - run: python3 tests/test_ml_files.py"""
import io
import sys
import tarfile
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(GUARD))
sys.path.insert(0, str(GUARD / "ml"))
import aegis_native  # noqa: E402
import code_features as C  # noqa: E402
import ml_files  # noqa: E402

SOURCES = [
    "import os\nos.system('id')\n",
    'def f():\n    """only a docstring"""\n\nexec(compile("x", "f", "exec"))\n',          # the stripped code no longer parses
    'class A:\n    """doc"""\n    x = 1\n\nif __name__ == "__main__":\n    import subprocess\n    subprocess.run(["ls"])\n',
    "import base64\nexec(base64.b64decode('aGk='))\nrequests.get('http://x')\nurllib.request.urlopen(u)\n",
    "from setuptools import setup\nimport urllib.request\nurllib.request.urlopen('http://x')\nsetup(cmdclass={'install': X})\n",
    'x = f"""{a}"""\nf"doc"\n"plain"  # comment\nlambda: eval(s)\n',
    "# héllo\ns = 'Login Data'\np = '~/.ssh/id_rsa'\nhook = 'https://discord.com/api/webhooks/1'\n",
    "k = '" + "A" * 300 + "'\nimport socket\nsocket.socket()\n",
    "def g():\npass\nos.popen('x')\n  subprocess.Popen(y)\n",                            # syntax error: lines
    "import requests\nfrom requests import get\nself.requests.get(1)\n",
    "if x:\r\n    eval(y)\r\n# c\r\n",
    "",
    "\n\n\n",
]


class NativeNumbers(unittest.TestCase):
    def test_keys_agree(self):
        self.assertEqual(ml_files.FILE_KEYS, C.FILE_KEYS)
        self.assertEqual(ml_files.file_key(b"x", True), C.file_key(b"x", True))

    def test_same_numbers_as_python(self):
        for src in SOURCES:
            raw = src.encode()
            for setup in (False, True):
                with self.subTest(src=src[:40], setup=setup):
                    want = C._file_features(("p/setup.py" if setup else "p/m.py", raw.decode("utf-8", "ignore")))
                    got = aegis_native.ml_file_features(raw, setup, C.FSTRING_TOKEN)
                    self.assertIsNotNone(got)
                    self.assertEqual(dict(got), want)

    def test_declined_inputs(self):
        for raw in (b"\xef\xbb\xbfx = 1\n", b"a\x0cb\n", b"a\rb\n", b"x = 1\x00\n", b"def g(:\n    pass\n"):
            self.assertIsNone(aegis_native.ml_file_features(raw, False, C.FSTRING_TOKEN))


class HandedOver(unittest.TestCase):
    def _sdist(self):
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode="w:gz") as t:
            for i, src in enumerate(SOURCES):
                data = src.encode()
                info = tarfile.TarInfo(f"pkg-1.0/{'setup' if i == 4 else f'm{i}'}.py")
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return bio.getvalue()

    def test_known_numbers_give_the_same_features(self):
        data = self._sdist()
        col = ml_files.Collector()
        for i, src in enumerate(SOURCES[:7]):                # the guard read some of the files
            col.add(src.encode(), "setup.py" if i == 4 else f"pkg/m{i}.py")
        known = col.result()
        self.assertTrue(known)
        self.assertEqual(C.code_features(data, known=known), C.code_features(data))

    def test_python_reference_unchanged(self):
        # without the compiled module the per-file numbers are Python's, the totals the same
        data = self._sdist()
        saved = C._NATIVE
        try:
            C._NATIVE = False
            ref = C.code_features(data)
        finally:
            C._NATIVE = saved
        self.assertEqual(C.code_features(data), ref)


if __name__ == "__main__":
    unittest.main()
