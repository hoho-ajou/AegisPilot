"""The fast paths of the ML code features give the same numbers as the plain regex searches
(run: python3 tests/test_ml_fast_counts.py)."""
import io
import random
import sys
import tokenize
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard" / "ml"))
import code_features as CF  # noqa: E402

# pieces that put a match across line ends (\s*), next to word characters, after "def " or ".", and non-ASCII spaces
PIECES = ["exec", "eval", "compile", "(", " (", "\n(", "\n\n  (", "def ", "def exec(", ".exec(", "x.eval (", "_exec(",
          "subprocess", "os.system", "os.popen", "Popen", "Popen\n\t(", "pty.spawn", "xsubprocess", "subprocess_",
          "urllib", "urllib3", "requests", "requests.get", "requests.Session", ".requests.get", "import", "from",
          " import requests", "from\n\n requests", "\nimport\n requests", "\n   \n  from  requests", "importrequests",
          "socket.", "http.client", "urlopen", "httpx", "aiohttp", "b64decode", "zlib.decompress", "system",
          "builtins", "execompile", "\n", "\n", "\n", " ", "\t", "\u2028", "\x0c", "\u00a0", "\u3000", "é", "_", ".",
          "x", "abc", "=", "#", "'", '"', "exec(b64decode(", "eval (\n x.fromhex(", "eval\n(fromhex", "\r\n", "\r"]
rng = random.Random(7)

saved = CF.WINDOW_MIN
CF.WINDOW_MIN = 0                      # windows on every text, also the short ones
try:
    for _ in range(600):
        text = "".join(rng.choice(PIECES) for _ in range(rng.choice([20, 300, 3000])))
        for k in ("exec", "process", "network", "chain"):
            p = CF._CHAIN_RE if k == "chain" else CF.PAT[k]
            assert CF._count(k, text) == len(p.findall(text)), (k, text[:200])
        if text.isascii():
            assert CF._auto_needed(text) == bool(CF._AUTO_NEEDS.search(text)), text[:200]
finally:
    CF.WINDOW_MIN = saved

# a large file with the hits far apart
big = ("x = 1\n" * 5000 + "import requests\nrequests.get(u)\n" + "y = 2\n" * 5000 + "exec\n(b64decode(s))\n") * 3
for k in ("exec", "process", "network", "chain"):
    p = CF._CHAIN_RE if k == "chain" else CF.PAT[k]
    assert CF._count(k, big) == len(p.findall(big)), k
assert CF._count("network", big) == 6 and CF._count("exec", big) == 3

# the C tokenizer tuples, when used, are the tokens generate_tokens gives
src = 'class A:\n    """doc"""\n    def f(self):  # c\n        return f"{self!r:>{3}}" "x"\n\'\'\'s\'\'\'\n'
if CF._TOKENS is not None:
    assert [tuple(t) for t in CF._tokens(src)] == [tuple(t) for t in tokenize.generate_tokens(io.StringIO(src).readline)]
out = CF.strip_comments_docstrings(src)
assert "doc" not in out and "# c" not in out and "'''s'''" not in out and 'f"{self' in out
assert out.count("\n") == src.count("\n")
print("ok  fast counts equal the plain searches")
