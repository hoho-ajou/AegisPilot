"""could_match skips a pattern only when it cannot match: then p.search is None (run: python3 tests/test_rule_gates.py)."""
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import rule_engine as R  # noqa: E402

# the non-ASCII characters re.IGNORECASE matches to ASCII ones are exactly _ASCII_FOLDS, on this Python
ascii_ci = re.compile(r"[\x00-\x7f]", re.I)
folds = {c for c in range(128, sys.maxunicode + 1) if ascii_ci.fullmatch(chr(c))}
assert folds == {c for c in range(128, sys.maxunicode + 1) if R._ASCII_FOLDS.fullmatch(chr(c))}, sorted(map(hex, folds))

# alternatives and case
p = re.compile(r"Login Data|metamask|discord[/\\]+(Local Storage|leveldb)", re.I)
assert R.branch_literals(p) == (("login data",), ("metamask",), ("discord",))
assert not R.could_match(p, "x = 1\nprint('hello')\n")
assert R.could_match(p, "path = 'MetaMask'") and p.search("path = 'MetaMask'")
assert R.could_match(p, "café — METAMASK")                                # non-ASCII text, no fold
assert R.could_match(p, "Keychain metamaſk")                            # Kelvin sign, long s: no skip
assert p.search("metamaſk")
q = re.compile(r"\.ssh[/\\]|id_rsa|/etc/(passwd|shadow)\b")
assert R.branch_literals(q) == ((".ssh",), ("id_rsa",), ("/etc/",))
assert not R.could_match(q, "import os\n") and R.could_match(q, "open('/etc/passwd')")
assert R.branch_literals(re.compile(r"[A-Za-z0-9+/=]{80,}")) is None             # nothing certain: never skipped
assert R.branch_literals(re.compile(r"abc|\w+")) is None

# every signal pattern, on texts made of its own pieces in random case with lookalike letters
rs = R.current()
pats = [p for ps in rs.signals.values() for p in ps]
pieces = set()
for p in pats:
    pieces.update(x for alt in (R.branch_literals(p) or ()) for x in alt)
    pieces.update(x for x in re.split(r"[\\|()\[\]?*+{}^$]", p.pattern) if 1 < len(x) < 25)
pieces = sorted(pieces) + [" ", "\n", "/", "\\", "'", '"', "(", ")", "=", "|", "&&", ";", "ſ", "K", "İ",
                           "é", "x", "1"]
rng = random.Random(11)
skipped = 0
for _ in range(1500):
    text = "".join((lambda x: x.upper() if rng.random() < .2 else x.title() if rng.random() < .1 else x)(rng.choice(pieces))
                   for _ in range(rng.choice([2, 6, 20])))
    for p in pats:
        if not R.could_match(p, text):
            skipped += 1
            assert p.search(text) is None, (p.pattern, text)
assert skipped > 1000
print("ok  could_match skips only patterns that cannot match")
