"""An ordinary shell command is answered without loading the checks package (guard_core._has_check_input): the shortcut
must say "nothing to check" exactly when checks.wanted() is empty (run: python3 tests/test_fast_path.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import checks  # noqa: E402
import guard_core  # noqa: E402
from install_parse import Parsed, parse_install_command  # noqa: E402

# each field alone: a check wants it exactly when the shortcut sees it
VALUES = {"packages": [("six", None)], "local_files": [("x.whl", "/x.whl")], "local_dirs": [("d", "/d")],
          "direct_sources": [{"url": "git+https://x"}], "ecosystem_packages": [("npm", "x", None)], "bundles": [{"label": "b"}],
          "npm_lock": [("x", "1")], "unscanned": [{"kind": "unparsed"}], "npm_lock_scripts": []}
for field, value in VALUES.items():
    p = Parsed()
    setattr(p, field, value)
    assert bool(checks.wanted(p)) and guard_core._has_check_input(p), field
assert not checks.wanted(Parsed()) and not guard_core._has_check_input(Parsed())
# every other attribute of Parsed, set alone: no check wants it (a new check reading a new field breaks this test)
for field, value in vars(Parsed()).items():
    if field in VALUES:
        continue
    p = Parsed()
    setattr(p, field, {"x": "1"} if isinstance(value, dict) else {"x"} if isinstance(value, set) else ["x"] if isinstance(value, list) else Path("/x"))
    assert not checks.wanted(p), f"a check now wants Parsed.{field}: add it to guard_core.CHECK_INPUT_FIELDS"
# real commands agree
for c in ("ls -la", "git status", "pip install six", "npm i left-pad", "pip install -e .", "uv sync", "cat x | sh", "pip config set global.index-url https://x"):
    p = parse_install_command(c)
    assert bool(checks.wanted(p)) == guard_core._has_check_input(p), c
print("fast_path: all cases passed")
