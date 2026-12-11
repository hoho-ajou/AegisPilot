"""The compiled module's download (native_load.py, guard/native.json): refused when its SHA-256 differs, a system with no
build, the downloaded file reused, a module built here first, and the hook's answer when it is missing (run: python3
tests/test_native_load.py). Offline: the "release" is this checkout's own build, served by a fake download."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guard"
sys.path.insert(0, str(GUARD))
sys.path.insert(0, str(ROOT / "scripts"))
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())

import native_load  # noqa: E402

BUILT = native_load.local_build()
assert BUILT is not None, "build the module first: python3 scripts/build_native.py"
RAW = BUILT.read_bytes()
SHA = hashlib.sha256(RAW).hexdigest()

# the shipped list: one https release, every listed build named by version and system
real = native_load.spec()
assert real["release_url"].startswith("https://github.com/") and real["release_url"].endswith(f"/native-{real['version']}/")
for key, e in real["files"].items():
    assert e["file"].startswith(f"aegis_native-{real['version']}-{key}."), (key, e)
    assert e["sha256"] is None or len(e["sha256"]) == 64
assert native_load.system().count("-") >= 1

# Each case runs in its own Python: a module, once loaded, stays loaded. The driver points native_load at a test list
# and folder, hides this checkout's build unless asked, and counts downloads (served from DIR/release).
DRIVER = r"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, os.environ["T_GUARD"])
import native_load, ml_install
d = Path(os.environ["T_DIR"])
native_load.SPEC_FILE = d / "native.json"
if os.environ.get("T_SYSTEM"):
    native_load.system = lambda: os.environ["T_SYSTEM"]
if not os.environ.get("T_LOCAL"):
    native_load.local_build = lambda: None
calls = []
def fetch(url, dest, timeout=120):
    calls.append(url)
    src = d / "release" / url.rsplit("/", 1)[1]
    if not src.exists():
        raise OSError("offline")
    dest.write_bytes(src.read_bytes())
ml_install._fetch = fetch
out = {}
try:
    mod = native_load.load()
    out["loaded"] = str(native_load.path())
    out["works"] = hasattr(mod, "js_parse") and hasattr(mod, "Rx")
except native_load.NativeMissing as e:
    out["missing"] = str(e)
out["calls"] = calls
print(json.dumps(out))
"""


def case(d: Path, system: str | None = None, local: bool = False, **files) -> dict:
    env = {**os.environ, "T_GUARD": str(GUARD), "T_DIR": str(d), "AEGIS_NATIVE_DIR": str(d / "native"),
           "HOME": str(d / "home")}
    env.pop("T_SYSTEM", None)
    if system:
        env["T_SYSTEM"] = system
    if local:
        env["T_LOCAL"] = "1"
    r = subprocess.run([sys.executable, "-I", "-c", DRIVER], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def write_list(d: Path, sha: str | None = SHA, size: int | None = len(RAW), key: str | None = None) -> str:
    key = key or native_load.system()
    name = f"aegis_native-9.9.9-{key}{''.join(BUILT.suffixes)}"
    (d / "native.json").write_text(json.dumps({
        "version": "9.9.9", "release_url": "https://example.invalid/releases/download/native-9.9.9/",
        "files": {key: {"file": name, "size": size, "sha256": sha},
                  "plan9-mips": {"file": "aegis_native-9.9.9-plan9-mips.so", "size": None, "sha256": None}}}))
    return name


with tempfile.TemporaryDirectory() as t:
    t = Path(t)

    # first use: downloaded from the listed release, checked, kept in AEGIS_NATIVE_DIR/models and loaded from there
    d = t / "ok"
    (d / "release").mkdir(parents=True)
    name = write_list(d)
    (d / "release" / name).write_bytes(RAW)
    r = case(d)
    assert r.get("works") and r["loaded"] == str(d / "native" / "models" / name), r
    assert r["calls"] == [f"https://example.invalid/releases/download/native-9.9.9/{name}"], r
    # the next run reuses the file: no download (the release is gone now)
    (d / "release" / name).unlink()
    r = case(d)
    assert r.get("works") and r["calls"] == [], r
    # the kept file changed after download (anything running as this user can write there): not loaded as it is,
    # downloaded again (here: offline, so missing, with the reason)
    kept = d / "native" / "models" / name
    kept.write_bytes(RAW[:-1] + bytes([RAW[-1] ^ 1]))
    r = case(d)
    assert "missing" in r and len(r["calls"]) == 1 and "offline" in r["missing"], r

    # SHA-256 differs from the list: refused, nothing kept, the failure remembered (no download on every check)
    d = t / "bad"
    (d / "release").mkdir(parents=True)
    name = write_list(d, sha="0" * 64)
    (d / "release" / name).write_bytes(RAW)
    r = case(d)
    assert "missing" in r and "(its SHA-256 differs from native.json)" in r["missing"] and len(r["calls"]) == 1, r
    assert not (d / "native" / "models" / name).exists()
    assert "build_native" not in r["missing"] and "native-install" in r["missing"], r
    r = case(d)
    assert "missing" in r and r["calls"] == [] and "tried again later" in r["missing"], r
    # retried once the pause is over
    state = d / "native" / ".auto_failed_native"
    st = json.loads(state.read_text())
    st["at"] -= 601
    state.write_text(json.dumps(st))
    r = case(d)
    assert "missing" in r and len(r["calls"]) == 1, r

    # a system with no build listed (or listed without a hash yet): no download, says which systems have one
    d = t / "none"
    d.mkdir()
    write_list(d)
    r = case(d, system="plan9-mips")
    assert "missing" in r and r["calls"] == [] and "no build for this system (plan9-mips)" in r["missing"], r
    assert native_load.system() in r["missing"]
    r = case(d, system="haiku-x86_64")
    assert "missing" in r and r["calls"] == [] and "haiku-x86_64" in r["missing"], r

    # a module built in this checkout is used first (development): no download even with an empty list
    d = t / "local"
    d.mkdir()
    write_list(d, sha=None, size=None)
    r = case(d, local=True)
    assert r.get("works") and r["loaded"] == str(BUILT) and r["calls"] == [], r

# the hook, when the module is missing: asks before the install, names native-install, never scripts/build_native.py
import guard_core  # noqa: E402

import builtins  # noqa: E402

real_import = builtins.__import__


def failing_import(name, *a, **k):
    if name == "scan_engine":
        raise native_load.NativeMissing("the guard's compiled part (aegis_native) for linux-x86_64 could not be "
                                        "downloaded (no network), so installs cannot be checked. Run guard_cli.py "
                                        "native-install, or it is tried again in 10 minutes. [URLError: offline]",
                                        short="download failed: no network")
    return real_import(name, *a, **k)


with tempfile.TemporaryDirectory() as proj:
    saved = sys.modules.pop("scan_engine", None)
    builtins.__import__ = failing_import
    try:
        dec = guard_core.check_command("pip install requests", proj)
    finally:
        builtins.__import__ = real_import
        if saved is not None:
            sys.modules["scan_engine"] = saved
    text = json.dumps(dec.__dict__, default=str)
    assert dec.action == guard_core.CONFIRM, dec
    assert "build_native" not in text, text
    assert len(dec.reason) <= 200 and "(download failed: no network)" in dec.reason and "native-install" in dec.reason, dec
    last = json.loads((Path(proj) / ".aegis" / "last_review.json").read_text())
    assert last["kind"] == "native_missing" and any("native-install" in c for c in last["commands"]), last
    assert "could not be downloaded" in last["error"] and "build_native" not in json.dumps(last), last

# the agent running native-install is a change to the guard's install: asked about first
import guard_paths  # noqa: E402

assert guard_paths.command_changes_guard_install("python3 guard/guard_cli.py native-install --yes")

# a release ships the list, never a build; and is refused while the list misses a system or names another version
import build_dist  # noqa: E402

assert build_dist.shipped(Path("native.json")) and not build_dist.shipped(Path("aegis_native.abi3.so"))
assert not build_dist.shipped(Path("aegis_native.pyd"))
probs = build_dist.native_problems(real["version"])
missing = [k for k in build_dist.NATIVE_SYSTEMS if not real["files"].get(k, {}).get("sha256")]
assert bool(missing) == any("no checked build" in p for p in probs), probs
assert any("is not for 0.0.1" in p for p in build_dist.native_problems("0.0.1"))

print("native load: OK")
