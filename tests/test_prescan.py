"""Checking a project's dependencies when a dependency file is written (prescan.py), before the install comes
(run: python3 tests/test_prescan.py). Offline: PyPI and OSV are fakes; the scan pipeline is the real one."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HOME = tempfile.mkdtemp(prefix="prescan-home-")
os.environ["HOME"] = HOME
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "guard"))
import guard_core  # noqa: E402
import post_rules  # noqa: E402
import prescan  # noqa: E402
import scan_engine as se  # noqa: E402
from sources import pypi  # noqa: E402

# which written file implies which install
assert prescan.command_for("/p/requirements.txt") == ("/p", "pip install -r requirements.txt")
assert prescan.command_for("/p/requirements-dev.in") == ("/p", "pip install -r requirements-dev.in")
assert prescan.command_for("/p/pyproject.toml") == ("/p", "pip install .")
assert prescan.command_for("/p/web/package.json") == ("/p/web", "npm install")
assert prescan.command_for("/p/README.md") is None and prescan.command_for("/p/notes.txt") is None

OLD = "2024-01-01T00:00:00Z"
WHEEL = {"filename": "good-2.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/w",
         "size": 10, "upload_time_iso_8601": OLD, "yanked": False, "digests": {"sha256": "a" * 64}}
META = {"info": {"name": "good", "version": "2.0"}, "releases": {"2.0": [WHEEL]}}
scans = []
saved = (pypi.metadata, se._scan_release, se.query_osv, post_rules.osv_reachable)


def fake_release(features, eco, version, fetch, release, ml, finish):
    scans.append((features.name, version))
    time.sleep(0.5)                                     # a scan takes a while
    features.fetch_ok = True
    return se.Verdict("ALLOW", 0.0, [], features)


try:
    pypi.metadata = lambda n: META
    se._scan_release = fake_release
    se.query_osv = lambda *a, **k: []
    post_rules.osv_reachable = lambda *a, **k: True
    with tempfile.TemporaryDirectory() as proj:
        req = Path(proj) / "requirements.txt"
        req.write_text("good==2.0\n")
        # the edit's check fills the cache; the install that follows scans nothing again
        assert prescan.run(proj, str(req)) == 0
        assert scans == [("good", "2.0")], scans
        r = guard_core.check_command("pip install -r requirements.txt", proj)
        assert r.action == "allow" and scans == [("good", "2.0")], (r.action, scans)
        # no decision was recorded by the prescan itself (only the install wrote one)
        assert (Path(proj) / ".aegis" / "last_review.json").exists()

        # each finished scan reaches the file at once (an install may stop the background check before it ends)
        import verdict_cache as VC0
        scans.clear()
        (Path(HOME) / ".aegis" / "cache" / "verdicts.json").unlink()
        VC0.begin(proj)
        VC0.WRITE_THROUGH = True
        try:
            se.scan_package("good", "2.0")
            doc = json.loads((Path(HOME) / ".aegis" / "cache" / "verdicts.json").read_text())
            assert any(k.startswith("pypi:good==2.0#") for k in doc["entries"]), doc
        finally:
            VC0.WRITE_THROUGH = False
            VC0.end()

        # off: AEGIS_PRESCAN=0 (or the verdict cache off) does nothing
        scans.clear()
        os.environ["AEGIS_PRESCAN"] = "0"
        (Path(HOME) / ".aegis" / "cache" / "verdicts.json").unlink()
        prescan.run(proj, str(req))
        assert scans == []
        os.environ.pop("AEGIS_PRESCAN")
finally:
    pypi.metadata, se._scan_release, se.query_osv, post_rules.osv_reachable = saved

# the version comparison (look-back) of the same release file is reused within 6 hours, when both releases were read
import version_diff  # noqa: E402
import verdict_cache as VC  # noqa: E402
from checks import pypi as cp  # noqa: E402
calls = []
saved_vd, saved_meta = version_diff.check, pypi.metadata


def fake_check(name, version, meta=None, features_out=None, **k):
    calls.append((name, version))
    if features_out is not None:
        features_out["files_changed"] = 1
    return {"previous": "1.9", "signals": [], "since": None, "safe_version": None}


try:
    version_diff.check = fake_check
    pypi.metadata = lambda n: META
    with tempfile.TemporaryDirectory() as proj:
        for _ in range(2):
            VC.begin(proj)
            vd, _late, vf, ths = cp._look_back([("good", "2.0")])
            for th in ths:
                th.join(10)
            VC.end()
            assert vd[("good", "2.0")]["previous"] == "1.9" and vf[("good", "2.0")] == {"files_changed": 1}, (vd, vf)
        assert calls == [("good", "2.0")], calls                  # compared once, reused the second time
finally:
    version_diff.check, pypi.metadata = saved_vd, saved_meta

# an install stops a background check of the same project still running (and only such a process)
with tempfile.TemporaryDirectory() as proj:
    lock = prescan._lock_path(proj)
    lock.parent.mkdir(parents=True, exist_ok=True)
    holder = subprocess.Popen([sys.executable, "-c", (
        "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); fcntl.flock(fd, fcntl.LOCK_EX); "
        "os.pwrite(fd, str(os.getpid()).encode(), 0); print('ready', flush=True); time.sleep(60)"), str(lock), "prescan"],
        stdout=subprocess.PIPE, text=True)
    assert holder.stdout.readline().strip() == "ready"
    t = time.monotonic()
    assert prescan.stop_running(proj) is True
    holder.wait(5)
    assert holder.returncode is not None and time.monotonic() - t < 5
    assert prescan.stop_running(proj) is False                    # nothing running any more

# the hook returns at once, writes nothing, and ignores files that are not dependency files
ev = {"session_id": "t", "transcript_path": "/dev/null", "cwd": HOME, "hook_event_name": "PostToolUse", "tool_name": "Write",
      "tool_input": {"file_path": str(Path(HOME) / "notes.md"), "content": "x"}, "tool_response": {}}
t = time.monotonic()
p = subprocess.run([sys.executable, "-I", str(ROOT / "guard" / "hooks" / "posttooluse_prescan.py")], input=json.dumps(ev),
                   capture_output=True, text=True, timeout=30)
assert p.returncode == 0 and p.stdout == "" and time.monotonic() - t < 10, (p.returncode, p.stdout, p.stderr)
print("ok")
