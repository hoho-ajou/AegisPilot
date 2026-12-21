"""Verdict cache (run: python3 tests/test_verdict_cache.py). Offline: registry, download and OSV are fakes."""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HOME = tempfile.mkdtemp(prefix="vc-home-")
os.environ["HOME"] = HOME                  # verdicts are kept per user (~/.aegis/cache), holds per project
UF = Path(HOME) / ".aegis/cache/verdicts.sqlite"


def db():
    import sqlite3
    return sqlite3.connect(str(UF), isolation_level=None)


def keys():
    return [k for (k,) in db().execute("SELECT k FROM entries WHERE k NOT LIKE '%|%'")]

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import _offline  # noqa: E402,F401
import scan_engine as se  # noqa: E402
import verdict_cache as VC  # noqa: E402
from sources import pypi  # noqa: E402

OLD = "2024-01-01T00:00:00Z"
WHEEL = {"filename": "good-2.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/w",
         "size": 10, "upload_time_iso_8601": OLD, "yanked": False, "digests": {"sha256": "a" * 64}}
SDIST = {"filename": "good-2.0.tar.gz", "packagetype": "sdist", "url": "https://files.pythonhosted.org/s",
         "size": 10, "upload_time_iso_8601": OLD, "yanked": False, "digests": {"sha256": "b" * 64}}
META = {"info": {"version": "2.0"}, "releases": {"2.0": [WHEEL, SDIST]}}

scans, osv = [], {}
saved = (pypi.metadata, se._scan_release, se.query_osv)


def fake_release(features, eco, version, fetch, release, ml, finish):
    scans.append((features.name, version))
    features.fetch_ok = True
    return se.Verdict("ALLOW", 0.0, [], features)


try:
    pypi.metadata = lambda n: META
    se._scan_release = fake_release
    se.query_osv = lambda name, version, *a: list(osv.get((name, version), []))
    os.environ.pop("AEGIS_CACHE", None)
    with tempfile.TemporaryDirectory() as d:
        # a lone scan (no command scope): never reads or writes the cache
        se.scan_package("good", "2.0")
        se.scan_package("good", "2.0")
        assert len(scans) == 2 and not UF.exists()

        # within commands: the second one reuses the ALLOW for the same file
        VC.begin(d); v1 = se.scan_package("good", "2.0"); VC.end()
        VC.begin(d); v2 = se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 3 and v2.verdict == "ALLOW" and v2.features.from_cache, scans
        (k,) = keys()
        assert k == "pypi:good==2.0#good-2.0-py3-none-any.whl:" + "a" * 64, k      # the wheel pip installs, by hash

        # a file added to the release that pip now prefers (another wheel name): a new key, scanned again
        META["releases"]["2.0"] = [dict(WHEEL, filename="good-2.0-py2.py3-none-any.whl", digests={"sha256": "c" * 64}),
                                   SDIST]
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 4
        META["releases"]["2.0"] = [WHEEL, SDIST]

        # OSV has a record now: never reused (scanned again)
        osv[("good", "2.0")] = [{"id": "GHSA-x"}]
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 5
        osv.clear()

        # other rules / models / guard: the cache starts empty
        db().execute("UPDATE meta SET v = 'other-guard' WHERE k = 'fp'")
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 6
        assert db().execute("SELECT v FROM meta WHERE k = 'fp'").fetchone()[0] == VC.fingerprint()

        # no fixed lifetime: an entry stored long ago is still reused, and reusing it marks it used now
        db().execute("UPDATE entries SET t = ?, used = ?", (time.time() - 10 * 86400, time.time() - 10 * 86400))
        VC.begin(d); v = se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 6 and v.features.from_cache
        assert time.time() - db().execute("SELECT min(used) FROM entries").fetchone()[0] < 60
        # an entry not used for UNUSED_DAYS is removed (pruned at most once a day) and scanned again
        db().execute("UPDATE entries SET used = ?", (time.time() - VC.UNUSED_SECONDS - 1,))
        db().execute("UPDATE meta SET v = '0' WHERE k = 'pruned'")
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == 7

        # a release under a day old is cached like any other; its age is the one of now, so the 24-hour rule still runs
        fresh = dict(WHEEL, upload_time_iso_8601=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        META["releases"]["3.0"] = [fresh]
        VC.begin(d); se.scan_package("good", "3.0"); VC.end()
        VC.begin(d); se.scan_package("good", "3.0"); VC.end()
        assert scans.count(("good", "3.0")) == 1, scans
        VC.begin(d); v = se.scan_package("good", "3.0"); VC.end()
        assert v.features.from_cache and v.features.release_age_hours < 1
        import post_rules
        assert post_rules.apply(v, "3.0", True, None, None)[1]["rule"] == "fresh_release"
        # a day later by the registry's date, the same entry: the rule and the older version it named are gone
        for k, v in list(db().execute("SELECT k, v FROM entries WHERE k LIKE '%==3.0#%'")):
            e = json.loads(v)
            e["features"]["safe_version"] = "2.0"
            db().execute("UPDATE entries SET v = ? WHERE k = ?", (json.dumps(e), k))
        fresh["upload_time_iso_8601"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 25 * 3600))
        VC.begin(d); v = se.scan_package("good", "3.0"); VC.end()
        assert v.features.from_cache and v.features.safe_version is None
        assert post_rules.apply(v, "3.0", True, None, None)[1] is None

        # every finished verdict is stored (a held package is held again at once); failed and stopped scans are not
        VC.begin(d)
        k2 = VC.key("pypi", "bad", "1.0", "x.whl:1")
        VC.put(k2, se.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [], se.ScanFeatures(name="bad", version="1.0", fetch_ok=True)))
        assert VC.get(k2).verdict == "NEEDS_HUMAN_REVIEW"
        k3 = VC.key("pypi", "flaky", "1.0", "x.whl:2")
        VC.put(k3, se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name="flaky", version="1.0", fetch_error="network")))
        stopped = se.ScanFeatures(name="stopped", version="1.0", fetch_ok=True)
        stopped.command_stopped = True
        VC.put(VC.key("pypi", "stopped", "1.0", "x.whl:3"), se.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [], stopped))
        assert VC.get(k3) is None and VC.get(VC.key("pypi", "stopped", "1.0", "x.whl:3")) is None

        VC.end()

        # a damaged file is replaced, never a crash; AEGIS_CACHE=0 turns it off
        for suffix in ("-wal", "-shm"):
            Path(str(UF) + suffix).unlink(missing_ok=True)
        UF.write_bytes(b"{broken" * 200)
        n = len(scans)
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == n + 1
        # damage inside a file that still opens: replaced too
        import sqlite3
        c = db(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
        raw = bytearray(UF.read_bytes())
        raw[4096:] = b"\xff" * (len(raw) - 4096)
        UF.write_bytes(raw)
        n = len(scans)
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == n + 1
        # in use by another check: left alone, no cache this time
        real = sqlite3.connect
        def locked(*a, **k):
            raise sqlite3.OperationalError("database is locked")
        sqlite3.connect = locked
        try:
            VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        finally:
            sqlite3.connect = real
        assert len(scans) == n + 2
        VC.begin(d); se.scan_package("good", "2.0"); VC.end()
        assert len(scans) == n + 2
        # the JSON file of older guards is removed
        old = UF.parent / "verdicts.json"
        old.write_text("{}")
        VC.begin(d); VC.end()
        assert not old.exists()
        os.environ["AEGIS_CACHE"] = "0"
        assert not VC.enabled()
        os.environ.pop("AEGIS_CACHE")
        assert VC.enabled()
        assert VC.key("pypi", "x", ">=1.0", "f") is None and VC.key("pypi", "x", "1.0", None) is None
finally:
    pypi.metadata, se._scan_release, se.query_osv = saved
print("verdict_cache: all cases passed")

# the decision: a held install sent again is held again, whatever held it: auto mode refuses, user mode asks, every time
import guard_core  # noqa: E402


def fake_scan(items, budget=None, workers=None):
    out = []
    for n, v in items:
        f = se.ScanFeatures(name=n, version=v, resolved_version=v, fetch_ok=True)
        verdict = {"held": "NEEDS_HUMAN_REVIEW", "code": "NEEDS_HUMAN_REVIEW", "evil": "BLOCK"}.get(n, "ALLOW")
        f.verdict_rules = {"held": ["known_vulnerability"], "code": ["download_exec@import"]}.get(n, [])
        if n == "new":
            f.release_age_hours = 2.0
        out.append(se.Verdict(verdict, 0.5, ["test hold"], f))
    return out


keep = guard_core.scan_packages
guard_core.scan_packages = fake_scan
import post_rules  # noqa: E402
post_rules.osv_reachable = lambda *a, **k: True
try:
    for mode, expect in (("auto", ["refuse", "refuse", "refuse"]), ("user", ["confirm", "confirm", "confirm"])):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".aegis").mkdir()
            Path(d, ".aegis", "policy.json").write_text(json.dumps({"mode": mode}))
            got = [guard_core.check_command("pip install held==1.0 good==2.0", d).action for _ in range(3)]
            assert got == expect, (mode, got)
    with tempfile.TemporaryDirectory() as d:
        Path(d, ".aegis").mkdir()
        Path(d, ".aegis", "policy.json").write_text(json.dumps({"mode": "auto"}))
        got = [guard_core.check_command("pip install evil==1.0", d).action for _ in range(2)]
        assert got == ["refuse", "refuse"], got
        for pkg in ("held", "code", "new"):                 # a known vulnerability, its code, under a day old
            for c in ("pip download", "pip install", "pip install", "pip install"):
                r = guard_core.check_command(f"{c} {pkg}==1.0", d)
                assert r.action == "refuse" and "the same install is refused again" in r.reason, (pkg, r)
                assert "within 30 minutes" not in r.reason and "ack id" not in r.reason, (pkg, r)
        os.environ["AEGIS_CACHE"] = "0"                           # the same with the verdict cache off
        try:
            for _ in range(2):
                r = guard_core.check_command("pip install held==1.0", d)
                assert r.action == "refuse" and "ack id" not in r.reason, r
        finally:
            os.environ.pop("AEGIS_CACHE")
finally:
    guard_core.scan_packages = keep
print("verdict_cache decisions: all cases passed")

# two hooks at the same time (parallel tool calls): both sets of entries survive
with tempfile.TemporaryDirectory() as d:
    VC.begin(d)                                                     # hook B starts
    VC.put(VC.key("pypi", "y", "1.0", "y.whl:1"), se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name="y", version="1.0", fetch_ok=True)))
    db().execute("INSERT OR REPLACE INTO entries (k, v, t, used) VALUES (?, ?, ?, ?)",     # hook A writes meanwhile
                 ("pypi:x==1.0#x.whl:1", "{}", time.time(), time.time()))
    VC.end()                                                        # hook B ends later
    assert {"pypi:x==1.0#x.whl:1", "pypi:y==1.0#y.whl:1"} <= set(keys()), keys()

# auto mode, a hold with no name and version (an index the guard cannot scan): stays refused
keep = guard_core.scan_packages
guard_core.scan_packages = fake_scan
try:
    with tempfile.TemporaryDirectory() as d:
        Path(d, ".aegis").mkdir()
        Path(d, ".aegis", "policy.json").write_text(json.dumps({"mode": "auto"}))
        c = "pip install --index-url https://evil.example/simple good==2.0"
        first = guard_core.check_command(c, d)
        assert first.action == "refuse" and "refused again" in first.reason, first
        assert guard_core.check_command(c, d).action == "refuse"
        other = "pip install --index-url https://other.example/simple good==2.0"
        assert guard_core.check_command(other, d).action == "refuse"
finally:
    guard_core.scan_packages = keep

# npm publish times read once are kept for the next command
with tempfile.TemporaryDirectory() as d:
    VC.begin(d)
    assert VC.published("left-pad", "1.3.0") is None
    VC.note_published("left-pad", "1.3.0", "2018-04-01T00:00:00+00:00")
    VC.end()
    VC.begin(d)
    assert VC.published("left-pad", "1.3.0") == "2018-04-01T00:00:00+00:00"
    VC.end()
print("verdict_cache merge and holds: all cases passed")

# per user: a verdict found in one project is reused in another
scans.clear()
db().execute("DELETE FROM entries")        # earlier cases left good==2.0 in the user cache
saved2 = (pypi.metadata, se._scan_release, se.query_osv)
try:
    pypi.metadata = lambda n: META
    se._scan_release = fake_release
    se.query_osv = lambda name, version, *a: []
    with tempfile.TemporaryDirectory() as p1, tempfile.TemporaryDirectory() as p2:
        VC.begin(p1); se.scan_package("good", "2.0"); VC.end()
        VC.begin(p2); v = se.scan_package("good", "2.0")
        assert v.features.from_cache and scans == [("good", "2.0")], scans      # scanned once, in p1
        VC.end()
finally:
    pypi.metadata, se._scan_release, se.query_osv = saved2
print("verdict_cache per user: all cases passed")

# a dependency tree's OSV batch answer stands in for the per-package question on a cached verdict
scans.clear()
saved3 = (pypi.metadata, se._scan_release, se.query_osv)
asked = []
try:
    pypi.metadata = lambda n: META
    se._scan_release = fake_release
    se.query_osv = lambda name, version, *a: asked.append((name, version)) or []
    with tempfile.TemporaryDirectory() as p1:
        db().execute("DELETE FROM entries")
        VC.begin(p1); se.scan_package("good", "2.0"); VC.end()
        assert scans == [("good", "2.0")]
        se.command_begin()
        try:
            se.note_osv_batch("pypi", [("Good", "2.0")], [{}])          # the batch found nothing: no question of its own
            asked.clear()
            VC.begin(p1); v = se.scan_package("good", "2.0"); VC.end()
            assert v.features.from_cache and asked == [] and scans == [("good", "2.0")], (asked, scans)
            se.note_osv_batch("pypi", [("good", "2.0")], [{"vulns": [{"id": "MAL-2026-1"}]}])   # OSV knows more now
            VC.begin(p1); v = se.scan_package("good", "2.0"); VC.end()
            assert not v.features.from_cache and len(scans) == 2, scans
        finally:
            se.command_end()
        assert se.osv_batch_ids("good", "2.0") is None                   # kept for one command only
finally:
    pypi.metadata, se._scan_release, se.query_osv = saved3
print("verdict_cache with the OSV batch: all cases passed")
