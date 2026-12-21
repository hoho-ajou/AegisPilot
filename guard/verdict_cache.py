"""
AegisPilot - cache of scan verdicts for the exact file an install would get (on by default; AEGIS_CACHE=0 turns it off).

Why: a command is one decision. When one package of `pip install -r requirements.txt` is held, the agent changes that
line and runs the install again - and every package was scanned again (20 packages: about 20 s, twice that with ML).
The same holds for dependencies: an npm install with fresh dependencies scans each of them (measured 2026-12-15:
@nuxt/nitro-server 4.7.1, 71 packages, 86 CPU-seconds the first time, 10 the second).

What is reused, and only inside one command's decision (guard_core.check_parsed opens the scope; a lone scan such as
guard_cli scan or the benchmark never reads or writes it):
  - a finished scan verdict: an ALLOW is not scanned again, a held package (REVIEW, BLOCK) that comes back is held
    again at once - the same verdict a scan of the same file would give;
  - keyed by the file the installer would get: PyPI name, version, file name and its SHA-256 (a wheel and an sdist are
    separate entries, so a file added to an old release later - pyyaml 6.0.1 got musllinux wheels 184 days on - is a
    new entry), npm name, version and the registry's integrity hash (npm never lets a version be published twice);
  - a release under a day old like any other (its age is read again on every reuse); never a scan that did not finish.
On every reuse OSV is asked again (from the command's batch query of the dependency tree when there is one): when its
records of the version differ from those at the scan, the version is scanned again (a release reported as malicious
after the scan is the usual case, not a changed file). The rules that run after the scan (vulnerabilities, a fresh
release, the allow / deny lists) run again on every reuse. A new guard version, new rules or ML models, or ML switched
on or off empties the cache.

How long: an entry stays while it is used. The same file, the same guard, rules and models give the same verdict, and
OSV is asked again anyway, so there is no fixed lifetime (it was 6 hours with at most 4000 entries until 2026-12-15,
owner's decision). An entry not used for UNUSED_DAYS is removed, which keeps the file to what this user installs.

Verdicts, npm publish times and kept version comparisons are per user, in ~/.aegis/cache/verdicts.sqlite (JSON text
in SQLite, never pickle; a few kB per entry; one row read per lookup, so its size does not slow a command down): the
same file installed in another project is not scanned again. It is a protected path (writing it through the agent's
tools asks the person). An agent able to plant an entry by other means can already run code that installs around the
guard; the OSV check still runs on a planted one.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

UNUSED_DAYS = 30
UNUSED_SECONDS = UNUSED_DAYS * 86400
DB_NAME = "verdicts.sqlite"

_lock = threading.Lock()
_state: dict = {"dir": None, "fp": None, "conn": None, "pending": {}, "used": set()}


def _native_files(guard) -> list:
    """The compiled module's file: built in the guard folder, or the downloaded build (native_load)."""
    try:
        import native_load
        f = native_load.path() or native_load.local_build() or native_load.downloaded(check=False)
        return [f] if f else []
    except Exception:                                    # noqa: BLE001 - only a cache key
        return sorted(guard.glob("aegis_native*"))


def enabled() -> bool:
    import switches
    return switches.get("AEGIS_CACHE", "1") != "0"           # built guard: system config only


def fingerprint() -> str:
    """What a reused verdict depends on besides the file: the guard's code version, its rules, the ML models and
    whether ML runs. Any change empties the cache."""
    import hashlib
    parts = []
    try:
        import rule_engine
        parts.append(rule_engine.current().fingerprint)
    except Exception:
        parts.append("rules?")
    guard = Path(__file__).resolve().parent
    for rel in ("ml/models.json",):
        try:
            parts.append(hashlib.sha256((guard / rel).read_bytes()).hexdigest()[:16])
        except OSError:
            parts.append(rel + "?")
    parts.append(code_version(guard))
    try:
        import ml_bridge
        parts.append("ml-on" if ml_bridge.ml_enabled() else "ml-off")
    except Exception:
        parts.append("ml?")
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:20]


def code_version(guard: Path) -> str:
    """The guard's analysis code: every module that reads, unpacks or judges a package (a fix in any of them must not
    leave old verdicts in use), and the compiled module by size and time (it is rebuilt, not edited)."""
    import hashlib
    h = hashlib.sha256()
    for pattern in ("*.py", "behavior/*.py", "checks/*.py", "sources/*.py", "profile/*.py"):
        for f in sorted(guard.glob(pattern)):
            try:
                h.update(str(f.relative_to(guard)).encode() + b"\0" + f.read_bytes())
            except OSError:
                h.update(str(f.relative_to(guard)).encode() + b"?")
    for f in _native_files(guard):
        try:
            st = f.stat()
            h.update(f"{f.name}:{st.st_size}:{st.st_mtime_ns}".encode())
        except OSError:
            h.update(f.name.encode() + b"?")
    return h.hexdigest()[:16]


def user_base() -> Path:
    return Path.home() / ".aegis"


def _path(base=None) -> Path:
    return Path(base or user_base()) / "cache" / DB_NAME


def _connect(base: Path):
    """The user's cache database, created when missing; a damaged one is replaced (it is only a cache)."""
    import safe_write                                   # .aegis is agent-writable: never follow a planted link
    folder = safe_write.real_dir(base, Path("cache"))
    path = folder / DB_NAME
    for attempt in (0, 1):
        conn = None
        try:
            if path.is_symlink():
                raise OSError(f"{path} is a link")
            conn = sqlite3.connect(str(path), timeout=5, isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")   # a cache: a crash may lose the last writes, never corrupt
            conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS entries (k TEXT PRIMARY KEY, v TEXT NOT NULL, t REAL NOT NULL, "
                         "used REAL NOT NULL)")
            conn.execute("CREATE INDEX IF NOT EXISTS entries_used ON entries (used)")
            conn.execute("SELECT v FROM meta").fetchall()          # damage inside the file shows only when it is read
            conn.execute("SELECT v FROM entries LIMIT 1").fetchone()
            return conn
        except sqlite3.DatabaseError as e:
            if conn is not None:
                conn.close()                            # before the new file: a later close would damage that one
            if attempt or "locked" in str(e):           # in use by another check: not damaged, no cache this time
                raise
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.unlink(str(path) + suffix)
                except OSError:
                    pass
    raise OSError("cache database not opened")


def _open(fp: str):
    """Connect, empty it for another guard / rules / models, and drop what was not used for UNUSED_DAYS."""
    base = user_base()
    conn = _connect(base)
    row = conn.execute("SELECT v FROM meta WHERE k = 'fp'").fetchone()
    now = time.time()
    if not row or row[0] != fp:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM entries")
        conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('fp', ?)", (fp,))
        conn.execute("COMMIT")
    row = conn.execute("SELECT v FROM meta WHERE k = 'pruned'").fetchone()
    if not row or now - float(row[0]) > 86400:          # once a day is enough
        conn.execute("DELETE FROM entries WHERE used < ?", (now - UNUSED_SECONDS,))
        conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('pruned', ?)", (str(now),))
    try:
        old = base / "cache" / "verdicts.json"          # the file of guard 0.1.5 and older
        if old.is_file() and not old.is_symlink():
            old.unlink()
    except OSError:
        pass
    return conn


def begin(project_dir) -> None:
    """Open the cache of one command's decision (guard_core.check_parsed)."""
    with _lock:
        _close_locked()
        if not project_dir or not enabled():
            return
        try:
            fp = fingerprint()                          # once per command
            conn = _open(fp)
        except Exception:
            return                                      # no cache this time: every package is scanned
        _state.update(dir=str(project_dir), fp=fp, conn=conn, pending={}, used=set())


def _close_locked() -> None:
    conn = _state.get("conn")
    _state.update(dir=None, fp=None, conn=None, pending={}, used=set())
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def end() -> None:
    """Write what this command added, mark what it reused as used, and close."""
    with _lock:
        conn, pending, used = _state["conn"], dict(_state["pending"]), set(_state["used"])
        try:
            if conn is not None and (pending or used):
                now = time.time()
                conn.execute("BEGIN IMMEDIATE")
                conn.executemany("INSERT OR REPLACE INTO entries (k, v, t, used) VALUES (?, ?, ?, ?)",
                                 [(k, v, t, now) for k, (t, v) in pending.items()])
                conn.executemany("UPDATE entries SET used = ? WHERE k = ?", [(now, k) for k in used - set(pending)])
                conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        finally:
            _close_locked()


def _load(k: str):
    """(time stored, the stored value) for key k, or None. Caller holds _lock."""
    if k in _state["pending"]:
        t, v = _state["pending"][k]
    else:
        conn = _state["conn"]
        if conn is None:
            return None
        try:
            row = conn.execute("SELECT t, v FROM entries WHERE k = ?", (k,)).fetchone()
        except Exception:
            return None
        if not row:
            return None
        t, v = row
        _state["used"].add(k)
    try:
        return float(t), json.loads(v)
    except (TypeError, ValueError):
        return None


def _store(k: str, value) -> None:
    """Caller holds _lock."""
    if _state["conn"] is None:
        return
    _state["pending"][k] = (time.time(), json.dumps(value, ensure_ascii=False))


def key(ecosystem: str, name: str, version: str | None, file_id: str | None) -> str | None:
    """The cache key of the exact file an install gets, None when it is not known exactly."""
    if not version or not file_id or not re.fullmatch(r"[0-9A-Za-z.+!_-]{1,64}", str(version)):
        return None
    return f"{ecosystem}:{re.sub(r'[-_.]+', '-', name).lower()}=={version}#{file_id}"


def get(k: str | None):
    """The cached scan verdict for this key (a Verdict, any verdict), or None. The caller checks OSV again."""
    if not k:
        return None
    with _lock:
        e = _load(k)
    if not e:
        return None
    try:
        import scan_engine
        d = e[1]
        return scan_engine.Verdict(d["verdict"], d["score"], d["reasons"], scan_engine.ScanFeatures(**d["features"]))
    except Exception:
        return None                                    # a damaged entry is just a miss


def put(k: str | None, verdict) -> None:
    """Remember a finished scan, whatever its verdict: an ALLOW is not scanned again, and a held package that comes
    back is held again at once (no scan). Failed or stopped scans are not kept."""
    if not k or getattr(verdict, "verdict", None) not in ("ALLOW", "NEEDS_HUMAN_REVIEW", "BLOCK"):
        return
    f = getattr(verdict, "features", None)
    if f is None or getattr(f, "fetch_error", None) or getattr(f, "command_stopped", False):
        return
    ml = getattr(f, "ml", None)
    if isinstance(ml, dict) and not ml.get("ok") and not (ml.get("disabled") or ml.get("not_installed") or ml.get("skipped")):
        return                                         # the model was wanted but gave no result (timeout, busy): not kept
    try:
        v = dataclasses.asdict(verdict)
        json.dumps(v)                                  # only what JSON can hold
    except Exception:
        return
    with _lock:
        _store(k, v)


def active() -> bool:
    with _lock:
        return _state["conn"] is not None


def current_dir() -> str | None:
    """The project folder of the command being decided (for worker processes), None outside one."""
    with _lock:
        return _state["dir"]


def _tkey(name: str, version: str) -> str:
    return f"time|npm:{name}@{version}"


def published(name: str, version: str) -> str | None:
    """An npm version's publish time read before ("" = known to have none), None when not known. A version's publish
    time does not change."""
    with _lock:
        e = _load(_tkey(name, version))
    if e and isinstance(e[1], str):
        return e[1]
    return None


def note_published(name: str, version: str, when: str) -> None:
    with _lock:
        _store(_tkey(name, version), str(when or ""))


def aux_get(k: str | None):
    """Another result kept for a release file (the version comparison, checks/pypi._look_back): (found, value)."""
    if not k:
        return False, None
    with _lock:
        e = _load("aux|" + k)
    return (True, e[1]) if e else (False, None)


def aux_put(k: str | None, value) -> None:
    if not k:
        return
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        return
    with _lock:
        _store("aux|" + k, value)
