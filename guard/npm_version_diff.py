"""
AegisPilot - what is NEW in an npm release compared with the one before it (version_diff.py does the same for PyPI).

A package that has been fine for years and is then taken over (stolen token, poisoned CI) ships its next release with
an added payload; its age, name and reputation look trustworthy. Only changes that ordinary updates almost never make
are signals (measured 2026-12-08 on 1,349 compromised npm releases and 3,968 ordinary updates of popular, long-tail and
new packages; each signal was on 0.1% or less of the ordinary updates):
  npm_install_script    a preinstall / install / postinstall script the previous release did not have
  npm_install_behavior  the code an install script runs newly starts commands, connects out, evaluates code, decodes
                        data or reads secrets (the script itself may be old: the file it runs changed)
  npm_decode_exec       eval / Function over decoded data, where the previous release had none
  npm_obfuscation       obfuscator.io-style names (_0x1a2b) in quantity, where the previous release had (almost) none
Broader changes (any new dependency, new load-time network code, a new binary) are common in ordinary updates and are
left out. A signal the previous release already had is followed back over the releases of the last RECENT_DAYS days
(binary search), as for PyPI: one attack is often several releases in a row. Only REVIEW is raised (post rule
new_risky_code); nothing is executed.

Every pattern and number is in guard/rules/post.json ("version_diff" -> "npm", and its recent_days / max_bisect_steps /
max_file_bytes / max_signals).
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import rule_engine

RULES = rule_engine.current()
_VD = RULES.vd
_N = RULES.vd_npm
RECENT_DAYS = int(_VD["recent_days"])
MAX_BISECT_STEPS = int(_VD["max_bisect_steps"])
MAX_FILE_BYTES = int(_VD["max_file_bytes"])
MAX_SIGNALS = int(_VD["max_signals"])


# ------------------------------------------------------------------------------------------------ reading a release
def code_of(files: list[Path]) -> dict[str, str]:
    """{path below the package root: text} for package.json and the JavaScript of an unpacked npm tarball."""
    out = {}
    for p in files:
        try:
            if not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        rel = str(p).replace("\\", "/")
        if ".tgz.unpacked/" not in rel:
            continue                                        # lifecycle helper files written beside the package
        rel = rel.split(".tgz.unpacked/", 1)[1]
        rel = rel.split("/", 1)[1] if "/" in rel else rel  # package/ (or whatever the tarball's top folder is)
        if rel == "package.json" or rel.lower().endswith(_N["js_suffixes"]):
            try:
                out[rel] = p.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
    return out


def _scripts(code: dict) -> dict[str, str]:
    try:
        doc = json.loads(code.get("package.json") or "{}")
    except ValueError:
        return {}
    sc = doc.get("scripts") if isinstance(doc, dict) else None
    if not isinstance(sc, dict):
        return {}
    return {k: str(sc[k]) for k in _N["lifecycle"] if isinstance(sc.get(k), str) and sc[k].strip()}


def _install_code(code: dict) -> dict[str, str]:
    """{where: code} that the install scripts run: the files `node <file>` names (with .js / index.js tried, as node
    does) and the code of `node -e "..."`."""
    out = {}
    for event, cmd in _scripts(code).items():
        for m in _N["install_target"].finditer(cmd):
            target = m.group(1).lstrip("./")
            for cand in (target, target + ".js", target.rstrip("/") + "/index.js"):
                if cand in code and cand != "package.json":
                    out[cand] = code[cand]
                    break
        for m in _N["install_inline"].finditer(cmd):
            out[f"package.json ({event})"] = m.group(2)
    return out


def _behavior(code: dict) -> set[str]:
    kinds = set()
    for text in _install_code(code).values():
        for k, rx in _N["install_behavior"].items():
            if k not in kinds and rx.search(text):
                kinds.add(k)
    return kinds


def _scanned(code: dict) -> dict[str, str]:
    return {k: v for k, v in code.items() if k != "package.json" and not _N["skip_paths"].search(k)}


def _chains(code: dict) -> list[str]:
    return [k for k, v in sorted(_scanned(code).items()) if _N["decode_exec"].search(v)]


def _obf(code: dict) -> tuple[int, str]:
    best, where, total = 0, "", 0
    for k, v in _scanned(code).items():
        n = len(_N["obf_ident"].findall(v)) if "_0x" in v else 0
        total += n
        if n > best:
            best, where = n, k
    return total, where


def signals(new: dict, old: dict | None) -> list[dict]:
    """Signals in `new` that `old` (the release before, None = compare with nothing) did not have."""
    old = old or {}
    cut = _N["detail_max"]
    hits = []
    before = _scripts(old)
    for event, cmd in _scripts(new).items():
        if event not in before:
            hits.append({"kind": "npm_install_script", "file": "package.json", "detail": f"{event}: {cmd}"[:cut]})
    added = sorted(_behavior(new) - _behavior(old))
    if added:
        where = next(iter(_install_code(new)), "package.json")
        hits.append({"kind": "npm_install_behavior", "file": where, "detail": "install script code: " + ", ".join(added)})
    if not _chains(old):
        files = _chains(new)
        if files:
            hits.append({"kind": "npm_decode_exec", "file": files[0], "detail": "eval or Function over decoded data"})
    n_new, where = _obf(new)
    if n_new >= _N["obf_min_count"] and _obf(old)[0] < _N["obf_min_count"]:
        hits.append({"kind": "npm_obfuscation", "file": where, "detail": f"{n_new} obfuscator-style names (_0x...)"})
    return hits


def _sig_key(h: dict) -> tuple:
    return (h["kind"], h["detail"] if h["kind"] == "npm_install_script" else "")


# ------------------------------------------------------------------------------------------------ release history
def _time(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def history(meta: dict, times: dict, upto: str) -> list[tuple[str, datetime]]:
    """Releases before `upto` in version order that are still on the registry, with their publish time. Pre-releases
    are left out unless `upto` is one."""
    from sources import npm
    cur = npm.parse(upto)
    if cur is None:
        return []
    out = []
    for v in (meta.get("versions") or {}):
        p = npm.parse(v)
        if p is None or v == upto or npm._key(p) >= npm._key(cur) or (p[3] is not None and cur[3] is None):
            continue
        t = _time(times.get(v))
        if t is not None:
            out.append((v, t))
    return sorted(out, key=lambda x: npm._key(npm.parse(x[0])))


def fetch_code(name: str, version: str, meta: dict) -> dict | None:
    from sources import npm
    with tempfile.TemporaryDirectory() as t:
        try:
            _, files = npm.fetch(name, version, Path(t), meta)
        except Exception:
            return None
        return code_of(files) if files else None


def _done(read: dict | None) -> None:
    if read is not None:
        read["done"] = True


def check(name: str, version: str | None, meta: dict | None = None, times: dict | None = None, fetch=fetch_code,
          now: datetime | None = None, new_code=None, read: dict | None = None) -> dict | None:
    """{"previous", "signals", "since", "safe_version"} when this release adds a signal, else None. None (no opinion)
    as well when there is no earlier release or anything cannot be read. Same shape and window as version_diff.check.
    Downloads: 2 (this release and the previous one, in parallel); when nothing is new but the previous release came out
    within RECENT_DAYS, 1 more (the newest release from before that window) and a binary search inside the window.
    new_code: a callable that gives this release's code as the scan read it (vdiff_handoff), None from it: downloaded
    here. read: gets "done" when the releases needed were read, so that a None result means nothing is new."""
    from concurrent.futures import ThreadPoolExecutor
    from sources import npm
    meta = meta or npm.metadata(name)
    version = version or (meta.get("dist-tags") or {}).get("latest")
    if not version:
        return None
    times = times if times is not None else npm._publish_times(name)
    if not times:
        return None
    hist = history(meta, times, version)
    if not hist:
        return None                                        # first release: nothing to compare with
    prev_v, prev_t = hist[-1]
    with ThreadPoolExecutor(2) as pool:
        prev_f = pool.submit(fetch, name, prev_v, meta)
        new = (new_code() if new_code is not None else None) or fetch(name, version, meta)
        prev = prev_f.result()
    if not new or prev is None:
        return None
    added = signals(new, prev)
    if added:
        _done(read)
        return {"previous": prev_v, "signals": added[:MAX_SIGNALS], "since": None, "safe_version": prev_v}
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=RECENT_DAYS)
    if prev_t < cutoff:
        _done(read)
        return None                                        # anything here was already there over RECENT_DAYS ago
    window = [(v, t) for v, t in hist if t >= cutoff]
    before = [(v, t) for v, t in hist if t < cutoff]
    if not before:
        return None                                        # the whole package is younger than the window
    base = fetch(name, before[-1][0], meta)
    if base is None:
        return None
    _done(read)
    recent = signals(new, base)
    if not recent:
        return None                                        # already there before the window: normal for this package
    target = {_sig_key(h) for h in recent}

    def has(v):                                            # None: that release could not be read
        code = fetch(name, v, meta)
        return None if code is None else bool(target & {_sig_key(h) for h in signals(code, base)})

    lo, hi = 0, len(window) - 1                            # window[hi] (= previous) has it, base does not
    clean = before[-1][0]                                  # the newest release known not to have it
    for _ in range(MAX_BISECT_STEPS):
        if lo >= hi:
            break
        mid = (lo + hi) // 2
        found = has(window[mid][0])
        if found is None:
            break                                          # not known: neither the first one nor a safe one
        if found:
            hi = mid
        else:
            lo, clean = mid + 1, window[mid][0]
    first_v, first_t = window[hi]
    safe = clean
    return {"previous": prev_v, "signals": recent[:MAX_SIGNALS], "since": {"version": first_v, "days": (now - first_t).days},
            "safe_version": safe}
