"""
AegisPilot - comparing a release with its previous one beside its scan (version_diff.py for PyPI, npm_version_diff.py
for npm).

The packages a command names are compared in checks/pypi.py and checks/ecosystems.py. The dependencies that get a full
scan (transitive.py: released within recent_days, or with code that runs at install) are compared here, in the same
process as their scan - a worker process of scan_parallel, or a thread - so the comparison reads the release the
scan already unpacked (vdiff_handoff) and downloads only the previous one. A hijacked release usually reaches a person
as a dependency, and the comparison catches added code that the rules for one release alone pass.

Added cost per dependency (measured 2026-12-10 on 400 ordinary dependency releases): the previous release's download
plus the comparison, p50 0.4 s / p95 3.5 s on PyPI and 0.3 s / 1.0 s on npm; it runs while the scan runs. A comparison
not finished DEP_WAIT_SECONDS after its scan started is left out (no opinion), as for the named packages.
"""
from __future__ import annotations

import threading
import time

DEP_WAIT_SECONDS = 30


def compare_pypi(name: str, version: str | None, slot: dict | None = None, feats: dict | None = None):
    """version_diff.check of a PyPI release, through the verdict cache (the same release file compared before).
    slot: vdiff_handoff's slot of this release's scan, or None (version_diff downloads it). Raises on failure."""
    import scan_engine
    import verdict_cache
    import version_diff
    from sources import pypi
    meta = pypi.metadata(name)
    ck = scan_engine._cache_key_pypi(name, meta, version)
    ck = "vdiff|" + ck if ck else None
    found, kept = verdict_cache.aux_get(ck)
    if found and isinstance(kept, dict):
        if feats is not None and kept.get("feats"):
            feats.update(kept["feats"])
        return kept.get("diff")
    import vdiff_handoff
    exact = version or (meta.get("info") or {}).get("version")
    new_code = (lambda: vdiff_handoff.wait(slot, exact)) if slot is not None else None
    out: dict = {}
    diff = version_diff.check(name, version, meta, features_out=out, new_code=new_code)
    if out:
        if feats is not None:
            feats.update(out)
        verdict_cache.aux_put(ck, {"diff": diff, "feats": out})     # both releases were read
    return diff


def compare_npm(name: str, spec: str | None, slot: dict | None = None):
    """The same for the version npm installs for `spec` (npm_version_diff.check). Raises on failure."""
    import npm_version_diff
    import scan_engine
    import verdict_cache
    from sources import npm
    meta = npm.metadata(name)
    version = npm.pick_version(meta, spec)
    if not version:
        return None
    ck = scan_engine._cache_key_npm(name, meta, version)
    ck = "vdiff|" + ck if ck else None
    found, kept = verdict_cache.aux_get(ck)
    if found and isinstance(kept, dict):
        return kept.get("diff")
    import vdiff_handoff
    new_code = (lambda: vdiff_handoff.wait(slot, version)) if slot is not None else None
    read: dict = {}
    diff = npm_version_diff.check(name, version, meta, new_code=new_code, read=read)
    if read.get("done"):
        verdict_cache.aux_put(ck, {"diff": diff})
    return diff


def start(item) -> dict:
    """Start the comparison of one scan item ((name, version) or (name, version, "npm")) on a thread, before its scan."""
    name, version, *eco = item
    eco = eco[0] if eco else "pypi"
    key = ("npm:" + name if eco == "npm" else name, version)
    job = {"t0": time.monotonic(), "diff": None, "key": key, "slot": None}
    if not version:
        return job
    try:
        import vdiff_handoff
        job["slot"] = vdiff_handoff.expect(*key)
    except Exception:                                      # noqa: BLE001 - the comparison downloads it
        job["slot"] = None

    def run():
        try:
            job["diff"] = compare_pypi(name, version, job["slot"]) if eco == "pypi" else compare_npm(name, version, job["slot"])
        except Exception:                                  # noqa: BLE001 - no opinion
            job["diff"] = None
        finally:
            if job["slot"] is not None:
                try:
                    import vdiff_handoff
                    vdiff_handoff.drop(job["slot"])
                except Exception:                          # noqa: BLE001
                    pass
    job["th"] = th = threading.Thread(target=run, daemon=True)
    th.start()
    return job


def finish(job: dict):
    """The comparison's result once the scan is over (waited until DEP_WAIT_SECONDS after start), or None."""
    th = job.get("th")
    if th is None:
        return None
    try:
        import scan_engine
        stopped = scan_engine.COMMAND_STOP.is_set()
    except Exception:                                      # noqa: BLE001
        stopped = False
    if not stopped:                                       # a refused command gains nothing from the comparison
        th.join(max(0.0, DEP_WAIT_SECONDS - (time.monotonic() - job["t0"])))
    diff = job["diff"] if not th.is_alive() else None
    if job.get("slot") is not None:
        try:
            import vdiff_handoff
            vdiff_handoff.forget(*job["key"], job["slot"])
        except Exception:                                  # noqa: BLE001
            pass
    return diff if isinstance(diff, dict) and diff.get("signals") else None
