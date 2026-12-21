"""
AegisPilot - check: packages from PyPI.

The packages the command names: scanned (scan_engine.scan_package via the context's scanner, the verdict cache when on),
each compared with its previous release beside the scan (version_diff: new risky code, a file added to an old release),
the post rules and the allow / deny lists. Then their dependencies: OSV-malicious and recent releases scanned like the
named ones (transitive.py), recorded with `via`.
"""
from __future__ import annotations

import threading
import json
import time

from checks.base import POST_LABELS, Check, Outcome, _hours_text, check_replacements, internal_package, post_rules_into, risky_code_into
from review_report import clean, package_record

VDIFF_MAX_PACKAGES = 20     # look-backs started per command (each downloads the release, and the previous one if needed)
VDIFF_WAIT_SECONDS = 30     # waited after the scan at most


def _look_back(packages) -> tuple[dict, dict, dict, list]:
    """version_diff for each package, in the background: (vdiff, late, features-for-ML, threads).
    When the scans run in this process (scan_parallel: threads), version_diff reads this release from the scan's copy
    (vdiff_handoff) and downloads only the previous one."""
    vdiff_box, late_box, vfeat_box, threads = {}, {}, {}, []
    try:
        from version_diff import check as vdiff_check
        from version_diff import late_file
        import scan_parallel
        import vdiff_handoff
        shared = not scan_parallel._use_processes(packages)

        def one(name, version, slot):
            try:
                from sources import pypi
                meta = pypi.metadata(name)
            except Exception:
                return
            try:
                late_box[(name, version)] = late_file(meta, version)       # a file added to an old release
            except Exception:
                pass
            try:
                import scan_engine
                import verdict_cache
                ck = scan_engine._cache_key_pypi(name, meta, version)
                ck = "vdiff|" + ck if ck else None
                found, kept = verdict_cache.aux_get(ck)          # the same release file compared before
                if found and isinstance(kept, dict):
                    vdiff_box[(name, version)] = kept.get("diff")
                    if kept.get("feats"):
                        vfeat_box[(name, version)] = kept["feats"]
                    return
                feats: dict = {}
                new_code = (lambda: vdiff_handoff.wait(slot)) if slot is not None else None
                vdiff_box[(name, version)] = diff = vdiff_check(name, version, meta, features_out=feats, new_code=new_code)
                if feats:
                    vfeat_box[(name, version)] = feats
                    verdict_cache.aux_put(ck, {"diff": diff, "feats": feats})   # both releases were read
            except Exception:
                vdiff_box[(name, version)] = None
        def run(name, version, slot):
            try:
                one(name, version, slot)
            finally:
                if slot is not None:
                    vdiff_handoff.drop(slot)         # not needed any more (compared, cached, or failed)

        for name, version in packages[:VDIFF_MAX_PACKAGES]:
            slot = vdiff_handoff.expect(name, version) if shared else None
            th = threading.Thread(target=run, args=(name, version, slot), daemon=True)
            th.start()
            threads.append(th)
    except Exception:
        threads = []
    return vdiff_box, late_box, vfeat_box, threads


def _release_handoff() -> None:
    try:
        import vdiff_handoff
        vdiff_handoff.release_all()
    except Exception:                                   # noqa: BLE001
        pass


RANGE_WAIT_SECONDS = 20


def _pin_ranges(parsed) -> None:
    """`pip install "requests<2.30"` installs the highest matching release, not the latest: scan that one. The PyPI
    lookups run side by side; a range that cannot be read or matched keeps the latest (as before)."""
    from install_parse import _norm
    todo = [(i, n, parsed.specs.get(_norm(n), "")) for i, (n, v) in enumerate(parsed.packages) if v is None]
    todo = [(i, n, spec) for i, n, spec in todo if spec.strip()]
    if not todo:
        return
    from concurrent.futures import ThreadPoolExecutor, wait
    import transitive
    from sources import pypi as _pypi

    def pick(name, spec):
        rng = spec.split(";", 1)[0].strip()             # an environment marker is not part of the range
        try:
            from _vendor.packaging.specifiers import SpecifierSet
            SpecifierSet(rng)
        except Exception:
            return None                                  # a range this cannot read: keep the latest
        return transitive.pick_version(_pypi.metadata(name), rng)   # the same choice the dependency walk makes
    pool = ThreadPoolExecutor(max_workers=min(8, len(todo)))
    try:
        futs = {pool.submit(pick, n, spec): i for i, n, spec in todo}
        done, _ = wait(futs, timeout=RANGE_WAIT_SECONDS)
        for f in done:
            try:
                v = f.result()
            except Exception:
                continue
            if v:
                i = futs[f]
                parsed.packages[i] = (parsed.packages[i][0], v)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)   # a lookup still running is left behind, not waited for


def _check_nearest(ctx, out, parsed, results, osv_ok: bool) -> None:
    """A version that is not on PyPI: the nearest one that is (scan_engine.pypi_nearest_version) is scanned now, so the
    card offers a version already checked - with its own verdict and rules when that one is held too."""
    todo = [(rec, name, result.features.nearest_version) for (rec, _v), (name, _ver), result
            in zip(out.records, parsed.packages, results) if getattr(result.features, "nearest_version", None)]
    if not todo:
        return
    try:
        from review_report import verdict_rule_names
        import scan_engine                           # a version only named: not stopped by the command's BLOCK
        scanned = scan_engine.scan_replacements([("pypi", name, near) for _r, name, near in todo])
    except Exception:
        return
    for (rec, name, near), res in zip(todo, scanned):
        check = package_record(name, near, res)
        post_rules_into(check, res, near, osv_ok, None, None)
        adv = rec.setdefault("advice", {})
        adv["nearest_version"] = clean(str(near), 40)
        adv["nearest_verdict"] = check.get("verdict") or res.verdict
        adv["nearest_rules"] = verdict_rule_names(check)


def run(ctx) -> Outcome:
    parsed, out = ctx.parsed, Outcome()
    _pin_ranges(parsed)
    ctx.start_osv()                                     # beside the scan, waited for after it
    vdiff_box, late_box, vfeat_box, threads = _look_back(parsed.packages)
    early = _start_dependencies(ctx, parsed)           # the dependency stage beside the scans, not after them
    try:
        results = ctx.scan_packages(parsed.packages)   # verdict_cache: inside the scan, for every package and dependency
    finally:
        _release_handoff()                             # a look-back still waiting for the scan's copy downloads it
    osv_ok = ctx.osv_ok()
    wait_until = time.monotonic() + VDIFF_WAIT_SECONDS     # after the scan; a slow look-back is skipped, never waited on
    import scan_engine as _se
    for th in threads:
        if _se.COMMAND_STOP.is_set():
            break                                         # the command is refused: the look-back adds nothing
        th.join(max(0.0, wait_until - time.monotonic()))
    for (name, version), result in zip(parsed.packages, results):
        rec = package_record(name, version, result)
        post_rules_into(rec, result, version, osv_ok, vdiff_box.get((name, version)), late_box.get((name, version)))
        if vfeat_box.get((name, version)):
            rec["version_diff_features"] = vfeat_box[(name, version)]
        if getattr(parsed, "project_installs", None):
            rec["project_install"] = True          # the card then explains the project file formats and lock refresh
        out.add(rec, ctx.policy(rec, name, version, "ALLOW" if internal_package(rec, result, parsed) else result.verdict))
        out.url_dependencies(name, result.features.resolved_version or version, result.features)
    _check_nearest(ctx, out, parsed, results, osv_ok)
    info = _finish_dependencies(early, parsed, results, osv_ok, out)
    if info:
        out.report["transitive"] = info
    check_replacements(ctx, out, osv_ok)                # the version named instead of each held one, scanned now
    return out


def on_timeout(ctx) -> Outcome:
    out = Outcome()
    for name, version in ctx.parsed.packages:
        out.timed_out(name, version)
    return out


def _direct_list(parsed, results) -> list:
    """The packages the command names with their dependency lists, as the scans read them. One without dependencies is
    listed too: pip installs the version the command names, so the walk must not pick another (`requests idna==3.21`)."""
    import collect
    from install_parse import _norm
    direct = []
    for (n, v), r in zip(parsed.packages, results):
        extras = sorted((getattr(parsed, "extras", None) or {}).get(_norm(n)) or ())
        deps = getattr(r.features, "dependencies", None) or []
        if extras and getattr(r.features, "requires_dist", None):      # `pkg[a,b]`: what those extras add installs too
            deps = collect.parse_requires(r.features.requires_dist, extras, own=n)
        direct.append({"name": n, "version": r.features.resolved_version or v, "extras": extras, "dependencies": deps})
    return direct


def _early_direct(parsed) -> list:
    """The same list read from PyPI's release information alone (no download, no scan), so the dependency stage can
    start beside the scans of the packages the command names instead of after them. run() uses what this stage found
    only when this list matches the one the scans read (_direct_list)."""
    import collect
    from install_parse import _norm
    from sources import pypi as _pypi
    direct = []
    for n, v in parsed.packages:
        meta = _pypi.metadata(n)
        version = v or (meta.get("info") or {}).get("version")
        if not version or not (meta.get("releases") or {}).get(version):
            continue                                 # not on PyPI as asked: the scan decides (nearest version)
        rel = collect.fetch_release(n, version, meta)
        extras = sorted((getattr(parsed, "extras", None) or {}).get(_norm(n)) or ())
        deps = collect.fetch_requires(n, version, meta, rel=rel)
        requires_dist = list((rel or {}).get("info", {}).get("requires_dist") or [])
        if extras and requires_dist:
            deps = collect.parse_requires(requires_dist, extras, own=n)
        direct.append({"name": n, "version": version, "extras": extras, "dependencies": deps})
    return direct


def _same_direct(a: list, b: list) -> bool:
    def key(lst):
        return sorted((d["name"], str(d["version"]), tuple(d["extras"]),
                       tuple(sorted(json.dumps(x, sort_keys=True, default=str) for x in d["dependencies"]))) for d in lst)
    return key(a) == key(b)


def transitive(parsed, results, osv_ok: bool, out: Outcome) -> dict | None:
    """Dependencies of the packages this command installs (transitive.py): OSV-malicious releases and recent releases
    are scanned like direct packages; their records carry `via` (which direct package pulls them in). Never raises:
    a failure here is recorded and the direct packages' decision stands."""
    import scan_engine
    if scan_engine.COMMAND_STOP.is_set():
        return {"notes": [scan_engine.COMMAND_STOP_NOTE]}   # refused already: the dependencies are checked next time
    try:
        direct = _direct_list(parsed, results)
    except Exception as e:
        return {"error": clean(f"{type(e).__name__}: {e}", 160)}
    return _deps_stage(direct, parsed, osv_ok, out)


def _deps_stage(direct: list, parsed, osv_ok: bool, out: Outcome) -> dict | None:
    t = time.perf_counter()
    try:
        return _deps_stage_run(direct, parsed, osv_ok, out)
    finally:
        out.report.setdefault("dependency_seconds", []).append({"check": "pypi", "seconds": round(time.perf_counter() - t, 3)})


def _deps_stage_run(direct: list, parsed, osv_ok: bool, out: Outcome) -> dict | None:
    try:
        import time as _t
        import scan_engine
        import transitive
        if not any(d["dependencies"] for d in direct):
            return None
        cfg = transitive.settings()
        deadline = _t.monotonic() + cfg["budget_seconds"]
        from sources import pypi
        found, notes = transitive.walk(direct, pypi.metadata, parsed.lock_pins, deadline=deadline)
        if transitive.TIME_NOTE in notes:
            out.dependencies_unfinished("pypi")
        malicious = {}
        if osv_ok and found:
            try:
                malicious = transitive.osv_malicious(found)
            except Exception as e:
                notes.append(f"OSV batch lookup of transitive dependencies failed: {type(e).__name__}")
                out.dependency_osv_failed("pypi", len(found))    # not known to be clean: a REVIEW, not a silent pass
        todo, scan_notes = transitive.scan_targets(found, malicious, cfg)
        notes += scan_notes
        budget = max(5.0, deadline - _t.monotonic())
        import scan_parallel                         # processes: dependency scans are CPU work (scan_parallel.py)
        # each one is also compared with its previous release in the same worker (vdiff_run: the scan's copy of the
        # release is reused, only the previous one is downloaded); OSV-malicious ones are BLOCK without it
        diff = {(r["name"], r["version"]) for r in todo if (r["name"], r["version"]) not in malicious}
        scanned = scan_parallel.scan_packages([(r["name"], r["version"]) for r in todo], budget=budget, diff=diff) if todo else []
        from post_rules import apply as post_apply
        for r, result in zip(todo, scanned):
            rec = package_record(r["name"], r["version"], result)
            rec["via"] = clean(" → ".join(r["via"] + [r["name"]]), 160)
            if r.get("builds"):
                rec["builds_from_source"] = True        # its setup.py runs when pip installs it
            try:
                new_verdict, fired = post_apply(result, r["version"], osv_ok, getattr(result, "vdiff", None), None)
            except Exception:
                new_verdict, fired = result.verdict, None
            if fired:
                rec["verdict"] = new_verdict
                label = "known malicious version" if fired["rule"] == "known_malicious" else POST_LABELS.get(fired["rule"], fired["rule"])
                where = ", ".join(fired.get("ids", [])) or (f"published {_hours_text(fired['hours'])} ago" if "hours" in fired else "dependency")
                rec["evidence"] = [{"rule": fired["rule"], "label": label,
                                    "location": where, "snippet": "", "count": 1}] + \
                                  [e for e in rec["evidence"] if e.get("rule") != "score"]
                rec["headline"] = label
                rec["verdict_rules"] = [fired["rule"]]
                if fired["rule"] == "known_malicious":
                    rec["malicious_ids"] = fired["ids"]
                if fired["rule"] == "new_risky_code":
                    risky_code_into(rec, fired)
                    if fired.get("safe_version"):
                        rec["advice"]["pin_ecosystem"] = "pypi"
                        rec["advice"]["pin_dependency"] = True
                settled = getattr(result.features, "settled_version", None)
                if fired["rule"] == "fresh_release" and settled:
                    adv = rec.setdefault("advice", {})
                    adv["pin_version"] = clean(str(settled), 40)
                    adv["pin_ecosystem"] = "pypi"
                    adv["pin_dependency"] = True        # not in the command: added to it, not changed in it
            out.add(rec, rec["verdict"], dependency=True)
            out.url_dependencies(r["name"], r["version"], result.features, via=" → ".join(r["via"] + [r["name"]]))
        return {"found": len(found), "osv_checked": bool(osv_ok and found), "scanned": len(todo),
                "malicious": len(malicious), "notes": [clean(n, 160) for n in notes]}
    except Exception as e:
        return {"error": clean(f"{type(e).__name__}: {e}", 160)}



EARLY_DEPS_EXTRA_WAIT = 10.0     # seconds past the dependency budget the early stage is waited for


def _start_dependencies(ctx, parsed) -> dict:
    """Start the dependency stage now, on the dependency lists PyPI's release information gives (a fraction of a second),
    while the packages the command names are still being scanned."""
    import threading
    box: dict = {"out": Outcome()}

    def stage():
        try:
            box["direct"] = _early_direct(parsed)
            box["info"] = _deps_stage(box["direct"], parsed, ctx.osv_ok(), box["out"])
        except Exception as e:
            box["error"] = f"{type(e).__name__}: {e}"
    box["thread"] = th = threading.Thread(target=stage, daemon=True)
    th.start()
    return box


def _finish_dependencies(early: dict, parsed, results, osv_ok: bool, out: Outcome) -> dict | None:
    """The early stage's records when it looked at the same packages and dependency lists the scans read; otherwise
    (a version resolved differently, a release information read that failed) the stage runs again on the scans' lists."""
    import scan_engine
    import transitive as _tr
    th = early["thread"]
    th.join(_tr.settings()["budget_seconds"] + EARLY_DEPS_EXTRA_WAIT)
    for x in early["out"].report.get("dependency_seconds", []):   # the early stage's time, used or not
        out.report.setdefault("dependency_seconds", []).append({**x, "early": True})
    try:
        direct = _direct_list(parsed, results)
    except Exception as e:
        return {"error": clean(f"{type(e).__name__}: {e}", 160)}
    if th.is_alive():
        out.dependencies_unfinished("pypi")
        return {"notes": ["the dependency check did not finish in time"]}
    if "direct" in early and "error" not in early and _same_direct(early["direct"], direct):
        out.dependencies.extend(early["out"].dependencies)
        return early.get("info")
    if scan_engine.COMMAND_STOP.is_set():
        return {"notes": [scan_engine.COMMAND_STOP_NOTE]}
    return _deps_stage(direct, parsed, osv_ok, out)


CHECK = Check("pypi", lambda p: bool(p.packages), run, on_timeout)
