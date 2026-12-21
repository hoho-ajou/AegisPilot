"""
AegisPilot - check: packages from registries other than PyPI (scan_engine.ECOSYSTEM_SCANNERS: npm today),
scanned in parallel under one time budget; a package not finished in time (or past the count limit) is a REVIEW that
says so, never dropped.
"""
from __future__ import annotations

from checks.base import FINISH_SECONDS, Check, Outcome, check_nearest, check_replacements, internal_package, post_rules_into
from checks.pypi import EARLY_DEPS_EXTRA_WAIT, SUGGEST_SECONDS, VDIFF_MAX_PACKAGES, VDIFF_WAIT_SECONDS, release_handoff     # the same limits as PyPI's
from install_parse import MAX_PACKAGES_PER_COMMAND
from review_report import package_record


def _scan(parsed) -> list:
    """[(ecosystem, name, spec, Verdict)] for Parsed.ecosystem_packages, scanned like PyPI's (scan_parallel: processes
    for 3 packages or more) under one time budget; a package not finished in time (or past the count limit) is a REVIEW
    that says so, never dropped."""
    items = list(getattr(parsed, "ecosystem_packages", []))
    if not items:
        return []
    import scan_engine                                 # here: a guard part that cannot load is reported by the caller
    import scan_parallel
    todo, rest = items[:MAX_PACKAGES_PER_COMMAND], items[MAX_PACKAGES_PER_COMMAND:]
    results = scan_parallel.scan_packages([(name, spec, eco) for eco, name, spec in todo])
    out = [(eco, name, spec, r) for (eco, name, spec), r in zip(todo, results)]
    for eco, name, spec in rest:
        why = "not checked: too many packages in one command"
        f = scan_engine.ScanFeatures(name=name, version=spec, ecosystem=eco, fetch_error=why)
        out.append((eco, name, spec, scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [f"fetch/analysis failed: {why}"], f)))
    return out


def _look_back(parsed) -> tuple[dict, list]:
    """npm_version_diff for each npm package, on threads started before the scans: ({(name, spec): diff or None},
    threads). When the scans run in this process, the comparison reads this release from the scan's copy
    (vdiff_handoff) and downloads only the previous one."""
    import threading
    box: dict = {}
    todo = [(name, spec) for eco, name, spec in getattr(parsed, "ecosystem_packages", []) if eco == "npm"]
    if not todo:
        return box, []
    try:
        import scan_parallel
        import vdiff_handoff
        import vdiff_run
        shared = not scan_parallel._use_processes(parsed.ecosystem_packages)
    except Exception:
        return box, []

    def one(name, spec, slot):
        try:
            box[(name, spec)] = vdiff_run.compare_npm(name, spec, slot)
        except Exception:
            box[(name, spec)] = None
        finally:
            if slot is not None:
                vdiff_handoff.drop(slot)               # not needed any more (compared, cached, or failed)
    threads = [threading.Thread(target=one, args=(n, s, vdiff_handoff.expect("npm:" + n, s) if shared else None), daemon=True)
               for n, s in dict.fromkeys(todo[:VDIFF_MAX_PACKAGES])]
    for th in threads:
        th.start()
    return box, threads


def _wait_look_back(threads: list, left: float = 1e9) -> None:
    """After the scans, VDIFF_WAIT_SECONDS at most: a comparison not done by then is left out (no opinion)."""
    import time
    import scan_engine
    until = time.monotonic() + min(VDIFF_WAIT_SECONDS, left)
    for th in threads:
        if scan_engine.COMMAND_STOP.is_set():
            break                                         # the command is refused: the comparison adds nothing
        th.join(max(0.0, until - time.monotonic()))


def _npm_wanted(parsed) -> bool:
    return any(e == "npm" for e, _, _ in getattr(parsed, "ecosystem_packages", [])) or \
        getattr(parsed, "npm_lock_scripts", None) is not None


def run(ctx) -> Outcome:
    """The same stages as the PyPI check (checks/pypi.py), in the same order:
      1 the version each spec installs (sources/npm.pick_version, inside the scan)
      3 each package scanned (scan_engine._scan_release: download -> rules -> behavior | OSV | dependency list | ML)
      4 post rules (with each npm release compared with the one before it: npm_version_diff)   5 allow / deny lists
      6 a version that is not on the registry: the nearest one that is, checked (checks/base.check_nearest)
      7 dependencies: the tree npm installs -> OSV batch -> the risky ones scanned like 3 (checks/npm.script_deps),
        started with 3 and joined here"""
    import threading
    import time
    out = Outcome()
    ctx.start_osv()
    deps_out, deps_box, th = Outcome(), {}, None
    if _npm_wanted(ctx.parsed):
        from checks import npm as npm_check

        def deps():
            deps_box["info"] = npm_check.script_deps(ctx, deps_out)
        th = threading.Thread(target=deps, daemon=True)
        th.start()
    vdiff_box, vdiff_threads = _look_back(ctx.parsed)   # each npm release against the one before it, beside its scan
    try:
        results = _scan(ctx.parsed)
    finally:
        release_handoff([("npm:" + n, s) for _e, n, s in ctx.parsed.ecosystem_packages])     # a comparison still waiting for the scan's copy downloads it
    osv_ok = ctx.osv_ok()
    t = time.perf_counter()
    _wait_look_back(vdiff_threads, ctx.left() - FINISH_SECONDS)
    out.report["version_diff_seconds"] = round(time.perf_counter() - t, 3)
    for eco, name, version, result in results:
        rec = package_record(name, result.features.version or version, result)
        rec["ecosystem"] = eco
        post_rules_into(rec, result, result.features.version, osv_ok, vdiff_box.get((name, version)), None)
        verdict = "ALLOW" if internal_package(rec, result, ctx.parsed) else result.verdict
        out.add(rec, ctx.policy(rec, name, result.features.version, verdict))
    if ctx.left() > SUGGEST_SECONDS:
        check_nearest(ctx, out, [(eco, name, result) for eco, name, _spec, result in results], osv_ok)
    if th is not None:
        import transitive
        th.join(max(0.0, min(transitive.settings()["budget_seconds"] + EARLY_DEPS_EXTRA_WAIT, ctx.left() - FINISH_SECONDS)))
        if th.is_alive():
            out.dependencies_unfinished("npm")
            out.report["npm_dependency_scripts"] = {"notes": ["check of dependencies with install scripts did not finish in time"]}
        else:
            out.dependencies.extend(deps_out.dependencies)
            if deps_box.get("info"):
                out.report["npm_dependency_scripts"] = deps_box["info"]
        if deps_out.report.get("dependency_seconds"):
            out.report["dependency_seconds"] = list(deps_out.report["dependency_seconds"])
    if ctx.left() > SUGGEST_SECONDS:
        check_replacements(ctx, out, osv_ok)            # the version named instead of each held one, scanned now
    return out


def on_timeout(ctx) -> Outcome:
    out = Outcome(report={"npm_dependency_scripts": {"notes": ["check of dependencies with install scripts did not finish in time"]}}
                  if _npm_wanted(ctx.parsed) else {})
    if _npm_wanted(ctx.parsed):
        out.dependencies_unfinished("npm")
    for eco, name, spec in ctx.parsed.ecosystem_packages:
        out.timed_out(name, spec, eco)
    return out


CHECK = Check("ecosystems", lambda p: bool(getattr(p, "ecosystem_packages", None)) or _npm_wanted(p), run, on_timeout)
