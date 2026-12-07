"""
AegisPilot - checks that only npm needs:

  lock_malicious   every release in package-lock.json against OSV's malicious-packages records (npm installs, and runs
                   the install scripts of, the whole locked tree)
  script_deps      stage 7 (dependencies) of checks/ecosystems.py: the dependencies whose install scripts npm will run
                   (package-lock.json's hasInstallScript, or the registry's for a fresh resolve), scanned like named
                   packages and recorded with `via`; for a fresh
                   resolve the whole resolved tree also goes to OSV in one batch (what lock_malicious does for a lock)

The named npm packages themselves are checks/ecosystems.py.
"""
from __future__ import annotations

from checks.base import Check, Outcome, post_rules_into
from review_report import clean, package_record, unscanned_record

NPM_TREE_SECONDS = 20            # resolving an npm dependency tree from the registry
NPM_SCRIPT_DEPS_MAX = 15         # dependencies with install scripts scanned per command
NPM_SCRIPT_DEPS_SECONDS = 120
NPM_RECENT_SECONDS = 15          # reading the publish times of recently changed dependencies


def _lock_malicious(parsed) -> list:
    """[(name, version, Verdict)] for releases in package-lock.json that OSV calls malicious. npm installs (and runs the
    lifecycle scripts of) the whole locked tree, not only the direct dependencies scanned above; one batch query covers
    all of it. The Verdict carries the OSV ids, so the record is built like any other (post rule known_malicious).
    Raises when OSV could not be asked (run_lock: a REVIEW saying so)."""
    if not getattr(parsed, "npm_lock", None):
        return []
    import scan_engine
    from sources import npm
    found = npm.malicious_releases(parsed.npm_lock)
    out = []
    for (name, version), ids in found.items():
        f = scan_engine.ScanFeatures(name=name, version=version, resolved_version=version, ecosystem="npm",
                                     osv_vulns=[{"id": i} for i in ids])
        out.append((name, version, scan_engine.Verdict("ALLOW", 0.0, [], f)))
    return out


def _tree_malicious(ctx, out: Outcome, tree: list, skip: set, osv_ok: bool, notes: list) -> set:
    """The resolved tree of a fresh install (no lock file) against OSV's malicious-packages records, in one batch: npm
    installs every package of it, and a malicious dependency does its harm when imported, install script or not (the
    same check the lock file gets, and every PyPI dependency gets). Returns the (name, version) pairs found."""
    pairs = list(dict.fromkeys((d["name"], d["version"]) for d in tree if d["name"] not in skip))
    if not pairs:
        return set()
    if not osv_ok:
        notes.append("OSV could not be reached: the dependency tree was not checked for malicious releases")
        return set()
    try:
        import scan_engine
        from sources import npm
        found = npm.malicious_releases(pairs)
    except Exception as e:
        notes.append(f"OSV batch lookup of the dependency tree failed: {type(e).__name__}")
        out.dependency_osv_failed("npm", len(pairs))     # not known to be clean: a REVIEW, not a silent pass
        return set()
    via = {}
    for d in tree:
        via.setdefault((d["name"], d["version"]), d.get("via"))
    for (name, version), ids in found.items():
        f = scan_engine.ScanFeatures(name=name, version=version, resolved_version=version, ecosystem="npm",
                                     osv_vulns=[{"id": i} for i in ids])
        result = scan_engine.Verdict("ALLOW", 0.0, [], f)
        rec = package_record(name, version, result)
        rec["ecosystem"] = "npm"
        rec["via"] = clean(" → ".join(x for x in (via.get((name, version)), name) if x), 160)
        post_rules_into(rec, result, version, True, None, None)
        out.add(rec, ctx.policy(rec, name, version, rec.get("verdict") or result.verdict), dependency=True)
    return set(found)


def run_lock(ctx) -> Outcome:
    out = Outcome()
    try:
        found = _lock_malicious(ctx.parsed)
    except Exception:
        out.dependency_osv_failed("npm", len(ctx.parsed.npm_lock))     # not known to be clean: a REVIEW
        return out
    for name, version, result in found:       # anywhere in the locked tree (not scanned above)
        rec = package_record(name, version, result)
        rec["ecosystem"], rec["via"] = "npm", "package-lock.json"
        post_rules_into(rec, result, version, True, None, None)
        out.add(rec, ctx.policy(rec, name, version, result.verdict), dependency=True)
    return out


def _off_registry_records(out: Outcome, off: list) -> None:
    """A dependency given as a tarball URL or a git repository outside github / gitlab / bitbucket (sources/npm
    off_registry_source): npm downloads and installs it - its install scripts too - but it is not on the registry, so
    nothing here scans it. A REVIEW naming it (dependency-confusion stubs hide the payload this way:
    `"ltidisafe": "https://<bucket>/ltidisafe-3.6.5.tgz"`)."""
    seen = set()
    for d in off:
        key = (d["of"], d["name"], d["spec"])
        if key in seen:
            continue
        seen.add(key)
        what = "git repository" if _git_spec(d["spec"]) else "tarball URL"
        rec = unscanned_record({"kind": "vcs_or_url", "text": f"{d['name']}@{d['spec']}", "ecosystem": "npm",
                                "reason": f"a dependency of {d['of']} installed from a {what} on {d['host']}, outside the "
                                          f"npm registry: its code is not scanned"})
        rec["via"] = clean(" → ".join(x for x in dict.fromkeys((d.get("via"), d["of"], d["name"])) if x), 160)
        out.add(rec, "NEEDS_HUMAN_REVIEW", dependency=True)


def _git_spec(spec: str) -> bool:
    low = str(spec).lower()
    return low.startswith(("git+", "git://")) or ("@" in low.split("/", 1)[0] and ":" in low)


def script_deps(ctx, out: Outcome) -> dict | None:
    """npm runs the install scripts of every package in the tree: the dependencies that have one (package-lock.json's
    hasInstallScript, or the registry's for a fresh resolve - sources/npm.install_script_deps) are scanned like the
    packages the command names; their records carry `via`. Like _check_transitive, never raises and never turns a
    lookup failure into a card: what could not be checked is noted in the record."""
    parsed, osv_ok = ctx.parsed, ctx.osv_ok()
    names = [(n, s) for eco, n, s in getattr(parsed, "ecosystem_packages", []) if eco == "npm"]
    from_lock = getattr(parsed, "npm_lock_scripts", None)
    if not names and not from_lock:
        return None
    try:
        import time as _t
        from concurrent.futures import ThreadPoolExecutor, wait
        import scan_engine
        from sources import npm
        skip = {n for n, _ in names}
        if scan_engine.COMMAND_STOP.is_set():
            return {"notes": [scan_engine.COMMAND_STOP_NOTE]}
        tree: list = []
        off: list = []
        if from_lock is not None:
            found, notes = [d for d in from_lock if d["name"] not in skip], []
        else:
            found, notes = npm.install_script_deps(names, _t.monotonic() + NPM_TREE_SECONDS, skip, resolved=tree,
                                                   off_registry=off)
        _off_registry_records(out, off)
        malicious = _tree_malicious(ctx, out, tree, skip, osv_ok, notes)
        found = [d for d in found if (d["name"], d["version"]) not in malicious]      # already BLOCK: no scan needed
        if len(found) > NPM_SCRIPT_DEPS_MAX:
            notes.append(f"only {NPM_SCRIPT_DEPS_MAX} of {len(found)} dependencies with install scripts checked")
            found = found[:NPM_SCRIPT_DEPS_MAX]
        with_script = len(found)
        # releases published within recent_days, as PyPI's dependencies get (transitive.py): a hijacked release is
        # almost always a fresh one, and its code runs on import with or without an install script
        recent: list = []
        import transitive
        cfg = transitive.settings()
        if tree and cfg["max_npm_recent_scans"]:
            have = {(d["name"], d["version"]) for d in found} | set(malicious)
            recent, rnotes = npm.recent_releases(tree, cfg["recent_days"], _t.monotonic() + NPM_RECENT_SECONDS, skip)
            notes += rnotes
            recent = [d for d in recent if (d["name"], d["version"]) not in have]
            if len(recent) > cfg["max_npm_recent_scans"]:
                notes.append(f"only {cfg['max_npm_recent_scans']} of {len(recent)} recently published dependencies checked")
                recent = recent[:cfg["max_npm_recent_scans"]]
            for d in recent:
                d["recent"] = True
            found = found + recent
        scanned = 0
        if found:
            ex = ThreadPoolExecutor(min(4, len(found)))
            futures = [ex.submit(scan_engine.scan_npm_package, d["name"], d["version"]) for d in found]
            wait(futures, timeout=NPM_SCRIPT_DEPS_SECONDS)
            ex.shutdown(wait=False, cancel_futures=True)
            for d, fut in zip(found, futures):
                if not fut.done() or fut.exception() is not None or (not fut.result().features.fetch_ok
                                                                       and fut.result().verdict != "BLOCK"):
                    notes.append(f"{d['name']}@{d['version']} not checked")
                    continue                       # a BLOCK without the files (OSV lists it as malicious) is kept
                result = fut.result()              # judged as a package the command names, the ML included
                scanned += 1
                rec = package_record(d["name"], d["version"], result)
                rec["ecosystem"] = "npm"
                rec["via"] = clean(" → ".join(x for x in (d.get("via"), d["name"]) if x), 160)
                if d.get("recent"):
                    rec["recent_dependency"] = True
                else:
                    rec["install_script_dependency"] = True
                post_rules_into(rec, result, d["version"], osv_ok, None, None)
                out.add(rec, ctx.policy(rec, d["name"], d["version"], rec.get("verdict") or result.verdict), dependency=True)
        info = {"with_install_script": with_script, "recent": len(recent), "scanned": scanned, "from": "package-lock.json" if from_lock is not None else "registry",
                "notes": [clean(n, 160) for n in dict.fromkeys(notes)]}
        if from_lock is None:
            info["tree_osv_checked"] = len({(d["name"], d["version"]) for d in tree if d["name"] not in skip}) if osv_ok else 0
            info["tree_malicious"] = len(malicious)
        return info
    except Exception as e:
        return {"error": clean(f"{type(e).__name__}: {e}", 160)}


LOCK_MALICIOUS = Check("npm_lock", lambda p: bool(getattr(p, "npm_lock", None)), run_lock, lambda ctx: Outcome())
