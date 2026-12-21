"""
AegisPilot - checks that only npm needs:

  lock_malicious   every release in package-lock.json against OSV's malicious-packages records (npm installs, and runs
                   the install scripts of, the whole locked tree)
  script_deps      stage 7 (dependencies) of checks/ecosystems.py: the dependencies of the tree npm installs (the
                   registry's resolve, or package-lock.json) that can hide code - those with install scripts, and those
                   published within transitive recent_days - scanned like named packages and recorded with `via`
                   (post.json transitive all_ages 1 scans the whole tree instead). For a fresh resolve the whole
                   resolved tree also goes to OSV in one batch (what lock_malicious does for a lock)

The named npm packages themselves are checks/ecosystems.py.
"""
from __future__ import annotations

from checks.base import Check, Outcome, post_rules_into
from review_report import clean, package_record, unscanned_record

NPM_TREE_SECONDS = 20            # resolving an npm dependency tree from the registry
NPM_SCRIPT_DEPS_MAX = 5000       # dependencies with install scripts scanned per command: only a bomb limit (2026-12-15)
NPM_RECENT_SECONDS = 30          # reading the publish times of recently changed dependencies
NPM_OSV_SECONDS = 35             # the OSV batch of the tree, with its retry in pieces (osv_batch)


def scan_seconds() -> float:
    import transitive
    cfg = transitive.settings()
    return float(cfg["budget_seconds"])


def stage_seconds() -> float:
    """How long checks/ecosystems.py waits for this stage: tree, OSV batch, publish times and the scans."""
    return NPM_TREE_SECONDS + NPM_OSV_SECONDS + NPM_RECENT_SECONDS + scan_seconds()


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
    pairs = list(dict.fromkeys((d["name"], d["version"]) for d in tree if (d["name"], d["version"]) not in skip))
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
    """A dependency given as a tarball URL or a git repository, on github / gitlab / bitbucket too (sources/npm
    off_registry_source, hosted_git_source): npm downloads and installs it - its install scripts too - but it is not on
    the registry, so nothing here scans it. A REVIEW naming it (dependency-confusion stubs hide the payload this way:
    `"ltidisafe": "https://<bucket>/ltidisafe-3.6.5.tgz"`; taken-over packages added an optional dependency on a
    GitHub commit)."""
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
    from sources import npm
    return (low.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:"))
            or ("@" in low.split("/", 1)[0] and ":" in low) or bool(npm._GH_SHORTHAND.match(str(spec).strip())))


def script_deps(ctx, out: Outcome) -> dict | None:
    import time
    t = time.perf_counter()
    try:
        return _script_deps(ctx, out)
    finally:
        out.report.setdefault("dependency_seconds", []).append({"check": "npm", "seconds": round(time.perf_counter() - t, 3)})


def _script_deps(ctx, out: Outcome) -> dict | None:
    """The dependencies npm installs, scanned like the packages the command names (the ML included); their records carry
    `via`: those with install scripts (package-lock.json's hasInstallScript, or the registry's; up to
    NPM_SCRIPT_DEPS_MAX), then those published within recent_days (newest first, up to max_npm_recent_scans), in
    budget_seconds. With transitive all_ages every one of the tree or of package-lock.json, the rest after those, up
    to max_scans. A scan not finished in time is a review that says so. Never raises: what could not be checked is
    noted in the record."""
    parsed, osv_ok = ctx.parsed, ctx.osv_ok()
    names = [(n, s) for eco, n, s in getattr(parsed, "ecosystem_packages", []) if eco == "npm"]
    from_lock = getattr(parsed, "npm_lock_scripts", None)
    if not names and not from_lock:
        return None
    try:
        import time as _t
        import scan_engine
        import scan_parallel
        import transitive
        from sources import npm
        cfg = transitive.settings()
        every = bool(cfg["all_ages"])
        skip: set = set()                  # (name, version) the command itself installs, scanned as named packages: the
        #                                    same name at another version is another copy in node_modules
        if scan_engine.COMMAND_STOP.is_set():
            return {"notes": [scan_engine.COMMAND_STOP_NOTE]}
        tree: list = []
        off: list = []
        if from_lock is not None:          # with all_ages every locked entry, "script" saying which have install scripts
            named = {n for n, _ in names}
            skip = {(n, str(s)) for n, s in names}
            found, notes = [d for d in from_lock if (d["name"], d["version"]) not in skip
                            and (d.get("via") or d["name"] not in named)], []        # a top-level entry is the named one
            found.sort(key=lambda d: not d.get("script", True))           # install scripts first (a stable sort)
        else:
            found, notes = npm.install_script_deps(names, _t.monotonic() + NPM_TREE_SECONDS, skip, resolved=tree,
                                                   off_registry=off)
            skip = {(d["name"], d["version"]) for d in tree if not d.get("via")}
            found = [d for d in found if (d["name"], d["version"]) not in skip]
        _off_registry_records(out, off)
        if npm.TREE_TIME_NOTE in notes:
            out.dependencies_unfinished("npm")
        malicious = _tree_malicious(ctx, out, tree, skip, osv_ok, notes)
        found = [d for d in found if (d["name"], d["version"]) not in malicious]      # already BLOCK: no scan needed
        with_script = sum(1 for d in found if d.get("script", True))
        if not every and len(found) > NPM_SCRIPT_DEPS_MAX:
            notes.append(f"only {NPM_SCRIPT_DEPS_MAX} of {len(found)} dependencies with install scripts checked")
            found = found[:NPM_SCRIPT_DEPS_MAX]
        # releases published within recent_days, as PyPI's dependencies get (transitive.py): a hijacked release is
        # almost always a fresh one, and its code runs on import with or without an install script
        recent: list = []
        if tree and (every or cfg["max_npm_recent_scans"]):
            have = {(d["name"], d["version"]) for d in found} | set(malicious)
            recent, rnotes = npm.recent_releases(tree, cfg["recent_days"], _t.monotonic() + NPM_RECENT_SECONDS, skip)
            notes += rnotes
            if npm.DATES_TIME_NOTE in rnotes:      # a release under recent_days old may be among them, not scanned
                out.dependencies_unfinished("npm")
            recent = [d for d in recent if (d["name"], d["version"]) not in have]
            if not every and len(recent) > cfg["max_npm_recent_scans"]:
                notes.append(f"only {cfg['max_npm_recent_scans']} of {len(recent)} recently published dependencies checked")
                recent = recent[:cfg["max_npm_recent_scans"]]
            for d in recent:
                d["recent"] = True
            found = found + recent
        if every:                          # zero trust: the rest of the tree too, whatever its age
            have = {(d["name"], d["version"]) for d in found} | set(malicious)
            for d in tree:
                key = (d["name"], d["version"])
                if key not in skip and key not in have:
                    have.add(key)
                    found.append({**d, "script": False})
            if len(found) > cfg["max_scans"]:
                notes.append(f"only {cfg['max_scans']} of {len(found)} dependencies checked: the rest got the OSV check only")
                found = found[:cfg["max_scans"]]
        scanned = 0
        if found:                          # processes, like PyPI's dependencies (scan_parallel)
            # each also compared with its previous release in the same worker (vdiff_run, npm_version_diff)
            results = scan_parallel.scan_packages([(d["name"], d["version"], "npm") for d in found], budget=scan_seconds(),
                                                  diff={(d["name"], d["version"]) for d in found})
            for d, result in zip(found, results):
                timed_out = str(result.features.fetch_error or "").startswith("scan timed out")
                if not every and not result.features.fetch_ok and result.verdict != "BLOCK" and not timed_out:
                    notes.append(f"{d['name']}@{d['version']} not checked")
                    continue                       # a BLOCK without the files (OSV lists it as malicious) is kept
                scanned += result.features.fetch_ok  # judged as a package the command names, the ML included; one
                rec = package_record(d["name"], d["version"], result)     # not scanned in time is a review
                rec["ecosystem"] = "npm"
                rec["via"] = clean(" → ".join(x for x in (d.get("via"), d["name"]) if x), 160)
                if d.get("script", True) and not d.get("recent"):
                    rec["install_script_dependency"] = True
                elif d.get("recent"):
                    rec["recent_dependency"] = True
                post_rules_into(rec, result, d["version"], osv_ok, getattr(result, "vdiff", None), None)
                if rec.get("new_risky_code") and (rec.get("advice") or {}).get("pin_version"):
                    rec["advice"]["pin_ecosystem"] = "npm"
                    rec["advice"]["pin_dependency"] = True      # not in the command: added to it
                out.add(rec, ctx.policy(rec, d["name"], d["version"], rec.get("verdict") or result.verdict), dependency=True)
        info = {"with_install_script": with_script, "recent": len(recent), "scanned": scanned, "from": "package-lock.json" if from_lock is not None else "registry",
                "notes": [clean(n, 160) for n in dict.fromkeys(notes)]}
        if every:
            info["all_ages"] = True
            info["selected"] = len(found)
        if from_lock is None:
            info["tree_osv_checked"] = len({(d["name"], d["version"]) for d in tree} - skip) if osv_ok else 0
            info["tree_malicious"] = len(malicious)
        return info
    except Exception as e:
        return {"error": clean(f"{type(e).__name__}: {e}", 160)}


def _lock_timeout(ctx) -> Outcome:
    out = Outcome()
    out.dependencies_unfinished("npm")
    return out


LOCK_MALICIOUS = Check("npm_lock", lambda p: bool(getattr(p, "npm_lock", None)), run_lock, _lock_timeout)
