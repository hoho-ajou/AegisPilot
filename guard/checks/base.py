"""
AegisPilot - what every per-source check shares.

A check (checks/<source>.py) takes the parsed install (install_parse.Parsed) and returns its records: one dict per
package / file / script it looked at (review_report.package_record shape) with the verdict after the post rules and the
allow / deny lists. guard_core.check_parsed runs the checks of the registry (checks/__init__.py) side by side and only
decides on what they return; adding a source = a module here and a line in the registry.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from review_report import clean, package_record, unscanned_record

POST_LABELS = {"new_package": "newly registered package", "typosquat": "possible typosquatting", "osv_unavailable": "vulnerability DB lookup failed",
               "new_risky_code": "risky code new in this version", "late_file": "file recently added to an old version",
               "fresh_release": "latest version, published within a day (supply chain attack risk)"}


@dataclass
class Outcome:
    """What one check found: [(record, verdict)] in a stable order, and report fields of its own ({"transitive": ...}).
    dependencies: records about what the named things pull in - they come after every check's own records, so the
    card leads with what the command names."""
    records: list = field(default_factory=list)
    dependencies: list = field(default_factory=list)
    report: dict = field(default_factory=dict)

    def add(self, rec: dict, verdict: str, dependency: bool = False) -> None:
        (self.dependencies if dependency else self.records).append((rec, verdict))

    def timed_out(self, name: str, version, ecosystem: str = "pypi") -> None:
        """A package the check did not finish within the command's budget: the same REVIEW as a scan that timed out
        (review_report.failure_kind "timeout": try once more, else tell the user)."""
        import scan_engine
        f = scan_engine.ScanFeatures(name=name, version=version, ecosystem=ecosystem,
                                     fetch_error="scan timed out (this command's scan time budget is used up)")
        self.add(package_record(name, version, scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [f"fetch/analysis failed: {f.fetch_error}"], f)),
                 "NEEDS_HUMAN_REVIEW")

    def unscanned(self, kind: str, text: str, reason: str) -> None:
        """A source the check could not read: a REVIEW that says so, never a silent pass."""
        self.add(unscanned_record({"kind": kind, "text": text, "reason": reason}), "NEEDS_HUMAN_REVIEW")

    def dependency_osv_failed(self, ecosystem: str, count: int) -> None:
        """OSV could not be asked (after its retry, osv_batch) whether the command's dependencies are known malicious
        releases: one REVIEW for the command that says so, never a silent pass."""
        rec = unscanned_record({"kind": "dependency_osv", "text": f"{count} dependencies", "ecosystem": ecosystem,
                                "reason": "could not check the dependencies against OSV's malicious-package records"})
        label = "dependency malware check failed"
        rec.update({"path": "the packages this command pulls in could not be looked up in OSV's malicious-package records",
                    "risk": "a dependency already known to be malicious may be installed",
                    "reason": "OSV did not answer (after a retry), so the dependencies are not known to be clean",
                    "benign_cases": "a temporary network or OSV outage: running the command again usually passes",
                    "headline": label})
        rec["evidence"][0]["label"] = label
        self.add(rec, "NEEDS_HUMAN_REVIEW", dependency=True)

    def dependencies_unfinished(self, ecosystem: str, error: bool = False) -> None:
        """The command's dependencies were not all looked at within the time limit: one REVIEW per ecosystem that says
        so, never a silent pass (one not looked at may be a known malicious release). error: the check stopped on an
        internal error instead."""
        if any((r.get("source") or {}).get("kind") in ("dependency_time", "dependency_error") and (r.get("ecosystem") or "pypi") == ecosystem
               for r, _ in self.dependencies):
            return
        rec = unscanned_record({"kind": "dependency_time", "text": "dependencies", "ecosystem": ecosystem,
                                "reason": "the dependencies were not all checked within the time limit"})
        label = "dependencies not fully checked"
        rec.update({"path": "some packages this command pulls in were not checked before the time limit",
                    "risk": "a malicious dependency may be installed",
                    "reason": "the dependency check reached its time limit",
                    "benign_cases": "a slow network or a very large dependency tree: running the command again is often "
                                    "faster, as finished scans are kept",
                    "headline": label})
        if error:
            rec["source"]["kind"] = "dependency_error"
            rec.update({"path": "the check of the packages this command pulls in stopped on an error",
                        "reason": "an internal error stopped the dependency check",
                        "benign_cases": "a passing failure, or a bug in the guard: run the command again"})
        rec["evidence"][0]["label"] = label
        self.add(rec, "NEEDS_HUMAN_REVIEW", dependency=True)

    def url_dependencies(self, name: str, version, features, via: str | None = None) -> None:
        """A PyPI package's own dependencies given as `dep @ <url>` outside PyPI (features.url_dependencies): pip
        installs what that address serves, so each is a REVIEW naming it - the same record as `pip install <url>`."""
        seen = set()
        for d in getattr(features, "url_dependencies", None) or []:
            if (d["name"], d["url"]) in seen:
                continue
            seen.add((d["name"], d["url"]))
            of = f"{name} {version}" if version else name
            rec = unscanned_record({"kind": "vcs_or_url", "text": f"{d['name']} @ {d['url']}",
                                    "reason": f"a dependency of {of} ({d['where']}) installed from this address, outside "
                                              f"PyPI: its code is not scanned"})
            rec["via"] = clean(" → ".join(x for x in (via or name, d["name"]) if x), 160)
            self.add(rec, "NEEDS_HUMAN_REVIEW", dependency=True)


@dataclass
class Check:
    """name: the source it covers; wants(parsed): anything for it in this command; run(ctx) -> Outcome;
    on_timeout(ctx) -> Outcome: what is recorded when it did not finish within the command's budget."""
    name: str
    wants: Callable
    run: Callable
    on_timeout: Callable


class Context:
    """What the checks of one install decision share: the parsed command, the project, the allow / deny lists, the
    scanner (guard_core.scan_packages - replaceable in tests), the budget, and one OSV reachability probe."""

    def __init__(self, parsed, project_dir: str, scan_packages, deadline: float):
        self.parsed, self.project_dir, self.scan_packages, self.deadline = parsed, project_dir, scan_packages, deadline
        try:
            from policy import decide, load
            self.pol, self.policy_decide = load(project_dir), decide
        except Exception:
            self.pol, self.policy_decide = None, None     # the policy stage is an addition; the scan verdict stands without it
        self._osv: dict = {}
        self._osv_done = threading.Event()
        self._osv_lock = threading.Lock()
        self._osv_started = False

    def start_osv(self) -> None:
        """Probe OSV once, beside the scans (post_rules.osv_reachable). Started only by checks that use OSV: a probe
        nobody waits for can still be inside SSL code when the interpreter exits, which crashed test runs."""
        with self._osv_lock:
            if self._osv_started:
                return
            self._osv_started = True

        def probe():
            try:
                from post_rules import osv_reachable
                self._osv["ok"] = osv_reachable()
            except Exception:
                self._osv["ok"] = False
            finally:
                self._osv_done.set()
        threading.Thread(target=probe, daemon=True).start()

    def osv_ok(self) -> bool:
        """Did OSV answer? The scans read an OSV error as "no vulnerability", so the post rules need to know."""
        self.start_osv()
        try:
            from post_rules import OSV_PROBE_TIMEOUT
        except Exception:
            OSV_PROBE_TIMEOUT = 10
        self._osv_done.wait(OSV_PROBE_TIMEOUT)
        return self._osv.get("ok", False)               # still running or failed: OSV did not answer in time

    def left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def policy(self, rec: dict, name: str, version, verdict: str) -> str:
        final = policy_into(rec, self.pol, self.policy_decide, name, version, verdict)
        if final == "BLOCK":                    # the command is refused: the scans still running stop (scan_engine)
            try:
                import scan_engine
                scan_engine.command_blocked()
            except Exception:
                pass
        return final

    def policy_peek(self, rec: dict, name: str, version, verdict: str) -> str:
        """The allow / deny lists on a version the guard only names (a replacement): no effect on the command."""
        return policy_into(dict(rec), self.pol, self.policy_decide, name, version, verdict)


FRESH_LABEL = POST_LABELS["fresh_release"]


def _hours_text(h) -> str:
    try:
        h = float(h)
    except (TypeError, ValueError):
        return "less than a day"
    return "less than an hour" if h < 1 else f"{int(h)} hour{'s' if int(h) != 1 else ''}"


def risky_code_into(rec: dict, fired: dict) -> None:
    """Evidence, headline and advice of post rule new_risky_code (a named package or a dependency)."""
    first = fired["signals"][0]
    where = f"{first['file']} ({first['detail']})"
    since = fired.get("since")
    rec["evidence"] = [{"rule": "new_risky_code", "label": "risky code new in this version",
                        "location": clean(where, 120),
                        "snippet": clean(f"not in the previous version {fired['previous']}" if not since else
                                         f"present since {since['version']} ({since['days']} days ago)", 80),
                        "count": len(fired["signals"])}] + [e for e in rec["evidence"] if e.get("rule") != "score"]
    rec["headline"] = "risky code new in this version"
    if fired.get("safe_version"):
        rec.setdefault("advice", {})["pin_version"] = clean(str(fired["safe_version"]), 40)
    rec["new_risky_code"] = {"previous": fired["previous"], "since": since, "safe_version": fired.get("safe_version"),
                             "signals": [{k: clean(str(h[k]), 120) for k in ("kind", "file", "detail")} for h in fired["signals"][:5]]}


def post_rules_into(rec: dict, result, version, osv_ok: bool, vdiff, late) -> None:
    """The rules applied after the scan (post_rules.py, only ever ALLOW -> REVIEW) and their evidence in the record."""
    try:                                       # rules applied after the scan (post_rules.py): only ever ALLOW -> REVIEW
        from post_rules import apply as post_apply
        new_verdict, fired = post_apply(result, version, osv_ok, vdiff, late)
    except Exception:
        new_verdict, fired = result.verdict, None
    if fired:
        was = result.verdict
        result.verdict = new_verdict
        rec["verdict"] = new_verdict
        names = [fired["rule"]] if new_verdict == "BLOCK" else list(rec.get("verdict_rules") or []) + [fired["rule"]]
        rec["verdict_rules"] = list(dict.fromkeys(names))
        if fired["rule"] == "known_malicious":
            rec["evidence"] = [{"rule": "known_malicious", "label": "known malicious version", "location": ", ".join(fired["ids"]),
                                "snippet": "", "count": len(fired["ids"])}] + [e for e in rec["evidence"] if e.get("rule") != "score"]
            rec["headline"] = "known malicious version"
            rec["malicious_ids"] = fired["ids"]
        if fired["rule"] == "typosquat":
            rec["headline"] = "possible typosquatting"
            rec.setdefault("advice", {})["typosquat_of"] = fired["of"]
            if not any(e.get("rule") == "typosquat" for e in rec["evidence"]):
                rec["evidence"] = [{"rule": "typosquat", "label": "possible typosquatting", "location": f"name similar to '{fired['of']}'",
                                    "snippet": "", "count": 1}] + rec["evidence"]
        if fired["rule"] == "new_risky_code":
            risky_code_into(rec, fired)
        if fired["rule"] == "late_file":
            rec["evidence"] = [{"rule": "late_file", "label": "file recently added to an old version",
                                "location": clean(fired["file"], 120),
                                "snippet": clean(f"added to the version released {fired['release_date']}, {fired['added_days_after']} days later ({fired['added_days_ago']} days ago)", 80),
                                "count": 1}] + [e for e in rec["evidence"] if e.get("rule") != "score"]
            rec["headline"] = "file recently added to an old version"
            rec["late_file"] = {k: fired.get(k) for k in ("file", "release_date", "added_days_after", "added_days_ago")}
            if fired.get("safe_version"):
                rec.setdefault("advice", {})["pin_version"] = clean(str(fired["safe_version"]), 40)
        if fired["rule"] == "fresh_release":
            ev = {"rule": "fresh_release", "label": FRESH_LABEL, "location": f"published {_hours_text(fired['hours'])} ago",
                  "snippet": "", "count": 1}
            others = [e for e in rec["evidence"] if e.get("rule") != "score"]
            if was == "ALLOW":                            # the release's age is the reason
                rec["evidence"] = [ev] + others
                rec["headline"] = FRESH_LABEL
            else:                                         # already a REVIEW: keep its lead, add the age next to it
                rec["evidence"] = others[:1] + [ev] + others[1:]
            rec["release_age_hours"] = fired["hours"]
            f = getattr(result, "features", None)
            settled = getattr(f, "settled_version", None)
            if settled:
                adv = rec.setdefault("advice", {})
                adv["pin_version"] = clean(str(settled), 40)
                adv["pin_ecosystem"] = "npm" if (rec.get("ecosystem") or getattr(f, "ecosystem", "pypi")) == "npm" else "pypi"
        if fired["rule"] == "osv_unavailable":
            rec["evidence"] = [{"rule": "osv_unavailable", "label": "vulnerability DB lookup failed", "location": "OSV",
                                "snippet": "", "count": 1}] + [e for e in rec["evidence"] if e.get("rule") != "score"]
            rec["headline"] = "vulnerability DB lookup failed"
        if fired["rule"] == "new_package":
            rec["evidence"] = [{"rule": "new_package", "label": "newly registered package", "location": f"first published on PyPI {fired['days']} days ago",
                                "snippet": "", "count": 1}] + [e for e in rec["evidence"] if e.get("rule") != "score"]
            rec["headline"] = "newly registered package"
            rec["new_package_days"] = fired["days"]


def policy_into(rec: dict, pol, policy_decide, name: str, version, verdict: str) -> str:
    """The allow / deny lists (policy.py) applied to one package record; returns the verdict after them."""
    if pol is not None:
        try:
            verdict, note = policy_decide(pol, name, rec.get("version") or version, verdict)
        except Exception:
            note = None
        if note:
            rec["policy"] = note
            if note["action"] == "deny":
                rec["verdict"] = "BLOCK"
                rec["verdict_rules"] = ["policy_deny"]
                rec["evidence"] = [{"rule": "policy_deny", "label": "package denied by policy", "location": f"{note['source']} policy",
                                    "snippet": note["reason"], "count": 1}] + rec["evidence"]
                rec["headline"] = "package denied by policy"
            elif note["action"] == "allow":
                rec["verdict"] = "ALLOW"
    return verdict


def internal_package(rec: dict, result, parsed) -> bool:
    """A package that is not on the public registry while the person's own index is in use: a company package (installed
    from that index, which the person chose). Recorded, not flagged."""
    if not getattr(parsed, "trusted_indexes", None) or getattr(result.features, "fetch_ok", True):
        return False
    from review_report import failure_kind
    if failure_kind(result.features.fetch_error) != "not_found":
        return False
    rec["internal_index"] = {"indexes": [clean(u, 120) for u in parsed.trusted_indexes[:3]],
                             "note": "name not in the public registry: treated as a package from an in-house index a person set up (code not scanned)"}
    rec["verdict"] = "ALLOW"
    return True


def check_replacements(ctx, out: Outcome, osv_ok: bool) -> None:
    """The exact version the guard names instead of each held package (review_report.suggested_version: a fixed
    version, the newest one over a day old, the previous one) is scanned now: the message then says whether it passes,
    and a rerun with it reuses the ALLOW from the cache. A replacement held too is shown with its own rules (the agent
    or the person decides with both reasons at hand); one blocked too is not offered. Never raises."""
    try:
        import re
        import scan_engine
        from review_report import package_record, suggested_version, verdict_rule_names
        todo = []
        for rec, verdict in list(out.records) + list(out.dependencies):
            adv = rec.get("advice") or {}
            if verdict == "ALLOW" or rec.get("command_stopped") or adv.get("nearest_version") or adv.get("typosquat_of"):
                continue
            sugg = suggested_version(rec)
            m = re.fullmatch(r'"?(.+?)(==|@)([0-9][0-9A-Za-z.+!-]{0,40})"?', sugg[0]) if sugg else None
            if not m or m.group(1) != rec.get("package"):
                continue                                  # a range or another package: nothing exact to scan
            todo.append((rec, rec.get("ecosystem") or "pypi", m.group(1), m.group(3)))
        todo = todo[:REPLACEMENTS_MAX]
        if not todo:
            return
        scanned = scan_engine.scan_replacements([(eco, name, v) for _r, eco, name, v in todo], seconds=ctx.left() - FINISH_SECONDS)
        for (rec, eco, name, v), res in zip(todo, scanned):
            if res.verdict != "BLOCK" and getattr(res.features, "fetch_error", None):
                continue                                  # could not be checked: offered as before, unchecked
            check = package_record(name, v, res)
            post_rules_into(check, res, v, osv_ok, None, None)
            final = ctx.policy_peek(check, name, v, check.get("verdict") or res.verdict) if hasattr(ctx, "policy_peek") \
                else (check.get("verdict") or res.verdict)
            rec.setdefault("advice", {})["replacement"] = {"version": v, "verdict": final, "rules": verdict_rule_names(check)}
    except Exception:
        pass


def check_nearest(ctx, out, scanned: list, osv_ok: bool) -> None:
    """A version that is not on the registry: the nearest one that is (scan_engine.pypi_nearest_version, sources/npm
    nearest_version) is scanned now, so the card offers a version already checked - with its own verdict and rules when
    that one is held too. scanned: (ecosystem, name, result) of the packages the command names, in the order of out.records."""
    todo = [(rec, eco, name, result.features.nearest_version) for (rec, _v), (eco, name, result)
            in zip(out.records, scanned) if getattr(result.features, "nearest_version", None)]
    if not todo:
        return
    try:
        from review_report import verdict_rule_names
        import scan_engine                           # a version only named: not stopped by the command's BLOCK
        checked = scan_engine.scan_replacements([(eco, name, near) for _r, eco, name, near in todo], seconds=ctx.left() - FINISH_SECONDS)
    except Exception:
        return
    for (rec, eco, name, near), res in zip(todo, checked):
        if res.verdict != "BLOCK" and getattr(res.features, "fetch_error", None):
            rec.setdefault("advice", {})["nearest_version"] = clean(str(near), 40)      # offered, but not as checked
            continue
        check = package_record(name, near, res)
        if eco != "pypi":
            check["ecosystem"] = eco
        post_rules_into(check, res, near, osv_ok, None, None)
        adv = rec.setdefault("advice", {})
        adv["nearest_version"] = clean(str(near), 40)
        adv["nearest_verdict"] = check.get("verdict") or res.verdict
        adv["nearest_rules"] = verdict_rule_names(check)


FINISH_SECONDS = 5          # kept from the command's budget to report what was found: a check past it reports nothing
REPLACEMENTS_MAX = 10           # replacement versions scanned per command (each held package has at most one)
