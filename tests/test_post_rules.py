"""Rules after the scan (run: python3 tests/test_post_rules.py): known malicious releases, typosquats, new risky code,
late files, OSV outages. A project first published < 30 days ago is not a reason by itself."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

IMPL = Path(__file__).resolve().parents[1] / "guard"


def hook(project: Path, command: str, ages: dict, mode="auto", osv_ok=True, vdiff=None, late=None):
    patch = f"""
import scan_engine
from scan_engine import ScanFeatures, Verdict
AGES = {json.dumps(ages)}
def fake(pkgs, *a, **k):
    out = []
    for n, v in pkgs:
        f = ScanFeatures(name=n, version=v, resolved_version=v or "1.0", fetch_ok=True)
        f.package_age_days = AGES.get(n)
        out.append(Verdict("BLOCK" if n == "bad" else "ALLOW", 0.1, ["t"], f))
    return out
scan_engine.scan_packages = fake
import post_rules
post_rules.osv_reachable = lambda *a, **k: {osv_ok!r}
import version_diff
VDIFF = {(vdiff or {})!r}
version_diff.check = lambda n, v, *a, **k: VDIFF.get(n)
LATE = {(late or {})!r}
version_diff.late_file = lambda meta, v, *a, **k: LATE.get((meta.get("info") or {{}}).get("name"))
from sources import pypi
pypi.metadata = lambda n: {{"info": {{"name": n}}, "releases": {{}}}}
"""
    import shutil
    shutil.rmtree(project / ".aegis" / "cache", ignore_errors=True)   # each call a fresh decision (no reuse, no "as is")
    shutil.rmtree(Path.home() / ".aegis" / "cache", ignore_errors=True)
    code = f"import sys, runpy\nsys.path.insert(0, {str(IMPL)!r})\n{patch}\nrunpy.run_path({str(IMPL / 'hooks/pretooluse_check.py')!r}, run_name='__main__')\n"
    ev = {"tool_name": "Bash", "cwd": str(project), "tool_input": {"command": command}}
    r = subprocess.run([sys.executable, "-c", code], input=json.dumps(ev), capture_output=True, text=True, timeout=60,
                       env={**os.environ, "AEGIS_MODE": mode, "AEGIS_SYSTEM_POLICY": str(project / "none.json")})
    out = json.loads(r.stdout)["hookSpecificOutput"] if r.stdout.strip() else None
    return out, json.loads((project / ".aegis/last_review.json").read_text())


with tempfile.TemporaryDirectory() as t:
    p = Path(t)
    out, rec = hook(p, "pip install fastjsonx==0.1", {"fastjsonx": 3})             # 3 days old, nothing else: passes
    assert out is None and rec["packages"][0]["verdict"] == "ALLOW", (out, rec["packages"][0])
    assert hook(p, "pip install fastjsonx==0.1", {"fastjsonx": 3}, mode="user")[0] is None
    assert hook(p, "pip install requests", {"requests": 5000})[0] is None              # an old project: unchanged
    assert hook(p, "pip install oldpkg", {"oldpkg": 30.5})[0] is None                  # boundary: 30 days and older pass
    out, rec = hook(p, "pip install bad==1.0", {"bad": 2})                              # BLOCK stays BLOCK (never lowered)
    assert out["permissionDecision"] == "deny" and rec["packages"][0]["verdict"] == "BLOCK"
    (p / ".aegis/policy.json").write_text(json.dumps({"allow": [{"package": "fastjsonx", "version": "0.1", "approver": "team lead"}]}))
    assert hook(p, "pip install fastjsonx==0.1", {"fastjsonx": 3})[0] is None          # a person's allow-list entry wins
# known malicious release: BLOCK, even when the release was deleted from PyPI (OSV still knows it)
sys.path.insert(0, str(IMPL))
import post_rules as PR  # noqa: E402
import scan_engine as se  # noqa: E402
orig = se.query_osv
se.query_osv = lambda n, v: [{"id": "MAL-2025-6794", "summary": "Malicious code in num2words (PyPI)"}] if (n, v) == ("num2words", "0.5.15") else []
try:
    gone = se.Verdict("NEEDS_HUMAN_REVIEW", 0.5, ["x"], se.ScanFeatures(name="num2words", version="0.5.15", fetch_error="version 0.5.15 not on PyPI"))
    assert PR.apply(gone, "0.5.15") == ("BLOCK", {"rule": "known_malicious", "ids": ["MAL-2025-6794"]})
    ok = se.Verdict("ALLOW", 0.0, [], se.ScanFeatures(name="num2words", version="0.5.14", fetch_ok=True))
    assert PR.apply(ok, "0.5.14") == ("ALLOW", None)
    takeover = se.ScanFeatures(name="ctx", version="0.2.6", fetch_ok=True)
    takeover.osv_vulns = [{"id": "PYSEC-2022-199", "summary": "", "details": "The ctx hosted project on PyPI was taken over via user account compromise"}]
    assert PR.apply(se.Verdict("NEEDS_HUMAN_REVIEW", 0.4, [], takeover)) == ("NEEDS_HUMAN_REVIEW", None)   # no MAL- record
    plain = se.ScanFeatures(name="pyyaml", version="5.3.1", fetch_ok=True)
    plain.osv_vulns = [{"id": "GHSA-8q59-q68h-6hv4", "summary": "Improper Input Validation in PyYAML"}]
    assert PR.apply(se.Verdict("BLOCK", 0.6, [], plain)) == ("BLOCK", None)            # an ordinary CVE is not "malicious"
finally:
    se.query_osv = orig
# typosquat alone -> REVIEW, except long-established projects and separator/case-only differences
def squat(name, pop, d, age):
    f = se.ScanFeatures(name=name, version="1.0", fetch_ok=True)
    f.min_edit_distance, f.closest_popular_name, f.package_age_days = d, pop, age
    return PR.apply(se.Verdict("ALLOW", 0.15, [], f))
assert squat("requets", "requests", 1, 3) == ("NEEDS_HUMAN_REVIEW", {"rule": "typosquat", "of": "requests"})
assert squat("requets", "requests", 1, 400)[0] == "NEEDS_HUMAN_REVIEW"
assert squat("grequests", "requests", 1, 5269) == ("ALLOW", None)                      # 14-year-old project
assert squat("typing_extensions", "typing-extensions", 1, 3000) == ("ALLOW", None)
assert squat("typing_ext", "typing-ext", 1, 400) == ("ALLOW", None)                     # only separators differ
assert squat("reqeusts", "requests", 2, 100) == ("NEEDS_HUMAN_REVIEW", {"rule": "typosquat", "of": "requests"})   # 2 edits on a long name
assert squat("mcp", "pip", 2, 400) == ("ALLOW", None)                                   # short names need 1 edit
with tempfile.TemporaryDirectory() as t:
    p = Path(t)
    out, rec = hook(p, "pip install oldpkg==2.0", {"oldpkg": 900}, osv_ok=False)
    assert out and out["permissionDecision"] == "deny" and "vulnerability DB" in out["permissionDecisionReason"], out
    assert rec["packages"][0]["evidence"][0]["rule"] == "osv_unavailable"
    assert "once more" not in out["permissionDecisionReason"] and "tried 3 times" in out["permissionDecisionReason"], out
    out, rec = hook(p, "pip install oldpkg==2.0", {"oldpkg": 900}, osv_ok=True)
    assert out is None or out.get("permissionDecision") == "allow", out
# risky code new in this release: REVIEW, the agent pins the release before
with tempfile.TemporaryDirectory() as t:
    p = Path(t)
    vd = {"oldpkg": {"previous": "1.9", "safe_version": "1.9", "since": None,
                     "signals": [{"kind": "import_time", "file": "oldpkg/__init__.py", "detail": "subprocess.Popen"}]}}
    out, rec = hook(p, "pip install oldpkg==2.0", {"oldpkg": 900}, vdiff=vd)
    assert out and out["permissionDecision"] == "deny", out
    reason = out["permissionDecisionReason"]
    assert "new_risky_code: risky code new in this version" in reason and "suggested: oldpkg==1.9 (the previous version)" in reason, reason
    pkg = rec["packages"][0]
    assert pkg["evidence"][0]["rule"] == "new_risky_code" and pkg["new_risky_code"]["previous"] == "1.9"
    from scan_engine import ScanFeatures, Verdict
    f = ScanFeatures(name="x", version="2.0", fetch_ok=True); f.package_age_days = 900
    assert PR.apply(Verdict("NEEDS_HUMAN_REVIEW", 0.3, [], f), "2.0", vdiff=vd["oldpkg"])[1]["rule"] == "new_risky_code"
    assert PR.apply(Verdict("BLOCK", 0.7, [], f), "2.0", vdiff=vd["oldpkg"]) == ("BLOCK", None)
    vd["oldpkg"]["safe_version"] = "1.9; rm -rf /"                  # never reaches the instruction unvalidated
    out, rec = hook(p, "pip install oldpkg==2.0", {"oldpkg": 900}, vdiff=vd)
    assert "rm -rf" not in out["permissionDecisionReason"] and "suggested:" not in out["permissionDecisionReason"], out  # an invalid version is not offered
# a file added to an old release recently: REVIEW, pin the release before
with tempfile.TemporaryDirectory() as t:
    p = Path(t)
    lf = {"oldpkg": {"file": "oldpkg-2.0-py3-none-any.whl", "release_date": "2024-01-02", "added_days_after": 700,
                     "added_days_ago": 2, "safe_version": "1.9"}}
    out, rec = hook(p, "pip install oldpkg==2.0", {"oldpkg": 900}, late=lf)
    assert out and out["permissionDecision"] == "deny" and "late_file: file recently added to an old version" in out["permissionDecisionReason"], out
    assert "suggested: oldpkg==1.9" in out["permissionDecisionReason"]
    assert rec["packages"][0]["evidence"][0]["rule"] == "late_file" and rec["packages"][0]["late_file"]["added_days_ago"] == 2
# the score is the scanner's weighted sum and is not moved by these rules
with tempfile.TemporaryDirectory() as t:
    p = Path(t)
    _, rec = hook(p, "pip install fastjsonx==0.1 bad==1.0", {"fastjsonx": 3, "bad": 900})
    by = {r["package"]: r for r in rec["packages"]}
    assert by["fastjsonx"]["score"] == 0.1 and by["bad"]["score"] == 0.1 and "raw_score" not in by["fastjsonx"], by
# OSV unreachable during the scan: ALLOW with no OSV record -> REVIEW, nothing else changes
def clean(verdict="ALLOW", vulns=None):
    f = se.ScanFeatures(name="six", version="1.16.0", fetch_ok=True)
    f.package_age_days, f.osv_vulns = 5000, vulns or []
    return se.Verdict(verdict, 0.05, [], f)
assert PR.apply(clean(), "1.16.0", osv_ok=False) == ("NEEDS_HUMAN_REVIEW", {"rule": "osv_unavailable"})
assert PR.apply(clean(), "1.16.0", osv_ok=True) == ("ALLOW", None)
assert PR.apply(clean("BLOCK"), "1.16.0", osv_ok=False) == ("BLOCK", None)
import urllib.request as _u
_orig = _u.urlopen
try:
    def _down(*a, **k):
        raise OSError("network down")
    _u.urlopen = _down
    assert PR.osv_reachable(timeout=1) is False
    class _Empty:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, *a): return b"{}"
    _u.urlopen = lambda *a, **k: _Empty()                 # a proxy answering 200 with nothing: not trusted
    assert PR.osv_reachable(timeout=1) is False
finally:
    _u.urlopen = _orig
print("post_rules: all cases passed")
# only a MAL- record is "malicious": electron < 15.5.0 was blocked for the text of an ordinary advisory
assert PR.malicious_ids([
    {"id": "GHSA-77xc-hjv8-ww97", "summary": "AutoUpdater module fails to validate certain nested components of the bundle",
     "details": "update packages that pass the code signing validation check but contain malicious code in some components"},
    {"id": "GHSA-pjwm-rvh2-c87w", "summary": "Embedded malware in ua-parser-js", "database_specific": {"cwe_ids": ["CWE-506"]}},
    {"id": "MAL-2025-6794"}]) == ["MAL-2025-6794"]
# a version published within the last day: REVIEW whatever the scan found (direct packages and dependencies)
from datetime import datetime, timedelta, timezone  # noqa: E402
from checks import base as _base  # noqa: E402
_now = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)
_meta = {"releases": {"2.0": [{"upload_time_iso_8601": "2026-11-10T09:00:00Z"}, {"upload_time_iso_8601": "2026-11-10T11:00:00Z"}],
                      "1.0": [{"upload_time_iso_8601": "2026-01-01T00:00:00Z"}], "3.0": [{"upload_time_iso_8601": "2026-11-10T11:30:00Z", "yanked": True}]}}
assert se.pypi_release_age_hours(_meta, "2.0", _now) == 3.0                 # the first file of the version counts
assert se.pypi_release_age_hours(_meta, "1.0", _now) > 24 and se.pypi_release_age_hours(_meta, "3.0", _now) is None


def _fresh(hours, verdict="ALLOW"):
    f = se.ScanFeatures(name="pkg", version="2.0", fetch_ok=True)
    f.release_age_hours = hours
    return se.Verdict(verdict, 0.1, [], f)


assert PR.apply(_fresh(3.0)) == ("NEEDS_HUMAN_REVIEW", {"rule": "fresh_release", "hours": 3.0})
assert PR.apply(_fresh(24.0)) == ("ALLOW", None) and PR.apply(_fresh(None)) == ("ALLOW", None)
assert PR.apply(_fresh(3.0, "BLOCK")) == ("BLOCK", None)                     # never lowers a BLOCK
rec = {"evidence": [], "verdict": "ALLOW"}
_base.post_rules_into(rec, _fresh(3.0), "2.0", True, None, None)
assert rec["verdict"] == "NEEDS_HUMAN_REVIEW" and rec["headline"].startswith("latest version, published within a day"), rec
assert rec["evidence"][0]["location"] == "published 3 hours ago" and rec["release_age_hours"] == 3.0
rec = {"evidence": [{"rule": "osv", "label": "known vulnerability"}], "verdict": "NEEDS_HUMAN_REVIEW", "headline": "known vulnerability"}
_base.post_rules_into(rec, _fresh(0.5, "NEEDS_HUMAN_REVIEW"), "2.0", True, None, None)
assert rec["headline"] == "known vulnerability" and [e["rule"] for e in rec["evidence"]] == ["osv", "fresh_release"], rec
assert rec["evidence"][1]["location"] == "published less than an hour ago"
# npm: the abbreviated document's `modified` answers for old packages; the full document only when it changed today
from sources import npm as _npm  # noqa: E402
_calls = []
_orig = _u.urlopen
try:
    class _Doc:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, *a): return json.dumps({"time": {"4.1.0": "2026-11-10T10:00:00Z"}}).encode()
    _u.urlopen = lambda *a, **k: (_calls.append(a), _Doc())[1]
    assert _npm.release_age_hours("left", "4.1.0", {"modified": "2026-10-01T00:00:00Z"}, _now) > 24 and not _calls
    assert _npm.release_age_hours("left", "4.1.0", {"modified": "2026-11-10T10:00:00Z"}, _now) == 2.0 and len(_calls) == 1
finally:
    _u.urlopen = _orig
# the fix for a fresh release: the newest earlier version past the limit (not yanked, no pre-release for a final release)
_m2 = {"releases": {"1.44.2": [{"upload_time_iso_8601": "2026-11-10T09:00:00Z"}],
                    "1.44.2rc1": [{"upload_time_iso_8601": "2026-11-08T00:00:00Z"}],
                    "1.44.1": [{"upload_time_iso_8601": "2026-11-08T00:00:00Z"}],
                    "1.44.0": [{"upload_time_iso_8601": "2026-11-01T00:00:00Z"}],
                    "1.43.9": [{"upload_time_iso_8601": "2026-10-01T00:00:00Z", "yanked": True}],
                    "1.45.0": [{"upload_time_iso_8601": "2026-10-01T00:00:00Z"}]}}
assert se.pypi_settled_version(_m2, "1.44.2", 24, _now) == "1.44.1"
_m2["releases"]["1.44.1"][0]["upload_time_iso_8601"] = "2026-11-10T00:00:00Z"       # also under a day: one further back
assert se.pypi_settled_version(_m2, "1.44.2", 24, _now) == "1.44.0"
assert se.pypi_settled_version(_m2, "1.44.0", 24, _now) is None                       # nothing older that is not yanked
_npm._TIMES["fx"] = {"2.1.0": "2026-11-10T10:00:00Z", "2.0.5": "2026-11-01T00:00:00Z", "2.0.4": "2026-10-01T00:00:00Z",
                     "2.1.0-beta": "2026-10-20T00:00:00Z", "1.9.0": "2026-09-01T00:00:00Z"}
_nm = {"versions": {v: {} for v in _npm._TIMES["fx"]}, "dist-tags": {"latest": "2.1.0"}}
assert _npm.settled_version("fx", None, "2.1.0", _nm, 24, _now) == "2.0.5"
assert _npm.settled_version("fx", "^2.0.0", "2.1.0", _nm, 24, _now) == "2.0.5"
assert _npm.settled_version("fx", "^2.1.0", "2.1.0", _nm, 24, _now) is None           # nothing earlier fits the range
assert _npm.settled_version("fx", "2.1.0", "2.1.0", _nm, 24, _now) == "2.0.5"         # an exact pin: any earlier version
# the record carries it, and the card / the agent's instruction name the exact command
_ff = _fresh(3.0)
_ff.features.settled_version = "1.9"
rec = {"package": "pkg", "evidence": [], "verdict": "ALLOW"}
_base.post_rules_into(rec, _ff, None, True, None, None)
assert rec["advice"]["pin_version"] == "1.9" and rec["advice"]["pin_ecosystem"] == "pypi", rec["advice"]
from output import render as _render  # noqa: E402
assert _render._advice_case(rec) == "fresh"
assert _render.fix_offers([rec]) == [("pkg", "pkg==1.9")]
_txt = _render.auto_reason(rec)
assert "suggested: pkg==1.9 (the newest version over a day old)" in _txt, _txt
rec_n = {"package": "fx", "ecosystem": "npm", "evidence": [], "verdict": "ALLOW"}
_fn = _fresh(3.0)
_fn.features.settled_version, _fn.features.ecosystem = "2.0.5", "npm"
_base.post_rules_into(rec_n, _fn, "2.1.0", True, None, None)
assert _render.fresh_pin("fx", rec_n["advice"]) == "fx@2.0.5"
_txt = _render.auto_reason(rec_n)
assert "suggested: fx@2.0.5" in _txt, _txt
assert _render.fresh_pin("fx", {"pin_version": "2.0.5; rm -rf /"}) == ""                 # registry values are validated
# a dependency under a day old: the same day-old version, to be added to the install (the named packages stay)
dep = {"package": "numpy", "version": "2.5.5", "verdict": "NEEDS_HUMAN_REVIEW", "via": "pandas → numpy",
       "evidence": [{"rule": "fresh_release", "label": "published less than a day ago", "location": "published 4 hours ago", "snippet": "", "count": 1}],
       "advice": {"pin_version": "2.5.4", "pin_ecosystem": "pypi", "pin_dependency": True}}
assert _render._advice_case(dep) == "fresh"
_txt = _render.auto_reason(dep)
assert "suggested: numpy==2.5.4" in _txt and "add it to the same install" in _txt, _txt
from output import text_format as _tf  # noqa: E402
assert "add numpy==2.5.4" in _tf.popup_line(dep), _tf.popup_line(dep)
print("post_rules: fresh releases held")
