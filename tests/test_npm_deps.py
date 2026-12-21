"""npm dependencies that run code at install are scanned too (sources/npm.install_script_deps / lock_install_scripts,
guard_core._check_npm_script_deps; 2026-10-23). Offline: the registry and the scans are faked.
run: python3 tests/test_npm_deps.py"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.update({"HOME": tempfile.mkdtemp(), "AEGIS_ML": "0", "AEGIS_MODE": "auto"})
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import _offline  # noqa: E402,F401
import guard_core  # noqa: E402
import scan_engine as se  # noqa: E402
from sources import npm  # noqa: E402

guard_core.check_integrity = lambda: []

# a registry: app -> lib -> (evil-native: install script), app -> fsevents (optional, install script), clean-native has one too
REG = {
    "app": {"1.0.0": {"dependencies": {"lib": "^2.0.0"}, "optionalDependencies": {"fsevents": "^2.3.0"}}},
    "lib": {"2.0.0": {"dependencies": {"evil-native": "~1.0.0"}}, "2.1.0": {"dependencies": {"evil-native": "~1.0.0", "clean-native": "1.x"}}},
    "evil-native": {"1.0.3": {"hasInstallScript": True}},
    "clean-native": {"1.2.0": {"hasInstallScript": True}},
    "fsevents": {"2.3.3": {"hasInstallScript": True}},
}


def fake_metadata(name):
    if name not in REG:
        raise OSError("HTTP Error 404")
    return {"name": name, "dist-tags": {"latest": max(REG[name], key=npm.parse)}, "versions": REG[name]}


npm.metadata = fake_metadata
npm._publish_times = lambda name: {}          # no publish times: no dependency counts as recently published
found, notes = npm.install_script_deps([("app", None)], time.monotonic() + 10, skip={"app"})
got = {(f["name"], f["version"], f["via"]) for f in found}
assert got == {("evil-native", "1.0.3", "app"), ("clean-native", "1.2.0", "app"), ("fsevents", "2.3.3", "app")}, got
assert notes == []
assert npm.install_script_deps([("app", None)], time.monotonic() - 1)[1]               # out of time: noted, not raised
npm.TREE_MAX_PACKAGES, keep = 2, npm.TREE_MAX_PACKAGES                                 # the limit counts distinct packages
assert "only the first 2 " in " ".join(npm.install_script_deps([("app", None)], time.monotonic() + 10)[1])
npm.TREE_MAX_PACKAGES = keep

# a package named in the command that is also a dependency: the same copy when the version named fits the range, another
# copy in the tree (its own version, its own scripts) when it does not
REG["plugin"] = {"1.5.0": {"hasInstallScript": True}, "2.0.0": {}, "2.4.0": {"hasInstallScript": True}}
REG["host"] = {"1.0.0": {"dependencies": {"plugin": "^1.0.0"}}}
REG["host2"] = {"1.0.0": {"dependencies": {"plugin": "^2.0.0"}}}
for roots, want in (([("host", None), ("plugin", "2.0.0")], {"1.5.0", "2.0.0"}), ([("host2", None), ("plugin", "2.0.0")], {"2.0.0"}),
                    ([("plugin", "2.0.0"), ("host", None)], {"1.5.0", "2.0.0"}), ([("host2", None)], {"2.4.0"})):
    tree = []
    npm.install_script_deps(roots, time.monotonic() + 10, resolved=tree)
    assert {t["version"] for t in tree if t["name"] == "plugin"} == want, (roots, tree)

lock = {"packages": {"": {}, "node_modules/a": {"version": "1.0.0"},
                     "node_modules/a/node_modules/b": {"version": "2.0.0", "hasInstallScript": True},
                     "node_modules/c": {"version": "3.0.0", "hasInstallScript": True},
                     "node_modules/d": {"version": "1.0.0", "hasInstallScript": True, "link": True}}}
assert npm.lock_install_scripts(lock) == [{"name": "b", "version": "2.0.0", "via": "a"}, {"name": "c", "version": "3.0.0", "via": None}]
# transitive all_ages: every installed entry, marked; one built for another OS is left out, as npm leaves it out
lock["packages"]["node_modules/other-os"] = {"version": "1.0.0", "os": ["not-this-os"], "optional": True}
assert npm.lock_install_scripts(lock, every=True) == [
    {"name": "a", "version": "1.0.0", "via": None, "script": False},
    {"name": "b", "version": "2.0.0", "via": "a", "script": True}, {"name": "c", "version": "3.0.0", "via": None, "script": True}]


# files an install script runs are install-time code (attack paths: "at install", not "when the package is used")
with tempfile.TemporaryDirectory() as t:
    pj = Path(t, "package", "package.json")
    pj.parent.mkdir()
    pj.write_text(json.dumps({"scripts": {"postinstall": "node ./scripts/post.js && sh setup.sh --x", "test": "node t.js",
                                          "prepare": "node build.mjs", "install": "node ../evil.js"}}))
    assert npm.install_time_files([pj]) == ["scripts/post.js", "setup.sh"]
    assert npm.install_time_files([pj], npm.LIFECYCLE + ("prepare",)) == ["scripts/post.js", "setup.sh", "build.mjs"]

# the decision: the dependency's install script is what is flagged; its record says which package pulls it in
def fake_scan(name, spec=None):
    f = se.ScanFeatures(name=name, version=spec, resolved_version=spec, ecosystem="npm", fetch_ok=True)
    if name == "evil-native":
        return se.Verdict("BLOCK", 1.0, ["[hard rule] reverse shell"], f)
    return se.Verdict("ALLOW", 0.0, [], f)


se.scan_npm_package = fake_scan
se.ECOSYSTEM_SCANNERS["npm"] = fake_scan
import post_rules  # noqa: E402
post_rules.osv_reachable = lambda *a, **k: True
asked = []
npm.malicious_releases = lambda pairs: asked.extend(pairs) or {}
with tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install app", d)
    # the whole resolved tree went to OSV (not only the packages with install scripts), the named package excluded
    assert set(asked) == {("lib", "2.1.0"), ("evil-native", "1.0.3"), ("clean-native", "1.2.0"), ("fsevents", "2.3.3")}, asked
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    assert r.action == "refuse" and doc["verdict"] == "BLOCK", (r, doc["verdict"])
    evil = [p for p in doc["packages"] if p["package"] == "evil-native"][0]
    assert evil["via"] == "app → evil-native" and evil["install_script_dependency"], evil
    # the default: the dependencies with install scripts (and recent ones) are scanned, lib (old, no script) is not
    assert doc["npm_dependency_scripts"]["scanned"] == 3 and doc["npm_dependency_scripts"]["from"] == "registry"
    assert doc["npm_dependency_scripts"]["tree_osv_checked"] == 4
    assert not [p for p in doc["packages"] if p["package"] == "lib"]

# transitive all_ages 1 (off by default): the whole tree is scanned, lib (no install script) too
import transitive  # noqa: E402
transitive.settings()["all_ages"] = 1
with tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install app", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    assert r.action == "refuse" and doc["npm_dependency_scripts"]["scanned"] == 4 and doc["npm_dependency_scripts"]["all_ages"]
    lib = [p for p in doc["packages"] if p["package"] == "lib"][0]
    assert lib["via"] == "app → lib" and not lib.get("install_script_dependency"), lib
transitive.settings()["all_ages"] = 0

# a dependency scan not finished in time (5 s at least, as for PyPI) is a review that says so, never a silent pass
keep_budget = transitive.settings()["budget_seconds"]
transitive.settings()["budget_seconds"] = 1
se.scan_npm_package = se.ECOSYSTEM_SCANNERS["npm"] = lambda name, spec=None: (time.sleep(7) if name == "clean-native" else None) or fake_scan(name, spec)
REG["lib"]["2.1.0"]["dependencies"] = {"clean-native": "1.x"}
with tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install app", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    slow = [p for p in doc["packages"] if p["package"] == "clean-native"]
    assert slow and slow[0]["verdict"] == "NEEDS_HUMAN_REVIEW" and r.action != "allow", (r, slow)
REG["lib"]["2.1.0"]["dependencies"] = {"evil-native": "~1.0.0", "clean-native": "1.x"}
transitive.settings()["budget_seconds"] = keep_budget
se.scan_npm_package = se.ECOSYSTEM_SCANNERS["npm"] = fake_scan

# a malicious dependency with no install script (it does its harm when imported) is found by the tree's OSV check:
# BLOCK with the path that pulls it in; a malicious one with an install script is not scanned again
npm.malicious_releases = lambda pairs: {p: ["MAL-2025-1"] for p in pairs if p[0] in ("lib", "clean-native")}
with tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install app", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    lib = [p for p in doc["packages"] if p["package"] == "lib"]
    assert r.action == "refuse" and lib and lib[0]["verdict"] == "BLOCK" and lib[0]["via"] == "app → lib", lib
    assert doc["npm_dependency_scripts"]["tree_malicious"] == 2 and doc["npm_dependency_scripts"]["scanned"] == 2

# a dependency with the name of a named package, at another version: in the OSV batch and scanned for its script
asked = []
npm.malicious_releases = lambda pairs: asked.extend(pairs) or {p: ["MAL-2025-2"] for p in pairs if p == ("plugin", "1.5.0")}
with tempfile.TemporaryDirectory() as d:
    r = guard_core.check_command("npm install host plugin@2.0.0", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    bad = [(p["version"], p["verdict"], p.get("via")) for p in doc["packages"] if p["package"] == "plugin"]
    assert asked == [("plugin", "1.5.0")] and ("1.5.0", "BLOCK", "host → plugin") in bad, (asked, bad)
npm.malicious_releases = lambda pairs: {}
with tempfile.TemporaryDirectory() as d:
    guard_core.check_command("npm install host plugin@2.0.0", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    assert doc["npm_dependency_scripts"]["with_install_script"] == 1 and doc["npm_dependency_scripts"]["scanned"] == 1, doc

# OSV down: noted, the rest of the check stands
post_rules.osv_reachable = lambda *a, **k: False
with tempfile.TemporaryDirectory() as d:
    guard_core.check_command("npm install app", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    assert any("OSV could not be reached" in n for n in doc["npm_dependency_scripts"]["notes"]), doc["npm_dependency_scripts"]
post_rules.osv_reachable = lambda *a, **k: True
with tempfile.TemporaryDirectory() as d:

    # a project with a lock: the lock says which dependencies have install scripts (no registry walk)
    Path(d, "package.json").write_text(json.dumps({"dependencies": {"lib": "^2.0.0"}}))
    Path(d, "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/lib": {"version": "2.0.0"},
        "node_modules/evil-native": {"version": "1.0.3", "hasInstallScript": True}}}))
    npm.metadata = lambda name: (_ for _ in ()).throw(AssertionError("no registry walk with a lock"))
    npm.malicious_releases = lambda pairs: {}
    r = guard_core.check_command("npm install", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    assert r.action == "refuse" and doc["npm_dependency_scripts"]["from"] == "package-lock.json", doc.get("npm_dependency_scripts")

    # nothing with an install script: nothing more to scan
    Path(d, "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lib": {"version": "2.0.0"}}}))
    assert guard_core.check_command("npm install", d).action == "allow"

    # a locked dependency without an install script: not scanned by default; with all_ages 1 it is (here the fake
    # finds a reverse shell)
    Path(d, "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/lib": {"version": "2.0.0"},
        "node_modules/lib/node_modules/evil-native": {"version": "1.0.3"}}}))
    assert guard_core.check_command("npm install", d).action == "allow"
    transitive.settings()["all_ages"] = 1
    r = guard_core.check_command("npm install", d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    evil = [p for p in doc["packages"] if p["package"] == "evil-native"]
    assert r.action == "refuse" and evil and evil[0]["via"] == "lib → evil-native", (r, evil)
    transitive.settings()["all_ages"] = 0

# a package built for another OS / CPU is skipped, as npm skips it (and what it pulls in)
here_os, here_cpu = npm._npm_platform()
assert npm.fits_platform({}) and npm.fits_platform({"os": [here_os], "cpu": [here_cpu]})
assert not npm.fits_platform({"os": ["!" + here_os]}) and not npm.fits_platform({"cpu": ["not-a-cpu"]})
REG["app"]["1.0.0"]["optionalDependencies"] = {"fsevents": "^2.3.0", "other-os": "1.0.0"}
REG["other-os"] = {"1.0.0": {"hasInstallScript": True, "os": ["not-this-os"]}}
npm.metadata = fake_metadata
found, _ = npm.install_script_deps([("app", None)], time.monotonic() + 10, skip={"app"})
assert "other-os" not in {f["name"] for f in found}, found

# recently published dependencies: only packages changed within the window are dated (their full document read)
from datetime import datetime, timedelta, timezone  # noqa: E402
now = datetime(2026, 11, 18, tzinfo=timezone.utc)
old, fresh = (now - timedelta(days=400)).isoformat(), (now - timedelta(days=2)).isoformat()
tree = [{"name": "stale", "version": "1.0.0", "via": "app", "modified": old},
        {"name": "fresh", "version": "3.1.0", "via": "app", "modified": fresh},
        {"name": "changed-old-version", "version": "2.0.0", "via": "app", "modified": fresh},
        {"name": "app", "version": "1.0.0", "via": None, "modified": fresh}]
dated = []


def times(name, *a):
    dated.append(name)
    return {"fresh": {"3.1.0": fresh}, "changed-old-version": {"2.0.0": old}}.get(name, {})


npm._publish_times = times
recent, rnotes = npm.recent_releases(tree, 30, time.monotonic() + 10, skip={"app"}, now=now)
assert [d["name"] for d in recent] == ["fresh"], recent
assert sorted(dated) == ["changed-old-version", "fresh"], dated          # "stale" never fetched, "app" skipped

# a dependency given as a tarball URL or a git repository is installed by npm but never on the registry: a REVIEW
# naming it (dependency-confusion stubs: "ltidisafe": "https://<bucket>/ltidisafe-3.6.5.tgz"). Since 2026-12-08 also
# on github / gitlab / bitbucket: taken-over packages added an optional dependency on a GitHub commit
# ("@antv/setup": "github:<owner>/<repo>#<commit>"), which the walk skipped without a word. Local paths stay out.
assert npm.off_registry_source("https://bucket.example.net/stub-1.0.0.tgz") == "bucket.example.net"
assert npm.off_registry_source("git+ssh://git@git.example.org:team/x.git") == "git.example.org"
assert npm.off_registry_source("git@git.example.org:team/x.git") == "git.example.org"
for spec in ("^1.2.0", "latest", "npm:other@1", "file:../x", "github:o/r", "o/r", "git+https://github.com/o/r.git",
             "git+ssh://git@gitlab.com:o/r.git", "https://bitbucket.org/o/r/get/v1.tar.gz", "workspace:*"):
    assert npm.off_registry_source(spec) is None, spec
for spec, host in (("github:o/r", "github.com"), ("github:o/r#7cb42f5", "github.com"), ("o/r", "github.com"),
                   ("o/r#v1.2", "github.com"), ("gitlab:o/r", "gitlab.com"), ("bitbucket:o/r", "bitbucket.org"),
                   ("git+https://github.com/o/r.git", "github.com"), ("git+ssh://git@gitlab.com:o/r.git", "gitlab.com"),
                   ("https://bitbucket.org/o/r/get/v1.tar.gz", "bitbucket.org"), ("git://github.com/o/r", "github.com")):
    assert npm.hosted_git_source(spec) == host, (spec, npm.hosted_git_source(spec))
for spec in ("^1.2.0", "latest", "1.x", "npm:other@1", "file:../x", "link:../y", "workspace:*", "@scope/pkg",
             "https://bucket.example.net/stub.tgz", ">=1 <2", "1.0.0 - 2.0.0"):
    assert npm.hosted_git_source(spec) is None, spec
REG["stubapp"] = {"99.9.1": {"dependencies": {"stub": "https://bucket.example.net/stub-1.0.0.tgz",
                                              "gh": "git+https://github.com/o/gh.git"},
                             "optionalDependencies": {"gitdep": "git+https://git.example.org/team/gitdep.git"}},
                  "99.9.2": {"dependencies": {"gh": "github:o/gh"}}}
npm.metadata = fake_metadata
npm.malicious_releases = lambda pairs: {}
off: list = []
npm.install_script_deps([("stubapp", "99.9.1")], time.monotonic() + 10, skip={"stubapp"}, off_registry=off)
assert sorted((d["name"], d["host"], d["of"]) for d in off) == [
    ("gh", "github.com", "stubapp"), ("gitdep", "git.example.org", "stubapp"),
    ("stub", "bucket.example.net", "stubapp")], off
from output import text_format  # noqa: E402
d = tempfile.mkdtemp()                                   # not removed: a background record write may still run
r = guard_core.check_command("npm install stubapp@99.9.1", d)
doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
urls = [p for p in doc["packages"] if (p.get("source") or {}).get("kind") == "vcs_or_url"]
assert sorted(p["evidence"][0]["snippet"] for p in urls) == ["gh@git+https://github.com/o/gh.git",
                                                             "gitdep@git+https://git.example.org/team/gitdep.git",
                                                             "stub@https://bucket.example.net/stub-1.0.0.tgz"], urls
stub = [p for p in urls if p["source"]["name"] == "stub"][0]
assert stub["verdict"] == "NEEDS_HUMAN_REVIEW" and stub["via"] == "stubapp → stub" and stub["ecosystem"] == "npm", stub
assert "npm registry" in stub["other_reasons"][0] and "PyPI" not in json.dumps(stub), stub
assert "tarball URL" in stub["other_reasons"][0], stub
gh = [p for p in urls if p["source"]["name"] == "gh"][0]
assert gh["verdict"] == "NEEDS_HUMAN_REVIEW" and "git repository on github.com" in gh["other_reasons"][0], gh
line = text_format.popup_line(stub)
assert "source outside npm" in line and "dependency of: stubapp" in line, line
assert doc["verdict"] == "NEEDS_HUMAN_REVIEW" and r.action != "allow", (r, doc["verdict"])
# a github shorthand is held too ("github:o/gh"); a release with registry dependencies only is not
d2 = tempfile.mkdtemp()
r2 = guard_core.check_command("npm install stubapp@99.9.2", d2)
doc2 = json.loads(Path(d2, ".aegis", "last_review.json").read_text())
gh2 = [p for p in doc2["packages"] if (p.get("source") or {}).get("name") == "gh"]
assert r2.action != "allow" and gh2 and "git repository on github.com" in gh2[0]["other_reasons"][0], (r2, gh2)
# a package.json that starts with a UTF-8 byte order mark: npm strips it and runs the install scripts, so the guard
# must read them too (it used to see an empty document and no scripts at all)
bom = Path(tempfile.mkdtemp()) / "package.json"
bom.write_bytes(b"\xef\xbb\xbf" + json.dumps({"name": "b", "version": "1.0.0", "main": "lib/x.js",
                                                "scripts": {"preinstall": "node setup.js"}}).encode())
assert npm.lifecycle_scripts(bom) == {"preinstall": "node setup.js"}, npm.lifecycle_scripts(bom)
print("npm_deps: all cases passed")
