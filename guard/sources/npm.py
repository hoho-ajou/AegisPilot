"""
AegisPilot - npm packages as a source: registry metadata, version ranges, the tarball.

What npm would install is read the way pip's is: the registry's metadata picks the version (an exact version, a
dist-tag such as `latest`, or a semver range like `^1.2.0`), the tarball is downloaded and unpacked with the same limits
as a wheel (safe_extract), and nothing in it is run. npm runs a package's own code at install through its lifecycle
scripts (package.json "preinstall", "install", "postinstall"); those commands are written next to the files as
`package.json#<event>.sh` so the shell rules read them like any other file, and what they run (a script followed through
`npm run`, a file `node`/`sh`/`python` is given, a Makefile, node-gyp's command expansions) is written next to them.

Not here: dependencies of the package (npm installs the whole tree and runs their lifecycle scripts too - see
transitive_malicious for the lock-file check), registries other than registry.npmjs.org (reported as unscanned).
"""
from __future__ import annotations

import net
import json
import re
import threading
import urllib.parse
import urllib.request
from pathlib import Path

REGISTRY = "https://registry.npmjs.org"
TIMEOUT = 20
MAX_TARBALL_BYTES = 200 * 1024 * 1024
LIFECYCLE = ("preinstall", "install", "postinstall")        # run when the package is installed as a dependency
# file types kept from the tarball: JavaScript, package.json, scripts the lifecycle may call, text an agent reads, and the
# native build files an install runs (node-gyp's .gyp/.gypi, Makefiles). Files the scripts name are kept whatever their
# suffix (extract).
KEEP_SUFFIXES = (".js", ".mjs", ".cjs", ".json", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".py", ".md", ".gyp", ".gypi",
                 ".mk", "/makefile", "/gnumakefile")
_NAME = re.compile(r"^(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$", re.I)


def valid_name(name: str) -> bool:
    return bool(_NAME.match(name or "")) and len(name) <= 214


def metadata(name: str) -> dict:
    """The registry's abbreviated document (versions, dist-tags, tarball URLs) - what npm itself reads to install."""
    url = f"{REGISTRY}/{urllib.parse.quote(name, safe='@')}"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json"})
    with net.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read())


FULL_DOC_MAX_BYTES = 64 * 1024 * 1024


def release_age_hours(name: str, version: str, meta: dict, now=None) -> float | None:
    """Hours since `version` was published, None if unknown. The abbreviated document has no per-version times, only
    when the package last changed (`modified`): older than a day means every version is too. Only a package changed
    within the last day costs the full document (its `time` map)."""
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)

    def hours(t):
        try:
            when = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
        return max(0.0, (now - when).total_seconds() / 3600)

    modified = hours(meta.get("modified"))
    if modified is not None and modified >= 24:
        return modified                                   # a lower bound: the version is at least this old
    times = _publish_times(name)
    return None if times is None else hours(times.get(version))


_TIMES: dict = {}                                       # name -> the full document's `time` map, fetched once per process


_DOCS: dict = {}                                        # name -> the full document's bytes (None: too large), until dropped
_DOC_LOCKS: dict = {}
_DOC_LOCK = threading.Lock()


def full_document(name: str, timeout: float = TIMEOUT) -> bytes | None:
    """The registry's full document of `name` as bytes, None when it is over FULL_DOC_MAX_BYTES; raises when it cannot be
    read. Fetched once per name for both readers of this process - the publish times here and the npm model, which is
    handed this copy (ml_bridge) - until drop_full_document(name)."""
    with _DOC_LOCK:
        lock = _DOC_LOCKS.setdefault(name, threading.Lock())
    with lock:                                          # a second reader waits for the first download
        if name in _DOCS:
            return _DOCS[name]
        url = f"{REGISTRY}/{urllib.parse.quote(name, safe='@')}"
        with net.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}), timeout=timeout) as resp:
            body = resp.read(FULL_DOC_MAX_BYTES + 1)
        _DOCS[name] = None if len(body) > FULL_DOC_MAX_BYTES else body
        return _DOCS[name]


def drop_full_document(name: str) -> None:
    """The document is not needed any more (its `time` map stays in _TIMES once read)."""
    _DOCS.pop(name, None)


def _publish_times(name: str, max_bytes: int = FULL_DOC_MAX_BYTES) -> dict | None:
    """The full document's `time` map (version -> publish time), None if it is over `max_bytes`. Fetched once per name."""
    if name in _TIMES and (_TIMES[name] is not None or max_bytes <= FULL_DOC_MAX_BYTES):
        return _TIMES[name]
    body = full_document(name)
    times = None if body is None or len(body) > max_bytes else (json.loads(body).get("time") or {})
    if times is not None or max_bytes >= FULL_DOC_MAX_BYTES:
        _TIMES[name] = times
    return times


def nearest_version(name: str, spec: str | None, meta: dict, hours: float, now=None) -> str | None:
    """A version that is on npm, nearest to a `spec` nothing matches: the highest release below it, else the lowest
    above it; over `hours` old, a pre-release only when `spec` is one (scan_engine.pypi_nearest_version, for npm).
    A range counts from the highest version it names; a tag that does not exist gives the newest release."""
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    want = None
    if re.match(r"[\s\d^~<>=vV]", spec or ""):
        for op, major, minor, patch, pre in re.findall(r"(>(?!=))?\s*v?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9})(-[0-9A-Za-z.-]+)?)?", spec[:200]):
            rest = 10 ** 9 if op else 0             # ">5": above every 5.x; ">5.2.3": 5.2.3 itself is the nearest
            p = parse(f"{major}.{minor or rest}.{int(patch) + bool(op and not pre) if patch else rest}{pre}")
            if p and (want is None or _key(p) > _key(want)):
                want = p
    try:
        times = _publish_times(name) or {}
    except Exception:
        times = {}
    ok = []
    for v in (meta.get("versions") or {}):
        p = parse(v)
        if p is None or (p[3] is not None and not (want and want[3] is not None)):
            continue
        try:
            when = datetime.fromisoformat(str(times.get(v)).replace("Z", "+00:00"))
            if (now - when).total_seconds() < hours * 3600:
                continue
        except (TypeError, ValueError):
            pass                                  # no publish time known: still offered, as for PyPI
        ok.append((_key(p), v))
    if not ok:
        return None
    if want is None:
        return max(ok)[1]
    below = [x for x in ok if x[0] < _key(want)]
    return max(below)[1] if below else min(ok)[1]


def readable_spec(spec: str | None) -> bool:
    """`spec` is a range this module understands, or the name of a tag: when no version matches, there is none."""
    spec = (spec or "").strip()
    if re.fullmatch(r"[A-Za-z][\w.-]*", spec) and not re.fullmatch(r"[vV]\d.*", spec):
        return True
    try:
        satisfies("0.0.0", spec)
        return True
    except (ValueError, KeyError):
        return False


def settled_version(name: str, spec: str | None, version: str, meta: dict, hours: float, now=None) -> str | None:
    """The newest version below `version` published at least `hours` ago that still fits `spec` (an exact pin or a dist
    tag counts as "any version"); pre-releases only when `version` is one. None if there is none or times are unknown."""
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    times = _publish_times(name)
    cur = parse(version)
    if not times or cur is None:
        return None
    spec = (spec or "").strip()
    tags = meta.get("dist-tags") or {}
    any_version = spec in ("", "*", "latest") or spec in tags or spec.lstrip("=v") == version
    best = None
    for v in (meta.get("versions") or {}):
        p = parse(v)
        if p is None or _key(p) >= _key(cur) or (p[3] is not None and cur[3] is None):
            continue
        try:
            if not any_version and not satisfies(v, spec):
                continue
            when = datetime.fromisoformat(str(times.get(v)).replace("Z", "+00:00"))
        except (TypeError, ValueError, KeyError):
            continue
        if (now - when).total_seconds() / 3600 < hours:
            continue
        if best is None or _key(p) > _key(best[1]):
            best = (v, p)
    return best[0] if best else None


# --------------------------------------------------------------------------------------------- semver (npm's subset)

_VER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse(v: str):
    """(major, minor, patch, prerelease) or None. A release sorts above its prereleases."""
    m = _VER.match(v.strip())
    if not m:
        return None
    pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre


def _key(p):
    pre = p[3]
    # numeric identifiers sort below alphanumeric ones (semver 11.4.4); no prerelease sorts above any prerelease
    return (p[0], p[1], p[2], 1, ()) if pre is None else \
        (p[0], p[1], p[2], 0, tuple((0, x, "") if isinstance(x, int) else (1, 0, x) for x in pre))


def _partial(v: str):
    """'1', '1.2', '1.x', '1.2.3-rc.1' -> (parts with None for a wildcard, prerelease)."""
    v = v.strip().lstrip("v=").split("+")[0]              # build metadata does not count
    if v in ("", "*", "x", "X"):
        return [None, None, None], None
    core, _, pre = v.partition("-")
    bits = core.split(".")
    if len(bits) > 3 or not all(b.isdigit() or b in ("x", "X", "*") for b in bits):
        raise ValueError(v)
    parts = [int(b) if b.isdigit() else None for b in bits] + [None] * (3 - len(bits))
    for i in range(1, 3):                       # 1.x.3 -> 1.x.x
        if parts[i - 1] is None:
            parts[i] = None
    return parts, (pre or None)


def _bounds(op: str, v: str) -> list[tuple[str, tuple]]:
    """A comparator as a list of (operator, key) bounds."""
    parts, pre = _partial(v)
    M, m, p = parts
    lo = (M or 0, m or 0, p or 0)
    full = lambda a: parse(".".join(map(str, a)) + (f"-{pre}" if pre and None not in parts else ""))  # noqa: E731
    floor = lambda a: _key((*a, (0,)))          # the lowest prerelease: "<2.0.0-0"  # noqa: E731
    if M is None:
        return [] if op in ("", "=", ">=", "<=") else [("<", floor((0, 0, 0)))] if op == "<" else []
    if op == "^":
        if M > 0 or m is None:
            hi = (M + 1, 0, 0)
        elif m > 0 or p is None:
            hi = (0, m + 1, 0)
        else:
            hi = (0, 0, p + 1)
        return [(">=", _key(full(lo))), ("<", floor(hi))]
    if op == "~":
        hi = (M + 1, 0, 0) if m is None else (M, m + 1, 0)
        return [(">=", _key(full(lo))), ("<", floor(hi))]
    if None in parts:                           # 1.2 / 1.x with = or a comparison
        hi = (M + 1, 0, 0) if m is None else (M, m + 1, 0)
        return {"": [(">=", _key(full(lo))), ("<", floor(hi))], "=": [(">=", _key(full(lo))), ("<", floor(hi))],
                ">=": [(">=", _key(full(lo)))], "<": [("<", floor(lo))], ">": [(">=", floor(hi))],
                "<=": [("<", floor(hi))]}[op]
    k = _key(full(lo))
    return [("==", k)] if op in ("", "=") else [(op, k)]


def _range_sets(spec: str) -> list[tuple[list, bool]]:
    """`^1.2 || >=3 <4` -> [(bounds, allows_prerelease), ...]."""
    out = []
    for alt in spec.split("||"):
        alt = alt.strip()
        m = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alt)          # hyphen range: 1.2.3 - 2.3 means >=1.2.3 <2.4.0-0
        if m:
            hi = m.group(2)
            upper = [b for b in _bounds("", hi) if b[0] == "<"] if None in _partial(hi)[0] else _bounds("<=", hi)
            out.append((_bounds(">=", m.group(1)) + upper, "-" in alt.replace(" - ", " ")))
            continue
        bounds = []
        for tok in re.findall(r"(>=|<=|>|<|=|\^|~>?|)\s*([^\s<>=^~]+)", alt) if alt else [("", "*")]:
            op, v = tok
            bounds += _bounds("~" if op == "~>" else op, v)
        out.append((bounds, "-" in alt))           # a range naming a prerelease lets prereleases match (simplified)
    return out


def satisfies(version: str, spec: str) -> bool:
    p = parse(version)
    if p is None:
        return False
    k = _key(p)
    for bounds, allow_pre in _range_sets(spec):
        if p[3] is not None and not allow_pre:
            continue
        ok = True
        for op, b in bounds:
            if not {"==": k == b, ">=": k >= b, ">": k > b, "<": k < b, "<=": k <= b}[op]:
                ok = False
                break
        if ok:
            return True
    return False


def pick_version(meta: dict, spec: str | None) -> str | None:
    """The version npm installs for `spec`: a dist-tag (default `latest`), an exact version, else the highest that
    satisfies the range. None if nothing matches or the spec cannot be read."""
    tags = meta.get("dist-tags") or {}
    versions = list((meta.get("versions") or {}).keys())
    spec = (spec or "").strip()
    if spec in ("", "*", "latest") or spec in tags:
        tagged = tags.get(spec or "latest")
        if tagged in versions:
            return tagged
        if spec in ("", "*", "latest") and not tagged:
            spec = "*"
        elif spec not in ("", "*"):
            return None
    if spec in versions:
        return spec
    latest = tags.get("latest")
    try:
        if latest in versions and satisfies(latest, spec):      # npm prefers the `latest` tag when it fits the range
            return latest
        good = [v for v in versions if satisfies(v, spec)]
    except (ValueError, KeyError):
        return None
    return max(good, key=lambda v: _key(parse(v))) if good else None


# ----------------------------------------------------------------------------------------------------- the tarball
# What an install runs is followed the way npm and the shell would run it, not matched by file extension:
#   - `npm run build` / `yarn build` / `pnpm run build` in an install script runs that script (and its pre/post scripts)
#   - `node test/setup` runs test/setup.js (node's resolution: X, X.js, X/package.json "main", X/index.js), `node .` the
#     package's main, `node -r ./h` / `--import ./h` load ./h first
#   - `sh setup`, `python3 setup.cfg`, `./configure`: the file named, whatever its extension (or none)
#   - `make` runs the Makefile; `node-gyp rebuild` (also npm's implicit install script when binding.gyp exists and the
#     package has no install / preinstall script) expands the `<!(command)` strings of the .gyp/.gypi files
# Each command and each file it runs is written next to the package as `package.json#<event>...` (behavior/ reads those
# as install-time code, rule_engine by their suffix), so a file in test/ or without a code suffix is still read.

PROJECT_EVENTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
GYP_SUFFIXES = (".gyp", ".gypi")
MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
COPY_MAX_BYTES = 1024 * 1024        # a file an install script runs, copied in as install-time code
_FOLLOW_DEPTH = 6
_CODE_SUFFIX = {".js": "js", ".mjs": "js", ".cjs": "js", ".sh": "shell", ".bash": "shell", ".py": "python"}
_EXT = {"js": ".js", "shell": ".sh", "python": ".py", "make": ".sh"}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
_WRAP = {"env", "cross-env", "cross-env-shell", "nohup", "exec", "command", "time", "sudo", "npx", "pnpx", "bunx"}
_NODE_FILE_OPTS = {"-r", "--require", "--import", "--loader", "--experimental-loader"}
_NODE_VALUE_OPTS = _NODE_FILE_OPTS | {"--env-file", "-C", "--conditions", "--input-type", "--title", "--inspect-port",
                                      "--openssl-config", "--icu-data-dir", "--redirect-warnings", "--diagnostic-dir"}
_NPM_RUN = {"run", "run-script", "rum", "urn"}
_NPM_SHORT = {"start": "start", "test": "test", "t": "test", "tst": "test", "restart": "restart", "stop": "stop"}
_GYP_TOOLS = {"node-gyp", "node-gyp-build", "node-pre-gyp", "prebuild"}


def lifecycle_scripts(package_json: Path, events: tuple = LIFECYCLE) -> dict[str, str]:
    """{event: command} of the scripts npm runs when this package is installed."""
    scripts = _scripts_of(_read_json(package_json))
    return {e: str(scripts[e]) for e in events if isinstance(scripts.get(e), str) and scripts[e].strip()}


def _read_json(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))   # npm ignores a leading BOM
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _scripts_of(doc: dict) -> dict:
    scripts = doc.get("scripts") if isinstance(doc, dict) else None
    return scripts if isinstance(scripts, dict) else {}


def _split_commands(cmd: str) -> list[list[str]]:
    """A script line as simple commands (&&, ||, ;, |, & and parentheses split; redirections dropped)."""
    import shlex
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars="();<>|&")
        lex.whitespace_split = True
        lex.commenters = ""
        toks = list(lex)
    except ValueError:
        return []
    out: list[list[str]] = [[]]
    skip = False
    for t in toks:
        if skip:
            skip = False
            continue
        if t in ("&&", "||", ";", "|", "&", "(", ")", ";;"):
            out.append([])
        elif set(t) <= set("<>&"):
            skip = True
        else:
            out[-1].append(t)
    return [s for s in out if s]


def _unwrap(toks: list[str]) -> list[str]:
    """Drop `FOO=1`, env / cross-env / npx / `npm exec` ... in front of the command that runs."""
    toks = list(toks)
    for _ in range(8):
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks.pop(0)
        if not toks:
            break
        head = Path(toks[0]).name
        if head in _WRAP:
            toks.pop(0)
            while toks and toks[0].startswith("-"):
                toks.pop(0)
            continue
        if head in ("npm", "pnpm", "yarn", "bun") and len(toks) > 1 and toks[1] in ("exec", "x", "dlx"):
            toks = toks[2:]
            while toks and toks[0].startswith("-") and toks[0] != "--":
                toks.pop(0)
            if toks and toks[0] == "--":
                toks.pop(0)
            continue
        break
    return toks


def _inside(root: Path, rel: str) -> Path | None:
    """root/rel when it stays inside root (no absolute paths, no `..`), else None."""
    rel = rel.strip()
    if not rel or rel.startswith(("/", "~", "$")) or re.match(r"^[A-Za-z]:", rel) or "\\" in rel:
        return None
    parts = Path(rel).parts
    if ".." in parts:
        return None
    return root / rel


def _rel(root: Path, p: Path) -> str:
    return str(p.relative_to(root)).replace("\\", "/")


def _node_file(root: Path, spec: str) -> Path | None:
    """The file `node <spec>` / `node -r <spec>` loads, by node's resolution of a relative path."""
    base = _inside(root, spec)
    if base is None:
        return None
    for c in (base, *(base.with_name(base.name + s) for s in (".js", ".mjs", ".cjs"))):
        if c.is_file():
            return c
    if base.is_dir():
        main = _read_json(base / "package.json").get("main")
        if isinstance(main, str) and main.strip():
            sub = _inside(base, main)
            if sub is not None:
                for c in (sub, *(sub.with_name(sub.name + s) for s in (".js", ".mjs", ".cjs")), sub / "index.js"):
                    if c.is_file():
                        return c
        for idx in ("index.js", "index.mjs", "index.cjs"):
            if (base / idx).is_file():
                return base / idx
    return None


def _file(root: Path, spec: str) -> Path | None:
    p = _inside(root, spec)
    return p if p is not None and p.is_file() else None


class _Runs:
    """What an install runs: [(tag, command)], [(tag, rel, lang)] files, [(tag, lang, code)] inline code, gyp tags."""

    def __init__(self, root: Path | None, scripts: dict):
        self.root, self.scripts = root, scripts
        self.commands: list[tuple[str, str]] = []
        self.files: list[tuple[str, str, str]] = []
        self.inline: list[tuple[str, str, str]] = []
        self.named: list[str] = []          # path-like operands as written (kept even when the file is not there)
        self.gyp: list[str] = []
        self.gyp_cmds: list[tuple[str, str]] = []   # (.gyp file, command) of node-gyp's command expansions
        self.notes: list[str] = []

    def add_file(self, tag: str, p: Path | None, lang: str, written: str | None = None) -> None:
        if written and not written.startswith("-"):
            self.named.append(re.sub(r"^\./", "", written))
        if p is None or self.root is None:
            return
        item = (tag, _rel(self.root, p), lang)
        if not any(f[1] == item[1] and f[2] == lang for f in self.files):
            self.files.append(item)

    def script(self, tag: str, name: str, depth: int, seen: set) -> None:
        """`npm run <name>`: the script with its pre / post scripts."""
        for n in (f"pre{name}", name, f"post{name}"):
            cmd = self.scripts.get(n)
            if isinstance(cmd, str) and cmd.strip() and n not in seen:
                seen.add(n)
                sub = f"{tag}+{_flat(n)[:40]}"[:100]          # script names are the package's: never a path
                self.commands.append((sub, cmd))
                self.command(sub, cmd, depth + 1, seen)

    def command(self, tag: str, cmd: str, depth: int = 0, seen: set | None = None) -> None:
        seen = set() if seen is None else seen
        if depth > _FOLLOW_DEPTH:
            return
        for toks in _split_commands(cmd):
            self.simple(tag, _unwrap(toks), depth, seen)

    def simple(self, tag: str, toks: list[str], depth: int, seen: set) -> None:
        if not toks:
            return
        root = self.root
        head, args = Path(toks[0]).name, toks[1:]
        if head in ("npm", "pnpm", "yarn", "bun") and args:
            pos = [a for a in args if not a.startswith("-")]
            sub = pos[0] if pos else ""
            if sub in _NPM_RUN and len(pos) > 1:
                self.script(tag, pos[1], depth, seen)
            elif head == "npm" and sub in _NPM_SHORT:
                self.script(tag, _NPM_SHORT[sub], depth, seen)
            elif head in ("yarn", "pnpm") and sub in self.scripts:      # `yarn build` runs the build script
                self.script(tag, sub, depth, seen)
            return
        if head in ("node", "nodejs"):
            i, code = 0, False
            while i < len(args):
                a = args[i]
                if a in ("-e", "--eval", "-p", "--print") and i + 1 < len(args):
                    self.inline.append((tag, "js", args[i + 1]))
                    code = True
                    i += 2
                    continue
                if a.startswith(("--eval=", "--print=")):
                    self.inline.append((tag, "js", a.split("=", 1)[1]))
                    code = True
                elif a in _NODE_FILE_OPTS and i + 1 < len(args):
                    self.add_file(tag, _node_file(root, args[i + 1]) if root else None, "js", args[i + 1])
                    i += 2
                    continue
                elif "=" in a and a.split("=", 1)[0] in _NODE_FILE_OPTS:
                    v = a.split("=", 1)[1]
                    self.add_file(tag, _node_file(root, v) if root else None, "js", v)
                elif a in _NODE_VALUE_OPTS:
                    i += 2
                    continue
                elif a == "--":
                    if not code and i + 1 < len(args):
                        self.add_file(tag, _node_file(root, args[i + 1]) if root else None, "js", args[i + 1])
                    break
                elif not a.startswith("-"):
                    if not code:
                        self.add_file(tag, _node_file(root, a) if root else None, "js", a)
                    break
                i += 1
            return
        if re.fullmatch(r"python[\d.]*|py|pypy3?", head):
            i = 0
            while i < len(args):
                a = args[i]
                if a == "-c" and i + 1 < len(args):
                    self.inline.append((tag, "python", args[i + 1]))
                    return
                if a == "-m" and i + 1 < len(args):
                    mod = args[i + 1].replace(".", "/")
                    if root:
                        self.add_file(tag, _file(root, mod + ".py") or _file(root, mod + "/__main__.py"), "python")
                    return
                if a in ("-W", "-X"):
                    i += 2
                    continue
                if not a.startswith("-"):
                    self.add_file(tag, _file(root, a) if root else None, "python", a)
                    return
                i += 1
            return
        if head in _SHELLS or head in ("source", "."):
            i = 0
            while i < len(args):
                a = args[i]
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and i + 1 < len(args):
                    self.command(tag, args[i + 1], depth + 1, seen)
                    return
                if a in ("-o", "+o", "-O", "+O"):
                    i += 2
                    continue
                if not a.startswith(("-", "+")):
                    self.add_file(tag, _file(root, a) if root else None, "shell", a)
                    return
                i += 1
            return
        if head in ("make", "gmake"):
            mfile, mdir, i = None, ".", 0
            while i < len(args):
                a = args[i]
                if a in ("-f", "--file", "--makefile") and i + 1 < len(args):
                    mfile = args[i + 1]
                    i += 2
                    continue
                if a in ("-C", "--directory") and i + 1 < len(args):
                    mdir = args[i + 1]
                    i += 2
                    continue
                if a.startswith(("--file=", "--makefile=", "--directory=")):
                    k, v = a.split("=", 1)
                    if k == "--directory":
                        mdir = v
                    else:
                        mfile = v
                i += 1
            if root:
                d = _inside(root, mdir)
                cands = [mfile] if mfile else list(MAKEFILES)
                found = [d / c for c in cands if d is not None and (d / c).is_file()]
                self.add_file(tag, found[0] if found else None, "make")
            return
        if head in _GYP_TOOLS or (head == "prebuild-install" and "node-gyp" in " ".join(toks)):
            if tag not in self.gyp:
                self.gyp.append(tag)
            return
        if "/" in toks[0] or (root is not None and (root / toks[0]).is_file()):
            p = _file(root, toks[0]) if root else None     # `./configure`, `bin/setup`: the file itself runs
            lang = _CODE_SUFFIX.get(p.suffix.lower(), "shell") if p is not None else "shell"
            self.add_file(tag, p, lang, toks[0])
            return
        for a in args:                                    # any other command: package files it names by code suffix
            if not a.startswith("-") and Path(a).suffix.lower() in _CODE_SUFFIX and "/" not in a[:1]:
                self.add_file(tag, _file(root, a) if root else None, _CODE_SUFFIX[Path(a).suffix.lower()], a)


def install_runs(root: Path | None, doc: dict, events: tuple = LIFECYCLE) -> _Runs:
    """Everything the install scripts of `doc` (a package.json in `root`) run. root None: commands only."""
    scripts = _scripts_of(doc)
    runs = _Runs(root, scripts)
    for e in events:
        cmd = scripts.get(e)
        if isinstance(cmd, str) and cmd.strip():
            runs.commands.append((e, cmd))
            runs.command(e, cmd, 0, {e})
    # npm's default install script: `node-gyp rebuild` when binding.gyp is there and no install / preinstall script is
    if root is not None and "install" in events and (root / "binding.gyp").is_file() \
            and not any(isinstance(scripts.get(e), str) and scripts[e].strip() for e in ("install", "preinstall")):
        runs.gyp.append("install")
    if runs.gyp and root is not None:               # gyp runs the expansions in the .gyp files: follow them like scripts
        tag = runs.gyp[0]
        for p in sorted(root.rglob("*")):
            if p.suffix.lower() in GYP_SUFFIXES and "node_modules" not in p.relative_to(root).parts and p.is_file():
                try:
                    found = gyp_commands(p.read_text(errors="replace")[:4 * 1024 * 1024])
                except OSError:
                    runs.notes.append(f"{_rel(root, p)}: could not be read")
                    continue
                for c in found:
                    runs.gyp_cmds.append((_rel(root, p), c))
                    runs.command(f"{tag}~gyp", c, 1, set())
    return runs


_GYP_CMD = re.compile(r"<!@?(?:pymod_do_main)?\(")


def gyp_commands(text: str) -> list[str]:
    """The `<!(command)` / `<!@(command)` / `<!pymod_do_main(...)` expansions of a .gyp/.gypi file: gyp runs them while
    it generates the build files (balanced parentheses; the string's own escapes are left as they are)."""
    out = []
    for m in _GYP_CMD.finditer(text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        body = text[m.end():i - 1] if depth == 0 else text[m.end():m.end() + 2000]
        out.append(("python3 -m " if "pymod_do_main" in m.group(0) else "") + body.replace('\\"', '"'))
    return out


def _make_as_shell(text: str) -> str:
    """A Makefile read as the shell commands it runs: recipe lines without their tab and @/-/+ prefix, $(shell x) as $(x)."""
    lines = []
    for line in text.splitlines():
        if line.startswith("\t"):
            line = line[1:].lstrip("@-+ ")
        lines.append(line.replace("$(shell ", "$("))
    return "\n".join(lines) + "\n"


def _flat(rel: str) -> str:
    return re.sub(r"[^\w.@+-]+", "_", rel.replace("/", "__"))[:100]


def run_texts(root: Path | None, doc: dict, events: tuple = LIFECYCLE, idx: str = "",
              copy_all: bool = True) -> tuple[dict[str, str], list[str]]:
    """({file name: text} of everything the install scripts run, [what could not be read]). Names start with
    `package.json#<event>`: the commands (`.sh`), inline node / python code, the files they run (copied under the
    suffix of the language that runs them; with copy_all False only those whose own suffix is not read as that
    language - the rest are read in place) and the command expansions of the .gyp files node-gyp reads."""
    runs = install_runs(root, doc, events)
    texts: dict[str, str] = {}
    notes: list[str] = []
    for tag, cmd in runs.commands:
        texts[f"package.json#{tag}{idx}.sh"] = cmd + "\n"
    for n, (tag, lang, code) in enumerate(runs.inline):
        name = f"package.json#{tag}{idx}" + (f".{n}" if n else "") + _EXT[lang]
        texts.setdefault(name, code + "\n")
    for tag, rel, lang in runs.files:
        p = root / rel
        if not copy_all and _CODE_SUFFIX.get(p.suffix.lower()) == lang:
            continue
        try:
            if p.stat().st_size > COPY_MAX_BYTES:
                notes.append(f"{rel}: too large to check")
                continue
            text = p.read_text(errors="replace")
        except OSError:
            notes.append(f"{rel}: could not be read")
            continue
        ext = _EXT[lang]
        stem = rel[:-len(ext)] if rel.lower().endswith(ext) else rel
        texts[f"package.json#{tag}{idx}~{_flat(stem)}{ext}"] = _make_as_shell(text) if lang == "make" else text
    notes += runs.notes
    if runs.gyp_cmds:
        texts[f"package.json#{runs.gyp[0]}{idx}~gyp.sh"] = "".join(f"# {rel}\n{c}\n" for rel, c in runs.gyp_cmds)
    return texts, notes


def root_package_jsons(files: list[Path]) -> list[Path]:
    """The package.json files npm may read as the package's own. npm unpacks a tarball without its first path component
    (package/package.json -> package.json), so in an unpacked tarball every package.json exactly one folder below the
    archive root counts (several top folders land in the same place). A shallower decoy beside it used to be taken as
    the root and hid the real install scripts; the shallowest ones are still read too, so nothing is dropped."""
    pkgs = [f for f in files if f.name == "package.json" and f.is_file()]
    if not pkgs:
        return []

    def depth(f):
        idx = [k for k, p in enumerate(f.parts) if p.endswith(".unpacked")]
        return len(f.parts) - 1 - idx[-1] if idx else None

    low = min(len(f.parts) for f in pkgs)
    return [f for f in pkgs if len(f.parts) == low or depth(f) == 2]


def write_lifecycle(files: list[Path], dest: Path, base_name: str, events: tuple = LIFECYCLE) -> list[Path]:
    """What the install scripts of the package root's package.json run (run_texts) as `package.json#<event>...` files
    (read by the rules and behavior/ as install-time code; the evidence then points at the event). Returns the files."""
    roots = [f for f in root_package_jsons(files) if lifecycle_scripts(f, events) or (f.parent / "binding.gyp").is_file()]
    out: list[Path] = []
    for i, pj in enumerate(roots):
        texts, _ = run_texts(pj.parent, _read_json(pj), events, idx=f".{i}" if len(roots) > 1 else "", copy_all=False)
        if not texts:
            continue
        out_dir = dest / f"{base_name}.scripts.unpacked"
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            f = out_dir / name
            f.write_text(text)
            out.append(f)
    return out


def install_time_files(files: list[Path], events: tuple = LIFECYCLE) -> list[str]:
    """Package files the install scripts run (`node install.js`, `sh ./scripts/postinstall.sh`, `node test/setup`, the
    Makefile of `make`, the .gyp files of node-gyp), relative to the package root: code in them runs at install, not
    when the package is used (attack_path.context_of, behavior/)."""
    out = []
    for root_json in root_package_jsons(files):
        root = root_json.parent
        runs = install_runs(root, _read_json(root_json), events)
        out += [rel for _, rel, _ in runs.files]
        out += [n for n in runs.named if Path(n).suffix.lower() in _CODE_SUFFIX and _inside(root, n) is not None]
        if runs.gyp:
            out += [_rel(root, p) for p in sorted(root.rglob("*")) if p.suffix.lower() in GYP_SUFFIXES and p.is_file()]
    return list(dict.fromkeys(out))


def script_named_files(files: list[Path]) -> list[str]:
    """Paths the root package.json's scripts name (as written, without `./`) - kept by extract() whatever their suffix."""
    out = []
    for root_json in root_package_jsons(files):
        doc = _read_json(root_json)
        runs = install_runs(None, doc, tuple(k for k in _scripts_of(doc) if isinstance(k, str)))
        out += [n for n in runs.named if n not in (".", "") and _inside(Path("."), n) is not None]
        main = doc.get("main")
        if isinstance(main, str) and _inside(Path("."), main) is not None:
            out.append(re.sub(r"^\./", "", main))
        # bin files run as commands whatever their suffix (`"bin": {"x": "bin/cli"}`, a #! script without one)
        b = doc.get("bin")
        for v in ([b] if isinstance(b, str) else list(b.values()) if isinstance(b, dict) else []):
            if isinstance(v, str) and v.strip() and _inside(Path("."), v) is not None:
                out.append(re.sub(r"^\./", "", v))
    return list(dict.fromkeys(out))


def _binary_mains(root: Path) -> tuple:
    """The archive path of the package's `main` when node can only load it as a native add-on, else (): exactly
    `x.node` (node reads any other spelling, and a file named just `.node`, as JavaScript), in a package with one top
    folder, no command (`bin`), no install script and no binding.gyp, so nothing in it can run that file as text."""
    files = list(root.rglob("*"))
    roots = root_package_jsons(files)
    if len(roots) != 1 or roots[0].parent.parent != root:
        return ()
    top = roots[0].parent
    if any(top not in f.parents or (f.parent == top and f.name.lower() == "binding.gyp") for f in files if f.is_file()):
        return ()
    doc = _read_json(roots[0])
    main, scripts = doc.get("main"), doc.get("scripts") or {}
    if not isinstance(main, str) or not main.endswith(".node") or main.endswith("/.node") or main == ".node" or not isinstance(scripts, dict) or any(e in scripts for e in LIFECYCLE):
        return ()
    main = main[2:] if main.startswith("./") else main
    if doc.get("bin") or doc.get("directories") or ".." in main.split("/"):
        return ()
    return (f"{roots[0].parent.relative_to(root).as_posix()}/{main}",)


def extract(raw: bytes, root: Path, skipped: list) -> list[Path]:
    """Unpack an npm tarball with KEEP_SUFFIXES, then the files its scripts name that those left out (`sh setup`,
    `python3 setup.cfg`, `node test/setup`). A large native binary they name (`"main": "next-swc.linux-x64-gnu.node"`,
    143 MB) is only listed as one, as the binaries of a PyPI wheel are: the rest of the package is still checked. Only a
    `.node` main of a package that runs nothing at install (_binary_mains; `sh x.node` would run it as text)."""
    import safe_extract
    safe_extract.extract_targz(raw, root, skipped, KEEP_SUFFIXES)
    named = script_named_files(list(root.rglob("*")))
    extra = tuple(dict.fromkeys(s for n in named for s in ("/" + n.lower().rstrip("/"), "/" + n.lower().rstrip("/") + "/index.js")))
    if extra:
        safe_extract.extract_targz(raw, root, [], extra, leave_native=_binary_mains(root))
    _merge_top_folders(root)
    return list(root.rglob("*"))


MAX_ROOTS = 4


def _merge_top_folders(root: Path) -> None:
    """npm drops the first path component of every file, so the files of all top folders land in the package's folder: a
    `binding.gyp` or a script beside `package/`, in a folder of its own, runs like one inside it. Each folder with a
    package.json gets the files of the others it has none of (the originals stay). Raises (the scan fails: a REVIEW)
    when the package cannot be laid out."""
    import shutil
    files = [f for f in root.rglob("*") if f.is_file()]
    tops = {f.parent for f in root_package_jsons(files) if f.parent == root or f.parent.parent == root}
    if len({f.relative_to(root).parts[0] for f in files}) < 2:
        return                                     # one top folder, as npm pack writes it
    placed = []                                    # (path in the installed package, file)
    for f in files:
        rel = f.relative_to(root).parts
        placed.append((Path(*(rel[1:] or rel)), f))
    todo = [(top / rel, f) for top in tops for rel, f in placed if top not in f.parents and not (top / rel).exists()]
    if todo and len(tops) > MAX_ROOTS:
        raise ValueError(f"unusual npm package: {len(tops)} top folders with a package.json")
    for target, f in todo:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, target)


def inline_node_code(cmd: str) -> str | None:
    """The code of `node -e CODE` / `node --eval=CODE` / `node -p CODE` in a lifecycle command, else None."""
    import shlex
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return None
    for i, t in enumerate(toks):
        if Path(t).name not in ("node", "nodejs"):
            continue
        for j in range(i + 1, len(toks)):
            a = toks[j]
            if a in ("-e", "--eval", "-p", "--print") and j + 1 < len(toks):
                return toks[j + 1]
            if a.startswith(("--eval=", "--print=")):
                return a.split("=", 1)[1]
            if not a.startswith("-"):
                break
    return None


def fetch(name: str, spec: str | None, dest: Path, meta: dict | None = None, info: dict | None = None) -> tuple[str | None, list[Path]]:
    """(resolved version, unpacked files + lifecycle files). Nothing is run. info gets artifact, scripts, integrity."""
    meta = meta or metadata(name)
    version = pick_version(meta, spec)
    if version is None:
        raise ValueError(f"no version on npm matches '{name}@{spec or 'latest'}'")
    dist = ((meta.get("versions") or {}).get(version) or {}).get("dist") or {}
    url = dist.get("tarball", "")
    if not url.startswith(REGISTRY + "/"):
        raise ValueError("tarball address in the npm metadata is not registry.npmjs.org")
    stop = (info or {}).get("stop")
    if stop is not None and stop.is_set():
        raise net.Stopped("download not started: OSV lists this release as malicious")
    with net.urlopen(url, timeout=TIMEOUT) as resp:
        raw = net.read_capped(resp, MAX_TARBALL_BYTES + 1, stop)
    if len(raw) > MAX_TARBALL_BYTES:
        raise ValueError(f"package too large, code not scanned (>{MAX_TARBALL_BYTES >> 20}MB limit)")
    base = f"{name.replace('/', '__')}-{version}"
    root = dest / f"{base}.tgz.unpacked"
    root.mkdir(parents=True, exist_ok=True)
    skipped: list = []
    files = extract(raw, root, skipped)
    life = write_lifecycle(files, dest, base)
    if info is not None:
        info.update(artifact=url.rsplit("/", 1)[-1], artifact_kind="npm", skipped=skipped, root=str(root),
                    scripts={f.name.split("#", 1)[1][:-3]: f.read_text().strip()[:200] for f in life
                             if f.suffix == ".sh" and "~" not in f.name},
                    integrity=dist.get("integrity"))
    return version, files + life


# ------------------------------------------------------------------------------------------ the locked dependency tree



def malicious_releases(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
    """{(name, version): [MAL- ids]} for the releases OSV's malicious-packages records name. One batch request per
    1,000 releases, asked again in smaller pieces when it fails (osv_batch); raises when OSV still could not be asked.
    Only the ids come back, which is enough (MAL- is the malicious-packages database)."""
    import osv_batch
    import rule_engine
    prefixes = rule_engine.current().malicious_id_prefixes
    pairs = list(dict.fromkeys(pairs))
    results = osv_batch.query([{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in pairs], TIMEOUT)
    try:
        import scan_engine
        scan_engine.note_osv_batch("npm", pairs, results)    # the scans and cached verdicts of these use it
    except Exception:
        pass
    out: dict = {}
    for (n, v), r in zip(pairs, results):
        ids = [x.get("id", "") for x in (r or {}).get("vulns", []) if str(x.get("id", "")).startswith(prefixes)]
        if ids:
            out[(n, v)] = ids
    return out


# ------------------------------------------------------------------------- dependencies that run code at install
# npm runs the preinstall / install / postinstall scripts of EVERY package in the tree, not only the ones named in the
# command - the usual way in for npm attacks (ua-parser-js 2021, the 2025 Shai-Hulud worm). Scanning every dependency's
# code would take minutes; scanning the ones that have an install script is what matters for "code runs at install".
# The registry's abbreviated document and package-lock.json both say which versions have one (hasInstallScript).

TREE_MAX_PACKAGES = 5000          # distinct packages per command, only a bomb limit: 198 popular packages measured at most 537 (nuxt, 4 s)
TREE_WORKERS = 8


HOSTED_GIT = ("github.com", "gitlab.com", "bitbucket.org")
_SCP_GIT = re.compile(r"^(?:git\+)?[^@/\s:]+@([^:/\s]+):")          # git@host:owner/repo


def off_registry_source(spec: str) -> str | None:
    """The host of a dependency spec npm fetches from outside the registry and the three big git hosts: an http(s)
    tarball URL, or a git URL on another host (`git+https://git.example.net/x.git`, `git@host:x/y`). None for a version
    range, a tag, an alias, a local path, and git / URLs on github.com, gitlab.com or bitbucket.org (a spec with no
    readable host is "unknown host")."""
    s = str(spec or "").strip()
    low = s.lower()
    m = _SCP_GIT.match(s)
    if m:
        host = m.group(1).lower()
    elif low.startswith(("http://", "https://", "git+", "git://")):
        try:
            host = (urllib.parse.urlsplit(s[4:] if low.startswith("git+") else s).hostname or "").lower()
        except ValueError:
            host = ""
    else:
        return None                     # a range, a tag, npm:alias, file:/link:, github:/gitlab:/bitbucket:, owner/repo
    if any(host == h or host.endswith("." + h) for h in HOSTED_GIT):
        return None
    return host or "unknown host"


_HOSTED_PREFIX = re.compile(r"^(github|gitlab|bitbucket|gist):", re.I)
_GH_SHORTHAND = re.compile(r"^[A-Za-z0-9][\w.-]*/[\w.-]+(#.*)?$")      # "owner/repo" or "owner/repo#ref": npm reads it as GitHub


def hosted_git_source(spec: str) -> str | None:
    """The host of a dependency spec npm fetches from github.com, gitlab.com or bitbucket.org (`github:o/r`, the
    `o/r#ref` shorthand, a git or https URL on those hosts): installed with its install scripts, but not from the
    registry, so the dependency walk cannot follow it. Taken-over packages hid their payload this way in 2026
    (an optional dependency on a commit of a look-alike repository). None for anything else."""
    s = str(spec or "").strip()
    m = _HOSTED_PREFIX.match(s)
    if m:
        return {"github": "github.com", "gist": "gist.github.com", "gitlab": "gitlab.com",
                "bitbucket": "bitbucket.org"}[m.group(1).lower()]
    if _GH_SHORTHAND.match(s) and not s.startswith(("file:", "link:", "npm:", "workspace:")):
        return "github.com"
    low = s.lower()
    m2 = _SCP_GIT.match(s)
    if m2:
        host = m2.group(1).lower()
    elif low.startswith(("http://", "https://", "git+", "git://")):
        try:
            host = (urllib.parse.urlsplit(s[4:] if low.startswith("git+") else s).hostname or "").lower()
        except ValueError:
            return None
    else:
        return None
    return next((h for h in HOSTED_GIT if host == h or host.endswith("." + h)), None)


TREE_TIME_NOTE = "dependency tree not fully checked within the time limit"               # checks/npm.py: a REVIEW
DATES_TIME_NOTE = "dependency publish times not all read within the time limit"         # so is this one


def install_script_deps(roots: list[tuple[str, str | None]], deadline: float, skip: set | None = None,
                        resolved: list | None = None, off_registry: list | None = None) -> tuple[list[dict], list[str]]:
    """([{name, version, via}] of packages in the dependency tree of `roots` (name, spec) whose resolved version has an
    install script, [notes]). The tree is resolved like npm does for a fresh install (dependencies + optionalDependencies,
    highest version in range; a package that is itself one of `roots` is not fetched again when the version named there
    fits the range, and is another copy in the tree when it does not). `skip` = names, or (name, version) pairs, already
    scanned. Stops at TREE_MAX_PACKAGES or `deadline` (noted).
    `resolved`, when given, receives every {name, version, via} of the tree (for the OSV check of the whole tree).
    `off_registry`, when given, receives {name, spec, host, of, via} for each dependency fetched from a URL or a git
    repository, github / gitlab / bitbucket included (off_registry_source, hosted_git_source): npm installs it, the
    walk cannot follow it."""
    import time
    from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
    skip = set(skip or ())
    seen: set = set()                     # (name, range) pairs resolved: one package is asked for with many ranges
    names: set = set()                    # distinct packages - what the limit counts
    found: list[dict] = []
    notes: list[str] = []
    roots = list(dict.fromkeys(tuple(r) for r in roots))
    queue = [(n, s, None) for n, s in roots]
    root_names = {n for n, _ in roots}
    roots_left = set(roots)               # until their versions are known, a dependency on one of them waits
    root_versions: dict = {}              # name -> versions the roots install
    waiting: list = []

    def root_fits(name, spec) -> bool:
        try:
            return any(pick_version({"versions": {v: {}}}, spec) == v for v in root_versions.get(name, ()))
        except Exception:
            return False
    meta_cache: dict = {}

    def resolve(name, spec):
        meta = meta_cache.get(name) or metadata(name)
        meta_cache[name] = meta
        version = pick_version(meta, spec)
        info = ((meta.get("versions") or {}).get(version) or {}) if version else {}
        return version, info, meta.get("modified")

    with ThreadPoolExecutor(TREE_WORKERS) as pool:
        running: dict = {}
        while queue or running or waiting:
            if waiting and not roots_left:
                queue, waiting = waiting + queue, []
            while queue and len(running) < TREE_WORKERS * 2:
                name, spec, via = queue.pop(0)
                if via is not None and name in root_names:
                    if roots_left:
                        waiting.append((name, spec, via))
                        continue
                    if root_fits(name, spec):
                        continue                  # npm keeps the copy the command installs
                if (name, spec) in seen or not valid_name(name):
                    roots_left.discard((name, spec))
                    continue
                if name not in names and len(names) >= TREE_MAX_PACKAGES:
                    notes.append(f"many dependencies: only the first {TREE_MAX_PACKAGES} distinct packages checked")
                    queue.clear()
                    break
                seen.add((name, spec))
                names.add(name)
                running[pool.submit(resolve, name, spec)] = (name, spec, via)
            if not running:
                if waiting and not roots_left:
                    continue
                break
            left = deadline - time.monotonic()
            if left <= 0:
                notes.append(TREE_TIME_NOTE)
                break
            done, _ = wait(list(running), timeout=left, return_when=FIRST_COMPLETED)
            for fut in done:
                name, spec, via = running.pop(fut)
                if via is None:
                    roots_left.discard((name, spec))
                try:
                    version, info, modified = fut.result()
                except Exception:
                    continue                      # an unreadable dependency: npm itself would fail on it
                if not version or not fits_platform(info):
                    continue                      # npm skips a package built for another OS / CPU (and its tree)
                if via is None:
                    root_versions.setdefault(name, []).append(version)
                if resolved is not None:
                    resolved.append({"name": name, "version": version, "via": via, "modified": modified})
                if info.get("hasInstallScript") and name not in skip and (name, version) not in skip:
                    found.append({"name": name, "version": version, "via": via})
                for key in ("dependencies", "optionalDependencies"):
                    for dep, dspec in (info.get(key) or {}).items() if isinstance(info.get(key), dict) else []:
                        if not isinstance(dspec, str):
                            continue
                        host = (off_registry_source(dspec) or hosted_git_source(dspec)) if off_registry is not None else None
                        if host:
                            off_registry.append({"name": dep, "spec": dspec, "host": host, "of": name, "via": via})
                        elif not dspec.startswith(("file:", "link:", "git", "http", "workspace:")):
                            queue.append((dep, dspec, via or name))
        for fut in running:
            fut.cancel()
    unique = {(f["name"], f["version"]): f for f in found}
    return list(unique.values()), list(dict.fromkeys(notes))


def _npm_platform() -> tuple[str, str]:
    """(os, cpu) as npm names them for the machine the guard runs on (the one npm installs on)."""
    import platform
    import sys
    osn = {"win32": "win32", "darwin": "darwin", "cygwin": "win32"}.get(sys.platform,
                                                                       "linux" if sys.platform.startswith("linux") else sys.platform)
    m = platform.machine().lower()
    cpu = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64", "i386": "ia32", "i686": "ia32",
           "armv7l": "arm", "ppc64le": "ppc64", "s390x": "s390x"}.get(m, m)
    return osn, cpu


def _allowed(values, current: str) -> bool:
    """npm's `os` / `cpu` lists: names allow, "!name" excludes; no list allows everything."""
    if not isinstance(values, list) or not values:
        return True
    vals = [str(v) for v in values]
    if any(v == "!" + current for v in vals):
        return False
    allow = [v for v in vals if not v.startswith("!")]
    return not allow or current in allow


def fits_platform(info: dict) -> bool:
    """Whether npm would install this version here (its package.json `os` and `cpu`). The registry's abbreviated
    document has no `libc`, so a glibc / musl pair both count (one of them more than npm installs)."""
    osn, cpu = _npm_platform()
    return _allowed(info.get("os"), osn) and _allowed(info.get("cpu"), cpu)


RECENT_CHECK_WORKERS = 8
RECENT_CHECK_MAX = 5000           # full registry documents fetched per command to date candidate versions: only a bomb
                                  # limit (20 left most of a large tree undated: nuxt 159 candidates, 2026-12-09)
RECENT_DOC_MAX_BYTES = 16 * 1024 * 1024   # larger ones (thousands of versions: old, popular packages) are not dated
                                          # here - noted; OSV still checks them


def recent_releases(tree: list[dict], days: int, deadline: float, skip: set | None = None,
                    now=None) -> tuple[list[dict], list[str]]:
    """The entries of a resolved tree whose version was published within `days` (newest first), [notes]. The
    abbreviated document npm installs from has no per-version times, only the package's last change (`modified`): a
    package unchanged for longer cannot have a recent version, so only the others get their full document (`time`)."""
    import time
    from concurrent.futures import ThreadPoolExecutor, wait
    from datetime import datetime, timedelta, timezone
    now = now or datetime.now(timezone.utc)
    cut = now - timedelta(days=days)
    skip = set(skip or ())

    def when(s):
        try:
            t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
            return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None
    cands, notes = [], []
    for d in tree:
        m = when(d.get("modified"))
        if d["name"] in skip or (d["name"], d["version"]) in skip or (m is not None and m < cut):
            continue                              # unchanged for longer than `days`: no recent version
        cands.append(d)
    cands = list({(d["name"], d["version"]): d for d in cands}.values())
    if len(cands) > RECENT_CHECK_MAX:
        notes.append(f"only {RECENT_CHECK_MAX} of {len(cands)} recently changed dependencies dated")
        cands = cands[:RECENT_CHECK_MAX]
    out = []
    if not cands:
        return out, notes
    try:                                          # dated before (verdict_cache): a publish time does not change
        import verdict_cache
    except Exception:
        verdict_cache = None
    left = []
    for d in cands:
        known = verdict_cache.published(d["name"], d["version"]) if verdict_cache else None
        if known is None:
            left.append(d)
        else:
            t = when(known) if known else None
            if t is not None and t >= cut:
                out.append({**d, "published": t.isoformat()})
    cands = left
    if not cands:
        out.sort(key=lambda d: d["published"], reverse=True)
        return out, notes
    pool = ThreadPoolExecutor(RECENT_CHECK_WORKERS)
    try:
        futs = {pool.submit(_publish_times, d["name"], RECENT_DOC_MAX_BYTES): d for d in cands}
        done, pending = wait(futs, timeout=max(0.0, deadline - time.monotonic()))
        if pending:
            notes.append(DATES_TIME_NOTE)
        too_big = 0
        for f in done:
            d = futs[f]
            try:
                times = f.result()
            except Exception:
                continue
            if times is None:
                too_big += 1
                continue
            t = when(times.get(d["version"]))
            if verdict_cache:
                verdict_cache.note_published(d["name"], d["version"], t.isoformat() if t else "")
            if t is not None and t >= cut:
                out.append({**d, "published": t.isoformat()})
        if too_big:
            notes.append(f"{too_big} dependencies with a registry document over {RECENT_DOC_MAX_BYTES >> 20} MB not dated "
                         "(OSV still checked them)")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    out.sort(key=lambda d: d["published"], reverse=True)
    return out, notes


def lock_install_scripts(lock: dict, every: bool = False) -> list[dict]:
    """[{name, version, via}] of package-lock.json (v2/v3) entries marked hasInstallScript. every: all installed
    entries instead (post.json transitive all_ages), each with "script": whether it has an install script."""
    out = []
    for path, info in (lock.get("packages") or {}).items():
        if not (path.startswith("node_modules/") and isinstance(info, dict) and (every or info.get("hasInstallScript"))
                and info.get("version") and not info.get("link") and fits_platform(info)):
            continue
        parts = path.split("node_modules/")
        name = parts[-1].rstrip("/")
        via = parts[1].rstrip("/") if len(parts) > 2 else None
        out.append({"name": name, "version": str(info["version"]), "via": via})
        if every:
            out[-1]["script"] = bool(info.get("hasInstallScript"))
    return out
