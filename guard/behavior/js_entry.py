"""Which JavaScript files of an npm package run when the package is loaded.

`require("pkg")` / `import "pkg"` runs the entry files package.json declares (main, module, browser, exports) and the
files they load with a literal relative require / import, transitively. Other files (browser builds, CDN bundles, files
only a deep `require("pkg/dist/x.js")` reaches) run only when someone asks for them by path. `bin` files, and the files
they load the same way, run as commands.

When a loaded file asks for a module by a computed name (`require(name)`, `import(x)`) the files it can reach are not
known; then every file is taken to run on load, as before (None).
"""
from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path

_EXTS = (".js", ".cjs", ".mjs", ".jsx")
# Node runs any other file it is asked to load as JavaScript (`"main": "system.img"`, `require("./data.db")`), except
# these: JSON, native addons, and the assets bundlers turn into modules (a style sheet, a picture, a template)
_NOT_CODE = (".json", ".json5", ".node", ".wasm", ".css", ".scss", ".sass", ".less", ".styl", ".html", ".htm", ".svg",
             ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".md", ".txt", ".graphql", ".gql", ".vue", ".svelte",
             ".yaml", ".yml", ".ts", ".tsx", ".mts", ".cts", ".map", ".woff", ".woff2", ".ttf", ".eot", ".exe", ".dll",
             ".so", ".dylib", ".jsc")
_SPEC = r"""(?:'([^'\n]*)'|"([^"\n]*)"|`([^`$\n]*)`)"""
_STATIC = re.compile(r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s*|\bimport\s+|\bexport\s*\*\s*from\s*)""" + _SPEC)
_CALL = re.compile(r"""(?<![\w$.])(?:require|import)\s*\(\s*([^\s)])""")
# require used as a value or through another name loads modules this cannot follow: `const r = require; r(x)`,
# `factory(require)`, `module.require(x)`, `createRequire(url)(x)`, `globalThis["require"]`
_ALIAS = re.compile(r"""(?:[=:(,?]|\breturn)\s*require\s*(?:[;,)}\n]|$)|\bmodule\s*\.\s*require\s*\(\s*[^'"`\s)]"""
                    r"""|\bcreateRequire\s*\(|\[\s*['"`]require['"`]\s*\]""", re.M)
_READ_LIMIT = 8 * 1024 * 1024
# a file of the package named as a string: what spawn("node", [f]), fork(f), new Worker(f) or a path built from
# __dirname runs. Any such string in loaded code counts as loaded too (a file named and not run costs one more read)
_FILE_LITERAL = re.compile(r"""['"`]((?:\.{0,2}/)?[\w@.\-/]+\.(?:c|m)?js)['"`]""")
_DIRNAME_JOIN = re.compile(r"""\.(?:join|resolve)\(\s*__dirname\s*((?:,\s*['"`][^'"`\n]+['"`]\s*)+)\)""")


def _strings(node, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            _strings(v, out)
    elif isinstance(node, list):
        for v in node:
            _strings(v, out)


def _entry_specs(pkg: dict) -> tuple[list[str], list[str]]:
    """(files loading the package runs, bin files) as written in package.json. Subpath patterns ("./x/*") are left out:
    those files load only when asked for by path."""
    load: list[str] = []
    main = pkg.get("main")
    load.append(main if isinstance(main, str) and main.strip() else "index.js")
    for key in ("module", "browser"):
        v = pkg.get(key)
        if isinstance(v, str):
            load.append(v)
        elif isinstance(v, dict) and key == "browser":
            load += [x for x in v.values() if isinstance(x, str)]
    exp = pkg.get("exports")
    if exp is not None:
        if isinstance(exp, dict) and any(isinstance(k, str) and k.startswith(".") for k in exp):
            for k, v in exp.items():
                if isinstance(k, str) and "*" not in k:
                    _strings(v, load)
        else:
            _strings(exp, load)
    load = [x for x in load if "*" not in x]
    bins: list[str] = []
    b = pkg.get("bin")
    if isinstance(b, str):
        bins.append(b)
    elif isinstance(b, dict):
        bins += [x for x in b.values() if isinstance(x, str)]
    return load, bins


def _resolve(spec: str, base_dir: str, files: dict[str, Path], depth: int = 0) -> str | None:
    p = posixpath.normpath(posixpath.join(base_dir, spec)).lstrip("/")
    if p.startswith(".."):
        return None
    for cand in (p, *(p + e for e in _EXTS)):
        if cand in files:
            return cand
    nested = files.get(posixpath.join(p, "package.json"))    # a folder: its package.json main first, then index
    if nested is not None and depth < 8:
        try:
            main = json.loads(nested.read_text(encoding="utf-8-sig", errors="replace")).get("main")
        except (OSError, ValueError):
            main = None
        if isinstance(main, str) and main.strip():
            hit = _resolve(main, p, files, depth + 1)
            if hit:
                return hit
    for cand in (posixpath.join(p, "index" + e) for e in _EXTS):
        if cand in files:
            return cand
    return None


_BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                 b"\xca\xfe\xba\xbe", b"PK\x03\x04", b"\x1f\x8b", b"\x00asm", b"\x89PNG", b"\xff\xd8\xff", b"GIF8")


def _text_code(rel: str, files: dict[str, Path]) -> bool:
    """A file of another suffix that Node would run as JavaScript when asked to load it: not an asset and not a file of
    a binary format (an executable, an archive, a picture). Bytes past the start do not matter: a comment can hold
    any (`/** !<arch>...` in front of the code)."""
    if rel.lower().endswith(_NOT_CODE):
        return False
    try:
        with open(files[rel], "rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    return bool(head.strip()) and not head.startswith(_BINARY_MAGIC)


def other_entries(files: dict[str, Path]) -> dict[str, str]:
    """{file: "import" | "command"} for the entry files package.json names (main, exports, bin) that have no JavaScript
    suffix but that Node runs as JavaScript (`"main": "system.img"`): known even when loaded_files cannot tell the rest."""
    pj = files.get("package.json")
    if pj is None:
        return {}
    try:
        pkg = json.loads(pj.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return {}
    if not isinstance(pkg, dict):
        return {}
    load, bins = _entry_specs(pkg)
    out: dict[str, str] = {}
    for specs, phase in ((bins, "command"), (load, "import")):
        for s in specs:
            r = _resolve(s, "", files)
            if r and not r.endswith(_EXTS) and _text_code(r, files):
                out[r] = phase
    return out


def _requests(text: str) -> tuple[list[str], bool]:
    """(literal module names the text loads, whether it also loads one by a computed name)."""
    specs = [a or b or c for a, b, c in _STATIC.findall(text)]
    dynamic = any(m.group(1) not in "'\"`" for m in _CALL.finditer(text)) or bool(_ALIAS.search(text))
    return specs, dynamic


def loaded_files(files: dict[str, Path], name: str | None = None) -> tuple[set[str], set[str]] | None:
    """({package-relative files that run on load}, {bin files and the files they load}) or None when the first cannot
    be told (no package.json, or a loaded file asks for a module by a computed name). `files` maps package-relative
    paths to the extracted files."""
    pj = files.get("package.json")
    if pj is None:
        return None
    try:
        pkg = json.loads(pj.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(pkg, dict):
        return None
    name = name or (pkg.get("name") if isinstance(pkg.get("name"), str) else None)
    load_specs, bin_specs = _entry_specs(pkg)
    seen = _walk([r for r in (_resolve(s, "", files) for s in load_specs) if r], files, name, strict=True)
    if seen is None:
        return None
    # a command runs its bin file and what that loads (a bin that loads modules by computed names still runs the
    # ones it names literally); files loading the package runs anyway stay "import"
    bins = {r for r in (_resolve(s, "", files) for s in bin_specs) if r}
    cmd = _walk(sorted(bins), files, name, strict=False) or set()
    return seen, (bins | cmd) - seen


def _walk(todo: list[str], files: dict[str, Path], name: str | None, strict: bool) -> set[str] | None:
    """The files these files load, transitively (themselves included). strict: None as soon as one loads a module by
    a computed name or is too large to read."""
    seen: set[str] = set()
    while todo:
        rel = todo.pop()
        if rel in seen or not (rel.endswith(_EXTS) or _text_code(rel, files)):
            continue
        seen.add(rel)
        try:
            if files[rel].stat().st_size > _READ_LIMIT:
                if strict:
                    return None
                continue
            text = files[rel].read_text(errors="replace")
        except OSError:
            if strict:
                return None
            continue
        specs, dynamic = _requests(text)
        if dynamic and strict:
            return None
        named = [m.group(1) for m in _FILE_LITERAL.finditer(text)]
        named += ["/".join(re.findall(r"""['"`]([^'"`]+)['"`]""", m.group(1))) for m in _DIRNAME_JOIN.finditer(text)]
        for lit in named:
            if "://" in lit:
                continue
            target = _resolve(lit if lit.startswith(".") else "./" + lit, posixpath.dirname(rel), files) \
                or _resolve(lit.lstrip("./"), "", files)
            if target and target not in seen:
                todo.append(target)
        for spec in specs:
            if spec.startswith("."):
                target = _resolve(spec, posixpath.dirname(rel), files)
            elif name and spec.startswith(name + "/"):
                target = _resolve("./" + spec[len(name) + 1:], "", files)
            else:
                continue                          # another package: scanned as a dependency of its own
            if target and target not in seen:
                todo.append(target)
    return seen
