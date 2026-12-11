"""
AegisPilot ML - code features (version 3): counts computed from a package archive's bytes. The code is read as text
and parsed, never run, and nothing is written to disk.

Version 2 fixed false alarms found by reviewing alerts on 300 new packages:
  1. the exec pattern counted method calls such as re.compile( - a call preceded by "." or a word character is skipped
  2. the credential-theft pattern ignored case and matched "local state" in comments or "PasskeyLogin" in names -
     'Login Data' / 'Local State' now match case-sensitively inside quotes only, keylog only at a word start
  3. comments and docstrings were counted - they are removed first (data hidden in string variables is still read)
  4. "requests." matched variable names (self.requests) and prose - only real calls and imports count

Version 3 adds when code runs (benign tools also run commands and decode data; running it at install or import is
the signal):
  auto_process      external commands run at import or install time
  auto_network      network access at import or install time
  auto_exec         exec / eval at import or install time
  decode_exec_chain decoded data passed straight to exec / eval (exec(b64decode(...)))
  "At import or install time": not inside a function or lambda; module level and class bodies count, all of setup.py
  counts, the body of `if __name__ == "__main__":` does not. Function definitions named compile( are not exec calls.
"""
import io
import itertools
import re
import tarfile
import zipfile
import ast
import tokenize
import workers

VERSION = 3
MAX_MEMBER = 5 * 1024 * 1024    # largest single file read (compression bombs)
MAX_TOTAL = 60 * 1024 * 1024    # total read from one package
MAX_DEPTH = 2                   # archives inside archives: two levels
TOKENIZE_LIMIT = 500_000        # larger files: only comment lines are removed (speed)
MAX_INFLATED = 512 * 1024 * 1024   # one compressed stream (tar.gz/bz2/xz) inflates to at most this (a 20MB bomb inflated to 20GB)
MAX_INFLATED_TOTAL = 1024 * 1024 * 1024   # all streams, nested ones included
MAX_RATIO = 150                    # inflated / compressed size: real sdists reach about 24, bombs about 1000


class ArchiveLimitError(Exception):
    """An archive limit was reached: the code is not read, the metadata model is used and code_source says why."""


ARCHIVE_EXT = (".zip", ".whl", ".tar.gz", ".tgz", ".tar.bz2", ".tar")

PAT = {
    # the builtins exec / eval / compile only: not method calls (re.compile(, self.eval() nor definitions (def compile()
    "exec": re.compile(r"(?<![\w.])(?<!def )(?:exec|eval|compile)\s*\("),
    "decode": re.compile(r"b64decode|b32decode|a85decode|zlib\.decompress|marshal\.loads|"
                         r"codecs\.decode|bytes\.fromhex"),
    "process": re.compile(r"\bsubprocess\b|\bos\.system\b|\bos\.popen\b|\bPopen\s*\(|\bpty\.spawn\b"),
    # requests: real calls (requests.get( ...) and imports only
    "network": re.compile(r"\burllib\b|(?<![\w.])requests\.(?:get|post|put|delete|patch|head|request|Session)\b"
                          r"|^\s*(?:import|from)\s+requests\b|\bsocket\.|\bhttp\.client\b|\burlopen\b"
                          r"|\bhttpx\b|\baiohttp\b", re.M),
    # addresses ignore case; browser file names match case-sensitively inside quotes only
    "sensitive": re.compile(r"(?i:discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com"
                            r"|\bngrok\b|\bkeylog)|\.ssh/"
                            r"|['\"][^'\"\n]*(?:Login Data|Local State)[^'\"\n]*['\"]"),
}
LONG_BLOB = re.compile(r"[A-Za-z0-9+/=_\-]{200,}")
# strings without which a PAT pattern cannot match: checked first, the regex runs only when one is there
_NEEDS = {"exec": ("exec", "eval", "compile"),
          "decode": ("b64decode", "b32decode", "a85decode", "zlib.decompress", "marshal.loads", "codecs.decode",
                     "bytes.fromhex"),
          "process": ("subprocess", "os.system", "os.popen", "Popen", "pty.spawn"),
          "network": ("urllib", "requests", "socket.", "http.client", "urlopen", "httpx", "aiohttp"),
          "sensitive": (".ssh/", "Login Data", "Local State")}
_NEEDS_LOWER = ("discord", "api.telegram.org", "pastebin.com", "ngrok", "keylog")   # the case-insensitive part


def _pat_counts(code):
    low = None
    out = {}
    for k, p in PAT.items():
        hit = any(s in code for s in _NEEDS[k])
        if not hit and k == "sensitive":   # (?i) also matches a few non-ASCII letters (e.g. U+017F for s): no skip then
            low = code.lower()
            hit = not code.isascii() or any(s in low for s in _NEEDS_LOWER)
        out[k] = (_count(k, code) if k in _LITERALS else len(p.findall(code))) if hit else 0
    return out


# Every match of these patterns contains one of its _NEEDS strings. In a large file the pattern runs only on the lines
# around those strings (the regex engine cannot skip ahead to a look-behind, \b or ^, so it tries every branch at every
# character; a plain list of literals it scans about 15 times faster). Same count as findall on the whole text.
_LITERALS = {k: re.compile("|".join(map(re.escape, _NEEDS[k]))) for k in ("exec", "process", "network")}
_LITERALS["chain"] = re.compile("exec|eval")
WINDOW_MIN = 20_000              # smaller texts: one findall is cheaper than the windows


def _isword(ch):
    return ch.isalnum() or ch == "_"        # re's \w on str


def _count(k, code):
    """len(pattern k .findall(code)), searched only in windows around the literal hits.

    A window runs from the start of the line where the match can begin to the end of the line where it can end. The
    only parts of these patterns that cross a line end are \\s* / \\s+, so a window reaches back over spaces, one word
    (import / from) and spaces again, and forward over spaces. Windows that overlap are merged. Every match holds a hit,
    so it lies inside one merged window, and no match lies between windows: the search state at a window's start is the
    same as in the whole text. ^, \\b and the look-behinds see the real text before pos (re keeps the string's start),
    and each window ends at a \\n or the text's end, where \\b and $ answer the same as at endpos."""
    p = _CHAIN_RE if k == "chain" else PAT[k]
    n = len(code)
    if n < WINDOW_MIN:
        return len(p.findall(code))
    wins = []
    for m in _LITERALS[k].finditer(code, 0, n):
        j = m.start()
        while j > 0 and code[j - 1].isspace():
            j -= 1
        while j > 0 and _isword(code[j - 1]):
            j -= 1
        while j > 0 and code[j - 1].isspace():
            j -= 1
        s = code.rfind("\n", 0, j) + 1
        e = m.end()
        while e < n and code[e].isspace():
            e += 1
        e = code.find("\n", e, n)
        wins.append((s, n if e < 0 else e))
    total = 0
    ws = we = -1
    for s, e in sorted(wins):
        if ws >= 0 and s <= we:
            we = max(we, e)
            continue
        if ws >= 0:
            total += len(p.findall(code, ws, we))
        ws, we = s, e
    if ws >= 0:
        total += len(p.findall(code, ws, we))
    return total

CODE_FEATURES = ["n_py", "code_lines", "max_line_len", "obfuscation_rate",
                 "exec_cnt", "decode_cnt", "long_blob_cnt", "process_cnt", "network_cnt",
                 "sensitive_cnt", "setup_exec", "setup_decode", "setup_process",
                 "setup_network", "setup_sensitive", "install_hook",
                 # version 3
                 "auto_process", "auto_network", "auto_exec", "decode_exec_chain"]
AUTO_FEATURES = ["auto_process", "auto_network", "auto_exec", "decode_exec_chain"]

_DOC_PREV = {tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING}
_COMMENT_LINE = re.compile(r"(?m)^[ \t]*#.*$")


def _c_tokens():
    """tokenize.generate_tokens wraps each tuple of the C tokenizer (Python 3.12+) in a TokenInfo; read the tuples
    directly, a third of the time. Used only when it gives the same tokens as generate_tokens on a sample."""
    try:
        import _tokenize
        it = _tokenize.TokenizerIter
        sample = 'def f(x):\n    """doc"""\n    return f"{x!r}"  # c\n\nclass A: pass\n'
        got = [tuple(t) for t in it(io.StringIO(sample).readline, extra_tokens=True)]
        want = [tuple(t) for t in tokenize.generate_tokens(io.StringIO(sample).readline)]
        return it if got == want else None
    except Exception:
        return None


_TOKENS = _c_tokens()


def _tokens(text):
    readline = io.StringIO(text).readline
    if _TOKENS is not None:
        return _TOKENS(readline, extra_tokens=True)
    return tokenize.generate_tokens(readline)


def strip_comments_docstrings(text):
    """Comments and docstrings replaced by spaces; line numbers and line count stay the same."""
    if len(text) > TOKENIZE_LIMIT:
        return _COMMENT_LINE.sub("", text)
    COMMENT, STRING, NL = tokenize.COMMENT, tokenize.STRING, tokenize.NL
    ends = (tokenize.NEWLINE, tokenize.ENDMARKER, COMMENT)
    try:
        spans = []                      # [(start, end)] to blank
        prev = tokenize.NEWLINE
        pending = None                  # a docstring candidate (decided by the next token)
        for typ, _, start, end, _ in _tokens(text):
            if pending is not None:
                if typ in ends:
                    spans.append(pending)          # a statement that is one string = a docstring
                pending = None
            if typ == COMMENT:
                spans.append((start, end))
            elif typ == STRING and prev in _DOC_PREV:
                pending = (start, end)
            if typ != NL and typ != COMMENT:
                prev = typ
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return _COMMENT_LINE.sub("", text)
    if not spans:
        return text
    lines = text.splitlines(keepends=True)
    for (sr, sc), (er, ec) in spans:
        for r in range(sr, min(er, len(lines)) + 1):
            line = lines[r - 1]
            body = line.rstrip("\r\n")
            nl = line[len(body):]
            a = sc if r == sr else 0
            b = min(ec if r == er else len(body), len(body))
            if a < b:
                lines[r - 1] = body[:a] + " " * (b - a) + body[b:] + nl
    return "".join(lines)


# ---------------- version 3: what runs at import or install time (AST) ----------------
_DECODE_TAIL = ("b64decode", "b32decode", "a85decode", "b85decode", "fromhex")
_DECODE_FULL = ("zlib.decompress", "marshal.loads", "codecs.decode", "gzip.decompress", "bz2.decompress",
                "lzma.decompress")


def _dotted(func):
    """The called name: subprocess.run, os.system, exec, base64.b64decode ..."""
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _kind(name):
    if not name:
        return None
    last = name.split(".")[-1]
    if name in ("exec", "eval", "compile", "builtins.exec", "builtins.eval"):
        return "exec"
    if name.startswith("subprocess.") or last in ("Popen",) or name in ("os.system", "os.popen", "pty.spawn",
                                                                          "os.execv", "os.execl", "os.spawnl"):
        return "process"
    if (name.startswith(("urllib.", "socket.", "http.client.", "httpx.", "aiohttp."))
            or last == "urlopen"
            or (name.startswith("requests.") and last in ("get", "post", "put", "delete", "patch", "head",
                                                         "request", "Session"))):
        return "network"
    if last in _DECODE_TAIL or name in _DECODE_FULL:
        return "decode"
    return None


def _is_main_guard(node):
    t = node.test
    return (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
            and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in t.comparators))


class _AutoVisitor(ast.NodeVisitor):
    def __init__(self, is_setup):
        self.is_setup = is_setup
        self.depth = 0                     # function nesting (0 = runs at import)
        self.c = {k: 0 for k in AUTO_FEATURES}

    def _in_func(self, node):
        self.depth += 1
        self.generic_visit(node)
        self.depth -= 1

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _in_func

    def visit_If(self, node):
        if _is_main_guard(node):           # the body of if __name__ == "__main__": does not run at import
            self.visit(node.test)
            self.depth += 1
            for n in node.body:
                self.visit(n)
            self.depth -= 1
            for n in node.orelse:
                self.visit(n)
        else:
            self.generic_visit(node)

    def visit_Call(self, node):
        kind = _kind(_dotted(node.func))
        auto = self.is_setup or self.depth == 0
        if auto and kind in ("process", "network", "exec"):
            self.c[f"auto_{kind}"] += 1
        if kind == "exec":                 # decoded data run right away? (anywhere)
            for arg in node.args:
                if any(isinstance(n, ast.Call) and _kind(_dotted(n.func)) == "decode" for n in ast.walk(arg)):
                    self.c["decode_exec_chain"] += 1
                    break
        self.generic_visit(node)


_CHAIN_RE = re.compile(r"(?<![\w.])(?:exec|eval)\s*\([^\n]*?(?:b64decode|b32decode|b85decode|fromhex"
                       r"|zlib\.decompress|marshal\.loads|codecs\.decode)")


_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_ITER_MAX_NESTING = 200     # deeper trees go through _AutoVisitor, so its RecursionError fallback stays the same


def _auto_counts(tree, is_setup):
    """_AutoVisitor's counts without its per-node method calls (the same rules: function bodies, decorators and
    defaults one level down, the body of if __name__ == "__main__": one level down). None when the tree nests deeper
    than _ITER_MAX_NESTING. The children are listed inline (ast.iter_child_nodes' own order: fields in order, list
    items in order) instead of through its generator: the walk is most of the time of these features."""
    c = {k: 0 for k in AUTO_FEATURES}
    stack = [(tree, 0, 0)]                  # (node, function depth, nesting)
    push, pop = stack.append, stack.pop
    AST, If, Call, funcs = ast.AST, ast.If, ast.Call, _FUNCS
    while stack:
        node, depth, nest = pop()
        if nest > _ITER_MAX_NESTING:
            return None
        n1 = nest + 1
        if isinstance(node, If) and _is_main_guard(node):
            push((node.test, depth, n1))
            for ch in node.body:
                push((ch, depth + 1, n1))
            for ch in node.orelse:
                push((ch, depth, n1))
            continue
        if isinstance(node, funcs):
            cd = depth + 1
        else:
            cd = depth
            if isinstance(node, Call):
                kind = _kind(_dotted(node.func))
                if (is_setup or depth == 0) and kind in ("process", "network", "exec"):
                    c[f"auto_{kind}"] += 1
                if kind == "exec":
                    for arg in node.args:
                        if any(isinstance(n, Call) and _kind(_dotted(n.func)) == "decode" for n in ast.walk(arg)):
                            c["decode_exec_chain"] += 1
                            break
        for field in node._fields:
            v = getattr(node, field, None)
            if isinstance(v, AST):
                push((v, cd, n1))
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, AST):
                        push((x, cd, n1))
    return c


# A name these features count must appear in the code as written: the calls (_kind: subprocess.*, Popen, os.system /
# popen / exec*, pty.spawn, urllib / socket / http.client / httpx / aiohttp, urlopen, requests.*, exec / eval / compile,
# builtins.*) and the line patterns of the fallback (PAT process / network / exec, _CHAIN_RE). ASCII code without any
# of them counts 0 everywhere, so it is not parsed and walked. Non-ASCII code is always parsed: Python folds some
# non-ASCII letters into ASCII names (NFKC), so the text check could miss them.
_AUTO_NEEDS = re.compile(r"subprocess|Popen|popen|system|spawn|execv|execl|urllib|socket|http|aiohttp|urlopen"
                         r"|requests|builtins|(?<![\w.])(?:exec|eval|compile)(?!\w)")
# the same test, faster: a list of literals is scanned quickly; the look-behind branch is checked by hand
_AUTO_LIT = re.compile(r"subprocess|Popen|popen|system|spawn|execv|execl|urllib|socket|http|aiohttp|urlopen"
                       r"|requests|builtins")
_AUTO_EXEC = re.compile(r"exec|eval|compile")


def _auto_needed(code):
    """bool(_AUTO_NEEDS.search(code)). A literal hidden inside an earlier hit (execompile) follows a letter, so the
    look-behind rejects it anyway."""
    if _AUTO_LIT.search(code):
        return True
    n = len(code)
    for m in _AUTO_EXEC.finditer(code):
        i, j = m.start(), m.end()
        if (i == 0 or not (_isword(code[i - 1]) or code[i - 1] == ".")) and (j == n or not _isword(code[j])):
            return True
    return False


def auto_features(code, is_setup):
    """Counts of risky calls that run at import or install time. Code that does not parse: unindented lines instead."""
    if code.isascii() and not _auto_needed(code):
        return {k: 0 for k in AUTO_FEATURES}
    if len(code) <= TOKENIZE_LIMIT:
        try:
            tree = ast.parse(code)
            got = _auto_counts(tree, is_setup)
            if got is not None:
                return got
            v = _AutoVisitor(is_setup)
            v.visit(tree)
            return v.c
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            pass
    c = {k: 0 for k in AUTO_FEATURES}
    # the unindented lines, each searched on its own: joined by a separator no pattern can match across (\s* stops at
    # \0, and \n gives ^, \b and the look-behinds the same answer as a line start), then one search per pattern
    top = _LINE_SEP.join(l for l in code.splitlines() if is_setup or (l[:1] not in (" ", "\t") and l.strip()))
    for k in ("process", "network", "exec"):
        if any(s in top for s in _NEEDS[k]):
            c["auto_" + k] = _count(k, top)
    c["decode_exec_chain"] = _count("chain", code)
    return c


_LINE_SEP = "\n\0\n"



AES_COMPRESS_TYPE = 99


class UnreadableArchive(Exception):
    """An archive the standard library cannot read (AES zip): code_ok=False, the metadata model is used."""


def _check_inflation(data, budget):
    """How far a gz/bz2/xz stream inflates, counted up to a limit and thrown away (nothing on disk); ArchiveLimitError
    past it. tarfile inflates the whole stream to list the members, so this runs before tarfile opens it. At most 1MB is
    inflated at a time, which bounds memory too."""
    import bz2
    import lzma
    import zlib
    if data[:2] == b"\x1f\x8b":
        make = lambda: zlib.decompressobj(31)
    elif data[:3] == b"BZh":
        make = bz2.BZ2Decompressor
    elif data[:6] == b"\xfd7zXZ\x00":
        make = lzma.LZMADecompressor
    else:
        return
    step = 1 << 20

    def pieces(d, chunk):
        yield d.decompress(chunk, step)
        if hasattr(d, "unconsumed_tail"):                      # zlib
            while d.unconsumed_tail and not d.eof:             # after the end of a member the tail is unused_data, not input
                out = d.decompress(d.unconsumed_tail, step)
                if not out and not d.eof:                      # no progress: never loop forever on odd input
                    break
                yield out
        else:                                                   # bz2 / lzma keep the rest of the input internally
            while not d.eof and not d.needs_input:
                yield d.decompress(b"", step)

    d, inflated, pos, chunk = make(), 0, 0, b""
    try:
        while pos < len(data) or chunk:
            if not chunk:
                chunk, pos = data[pos:pos + 65536], pos + 65536
            for out in pieces(d, chunk):
                inflated += len(out); budget[1] += len(out)
                if inflated > MAX_INFLATED or budget[1] > MAX_INFLATED_TOTAL:
                    raise ArchiveLimitError(f"inflates to more than {inflated >> 20}MB (limit {MAX_INFLATED >> 20}MB)")
                if inflated >= 64 * 1024 * 1024 and inflated > MAX_RATIO * max(pos, 1):
                    raise ArchiveLimitError(f"compression ratio {inflated // max(pos, 1)} (limit {MAX_RATIO})")
            chunk = b""
            if d.eof:                                           # next member of a multi-member stream
                chunk, d = d.unused_data, make()
    except ArchiveLimitError:
        raise
    except Exception:
        return                                                  # not a readable stream: tarfile will report it itself


def _iter_py(data, depth, budget):
    """(path, code text) for each Python file in the archive bytes. Nothing is written to disk."""
    for name, content in _iter_py_raw(data, depth, budget):
        yield name, content.decode("utf-8", "ignore")


def _iter_py_raw(data, depth, budget):
    """(path, file bytes) for each Python file in the archive bytes. Nothing is written to disk."""
    bio = io.BytesIO(data)
    members = []
    if zipfile.is_zipfile(bio):
        z = zipfile.ZipFile(bio)
        z.setpassword(b"infected")              # the password malware sample archives use (training data, ZipCrypto)
        for info in z.infolist():
            if info.compress_type == AES_COMPRESS_TYPE:
                # AES-encrypted (WinZip AE-x): the standard library cannot read it, so the code counts as unreadable
                # and the metadata model is used
                raise UnreadableArchive("AES-encrypted zip")
            if not info.is_dir() and info.file_size <= MAX_MEMBER:
                members.append((info.filename, lambda i=info: z.read(i)))
    else:
        bio.seek(0)
        _check_inflation(data, budget)
        try:
            t = tarfile.open(fileobj=bio, mode="r:*")
        except tarfile.TarError:
            return
        for m in t.getmembers():
            if m.isfile() and m.size <= MAX_MEMBER:
                members.append((m.name, lambda m=m: t.extractfile(m).read()))

    for name, read in members:
        low = name.lower()
        is_py = low.endswith(".py")
        is_arc = low.endswith(ARCHIVE_EXT) and depth < MAX_DEPTH
        if not (is_py or is_arc) or budget[0] > MAX_TOTAL:
            continue
        content = read()
        budget[0] += len(content)
        if is_py:
            yield name, content
        else:
            yield from _iter_py_raw(content, depth + 1, budget)


_MAX_KEYS = ("max_line_len", "setup_exec", "setup_decode", "setup_process", "setup_network", "setup_sensitive",
             "install_hook")
PARALLEL_MIN_FILES = 40      # below this, worker processes cost more than they save


def _file_features(item) -> dict:
    """The features of one .py file; code_features adds them up (maxima for _MAX_KEYS), so the result does not depend on
    the order or the process the files are read in."""
    name, text = item
    f = {}
    code = strip_comments_docstrings(text)            # the code without comments and docstrings
    f["n_py"] = 1
    f["code_lines"] = len(text.splitlines())
    f["max_line_len"] = max((len(l.rstrip()) for l in code.splitlines()), default=0)
    counts = _pat_counts(code)
    f["exec_cnt"] = counts["exec"]
    f["decode_cnt"] = counts["decode"]
    f["process_cnt"] = counts["process"]
    f["network_cnt"] = counts["network"]
    f["sensitive_cnt"] = counts["sensitive"]
    f["long_blob_cnt"] = len(LONG_BLOB.findall(code)) if len(code) >= 200 else 0
    is_setup = name.replace("\\", "/").split("/")[-1] == "setup.py"
    for k, v in auto_features(code, is_setup).items():
        f[k] = f.get(k, 0) + v
    if is_setup:
        for k in ["exec", "decode", "process", "network", "sensitive"]:
            f[f"setup_{k}"] = int(counts[k] > 0)
        f["install_hook"] = int("cmdclass" in code)
    return f


# ---------------- the same per-file numbers from the guard ----------------
# The guard's compiled module (guard/aegis_native, Rust) computes _file_features from a file's bytes, the same numbers
# (a file it cannot be sure about is left to _file_features). The guard computes them while it analyzes the release
# it downloaded and hands them over by file content (FILE_KEYS order), so a file both releases hold is read once.
FILE_KEYS = ["n_py", "code_lines", "max_line_len", "exec_cnt", "decode_cnt", "long_blob_cnt", "process_cnt",
             "network_cnt", "sensitive_cnt", "setup_exec", "setup_decode", "setup_process", "setup_network",
             "setup_sensitive", "install_hook", "auto_process", "auto_network", "auto_exec", "decode_exec_chain"]
FSTRING_TOKEN = __import__("sys").version_info >= (3, 12)   # f-strings are not STRING tokens: never a docstring
_NATIVE = None


def native():
    """The guard's aegis_native (built in the guard folder, or downloaded: native_load) when it is there, else None."""
    global _NATIVE
    if _NATIVE is None:
        import sys
        mod = sys.modules.get("aegis_native")
        if mod is None:
            import os
            parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            sys.path.insert(0, parent)
            try:
                import native_load                       # built in the guard folder, or the checked download
                mod = native_load.load(download=False)
            except Exception:                            # noqa: BLE001 - the Python numbers are the same
                mod = None
            finally:
                sys.path.remove(parent)
        _NATIVE = mod if mod is not None and hasattr(mod, "ml_file_features") else False
    return _NATIVE or None


def is_setup_name(name):
    return name.replace("\\", "/").split("/")[-1] == "setup.py"


def file_key(raw, is_setup):
    """the key of one file's numbers: its content and whether it is a setup.py"""
    import hashlib
    return hashlib.blake2b(raw, digest_size=16).hexdigest() + ("s" if is_setup else "")


def native_file_features(raw, is_setup):
    """_file_features of a file's bytes by the compiled module, as a FILE_KEYS list; None: not computed there."""
    n = native()
    r = n.ml_file_features(raw, is_setup, FSTRING_TOKEN) if n is not None else None
    return None if r is None else [r.get(k, 0) for k in FILE_KEYS]


def code_features(data, debug=False, known=None):
    """known: {file_key: FILE_KEYS list} computed by the guard; the other files are computed here."""
    f = {k: 0 for k in CODE_FEATURES}
    files = []
    parts = []
    for name, raw in _iter_py_raw(data, 0, [0, 0]):     # the archive limits apply here, before any file is read
        if debug:
            print("   read:", name)
        setup = is_setup_name(name)
        got = known.get(file_key(raw, setup)) if known else None
        if got is None:
            got = native_file_features(raw, setup)
        if got is not None:
            parts.append(dict(zip(FILE_KEYS, got)))
        else:
            files.append((name, raw.decode("utf-8", "ignore")))
    rest = workers.run_parallel(_file_features, files) if len(files) >= PARALLEL_MIN_FILES and not debug else None
    if rest is None:
        rest = map(_file_features, files)
    for part in itertools.chain(parts, rest):
        for k, v in part.items():
            f[k] = max(f[k], v) if k in _MAX_KEYS else f[k] + v
    hits = f["exec_cnt"] + f["decode_cnt"] + f["long_blob_cnt"]
    f["obfuscation_rate"] = hits / max(f["code_lines"], 1) * 1000
    return f
