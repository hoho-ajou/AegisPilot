"""Exact runs of small pure JavaScript functions for the behavior analysis (guard/behavior/js.py).

The abstract evaluator in js.py walks every statement once: both branches of an `if`, one turn of a loop. That is
right for finding what code may do, but it cannot finish a string decoder: a custom XOR / shuffle function over a
literal, an obfuscator.io string table rotated by its checksum loop, a base64 / rc4 decoder written out in JavaScript.
When a local function is called with literal arguments, it is first run here for real (branches taken, loops looped,
break / continue / return / throw / try) on plain Python values. The run gives up (Bail) as soon as it meets something
that is not plain computation - a module, the environment, I/O, eval, `this` of an unknown object, a value the abstract
analysis does not know - and the abstract walk then handles the call as before. Only a run that finishes changes
anything: its result becomes a known value, and what it changed outside (a closure variable such as the table that
obfuscator.io rotates, an array it was handed) is written back. Step budgets per run and per package keep it cheap.

Nothing is executed outside this interpreter: no node, no eval; only the built-ins listed here.
"""
from __future__ import annotations

import math
import re
import urllib.parse

from .values import DECODED, NOVAL, Val

# per run and per package (Context) step budgets, ~2.5 us a step: the checksum rotation of a 500-string base64 table
# takes up to ~1M; a loop that never ends costs one run's budget
RUN_STEPS = 1_000_000
PACKAGE_STEPS = 4_000_000
MAX_DEPTH = 60                     # nested exact calls (Python recursion stays far below its limit)
MAX_LEN = 200_000                  # array length
# values taken over from the abstract walk per run: a helper that writes into a large table (katex's defineSymbol into
# its symbol map) would copy the whole table on every call; such a run gives up instead
MAX_CONVERT = 4_000
LAZY_DICT = 32                     # objects larger than this are read lazily (LDict)
FAILS_PER_FUNC = 3                 # a function that gave up this often is not tried again


class Bail(Exception):
    """Not plain computation: the abstract walk takes over."""


class _Throw(Exception):
    def __init__(self, value):
        super().__init__()
        self.value = value


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        super().__init__()
        self.value = value


class JArr(list):
    """A JavaScript array: a list that can also hold named properties (`arguments` used as a cache)."""
    __slots__ = ("props",)

    def __init__(self, *a):
        super().__init__(*a)
        self.props = None


class Fn:
    """A function value: `func` is the abstract Func it came from (env None), else a closure made in this run."""
    __slots__ = ("node", "env", "func", "val", "props")

    def __init__(self, node, env, func=None, val=None):
        self.node, self.env, self.func, self.val, self.props = node, env, func, val, {}


class LDict:
    """A large object of the abstract walk (a lookup table), read item by item: only what the run touches is copied,
    and what it writes is kept aside until the run finishes."""
    __slots__ = ("val", "writes")

    def __init__(self, val):
        self.val, self.writes = val, {}

    def has(self, k) -> bool:
        return k in self.writes or k in self.val.c


class Builtin:
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name


class Regex:
    __slots__ = ("src", "flags")

    def __init__(self, src, flags):
        self.src, self.flags = src, flags


class Env:
    __slots__ = ("vars", "parent", "ascope")

    def __init__(self, parent=None, ascope=None):
        self.vars: dict = {}
        self.parent, self.ascope = parent, ascope


_MATH = {"floor", "ceil", "round", "abs", "max", "min", "pow", "trunc", "sqrt", "sign", "imul", "log", "log2"}
BUILTINS = {"String", "Number", "Boolean", "parseInt", "parseFloat", "isNaN", "isFinite", "Math", "Array", "Object",
            "atob", "btoa", "decodeURIComponent", "decodeURI", "encodeURIComponent", "encodeURI", "unescape", "escape",
            "String.fromCharCode", "String.fromCodePoint", "Array.isArray", "Array.from", "Object.keys",
            "Object.values", "Number.parseInt", "Number.parseFloat", "Number.isInteger", "Boolean"} | \
    {f"Math.{m}" for m in _MATH}
DECODERS = {"atob", "decodeURIComponent", "decodeURI", "unescape", "String.fromCharCode", "String.fromCodePoint"}


def _num(x):
    """A JavaScript number as Python: an int when it is whole and safe, else a float."""
    if isinstance(x, bool):
        return int(x)
    if isinstance(x, int):
        return x if -(1 << 53) <= x <= (1 << 53) else float(x)
    if isinstance(x, float) and x.is_integer() and abs(x) <= (1 << 53):
        return int(x)
    return x


def _is_num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


class Exact:
    def __init__(self, an):
        from . import js as _js
        self.js = _js
        self.UNDEF = _js.UNDEF
        self.an = an
        self.steps = 0
        self.converted = 0
        self.lazy_written: list = []
        self.next_check = 4096
        self.depth = 0
        self.overlay: dict = {}            # (id(abstract scope), name) -> value written in this run
        self.overlay_scopes: dict = {}     # id(abstract scope) -> scope
        self.conv: dict = {}               # id(Val) -> converted value (same object each time: identity is kept)
        self.back: dict = {}               # id(converted list / dict) -> its Val, for the write-back
        self.objs: dict = {}               # id(converted list / dict) -> the list / dict
        self.dirty: set = set()            # id(converted list / dict) changed in this run
        self.tags: set = set()
        self.decoded = False
        self.fn_cache: dict = {}           # id(Func) -> Fn
        self.created: dict = {}            # id(function node) -> (node, env) of functions made in this run
        self.ran: set = set()              # id(function node) run in this run
        self.budget = min(RUN_STEPS, PACKAGE_STEPS - getattr(an.ctx, "exact_steps", 0))

    # ------------------------------------------------------------------------------------------- abstract <-> exact
    def to_x(self, v: Val, depth=0):
        """A known abstract value as an exact one; Bail when it is not fully known."""
        if not isinstance(v, Val):
            raise Bail
        key = id(v)
        if key in self.conv:
            return self.conv[key]
        f = self.js._meta(v, "fn")
        if f is not None:
            self.tags |= v.tags
            x = self.fn_cache.get(id(f))
            if x is None:
                x = Fn(f.node, None, f, v)
                x.props = dict(self.an.fn_props.get(id(f), {}))
                self.fn_cache[id(f)] = x
            return x
        if v.ref and not v.known:
            name = self.js.ALIASES.get(v.ref, v.ref)
            if name in BUILTINS and not self.js._meta(v, "hidden"):
                return Builtin(name)
            raise Bail
        rx = self.js._meta(v, "regex")
        if rx is not None:
            return Regex(rx[0], rx[1])
        c = v.c
        if c is NOVAL or depth > 12:
            raise Bail
        self.tags |= v.tags
        if c is None or c is self.UNDEF or isinstance(c, bool):
            return c
        if _is_num(c):
            return _num(c)
        if isinstance(c, str):
            # JavaScript indexes strings by UTF-16 unit: text outside the BMP would index differently here
            if len(c) > self.an.max_string or (c and max(c) > "\uffff"):
                raise Bail
            self.conv[key] = c
            return c
        if isinstance(c, (bytes, bytearray)):
            return bytes(c)
        if isinstance(c, dict) and len(c) > LAZY_DICT:
            out = LDict(v)
            self.conv[key] = out
            return out
        if isinstance(c, (list, dict)):
            self.converted += len(c) + 1
            if self.converted > MAX_CONVERT:
                raise Bail
            self.tick(4 * (len(c) + 1))                 # a copied item costs about four steps
            out = JArr() if isinstance(c, list) else {}
            self.conv[key] = out
            self.back[id(out)] = v
            self.objs[id(out)] = out
            if isinstance(c, list):
                out.extend(self.to_x(i, depth + 1) for i in c)
            else:
                for k, i in c.items():
                    out[k] = self.to_x(i, depth + 1)
            return out
        raise Bail

    def to_val(self, x, memo=None) -> Val:
        """An exact value back as an abstract one (closures made in the run become abstract functions)."""
        memo = {} if memo is None else memo
        if id(x) in memo:
            return memo[id(x)]
        an = self.an
        if isinstance(x, str):
            return an.mk(x)
        if x is None or x is self.UNDEF or isinstance(x, (bool, int, float)):
            return Val(x)
        if isinstance(x, bytes):
            return Val(x, (), None, {"buf": True})
        if isinstance(x, list):
            v = self.back.get(id(x))
            if v is None or id(x) in self.dirty:
                if v is None:
                    v = Val([])
                memo[id(x)] = v
                v.c[:] = [self.to_val(i, memo) for i in x]
            return v
        if isinstance(x, dict):
            v = self.back.get(id(x))
            if v is None or id(x) in self.dirty:
                if v is None:
                    v = Val({})
                memo[id(x)] = v
                items = {k: self.to_val(i, memo) for k, i in x.items()}
                v.c.clear()
                v.c.update(items)
            return v
        if isinstance(x, LDict):
            for k, i in x.writes.items():
                x.val.c[k] = self.to_val(i, memo)
            x.writes.clear()
            return x.val
        if isinstance(x, Fn):
            if x.func is not None:
                if x.props:
                    an.fn_props[id(x.func)] = dict(x.props)
                return x.val
            f = self.js.Func(x.node, self.env_scope(x.env, memo))
            v = self.js._func_val(f)
            memo[id(x)] = v
            return v
        if isinstance(x, Builtin):
            return Val(NOVAL, (), x.name)
        if isinstance(x, Regex):
            return Val(NOVAL, (), None, {"regex": (x.src, x.flags)})
        return Val(NOVAL)

    def env_scope(self, env: Env, memo):
        key = ("env", id(env))
        if key in memo:
            return memo[key]
        parent = self.env_scope(env.parent, memo) if env.parent is not None else env.ascope
        sc = self.js.Scope(parent)
        memo[key] = sc
        for k, x in env.vars.items():
            sc.vars[k] = self.to_val(x, memo)
        return sc

    def commit(self) -> dict:
        memo: dict = {}
        for (sid, name), x in self.overlay.items():
            self.overlay_scopes[sid].vars[name] = self.to_val(x, memo)
        for i in list(self.dirty):
            if i in self.objs:
                self.to_val(self.objs[i], memo)
        for obj in self.lazy_written:
            self.to_val(obj, memo)
        # a function made here and never run (a closure handed back, a helper nobody called) is still read later
        # by the abstract walk as a never-called function, like any other
        for nid, (node, env) in self.created.items():
            if nid not in self.ran:
                self.an.funcs.append(self.js.Func(node, self.env_scope(env, memo)))
        self.an.reached.update(self.ran)
        return memo

    # ------------------------------------------------------------------------------------------------- entry
    def call_abstract(self, f, args: list):
        """Run abstract Func f on abstract args; returns the result Val, or raises Bail."""
        xargs = [self.to_x(a) for a in args]
        fn = self.to_x(self.js._func_val(f)) if id(f) not in self.fn_cache else self.fn_cache[id(f)]
        if fn.val is None:
            fn.val = self.js._func_val(f)
        r = self.call(fn, xargs, self.UNDEF)
        out = self.to_val(r, self.commit())
        tags = frozenset(self.tags) | ({DECODED} if self.decoded else frozenset())
        if tags and out.known:
            out = Val(out.c, out.tags | tags, out.ref, out.meta)
        return out

    def tick(self, n=1):
        self.steps += n
        if self.steps > self.budget:
            raise Bail
        if self.steps >= self.next_check:
            self.next_check = self.steps + 4096
            self.an.ctx.check_time()

    # ------------------------------------------------------------------------------------------------- names
    def lookup(self, name, env: Env):
        e = env
        while e is not None:
            if name in e.vars:
                return e.vars[name]
            if e.parent is None:
                return self.lookup_abstract(name, e.ascope)
            e = e.parent
        raise Bail

    def declared(self, name, fn) -> bool:
        e = fn.env
        while e is not None:
            if name in e.vars:
                return True
            if e.parent is None:
                return self.js_scope_has(name, e.ascope)
            e = e.parent
        return fn.func is not None and self.js_scope_has(name, fn.func.scope)

    def js_scope_has(self, name, scope) -> bool:
        s = scope
        while s is not None:
            if name in s.vars or (id(s), name) in self.overlay:
                return True
            s = s.parent
        return False

    def lookup_abstract(self, name, scope):
        s = scope
        while s is not None:
            key = (id(s), name)
            if key in self.overlay:
                return self.overlay[key]
            if name in s.vars:
                return self.to_x(s.vars[name])
            s = s.parent
        if name == "undefined":
            return self.UNDEF
        if name == "NaN":
            return float("nan")
        if name == "Infinity":
            return float("inf")
        if name in BUILTINS:
            return Builtin(name)
        raise Bail

    def assign(self, name, x, env: Env):
        e = env
        while e is not None:
            if name in e.vars:
                e.vars[name] = x
                return
            if e.parent is None:
                break
            e = e.parent
        s = e.ascope if e is not None else None
        root = s
        while s is not None:
            if (id(s), name) in self.overlay or name in s.vars:
                break
            root = s
            s = s.parent
        target = s if s is not None else root
        if target is None:
            raise Bail
        self.overlay[(id(target), name)] = x
        self.overlay_scopes[id(target)] = target

    def mutate(self, obj):
        self.dirty.add(id(obj))

    # ------------------------------------------------------------------------------------------------- calls
    def call(self, fn, args: list, this):
        self.tick()
        if isinstance(fn, Builtin):
            return self.builtin(fn.name, args)
        if not isinstance(fn, Fn):
            raise _Throw("TypeError: not a function")
        node = fn.node
        if self.depth >= MAX_DEPTH:
            raise Bail
        self.ran.add(id(node))
        env = Env(fn.env, fn.func.scope if fn.func is not None else None)
        if fn.env is None and fn.func is None:
            raise Bail
        env.vars["arguments"] = JArr(args)
        if this is not self.UNDEF:
            env.vars["this"] = this
        for i, p in enumerate(node[3]):
            if p[0] == "prest":
                self.bind(p[1], JArr(args[i:]), env, env)
                break
            self.bind(p, args[i] if i < len(args) else self.UNDEF, env, env)
        # a named function expression sees its own name; a declaration's name belongs to the enclosing scope (where
        # `f = function () {...}` inside f replaces it: the obfuscator.io table and decoder do exactly that)
        if node[2] and node[4] is not None and node[2] not in env.vars and not self.declared(node[2], fn):
            env.vars[node[2]] = fn
        self.depth += 1
        try:
            if node[5] is not None:
                return self.ev(node[5], env)
            self.hoist_vars(node[4], env)
            try:
                self.block(node[4], env, env)
            except _Return as r:
                return r.value
            except (_Break, _Continue):
                raise Bail
            return self.UNDEF
        finally:
            self.depth -= 1

    def builtin(self, name, args):
        U = self.UNDEF
        a0 = args[0] if args else U
        if name.startswith("Math."):
            m = name[5:]
            nums = [self.to_number(a) for a in args]
            try:
                if m in ("max", "min"):
                    if any(n != n for n in nums):
                        return float("nan")
                    if not nums:
                        return float("-inf") if m == "max" else float("inf")
                    return _num((max if m == "max" else min)(nums))
                x = nums[0] if nums else float("nan")
                if m == "pow":
                    y = nums[1] if len(nums) > 1 else float("nan")
                    if abs(y) > 1024:
                        raise Bail
                    return _num(float(x) ** y if not (_is_num(x) and _is_num(y) and isinstance(x, int) and
                                                      isinstance(y, int) and y >= 0) else x ** y)
                if m == "imul":
                    y = nums[1] if len(nums) > 1 else 0
                    return self.js._int32(self.js._int32(x) * self.js._int32(y))
                if x != x or x in (float("inf"), float("-inf")):
                    return x if m in ("floor", "ceil", "round", "trunc", "abs") else float("nan")
                if m == "floor":
                    return _num(math.floor(x))
                if m == "ceil":
                    return _num(math.ceil(x))
                if m == "round":
                    return _num(math.floor(x + 0.5))
                if m == "trunc":
                    return _num(math.trunc(x))
                if m == "abs":
                    return _num(abs(x))
                if m == "sign":
                    return (x > 0) - (x < 0)
                if m == "sqrt":
                    return _num(math.sqrt(x)) if x >= 0 else float("nan")
                if m in ("log", "log2"):
                    return _num((math.log if m == "log" else math.log2)(x)) if x > 0 else float("nan")
            except (ValueError, OverflowError, TypeError):
                raise Bail
            raise Bail
        if name == "String":
            return self.to_string(a0) if args else ""
        if name == "Number":
            return self.to_number(a0) if args else 0
        if name == "Boolean":
            return self.truthy(a0)
        if name in ("isNaN", "isFinite"):
            n = self.to_number(a0)
            return (n != n) if name == "isNaN" else not (n != n or n in (float("inf"), float("-inf")))
        if name == "Number.isInteger":
            return _is_num(a0) and float(a0).is_integer()
        if name == "Array.isArray":
            return isinstance(a0, list)
        if name == "Array":
            if len(args) == 1 and _is_num(a0):
                if not isinstance(a0, int) or not 0 <= a0 <= MAX_LEN:
                    raise Bail
                return JArr([U] * a0)
            return JArr(args)
        if name == "Array.from":
            if isinstance(a0, (list, str)) and len(args) < 2:
                return JArr(a0)
            raise Bail
        if name in ("Object.keys", "Object.values"):
            if isinstance(a0, dict):
                return JArr(a0.keys() if name == "Object.keys" else a0.values())
            if isinstance(a0, list) and name == "Object.keys":
                return JArr(str(i) for i in range(len(a0)))
            raise Bail
        if name in DECODERS or name in ("parseInt", "parseFloat", "Number.parseInt", "Number.parseFloat", "btoa",
                                        "encodeURIComponent", "encodeURI", "escape"):
            return self.via_abstract(name, args)
        raise Bail

    def via_abstract(self, name, args):
        """A built-in decoder through js.py's own implementation (same semantics as the abstract walk)."""
        for a in args:
            if not (isinstance(a, (str, bool)) or _is_num(a) or a is None or a is self.UNDEF or
                    isinstance(a, list) and all(_is_num(i) for i in a)):
                raise Bail
        if name in ("decodeURIComponent", "decodeURI") and isinstance(args[0] if args else None, str):
            s = args[0]
            if re.search(r"%(?![0-9a-fA-F]{2})", s):
                raise _Throw("URIError: malformed URI sequence")
            try:
                raw = urllib.parse.unquote_to_bytes(s).decode("utf-8")
            except UnicodeDecodeError:
                raise _Throw("URIError: malformed URI sequence")
            self.decoded = True
            return raw
        vals = [Val(JArr_to_vals(a)) if isinstance(a, list) else Val(a) for a in args]
        head, _, meth = name.rpartition(".")
        r = self.an.call_decoder(name, head, meth, vals)
        if r is None or not r.known or not isinstance(r.c, (str, int, float, bool)):
            raise Bail
        if name in DECODERS:
            self.decoded = True
        return _num(r.c) if _is_num(r.c) else r.c

    # ------------------------------------------------------------------------------------------------- statements
    def hoist_vars(self, stmts, env: Env):
        for name in self._var_names(stmts):
            env.vars.setdefault(name, self.UNDEF)

    def _var_names(self, stmts) -> list:
        cache = self.an.var_names
        key = id(stmts)
        if key in cache:
            return cache[key]
        out: list = []
        todo = list(stmts)
        while todo:
            s = todo.pop()
            if not isinstance(s, tuple) or not s:
                continue
            k = s[0]
            if k == "var":
                if len(s) > 3 and s[3] == "var":
                    for pat, _init in s[2]:
                        self._pat_names(pat, out)
            elif k == "block":
                todo.extend(s[2])
            elif k == "if":
                todo += [s[3], s[4]]
            elif k == "loop":
                todo += [s[2], s[5]]
            elif k == "forof":
                if len(s) > 6 and s[6] == "var":
                    self._pat_names(s[3], out)
                todo.append(s[5])
            elif k == "try":
                todo += list(s[2]) + list(s[4]) + list(s[5])
            elif k == "switch":
                for _t, body in s[3]:
                    todo.extend(body)
        cache[key] = out
        return out

    def _pat_names(self, pat, out):
        k = pat[0]
        if k == "pname":
            out.append(pat[1])
        elif k == "pdef":
            self._pat_names(pat[1], out)
        elif k == "prest":
            self._pat_names(pat[1], out)
        elif k == "parr":
            for sub in pat[1]:
                if sub is not None:
                    self._pat_names(sub, out)
        elif k == "pobj":
            for _key, sub in pat[1]:
                self._pat_names(sub, out)
            if pat[2] is not None:
                self._pat_names(pat[2], out)

    def block(self, stmts, env: Env, fenv: Env):
        for s in stmts:
            if s[0] == "fundecl" and s[2][2]:
                env.vars[s[2][2]] = self.make_fn(s[2], env)
        for s in stmts:
            self.stmt(s, env, fenv)

    def stmt(self, s, env: Env, fenv: Env):
        self.tick()
        k = s[0]
        if k == "expr":
            self.ev(s[2], env)
        elif k == "var":
            kind = s[3] if len(s) > 3 else "var"
            for pat, init in s[2]:
                if init is None and kind == "var":
                    continue
                v = self.ev(init, env) if init is not None else self.UNDEF
                self.bind(pat, v, fenv if kind == "var" else env, env, declare=kind != "var")
        elif k == "block":
            self.block(s[2], Env(env), fenv)
        elif k == "if":
            if self.truthy(self.ev(s[2], env)):
                self.stmt(s[3], env, fenv)
            elif s[4] is not None:
                self.stmt(s[4], env, fenv)
        elif k == "loop":
            self.loop(s, env, fenv)
        elif k == "forof":
            self.forof(s, env, fenv)
        elif k == "return":
            raise _Return(self.ev(s[2], env) if s[2] is not None else self.UNDEF)
        elif k == "throw":
            raise _Throw(self.ev(s[2], env) if s[2] is not None else self.UNDEF)
        elif k in ("break", "continue"):
            if s[2] is not None:
                raise Bail                                      # labels are not kept by the parser
            raise _Break() if k == "break" else _Continue()
        elif k == "try":
            self.try_(s, env, fenv)
        elif k == "switch":
            self.switch(s, env, fenv)
        elif k in ("fundecl", "empty"):
            pass
        else:
            raise Bail                                          # class, import, ...

    def loop(self, s, env: Env, fenv: Env):
        lenv = Env(env)
        if s[2] is not None:
            self.stmt(s[2], lenv, fenv)
        do_first = len(s) > 6 and s[6]
        while True:
            if not do_first and s[3] is not None and not self.truthy(self.ev(s[3], lenv)):
                break
            do_first = False
            try:
                self.stmt(s[5], Env(lenv), fenv)
            except _Break:
                break
            except _Continue:
                pass
            if s[4] is not None:
                self.ev(s[4], lenv)

    def forof(self, s, env: Env, fenv: Env):
        it = self.ev(s[4], env)
        if s[2] == "of":
            if isinstance(it, (list, str)):
                items = list(it)
            else:
                raise Bail
        else:
            if isinstance(it, dict):
                items = list(it.keys())
            elif isinstance(it, (list, str)):
                items = [str(i) for i in range(len(it))]
            else:
                raise Bail
        kind = s[6] if len(s) > 6 else None
        for x in items:
            self.tick()
            lenv = Env(env)
            if kind is None:
                self.assign_pattern(s[3], x, env)
            else:
                self.bind(s[3], x, fenv if kind == "var" else lenv, lenv, declare=kind != "var")
            try:
                self.stmt(s[5], lenv, fenv)
            except _Break:
                break
            except _Continue:
                pass

    def try_(self, s, env: Env, fenv: Env):
        try:
            try:
                self.block(s[2], Env(env), fenv)
            except _Throw as t:
                if s[3] is None and not s[4] and s[5]:
                    raise                                       # try / finally without a catch
                cenv = Env(env)
                if s[3] is not None:
                    self.bind(s[3], t.value, cenv, cenv, declare=True)
                self.block(s[4], cenv, fenv)
        finally:
            if s[5]:
                self.block(s[5], Env(env), fenv)

    def switch(self, s, env: Env, fenv: Env):
        d = self.ev(s[2], env)
        senv = Env(env)
        matched = None
        for i, (test, _body) in enumerate(s[3]):
            if test is not None and self.strict_eq(d, self.ev(test, senv)):
                matched = i
                break
        if matched is None:
            matched = next((i for i, (test, _b) in enumerate(s[3]) if test is None), None)
        if matched is None:
            return
        try:
            for _test, body in s[3][matched:]:
                self.block(body, senv, fenv)
        except _Break:
            pass

    # ------------------------------------------------------------------------------------------------- binding
    def bind(self, pat, v, target: Env, env: Env, declare=True):
        k = pat[0]
        if k == "pname":
            if declare:
                target.vars[pat[1]] = v
            elif pat[1] in target.vars:
                target.vars[pat[1]] = v
            else:
                self.assign(pat[1], v, env)
        elif k == "pdef":
            if v is self.UNDEF:
                v = self.ev(pat[2], env)
            self.bind(pat[1], v, target, env, declare)
        elif k == "parr":
            if not isinstance(v, (list, str)):
                raise _Throw("TypeError: not iterable")
            for i, sub in enumerate(pat[1]):
                if sub is None:
                    continue
                if sub[0] == "prest":
                    self.bind(sub[1], JArr(v[i:]), target, env, declare)
                    break
                self.bind(sub, v[i] if i < len(v) else self.UNDEF, target, env, declare)
        elif k == "pobj":
            if pat[2] is not None:
                raise Bail
            for key, sub in pat[1]:
                name = key[2] if key[0] == "str" else self.prop_key(self.ev(key, env))
                self.bind(sub, self.get(v, name), target, env, declare)
        elif k == "prest":
            self.bind(pat[1], v, target, env, declare)
        else:
            raise Bail

    def assign_pattern(self, pat, v, env):
        if pat[0] == "pname":
            self.assign(pat[1], v, env)
        elif pat[0] == "pmember":
            self.set_target(pat[1], v, env)
        else:
            raise Bail

    def set_target(self, target, v, env):
        k = target[0]
        if k == "name":
            self.assign(target[2], v, env)
        elif k == "member":
            obj = self.ev(target[2], env)
            key = self.member_key(target, env)
            self.put(obj, key, v)
        elif k == "paren":
            self.set_target(target[2], v, env)
        else:
            raise Bail

    # ------------------------------------------------------------------------------------------------- values
    def truthy(self, x) -> bool:
        if x is None or x is self.UNDEF or x is False:
            return False
        if _is_num(x):
            return not (x == 0 or x != x)
        if isinstance(x, str):
            return bool(x)
        return True

    def to_number(self, x):
        if _is_num(x):
            return x
        if isinstance(x, bool):
            return int(x)
        if x is None:
            return 0
        if x is self.UNDEF:
            return float("nan")
        if isinstance(x, str):
            t = x.strip()
            if not t:
                return 0
            try:
                if re.fullmatch(r"[+-]?(\d+\.?\d*(e[+-]?\d+)?|\.\d+(e[+-]?\d+)?)", t, re.I):
                    return _num(float(t)) if re.search(r"[.eE]", t) else _num(int(t))
                if re.fullmatch(r"0[xX][0-9a-fA-F]+", t):
                    return _num(int(t, 16))
                if re.fullmatch(r"0[oO][0-7]+", t):
                    return _num(int(t[2:], 8))
                if re.fullmatch(r"0[bB][01]+", t):
                    return _num(int(t[2:], 2))
                if t in ("Infinity", "+Infinity", "-Infinity"):
                    return float("-inf") if t[0] == "-" else float("inf")
            except (ValueError, OverflowError):
                pass
            return float("nan")
        if isinstance(x, list):
            if not x:
                return 0
            if len(x) == 1:
                return self.to_number(self.to_string(x[0]) if x[0] is not None and x[0] is not self.UNDEF else "")
            return float("nan")
        if isinstance(x, (dict, Fn, Builtin, Regex)):
            return float("nan")
        raise Bail

    def to_string(self, x) -> str:
        if isinstance(x, str):
            return x
        if isinstance(x, bool):
            return "true" if x else "false"
        if _is_num(x):
            return self.js._num_str(x)
        if x is None:
            return "null"
        if x is self.UNDEF:
            return "undefined"
        if isinstance(x, list):
            self.tick(len(x))
            return ",".join("" if i is None or i is self.UNDEF else self.to_string(i) for i in x)
        if isinstance(x, (dict, LDict)):
            return "[object Object]"
        raise Bail                                              # a function's source text, a Buffer, ...

    def strict_eq(self, a, b) -> bool:
        if _is_num(a) and _is_num(b):
            return a == b
        if type(a) is not type(b):
            if isinstance(a, list) and isinstance(b, list):
                return a is b
            return False
        if isinstance(a, (list, dict, Fn, Builtin)):
            return a is b
        return a == b

    def loose_eq(self, a, b) -> bool:
        n = (None, self.UNDEF)
        if a in n or b in n:
            return a in n and b in n
        if isinstance(a, bool):
            a = int(a)
        if isinstance(b, bool):
            b = int(b)
        if _is_num(a) and isinstance(b, str) or isinstance(a, str) and _is_num(b):
            return self.to_number(a) == self.to_number(b)
        if isinstance(a, (list, dict)) and not isinstance(b, (list, dict)):
            return self.loose_eq(self.to_string(a), b)
        if isinstance(b, (list, dict)) and not isinstance(a, (list, dict)):
            return self.loose_eq(a, self.to_string(b))
        return self.strict_eq(a, b)

    def prop_key(self, k):
        if isinstance(k, str):
            return k
        if _is_num(k):
            return k if isinstance(k, int) else self.js._num_str(k)
        if isinstance(k, bool) or k is None or k is self.UNDEF:
            return self.to_string(k)
        raise Bail

    def member_key(self, n, env):
        k = n[3]
        if not n[4] or k[0] == "str":
            return k[2]
        return self.prop_key(self.ev(k, env))

    def get(self, obj, key):
        U = self.UNDEF
        if obj is None or obj is U:
            raise _Throw("TypeError: cannot read properties of " + self.to_string(obj))
        if key in ("constructor", "__proto__", "prototype", "__defineGetter__", "caller", "callee"):
            raise Bail                                          # leads out of plain data (Function, prototypes)
        if isinstance(key, str) and key.lstrip("-").isdigit() and isinstance(obj, (list, str, bytes)):
            if key == str(int(key)):
                key = int(key)
        if isinstance(obj, str):
            if key == "length":
                return len(obj)
            if isinstance(key, int):
                return obj[key] if 0 <= key < len(obj) else U
            return Builtin("str." + key) if key in _STR_METHODS else U
        if isinstance(obj, list):
            if key == "length":
                return len(obj)
            if isinstance(key, int):
                return obj[key] if 0 <= key < len(obj) else U
            props = getattr(obj, "props", None)
            if props and key in props:
                return props[key]
            return Builtin("arr." + key) if isinstance(key, str) and key in _ARR_METHODS else U
        if isinstance(obj, dict):
            k = key if isinstance(key, str) else self.js._num_str(key)
            if k in obj:
                return obj[k]
            if k == "hasOwnProperty":
                return Builtin("obj.hasOwnProperty")
            if k in ("toString", "valueOf", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString"):
                raise Bail
            return U
        if isinstance(obj, LDict):
            k = key if isinstance(key, str) else self.js._num_str(key)
            if k in obj.writes:
                return obj.writes[k]
            if k in obj.val.c:
                return self.to_x(obj.val.c[k])
            if k == "hasOwnProperty":
                return Builtin("obj.hasOwnProperty")
            if k in ("toString", "valueOf", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString"):
                raise Bail
            return U
        if _is_num(obj) or isinstance(obj, bool):
            return Builtin("num." + key) if key in ("toString", "toFixed", "valueOf") else U
        if isinstance(obj, Fn):
            if key in obj.props:
                return obj.props[key]
            if key in ("call", "apply"):
                return Builtin("fn." + key)
            if key in ("name", "length", "bind", "toString"):
                raise Bail
            return U
        if isinstance(obj, Builtin):
            full = obj.name + "." + str(key)
            if full in BUILTINS:
                return Builtin(full)
            raise Bail
        if isinstance(obj, bytes):
            if key == "length":
                return len(obj)
            if isinstance(key, int):
                return obj[key] if 0 <= key < len(obj) else U
            return Builtin("buf." + str(key))
        raise Bail

    def put(self, obj, key, v):
        if obj is None or obj is self.UNDEF:
            raise _Throw("TypeError: cannot set properties of " + self.to_string(obj))
        if key in ("constructor", "__proto__", "prototype"):
            raise Bail
        if isinstance(obj, list):
            if isinstance(key, str) and key.isdigit() and key == str(int(key)):
                key = int(key)
            if isinstance(key, int):
                if key < 0 or key > MAX_LEN:
                    raise Bail
                if key >= len(obj):
                    obj.extend([self.UNDEF] * (key - len(obj) + 1))
                obj[key] = v
            elif key == "length":
                if not isinstance(v, int) or not 0 <= v <= MAX_LEN:
                    raise Bail
                del obj[v:]
                obj.extend([self.UNDEF] * (v - len(obj)))
            else:
                if not isinstance(obj, JArr):
                    raise Bail
                if obj.props is None:
                    obj.props = {}
                obj.props[key] = v
                return
            self.mutate(obj)
        elif isinstance(obj, dict):
            if len(obj) > MAX_LEN:
                raise Bail
            obj[key if isinstance(key, str) else self.js._num_str(key)] = v
            self.mutate(obj)
        elif isinstance(obj, LDict):
            obj.writes[key if isinstance(key, str) else self.js._num_str(key)] = v
            self.lazy_written.append(obj)
        elif isinstance(obj, Fn):
            obj.props[key] = v
        elif isinstance(obj, (str, bool, int, float)):
            pass                                                # a property on a primitive is dropped
        else:
            raise Bail

    # ------------------------------------------------------------------------------------------------- expressions
    def ev(self, n, env: Env):
        self.tick()
        k = n[0]
        if k == "lit":
            c = n[2]
            return _num(c) if _is_num(c) else c
        if k == "str":
            return n[2]
        if k == "name":
            return self.lookup(n[2], env)
        if k == "paren":
            return self.ev(n[2], env)
        if k == "seq":
            v = self.UNDEF
            for x in n[2]:
                v = self.ev(x, env)
            return v
        if k == "member":
            obj = self.ev(n[2], env)
            return self.get(obj, self.member_key(n, env))
        if k == "call":
            return self.e_call(n, env)
        if k == "bin":
            return self.binop(n[2], self.ev(n[3], env), self.ev(n[4], env))
        if k == "logic":
            a = self.ev(n[3], env)
            op = n[2]
            if op == "&&":
                return self.ev(n[4], env) if self.truthy(a) else a
            if op == "||":
                return a if self.truthy(a) else self.ev(n[4], env)
            return a if a is not None and a is not self.UNDEF else self.ev(n[4], env)
        if k == "cond":
            return self.ev(n[3] if self.truthy(self.ev(n[2], env)) else n[4], env)
        if k == "unary":
            return self.unary(n, env)
        if k == "update":
            old = self.to_number(self.ev(n[2], env))
            op = n[3] if len(n) > 3 else "++"
            self.set_target(n[2], _num(old + 1 if op == "++" else old - 1), env)
            return old
        if k == "assign":
            return self.e_assign(n, env)
        if k == "tmpl":
            parts = []
            for i, s in enumerate(n[2]):
                parts.append(s)
                if i < len(n[3]):
                    parts.append(self.to_string(self.ev(n[3][i], env)))
            out = "".join(parts)
            self.check_len(out)
            return out
        if k == "arr":
            out = JArr()
            for e in n[2]:
                if e[0] == "spread":
                    v = self.ev(e[2], env)
                    if not isinstance(v, (list, str)):
                        raise Bail
                    out.extend(v)
                else:
                    out.append(self.ev(e, env))
                if len(out) > MAX_LEN:
                    raise Bail
            return out
        if k == "obj":
            out = {}
            for kind, key, val in n[2]:
                if kind == "spread":
                    v = self.ev(key, env)
                    if isinstance(v, dict):
                        out.update(v)
                    elif v is not None and v is not self.UNDEF:
                        raise Bail
                    continue
                name = key[2] if key[0] == "str" else self.prop_key(self.ev(key, env))
                out[name if isinstance(name, str) else self.js._num_str(name)] = self.ev(val, env)
            return out
        if k == "func":
            return self.make_fn(n, env)
        if k == "regex":
            return Regex(n[2], n[3])
        if k == "new":
            callee = self.ev(n[2], env)
            args = self.args(n[3], env)
            if isinstance(callee, Builtin) and callee.name in ("Array", "Object", "String", "Number", "Boolean"):
                if callee.name == "Object" and not args:
                    return {}
                if callee.name == "Array":
                    return self.builtin("Array", args)
            raise Bail
        if k == "this":
            v = env
            while v is not None:
                if "this" in v.vars:
                    return v.vars["this"]
                v = v.parent
            raise Bail
        raise Bail                                              # spread outside a call, class, destructuring, ...

    def make_fn(self, node, env):
        self.created.setdefault(id(node), (node, env))
        return Fn(node, env)

    def check_len(self, s):
        if len(s) > self.an.max_string:
            raise Bail

    def args(self, nodes, env):
        out = []
        for a in nodes:
            if a[0] == "spread":
                v = self.ev(a[2], env)
                if not isinstance(v, (list, str)):
                    raise Bail
                out.extend(v)
            else:
                out.append(self.ev(a, env))
        return out

    def unary(self, n, env):
        op = n[2]
        if op == "typeof":
            if n[3][0] == "name":
                try:
                    v = self.lookup(n[3][2], env)
                except Bail:
                    raise
            else:
                v = self.ev(n[3], env)
            return self.typeof(v)
        if op == "delete":
            t = n[3]
            if t[0] == "member":
                obj = self.ev(t[2], env)
                key = self.member_key(t, env)
                if isinstance(obj, dict):
                    obj.pop(key if isinstance(key, str) else self.js._num_str(key), None)
                    self.mutate(obj)
                    return True
            raise Bail
        if op in ("++", "--"):
            old = self.to_number(self.ev(n[3], env))
            new = _num(old + 1 if op == "++" else old - 1)
            self.set_target(n[3], new, env)
            return new
        if op == "await":
            raise Bail
        v = self.ev(n[3], env)
        if op == "!":
            return not self.truthy(v)
        if op == "void":
            return self.UNDEF
        x = self.to_number(v)
        if op == "-":
            return _num(-x)
        if op == "+":
            return x
        if op == "~":
            return ~self.js._int32(x)
        raise Bail

    def typeof(self, v) -> str:
        if v is self.UNDEF:
            return "undefined"
        if v is None:
            return "object"
        if isinstance(v, bool):
            return "boolean"
        if _is_num(v):
            return "number"
        if isinstance(v, str):
            return "string"
        if isinstance(v, (Fn,)):
            return "function"
        if isinstance(v, Builtin):
            return "object" if v.name == "Math" else "function"
        return "object"

    def binop(self, op, a, b):
        js = self.js
        if op == "+":
            if isinstance(a, (list, dict)):
                a = self.to_string(a)
            if isinstance(b, (list, dict)):
                b = self.to_string(b)
            if isinstance(a, str) or isinstance(b, str):
                out = self.to_string(a) + self.to_string(b)
                self.check_len(out)
                return out
            return _num(self.to_number(a) + self.to_number(b))
        if op == "===":
            return self.strict_eq(a, b)
        if op == "!==":
            return not self.strict_eq(a, b)
        if op == "==":
            return self.loose_eq(a, b)
        if op == "!=":
            return not self.loose_eq(a, b)
        if op in ("<", ">", "<=", ">="):
            if isinstance(a, str) and isinstance(b, str):
                return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
            x, y = self.to_number(a), self.to_number(b)
            if x != x or y != y:
                return False
            return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
        if op == "in":
            if isinstance(b, LDict):
                k = self.prop_key(a)
                return b.has(k if isinstance(k, str) else js._num_str(k))
            if isinstance(b, dict):
                return self.prop_key(a) in b if isinstance(self.prop_key(a), str) else js._num_str(a) in b
            if isinstance(b, list):
                k = self.to_number(a)
                return a == "length" or isinstance(k, int) and 0 <= k < len(b)
            raise Bail
        if op == "instanceof":
            raise Bail
        x, y = self.to_number(a), self.to_number(b)
        try:
            if op == "-":
                return _num(x - y)
            if op == "*":
                return _num(x * y)
            if op == "/":
                if y == 0:
                    if x == 0 or x != x:
                        return float("nan")
                    return float("inf") if (x > 0) == (math.copysign(1, y) > 0) else float("-inf")
                return _num(x / y)
            if op == "%":
                if y == 0 or x != x or y != y or x in (float("inf"), float("-inf")):
                    return float("nan")
                r = math.fmod(x, y)
                return _num(r) if not (isinstance(x, int) and isinstance(y, int)) else int(r)
            if op == "**":
                if abs(y) > 1024 or abs(x) > 1e15:
                    raise Bail
                return _num(x ** y)
            xi, yi = js._int32(x), js._int32(y)
            if op == "&":
                return js._int32(xi & yi)
            if op == "|":
                return js._int32(xi | yi)
            if op == "^":
                return js._int32(xi ^ yi)
            if op == "<<":
                return js._int32(xi << (yi & 31))
            if op == ">>":
                return xi >> (yi & 31)
            if op == ">>>":
                return (xi & 0xFFFFFFFF) >> (yi & 31)
        except (OverflowError, ValueError, ZeroDivisionError, TypeError):
            raise Bail
        raise Bail

    def e_assign(self, n, env):
        op, target = n[2], n[3]
        if op == "=":
            v = self.ev(n[4], env)
        else:
            cur = self.ev(target, env)
            if op in ("||=", "&&=", "??="):
                keep = {"||=": self.truthy(cur), "&&=": not self.truthy(cur),
                        "??=": cur is not None and cur is not self.UNDEF}[op]
                if keep:
                    return cur
                v = self.ev(n[4], env)
            else:
                v = self.binop(op[:-1], cur, self.ev(n[4], env))
        self.set_target(target, v, env)
        return v

    def e_call(self, n, env):
        callee = n[2]
        if callee[0] == "member":
            recv = self.ev(callee[2], env)
            key = self.member_key(callee, env)
            fn = self.get(recv, key)
            args = self.args(n[3], env)
            if isinstance(fn, Builtin) and "." in fn.name and fn.name.split(".", 1)[0] in _METHOD_KINDS:
                return self.method(recv, fn.name.split(".", 1)[1], args)
            return self.call(fn, args, recv)
        fn = self.ev(callee, env)
        return self.call(fn, self.args(n[3], env), self.UNDEF)

    # ------------------------------------------------------------------------------------------------- methods
    def method(self, recv, name, args):
        U = self.UNDEF
        a0 = args[0] if args else U
        a1 = args[1] if len(args) > 1 else U
        if isinstance(recv, Fn):
            if name == "call":
                return self.call(recv, args[1:], a0)
            if name == "apply":
                rest = a1 if isinstance(a1, list) else []
                return self.call(recv, list(rest), a0)
            raise Bail
        if isinstance(recv, str):
            return self.str_method(recv, name, args)
        if isinstance(recv, list):
            return self.arr_method(recv, name, args)
        if isinstance(recv, dict) and name == "hasOwnProperty":
            return self.prop_key(a0) in recv
        if isinstance(recv, LDict) and name == "hasOwnProperty":
            k = self.prop_key(a0)
            return recv.has(k if isinstance(k, str) else self.js._num_str(k))
        if _is_num(recv) or isinstance(recv, bool):
            if name == "toString":
                radix = self.to_number(a0) if a0 is not U else 10
                if radix == 10:
                    return self.to_string(recv)
                if isinstance(recv, int) and isinstance(radix, int) and 2 <= radix <= 36:
                    return self.js._radix(recv, radix)
                raise Bail
            if name == "toFixed" and _is_num(recv):
                d = self.to_number(a0) if a0 is not U else 0
                if not isinstance(d, int) or not 0 <= d <= 20 or recv != recv or abs(recv) >= 1e21:
                    raise Bail
                return f"{recv:.{d}f}"
            if name == "valueOf":
                return recv
            raise Bail
        if isinstance(recv, bytes):
            vals = [Val(a) if isinstance(a, (str, int, float)) else Val(U) for a in args]
            r = self.an.bytes_method(Val(recv, (), None, {"buf": True}), name, vals)
            if r is None or not r.known or not isinstance(r.c, (str, bytes, int, float)):
                raise Bail
            return r.c
        raise Bail

    def str_method(self, s, name, args):
        U = self.UNDEF
        a0 = args[0] if args else U
        a1 = args[1] if len(args) > 1 else U
        n = len(s)

        def idx(x, default=0):
            if x is U:
                return default
            v = self.to_number(x)
            if v != v:
                return 0
            if v in (float("inf"), float("-inf")):
                return n if v > 0 else -n - 1
            return int(v)
        if name == "charAt":
            i = idx(a0)
            return s[i] if 0 <= i < n else ""
        if name == "charCodeAt":
            i = idx(a0)
            return ord(s[i]) if 0 <= i < n else float("nan")
        if name == "codePointAt":
            i = idx(a0)
            return ord(s[i]) if 0 <= i < n else U
        if name == "at":
            i = idx(a0)
            i = i + n if i < 0 else i
            return s[i] if 0 <= i < n else U
        if name in ("indexOf", "lastIndexOf", "includes", "startsWith", "endsWith"):
            sub = self.to_string(a0)
            if name == "indexOf":
                return s.find(sub, max(0, min(idx(a1), n)))
            if name == "lastIndexOf":
                end = idx(a1, n) if a1 is not U else n
                return s.rfind(sub, 0, max(0, end) + len(sub))
            if name == "includes":
                return sub in s[max(0, idx(a1)):]
            if name == "startsWith":
                return s.startswith(sub, max(0, idx(a1)))
            return s[:idx(a1, n) if a1 is not U else n].endswith(sub)
        if name == "slice":
            st = idx(a0)
            en = idx(a1, n)
            st = max(st + n, 0) if st < 0 else min(st, n)
            en = max(en + n, 0) if en < 0 else min(en, n)
            return s[st:en] if st < en else ""
        if name == "substring":
            st = max(0, min(idx(a0), n))
            en = max(0, min(idx(a1, n), n))
            st, en = min(st, en), max(st, en)
            return s[st:en]
        if name == "substr":
            st = idx(a0)
            st = max(st + n, 0) if st < 0 else min(st, n)
            ln = idx(a1, n - st)
            return s[st:st + max(ln, 0)]
        if name == "split":
            if a0 is U:
                return JArr([s])
            lim = idx(a1, MAX_LEN) if a1 is not U else None
            if isinstance(a0, Regex):
                r = self.via_str(s, name, args)
                return JArr(r)
            sep = self.to_string(a0)
            parts = list(s) if sep == "" else s.split(sep)
            if len(parts) > MAX_LEN:
                raise Bail
            self.tick(len(parts) // 8)
            return JArr(parts if lim is None else parts[:max(lim, 0)])
        if name in ("toUpperCase", "toLocaleUpperCase"):
            return s.upper()
        if name in ("toLowerCase", "toLocaleLowerCase"):
            return s.lower()
        if name in ("trim", "trimStart", "trimEnd", "trimLeft", "trimRight"):
            return {"trim": s.strip, "trimStart": s.lstrip, "trimLeft": s.lstrip}.get(name, s.rstrip)()
        if name in ("toString", "valueOf"):
            return s
        if name == "concat":
            out = s + "".join(self.to_string(a) for a in args)
            self.check_len(out)
            return out
        if name == "repeat":
            k = idx(a0)
            if k < 0 or n * k > self.an.max_string:
                raise Bail
            return s * k
        if name in ("padStart", "padEnd"):
            w = idx(a0)
            fill = self.to_string(a1) if a1 is not U else " "
            if w > self.an.max_string:
                raise Bail
            if w <= n or not fill:
                return s
            pad = (fill * (w // len(fill) + 1))[:w - n]
            return pad + s if name == "padStart" else s + pad
        if name in ("replace", "replaceAll"):
            if isinstance(a1, (Fn, Builtin)):
                raise Bail
            rep = self.to_string(a1)
            if isinstance(a0, Regex):
                return self.via_str(s, name, args)
            if "$" in rep:
                raise Bail
            pat = self.to_string(a0)
            if name == "replace":
                out = s.replace(pat, rep, 1)
            else:
                if pat == "" or s.count(pat) * (len(rep) + 1) + n > self.an.max_string:
                    raise Bail
                out = s.replace(pat, rep)
            self.check_len(out)
            return out
        raise Bail

    def via_str(self, s, name, args):
        vals = []
        for a in args:
            if isinstance(a, Regex):
                vals.append(Val(NOVAL, (), None, {"regex": (a.src, a.flags)}))
            elif isinstance(a, (str, int, float)):
                vals.append(Val(a))
            else:
                raise Bail
        r = self.an.str_method(Val(s), name, vals)
        if r is None or not r.known:
            raise Bail
        if isinstance(r.c, list):
            out = []
            for x in r.c:
                if not x.known or not isinstance(x.c, str):
                    raise Bail
                out.append(x.c)
            return out
        if not isinstance(r.c, str):
            raise Bail
        return r.c

    def arr_method(self, a, name, args):
        U = self.UNDEF
        a0 = args[0] if args else U
        a1 = args[1] if len(args) > 1 else U
        n = len(a)

        def idx(x, default=0):
            if x is U:
                return default
            v = self.to_number(x)
            return 0 if v != v else (int(v) if v not in (float("inf"), float("-inf")) else (n if v > 0 else -n - 1))
        if name == "push":
            if n + len(args) > MAX_LEN:
                raise Bail
            a.extend(args)
            self.mutate(a)
            return len(a)
        if name == "pop":
            self.mutate(a)
            return a.pop() if a else U
        if name == "shift":
            self.mutate(a)
            self.tick(n // 64)
            return a.pop(0) if a else U
        if name == "unshift":
            if n + len(args) > MAX_LEN:
                raise Bail
            a[0:0] = args
            self.mutate(a)
            self.tick(n // 64)
            return len(a)
        if name == "reverse":
            a.reverse()
            self.mutate(a)
            return a
        if name == "slice":
            st, en = idx(a0), idx(a1, n)
            st = max(st + n, 0) if st < 0 else min(st, n)
            en = max(en + n, 0) if en < 0 else min(en, n)
            self.tick(max(en - st, 0) // 64)
            return JArr(a[st:en])
        if name == "splice":
            st = idx(a0)
            st = max(st + n, 0) if st < 0 else min(st, n)
            cnt = n - st if a1 is U else max(0, min(idx(a1), n - st))
            removed = JArr(a[st:st + cnt])
            a[st:st + cnt] = args[2:]
            self.mutate(a)
            return removed
        if name == "concat":
            out = JArr(a)
            for x in args:
                if isinstance(x, list):
                    out.extend(x)
                else:
                    out.append(x)
            if len(out) > MAX_LEN:
                raise Bail
            return out
        if name in ("join", "toString"):
            sep = "," if a0 is U or name == "toString" else self.to_string(a0)
            self.tick(n // 8)
            out = sep.join("" if x is None or x is U else self.to_string(x) for x in a)
            self.check_len(out)
            return out
        if name in ("indexOf", "includes", "lastIndexOf"):
            if name == "lastIndexOf":
                for i in range(n - 1, -1, -1):
                    if self.strict_eq(a[i], a0):
                        return i
                return -1
            for i in range(max(0, idx(a1)), n):
                if self.strict_eq(a[i], a0) or (name == "includes" and _is_num(a0) and a0 != a0 and
                                                _is_num(a[i]) and a[i] != a[i]):
                    return True if name == "includes" else i
            self.tick(n // 8)
            return False if name == "includes" else -1
        if name in ("map", "forEach", "filter", "some", "every", "find", "findIndex", "reduce"):
            if not isinstance(a0, (Fn, Builtin)):
                raise _Throw("TypeError: not a function")
            if name == "reduce":
                items = list(enumerate(a))
                if a1 is U and len(args) < 2:
                    if not items:
                        raise _Throw("TypeError: reduce of empty array")
                    acc = items[0][1]
                    items = items[1:]
                else:
                    acc = a1
                for i, x in items:
                    acc = self.call(a0, [acc, x, i, a], U)
                return acc
            out = JArr()
            for i, x in enumerate(list(a)):
                r = self.call(a0, [x, i, a], U)
                if name == "map":
                    out.append(r)
                elif name == "filter" and self.truthy(r):
                    out.append(x)
                elif name == "some" and self.truthy(r):
                    return True
                elif name == "every" and not self.truthy(r):
                    return False
                elif name == "find" and self.truthy(r):
                    return x
                elif name == "findIndex" and self.truthy(r):
                    return i
            return {"map": out, "filter": out, "forEach": U, "some": False, "every": True, "find": U,
                    "findIndex": -1}[name]
        if name == "fill":
            v = a0
            st, en = idx(a1), idx(args[2] if len(args) > 2 else U, n)
            st = max(st + n, 0) if st < 0 else min(st, n)
            en = max(en + n, 0) if en < 0 else min(en, n)
            for i in range(st, en):
                a[i] = v
            self.mutate(a)
            return a
        raise Bail


_STR_METHODS = {"charAt", "charCodeAt", "codePointAt", "at", "indexOf", "lastIndexOf", "includes", "startsWith",
                "endsWith", "slice", "substring", "substr", "split", "toUpperCase", "toLocaleUpperCase", "toLowerCase",
                "toLocaleLowerCase", "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "toString", "valueOf",
                "concat", "repeat", "padStart", "padEnd", "replace", "replaceAll"}
_METHOD_KINDS = {"str", "arr", "num", "fn", "buf", "obj"}
_ARR_METHODS = {"push", "pop", "shift", "unshift", "reverse", "slice", "splice", "concat", "join", "toString", "indexOf",
                "includes", "lastIndexOf", "map", "forEach", "filter", "some", "every", "find", "findIndex", "reduce",
                "fill"}


def JArr_to_vals(a):
    return [Val(x) for x in a]


def simple_arg(v: Val, meta) -> bool:
    """Cheap pre-check: an argument the exact run can take (a literal, a short array of literals, a function)."""
    f = meta(v, "fn")
    if f is not None:
        return True
    c = v.c
    if c is NOVAL:
        return False
    if isinstance(c, list):
        return len(c) <= 4096 and all(isinstance(x, Val) and x.known and not isinstance(x.c, (list, dict))
                                      for x in c[:64])
    return not isinstance(c, dict)


def try_call(an, f, args: list):
    """The result Val of running abstract Func f exactly on args, or None (then the abstract walk runs it)."""
    ctx = an.ctx
    if getattr(ctx, "exact_steps", 0) >= PACKAGE_STEPS or an.exact_fails.get(id(f.node), 0) >= FAILS_PER_FUNC:
        return None
    ex = Exact(an)
    if ex.budget <= 0:
        return None
    try:
        return ex.call_abstract(f, args)
    except (Bail, _Throw, _Break, _Continue, _Return, RecursionError, IndexError, KeyError, TypeError, ValueError,
            AttributeError, OverflowError, ZeroDivisionError, re.error):
        an.exact_fails[id(f.node)] = an.exact_fails.get(id(f.node), 0) + 1
        return None
    finally:
        ctx.exact_steps = getattr(ctx, "exact_steps", 0) + ex.steps
