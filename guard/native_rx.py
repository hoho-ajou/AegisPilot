"""The compiled part of the guard (native/, module aegis_native): required, loaded here, and rule patterns on it.

NATIVE is the module (the JS and Python interpreters' walks, the JS lexer and parser, rule patterns, literal search).
wrap(p) gives an object used like the re.Pattern `p`: search / finditer / match objects with start, end, span and
group. The compiled engine gives the same matches as re (native/src/lib.rs); a pattern it does not take (look-around
it cannot run, re-only flags), a call it does not cover (endpos, bytes) or a text it cannot read (lone surrogates) goes
to re.
"""
from __future__ import annotations

import re

try:
    import aegis_native as NATIVE
except ImportError as e:
    raise ImportError("aegis_native, the compiled part of the guard, is not installed: build it with "
                      "`python3 scripts/build_native.py` (needs Rust's cargo)") from e
_Rx = NATIVE.Rx
_Literals = NATIVE.Literals


def literals(lits: list[str]):
    """An object whose present(text) gives the indexes of the literals that occur in text (None when it cannot read
    the text), or None for a literal it does not take (empty, or with a line break)."""
    try:
        return _Literals(list(lits))
    except (ValueError, TypeError):
        return None


class _Match:
    __slots__ = ("_p", "string", "_s", "_e", "_full")

    def __init__(self, p: re.Pattern, string: str, s: int, e: int):
        self._p, self.string, self._s, self._e, self._full = p, string, s, e, None

    def _re(self) -> re.Match:
        if self._full is None:                       # the groups: re reads the same match where it starts
            self._full = self._p.match(self.string, self._s)
        return self._full

    def start(self, g=0):
        return self._s if g == 0 else self._re().start(g)

    def end(self, g=0):
        return self._e if g == 0 else self._re().end(g)

    def span(self, g=0):
        return (self._s, self._e) if g == 0 else self._re().span(g)

    def group(self, *g):
        if not g or g == (0,):
            return self.string[self._s:self._e]
        return self._re().group(*g)

    def __getitem__(self, g):
        return self.group(g)

    def __getattr__(self, name):
        return getattr(self._re(), name)

    def __bool__(self):
        return True


class Pattern:
    """A re.Pattern on the compiled engine; every attribute it does not define is the re.Pattern's."""
    __slots__ = ("_p", "_rx")

    def __init__(self, p: re.Pattern, rx):
        self._p, self._rx = p, rx

    @property
    def pattern(self):
        return self._p.pattern

    @property
    def flags(self):
        return self._p.flags

    def search(self, string, pos=0, endpos=None):
        if endpos is None and type(string) is str and pos >= 0:
            try:
                got = self._rx.search(string, pos)
            except Exception:                        # noqa: BLE001 - re then
                return self._p.search(string, pos)
            return None if got is None else _Match(self._p, string, got[0], got[1])
        return self._p.search(string, pos) if endpos is None else self._p.search(string, pos, endpos)

    def finditer(self, string, pos=0, endpos=None):
        if endpos is None and type(string) is str and pos >= 0:
            try:
                spans = self._rx.spans(string, pos)
            except Exception:                        # noqa: BLE001
                return self._p.finditer(string, pos)
            return iter([_Match(self._p, string, s, e) for s, e in spans])
        return self._p.finditer(string, pos) if endpos is None else self._p.finditer(string, pos, endpos)

    def findall(self, string, pos=0, endpos=None):
        if endpos is None and type(string) is str and pos >= 0 and self._p.groups == 0:
            try:
                return [string[s:e] for s, e in self._rx.spans(string, pos)]
            except Exception:                        # noqa: BLE001
                pass
        return self._p.findall(string, pos) if endpos is None else self._p.findall(string, pos, endpos)

    def __getattr__(self, name):
        return getattr(self._p, name)

    def __reduce__(self):
        return (wrap, (self._p,))

    def __repr__(self):
        return f"native({self._p!r})"


def wrap(p: re.Pattern):
    """`p` on the compiled engine when it takes it, else `p` itself."""
    if not isinstance(p, re.Pattern) or not isinstance(p.pattern, str):
        return p
    if p.flags & (re.ASCII | re.VERBOSE | re.LOCALE):
        return p
    try:
        rx = _Rx(p.pattern, bool(p.flags & re.IGNORECASE), bool(p.flags & re.MULTILINE), bool(p.flags & re.DOTALL))
    except Exception:                                # noqa: BLE001 - declined: re keeps it
        return p
    return Pattern(p, rx)
