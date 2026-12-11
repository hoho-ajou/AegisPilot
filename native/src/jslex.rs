//! behavior/js.py lex() in Rust: the same tokens. A number token carries its source text (js.py turns it into its
//! value with _num); a string holding a lone surrogate (a \ud800 escape) cannot be a Rust string: the whole file is
//! then declined (None) and js.py lexes it.
use crate::tables::{ISDIGIT, ND, WASTRAL};
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString, PyTuple};

#[derive(Clone)]
pub(crate) enum V {
    S(Vec<u32>),
    Num(Vec<u32>),
    R(Vec<u32>, Vec<u32>),
    T(Vec<Vec<u32>>, Vec<Vec<Tok>>),
    Eof,
}

#[derive(Clone)]
pub(crate) struct Tok {
    pub(crate) t: &'static str,
    pub(crate) v: V,
    pub(crate) pos: usize,
    pub(crate) nl: bool,
    pub(crate) esc: bool,
}

fn in_ranges(r: &[(u32, u32)], c: u32) -> bool {
    let (mut lo, mut hi) = (0usize, r.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if r[mid].1 < c { lo = mid + 1; } else if r[mid].0 > c { hi = mid; } else { return true; }
    }
    false
}

#[inline]
fn isdigit(c: u32) -> bool { if c < 128 { (0x30..=0x39).contains(&c) } else { in_ranges(ISDIGIT, c) } }
#[inline]
fn nd(c: u32) -> bool { if c < 128 { (0x30..=0x39).contains(&c) } else { in_ranges(ND, c) } }

const PUNCS: &[&str] = &[
    ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&",
    "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>", "{", "}", "(", ")",
    "[", "]", ";", ",", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "!", "~", "?", ":", "=", ".", "@", "#",
];
const REGEX_AFTER: &[&str] =
    &["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"];

fn u(s: &str) -> Vec<u32> { s.chars().map(|c| c as u32).collect() }

#[inline]
fn is_ws_first(c: u32) -> bool { matches!(c, 0x20 | 0x09 | 0x0d | 0x0c | 0x0b | 0xa0 | 0xfeff | 0x2028 | 0x2029) }
#[inline]
fn ascii_alpha(c: u32) -> bool { (0x41..=0x5a).contains(&c) || (0x61..=0x7a).contains(&c) }
#[inline]
fn is_hex(c: u32) -> bool { (0x30..=0x39).contains(&c) || (0x41..=0x46).contains(&c) || (0x61..=0x66).contains(&c) }

struct Lexer<'a> {
    s: &'a [u32],
    n: usize,
    puncs: Vec<Vec<u32>>,
}

impl<'a> Lexer<'a> {
    #[inline]
    fn at(&self, i: usize) -> Option<u32> { if i < self.n { Some(self.s[i]) } else { None } }
    fn starts(&self, i: usize, p: &[u32]) -> bool { i + p.len() <= self.n && &self.s[i..i + p.len()] == p }
    fn find(&self, from: usize, p: &[u32]) -> Option<usize> {
        if from > self.n { return None; }
        let m = p.len();
        let mut i = from;
        while i + m <= self.n {
            if self.s[i] == p[0] && &self.s[i..i + m] == p { return Some(i); }
            i += 1;
        }
        None
    }
    #[inline]
    fn ident_first(&self, c: u32) -> bool { ascii_alpha(c) || c == '_' as u32 || c == '$' as u32 || (0x80..=0xffff).contains(&c) }
    #[inline]
    fn ident_rest(&self, c: u32) -> bool {
        if c < 128 { return ascii_alpha(c) || (0x30..=0x39).contains(&c) || c == '_' as u32 || c == '$' as u32; }
        c <= 0xffff || in_ranges(WASTRAL, c)
    }

    fn lex(&self, mut pos: usize, in_tmpl: bool) -> (Vec<Tok>, usize) {
        let s = self.s;
        let n = self.n;
        let mut toks: Vec<Tok> = Vec::new();
        let mut depth: i64 = 0;
        let mut nl = false;
        if pos == 0 && self.starts(0, &['#' as u32, '!' as u32]) {
            pos = self.find(0, &['\n' as u32]).unwrap_or(n);
        }
        while pos < n {
            let ch = s[pos];
            if ch == '\n' as u32 { nl = true; pos += 1; continue; }
            if is_ws_first(ch) {
                while pos < n && is_ws_first(s[pos]) { pos += 1; }
                continue;
            }
            if ch == '/' as u32 && self.at(pos + 1) == Some('/' as u32) {
                pos = self.find(pos, &['\n' as u32]).unwrap_or(n);
                continue;
            }
            if ch == '/' as u32 && self.at(pos + 1) == Some('*' as u32) {
                let e = self.find(pos + 2, &['*' as u32, '/' as u32]).unwrap_or(n);
                if s[pos..e.min(n)].contains(&('\n' as u32)) { nl = true; }
                pos = e + 2;
                continue;
            }
            if (ch == '<' as u32 && self.starts(pos, &u("<!--")))
                || (ch == '-' as u32 && self.starts(pos, &u("-->")) && (nl || toks.is_empty()))
            {
                pos = self.find(pos, &['\n' as u32]).unwrap_or(n);
                continue;
            }
            if in_tmpl && ch == '}' as u32 && depth == 0 { return (toks, pos + 1); }
            let start = pos;
            if ch == '\\' as u32 || self.ident_first(ch) {
                let mut name: Vec<u32> = Vec::new();
                let mut parts = 0usize;
                let mut esc = false;
                while pos < n {
                    let mut j = pos;
                    if parts == 0 {
                        if self.ident_first(s[j]) {
                            j += 1;
                            while j < n && self.ident_rest(s[j]) { j += 1; }
                        }
                    } else {
                        while j < n && self.ident_rest(s[j]) { j += 1; }
                    }
                    if j > pos {
                        name.extend_from_slice(&s[pos..j]);
                        parts += 1;
                        pos = j;
                        continue;
                    }
                    if self.starts(pos, &['\\' as u32, 'u' as u32]) {
                        if let Some((val, end)) = self.ident_esc(pos) {
                            if let Some(v) = val { name.push(v); parts += 1; }
                            esc = true;
                            pos = end;
                            continue;
                        }
                    }
                    break;
                }
                if parts == 0 { pos += 1; continue; }
                toks.push(Tok { t: "name", v: V::S(name), pos: start, nl, esc });
            } else if isdigit(ch) || (ch == '.' as u32 && pos + 1 < n && isdigit(s[pos + 1])) {
                let end = self.num_end(pos);
                let text: &[u32] = if let Some(e) = end { &s[pos..e] } else { &s[pos..pos + 1] };
                pos = start + text.len();
                toks.push(Tok { t: "num", v: V::Num(text.to_vec()), pos: start, nl, esc: false });
            } else if ch == '\'' as u32 || ch == '"' as u32 {
                let mut i = pos + 1;
                let mut closed = false;
                while i < n {
                    let c = s[i];
                    if c == ch { closed = true; i += 1; break; }
                    if c == '\\' as u32 {
                        if i + 1 < n { i += 2; continue; }
                        break;
                    }
                    if c == '\n' as u32 { break; }
                    i += 1;
                }
                let raw = &s[pos + 1..i - if closed { 1 } else { 0 }];
                pos = i;
                let (v, e) = unescape(raw);
                toks.push(Tok { t: "str", v: V::S(v), pos: start, nl, esc: e });
            } else if ch == '`' as u32 {
                let mut parts: Vec<Vec<u32>> = vec![];
                let mut exprs: Vec<Vec<Tok>> = vec![];
                let mut i = pos + 1;
                let mut buf: Vec<u32> = vec![];
                while i < n && s[i] != '`' as u32 {
                    if s[i] == '\\' as u32 {
                        buf.extend_from_slice(&s[i..(i + 2).min(n)]);
                        i += 2;
                    } else if self.starts(i, &['$' as u32, '{' as u32]) {
                        parts.push(unescape(&buf).0);
                        buf.clear();
                        let (mut inner, ni) = self.lex(i + 2, true);
                        i = ni;
                        inner.push(Tok { t: "eof", v: V::Eof, pos: i, nl: false, esc: false });
                        exprs.push(inner);
                    } else {
                        buf.push(s[i]);
                        i += 1;
                    }
                }
                parts.push(unescape(&buf).0);
                pos = i + 1;
                toks.push(Tok { t: "tmpl", v: V::T(parts, exprs), pos: start, nl, esc: false });
            } else if ch == '/' as u32 && regex_ok(toks.last()) {
                let mut i = pos + 1;
                let mut cls = false;
                while i < n && s[i] != '\n' as u32 {
                    let c = s[i];
                    if c == '\\' as u32 { i += 2; continue; }
                    if c == '[' as u32 { cls = true; } else if c == ']' as u32 { cls = false; } else if c == '/' as u32 && !cls { break; }
                    i += 1;
                }
                if i < n && s[i] == '/' as u32 {
                    let body = s[pos + 1..i].to_vec();
                    i += 1;
                    let mut j = i;
                    while j < n && ascii_alpha(s[j]) { j += 1; }
                    let flags = s[i..j].to_vec();
                    pos = j;
                    toks.push(Tok { t: "regex", v: V::R(body, flags), pos: start, nl, esc: false });
                } else {
                    pos += 1;
                    toks.push(Tok { t: "punc", v: V::S(vec!['/' as u32]), pos: start, nl, esc: false });
                }
            } else {
                let mut p: Vec<u32> = vec![ch];
                for pc in &self.puncs {
                    if self.starts(pos, pc) { p = pc.clone(); break; }
                }
                if p.len() == 2 && p[0] == '?' as u32 && p[1] == '.' as u32 && pos + 2 < n && isdigit(s[pos + 2]) {
                    p = vec!['?' as u32];
                }
                pos += p.len();
                if p.len() == 1 && p[0] == '{' as u32 { depth += 1; } else if p.len() == 1 && p[0] == '}' as u32 { depth -= 1; }
                toks.push(Tok { t: "punc", v: V::S(p), pos: start, nl, esc: false });
            }
            nl = false;
        }
        (toks, pos)
    }

    // _IDENT_ESC = \\u(\{[0-9a-fA-F]{1,6}\}|[0-9a-fA-F]{4}) : (value or None when chr() fails, end)
    fn ident_esc(&self, pos: usize) -> Option<(Option<u32>, usize)> {
        let s = self.s;
        let i = pos + 2;
        if self.at(i) == Some('{' as u32) {
            let mut j = i + 1;
            while j < self.n && j - (i + 1) < 6 && is_hex(s[j]) { j += 1; }
            if j > i + 1 && self.at(j) == Some('}' as u32) {
                let v = hexval(&s[i + 1..j]);
                return Some((if v <= 0x10ffff { Some(v) } else { None }, j + 1));
            }
        }
        if i + 4 <= self.n && s[i..i + 4].iter().all(|&c| is_hex(c)) {
            return Some((Some(hexval(&s[i..i + 4])), i + 4));
        }
        None
    }

    // end of the _NUM match at pos, None if it does not match
    fn num_end(&self, pos: usize) -> Option<usize> {
        let s = self.s;
        let n = self.n;
        if s[pos] == '0' as u32 && pos + 1 < n {
            let k = s[pos + 1];
            let cls: Option<fn(u32) -> bool> = match char::from_u32(k) {
                Some('x') | Some('X') => Some(|c| is_hex(c) || c == '_' as u32),
                Some('b') | Some('B') => Some(|c| c == '0' as u32 || c == '1' as u32 || c == '_' as u32),
                Some('o') | Some('O') => Some(|c| (0x30..=0x37).contains(&c) || c == '_' as u32),
                _ => None,
            };
            if let Some(f) = cls {
                let mut j = pos + 2;
                while j < n && f(s[j]) { j += 1; }
                if j > pos + 2 {
                    if j < n && s[j] == 'n' as u32 { j += 1; }
                    return Some(j);
                }
            }
        }
        let nd_ = |c: u32| nd(c) || c == '_' as u32;
        let mut j;
        if nd(s[pos]) {
            j = pos + 1;
            while j < n && nd_(s[j]) { j += 1; }
            if j < n && s[j] == '.' as u32 { j += 1; }
            while j < n && nd_(s[j]) { j += 1; }
        } else if s[pos] == '.' as u32 && pos + 1 < n && nd(s[pos + 1]) {
            j = pos + 2;
            while j < n && nd_(s[j]) { j += 1; }
        } else {
            return None;
        }
        if j < n && (s[j] == 'e' as u32 || s[j] == 'E' as u32) {
            let mut k = j + 1;
            if k < n && (s[k] == '+' as u32 || s[k] == '-' as u32) { k += 1; }
            let d0 = k;
            while k < n && nd(s[k]) { k += 1; }
            if k > d0 { j = k; }
        }
        if j < n && s[j] == 'n' as u32 { j += 1; }
        Some(j)
    }
}

fn hexval(d: &[u32]) -> u32 { d.iter().fold(0u32, |acc, &c| acc * 16 + char::from_u32(c).unwrap().to_digit(16).unwrap()) }

fn regex_ok(prev: Option<&Tok>) -> bool {
    match prev {
        None => true,
        Some(t) => match t.t {
            "num" | "str" | "tmpl" | "regex" => false,
            "name" => if let V::S(v) = &t.v { REGEX_AFTER.iter().any(|w| u(w) == *v) } else { false },
            _ => if let V::S(v) = &t.v { !(*v == u(")") || *v == u("]") || *v == u("++") || *v == u("--")) } else { true },
        },
    }
}

fn unescape(raw: &[u32]) -> (Vec<u32>, bool) {
    if !raw.contains(&('\\' as u32)) { return (raw.to_vec(), false); }
    let n = raw.len();
    let mut out = Vec::with_capacity(n);
    let mut hidden = false;
    let mut i = 0;
    while i < n {
        let c = raw[i];
        if c != '\\' as u32 || i + 1 >= n { out.push(c); i += 1; continue; }
        let e0 = raw[i + 1];
        let mut e_end = i + 2;
        let mut kind = 'c';
        if e0 == 'u' as u32 {
            if i + 2 < n && raw[i + 2] == '{' as u32 {
                let mut j = i + 3;
                while j < n && j - (i + 3) < 6 && is_hex(raw[j]) { j += 1; }
                if j > i + 3 && j < n && raw[j] == '}' as u32 { kind = 'U'; e_end = j + 1; }
            }
            if kind == 'c' && i + 6 <= n && raw[i + 2..i + 6].iter().all(|&c| is_hex(c)) { kind = 'u'; e_end = i + 6; }
        } else if e0 == 'x' as u32 && i + 4 <= n && is_hex(raw[i + 2]) && is_hex(raw[i + 3]) {
            kind = 'x';
            e_end = i + 4;
        } else if (0x30..=0x37).contains(&e0) {
            kind = 'o';
            let mut j = i + 2;
            while j < n && j - (i + 1) < 3 && (0x30..=0x37).contains(&raw[j]) { j += 1; }
            e_end = j;
        } else if e0 == '\r' as u32 && i + 2 < n && raw[i + 2] == '\n' as u32 {
            kind = 'n';
            e_end = i + 3;
        }
        match kind {
            'U' => { hidden = true; let v = hexval(&raw[i + 3..e_end - 1]); if v <= 0x10ffff { out.push(v); } }
            'u' => { hidden = true; out.push(hexval(&raw[i + 2..e_end])); }
            'x' => { hidden = true; out.push(hexval(&raw[i + 2..e_end])); }
            'o' => {
                let e = &raw[i + 1..e_end];
                if e.len() == 1 && e[0] == '0' as u32 { out.push(0); } else { hidden = true; out.push(e.iter().fold(0u32, |a, &c| a * 8 + (c - 0x30)) & 0xff); }
            }
            'n' => {}
            _ => match char::from_u32(e0) {
                Some('n') => out.push('\n' as u32),
                Some('t') => out.push('\t' as u32),
                Some('r') => out.push('\r' as u32),
                Some('b') => out.push(8),
                Some('f') => out.push(12),
                Some('v') => out.push(11),
                Some('\n') | Some('\r') | Some('\u{2028}') | Some('\u{2029}') => {}
                _ => out.push(e0),
            },
        }
        i = e_end;
    }
    (out, hidden)
}

// ------------------------------------------------------------------------------------------ to Python objects

struct Lone;

fn text(v: &[u32]) -> Result<String, Lone> {
    let mut s = String::with_capacity(v.len());
    for &c in v { s.push(char::from_u32(c).ok_or(Lone)?); }
    Ok(s)
}

fn py_str<'py>(py: Python<'py>, v: &[u32], cache: &mut Cache<'py>) -> Result<Bound<'py, PyString>, Lone> {
    if v.len() <= 4 && v.iter().all(|&c| c < 128) {           // punctuation and short names: one object each
        let key: String = v.iter().map(|&c| c as u8 as char).collect();
        if let Some(o) = cache.short.get(&key) { return Ok(o.clone()); }
        let o = PyString::new(py, &key);
        cache.short.insert(key, o.clone());
        return Ok(o);
    }
    Ok(PyString::new(py, &text(v)?))
}

struct Cache<'py> { short: std::collections::HashMap<String, Bound<'py, PyString>> }

fn to_py<'py>(py: Python<'py>, toks: &[Tok], cache: &mut Cache<'py>) -> Result<Bound<'py, PyList>, Lone> {
    let list = PyList::empty(py);
    for t in toks {
        let v: PyObject = match &t.v {
            V::S(v) => py_str(py, v, cache)?.into_any().unbind(),
            V::Num(v) => py_str(py, v, cache)?.into_any().unbind(),
            V::R(b, f) => PyTuple::new(py, [py_str(py, b, cache)?, py_str(py, f, cache)?]).map_err(|_| Lone)?.into_any().unbind(),
            V::T(parts, exprs) => {
                let ps = PyList::empty(py);
                for p in parts { ps.append(py_str(py, p, cache)?).map_err(|_| Lone)?; }
                let es = PyList::empty(py);
                for e in exprs { es.append(to_py(py, e, cache)?).map_err(|_| Lone)?; }
                PyTuple::new(py, [ps.into_any(), es.into_any()]).map_err(|_| Lone)?.into_any().unbind()
            }
            V::Eof => py.None(),
        };
        let tup = PyTuple::new(py, [PyString::intern(py, t.t).into_any().unbind(), v, t.pos.into_pyobject(py).map_err(|_| Lone)?.into_any().unbind(),
                                    pyo3::types::PyBool::new(py, t.nl).to_owned().into_any().unbind(),
                                    pyo3::types::PyBool::new(py, t.esc).to_owned().into_any().unbind()]).map_err(|_| Lone)?;
        list.append(tup).map_err(|_| Lone)?;
    }
    Ok(list)
}

/// js_lex(src) -> (tokens, end) like js.lex(src): each token (t, v, pos, nl, esc), a number's v its source text, a
/// template's v (parts, [tokens of each ${...} with its eof token]). None: declined (js.lex runs instead).
#[pyfunction]
pub fn js_lex<'py>(py: Python<'py>, src: &Bound<'py, PyString>) -> PyResult<Option<(Bound<'py, PyList>, usize)>> {
    let s = match src.to_str() { Ok(s) => s, Err(_) => return Ok(None) };   // lone surrogates
    let (toks, end) = lex_tokens(py, s);
    let mut cache = Cache { short: Default::default() };
    match to_py(py, &toks, &mut cache) {
        Ok(l) => Ok(Some((l, end))),
        Err(Lone) => Ok(None),
    }
}

/// the tokens of src from its start (js.lex(src)), the GIL released while lexing
pub(crate) fn lex_tokens(py: Python<'_>, s: &str) -> (Vec<Tok>, usize) {
    let chars: Vec<u32> = s.chars().map(|c| c as u32).collect();
    let mut puncs: Vec<Vec<u32>> = PUNCS.iter().map(|p| u(p)).collect();
    puncs.sort_by_key(|p| std::cmp::Reverse(p.len()));
    let lx = Lexer { s: &chars, n: chars.len(), puncs };
    py.allow_threads(|| lx.lex(0, false))
}
