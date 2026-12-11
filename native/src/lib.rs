//! The compiled part of the AegisPilot guard (required). Every function here gives exactly the results of the Python
//! code it stands for (kept in guard/ as the reference the tests compare with); an input a function declines goes to
//! that Python code.
//!
//! Rx: a rule pattern with Python `re` semantics (leftmost-first, non-overlapping, char offsets).
//!   - patterns the `regex` crate reads the same way run there;
//!   - patterns with lookarounds or backreferences: the `regex` crate finds where a match could start (the pattern
//!     with its lookarounds removed), then fancy-regex tries the full pattern anchored there, on a window holding
//!     the chars a lookbehind can read before and every char the match and its lookaheads can reach after;
//!   - anything else (an unbounded match with lookarounds, an empty match, syntax read differently) is declined
//!     (ValueError at compile time): the guard keeps Python's re for it.
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use std::sync::OnceLock;

const BS: char = '\u{5c}';
const MAX_BACK: usize = 64;

/// Python pattern syntax -> Rust syntax with the same meaning, or None when the pattern holds something read
/// differently that is not translated here.
fn translate(p: &str, multiline: bool) -> Option<String> {
    let c: Vec<char> = p.chars().collect();
    let mut out = String::with_capacity(p.len() + 16);
    let (mut i, mut cls, mut cls_start) = (0usize, false, 0usize);
    while i < c.len() {
        let ch = c[i];
        if ch == BS {
            let n = *c.get(i + 1)?;
            match n {
                'Z' if !cls => out.push_str("\\z"),
                's' => out.push_str(if cls { "\\s\\x1c-\\x1f" } else { "[\\s\\x1c-\\x1f]" }),
                'S' if !cls => out.push_str("[^\\s\\x1c-\\x1f]"),
                'S' => out.push_str("[\\S&&[^\\x1c-\\x1f]]"),           // nested: a union item of the class
                'b' | 'B' if cls => return None,                       // a backspace in Python
                '0'..='9' if cls => return None,                       // octal in Python
                'N' => return None,                                    // \N{name}
                _ => { out.push(ch); out.push(n); }
            }
            i += 2;
            continue;
        }
        if cls {
            if ch == ']' && i > cls_start {
                cls = false;
            } else if ch == '[' {
                return None;                                           // a nested class in Rust
            } else if (ch == '&' || ch == '-' || ch == '~') && c.get(i + 1) == Some(&ch) {
                return None;                                           // a set operation in Rust
            }
            out.push(ch);
            i += 1;
            continue;
        }
        match ch {
            '[' => {
                cls = true;
                out.push('[');
                i += 1;
                if c.get(i) == Some(&'^') { out.push('^'); i += 1; }
                cls_start = i;                                         // a ']' right here is a literal
                if c.get(i) == Some(&']') { out.push_str("\\]"); i += 1; }
                continue;
            }
            '$' if !multiline => out.push_str("(?=\\n?\\z)"),          // Python: the end, or before a final newline
            '{' => {
                // Python reads a '{' that does not start {m}, {m,}, {,n}, {m,n} as a literal
                let rest: String = c[i..].iter().take(24).collect();
                let q = rest.find('}').map(|e| &rest[1..e]);
                let ok = q.map(|q| {
                    let mut parts = q.splitn(2, ',');
                    let a = parts.next().unwrap_or("");
                    let b = parts.next();
                    let num = |s: &str| !s.is_empty() && s.chars().all(|d| d.is_ascii_digit());
                    match b { None => num(a), Some(b) => (a.is_empty() || num(a)) && (b.is_empty() || num(b)) && !(a.is_empty() && b.is_empty()) }
                }).unwrap_or(false);
                if !ok { out.push_str("\\{"); } else if q.map(|q| q.starts_with(',')).unwrap_or(false) { out.push_str("{0"); } else { out.push('{'); }
            }
            '(' if c.get(i + 1) == Some(&'?') => {
                // (?P<name>...) / (?:...) / lookarounds pass; inline flags and other extensions are declined
                let n = *c.get(i + 2)?;
                if !matches!(n, ':' | '=' | '!' | '<' | 'P') { return None; }
                if n == '<' && !matches!(c.get(i + 3), Some('=') | Some('!')) { return None; }
                if n == 'P' && c.get(i + 3) == Some(&'=') { return None; }
                out.push(ch);
            }
            _ => out.push(ch),
        }
        i += 1;
    }
    if cls { return None; }
    Some(out)
}

/// The groups of a pattern: (start, end, kind) for each lookaround, kind '=' '!' ahead, 'b' behind.
fn lookarounds(p: &str) -> Vec<(usize, usize, char)> {
    let c: Vec<char> = p.chars().collect();
    let mut out = vec![];
    let mut stack: Vec<(usize, char)> = vec![];
    let (mut i, mut cls) = (0usize, false);
    while i < c.len() {
        let ch = c[i];
        if ch == BS { i += 2; continue; }
        if cls { if ch == ']' { cls = false } i += 1; continue; }
        match ch {
            '[' => cls = true,
            '(' => {
                let kind = if c.get(i + 1) == Some(&'?') {
                    match (c.get(i + 2), c.get(i + 3)) {
                        (Some('='), _) => '=', (Some('!'), _) => '!',
                        (Some('<'), Some('=')) | (Some('<'), Some('!')) => 'b',
                        _ => 'g',
                    }
                } else { 'g' };
                stack.push((i, kind));
            }
            ')' => {
                if let Some((s, k)) = stack.pop() {
                    if k != 'g' { out.push((s, i + 1, k)); }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The pattern with each lookaround replaced: lookbehinds removed; lookaheads removed (`keep_ahead` false) or kept
/// as an optional group (true: what the match can read ahead counts in its reach).
fn rewrite_looks(p: &str, keep_ahead: bool) -> String {
    let c: Vec<char> = p.chars().collect();
    let looks = lookarounds(p);
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if let Some(&(s, e, k)) = looks.iter().filter(|l| l.0 == i).max_by_key(|l| l.1) {
            let _ = s;
            if k != 'b' && keep_ahead {
                let body: String = c[i + 3..e - 1].iter().collect();
                out.push_str("(?:");
                out.push_str(&rewrite_looks(&body, true));
                out.push_str(")?");
            }
            i = e;
            continue;
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// Upper bound of the chars a lookbehind reads (Python's lookbehinds are fixed width): the char count of its body.
fn back_width(p: &str) -> usize {
    let c: Vec<char> = p.chars().collect();
    let mut w = 0;
    for (s, e, k) in lookarounds(p) {
        if k == 'b' { w = w.max(e - s); }
    }
    let _ = c;
    w + 1                                       // \b, (?m)^ read the char before
}

/// true when the pattern has a | outside every group (a leading lookbehind then covers its first branch only)
fn top_alt(p: &str) -> bool {
    let c: Vec<char> = p.chars().collect();
    let (mut i, mut depth, mut cls) = (0, 0i32, false);
    while i < c.len() {
        let ch = c[i];
        if ch == BS { i += 2; continue; }
        if cls { if ch == ']' { cls = false } } else if ch == '[' { cls = true } else if ch == '(' { depth += 1 } else if ch == ')' { depth -= 1 } else if ch == '|' && depth == 0 { return true }
        i += 1;
    }
    false
}

/// A pattern that starts with a lookbehind of one char ((?<![...]) / (?<=\w) ...) and has no other lookaround and
/// no top-level |: (negative?, the one-char test, the rest).
fn leading_lookbehind(p: &str, flags: &str) -> Option<(bool, regex::Regex, String)> {
    if !(p.starts_with("(?<!") || p.starts_with("(?<=")) || top_alt(p) { return None; }
    let looks = lookarounds(p);
    if looks.len() != 1 { return None; }
    let (s, e, _) = looks[0];
    if s != 0 { return None; }
    let c: Vec<char> = p.chars().collect();
    let body: String = c[4..e - 1].iter().collect();
    let rest: String = c[e..].iter().collect();
    // one char wide: the body is a single class (or one literal char)
    let hir = regex_syntax::ParserBuilder::new().build().parse(&format!("{}{}", flags, body)).ok()?;
    let single = match hir.kind() {
        regex_syntax::hir::HirKind::Class(_) => true,
        regex_syntax::hir::HirKind::Literal(l) => std::str::from_utf8(&l.0).map(|s| s.chars().count() == 1).unwrap_or(false),
        _ => false,
    };
    if !single { return None; }
    let one = regex::Regex::new(&format!("{}\\A(?:{})\\z", flags, body)).ok()?;
    Some((c[3] == '!', one, rest))
}

enum Eng {
    Re(regex::Regex),
    Lb(bool, regex::Regex, regex::Regex),
    Win { pre: regex::Regex, pat: String, flags: String, back: usize, reach: usize, anchored: Vec<OnceLock<Option<fancy_regex::Regex>>> },
}

#[pyclass(frozen, module = "aegis_native")]
struct Rx {
    eng: Eng,
}

fn char_back(t: &str, b: usize, n: usize) -> (usize, usize) {
    // (byte offset, chars) of up to n chars before b
    let mut pos = b;
    let mut k = 0;
    for (j, _) in t[..b].char_indices().rev() {
        if k == n { break; }
        pos = j;
        k += 1;
    }
    (pos, k)
}

fn next_char(t: &str, i: usize) -> usize { i + t[i..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1) }

impl Rx {
    /// The leftmost match at or after byte `pos`, as byte offsets; Err when the engine gave up (backtrack limit).
    fn find_at(&self, t: &str, pos: usize) -> Result<Option<(usize, usize)>, ()> {
        match &self.eng {
            Eng::Re(r) => Ok(r.find_at(t, pos).map(|m| (m.start(), m.end()))),
            Eng::Lb(neg, one, body) => {
                // Python: the leftmost start where the char before passes the test and the rest matches there;
                // the rest has no lookaround, so its leftmost match from a start is the regex crate's
                let mut pos = pos;
                while pos <= t.len() {
                    let m = match body.find_at(t, pos) { Some(m) => m, None => return Ok(None) };
                    let hit = match t[..m.start()].chars().next_back() {
                        Some(ch) => { let mut buf = [0u8; 4]; one.is_match(ch.encode_utf8(&mut buf)) }
                        None => false,
                    };
                    if hit != *neg { return Ok(Some((m.start(), m.end()))); }
                    pos = next_char(t, m.start());
                }
                Ok(None)
            }
            Eng::Win { pre, pat, flags, back, reach, anchored } => {
                let mut pos = pos;
                while pos <= t.len() {
                    let s0 = match pre.find_at(t, pos) { Some(m) => m.start(), None => return Ok(None) };
                    let (ws, k) = char_back(t, s0, *back);
                    let mut we = (s0 + reach + 4).min(t.len());
                    while !t.is_char_boundary(we) { we += 1; }
                    if we < t.len() { we = next_char(t, we); }
                    let r = anchored[k].get_or_init(|| fancy_regex::Regex::new(&format!("{}\\A[\\s\\S]{{{}}}(?:{})", flags, k, pat)).ok());
                    let r = match r { Some(r) => r, None => return Err(()) };
                    match r.find(&t[ws..we]) {
                        Ok(Some(m)) => return Ok(Some((s0, ws + m.end()))),
                        Ok(None) => pos = next_char(t, s0),
                        Err(_) => return Err(()),
                    }
                }
                Ok(None)
            }
        }
    }
}

/// byte offsets -> char offsets, for offsets given in increasing order
struct Chars<'a> { t: &'a str, ascii: bool, b: usize, c: usize }
impl<'a> Chars<'a> {
    fn new(t: &'a str) -> Self { Chars { t, ascii: t.is_ascii(), b: 0, c: 0 } }
    fn at(&mut self, b: usize) -> usize {
        if self.ascii { return b; }
        if b < self.b { self.b = 0; self.c = 0; }
        self.c += self.t[self.b..b].chars().count();
        self.b = b;
        self.c
    }
    fn byte_of(&self, c: usize) -> usize {
        if self.ascii { return c.min(self.t.len()); }
        self.t.char_indices().nth(c).map(|(b, _)| b).unwrap_or(self.t.len())
    }
}

#[pymethods]
impl Rx {
    #[new]
    fn new(pattern: &str, ignorecase: bool, multiline: bool, dotall: bool) -> PyResult<Self> {
        let no = |why: &str| PyValueError::new_err(why.to_string());
        // Python's global flags at the start of the pattern: (?m), (?is) ...
        let (mut ignorecase, mut multiline, mut dotall) = (ignorecase, multiline, dotall);
        let mut pattern = pattern;
        while pattern.starts_with("(?") {
            let end = match pattern.find(')') { Some(e) => e, None => break };
            let fl = &pattern[2..end];
            if fl.is_empty() || !fl.chars().all(|ch| "ims".contains(ch)) { break; }
            ignorecase |= fl.contains('i');
            multiline |= fl.contains('m');
            dotall |= fl.contains('s');
            pattern = &pattern[end + 1..];
        }
        let p = translate(pattern, multiline).ok_or_else(|| no("syntax"))?;
        let flags = format!("{}{}{}", if ignorecase { "(?i)" } else { "" }, if multiline { "(?m)" } else { "" }, if dotall { "(?s)" } else { "" });
        // an empty match makes Python's iteration rules matter: declined
        let reach_src = rewrite_looks(&p, true);
        let hir = regex_syntax::ParserBuilder::new().case_insensitive(ignorecase).multi_line(multiline).dot_matches_new_line(dotall)
            .build().parse(&reach_src).map_err(|_| no("parse"))?;
        if hir.properties().minimum_len().unwrap_or(0) == 0 { return Err(no("empty match")); }
        if let Ok(r) = regex::Regex::new(&format!("{}{}", flags, p)) {
            return Ok(Rx { eng: Eng::Re(r) });
        }
        if let Some((neg, one, rest)) = leading_lookbehind(&p, &flags) {
            if let Ok(body) = regex::Regex::new(&format!("{}{}", flags, rest)) {
                return Ok(Rx { eng: Eng::Lb(neg, one, body) });
            }
        }
        let reach = hir.properties().maximum_len().ok_or_else(|| no("unbounded"))?;
        if reach > 1 << 16 { return Err(no("unbounded")); }
        let back = back_width(&p);
        if back > MAX_BACK { return Err(no("lookbehind")); }
        let stripped = rewrite_looks(&p, false);
        let pre = {
            // a prefix of the pattern matches wherever it does: cut before the first long gap (faster scan)
            let cut = stripped.find("[^\\n]{0,").map(|k| stripped[..k].to_string());
            cut.and_then(|s| regex::Regex::new(&format!("{}{}", flags, s)).ok().filter(|_| !s.is_empty()))
                .or_else(|| regex::Regex::new(&format!("{}{}", flags, stripped)).ok())
                .ok_or_else(|| no("prefilter"))?
        };
        fancy_regex::Regex::new(&format!("{}{}", flags, p)).map_err(|_| no("fancy"))?;
        let anchored = (0..=back).map(|_| OnceLock::new()).collect();
        Ok(Rx { eng: Eng::Win { pre, pat: p, flags, back, reach, anchored } })
    }

    /// The first match at or after char `pos`: (start, end) in chars, None. RuntimeError: use Python's re.
    fn search(&self, text: &str, pos: usize) -> PyResult<Option<(usize, usize)>> {
        let mut ch = Chars::new(text);
        let b = ch.byte_of(pos);
        match self.find_at(text, b) {
            Ok(Some((s, e))) => Ok(Some((ch.at(s), ch.at(e)))),
            Ok(None) => Ok(None),
            Err(_) => Err(PyRuntimeError::new_err("engine limit")),
        }
    }

    /// Whether the pattern matches anywhere.
    fn found(&self, text: &str) -> PyResult<bool> {
        match self.find_at(text, 0) {
            Ok(m) => Ok(m.is_some()),
            Err(_) => Err(PyRuntimeError::new_err("engine limit")),
        }
    }

    /// Every match from char `pos`, as Python's finditer gives them (no match is empty here).
    fn spans(&self, text: &str, pos: usize) -> PyResult<Vec<(usize, usize)>> {
        let mut ch = Chars::new(text);
        let mut b = ch.byte_of(pos);
        let mut out = vec![];
        while b <= text.len() {
            match self.find_at(text, b) {
                Ok(Some((s, e))) => { out.push((ch.at(s), ch.at(e))); b = e; }
                Ok(None) => break,
                Err(_) => return Err(PyRuntimeError::new_err("engine limit")),
            }
        }
        Ok(out)
    }

    fn engine(&self) -> &'static str {
        match self.eng { Eng::Re(_) => "regex", Eng::Lb(..) => "lookbehind", Eng::Win { .. } => "window" }
    }
}

/// Which of many literals occur in a text: one pass (the rule engine's "quick" check, every signal's literals at once).
#[pyclass(frozen, module = "aegis_native")]
struct Literals {
    ac: aho_corasick::AhoCorasick,
    n: usize,
}

#[pymethods]
impl Literals {
    #[new]
    fn new(lits: Vec<String>) -> PyResult<Self> {
        if lits.iter().any(|l| l.is_empty() || l.contains('\n')) {
            return Err(PyValueError::new_err("empty literal"));
        }
        let ac = aho_corasick::AhoCorasick::new(&lits).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Literals { ac, n: lits.len() })
    }

    /// the indexes of the literals found in `text`, or None for a text that is not UTF-8 (lone surrogates)
    fn present<'py>(&self, py: Python<'py>, text: &Bound<'py, pyo3::types::PyString>) -> PyResult<Option<Bound<'py, pyo3::types::PyFrozenSet>>> {
        let s = match text.to_str() {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        let found = py.allow_threads(|| {
            let mut seen = vec![false; self.n];
            let mut out = Vec::new();
            for m in self.ac.find_overlapping_iter(s) {
                let i = m.pattern().as_usize();
                if !seen[i] {
                    seen[i] = true;
                    out.push(i);
                    if out.len() == self.n {
                        break;
                    }
                }
            }
            out
        });
        Ok(Some(pyo3::types::PyFrozenSet::new(py, found)?))
    }

    /// the numbers (from 1, lines split at a line feed) of the lines in which a literal occurs, ascending; None for a
    /// text that is not UTF-8. A literal holding a line feed is refused (new): its match could span lines.
    fn lines<'py>(&self, py: Python<'py>, text: &Bound<'py, pyo3::types::PyString>) -> PyResult<Option<Vec<usize>>> {
        let s = match text.to_str() {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        Ok(Some(py.allow_threads(|| {
            let b = s.as_bytes();
            let mut out: Vec<usize> = Vec::new();
            let (mut ln, mut at) = (1usize, 0usize);        // line ln starts at or before byte `at`
            for m in self.ac.find_iter(s) {
                let st = m.start();
                if st < at {
                    continue;                                // on a line already counted
                }
                ln += memchr_count(&b[at..st]);
                out.push(ln);
                match b[st..].iter().position(|&c| c == b'\n') {
                    Some(k) => {
                        at = st + k + 1;
                        ln += 1;
                    }
                    None => break,
                }
            }
            out
        })))
    }
}

fn memchr_count(b: &[u8]) -> usize {
    b.iter().filter(|&&c| c == b'\n').count()
}

mod jslex;
mod jstr;
mod jsast;
mod jsval;
mod jsan;
mod jsbuiltin;
mod jsexact;
mod jsarena;
mod jsentry;
mod pyrun;
mod pyslots;
mod jsparse;
mod tables;
mod pyast;
mod pylex;
mod pyparse;
mod pynames;
mod pydump;
mod pyobj;
mod pytree;
mod pycaps;
mod rules;
mod mlfeat;
mod vdiff;
mod mljs;

#[pymodule]
fn aegis_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Rx>()?;
    m.add_class::<Literals>()?;
    m.add_class::<rules::RuleSet>()?;
    m.add_class::<rules::LinePatterns>()?;
    m.add_function(wrap_pyfunction!(jslex::js_lex, m)?)?;
    m.add_function(wrap_pyfunction!(jsparse::js_parse, m)?)?;
    m.add_class::<jsentry::JsTree>()?;
    m.add_function(wrap_pyfunction!(jsentry::js_init, m)?)?;
    m.add_function(wrap_pyfunction!(jsentry::js_tree, m)?)?;
    m.add_function(wrap_pyfunction!(jsentry::js_run, m)?)?;
    m.add_class::<pyrun::PyEngine>()?;
    m.add_class::<pyrun::PyMeth>()?;
    m.add_class::<pyrun::PyBoundMeth>()?;
    m.add_function(wrap_pyfunction!(jsan::js_hidden, m)?)?;
    m.add_function(wrap_pyfunction!(pydump::py_parse_dump, m)?)?;
    m.add_function(wrap_pyfunction!(pydump::py_parse_ok, m)?)?;
    m.add_function(wrap_pyfunction!(pyobj::py_parse, m)?)?;
    m.add_function(wrap_pyfunction!(pytree::py_tree, m)?)?;
    m.add_function(wrap_pyfunction!(pycaps::py_caps, m)?)?;
    m.add_function(wrap_pyfunction!(mlfeat::ml_file_features, m)?)?;
    m.add_function(wrap_pyfunction!(mljs::ml_js_counts, m)?)?;
    m.add_function(wrap_pyfunction!(mljs::ml_js_size, m)?)?;
    m.add_function(wrap_pyfunction!(vdiff::vd_import_time, m)?)?;
    m.add("UNIDATA", tables::UNIDATA)?;
    Ok(())
}
