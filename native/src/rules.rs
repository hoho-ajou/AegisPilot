//! The text rules of a package scan (guard/rule_engine.py run_static): one call per file reads it and runs the
//! rules.json rules that look at its text - keyword_count, chain, entropy_blocks, first_line - with the steps
//! before them (code_view for JavaScript and shell, resolve_aliases for Python, string_spans for chains and
//! docstrings). It gives back what the Python detectors would record, in their order (keyword counts, setup.py
//! keyword lines, evidence with its line and snippet, the largest entropy); Python records it (_FileRun.native in rule_engine.py).
//!
//! Same results as the Python detectors, which stay as the reference (tests/test_native.py compares them). Rule
//! patterns run on the compiled engine (Rx, lib.rs) as they do from Python. A rule this module does not take is
//! handed back for Python to run: a pattern the engine declined, a quick literal or lowercase signal it cannot
//! fold exactly, an engine limit reached while running.
use crate::tables::{PYSPACE, PYWORD};
use crate::Rx;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};
use std::path::PathBuf;
use std::sync::OnceLock;

type Fail = ();
type R<T> = Result<T, Fail>;

// ------------------------------------------------------------------------------------------ Python's text semantics

fn in_ranges(r: &[(u32, u32)], c: u32) -> bool {
    let (mut lo, mut hi) = (0usize, r.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if r[mid].1 < c { lo = mid + 1; } else if r[mid].0 > c { hi = mid; } else { return true; }
    }
    false
}

/// re's \w (str patterns)
#[inline]
fn py_word(c: char) -> bool {
    if c.is_ascii() { c.is_ascii_alphanumeric() || c == '_' } else { in_ranges(PYWORD, c as u32) }
}

/// re's \s, str.isspace, what str.strip removes
#[inline]
fn py_space(c: char) -> bool {
    if c.is_ascii() { matches!(c as u8, 9..=13 | 28..=32) } else { in_ranges(PYSPACE, c as u32) }
}

/// str.splitlines(): (start, end) byte ranges of the lines, without their ends
fn splitlines(t: &str) -> Vec<(usize, usize)> {
    let b = t.as_bytes();
    // the line ends other than "\n": \v \f \r \x1c-\x1e, U+0085 U+2028 U+2029
    let rare = memchr::memchr3(0x0b, 0x0c, 0x0d, b).is_some() || memchr::memchr3(0x1c, 0x1d, 0x1e, b).is_some()
        || (!t.is_ascii() && ["\u{85}", "\u{2028}", "\u{2029}"].iter().any(|u| memchr::memmem::find(b, u.as_bytes()).is_some()));
    if !rare {
        let mut out = Vec::with_capacity(b.len() / 32 + 1);
        let mut s = 0usize;
        for i in memchr::memchr_iter(b'\n', b) {
            out.push((s, i));
            s = i + 1;
        }
        if s < b.len() { out.push((s, b.len())); }
        return out;
    }
    let mut out = Vec::new();
    let (mut s, mut i) = (0usize, 0usize);
    while i < b.len() {
        let w = match b[i] {
            b'\n' | 0x0b | 0x0c | 0x1c | 0x1d | 0x1e => 1,
            b'\r' => if i + 1 < b.len() && b[i + 1] == b'\n' { 2 } else { 1 },
            0xc2 if i + 1 < b.len() && b[i + 1] == 0x85 => 2,
            0xe2 if i + 2 < b.len() && b[i + 1] == 0x80 && (b[i + 2] == 0xa8 || b[i + 2] == 0xa9) => 3,
            _ => 0,
        };
        if w > 0 {
            out.push((s, i));
            i += w;
            s = i;
        } else {
            i += 1;
        }
    }
    if s < b.len() {
        out.push((s, b.len()));
    }
    out
}

/// str.strip()[:n]
fn snippet(line: &str, n: usize) -> String {
    let t = line.trim_matches(py_space);
    match t.char_indices().nth(n) {
        Some((b, _)) => t[..b].to_string(),
        None => t.to_string(),
    }
}

/// Path.read_text(errors="ignore") with a UTF-8 locale: bytes that are not UTF-8 dropped, then universal newlines
fn read_text(path: &PathBuf) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let mut s = String::with_capacity(data.len());
    let mut rest: &[u8] = &data;
    loop {
        match std::str::from_utf8(rest) {
            Ok(v) => { s.push_str(v); break; }
            Err(e) => {
                let ok = e.valid_up_to();
                s.push_str(unsafe { std::str::from_utf8_unchecked(&rest[..ok]) });
                match e.error_len() {
                    Some(n) => rest = &rest[ok + n..],
                    None => break,
                }
            }
        }
    }
    if s.contains('\r') {
        s = s.replace("\r\n", "\n").replace('\r', "\n");
    }
    Some(s)
}

fn char_count(t: &str) -> usize {
    if t.is_ascii() { t.len() } else { t.chars().count() }
}

/// byte offset of the char `n` chars before byte `b` (or 0)
fn chars_back(t: &str, b: usize, n: usize) -> usize {
    let mut pos = b;
    for (k, (j, _)) in t[..b].char_indices().rev().enumerate() {
        if k == n { break; }
        pos = j;
    }
    pos
}

fn prev_char(t: &str, b: usize) -> Option<char> { t[..b].chars().next_back() }

// ------------------------------------------------------------------------------------------ patterns

struct Pat {
    rx: Py<Rx>,
    /// the pattern with re.MULTILINE, for a pattern whose match in a line is also one in the lines joined by "\n"
    ml: Option<Rx>,
}

struct Signal {
    pats: Vec<Pat>,
    /// every pattern runs on the compiled engine
    ok: bool,
    /// indexes of the quick literals (lowercase): the signal can match only a text that, lowercased, holds one;
    /// None: no such check
    quick: Option<Vec<usize>>,
    lowercase: bool,
    literals: Vec<String>,
}

fn find(rx: &Rx, t: &str, pos: usize) -> R<Option<(usize, usize)>> { rx.find_at(t, pos) }

fn spans(rx: &Rx, t: &str) -> R<Vec<(usize, usize)>> {
    let mut out = Vec::new();
    let mut b = 0usize;
    while b <= t.len() {
        match rx.find_at(t, b)? {
            Some((s, e)) => { out.push((s, e)); b = e; }
            None => break,
        }
    }
    Ok(out)
}

fn count(rx: &Rx, t: &str) -> R<usize> {
    let mut n = 0usize;
    let mut b = 0usize;
    while b <= t.len() {
        match rx.find_at(t, b)? {
            Some((_, e)) => { n += 1; b = e; }
            None => break,
        }
    }
    Ok(n)
}

/// Lines joined by "\n": the line i is j[st[i]..en[i]], as Python's per-line loops see it.
struct Lines {
    j: String,
    st: Vec<usize>,
    en: Vec<usize>,
}

impl Lines {
    fn new<'a>(lines: impl Iterator<Item = &'a str>) -> Lines {
        let mut j = String::new();
        let (mut st, mut en) = (Vec::new(), Vec::new());
        for (i, l) in lines.enumerate() {
            if i > 0 { j.push('\n'); }
            st.push(j.len());
            j.push_str(l);
            en.push(j.len());
        }
        Lines { j, st, en }
    }
    fn n(&self) -> usize { self.st.len() }
    fn line(&self, i: usize) -> &str { &self.j[self.st[i]..self.en[i]] }
    fn line_of(&self, pos: usize) -> usize { self.st.partition_point(|&s| s <= pos).saturating_sub(1) }

    /// The first line from `from` in which one of `pats` matches (Python: any(p.search(line) for p in pats)).
    /// Patterns with a multiline form skip, with one search over the joined lines, to the next line that can match.
    fn first_any(&self, pats: &[&Pat], from: usize) -> R<Option<usize>> {
        let n = self.n();
        if pats.iter().all(|p| p.ml.is_some()) {
            // per pattern: the start of its next multiline match (None: not looked for yet; Some(None): no more)
            let mut next: Vec<Option<Option<usize>>> = vec![None; pats.len()];
            let mut i = from;
            while i < n {
                let mut best: Option<usize> = None;
                for (k, p) in pats.iter().enumerate() {
                    let at = match next[k] {
                        Some(Some(s)) if s >= self.st[i] => Some(s),
                        Some(None) => None,
                        _ => {
                            let got = find(p.ml.as_ref().unwrap(), &self.j, self.st[i])?.map(|m| m.0);
                            next[k] = Some(got);
                            got
                        }
                    };
                    if let Some(s) = at {
                        let l = self.line_of(s);
                        best = Some(best.map_or(l, |b: usize| b.min(l)));
                    }
                }
                let l = match best { Some(l) => l.max(i), None => return Ok(None) };
                for p in pats {
                    if find(p.rx.get(), self.line(l), 0)?.is_some() { return Ok(Some(l)); }
                }
                i = l + 1;
            }
            return Ok(None);
        }
        for i in from..n {
            for p in pats {
                if find(p.rx.get(), self.line(i), 0)?.is_some() { return Ok(Some(i)); }
            }
        }
        Ok(None)
    }
}

// ------------------------------------------------------------------------------------------ rules

enum Det {
    Keyword { sig: usize },
    Chain { first: usize, then: usize, within: usize, max_line_chars: Option<usize>, a_in: bool, b_in: bool },
    Entropy { sig: usize, min: f64, skip_url: bool },
    FirstLine { sig: usize, original: bool, skip_doc: bool, near: Option<(usize, usize)> },
    Other,
}

struct Rule {
    det: Det,
    ok: bool,
}

struct View {
    prefixes: Vec<String>,
    commands: Vec<Vec<char>>,
}

/// What one file gave, in the order Python records it.
enum Act {
    /// keyword `kw` of rule r found n times in the file
    Kw(usize, String, usize),
    /// in an install-time setup.py: the line (from 1) holding keyword kw k times
    SetupLine(usize, String, usize),
    /// evidence of rule r at line idx (from 0): snippet, then what else it carries
    Ev(usize, usize, String, Extra),
    /// an entropy measured by rule r (Python keeps the largest)
    Ent(usize, f64),
    /// rule r: run by Python
    Py(usize),
}

enum Extra {
    None,
    Pattern(String),
    Pair(usize, String),
    Entropy(f64),
}

#[pyclass(frozen, module = "aegis_native")]
pub struct RuleSet {
    signals: Vec<Signal>,
    rules: Vec<Rule>,
    families: Vec<usize>,
    /// every signal's quick literals: found in one pass per text (ASCII case ignored)
    quick_ac: Option<aho_corasick::AhoCorasick>,
    quick_n: usize,
    max_literal_scan: usize,
    snippet_max: usize,
    views: Vec<(String, View)>,
    alias_modules: Vec<String>,
    alias_call_targets: Vec<String>,
    alias_all_functions_of: Vec<String>,
    alias_builtins: Vec<String>,
    /// base64.b64decode(validate=True): 0 a pattern check, then the lenient decoder (Python 3.10); 1 the strict
    /// decoder (3.11, 3.12); 2 strict, a pad where a group of four starts too (3.13+). sum() of floats is compensated
    /// (3.12+)
    b64_strict: u8,
    neumaier: bool,
}

fn get<'py, T: FromPyObject<'py>>(d: &Bound<'py, PyDict>, k: &str) -> PyResult<Option<T>> {
    match d.get_item(k)? {
        Some(v) if !v.is_none() => Ok(Some(v.extract()?)),
        _ => Ok(None),
    }
}

/// A file's text in the forms the rules read.
struct File<'a> {
    rs: &'a RuleSet,
    raw: String,
    /// code_view applied: the real lines (snippets show them) and the view text
    view: Option<(Vec<(usize, usize)>, String)>,
    /// the lines of text() (splitlines)
    orig: Vec<(usize, usize)>,
    /// resolve_aliases(text()) when it changed something (Python)
    norm: Option<String>,
    norm_lines: OnceLock<Vec<(usize, usize)>>,
    orig_j: OnceLock<Lines>,
    norm_j: OnceLock<Lines>,
    orig_low_j: OnceLock<Lines>,
    norm_low_j: OnceLock<Lines>,
    quick_text: OnceLock<Vec<bool>>,
    quick_norm: OnceLock<Vec<bool>>,
}

impl<'a> File<'a> {
    fn text(&self) -> &str { match &self.view { Some((_, v)) => v, None => &self.raw } }
    fn norm(&self) -> &str { match &self.norm { Some(n) => n, None => self.text() } }
    fn norm_lines(&self) -> &Vec<(usize, usize)> {
        if self.norm.is_none() { return &self.orig; }
        self.norm_lines.get_or_init(|| splitlines(self.norm()))
    }
    fn lines_j(&self, norm: bool, low: bool) -> &Lines {
        let cell = match (norm, low) { (false, false) => &self.orig_j, (true, false) => &self.norm_j, (false, true) => &self.orig_low_j, (true, true) => &self.norm_low_j };
        cell.get_or_init(|| {
            let (t, ls) = if norm { (self.norm(), self.norm_lines()) } else { (self.text(), &self.orig) };
            if low {
                let lowered: Vec<String> = ls.iter().map(|&(s, e)| t[s..e].to_ascii_lowercase()).collect();
                Lines::new(lowered.iter().map(|s| s.as_str()))
            } else {
                Lines::new(ls.iter().map(|&(s, e)| &t[s..e]))
            }
        })
    }
    /// the evidence snippet of line idx: the real line for a file read through code_view
    fn snip(&self, idx: usize) -> String {
        let (t, ls): (&str, &Vec<(usize, usize)>) = match &self.view { Some((real, _)) => (&self.raw, real), None => (&self.raw, &self.orig) };
        match ls.get(idx) { Some(&(s, e)) => snippet(&t[s..e], self.rs.snippet_max), None => String::new() }
    }
    fn orig_snip(&self, idx: usize) -> String { self.snip(idx) }

    /// Ruleset.may_match(name, text) for the text (norm false) or the normalized text
    fn may_match(&self, sig: usize, norm: bool) -> bool {
        let ids = match &self.rs.signals[sig].quick { None => return true, Some(ids) => ids };
        let cell = if norm && self.norm.is_some() { &self.quick_norm } else { &self.quick_text };
        let t = if norm { self.norm() } else { self.text() };
        let found = cell.get_or_init(|| self.rs.quick_found(t));
        ids.iter().any(|&i| found[i])
    }
}

impl RuleSet {
    /// which quick literals text.lower() holds. ASCII case ignored on the text itself: the same, as no character but
    /// K (Kelvin) and İ lowercases to ASCII letters - for a text with those, it is lowercased first.
    fn quick_found(&self, t: &str) -> Vec<bool> {
        let mut found = vec![false; self.quick_n];
        let Some(ac) = &self.quick_ac else { return found };
        let low;
        let t = if !t.is_ascii() && t.contains(['\u{212a}', '\u{130}']) { low = t.to_lowercase(); low.as_str() } else { t };
        let mut left = self.quick_n;
        for m in ac.find_overlapping_iter(t) {
            let i = m.pattern().as_usize();
            if !found[i] {
                found[i] = true;
                left -= 1;
                if left == 0 { break; }
            }
        }
        found
    }

    fn sig_pats(&self, sig: usize) -> Vec<&Pat> { self.signals[sig].pats.iter().collect() }

    // ---------------------------------------------------------------- code_view (rule_engine.code_view)

    fn view_of(&self, lang: &str) -> Option<&View> { self.views.iter().find(|(l, _)| l == lang).map(|(_, v)| v) }

    fn code_view(&self, v: &View, raw: &str, lines: &[(usize, usize)]) -> String {
        let mut out = String::with_capacity(raw.len());
        for (i, &(s, e)) in lines.iter().enumerate() {
            if i > 0 { out.push('\n'); }
            let line = &raw[s..e];
            if !v.prefixes.is_empty() {
                let ls = line.trim_start_matches(py_space);
                if v.prefixes.iter().any(|p| ls.starts_with(p.as_str())) { continue; }
            }
            if !v.commands.is_empty() {
                out.push_str(&message_blank(&v.commands, line));
            } else {
                out.push_str(line);
            }
        }
        out
    }

    // ---------------------------------------------------------------- resolve_aliases

    fn resolve_aliases(&self, text: &str) -> Option<String> {
        let mut calls: Vec<(String, String)> = Vec::new();
        let mut mods: Vec<(String, String)> = Vec::new();
        fn set(v: &mut Vec<(String, String)>, k: String, val: String) {
            match v.iter_mut().find(|(a, _)| *a == k) { Some(x) => x.1 = val, None => v.push((k, val)) }
        }
        let has = |v: &Vec<String>, s: &str| v.iter().any(|x| x == s);
        // only the lines Python's loop does anything with: holding "import", or "eval" / "exec" (and "=")
        let b = text.as_bytes();
        let mut starts: Vec<usize> = Vec::new();
        for w in [&b"import"[..], b"eval", b"exec"] {
            for k in memchr::memmem::find_iter(b, w) {
                starts.push(memchr::memrchr(b'\n', &b[..k]).map_or(0, |j| j + 1));
            }
        }
        if starts.is_empty() { return None; }
        starts.sort_unstable();
        starts.dedup();
        for &st in &starts {
            let line = &text[st..memchr::memchr(b'\n', &b[st..]).map_or(b.len(), |j| st + j)];
            if line.contains("import") && (line.contains("from") || line.contains("as")) {
                let c: Vec<char> = line.chars().collect();
                for (m, names) in from_imports(&c) {
                    for part in names.split(',') {
                        let Some((orig, alias)) = import_part(part) else { continue };
                        let alias = alias.unwrap_or_else(|| orig.clone());
                        let full = format!("{}.{}", m, orig);
                        if has(&self.alias_modules, &full) {
                            set(&mut mods, alias, full);
                        } else if has(&self.alias_call_targets, &full) || has(&self.alias_all_functions_of, &m) {
                            set(&mut calls, alias, full);
                        } else if has(&self.alias_builtins, &orig) && m != "builtins" {
                            set(&mut calls, alias, full);
                        }
                    }
                }
                for (m, alias) in imports_as(&c) {
                    if has(&self.alias_modules, &m) { set(&mut mods, alias, m); }
                }
            }
            if line.contains('=') && (line.contains("eval") || line.contains("exec")) {
                let c: Vec<char> = line.chars().collect();
                for (alias, b) in builtin_assigns(&c) { set(&mut calls, alias, b); }
            }
        }
        mods.retain(|(a, f)| a != f);
        calls.retain(|(a, f)| a != f);
        if calls.is_empty() && mods.is_empty() { return None; }
        let mut out = String::with_capacity(text.len() + 64);
        for (i, line) in text.split('\n').enumerate() {
            if i > 0 { out.push('\n'); }
            if def_or_import(line) { out.push_str(line); continue; }
            let mut l = line.to_string();
            for (a, full) in &calls {
                if l.contains(a.as_str()) { l = alias_sub(&l, a, full, true); }
            }
            for (a, full) in &mods {
                if l.contains(a.as_str()) { l = alias_sub(&l, a, full, false); }
            }
            out.push_str(&l);
        }
        Some(out)
    }

    // ---------------------------------------------------------------- string_spans

    /// rule_engine.string_spans: byte ranges of the string literals that hold data
    fn string_spans(&self, text: &str, every_literal: bool) -> R<Vec<(usize, usize)>> {
        if char_count(text) > self.max_literal_scan { return Ok(Vec::new()); }
        let b = text.as_bytes();
        let n = b.len();
        let mut spans = Vec::new();
        let mut pos = 0usize;
        let mut line_end_of: std::collections::HashMap<usize, Option<usize>> = std::collections::HashMap::new();
        let find_nl = |from: usize| -> Option<usize> { if from >= n { None } else { b[from..].iter().position(|&c| c == b'\n').map(|k| from + k) } };
        while pos < n {
            let i = match b[pos..].iter().position(|&c| c == b'"' || c == b'\'' || c == b'#') { Some(k) => pos + k, None => break };
            if b[i] == b'#' {
                pos = match find_nl(i) { Some(nl) => nl + 1, None => n };
                continue;
            }
            let q = b[i];
            let triple = i + 2 < n && b[i + 1] == q && b[i + 2] == q;
            let start = prefix_start(text, i);
            let end;
            if triple {
                match close_index(b, &[q, q, q], i + 3, n) { Some(e) => end = e, None => break }
            } else {
                let mut nl = find_nl(i);
                let mut walked = Vec::new();
                while let Some(x) = nl {
                    if !(x > 0 && x < n && odd_backslashes_before(b, x)) { break; }
                    if let Some(&to) = line_end_of.get(&x) { nl = to; break; }
                    walked.push(x);
                    nl = find_nl(x + 1);
                }
                for w in walked { line_end_of.insert(w, nl); }
                let line_end = nl.unwrap_or(n);
                match close_index(b, &[q], i + 1, line_end) {
                    Some(e) => end = e,
                    None => { pos = line_end + 1; continue; }
                }
            }
            pos = end;
            if !every_literal {
                if exec_arg_before(text, start) { continue; }
                let body = &text[start..end];
                let mut kinds = 0;
                for &f in &self.families {
                    let mut hit = false;
                    for p in &self.signals[f].pats {
                        if find(p.rx.get(), body, 0)?.is_some() { hit = true; break; }
                    }
                    if hit { kinds += 1; }
                }
                if kinds >= 2 { continue; }
            }
            spans.push((start, end));
        }
        Ok(spans)
    }

    // ---------------------------------------------------------------- detectors

    fn keyword(&self, f: &File, ri: usize, sig: usize, is_setup: bool, out: &mut Vec<Act>) -> R<()> {
        let s = &self.signals[sig];
        let norm = f.norm();
        for (kw, p) in s.literals.iter().zip(s.pats.iter()) {
            if !norm.contains(kw.as_str()) { continue; }
            let n = count(p.rx.get(), norm)?;
            if n == 0 { continue; }
            out.push(Act::Kw(ri, kw.clone(), n));
            let lines = f.lines_j(true, false);
            if is_setup {
                let mut from = 0;
                while let Some(l) = lines.first_any(&[p], from)? {
                    let k = count(p.rx.get(), lines.line(l))?;
                    if k > 0 { out.push(Act::SetupLine(l + 1, kw.clone(), k)); }
                    from = l + 1;
                }
            }
            if let Some(l) = lines.first_any(&[p], 0)? {
                out.push(Act::Ev(ri, l, f.orig_snip(l), Extra::Pattern(kw.clone())));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn chain(&self, f: &File, ri: usize, first: usize, then: usize, within: usize, max_line_chars: Option<usize>,
             a_in: bool, b_in: bool, out: &mut Vec<Act>) -> R<()> {
        if !(f.may_match(first, true) && f.may_match(then, true)) { return Ok(()); }
        let cut;
        let text: &str = match max_line_chars {
            Some(m) => {
                let t = f.norm();
                let mut s = String::with_capacity(t.len());
                for (i, &(a, b)) in f.norm_lines().iter().enumerate() {
                    if i > 0 { s.push('\n'); }
                    let l = &t[a..b];
                    if char_count(l) <= m { s.push_str(l); }
                }
                cut = s;
                &cut
            }
            None => f.norm(),
        };
        if let Some((al, bl)) = self.find_chain(text, first, then, within, a_in, b_in)? {
            out.push(Act::Ev(ri, al, f.orig_snip(al), Extra::Pair(bl + 1, f.orig_snip(bl))));
        }
        Ok(())
    }

    /// rule_engine.find_chain with the text: (a line, b line) by "\n" lines, or None
    fn find_chain(&self, text: &str, first: usize, then: usize, within: usize, a_in: bool, b_in: bool) -> R<Option<(usize, usize)>> {
        let nls: Vec<usize> = text.bytes().enumerate().filter(|&(_, c)| c == b'\n').map(|(i, _)| i).collect();
        let line_of = |pos: usize| nls.partition_point(|&x| x < pos);
        let hits = |sig: usize| -> R<Vec<(usize, usize)>> {
            let mut out = Vec::new();
            for p in &self.signals[sig].pats {
                for (s, _) in spans(p.rx.get(), text)? { out.push((line_of(s), s)); }
            }
            out.sort_unstable();
            Ok(out)
        };
        let a_hits = hits(first)?;
        if a_hits.is_empty() { return Ok(None); }
        let b_hits = hits(then)?;
        if b_hits.is_empty() { return Ok(None); }
        let mut sp: Option<Vec<(usize, usize)>> = None;
        for &(al, apos) in &a_hits {
            let lo = b_hits.partition_point(|&(bl, _)| bl + within < al);
            for &(bl, bpos) in &b_hits[lo..] {
                if bl > al + within { break; }
                if sp.is_none() { sp = Some(self.string_spans(text, b_in)?); }
                let spans = sp.as_ref().unwrap();
                let span_of = |pos: usize| -> Option<usize> {
                    let k = spans.partition_point(|&(s0, _)| s0 <= pos);
                    if k > 0 && pos < spans[k - 1].1 { Some(k - 1) } else { None }
                };
                let one_line = |k: usize| !text[spans[k].0..spans[k].1].contains('\n');
                let (sa, sb) = (span_of(apos), span_of(bpos));
                if b_in {
                    if sa.is_none() && sb.map_or(false, one_line) { return Ok(Some((al, bl))); }
                    continue;
                }
                if a_in {
                    if sb.is_none() && sa.map_or(true, one_line) { return Ok(Some((al, bl))); }
                    continue;
                }
                if (sa.is_none() && sb.is_none()) || (sa.is_some() && sa == sb) { return Ok(Some((al, bl))); }
            }
        }
        Ok(None)
    }

    fn entropy(&self, f: &File, ri: usize, sig: usize, min: f64, skip_url: bool, out: &mut Vec<Act>) -> R<()> {
        let pats = self.sig_pats(sig);
        let text = f.text();
        let mut any = false;
        for p in &pats {
            if find(p.rx.get(), text, 0)?.is_some() { any = true; break; }
        }
        if !any { return Ok(()); }
        let lines = f.lines_j(false, false);
        let mut best: Option<f64> = None;
        let mut from = 0;
        while let Some(l) = lines.first_any(&pats, from)? {
            let line = lines.line(l);
            for p in &pats {
                for (s, e) in spans(p.rx.get(), line)? {
                    if skip_url {
                        let a = line[..s].rfind(' ').map_or(0, |k| k + 1);
                        let b = line[e..].find(' ').map_or(line.len(), |k| e + k);
                        if line[a..b].contains("://") { continue; }
                    }
                    let v = self.entropy_of_block(&line[s..e]);
                    if v > min { out.push(Act::Ev(ri, l, f.orig_snip(l), Extra::Entropy(v))); }
                    best = Some(best.map_or(v, |b: f64| b.max(v)));
                }
            }
            from = l + 1;
        }
        if let Some(b) = best { out.push(Act::Ent(ri, b)); }
        Ok(())
    }

    fn entropy_of_block(&self, block: &str) -> f64 {
        if block.is_ascii() {
            if let Some(data) = b64decode_validate(block.as_bytes(), self.b64_strict) {
                return shannon(&data, self.neumaier);
            }
        }
        shannon(block.as_bytes(), self.neumaier)
    }

    #[allow(clippy::too_many_arguments)]
    fn first_line(&self, f: &File, ri: usize, sig: usize, original: bool, skip_doc: bool, near: Option<(usize, usize)>,
                  out: &mut Vec<Act>) -> R<bool> {
        let s = &self.signals[sig];
        if skip_doc {
            if !f.may_match(sig, false) { return Ok(true); }
            let text = f.text();
            let mut hits = Vec::new();
            for p in &s.pats {
                for (a, _) in spans(p.rx.get(), text)? { hits.push(a); }
            }
            if hits.is_empty() { return Ok(true); }
            hits.sort_unstable();
            let skip: Vec<(usize, usize)> = self.string_spans(text, false)?.into_iter().filter(|&(a, b)| {
                let body = text[a..b].trim_start_matches(|c| "rRbBuUfF".contains(c));
                (body.starts_with("\"\"\"") || body.starts_with("'''")) && body.contains('\n')
            }).collect();
            let pos = match hits.iter().find(|&&h| !skip.iter().any(|&(a, b)| a <= h && h < b)) { Some(&p) => p, None => return Ok(true) };
            // the line holding pos, lines as splitlines(True) gives them: the one that starts last at or before it
            let idx = f.orig.partition_point(|&(a, _)| a <= pos).saturating_sub(1);
            out.push(Act::Ev(ri, idx, f.orig_snip(idx), Extra::None));
            return Ok(true);
        }
        if !f.may_match(sig, !original) { return Ok(true); }
        let target = if original { f.text() } else { f.norm() };
        let near_low = near.map_or(false, |(ns, _)| self.signals[ns].lowercase);
        if (s.lowercase || near_low) && !target.is_ascii() { return Ok(false); }   // Python's lower() then
        let pats = self.sig_pats(sig);
        let seen = f.lines_j(!original, false);
        let lines = if s.lowercase { f.lines_j(!original, true) } else { seen };
        let mut from = 0;
        while let Some(l) = lines.first_any(&pats, from)? {
            if let Some((ns, nl)) = near {
                let block = if near_low { f.lines_j(!original, true) } else { seen };
                let (a, b) = (l.saturating_sub(nl), (l + nl + 1).min(block.n()));
                let mut hit = false;
                'outer: for k in a..b {
                    for p in &self.signals[ns].pats {
                        if find(p.rx.get(), block.line(k), 0)?.is_some() { hit = true; break 'outer; }
                    }
                }
                if hit { from = l + 1; continue; }
            }
            out.push(Act::Ev(ri, l, f.orig_snip(l), Extra::None));
            break;
        }
        Ok(true)
    }

    fn run_rule(&self, f: &File, ri: usize, is_setup: bool, out: &mut Vec<Act>) -> R<bool> {
        match self.rules[ri].det {
            Det::Keyword { sig } => self.keyword(f, ri, sig, is_setup, out).map(|_| true),
            Det::Chain { first, then, within, max_line_chars, a_in, b_in } =>
                self.chain(f, ri, first, then, within, max_line_chars, a_in, b_in, out).map(|_| true),
            Det::Entropy { sig, min, skip_url } => self.entropy(f, ri, sig, min, skip_url, out).map(|_| true),
            Det::FirstLine { sig, original, skip_doc, near } => self.first_line(f, ri, sig, original, skip_doc, near, out),
            Det::Other => Ok(false),
        }
    }

    fn scan_text(&self, raw: String, lang: &str, rules: &[usize], is_setup: bool) -> (usize, Vec<Act>) {
        let mut f = File {
            rs: self, raw, view: None, orig: Vec::new(), norm: None, norm_lines: OnceLock::new(), orig_j: OnceLock::new(),
            norm_j: OnceLock::new(), orig_low_j: OnceLock::new(), norm_low_j: OnceLock::new(),
            quick_text: OnceLock::new(), quick_norm: OnceLock::new(),
        };
        let real = splitlines(&f.raw);
        let n_lines = real.len();
        if rules.is_empty() { return (n_lines, Vec::new()); }
        if let Some(v) = self.view_of(lang) {
            let t = self.code_view(v, &f.raw, &real);
            f.orig = splitlines(&t);
            f.view = Some((real, t));
        } else {
            f.orig = real;
        }
        if lang == "python" { f.norm = self.resolve_aliases(f.text()); }
        let mut out = Vec::new();
        for &ri in rules {
            let mark = out.len();
            let ran = self.rules.get(ri).map_or(false, |r| r.ok) && matches!(self.run_rule(&f, ri, is_setup, &mut out), Ok(true));
            if !ran {
                out.truncate(mark);
                out.push(Act::Py(ri));
            }
        }
        (n_lines, out)
    }
}

// ------------------------------------------------------------------------------------------ hand-written re patterns

/// _PREFIX = (?<![\w])[rRbBuUfF]{1,2}$ searched in text[i-2:i]: where a literal opening at quote i starts
fn prefix_start(t: &str, i: usize) -> usize {
    let pre = |c: Option<char>| matches!(c, Some('r' | 'R' | 'b' | 'B' | 'u' | 'U' | 'f' | 'F'));
    let c1 = prev_char(t, i);
    if !pre(c1) { return i; }
    let i1 = i - 1;                                       // the prefix letters are ASCII
    let c2 = prev_char(t, i1);
    if pre(c2) {
        let i2 = i1 - 1;
        if !prev_char(t, i2).map_or(false, py_word) { return i2; }
        return i;                                         // c2 is a word char: no start at i-1 either
    }
    if !c2.map_or(false, py_word) { return i1; }
    i
}

/// rule_engine._close_index: the byte after the first unescaped `quote` in b[start:end]
fn close_index(b: &[u8], quote: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut i = start;
    loop {
        if i + quote.len() > end { return None; }
        let j = i + b[i..end].windows(quote.len()).position(|w| w == quote)?;
        let mut k = j;
        while k > start && b[k - 1] == b'\\' { k -= 1; }
        if (j - k) % 2 == 0 { return Some(j + quote.len()); }
        i = j + 1;
    }
}

fn odd_backslashes_before(b: &[u8], idx: usize) -> bool {
    let mut k = idx;
    while k > 0 && b[k - 1] == b'\\' { k -= 1; }
    (idx - k) % 2 == 1
}

/// _EXEC_ARG = (?<![\w.])(?:exec|eval|compile)\s*\(\s*$ searched in text[start-24:start]
fn exec_arg_before(t: &str, start: usize) -> bool {
    let s = &t[chars_back(t, start, 24)..start];
    let s = s.trim_end_matches(py_space);
    let Some(s) = s.strip_suffix('(') else { return false };
    let s = s.trim_end_matches(py_space);
    for w in ["exec", "eval", "compile"] {
        if let Some(head) = s.strip_suffix(w) {
            return !head.chars().next_back().map_or(false, |c| py_word(c) || c == '.');
        }
    }
    false
}

fn word_run(c: &[char], i: usize, extra: &str) -> usize {
    let mut j = i;
    while j < c.len() && (py_word(c[j]) || extra.contains(c[j])) { j += 1; }
    j
}

fn space_run(c: &[char], i: usize) -> usize {
    let mut j = i;
    while j < c.len() && py_space(c[j]) { j += 1; }
    j
}

fn at(c: &[char], i: usize, w: &str) -> bool {
    let mut k = i;
    for ch in w.chars() {
        if k >= c.len() || c[k] != ch { return false; }
        k += 1;
    }
    true
}

fn s(c: &[char], a: usize, b: usize) -> String { c[a..b].iter().collect() }

/// _FROM_IMPORT.findall: \bfrom\s+([\w.]+)\s+import\s+([\w, ]+)
fn from_imports(c: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < c.len() {
        if at(c, p, "from") && (p == 0 || !py_word(c[p - 1])) {
            let a = p + 4;
            let b = space_run(c, a);
            let me = word_run(c, b, ".");
            if b > a && me > b {
                let d = space_run(c, me);
                if d > me && at(c, d, "import") {
                    let g = d + 6;
                    let h = space_run(c, g);
                    if h > g {
                        let in_set = |ch: char| py_word(ch) || ch == ',' || ch == ' ';
                        // greedy \s+, giving back spaces when the names do not start right after it
                        let mut got = None;
                        let mut l = h;
                        while l > g {
                            if l < c.len() && in_set(c[l]) && (l == h || c[l] == ' ') {
                                let mut e = l;
                                while e < c.len() && in_set(c[e]) { e += 1; }
                                got = Some((l, e));
                                break;
                            }
                            l -= 1;
                        }
                        if let Some((l, e)) = got {
                            out.push((s(c, b, me), s(c, l, e)));
                            p = e;
                            continue;
                        }
                    }
                }
            }
        }
        p += 1;
    }
    out
}

/// \s*(\w+)(?:\s+as\s+(\w+))?\s*$ matched at the start of an imported name
fn import_part(part: &str) -> Option<(String, Option<String>)> {
    let c: Vec<char> = part.chars().collect();
    let a = space_run(&c, 0);
    let b = word_run(&c, a, "");
    if b == a { return None; }
    let rest_blank = |i: usize| space_run(&c, i) == c.len();
    let d = space_run(&c, b);
    if d > b && at(&c, d, "as") {
        let e = space_run(&c, d + 2);
        let g = word_run(&c, e, "");
        if e > d + 2 && g > e && rest_blank(g) { return Some((s(&c, a, b), Some(s(&c, e, g)))); }
    }
    if rest_blank(b) { Some((s(&c, a, b), None)) } else { None }
}

/// _IMPORT_AS.findall: \bimport\s+([\w.]+)\s+as\s+(\w+)
fn imports_as(c: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < c.len() {
        if at(c, p, "import") && (p == 0 || !py_word(c[p - 1])) {
            let a = p + 6;
            let b = space_run(c, a);
            let me = word_run(c, b, ".");
            if b > a && me > b {
                let d = space_run(c, me);
                if d > me && at(c, d, "as") {
                    let e = space_run(c, d + 2);
                    let g = word_run(c, e, "");
                    if e > d + 2 && g > e {
                        out.push((s(c, b, me), s(c, e, g)));
                        p = g;
                        continue;
                    }
                }
            }
        }
        p += 1;
    }
    out
}

/// _BUILTIN_ASSIGN.findall: (?<![\w.])(\w+)\s*=\s*(eval|exec)\b(?!\s*\()
fn builtin_assigns(c: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < c.len() {
        if py_word(c[p]) && (p == 0 || !(py_word(c[p - 1]) || c[p - 1] == '.')) {
            let e = word_run(c, p, "");
            let f = space_run(c, e);
            if f < c.len() && c[f] == '=' {
                let g = space_run(c, f + 1);
                let w = if at(c, g, "eval") { "eval" } else if at(c, g, "exec") { "exec" } else { "" };
                if !w.is_empty() {
                    let h = g + 4;
                    let k = space_run(c, h);
                    if !(h < c.len() && py_word(c[h])) && !(k < c.len() && c[k] == '(') {
                        out.push((s(c, p, e), w.to_string()));
                        p = h;
                        continue;
                    }
                }
            }
        }
        p += 1;
    }
    out
}

/// _DEF_OR_IMPORT_LINE.match: ^\s*(def|class|from|import)\s
fn def_or_import(line: &str) -> bool {
    let t = line.trim_start_matches(py_space);
    for w in ["def", "class", "from", "import"] {
        if let Some(r) = t.strip_prefix(w) {
            if r.chars().next().map_or(false, py_space) { return true; }
        }
    }
    false
}

/// re.sub((?<![\w.])A(?=\s*\() or (?<![\w.])A(?=\.), full, line)
fn alias_sub(line: &str, a: &str, full: &str, call: bool) -> String {
    let c: Vec<char> = line.chars().collect();
    let ac: Vec<char> = a.chars().collect();
    let mut out = String::with_capacity(line.len() + 16);
    let mut p = 0;
    while p < c.len() {
        if c[p..].starts_with(&ac) && (p == 0 || !(py_word(c[p - 1]) || c[p - 1] == '.')) {
            let e = p + ac.len();
            let ok = if call { let k = space_run(&c, e); k < c.len() && c[k] == '(' } else { e < c.len() && c[e] == '.' };
            if ok {
                out.push_str(full);
                p = e;
                continue;
            }
        }
        out.push(c[p]);
        p += 1;
    }
    out
}

/// The message-command regex of code_view: (?<![\w$-])(?:cmd|...)\s+(?:-[a-zA-Z]+\s+)*("(?:[^"\\]|\\.)*"|'[^']*')(?!\s*\|)
/// matched at p: (match end, group 1 start, group 1 end)
fn message_at(cmds: &[Vec<char>], c: &[char], p: usize) -> Option<(usize, usize, usize)> {
    if p > 0 && (py_word(c[p - 1]) || c[p - 1] == '$' || c[p - 1] == '-') { return None; }
    'cmd: for cmd in cmds {
        if !c[p..].starts_with(cmd) { continue; }
        let a = p + cmd.len();
        let mut r = space_run(c, a);
        if r == a { continue; }
        loop {
            if r < c.len() && c[r] == '-' {
                let mut k = r + 1;
                while k < c.len() && c[k].is_ascii_alphabetic() { k += 1; }
                if k > r + 1 {
                    let m = space_run(c, k);
                    if m > k { r = m; continue; }
                }
            }
            break;
        }
        if r >= c.len() { continue; }
        let close = match c[r] {
            '"' => {
                let mut j = r + 1;
                loop {
                    if j >= c.len() { continue 'cmd; }
                    match c[j] {
                        '"' => break j,
                        '\\' => { if j + 1 < c.len() && c[j + 1] != '\n' { j += 2; } else { continue 'cmd; } }
                        _ => j += 1,
                    }
                }
            }
            '\'' => match c[r + 1..].iter().position(|&x| x == '\'') { Some(k) => r + 1 + k, None => continue },
            _ => continue,
        };
        let e = close + 1;
        let k = space_run(c, e);
        if k < c.len() && c[k] == '|' { continue; }
        return Some((e, r, e));
    }
    None
}

/// code_view's msg_rx.sub: each printed message blanked with spaces (same length in chars)
fn message_blank(cmds: &[Vec<char>], line: &str) -> String {
    let c: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut p = 0;
    let mut changed = false;
    while p < c.len() {
        if let Some((e, g0, g1)) = message_at(cmds, &c, p) {
            for &ch in &c[p..g0] { out.push(ch); }
            for _ in g0..g1 { out.push(' '); }
            p = e;
            changed = true;
            continue;
        }
        out.push(c[p]);
        p += 1;
    }
    if changed { out } else { line.to_string() }
}

// ------------------------------------------------------------------------------------------ entropy

/// base64.b64decode(s, validate=True) of an ASCII text; None where it raises
fn b64decode_validate(s: &[u8], level: u8) -> Option<Vec<u8>> {
    let strict = level > 0;
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    if !strict {
        // Python 3.10: re.fullmatch(b'[A-Za-z0-9+/]*={0,2}', s), then the lenient decoder
        let body = s.iter().position(|&c| c == b'=').unwrap_or(s.len());
        if s[..body].iter().any(|&c| val(c).is_none()) || s.len() - body > 2 || s[body..].iter().any(|&c| c != b'=') { return None; }
    } else if !s.is_empty() && s[0] == b'=' {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut quad, mut left, mut pads, mut padding) = (0u8, 0u8, 0u8, false);
    for (i, &ch) in s.iter().enumerate() {
        if ch == b'=' {
            padding = true;
            if level > 1 && quad == 0 { return None; }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if strict && i + 1 < s.len() { return None; }
                    return Some(out);
                }
            }
            continue;
        }
        let v = match val(ch) { Some(v) => v, None => { if strict { return None; } continue; } };
        if strict && padding { return None; }
        pads = 0;
        match quad {
            0 => { quad = 1; left = v; }
            1 => { quad = 2; out.push((left << 2) | (v >> 4)); left = v & 0x0f; }
            2 => { quad = 3; out.push((left << 4) | (v >> 2)); left = v & 0x03; }
            _ => { quad = 0; out.push((left << 6) | v); left = 0; }
        }
    }
    if quad != 0 { return None; }
    Some(out)
}

/// rule_engine.shannon_entropy: the terms in the order the bytes first occur, summed as Python's sum() does
fn shannon(data: &[u8], neumaier: bool) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut cnt = [0usize; 256];
    let mut order: Vec<u8> = Vec::new();
    for &b in data {
        if cnt[b as usize] == 0 { order.push(b); }
        cnt[b as usize] += 1;
    }
    let n = data.len() as f64;
    let (mut total, mut comp) = (0.0f64, 0.0f64);
    for (k, &b) in order.iter().enumerate() {
        let p = cnt[b as usize] as f64 / n;
        let x = p * p.log2();
        if !neumaier || k == 0 {
            total += x;
            continue;
        }
        let t = total + x;
        if total.abs() >= x.abs() { comp += (total - t) + x; } else { comp += (x - t) + total; }
        total = t;
    }
    if neumaier && comp != 0.0 && comp.is_finite() { total += comp; }
    -total
}

// ------------------------------------------------------------------------------------------ Python interface

#[pymethods]
impl RuleSet {
    /// signals: [(patterns: [(Rx or None, multiline pattern or None, ignorecase, dotall)], quick literals or None,
    ///            lowercase, literals)]; rules: the rule dicts of rules.json with "signal"/"first"/... as indexes;
    /// views: {lang: (comment prefixes, message commands)}; aliases: (modules, call_targets, all_functions_of, builtins)
    #[new]
    #[allow(clippy::too_many_arguments)]
    fn new(py: Python<'_>, signals: Vec<(Vec<(Option<Py<Rx>>, Option<String>, bool, bool)>, Option<Vec<String>>, bool, Vec<String>)>,
           rules: Vec<Bound<'_, PyDict>>, families: Vec<usize>, max_literal_scan: usize, snippet_max: usize,
           views: Vec<(String, Vec<String>, Vec<String>)>, aliases: (Vec<String>, Vec<String>, Vec<String>, Vec<String>),
           b64_strict: u8, neumaier: bool) -> PyResult<Self> {
        let _ = py;
        let mut sigs = Vec::new();
        let mut quick_lits: Vec<String> = Vec::new();
        for (pats, quick, lowercase, literals) in signals {
            let mut ok = true;
            let mut ps = Vec::new();
            for (rx, ml, ic, dotall) in pats {
                match rx {
                    Some(rx) => {
                        let ml = ml.and_then(|p| Rx::new(&p, ic, true, dotall).ok());
                        ps.push(Pat { rx, ml });
                    }
                    None => ok = false,
                }
            }
            let quick = match quick {
                None => None,
                Some(q) if q.is_empty() || q.iter().any(|x| x.is_empty()) => None,
                Some(q) => {
                    if q.iter().any(|x| !x.is_ascii()) { ok = false; }
                    Some(q.iter().map(|x| {
                        let x = x.to_ascii_lowercase();
                        match quick_lits.iter().position(|y| *y == x) { Some(i) => i, None => { quick_lits.push(x); quick_lits.len() - 1 } }
                    }).collect())
                }
            };
            sigs.push(Signal { pats: ps, ok, quick, lowercase, literals });
        }
        let families_ok = families.iter().all(|&f| f < sigs.len() && sigs[f].ok);
        let sig_ok = |i: usize| i < sigs.len() && sigs[i].ok;
        let mut rs_rules = Vec::new();
        for d in rules {
            let det: String = get(&d, "detector")?.unwrap_or_default();
            let idx = |k: &str| -> PyResult<usize> { Ok(get::<usize>(&d, k)?.unwrap_or(usize::MAX)) };
            let (det, ok) = match det.as_str() {
                "keyword_count" => { let s = idx("signal")?; (Det::Keyword { sig: s }, sig_ok(s)) }
                "chain" => {
                    let (a, b) = (idx("first")?, idx("then")?);
                    let within: usize = get(&d, "within_lines")?.unwrap_or(0);
                    let mlc: Option<usize> = get::<usize>(&d, "max_line_chars")?.filter(|&m| m > 0);
                    let a_in: bool = get(&d, "first_in_strings")?.unwrap_or(false);
                    let b_in: bool = get(&d, "then_in_strings")?.unwrap_or(false);
                    (Det::Chain { first: a, then: b, within, max_line_chars: mlc, a_in, b_in }, sig_ok(a) && sig_ok(b) && families_ok)
                }
                "entropy_blocks" => {
                    let s = idx("signal")?;
                    let min: f64 = get(&d, "min_entropy")?.unwrap_or(0.0);
                    let skip_url: bool = get(&d, "skip_url_tokens")?.unwrap_or(false);
                    (Det::Entropy { sig: s, min, skip_url }, sig_ok(s))
                }
                "first_line" => {
                    let s = idx("signal")?;
                    let original = get::<String>(&d, "text")?.as_deref() == Some("original");
                    let skip_doc: bool = get(&d, "skip_docstrings")?.unwrap_or(false);
                    let near: Option<(usize, usize)> = get(&d, "unless_near")?;
                    let ok = sig_ok(s) && near.map_or(true, |(n, _)| sig_ok(n)) && (!skip_doc || families_ok);
                    (Det::FirstLine { sig: s, original, skip_doc, near }, ok)
                }
                _ => (Det::Other, false),
            };
            rs_rules.push(Rule { det, ok });
        }
        let quick_ac = if quick_lits.is_empty() { None } else {
            Some(aho_corasick::AhoCorasick::builder().ascii_case_insensitive(true).kind(Some(aho_corasick::AhoCorasickKind::DFA))
                .build(&quick_lits).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?)
        };
        Ok(RuleSet {
            signals: sigs, rules: rs_rules, families, quick_ac, quick_n: quick_lits.len(),
            max_literal_scan, snippet_max,
            views: views.into_iter().map(|(l, p, c)| (l, View { prefixes: p, commands: c.iter().map(|x| x.chars().collect()).collect() })).collect(),
            alias_modules: aliases.0, alias_call_targets: aliases.1, alias_all_functions_of: aliases.2, alias_builtins: aliases.3,
            b64_strict, neumaier,
        })
    }

    /// Which rules (indexes) run here; the others are Python's.
    fn runs(&self) -> Vec<bool> { self.rules.iter().map(|r| r.ok).collect() }

    /// Read `path` (or take `text`) and run the rules (indexes, in order) on it as a file of language `lang`;
    /// is_setup: an install-time setup.py. (number of lines, actions), or None when the file cannot be read.
    /// Actions: ("k", rule, keyword, n) ("s", line, keyword, n) ("e", rule, line index, snippet, extra)
    /// ("m", rule, entropy) ("p", rule): Python runs that rule. extra: None, ("pattern", kw), ("pair", line, snippet),
    /// ("entropy", value).
    /// count false with no rules: only whether the file can be read ((0, [])).
    #[pyo3(signature = (lang, rules, is_setup, path=None, text=None, count=true))]
    #[allow(clippy::too_many_arguments)]
    fn scan<'py>(&self, py: Python<'py>, lang: &str, rules: Vec<usize>, is_setup: bool, path: Option<PathBuf>,
                 text: Option<String>, count: bool) -> PyResult<Option<(usize, Bound<'py, PyList>)>> {
        if rules.is_empty() && !count {
            let ok = text.is_some() || path.map_or(false, |p| py.allow_threads(|| std::fs::read(p).is_ok()));
            return if ok { Ok(Some((0, PyList::empty(py)))) } else { Ok(None) };
        }
        let got = py.allow_threads(|| {
            let raw = match (text, path) {
                (Some(t), _) => t,
                (None, Some(p)) => read_text(&p)?,
                (None, None) => return None,
            };
            Some(self.scan_text(raw, lang, &rules, is_setup))
        });
        let (n, acts) = match got { Some(x) => x, None => return Ok(None) };
        let out = PyList::empty(py);
        for a in acts {
            let t = match a {
                Act::Kw(r, kw, n) => ("k", r, kw, n).into_pyobject(py)?.into_any(),
                Act::SetupLine(l, kw, k) => ("s", l, kw, k).into_pyobject(py)?.into_any(),
                Act::Ev(r, idx, sn, ex) => {
                    let ex = match ex {
                        Extra::None => py.None().into_bound(py),
                        Extra::Pattern(kw) => ("pattern", kw).into_pyobject(py)?.into_any(),
                        Extra::Pair(l, s) => ("pair", l, s).into_pyobject(py)?.into_any(),
                        Extra::Entropy(v) => ("entropy", v).into_pyobject(py)?.into_any(),
                    };
                    PyTuple::new(py, [("e").into_pyobject(py)?.into_any(), r.into_pyobject(py)?.into_any(),
                                      idx.into_pyobject(py)?.into_any(), sn.into_pyobject(py)?.into_any(), ex])?.into_any()
                }
                Act::Ent(r, v) => ("m", r, v).into_pyobject(py)?.into_any(),
                Act::Py(r) => ("p", r).into_pyobject(py)?.into_any(),
            };
            out.append(t)?;
        }
        Ok(Some((n, out)))
    }

    // the pieces, for tests/test_native.py to compare with rule_engine's Python functions

    fn string_spans_of(&self, text: &str, every_literal: bool) -> PyResult<Option<Vec<(usize, usize)>>> {
        Ok(self.string_spans(text, every_literal).ok().map(|v| to_chars(text, v)))
    }
    fn resolve_aliases_of(&self, text: &str) -> String { self.resolve_aliases(text).unwrap_or_else(|| text.to_string()) }
    fn code_view_of(&self, lang: &str, text: &str) -> Option<Vec<String>> {
        let v = self.view_of(lang)?;
        let ls = splitlines(text);
        Some(self.code_view(v, text, &ls).split('\n').map(|s| s.to_string()).collect::<Vec<_>>()).map(|v| if ls.is_empty() { vec![] } else { v })
    }
    fn find_chain_of(&self, text: &str, first: usize, then: usize, within: usize, a_in: bool, b_in: bool) -> PyResult<Option<(usize, usize)>> {
        self.find_chain(text, first, then, within, a_in, b_in).map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("engine limit"))
    }
    fn entropy_of(&self, block: &str) -> f64 { self.entropy_of_block(block) }
}

fn to_chars(t: &str, v: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if t.is_ascii() { return v; }
    let idx: Vec<usize> = t.char_indices().map(|(b, _)| b).collect();
    let c = |b: usize| idx.partition_point(|&x| x < b);
    v.into_iter().map(|(a, b)| (c(a), c(b))).collect()
}

// ------------------------------------------------------------------------------------------ capability patterns

/// One capability pattern, as Python's rx.search(line) on each line
enum LinePat {
    /// on Rx (with its multiline form when the pattern is line-safe: skips to the lines that can match)
    Rx(Pat),
    /// a pattern Rx declined (look-around with unbounded repeats): fancy-regex on each line, translated as Rx does,
    /// after `pre` (the pattern without its look-arounds, re.MULTILINE) over the joined lines found where it can
    /// start - a match in a line is one of `pre` there too, so no line is skipped that could match
    Fancy { pre: Option<regex::Regex>, re: fancy_regex::Regex },
}

impl LinePat {
    fn fancy(p: &str) -> Option<LinePat> {
        let re = fancy_regex::Regex::new(&crate::translate(p, false)?).ok()?;
        let pre = crate::translate(p, true).and_then(|t| regex::Regex::new(&format!("(?m){}", crate::rewrite_looks(&t, false))).ok());
        Some(LinePat::Fancy { pre, re })
    }

    /// (line, byte start in the line) of each line it matches
    fn lines(&self, lines: &Lines, out: &mut Vec<(usize, usize)>) -> R<()> {
        let n = lines.n();
        match self {
            LinePat::Rx(p) => {
                let rx = p.rx.get();
                match &p.ml {
                    Some(ml) => {
                        let mut i = 0;
                        while i < n {
                            let Some((s, _)) = find(ml, &lines.j, lines.st[i])? else { break };
                            let l = lines.line_of(s).max(i);
                            if let Some((a, _)) = find(rx, lines.line(l), 0)? { out.push((l, a)); }
                            i = l + 1;
                        }
                    }
                    None => for l in 0..n {
                        if let Some((a, _)) = find(rx, lines.line(l), 0)? { out.push((l, a)); }
                    },
                }
            }
            LinePat::Fancy { pre, re } => {
                let mut i = 0;
                while i < n {
                    let (l, from) = match pre {
                        Some(pre) => match pre.find_at(&lines.j, lines.st[i]) {
                            None => break,
                            Some(m) => { let l = lines.line_of(m.start()).max(i); (l, m.start().max(lines.st[l]) - lines.st[l]) }
                        },
                        None => (i, 0),
                    };
                    // the match can start no earlier than where `pre` does; fancy-regex reads the whole line (look-behind)
                    let line = lines.line(l);
                    match re.find_from_pos(line, from) {
                        Ok(Some(m)) => out.push((l, m.start())),
                        Ok(None) => {}
                        Err(_) => return Err(()),
                    }
                    i = l + 1;
                }
            }
        }
        Ok(())
    }
}

/// package_caps._pattern_file: the lines of a file's code view (rule_engine.code_view, else its lines) that hold a
/// capability, with the first matching pattern of each kind per line (rules/capabilities.json "code_patterns").
/// Python reads the targets from the groups and adds the rest.
#[pyclass(frozen, module = "aegis_native")]
pub struct LinePatterns {
    rs: Py<RuleSet>,
    /// language -> its patterns in order: (kind, pattern); a language with a pattern neither engine takes is left out
    langs: Vec<(String, Vec<(usize, LinePat)>)>,
}

impl LinePatterns {
    fn hits(&self, rs: &RuleSet, pats: &[(usize, LinePat)], lang: &str, text: &str) -> R<Vec<(usize, usize, usize, String)>> {
        let lines = match rs.view_of(lang) {
            Some(v) => {
                let ls = splitlines(text);
                if ls.is_empty() { return Ok(Vec::new()); }
                let j = rs.code_view(v, text, &ls);
                let (mut st, mut en) = (vec![0usize], Vec::new());
                for (i, b) in j.bytes().enumerate() {
                    if b == b'\n' { en.push(i); st.push(i + 1); }
                }
                en.push(j.len());
                Lines { j, st, en }
            }
            None => { let ls = splitlines(text); Lines::new(ls.iter().map(|&(s, e)| &text[s..e])) }
        };
        let mut found: Vec<(usize, usize, usize)> = Vec::new();          // (line, pattern, byte start in the line)
        let mut one = Vec::new();
        for (k, (_, p)) in pats.iter().enumerate() {
            one.clear();
            p.lines(&lines, &mut one)?;
            found.extend(one.iter().map(|&(l, a)| (l, k, a)));
        }
        found.sort_unstable();
        let mut out = Vec::new();
        let mut done: Vec<usize> = Vec::new();
        let mut cur = usize::MAX;
        for (l, k, a) in found {
            let line = lines.line(l);
            if line.trim_matches(py_space).is_empty() { continue; }       // blank lines are skipped
            if l != cur { cur = l; done.clear(); }
            let kind = pats[k].0;
            if done.contains(&kind) { continue; }
            done.push(kind);
            out.push((l + 1, k, char_count(&line[..a]), line.to_string()));
        }
        Ok(out)
    }
}

#[pymethods]
impl LinePatterns {
    /// rs: the rule set (its code views); langs: [(language, [(kind, Rx or None, the pattern for re.MULTILINE or
    /// None, the pattern), ...])]. The pattern has no flags.
    #[new]
    fn new(rs: Py<RuleSet>, langs: Vec<(String, Vec<(usize, Option<Py<Rx>>, Option<String>, String)>)>) -> PyResult<Self> {
        let langs = langs.into_iter().filter_map(|(lang, rows)| {
            let pats: Option<Vec<(usize, LinePat)>> = rows.into_iter().map(|(kind, rx, ml, pat)| {
                let p = match rx {
                    Some(rx) => LinePat::Rx(Pat { rx, ml: ml.and_then(|p| Rx::new(&p, false, true, false).ok()) }),
                    None => LinePat::fancy(&pat)?,
                };
                Some((kind, p))
            }).collect();
            pats.map(|p| (lang, p))
        }).collect();
        Ok(LinePatterns { rs, langs })
    }

    /// The languages it takes
    fn languages(&self) -> Vec<String> { self.langs.iter().map(|(l, _)| l.clone()).collect() }

    /// [(line number from 1, pattern index, start of the match in the line in characters, the line)] in the order
    /// package_caps records them; None: a language it does not have, or an engine limit (Python then)
    fn scan(&self, py: Python<'_>, lang: &str, text: &str) -> Option<Vec<(usize, usize, usize, String)>> {
        let pats = &self.langs.iter().find(|(l, _)| l == lang)?.1;
        let rs = self.rs.get();
        py.allow_threads(|| self.hits(rs, pats, lang, text)).ok()
    }
}
