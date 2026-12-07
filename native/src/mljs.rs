//! The npm model's code counts of one JavaScript file (guard/ml/js_code_features.py `file_counts`): the same numbers,
//! with the small lexer (`_scan`: comments blanked, function bodies not run at load) and the patterns run here instead
//! of a Python loop over every character. A result that could differ from Python's is declined (None) and Python
//! computes the file: a pattern the engine gives up on.
//!
//! Python's `str` is indexed by character: the lexer works on chars, and a match position (bytes) is turned into a
//! character index before it is compared with the function bodies. `\w`, `\s` and `\b` are Python's (Unicode letters
//! and numbers, Python's whitespace, a word boundary by lookaround), as in mlfeat.rs.
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use pyo3::prelude::*;
use std::sync::OnceLock;

const STRUCT_LIMIT: usize = 200_000;
const W: &str = r"[\p{L}\p{N}_]";
const S: &str = r"[\s\x1c-\x1f]";

pub const NAMES: [&str; 22] = ["n_js", "code_lines", "max_line_len", "minified_files", "obfuscation_rate",
    "exec_cnt", "decode_cnt", "long_blob_cnt", "obf_ident_cnt", "process_cnt", "network_cnt", "sensitive_cnt",
    "recon_cnt", "install_exec", "install_decode", "install_process", "install_network", "install_sensitive",
    "auto_process", "auto_network", "auto_exec", "decode_exec_chain"];

fn py_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// str.isalnum() of one character: Unicode letters and numbers (the class `re`'s \w adds `_` to)
fn py_alnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    static R: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    let r = R.get_or_init(|| {
        use regex_syntax::hir::{Class, HirKind};
        let h = regex_syntax::Parser::new().parse(r"[\p{L}\p{N}]").unwrap();
        match h.kind() {
            HirKind::Class(Class::Unicode(u)) => u.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
            _ => unreachable!(),
        }
    });
    let x = c as u32;
    let k = r.partition_point(|&(a, _)| a <= x);
    k > 0 && x <= r[k - 1].1
}

/// What a pattern alternative needs of the character before its start: `(?<![\w.$])`, or `\b` before a word character
#[derive(Clone, Copy)]
enum Pre { Any, NotWordDotDollar, NotWord }

fn is_w(c: char) -> bool { c == '_' || py_alnum(c) }

/// One alternative of a Python pattern, run anchored at a candidate start. Its lookarounds are checked here: the one
/// before the start by hand, a trailing `\b` (always after a word character) as "a non-word character or the end",
/// consumed after group 1, so that the alternative backtracks exactly as Python's does when the boundary fails.
struct Alt { pre: Pre, re: regex_automata::meta::Regex, tail: bool }

fn alt(pre: Pre, body: &str, tail: bool) -> Alt {
    let p = if tail { format!(r"({body})(?:[^\p{{L}}\p{{N}}_]|\z)") } else { body.to_string() };
    let re = regex_automata::meta::Regex::builder()
        .configure(regex_automata::meta::Config::new().nfa_size_limit(Some(64 << 20)))
        .build(&p).unwrap();
    Alt { pre, re, tail }
}

impl Alt {
    /// the end of this alternative's match at p, if it matches there
    fn at(&self, code: &str, p: usize) -> Option<usize> {
        let pc = code[..p].chars().next_back();
        let bad = match self.pre {
            Pre::Any => false,
            Pre::NotWord => pc.is_some_and(is_w),
            Pre::NotWordDotDollar => pc.is_some_and(|c| is_w(c) || c == '.' || c == '$'),
        };
        if bad { return None; }
        let inp = regex_automata::Input::new(code).range(p..).anchored(regex_automata::Anchored::Yes);
        if self.tail {
            let mut caps = self.re.create_captures();
            self.re.search_captures(&inp, &mut caps);
            caps.get_group(1).map(|m| m.end)
        } else {
            self.re.search(&inp).map(|m| m.end())
        }
    }
}

/// Python's finditer starts of a pattern (alternatives in order), given every position a match can start at
fn run(alts: &[Alt], mut cands: Vec<usize>, code: &str) -> Vec<usize> {
    cands.sort_unstable();
    cands.dedup();
    let mut out = Vec::new();
    let mut pos = 0;
    for p in cands {
        if p < pos { continue; }
        for a in alts {
            if let Some(e) = a.at(code, p) {
                out.push(p);
                pos = e;
                break;
            }
        }
    }
    out
}

struct Pats {
    exec: Vec<Alt>,
    decode: Vec<Alt>,
    process_call: Vec<Alt>,
    network_mod: Vec<Alt>,
    network_call: Vec<Alt>,
    sensitive: Vec<Alt>,
    recon: Vec<Alt>,
    obf_ident: Vec<Alt>,
    chain: Vec<Alt>,
    long_blob: regex::Regex,
    // literals every match of a pattern starts at (or is found from)
    l_exec: AhoCorasick,
    l_decode: AhoCorasick,
    l_process: AhoCorasick,
    l_netmod: AhoCorasick,
    l_netcall: AhoCorasick,
    l_sens: AhoCorasick,
    l_sens_ci: AhoCorasick,
    l_recon: AhoCorasick,
    l_obf: AhoCorasick,
    l_chain: AhoCorasick,
    needs: [AhoCorasick; 6],
    needs_lower: AhoCorasick,
}

fn ac(lits: &[&str]) -> AhoCorasick {
    AhoCorasickBuilder::new().match_kind(MatchKind::LeftmostFirst).build(lits).unwrap()
}

/// every occurrence, overlapping ones too
fn acs(lits: &[&str]) -> AhoCorasick { AhoCorasick::new(lits).unwrap() }

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| {
        use Pre::*;
        let f = |s: &str| s.replace("{S}", S).replace("{W}", W);
        Pats {
            exec: vec![alt(NotWordDotDollar, &f(r"(?:eval|Function){S}*\("), false),
                       alt(NotWord, r"vm\.(?:runIn(?:New|This)?Context|Script|compileFunction)", true)],
            decode: vec![alt(Any, &f(r#"Buffer\.from{S}*\([^)\n]{0,4000}?['"](?:base64|hex|base64url)['"]"#), false),
                         alt(NotWordDotDollar, &f(r"atob{S}*\("), false),
                         alt(NotWord, r"zlib\.(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?", true),
                         alt(Any, &f(r"String\.fromCharCode{S}*\("), false)],
            process_call: vec![
                alt(NotWordDotDollar, &f(r"(?:execSync|spawnSync|execFileSync|execFile|spawn|fork|exec){S}*\("), false),
                alt(Any, &f(r"\.(?:execSync|spawnSync|execFileSync|execFile|spawn|fork){S}*\("), false),
                alt(NotWord, &f(r"(?:cp|child|childProcess|child_process|{W}*[Pp]rocess{W}*){S}*\.exec{S}*\("), false),
                alt(Any, &f(r"\){S}*\.exec{S}*\("), false)],
            network_mod: vec![
                alt(Any, &f(r#"require{S}*\({S}*['"](?:node:)?(?:https?|net|tls|dns|dgram|http2|node-fetch|axios)['"]{S}*\)"#), false),
                alt(Any, &f(r#"from{S}+['"](?:node:)?(?:https?|net|tls|dns|dgram|http2|node-fetch|axios)['"]"#), false)],
            network_call: vec![
                alt(NotWord, &f(r"(?:https?|net|tls|dns|dgram|http2)\.(?:request|get|connect|createConnection|createSocket|lookup|resolve{W}*){S}*\("), false),
                alt(NotWordDotDollar, &f(r"fetch{S}*\("), false),
                alt(NotWord, &f(r"axios(?:\.(?:get|post|put|request))?{S}*\("), false),
                alt(NotWord, &f(r"new{S}+(?:XMLHttpRequest|WebSocket)"), true)],
            sensitive: vec![
                alt(Any, r"(?i:discord(?:app)?\.com/api/webhooks)", false),
                alt(Any, r"(?i:api\.telegram\.org)", false),
                alt(Any, r"(?i:pastebin\.com)", false),
                alt(NotWord, r"(?i:ngrok)", true),
                alt(NotWord, r"(?i:keylog)", false),
                alt(Any, r"(?i:metamask)", false),
                alt(Any, r"(?i:wallet\.dat)", false),
                alt(NotWord, r"(?i:exodus)", true),
                alt(NotWord, r"(?i:electrum)", true),
                alt(Any, r"\.ssh/", false),
                alt(Any, r"\.npmrc", false),
                alt(Any, r"\.aws/credentials", false),
                alt(Any, r#"['"][^'"\n]*(?:Login Data|Local State)[^'"\n]*['"]"#, false),
                alt(Any, &f(r"JSON\.stringify{S}*\({S}*process\.env{S}*\)"), false)],
            recon: vec![alt(NotWord, &f(r"os\.(?:hostname|userInfo|networkInterfaces|homedir){S}*\("), false)],
            obf_ident: vec![alt(NotWord, r"_0x[0-9a-f]{4,6}", true)],
            chain: vec![alt(NotWordDotDollar, &f(concat!(r"(?:eval|Function){S}*\([^\n]{0,4000}?(?:Buffer\.from|atob{S}*\(",
                                                          r"|fromCharCode|zlib\.(?:inflate|gunzip|unzip))")), false)],
            long_blob: regex::Regex::new(r"[A-Za-z0-9+/=_\-]{200,}").unwrap(),
            l_exec: acs(&["eval", "Function", "vm."]),
            l_decode: acs(&["Buffer.from", "atob", "zlib.", "String.fromCharCode"]),
            l_process: acs(&["exec", "spawn", "fork"]),
            l_netmod: acs(&["require", "from"]),
            l_netcall: acs(&["http", "net", "tls", "dns", "dgram", "fetch", "axios", "XMLHttpRequest", "WebSocket"]),
            l_sens: acs(&[".ssh/", ".npmrc", ".aws/credentials", "JSON.stringify", "Login Data", "Local State"]),
            l_sens_ci: AhoCorasickBuilder::new().ascii_case_insensitive(true)
                .build(["discord", "api.telegram.org", "pastebin.com", "ngrok", "keylog", "metamask", "wallet.dat",
                        "exodus", "electrum"]).unwrap(),
            l_recon: acs(&["os."]),
            l_obf: acs(&["_0x"]),
            l_chain: acs(&["eval", "Function"]),
            needs: [ac(&["eval", "Function", "vm."]),
                    ac(&["Buffer.from", "atob", "zlib.", "fromCharCode"]),
                    ac(&["http", "net", "tls", "dns", "dgram", "fetch", "axios", "XMLHttpRequest", "WebSocket"]),
                    ac(&[".ssh/", ".npmrc", ".aws/credentials", "Login Data", "Local State", "process.env"]),
                    ac(&["os."]),
                    ac(&["_0x"])],
            needs_lower: AhoCorasickBuilder::new().ascii_case_insensitive(true)
                .build(["discord", "api.telegram.org", "pastebin.com", "ngrok", "keylog", "metamask", "wallet.dat",
                        "exodus", "electrum"]).unwrap(),
        }
    })
}

fn hit_starts(lits: &AhoCorasick, code: &str) -> Vec<usize> {
    lits.find_overlapping_iter(code).map(|m| m.start()).collect()
}

/// the byte index before the run of `keep` characters that ends at j
fn back_over(code: &str, mut j: usize, keep: impl Fn(char) -> bool) -> usize {
    while let Some(c) = code[..j].chars().next_back() {
        if keep(c) { j -= c.len_utf8(); } else { break; }
    }
    j
}

/// starts of process_call: the names, `.name(`, and `<word or )> .exec(` found back from `exec`
fn process_cands(p: &Pats, code: &str) -> Vec<usize> {
    let b = code.as_bytes();
    let mut v = Vec::new();
    for m in p.l_process.find_overlapping_iter(code) {
        let h = m.start();
        v.push(h);
        if h > 0 && b[h - 1] == b'.' {
            v.push(h - 1);
            if m.pattern().as_usize() == 0 {
                let k = back_over(code, h - 1, py_space);
                match code[..k].chars().next_back() {
                    Some(')') => v.push(k - 1),
                    Some(c) if is_w(c) => v.push(back_over(code, k, is_w)),
                    _ => {}
                }
            }
        }
    }
    v
}

/// starts of network_call: the module and call names, and `new` before XMLHttpRequest / WebSocket
fn netcall_cands(p: &Pats, code: &str) -> Vec<usize> {
    let mut v = Vec::new();
    for m in p.l_netcall.find_overlapping_iter(code) {
        let h = m.start();
        if m.pattern().as_usize() >= 7 {
            let k = back_over(code, h, py_space);
            if k < h && code[..k].ends_with("new") { v.push(k - 3); }
        } else {
            v.push(h);
        }
    }
    v
}

/// starts of sensitive; None: the text holds a letter Python's IGNORECASE matches differently (ı, İ) or that the
/// ASCII literal search would miss (K, ſ): Python computes the file
fn sens_cands(p: &Pats, code: &str) -> Option<Vec<usize>> {
    if !code.is_ascii() && code.contains(['\u{130}', '\u{131}', '\u{17f}', '\u{212a}']) { return None; }
    let mut v = hit_starts(&p.l_sens_ci, code);
    for m in p.l_sens.find_overlapping_iter(code) {
        let h = m.start();
        if m.pattern().as_usize() >= 4 {
            let q = back_over(code, h, |c| !matches!(c, '\'' | '"' | '\n'));
            if q > 0 && matches!(code.as_bytes()[q - 1], b'\'' | b'"') { v.push(q - 1); }
        } else {
            v.push(h);
        }
    }
    Some(v)
}

const CTRL: [&str; 6] = ["if", "for", "while", "switch", "catch", "with"];
const REGEX_WORDS: [&str; 13] = ["return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
                                 "yield", "await"];

fn regex_prev(c: char) -> bool { "(,=:[!&|?{};+-*%<>~^".contains(c) }

fn eq(t: &[char], (a, b): (usize, usize), w: &str) -> bool {
    b - a == w.chars().count() && t[a..b].iter().copied().eq(w.chars())
}

fn skip_ws(t: &[char], mut j: usize) -> usize {
    while j < t.len() && py_space(t[j]) { j += 1; }
    j
}

/// `_IIFE_TAIL.match(text, j)`: \s*(?:\)\s*)?(?:\(|\.(?:call|apply)\s*\()
fn called_in_place(t: &[char], j: usize) -> bool {
    let tail = |k: usize| -> bool {
        if k >= t.len() { return false; }
        if t[k] == '(' { return true; }
        if t[k] != '.' { return false; }
        for w in ["call", "apply"] {
            let e = k + 1 + w.len();
            if e <= t.len() && t[k + 1..e].iter().copied().eq(w.chars()) && skip_ws(t, e) < t.len() && t[skip_ws(t, e)] == '(' {
                return true;
            }
        }
        false
    };
    let k = skip_ws(t, j);
    if k < t.len() && t[k] == ')' && tail(skip_ws(t, k + 1)) {
        return true;
    }
    tail(k)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Ctrl, Func, Call }

/// `_scan`: (the chars with comments blanked, merged function bodies (start, end) in chars)
fn scan(t: &[char], want_structure: bool) -> (Vec<char>, Vec<(usize, usize)>) {
    let n = t.len();
    let mut out = t.to_vec();
    let mut i = 0;
    let mut bodies: Vec<(usize, usize)> = Vec::new();
    let mut braces: Vec<(bool, usize)> = Vec::new();
    let mut parens: Vec<Kind> = Vec::new();
    let mut last_paren: Option<Kind> = None;
    let mut last_sig: Option<char> = None;          // None: "" (the start); 'w': a word
    let mut word: (usize, usize) = (0, 0);
    let mut prev_word: (usize, usize) = (0, 0);
    let mut arrow = false;
    let blank = |out: &mut Vec<char>, a: usize, b: usize| {
        for c in &mut out[a..b] {
            if *c != '\r' && *c != '\n' { *c = ' '; }
        }
    };
    let find = |from: usize, pat: &[char]| -> Option<usize> {
        if pat.len() == 1 {
            return t[from.min(n)..].iter().position(|&c| c == pat[0]).map(|k| k + from);
        }
        let mut k = from;
        while k + pat.len() <= n {
            if t[k] == pat[0] && t[k + 1] == pat[1] { return Some(k); }
            k += 1;
        }
        None
    };
    while i < n {
        let c = t[i];
        let nxt = if i + 1 < n { Some(t[i + 1]) } else { None };
        if c == '/' && nxt == Some('/') {
            let j = find(i, &['\n']).unwrap_or(n);
            blank(&mut out, i, j);
            i = j;
            continue;
        }
        if c == '/' && nxt == Some('*') {
            let j = find(i + 2, &['*', '/']).map(|j| j + 2).unwrap_or(n);
            blank(&mut out, i, j);
            i = j;
            continue;
        }
        if c == '\'' || c == '"' {
            let mut j = i + 1;
            while j < n && t[j] != c && t[j] != '\n' {
                j += if t[j] == '\\' { 2 } else { 1 };
            }
            i = j + 1;
            last_sig = Some(c);
            word = (0, 0);
            arrow = false;
            continue;
        }
        if c == '`' {
            let mut j = i + 1;
            while j < n && t[j] != '`' {
                j += if t[j] == '\\' { 2 } else { 1 };
            }
            i = j + 1;
            last_sig = Some(c);
            word = (0, 0);
            arrow = false;
            continue;
        }
        let word_is = |w: (usize, usize), list: &[&str]| w.1 > w.0 && list.iter().any(|x| eq(t, w, x));
        if c == '/' && (last_sig.is_none() || last_sig.map(|s| s != 'w' && regex_prev(s)).unwrap_or(false)
                        || word_is(word, &REGEX_WORDS)) {
            let mut j = i + 1;
            let mut in_class = false;
            while j < n && t[j] != '\n' {
                let ch = t[j];
                if ch == '\\' {
                    j += 2;
                    continue;
                }
                if ch == '[' {
                    in_class = true;
                } else if ch == ']' {
                    in_class = false;
                } else if ch == '/' && !in_class {
                    break;
                }
                j += 1;
            }
            i = j + 1;
            last_sig = Some('/');
            word = (0, 0);
            arrow = false;
            continue;
        }
        if py_alnum(c) || c == '_' || c == '$' {
            let mut j = i;
            while j < n && (py_alnum(t[j]) || t[j] == '_' || t[j] == '$') { j += 1; }
            if word.1 > word.0 { prev_word = word; }
            word = (i, j);
            i = j;
            last_sig = Some('w');
            arrow = false;
            continue;
        }
        if py_space(c) {
            i += 1;
            continue;
        }
        if want_structure {
            match c {
                '(' => {
                    let kind = if word_is(word, &CTRL) {
                        Kind::Ctrl
                    } else if eq(t, word, "function") || eq(t, prev_word, "function") {
                        Kind::Func
                    } else {
                        Kind::Call
                    };
                    parens.push(kind);
                }
                ')' => last_paren = parens.pop(),
                '{' => {
                    let is_fn = arrow || (last_sig == Some(')') && matches!(last_paren, Some(Kind::Func) | Some(Kind::Call)));
                    braces.push((is_fn, i));
                }
                '}' => {
                    if let Some((is_fn, start)) = braces.pop() {
                        if is_fn && !called_in_place(t, i + 1) {
                            bodies.push((start, i + 1));
                        }
                    }
                }
                _ => {}
            }
        }
        arrow = c == '>' && i > 0 && t[i - 1] == '=';
        if word.1 > word.0 { prev_word = word; }
        word = (0, 0);
        last_sig = Some(c);
        i += 1;
    }
    bodies.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (a, b) in bodies {
        match merged.last_mut() {
            Some(m) if a <= m.1 => m.1 = m.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    (out, merged)
}

/// (lines, longest line after rstrip) of text split on "\n" as size_counts does (chars)
fn line_stats(t: &[char]) -> (u64, u64) {
    let mut lines = 0u64;
    let mut longest = 0usize;
    let mut start = 0;
    let mut measure = |a: usize, b: usize| {
        let mut e = b;
        while e > a && py_space(t[e - 1]) { e -= 1; }
        longest = longest.max(e - a);
    };
    for (k, &c) in t.iter().enumerate() {
        if c == '\n' {
            measure(start, k);
            lines += 1;
            start = k + 1;
        }
    }
    measure(start, t.len());
    lines += 1;                                       // the part after the last "\n" (possibly "")
    if start == t.len() { lines -= 1; }               // ... not counted when it is ""
    (lines, longest as u64)
}

/// file_counts(text, install_time) in NAMES order (obfuscation_rate 0: the package total computes it); None: declined
pub fn file_counts(text: &str, install_time: bool) -> Option<[u64; 22]> {
    let p = pats();
    let t: Vec<char> = text.chars().collect();
    let big = t.len() > STRUCT_LIMIT;
    let (code_c, bodies) = scan(&t, !big);
    let code: String = code_c.iter().collect();
    let mut c = [0u64; 22];
    let (lines, _) = line_stats(&t);
    c[0] = 1;
    c[1] = lines;
    c[2] = line_stats(&code_c).1;
    c[3] = (c[2] > 1000 && c[1] < 50) as u64;
    let has = |k: usize| p.needs[k].is_match(&code);
    let exec_pos = if has(0) { run(&p.exec, hit_starts(&p.l_exec, &code), &code) } else { vec![] };
    c[5] = exec_pos.len() as u64;
    c[6] = if has(1) { run(&p.decode, hit_starts(&p.l_decode, &code), &code).len() as u64 } else { 0 };
    c[7] = if code_c.len() >= 200 { p.long_blob.find_iter(&code).count() as u64 } else { 0 };
    c[8] = if has(5) { run(&p.obf_ident, hit_starts(&p.l_obf, &code), &code).len() as u64 } else { 0 };
    let mods = memchr::memmem::find_iter(code.as_bytes(), b"child_process").count() as u64;
    let proc_pos = if mods > 0 { run(&p.process_call, process_cands(p, &code), &code) } else { vec![] };
    c[9] = mods + proc_pos.len() as u64;
    let (net_pos, net_mods) = if has(2) {
        (run(&p.network_call, netcall_cands(p, &code), &code),
         run(&p.network_mod, hit_starts(&p.l_netmod, &code), &code).len() as u64)
    } else { (vec![], 0) };
    c[10] = net_mods + net_pos.len() as u64;
    let sens = has(3) || !code.is_ascii() || p.needs_lower.is_match(&code);
    c[11] = if sens { run(&p.sensitive, sens_cands(p, &code)?, &code).len() as u64 } else { 0 };
    c[12] = if has(4) { run(&p.recon, hit_starts(&p.l_recon, &code), &code).len() as u64 } else { 0 };
    c[21] = if !exec_pos.is_empty() { run(&p.chain, hit_starts(&p.l_chain, &code), &code).len() as u64 } else { 0 };
    if install_time {
        for (k, cnt) in [(13, 5), (14, 6), (15, 9), (16, 10), (17, 11)] {
            c[k] = (c[cnt] > 0) as u64;
        }
        c[18] = proc_pos.len() as u64;
        c[19] = net_pos.len() as u64;
        c[20] = exec_pos.len() as u64;
    } else if !big {
        // match positions are bytes of `code`; the bodies are chars
        let ascii = code.is_ascii();
        let to_char: Vec<usize> = if ascii { vec![] } else {
            let mut m = vec![0usize; code.len() + 1];
            let mut ci = 0;
            for (bi, ch) in code.char_indices() {
                for x in &mut m[bi..bi + ch.len_utf8()] { *x = ci; }
                ci += 1;
            }
            m[code.len()] = ci;
            m
        };
        let starts_c: Vec<usize> = bodies.iter().map(|b| b.0).collect();
        let top = |pos: &[usize]| -> u64 {
            pos.iter().filter(|&&b| {
                let x = if ascii { b } else { to_char[b] };
                let k = starts_c.partition_point(|&s| s <= x);
                !(k > 0 && x < bodies[k - 1].1)
            }).count() as u64
        };
        c[18] = top(&proc_pos);
        c[19] = top(&net_pos);
        c[20] = top(&exec_pos);
    }
    Some(c)
}

/// (n_js, code_lines, max_line_len) of size_counts(text)
pub fn size_counts(text: &str) -> (u64, u64, u64) {
    let t: Vec<char> = text.chars().collect();
    let (l, m) = line_stats(&t);
    (1, l, m)
}

/// js_code_features.file_counts of one file, as a dict; None: Python computes this file
#[pyfunction]
pub fn ml_js_counts<'py>(py: Python<'py>, text: &str, install_time: bool) -> PyResult<Option<Bound<'py, pyo3::types::PyDict>>> {
    let r = py.allow_threads(|| file_counts(text, install_time));
    match r {
        None => Ok(None),
        Some(v) => {
            let d = pyo3::types::PyDict::new(py);
            for (k, x) in NAMES.iter().zip(v.iter()) {
                d.set_item(*k, *x)?;
            }
            Ok(Some(d))
        }
    }
}

/// js_code_features.size_counts of one file, as a dict
#[pyfunction]
pub fn ml_js_size<'py>(py: Python<'py>, text: &str) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    let (a, b, c) = py.allow_threads(|| size_counts(text));
    let d = pyo3::types::PyDict::new(py);
    d.set_item("n_js", a)?;
    d.set_item("code_lines", b)?;
    d.set_item("max_line_len", c)?;
    Ok(d)
}
