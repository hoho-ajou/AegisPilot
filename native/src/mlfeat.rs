//! The PyPI model's code features of one .py file (guard/ml/code_features.py `_file_features`), from the file's bytes:
//! the same numbers, computed with the Rust tokenizer and parser instead of Python's `tokenize` and `ast`. A file whose
//! result could differ from Python's is declined (None) and Python computes it: text that is not plain UTF-8 lines
//! (a byte order mark, NUL, line breaks other than \n and \r\n, which `str.splitlines` and the tokenizer count
//! differently), a file over the tokenize limit, a tokenizer error, a tree nested deeper than the walk allows.
//!
//! Patterns are those of code_features.PAT with Python's `\w`, `\s` and `\b` written out ([\p{L}\p{N}_], Python's
//! whitespace, a word boundary by lookaround), so non-ASCII text reads as in `re`.
use crate::pyast::*;
use crate::pylex::{lex, K};
use crate::pyparse::parse_module;
use aho_corasick::{AhoCorasick, MatchKind};
use pyo3::prelude::*;
use std::sync::OnceLock;

const TOKENIZE_LIMIT: usize = 500_000;
/// Rust tree levels walked at most: Python's walk gives up past 200 of its own levels (more nodes per level than here)
const MAX_NEST: u32 = 60;

const W: &str = r"[\p{L}\p{N}_]";
const S: &str = r"[\s\x1c-\x1f]";

fn wb() -> String { format!("(?:(?<={W})(?!{W})|(?<!{W})(?={W}))") }

struct Pats {
    exec: fancy_regex::Regex,
    process: fancy_regex::Regex,
    network: fancy_regex::Regex,
    sensitive: fancy_regex::Regex,
    chain: fancy_regex::Regex,
    decode: AhoCorasick,
    lit_exec: AhoCorasick,
    lit_process: AhoCorasick,
    lit_network: AhoCorasick,
    lit_chain: AhoCorasick,
    lit_sensitive: regex::Regex,
    auto_lit: AhoCorasick,
}

fn ac(lits: &[&str]) -> AhoCorasick {
    AhoCorasick::builder().match_kind(MatchKind::LeftmostFirst).build(lits).unwrap()
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| {
        let b = wb();
        let re = |p: String| fancy_regex::Regex::new(&p).unwrap();
        Pats {
            exec: re(format!(r"(?<![\p{{L}}\p{{N}}_.])(?<!def )(?:exec|eval|compile){S}*\(")),
            process: re(format!(r"{b}subprocess{b}|{b}os\.system{b}|{b}os\.popen{b}|{b}Popen{S}*\(|{b}pty\.spawn{b}")),
            network: re(format!(
                r"(?m){b}urllib{b}|(?<![\p{{L}}\p{{N}}_.])requests\.(?:get|post|put|delete|patch|head|request|Session){b}|^{S}*(?:import|from){S}+requests{b}|{b}socket\.|{b}http\.client{b}|{b}urlopen{b}|{b}httpx{b}|{b}aiohttp{b}")),
            sensitive: re(format!(
                r#"(?i:discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|{b}ngrok{b}|{b}keylog)|\.ssh/|['"][^'"\n]*(?:Login Data|Local State)[^'"\n]*['"]"#)),
            chain: re(format!(
                r"(?<![\p{{L}}\p{{N}}_.])(?:exec|eval){S}*\([^\n]*?(?:b64decode|b32decode|b85decode|fromhex|zlib\.decompress|marshal\.loads|codecs\.decode)")),
            decode: ac(&["b64decode", "b32decode", "a85decode", "zlib.decompress", "marshal.loads", "codecs.decode", "bytes.fromhex"]),
            lit_exec: ac(&["exec", "eval", "compile"]),
            lit_process: ac(&["subprocess", "os.system", "os.popen", "Popen", "pty.spawn"]),
            lit_network: ac(&["urllib", "requests", "socket.", "http.client", "urlopen", "httpx", "aiohttp"]),
            lit_chain: ac(&["exec", "eval"]),
            lit_sensitive: regex::Regex::new(r"(?i:discord|api\.telegram\.org|pastebin\.com|ngrok|keylog)|\.ssh/|Login Data|Local State").unwrap(),
            auto_lit: ac(&["subprocess", "Popen", "popen", "system", "spawn", "execv", "execl", "urllib", "socket", "http",
                           "aiohttp", "urlopen", "requests", "builtins"]),
        }
    })
}

/// str.isspace
fn py_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// every char `re` counts as a word char, and some more (windows may only grow)
fn wordish(c: char) -> bool { c == '_' || c.is_alphanumeric() || (!c.is_ascii() && !py_space(c) && !c.is_control()) }

/// Python's `_count`: windows around the literal hits (line-aligned, wide enough for any match holding the hit),
/// merged, and the pattern counted in each. None: the engine gave up.
fn count_windows(code: &str, lits: &AhoCorasick, re: &fancy_regex::Regex) -> Option<usize> {
    let n = code.len();
    let mut wins: Vec<(usize, usize)> = Vec::new();
    for m in lits.find_iter(code) {
        let mut j = m.start();
        let before = |j: usize| code[..j].chars().next_back();
        while let Some(c) = before(j) { if py_space(c) { j -= c.len_utf8(); } else { break; } }
        while let Some(c) = before(j) { if wordish(c) { j -= c.len_utf8(); } else { break; } }
        while let Some(c) = before(j) { if py_space(c) { j -= c.len_utf8(); } else { break; } }
        let s = code[..j].rfind('\n').map(|k| k + 1).unwrap_or(0);
        let mut e = m.end();
        while let Some(c) = code[e..].chars().next() { if py_space(c) { e += c.len_utf8(); } else { break; } }
        let e = code[e..].find('\n').map(|k| e + k).unwrap_or(n);
        wins.push((s, e));
    }
    count_in(code, wins, re)
}

fn count_in(code: &str, mut wins: Vec<(usize, usize)>, re: &fancy_regex::Regex) -> Option<usize> {
    wins.sort_unstable();
    let mut total = 0;
    let mut cur: Option<(usize, usize)> = None;
    let run = |ws: usize, we: usize| -> Option<usize> {
        let t = &code[..we];
        let mut pos = ws;
        let mut k = 0;
        while pos <= we {
            match re.find_from_pos(t, pos) {
                Ok(Some(m)) => { k += 1; pos = if m.end() > m.start() { m.end() } else { m.end() + 1 }; }
                Ok(None) => break,
                Err(_) => return None,
            }
        }
        Some(k)
    };
    for (s, e) in wins {
        match cur {
            Some((ws, we)) if s <= we => cur = Some((ws, we.max(e))),
            Some((ws, we)) => { total += run(ws, we)?; cur = Some((s, e)); }
            None => cur = Some((s, e)),
        }
    }
    if let Some((ws, we)) = cur { total += run(ws, we)?; }
    Some(total)
}

/// lines as str.splitlines gives them for text whose only line breaks are \n and \r\n
fn lines(t: &str) -> impl Iterator<Item = &str> {
    let body = t.strip_suffix('\n').unwrap_or(t);
    let none = t.is_empty();
    body.split('\n').filter(move |_| !none).map(|l| l.strip_suffix('\r').unwrap_or(l))
}

/// comments and docstrings replaced by spaces (strip_comments_docstrings); None: the tokenizer failed
fn strip(text: &str, fstring_token: bool) -> Option<String> {
    let lx = lex(text, 0, text.len(), false).ok()?;
    let toks = &lx.toks;
    let b = text.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    // comments: a '#' between two tokens runs to the line end
    let mut gap_start = 0usize;
    let scan_gap = |from: usize, to: usize, spans: &mut Vec<(usize, usize)>| {
        let mut i = from;
        while i < to {
            if b[i] == b'#' {
                let s = i;
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' { i += 1; }
                spans.push((s, i));
            } else {
                i += 1;
            }
        }
    };
    for t in toks.iter() {
        let s = t.s as usize;
        if s > gap_start { scan_gap(gap_start, s, &mut spans); }
        gap_start = gap_start.max(t.e as usize);
    }
    if gap_start < b.len() { scan_gap(gap_start, b.len(), &mut spans); }
    // docstrings: a string token that starts a statement and ends it
    for (i, t) in toks.iter().enumerate() {
        if t.k != K::Str { continue; }
        let prev_ok = i == 0 || matches!(toks[i - 1].k, K::Newline | K::Indent | K::Dedent);
        let next_ok = toks.get(i + 1).map_or(true, |n| matches!(n.k, K::Newline | K::End));
        if !(prev_ok && next_ok) { continue; }
        if fstring_token {
            let q = b[t.s as usize..t.e as usize].iter().position(|&c| c == b'\'' || c == b'"').unwrap_or(0);
            if b[t.s as usize..t.s as usize + q].iter().any(|&c| c == b'f' || c == b'F') { continue; }
        }
        spans.push((t.s as usize, t.e as usize));
    }
    if spans.is_empty() { return Some(text.to_string()); }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for (s, e) in spans {
        let s = s.max(at);
        if s >= e { continue; }
        out.push_str(&text[at..s]);
        let seg = &text[s..e];
        let sb = seg.as_bytes();
        for (k, ch) in seg.char_indices() {
            let keep = ch == '\n' || (ch == '\r' && sb.get(k + 1) == Some(&b'\n'));
            out.push(if keep { ch } else { ' ' });
        }
        at = e;
    }
    out.push_str(&text[at..]);
    Some(out)
}

// ---- what runs at import or install time
fn dotted(mut f: &Expr) -> String {
    let mut parts: Vec<&str> = Vec::new();
    while let E::Attribute(v, attr, _) = &f.k { parts.push(attr); f = v; }
    if let E::Name(id, _) = &f.k { parts.push(id); }
    parts.reverse();
    parts.join(".")
}

#[derive(PartialEq, Clone, Copy)]
enum Kind { Exec, Process, Network, Decode }

fn kind(name: &str) -> Option<Kind> {
    if name.is_empty() { return None; }
    let last = name.rsplit('.').next().unwrap_or("");
    if matches!(name, "exec" | "eval" | "compile" | "builtins.exec" | "builtins.eval") { return Some(Kind::Exec); }
    if name.starts_with("subprocess.") || last == "Popen"
        || matches!(name, "os.system" | "os.popen" | "pty.spawn" | "os.execv" | "os.execl" | "os.spawnl") {
        return Some(Kind::Process);
    }
    if ["urllib.", "socket.", "http.client.", "httpx.", "aiohttp."].iter().any(|p| name.starts_with(p))
        || last == "urlopen"
        || (name.starts_with("requests.") && matches!(last, "get" | "post" | "put" | "delete" | "patch" | "head" | "request" | "Session")) {
        return Some(Kind::Network);
    }
    if matches!(last, "b64decode" | "b32decode" | "a85decode" | "b85decode" | "fromhex")
        || matches!(name, "zlib.decompress" | "marshal.loads" | "codecs.decode" | "gzip.decompress" | "bz2.decompress" | "lzma.decompress") {
        return Some(Kind::Decode);
    }
    None
}

fn is_main_guard(test: &Expr) -> bool {
    if let E::Compare(left, _, comps) = &test.k {
        if let E::Name(id, _) = &left.k {
            return id == "__name__" && comps.iter().any(|c| matches!(&c.k, E::Constant(Const::Str(s)) | E::Constant(Const::UStr(s)) if s == "__main__"));
        }
    }
    false
}

struct Walk { is_setup: bool, c: [u64; 4], too_deep: bool }   // auto_process, auto_network, auto_exec, decode_exec_chain

/// a decode call anywhere in an expression (ast.walk)
fn has_decode(e: &Expr) -> bool {
    let mut stack: Vec<&Expr> = vec![e];
    while let Some(x) = stack.pop() {
        if let E::Call(f, _, _) = &x.k { if kind(&dotted(f)) == Some(Kind::Decode) { return true; } }
        let mut args: Vec<&Args> = Vec::new();
        expr_children_ref(x, &mut stack, &mut args);
        for a in args {
            for y in a.posonly.iter().chain(a.args.iter()).chain(a.vararg.iter()).chain(a.kwonly.iter()).chain(a.kwarg.iter()) {
                if let Some(an) = &y.annotation { stack.push(an); }
            }
            stack.extend(a.kw_defaults.iter().flatten());
            stack.extend(a.defaults.iter());
        }
    }
    false
}

impl Walk {
    fn call(&mut self, func: &Expr, args: &[Expr], depth: u32) {
        let k = kind(&dotted(func));
        if self.is_setup || depth == 0 {
            match k {
                Some(Kind::Process) => self.c[0] += 1,
                Some(Kind::Network) => self.c[1] += 1,
                Some(Kind::Exec) => self.c[2] += 1,
                _ => {}
            }
        }
        if k == Some(Kind::Exec) && args.iter().any(has_decode) { self.c[3] += 1; }
    }

    fn expr(&mut self, e: &Expr, depth: u32, nest: u32) {
        if nest > MAX_NEST { self.too_deep = true; return; }
        if let E::Call(func, args, _) = &e.k { self.call(func, args, depth); }
        let cd = if matches!(e.k, E::Lambda(..)) { depth + 1 } else { depth };
        let mut kids: Vec<&Expr> = Vec::new();
        let mut arg_sets: Vec<&Args> = Vec::new();
        // collect, then walk (closures cannot borrow self twice)
        expr_children_ref(e, &mut kids, &mut arg_sets);
        for a in arg_sets { self.args(a, cd, nest + 1); }
        for k in kids { self.expr(k, cd, nest + 1); }
    }

    fn args(&mut self, a: &Args, depth: u32, nest: u32) {
        let mut v: Vec<&Expr> = Vec::new();
        for x in a.posonly.iter().chain(a.args.iter()).chain(a.vararg.iter()).chain(a.kwonly.iter()).chain(a.kwarg.iter()) {
            if let Some(an) = &x.annotation { v.push(an); }
        }
        for d in a.kw_defaults.iter().flatten() { v.push(d); }
        for d in &a.defaults { v.push(d); }
        for x in v { self.expr(x, depth, nest + 1); }
    }

    fn tparams(&mut self, tp: &[TypeParam], depth: u32, nest: u32) {
        for t in tp {
            if let TPK::TypeVar(Some(b)) = &t.k { self.expr(b, depth, nest + 1); }
            if let Some(d) = &t.default { self.expr(d, depth, nest + 1); }
        }
    }

    fn pattern(&mut self, p: &Pattern, depth: u32, nest: u32) {
        if nest > MAX_NEST { self.too_deep = true; return; }
        match &p.k {
            P::Value(e) => self.expr(e, depth, nest + 1),
            P::Singleton(_) | P::Star(_) => {}
            P::Sequence(v) | P::Or(v) => for x in v { self.pattern(x, depth, nest + 1) },
            P::Mapping(k, v, _) => { for x in k { self.expr(x, depth, nest + 1); } for x in v { self.pattern(x, depth, nest + 1); } }
            P::Class(c, a, _, kv) => { self.expr(c, depth, nest + 1); for x in a.iter().chain(kv.iter()) { self.pattern(x, depth, nest + 1); } }
            P::As(x, _) => if let Some(x) = x { self.pattern(x, depth, nest + 1) },
        }
    }

    fn body(&mut self, b: &[Stmt], depth: u32, nest: u32) { for s in b { self.stmt(s, depth, nest + 1); } }

    fn stmt(&mut self, s: &Stmt, depth: u32, nest: u32) {
        if nest > MAX_NEST { self.too_deep = true; return; }
        let n1 = nest + 1;
        match &s.k {
            S::FunctionDef(f) => {
                let d = depth + 1;
                for x in &f.decorators { self.expr(x, d, n1); }
                self.args(&f.args, d, n1);
                if let Some(r) = &f.returns { self.expr(r, d, n1); }
                self.tparams(&f.type_params, d, n1);
                self.body(&f.body, d, n1);
            }
            S::ClassDef(c) => {
                for x in c.decorators.iter().chain(c.bases.iter()) { self.expr(x, depth, n1); }
                for k in &c.keywords { self.expr(&k.value, depth, n1); }
                self.tparams(&c.type_params, depth, n1);
                self.body(&c.body, depth, n1);
            }
            S::Return(e) => if let Some(e) = e { self.expr(e, depth, n1) },
            S::Delete(v) => for x in v { self.expr(x, depth, n1) },
            S::Assign(t, v) => { for x in t { self.expr(x, depth, n1); } self.expr(v, depth, n1); }
            S::TypeAlias(a, tp, v) => { self.expr(a, depth, n1); self.tparams(tp, depth, n1); self.expr(v, depth, n1); }
            S::AugAssign(a, _, b) => { self.expr(a, depth, n1); self.expr(b, depth, n1); }
            S::AnnAssign(a, b, c, _) => { self.expr(a, depth, n1); self.expr(b, depth, n1); if let Some(c) = c { self.expr(c, depth, n1); } }
            S::For { target, iter, body, orelse, .. } => {
                self.expr(target, depth, n1); self.expr(iter, depth, n1); self.body(body, depth, n1); self.body(orelse, depth, n1);
            }
            S::While(t, b, o) => { self.expr(t, depth, n1); self.body(b, depth, n1); self.body(o, depth, n1); }
            S::If(t, b, o) => {
                self.expr(t, depth, n1);
                let bd = if is_main_guard(t) { depth + 1 } else { depth };
                self.body(b, bd, n1);
                self.body(o, depth, n1);
            }
            S::With { items, body, .. } => {
                for it in items { self.expr(&it.ctx, depth, n1); if let Some(v) = &it.vars { self.expr(v, depth, n1); } }
                self.body(body, depth, n1);
            }
            S::Match(subj, cases) => {
                self.expr(subj, depth, n1);
                for c in cases {
                    self.pattern(&c.pattern, depth, n1);
                    if let Some(g) = &c.guard { self.expr(g, depth, n1); }
                    self.body(&c.body, depth, n1);
                }
            }
            S::Raise(a, b) => { for x in [a, b].into_iter().flatten() { self.expr(x, depth, n1); } }
            S::Try { body, handlers, orelse, finalbody, .. } => {
                self.body(body, depth, n1);
                for h in handlers { if let Some(t) = &h.typ { self.expr(t, depth, n1); } self.body(&h.body, depth, n1); }
                self.body(orelse, depth, n1);
                self.body(finalbody, depth, n1);
            }
            S::Assert(a, b) => { self.expr(a, depth, n1); if let Some(b) = b { self.expr(b, depth, n1); } }
            S::Expr(e) => self.expr(e, depth, n1),
            S::Import(_) | S::ImportFrom(..) | S::Global(_) | S::Nonlocal(_) | S::Pass | S::Break | S::Continue => {}
        }
    }
}

fn expr_children_ref<'a>(e: &'a Expr, kids: &mut Vec<&'a Expr>, args: &mut Vec<&'a Args>) {
    match &e.k {
        E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => kids.extend(v.iter()),
        E::NamedExpr(a, b) | E::BinOp(a, _, b) => { kids.push(a); kids.push(b); }
        E::UnaryOp(_, a) | E::Await(a) | E::YieldFrom(a) | E::Starred(a, _) | E::Attribute(a, _, _) => kids.push(a),
        E::Lambda(a, body) => { args.push(a); kids.push(body); }
        E::IfExp(a, b, c) => { kids.push(a); kids.push(b); kids.push(c); }
        E::Dict(k, v) => { kids.extend(k.iter().flatten()); kids.extend(v.iter()); }
        E::ListComp(a, cs) | E::SetComp(a, cs) | E::GeneratorExp(a, cs) => { kids.push(a); comps_ref(cs, kids); }
        E::DictComp(a, b, cs) => { kids.push(a); kids.push(b); comps_ref(cs, kids); }
        E::Yield(a) => if let Some(a) = a { kids.push(a) },
        E::Compare(a, _, v) => { kids.push(a); kids.extend(v.iter()); }
        E::Call(func, a, kw) => { kids.push(func); kids.extend(a.iter()); kids.extend(kw.iter().map(|k| &k.value)); }
        E::FormattedValue(v, _, spec) => { kids.push(v); if let Some(s) = spec { kids.push(s); } }
        E::Subscript(a, b, _) => { kids.push(a); kids.push(b); }
        E::Slice(a, b, c) => kids.extend([a, b, c].into_iter().flatten().map(|x| &**x)),
        E::Constant(_) | E::Name(..) => {}
    }
}

fn comps_ref<'a>(cs: &'a [Comp], kids: &mut Vec<&'a Expr>) {
    for c in cs { kids.push(&c.target); kids.push(&c.iter); kids.extend(c.ifs.iter()); }
}

/// auto_needed (code_features._auto_needed)
fn auto_needed(code: &str) -> bool {
    if pats().auto_lit.is_match(code) { return true; }
    let b = code.as_bytes();
    for m in pats().lit_exec.find_iter(code) {
        let (i, j) = (m.start(), m.end());
        let pre_ok = i == 0 || { let c = code[..i].chars().next_back().unwrap(); !(c == '_' || c == '.' || c.is_alphanumeric()) };
        let post_ok = j == b.len() || { let c = code[j..].chars().next().unwrap(); !(c == '_' || c.is_alphanumeric()) };
        if pre_ok && post_ok { return true; }
    }
    false
}

/// [auto_process, auto_network, auto_exec, decode_exec_chain]; None: declined
fn auto_features(code: &str, is_setup: bool) -> Option<[u64; 4]> {
    if code.is_ascii() && !auto_needed(code) { return Some([0; 4]); }
    let parsed = parse_module(code);
    if let Err(e) = &parsed { if e.msg.contains("nested") { return None; } }
    if let Ok(tree) = parsed {
        let mut w = Walk { is_setup, c: [0; 4], too_deep: false };
        for s in &tree { w.stmt(s, 0, 1); }
        if w.too_deep { return None; }
        return Some(w.c);
    }
    // the unindented lines, joined by a separator no pattern matches across
    let top: Vec<&str> = lines(code).filter(|l| is_setup || (!l.starts_with([' ', '\t']) && l.chars().any(|c| !py_space(c)))).collect();
    let top = top.join("\n\0\n");
    let p = pats();
    let mut c = [0u64; 4];
    c[0] = count_windows(&top, &p.lit_process, &p.process)? as u64;
    c[1] = count_windows(&top, &p.lit_network, &p.network)? as u64;
    c[2] = count_windows(&top, &p.lit_exec, &p.exec)? as u64;
    c[3] = count_windows(code, &p.lit_chain, &p.chain)? as u64;
    Some(c)
}

/// Python's bytes.decode("utf-8", "ignore")
fn decode_ignore(mut b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => { out.push_str(s); return out; }
            Err(e) => {
                let ok = e.valid_up_to();
                out.push_str(unsafe { std::str::from_utf8_unchecked(&b[..ok]) });
                match e.error_len() {
                    Some(n) => b = &b[ok + n..],
                    None => return out,
                }
            }
        }
    }
}

pub const NAMES: [&str; 19] = ["n_py", "code_lines", "max_line_len", "exec_cnt", "decode_cnt", "long_blob_cnt", "process_cnt",
    "network_cnt", "sensitive_cnt", "setup_exec", "setup_decode", "setup_process", "setup_network", "setup_sensitive",
    "install_hook", "auto_process", "auto_network", "auto_exec", "decode_exec_chain"];

pub fn file_features(data: &[u8], is_setup: bool, fstring_token: bool) -> Option<[u64; 19]> {
    let text = decode_ignore(data);
    if text.starts_with('\u{feff}') || text.contains(['\0', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}']) {
        return None;
    }
    let tb = text.as_bytes();
    if tb.iter().enumerate().any(|(i, &c)| c == b'\r' && tb.get(i + 1) != Some(&b'\n')) { return None; }
    if text.chars().count() > TOKENIZE_LIMIT { return None; }
    let code = strip(&text, fstring_token)?;
    // re's IGNORECASE also pairs i with U+0130 / U+0131, the regex crate does not
    if !code.is_ascii() && code.contains(['\u{130}', '\u{131}']) { return None; }
    let p = pats();
    let mut f = [0u64; 19];
    f[0] = 1;
    f[1] = lines(&text).count() as u64;
    f[2] = lines(&code).map(|l| l.trim_end_matches(py_space).chars().count()).max().unwrap_or(0) as u64;
    let exec = count_windows(&code, &p.lit_exec, &p.exec)? as u64;
    let decode = p.decode.find_iter(&code).count() as u64;
    let process = count_windows(&code, &p.lit_process, &p.process)? as u64;
    let network = count_windows(&code, &p.lit_network, &p.network)? as u64;
    // sensitive: every match lies on one line and holds one of these strings (case-insensitive part included)
    let sensitive = {
        let mut wins = Vec::new();
        for m in p.lit_sensitive.find_iter(&code) {
            let s = code[..m.start()].rfind('\n').map(|k| k + 1).unwrap_or(0);
            let e = code[m.end()..].find('\n').map(|k| m.end() + k).unwrap_or(code.len());
            wins.push((s, e));
        }
        count_in(&code, wins, &p.sensitive)? as u64
    };
    f[3] = exec; f[4] = decode; f[6] = process; f[7] = network; f[8] = sensitive;
    f[5] = if code.chars().count() >= 200 {
        let mut n = 0u64;
        let mut run = 0usize;
        for &c in code.as_bytes() {
            if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-') { run += 1; } else {
                if run >= 200 { n += 1; }
                run = 0;
            }
        }
        if run >= 200 { n += 1; }
        n
    } else { 0 };
    let auto = auto_features(&code, is_setup)?;
    f[15..19].copy_from_slice(&auto);
    if is_setup {
        f[9] = (exec > 0) as u64; f[10] = (decode > 0) as u64; f[11] = (process > 0) as u64;
        f[12] = (network > 0) as u64; f[13] = (sensitive > 0) as u64;
        f[14] = code.contains("cmdclass") as u64;
    }
    Some(f)
}

/// code_features._file_features of one file's bytes, as a dict; None: Python computes this file.
/// fstring_token: the running Python (3.12+) tokenizes f-strings apart, so an f-string is never a docstring.
#[pyfunction]
pub fn ml_file_features<'py>(py: Python<'py>, data: &[u8], is_setup: bool, fstring_token: bool) -> PyResult<Option<Bound<'py, pyo3::types::PyDict>>> {
    let r = py.allow_threads(|| file_features(data, is_setup, fstring_token));
    match r {
        None => Ok(None),
        Some(v) => {
            let d = pyo3::types::PyDict::new(py);
            for (k, x) in NAMES.iter().zip(v.iter()) {
                if (9..15).contains(&NAMES.iter().position(|n| n == k).unwrap()) && !is_setup { continue; }
                d.set_item(*k, *x)?;
            }
            Ok(Some(d))
        }
    }
}
