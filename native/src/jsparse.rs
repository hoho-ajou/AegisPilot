//! behavior/js.py Parser in Rust: the same nodes, as Rust data (jsast.rs; js_parse gives them as js.py's tuples).
//! Written to follow js.py line by line (its error recovery included). Declined (None: js.py parses the file) when
//! js.py could behave in a way this does not model: nesting deep enough that Python's recursion limit could cut in, a
//! token index past the end (an IndexError js.py does not recover from), a template token's value inside a node, a
//! token whose value is not text where a name is taken from it.
use crate::jsast::{op, Body, Class, Func, Lit, ToPy, N, P};
use crate::jslex::{lex_tokens, Tok, V};
use crate::jstr::JStr;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString};
use std::collections::HashMap;
use std::rc::Rc;

const MAX_PARSE_DEPTH: i64 = 150;
const STMT_KEYWORDS: &[&str] = &["var", "let", "const", "if", "for", "while", "do", "return", "throw", "try", "switch",
    "break", "continue", "function", "class", "import", "export", "debugger", "with"];
const ASSIGN: &[&str] = &["=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="];

fn binary_prec(op: &str) -> Option<i64> {
    Some(match op {
        "??" | "||" => 4, "&&" => 5, "|" => 6, "^" => 7, "&" => 8, "==" | "!=" | "===" | "!==" => 9,
        "<" | ">" | "<=" | ">=" | "instanceof" | "in" => 10, "<<" | ">>" | ">>>" => 11, "+" | "-" => 12,
        "*" | "/" | "%" => 13, "**" => 14, _ => return None,
    })
}

enum Er { Parse, Index, Bail }
type R<T> = Result<T, Er>;

/// a token as the parser reads it
pub(crate) struct PT {
    t: &'static str,
    s: Option<String>,           // name / str / punc: its text (a lone surrogate as U+FFFD: it never equals a keyword)
    js: Option<JStr>,            // the same text, exact
    v: V,
    pos: usize,
    nl: bool,
    esc: bool,
}

fn pt(t: &Tok) -> PT {
    let (s, js) = match &t.v {
        V::S(v) => {
            let j = JStr::from_cps(v);
            (Some(j.to_string_lossy()), Some(j))
        }
        _ => (None, None),
    };
    PT { t: t.t, s, js, v: t.v.clone(), pos: t.pos, nl: t.nl, esc: t.esc }
}

/// the value js.py's _num gives a number token's text: computed here for plain ASCII forms, by js._num otherwise
pub(crate) fn num_value(py: Python<'_>, num: Option<&Bound<'_, PyAny>>, v: &[u32]) -> Option<Lit> {
    if v.iter().all(|&c| c < 128) {
        let t: String = v.iter().filter(|&&c| c != b'_' as u32).map(|&c| c as u8 as char).collect();
        let t = t.trim_end_matches('n');
        if let Some(l) = num_ascii(t) {
            return Some(l);
        }
    }
    let num = num?;
    let txt: String = v.iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}')).collect();
    let r = num.call1((txt,)).ok()?;
    lit_of_py(py, &r)
}

pub(crate) fn lit_of_py(_py: Python<'_>, r: &Bound<'_, PyAny>) -> Option<Lit> {
    if let Ok(f) = r.downcast::<pyo3::types::PyFloat>() {
        return Some(Lit::Float(f.value()));
    }
    if r.is_instance_of::<pyo3::types::PyBool>() {
        return None;
    }
    if r.is_instance_of::<pyo3::types::PyInt>() {
        return Some(match r.extract::<i64>() {
            Ok(i) => Lit::Int(i),
            Err(_) => Lit::Obj(Rc::new(r.clone().unbind())),
        });
    }
    None
}

fn num_ascii(t: &str) -> Option<Lit> {
    let b = t.as_bytes();
    let radix = |digits: &str, r: u32| -> Option<Lit> {
        if digits.is_empty() {
            return Some(Lit::Float(f64::NAN));                  // int("", r): ValueError -> nan
        }
        let mut acc: i64 = 0;
        for ch in digits.chars() {
            let d = ch.to_digit(r)? as i64;
            acc = acc.checked_mul(r as i64)?.checked_add(d)?;
        }
        Some(Lit::Int(acc))
    };
    if b.len() >= 2 && b[0] == b'0' {
        match b[1] {
            b'x' | b'X' => return radix(&t[2..], 16),
            b'b' | b'B' => return radix(&t[2..], 2),
            b'o' | b'O' => return radix(&t[2..], 8),
            _ => {}
        }
        if b[1..].iter().all(|c| (b'0'..=b'7').contains(c)) {
            return radix(&t[1..], 8);
        }
    }
    // float(t): t is digits, '.', exponent here (the lexer's number syntax)
    if !b.iter().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) || b.is_empty() {
        return None;
    }
    let f: f64 = match t.parse() {
        Ok(f) => f,
        Err(_) => return Some(Lit::Float(f64::NAN)),
    };
    if f.is_finite() && f.trunc() == f && f.abs() < 9007199254740992.0 && !t.contains('.') && !t.contains('e') && !t.contains('E') {
        return Some(Lit::Int(f as i64));
    }
    Some(Lit::Float(f))
}

/// js._num_str(n) of a number literal
pub(crate) fn lit_num_str(py: Python<'_>, l: &Lit) -> Option<JStr> {
    match l {
        Lit::Int(i) => Some(JStr::from_str(&i.to_string())),
        Lit::Float(f) => Some(JStr::from_str(&crate::jsval::num_str_f(*f))),
        Lit::Obj(o) => {
            let s = o.bind(py).str().ok()?;
            JStr::from_py(&s).ok()
        }
        _ => None,
    }
}

struct Ctx<'py> {
    py: Python<'py>,
    num: Option<Bound<'py, PyAny>>,
    limit: usize,
}

fn rc(n: N) -> R<P> {
    Ok(Rc::new(n))
}

impl<'py> Ctx<'py> {
    /// a token's text value (js.py Tok.v of a name / str / punc token); any other value: declined
    fn tvs(&self, t: &PT) -> R<JStr> {
        match &t.js {
            Some(s) => Ok(s.clone()),
            None => Err(Er::Bail),
        }
    }
    fn num(&self, t: &PT) -> R<Lit> {
        match &t.v {
            V::Num(v) => num_value(self.py, self.num.as_ref(), v).ok_or(Er::Bail),
            _ => Err(Er::Bail),
        }
    }
}

struct Pp<'a, 'py> {
    toks: &'a [PT],
    i: usize,
    no_in: bool,
    depth: i64,
    m: HashMap<usize, usize>,
    rd: usize,
    c: &'a Ctx<'py>,
    chain: usize,
}

/// Links of left-nested chains (`a+a+...`, `a.b.c...`, `f()()...`) along one path of the tree. The loop that reads a chain
/// does not recurse, but each link is one level of the tree the walkers recurse over: past this the file is given back
/// (Er::Bail) instead of a tree deep enough to overflow the stack (a 20 KB file crashed a 2 MB thread).
const MAX_CHAIN: usize = 2500;

macro_rules! enter {
    ($s:ident) => {
        $s.rd += 1;
        if $s.rd + 8 >= $s.c.limit { return Err(Er::Bail); }
    };
}

impl<'a, 'py> Pp<'a, 'py> {
    fn new(toks: &'a [PT], rd: usize, c: &'a Ctx<'py>) -> Self {
        let mut m = HashMap::new();
        let mut stack: Vec<usize> = vec![];
        for (k, t) in toks.iter().enumerate() {
            if t.t != "punc" { continue; }
            let v = t.s.as_deref().unwrap_or("");
            if v == "(" || v == "[" || v == "{" {
                stack.push(k);
            } else if (v == ")" || v == "]" || v == "}") && !stack.is_empty() {
                let o = stack.pop().unwrap();
                let ov = toks[o].s.as_deref().unwrap_or("");
                let oi = "([{".find(ov).unwrap();
                let ci = ")]}".find(v).unwrap();
                if oi == ci { m.insert(o, k); } else { stack.clear(); }
            }
        }
        Pp { toks, i: 0, no_in: false, depth: 0, m, rd, c, chain: 0 }
    }
    fn cx(&self) -> &'a Ctx<'py> { self.c }
    fn tok(&self) -> R<&'a PT> { self.toks.get(self.i).ok_or(Er::Index) }
    fn peek(&self) -> &'a PT { &self.toks[(self.i + 1).min(self.toks.len() - 1)] }
    fn sv(t: &PT) -> Option<&str> { t.s.as_deref() }
    fn is_(&self, v: &str) -> R<bool> {
        let t = self.tok()?;
        Ok(Self::sv(t) == Some(v) && (t.t == "punc" || t.t == "name"))
    }
    fn is_t(&self, v: &str, ty: &str) -> R<bool> {
        let t = self.tok()?;
        Ok(Self::sv(t) == Some(v) && t.t == ty)
    }
    fn eat(&mut self, v: &str) -> R<bool> {
        if self.is_(v)? { self.i += 1; return Ok(true); }
        Ok(false)
    }
    fn expect(&mut self, v: &str) -> R<()> { if !self.eat(v)? { return Err(Er::Parse); } Ok(()) }
    fn next(&mut self) -> R<&'a PT> {
        let t = self.toks.get(self.i).ok_or(Er::Index)?;
        if t.t != "eof" { self.i += 1; }
        Ok(t)
    }
    fn semi(&mut self) -> R<()> { self.eat(";")?; Ok(()) }
    fn peek_in(&self, vs: &[&str]) -> bool { Self::sv(self.peek()).map(|v| vs.contains(&v)).unwrap_or(false) }
    fn tok_in(&self, vs: &[&str]) -> R<bool> { Ok(Self::sv(self.tok()?).map(|v| vs.contains(&v)).unwrap_or(false)) }

    // ------------------------------------------------------------------ statements
    fn program(&mut self) -> R<Vec<P>> {
        let mut out = vec![];
        while self.tok()?.t != "eof" {
            if self.is_("}")? { self.i += 1; continue; }
            out.extend(self.stmt_safe()?);
        }
        Ok(out)
    }

    fn stmt_safe(&mut self) -> R<Vec<P>> {
        enter!(self);
        let start = self.i;
        let rd0 = self.rd - 1;
        let r = self.statement();
        self.rd = rd0;
        match r {
            Ok(n) => Ok(vec![n]),
            Err(Er::Parse) | Err(Er::Index) => {
                self.depth = 0;
                self.no_in = false;
                self.recover(start)?;
                Ok(vec![])
            }
            Err(e) => Err(e),
        }
    }

    fn recover(&mut self, start: usize) -> R<()> {
        if self.i <= start { self.i = start; }
        while self.tok()?.t != "eof" {
            let t = self.tok()?;
            let v = Self::sv(t).unwrap_or("\u{0}");
            if t.t == "punc" && (v == "(" || v == "[" || v == "{") && self.m.contains_key(&self.i) {
                self.i = self.m[&self.i] + 1;
                continue;
            }
            if t.t == "punc" && v == ";" { self.i += 1; break; }
            if t.t == "punc" && v == "}" { break; }
            if self.i > start && t.nl && t.t == "name" && STMT_KEYWORDS.contains(&v) { break; }
            self.i += 1;
        }
        if self.i <= start { self.i = start + 1; }
        Ok(())
    }

    fn block(&mut self) -> R<Body> {
        enter!(self);
        self.expect("{")?;
        let mut out = vec![];
        while !self.is_("}")? && self.tok()?.t != "eof" { out.extend(self.stmt_safe()?); }
        self.expect("}")?;
        self.rd -= 1;
        Ok(Rc::new(out))
    }

    fn statement(&mut self) -> R<P> {
        enter!(self);
        let r = self.statement_();
        self.rd -= 1;
        r
    }

    fn statement_(&mut self) -> R<P> {
        let t = self.tok()?;
        let pos = t.pos;
        let c = self.cx();
        if t.t == "punc" {
            if Self::sv(t) == Some("{") { let b = self.block()?; return rc(N::Block(pos, b)); }
            if Self::sv(t) == Some(";") { self.i += 1; return rc(N::Empty(pos)); }
        }
        if t.t == "name" && !t.esc {
            let v = Self::sv(t).unwrap_or("");
            if v == "var" || v == "const" || (v == "let" && self.peek().t == "name") || (v == "let" && self.peek_in(&["[", "{"])) {
                self.i += 1;
                let (dpos, decls) = self.declarations()?;
                self.semi()?;
                return rc(N::Var(dpos, decls, JStr::from_str(v)));
            }
            if v == "function" || (v == "async" && Self::sv(self.peek()) == Some("function") && !self.peek().nl) {
                let f = self.function()?;
                return rc(N::FunDecl(pos, f));
            }
            if v == "class" { let k = self.class_()?; return rc(N::ClassDecl(pos, k)); }
            if v == "if" {
                self.i += 1;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                let cons = self.statement()?;
                let mut alt = None;
                if self.eat("else")? { alt = Some(self.statement()?); }
                return rc(N::If(pos, test, cons, alt));
            }
            if v == "for" { return self.for_(); }
            if v == "while" {
                self.i += 1;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                let body = self.statement()?;
                return rc(N::Loop(pos, None, Some(test), None, body, false));
            }
            if v == "do" {
                self.i += 1;
                let body = self.statement()?;
                self.expect("while")?;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                self.semi()?;
                return rc(N::Loop(pos, None, Some(test), None, body, true));
            }
            if v == "return" || v == "throw" {
                self.i += 1;
                let mut e = None;
                let tk = self.tok()?;
                if !(self.is_(";")? || self.is_("}")? || tk.t == "eof" || tk.nl) { e = Some(self.expression()?); }
                self.semi()?;
                return rc(if v == "return" { N::Return(pos, e) } else { N::Throw(pos, e) });
            }
            if v == "break" || v == "continue" {
                self.i += 1;
                let mut label = None;
                let tk = self.tok()?;
                if tk.t == "name" && !tk.nl { let n = self.next()?; label = Some(c.tvs(n)?); }
                self.semi()?;
                return rc(if v == "break" { N::Break(pos, label) } else { N::Continue(pos, label) });
            }
            if v == "try" {
                self.i += 1;
                let body = self.block()?;
                let mut param = None;
                let mut handler = Rc::new(vec![]);
                let mut fin = Rc::new(vec![]);
                if self.eat("catch")? {
                    if self.eat("(")? { param = Some(self.binding()?); self.expect(")")?; }
                    handler = self.block()?;
                }
                if self.eat("finally")? { fin = self.block()?; }
                return rc(N::Try(pos, body, param, handler, fin));
            }
            if v == "switch" {
                self.i += 1;
                self.expect("(")?;
                let disc = self.expression()?;
                self.expect(")")?;
                self.expect("{")?;
                let mut cases = vec![];
                while !self.is_("}")? && self.tok()?.t != "eof" {
                    let test = if self.eat("case")? { Some(self.expression()?) } else { self.expect("default")?; None };
                    self.expect(":")?;
                    let mut body = vec![];
                    while !(self.is_("case")? || self.is_("default")? || self.is_("}")?) && self.tok()?.t != "eof" {
                        body.extend(self.stmt_safe()?);
                    }
                    cases.push((test, Rc::new(body)));
                }
                self.expect("}")?;
                return rc(N::Switch(pos, disc, cases));
            }
            if v == "import" && !self.peek_in(&["(", "."]) { return self.import_(); }
            if v == "export" { return self.export_(); }
            if v == "with" {
                self.i += 1;
                self.expect("(")?;
                let obj = self.expression()?;
                self.expect(")")?;
                let e = rc(N::Expr(pos, obj))?;
                let s = self.statement()?;
                return rc(N::Block(pos, Rc::new(vec![e, s])));
            }
            if v == "debugger" { self.i += 1; self.semi()?; return rc(N::Empty(pos)); }
            if Self::sv(self.peek()) == Some(":") && self.peek().t == "punc" && !["true", "false", "null", "this"].contains(&v) {
                self.i += 2;
                return self.statement();
            }
        }
        let e = self.expression()?;
        self.semi()?;
        rc(N::Expr(pos, e))
    }

    fn declarations(&mut self) -> R<(usize, Vec<(P, Option<P>)>)> {
        enter!(self);
        let pos = self.tok()?.pos;
        let mut decls = vec![];
        loop {
            let pat = self.binding()?;
            let mut init = None;
            if self.eat("=")? { init = Some(self.assign()?); }
            decls.push((pat, init));
            if !self.eat(",")? { break; }
        }
        self.rd -= 1;
        Ok((pos, decls))
    }

    fn for_(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.i += 1;
        self.eat("await")?;
        self.expect("(")?;
        let mut init = None;
        if !self.is_(";")? {
            self.no_in = true;
            let tk = self.tok()?;
            if tk.t == "name" && ["var", "let", "const"].contains(&Self::sv(tk).unwrap_or("")) && !self.peek_in(&["in", "of", "="]) {
                let kind = c.tvs(self.next()?)?;
                let pat = self.binding()?;
                if self.tok_in(&["of", "in"])? && self.tok()?.t == "name" {
                    let how_t = self.next()?;
                    let how = Self::sv(how_t).unwrap_or("").to_string();
                    self.no_in = false;
                    let it = if how == "of" { self.assign()? } else { self.expression()? };
                    self.expect(")")?;
                    let body = self.statement()?;
                    self.no_in = false;
                    self.rd -= 1;
                    return rc(N::ForOf(pos, JStr::from_str(&how), pat, it, body, Some(kind)));
                }
                let mut decls = vec![];
                let init_v = if self.eat("=")? { Some(self.assign()?) } else { None };
                decls.push((pat, init_v));
                while self.eat(",")? {
                    let p2 = self.binding()?;
                    let iv = if self.eat("=")? { Some(self.assign()?) } else { None };
                    decls.push((p2, iv));
                }
                init = Some(rc(N::Var(pos, decls, kind))?);
            } else {
                let e = self.expression()?;
                if self.tok_in(&["of", "in"])? && self.tok()?.t == "name" {
                    let kt = self.next()?;
                    let kind = Self::sv(kt).unwrap_or("").to_string();
                    self.no_in = false;
                    let it = if kind == "of" { self.assign()? } else { self.expression()? };
                    self.expect(")")?;
                    let pat = self.to_pattern(&e)?;
                    let body = self.statement()?;
                    self.no_in = false;
                    self.rd -= 1;
                    return rc(N::ForOf(pos, JStr::from_str(&kind), pat, it, body, None));
                }
                init = Some(rc(N::Expr(pos, e))?);
            }
            self.no_in = false;
        }
        self.expect(";")?;
        let test = if self.is_(";")? { None } else { Some(self.expression()?) };
        self.expect(";")?;
        let update = if self.is_(")")? { None } else { Some(self.expression()?) };
        self.expect(")")?;
        let body = self.statement()?;
        self.rd -= 1;
        rc(N::Loop(pos, init, test, update, body, false))
    }

    fn import_(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.i += 1;
        let mut specs = vec![];
        if self.tok()?.t == "str" {
            let m = c.tvs(self.next()?)?;
            self.semi()?;
            self.rd -= 1;
            return rc(N::Import(pos, m, specs));
        }
        let tk = self.tok()?;
        if tk.t == "name" && Self::sv(tk) != Some("from") && !self.is_("{")? && !self.is_("*")? {
            if Self::sv(tk) == Some("type") && self.peek().t == "name" && Self::sv(self.peek()) != Some("from") { self.i += 1; }
            let n = c.tvs(self.next()?)?;
            specs.push((n, JStr::from_str("default")));
            self.eat(",")?;
        }
        if self.eat("*")? {
            self.expect("as")?;
            let n = c.tvs(self.next()?)?;
            specs.push((n, JStr::from_str("*")));
        }
        if self.eat("{")? {
            while !self.is_("}")? && self.tok()?.t != "eof" {
                let imported = c.tvs(self.next()?)?;
                let mut local = imported.clone();
                if self.eat("as")? { local = c.tvs(self.next()?)?; }
                specs.push((local, imported));
                if !self.eat(",")? { break; }
            }
            self.expect("}")?;
        }
        self.expect("from")?;
        if self.tok()?.t != "str" { return Err(Er::Parse); }
        let m = c.tvs(self.next()?)?;
        if self.is_("assert")? || self.is_("with")? { self.i += 1; self.primary()?; }
        self.semi()?;
        self.rd -= 1;
        rc(N::Import(pos, m, specs))
    }

    fn export_(&mut self) -> R<P> {
        enter!(self);
        let r = self.export__();
        self.rd -= 1;
        r
    }

    fn export__(&mut self) -> R<P> {
        let pos = self.tok()?.pos;
        self.i += 1;
        if self.eat("default")? {
            if self.is_("function")? || (self.is_("async")? && Self::sv(self.peek()) == Some("function")) {
                let f = self.function()?;
                return rc(N::FunDecl(pos, f));
            }
            if self.is_("class")? { let k = self.class_()?; return rc(N::ClassDecl(pos, k)); }
            let e = self.assign()?;
            self.semi()?;
            return rc(N::Expr(pos, e));
        }
        if self.is_("*")? || self.is_("{")? {
            if self.eat("{")? {
                while !self.is_("}")? && self.tok()?.t != "eof" { self.i += 1; }
                self.expect("}")?;
            } else {
                self.i += 1;
                if self.eat("as")? { self.i += 1; }
            }
            let mut m: Option<&PT> = None;
            if self.eat("from")? { m = Some(self.next()?); }
            self.semi()?;
            // ("import", pos, mod, []) if mod else ("empty", pos): a falsy value ("" / 0 / None) is "empty"
            return match m {
                None => rc(N::Empty(pos)),
                Some(t) => match &t.v {
                    V::Eof => rc(N::Empty(pos)),
                    V::S(_) => {
                        let s = self.cx().tvs(t)?;
                        if s.is_empty() { rc(N::Empty(pos)) } else { rc(N::Import(pos, s, vec![])) }
                    }
                    V::Num(_) => match self.cx().num(t)? {
                        Lit::Int(0) => rc(N::Empty(pos)),
                        Lit::Float(f) if f == 0.0 => rc(N::Empty(pos)),
                        _ => Err(Er::Bail),
                    },
                    _ => Err(Er::Bail),
                },
            };
        }
        self.statement()
    }

    // ------------------------------------------------------------------ patterns
    fn binding(&mut self) -> R<P> {
        enter!(self);
        let r = self.binding_();
        self.rd -= 1;
        r
    }

    fn binding_(&mut self) -> R<P> {
        let c = self.cx();
        let t = self.tok()?;
        if t.t == "name" {
            self.i += 1;
            let v = c.tvs(t)?;
            return rc(N::PName(v));
        }
        if self.eat("[")? {
            let mut elems = vec![];
            while !self.is_("]")? && self.tok()?.t != "eof" {
                if self.is_(",")? { self.i += 1; elems.push(None); continue; }
                if self.eat("...")? {
                    let b = self.binding()?;
                    elems.push(Some(rc(N::PRest(b))?));
                } else {
                    let mut b = self.binding()?;
                    if self.eat("=")? { let d = self.assign()?; b = rc(N::PDef(b, d))?; }
                    elems.push(Some(b));
                }
                if !self.eat(",")? { break; }
            }
            self.expect("]")?;
            return rc(N::PArr(elems));
        }
        if self.eat("{")? {
            let mut props = vec![];
            let mut rest = None;
            while !self.is_("}")? && self.tok()?.t != "eof" {
                if self.eat("...")? {
                    rest = Some(self.binding()?);
                } else {
                    let key = self.prop_key()?;
                    let mut sub = if self.eat(":")? {
                        self.binding()?
                    } else {
                        let nm = match &*key { N::Str(_, s, _) => s.clone(), _ => JStr::from_str("_") };
                        rc(N::PName(nm))?
                    };
                    if self.eat("=")? { let d = self.assign()?; sub = rc(N::PDef(sub, d))?; }
                    props.push((key, sub));
                }
                if !self.eat(",")? { break; }
            }
            self.expect("}")?;
            return rc(N::PObj(props, rest));
        }
        Err(Er::Parse)
    }

    fn to_pattern(&mut self, e: &P) -> R<P> {
        enter!(self);
        let r = self.to_pattern_(e);
        self.rd -= 1;
        r
    }

    fn to_pattern_(&mut self, e: &P) -> R<P> {
        match &**e {
            N::Name(_, n, _) => rc(N::PName(n.clone())),
            N::Member(..) => rc(N::PMember(e.clone())),
            N::Arr(_, items) => {
                let mut out = vec![];
                for x in items {
                    if let N::Spread(_, inner) = &**x {
                        let p = self.to_pattern(inner)?;
                        out.push(Some(rc(N::PRest(p))?));
                    } else {
                        out.push(Some(self.to_pattern(x)?));
                    }
                }
                rc(N::PArr(out))
            }
            N::Obj(_, props) => {
                let mut ps = vec![];
                let mut rest = None;
                for (spread, key, val) in props {
                    if *spread {
                        rest = Some(self.to_pattern(key)?);
                    } else {
                        let val = val.as_ref().ok_or(Er::Bail)?;
                        let pv = self.to_pattern(val)?;
                        ps.push((key.clone(), pv));
                    }
                }
                rc(N::PObj(ps, rest))
            }
            N::Assign(_, o, l, r) if *o == "=" => {
                let p = self.to_pattern(l)?;
                rc(N::PDef(p, r.clone()))
            }
            _ => Err(Er::Parse),
        }
    }

    // ------------------------------------------------------------------ functions and classes
    fn params(&mut self) -> R<Vec<P>> {
        enter!(self);
        self.expect("(")?;
        let mut ps = vec![];
        while !self.is_(")")? && self.tok()?.t != "eof" {
            if self.eat("...")? {
                let b = self.binding()?;
                ps.push(rc(N::PRest(b))?);
            } else {
                let mut b = self.binding()?;
                if self.eat("=")? { let d = self.assign()?; b = rc(N::PDef(b, d))?; }
                ps.push(b);
            }
            if !self.eat(",")? { break; }
        }
        self.expect(")")?;
        self.rd -= 1;
        Ok(ps)
    }

    fn function(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.eat("async")?;
        self.expect("function")?;
        self.eat("*")?;
        let mut name = None;
        if self.tok()?.t == "name" && !self.is_("(")? { name = Some(c.tvs(self.next()?)?); }
        let ps = self.params()?;
        let body = self.block()?;
        self.rd -= 1;
        rc(N::Func(Func { pos, name, params: ps, body: Some(body), expr: None }))
    }

    fn arrow(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.eat("async")?;
        let ps = if self.is_("(")? {
            self.params()?
        } else {
            let n = c.tvs(self.next()?)?;
            vec![rc(N::PName(n))?]
        };
        self.expect("=>")?;
        if self.is_("{")? {
            let b = self.block()?;
            self.rd -= 1;
            return rc(N::Func(Func { pos, name: None, params: ps, body: Some(b), expr: None }));
        }
        let old = self.no_in;
        self.no_in = false;
        let e = self.assign()?;
        self.no_in = old;
        self.rd -= 1;
        rc(N::Func(Func { pos, name: None, params: ps, body: None, expr: Some(e) }))
    }

    fn is_arrow(&self) -> R<bool> {
        let mut t = self.tok()?;
        let mut k = self.i;
        if t.t == "name" && Self::sv(t) == Some("async") && !self.peek().nl {
            k += 1;
            t = self.toks.get(k).ok_or(Er::Index)?;
        }
        if t.t == "name" && !["function", "class", "new", "typeof", "void", "delete", "await"].contains(&Self::sv(t).unwrap_or("")) {
            let nxt = &self.toks[(k + 1).min(self.toks.len() - 1)];
            return Ok(nxt.t == "punc" && Self::sv(nxt) == Some("=>"));
        }
        if t.t == "punc" && Self::sv(t) == Some("(") {
            if let Some(&mk) = self.m.get(&k) {
                let j = mk + 1;
                return Ok(j < self.toks.len() && self.toks[j].t == "punc" && Self::sv(&self.toks[j]) == Some("=>"));
            }
        }
        Ok(false)
    }

    fn class_(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.expect("class")?;
        let mut name = None;
        let tk = self.tok()?;
        if tk.t == "name" && Self::sv(tk) != Some("extends") && !self.is_("{")? { name = Some(c.tvs(self.next()?)?); }
        let mut sup = None;
        if self.eat("extends")? { sup = Some(self.lhs(false)?); }
        self.expect("{")?;
        let mut methods = vec![];
        let mut fields = vec![];
        while !self.is_("}")? && self.tok()?.t != "eof" {
            if self.eat(";")? { continue; }
            if self.is_("static")? && Self::sv(self.peek()) == Some("{") {
                self.i += 1;
                let p = self.tok()?.pos;
                let b = self.block()?;
                methods.push(rc(N::Func(Func { pos: p, name: Some(JStr::from_str("static")), params: vec![], body: Some(b), expr: None }))?);
                continue;
            }
            while self.tok()?.t == "name" && self.tok_in(&["static", "async", "get", "set"])? && !self.peek_in(&["(", "=", ";", "}"]) {
                self.i += 1;
            }
            self.eat("*")?;
            self.eat("#")?;
            let mpos = self.tok()?.pos;
            let key = self.prop_key()?;
            if self.is_("(")? {
                let ps = self.params()?;
                let body = self.block()?;
                let mname = match &*key { N::Str(_, s, _) => Some(s.clone()), _ => None };
                methods.push(rc(N::Func(Func { pos: mpos, name: mname, params: ps, body: Some(body), expr: None }))?);
            } else {
                if self.eat("=")? { fields.push(self.assign()?); }
                self.semi()?;
            }
        }
        self.expect("}")?;
        self.rd -= 1;
        rc(N::Class(Class { pos, name, sup, methods, fields }))
    }

    // ------------------------------------------------------------------ expressions
    fn expression(&mut self) -> R<P> {
        enter!(self);
        let pos = self.tok()?.pos;
        let e = self.assign()?;
        if self.is_(",")? {
            let mut seq = vec![e];
            while self.eat(",")? { seq.push(self.assign()?); }
            self.rd -= 1;
            return rc(N::Seq(pos, seq));
        }
        self.rd -= 1;
        Ok(e)
    }

    fn assign(&mut self) -> R<P> {
        enter!(self);
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH { return Err(Er::Parse); }
        let r = self.assign_();
        if r.is_ok() { self.depth -= 1; self.rd -= 1; }
        r
    }

    fn assign_(&mut self) -> R<P> {
        if self.is_arrow()? { return self.arrow(); }
        let pos = self.tok()?.pos;
        if self.is_t("yield", "name")? {
            self.i += 1;
            self.eat("*")?;
            if self.is_(")")? || self.is_("]")? || self.is_("}")? || self.is_(",")? || self.is_(";")? || self.tok()?.nl {
                return rc(N::Lit(pos, Lit::Undef));
            }
            let a = self.assign()?;
            return rc(N::Unary(pos, "await", a));
        }
        let left = self.conditional()?;
        let t = self.tok()?;
        let tv = Self::sv(t).unwrap_or("");
        if t.t == "punc" && ASSIGN.contains(&tv) {
            self.i += 1;
            let right = self.assign()?;
            if tv == "=" && matches!(&*left, N::Arr(..) | N::Obj(..)) {
                let p = self.to_pattern(&left)?;
                return rc(N::Destruct(pos, p, right));
            }
            return rc(N::Assign(pos, op(tv), left, right));
        }
        Ok(left)
    }

    fn conditional(&mut self) -> R<P> {
        enter!(self);
        let pos = self.tok()?.pos;
        let test = self.binary(0)?;
        if self.is_("?")? && self.tok()?.t == "punc" {
            self.i += 1;
            let old = self.no_in;
            self.no_in = false;
            let a = self.assign()?;
            self.no_in = old;
            self.expect(":")?;
            let b = self.assign()?;
            self.rd -= 1;
            return rc(N::Cond(pos, test, a, b));
        }
        self.rd -= 1;
        Ok(test)
    }

    fn binary(&mut self, min_prec: i64) -> R<P> {
        let base = self.chain;
        let r = self.binary_(min_prec);
        self.chain = base;
        r
    }

    fn link(&mut self) -> R<()> {
        self.chain += 1;
        if self.chain > MAX_CHAIN { return Err(Er::Bail); }
        Ok(())
    }

    fn binary_(&mut self, min_prec: i64) -> R<P> {
        enter!(self);
        let mut left = self.unary()?;
        loop {
            let t = self.tok()?;
            let o = match (t.t, Self::sv(t)) {
                ("punc", Some(v)) => v,
                ("name", Some(v)) if v == "instanceof" || v == "in" => v,
                _ => break,
            };
            if o == "in" && self.no_in { break; }
            let p = match binary_prec(o) { Some(p) if p >= min_prec => p, _ => break };
            self.i += 1;
            self.link()?;
            let right = self.binary(if o == "**" { p } else { p + 1 })?;
            left = if o == "&&" || o == "||" || o == "??" {
                rc(N::Logic(t.pos, op(o), left, right))?
            } else {
                rc(N::Bin(t.pos, op(o), left, right))?
            };
        }
        self.rd -= 1;
        Ok(left)
    }

    fn unary(&mut self) -> R<P> {
        enter!(self);
        let t = self.tok()?;
        let v = Self::sv(t).unwrap_or("");
        let pk = self.peek();
        if (t.t == "punc" && ["!", "~", "+", "-", "++", "--"].contains(&v))
            || (t.t == "name" && ["typeof", "void", "delete", "await"].contains(&v) && !t.esc
                && !(pk.t == "punc" && [")", ";", ",", "=", "]", "}", ".", "=>"].contains(&Self::sv(pk).unwrap_or("\u{0}"))))
        {
            self.i += 1;
            self.depth += 1;
            if self.depth > MAX_PARSE_DEPTH { return Err(Er::Parse); }
            let u = self.unary()?;
            self.depth -= 1;
            self.rd -= 1;
            return rc(N::Unary(t.pos, op(v), u));
        }
        let e = self.lhs(false)?;
        let tk = self.tok()?;
        if tk.t == "punc" && (Self::sv(tk) == Some("++") || Self::sv(tk) == Some("--")) && !tk.nl {
            let n = self.next()?;
            let o = op(Self::sv(n).unwrap_or(""));
            self.rd -= 1;
            return rc(N::Update(t.pos, e, o));
        }
        self.rd -= 1;
        Ok(e)
    }

    fn args(&mut self) -> R<Vec<P>> {
        enter!(self);
        self.expect("(")?;
        let mut out = vec![];
        let old = self.no_in;
        self.no_in = false;
        while !self.is_(")")? && self.tok()?.t != "eof" {
            if self.eat("...")? {
                let p = self.tok()?.pos;
                let a = self.assign()?;
                out.push(rc(N::Spread(p, a))?);
            } else {
                out.push(self.assign()?);
            }
            if !self.eat(",")? { break; }
        }
        self.no_in = old;
        self.expect(")")?;
        self.rd -= 1;
        Ok(out)
    }

    fn lhs(&mut self, no_call: bool) -> R<P> {
        let base = self.chain;
        let r = self.lhs_(no_call);
        self.chain = base;
        r
    }

    fn lhs_(&mut self, no_call: bool) -> R<P> {
        enter!(self);
        let c = self.cx();
        let t = self.tok()?;
        let mut e;
        if t.t == "name" && Self::sv(t) == Some("new") && !t.esc {
            self.i += 1;
            if self.eat(".")? {
                self.next()?;
                e = rc(N::Lit(t.pos, Lit::Undef))?;
            } else {
                let callee = self.lhs(true)?;
                let a = if self.is_("(")? { self.args()? } else { vec![] };
                e = rc(N::New(t.pos, callee, a))?;
            }
        } else {
            e = self.primary()?;
        }
        loop {
            self.link()?;
            let t = self.tok()?;
            let v = Self::sv(t).unwrap_or("\u{0}");
            if t.t == "punc" && (v == "." || v == "?.") {
                self.i += 1;
                if v == "?." && self.is_("(")? {
                    if no_call { break; }
                    let a = self.args()?;
                    e = rc(N::Call(t.pos, e, a))?;
                    continue;
                }
                if v == "?." && self.is_("[")? {
                    self.i += 1;
                    let k = self.expression()?;
                    self.expect("]")?;
                    e = rc(N::Member(t.pos, e, k, true))?;
                    continue;
                }
                self.eat("#")?;
                let nt = self.next()?;
                if nt.t != "name" { return Err(Er::Parse); }
                let nv = c.tvs(nt)?;
                let key = rc(N::Str(nt.pos, nv, nt.esc))?;
                e = rc(N::Member(t.pos, e, key, false))?;
            } else if t.t == "punc" && v == "[" {
                self.i += 1;
                let old = self.no_in;
                self.no_in = false;
                let k = self.expression()?;
                self.no_in = old;
                self.expect("]")?;
                e = rc(N::Member(t.pos, e, k, true))?;
            } else if t.t == "punc" && v == "(" && !no_call {
                let a = self.args()?;
                e = rc(N::Call(t.pos, e, a))?;
            } else if t.t == "tmpl" && !no_call {
                let p = self.primary()?;
                e = rc(N::Call(t.pos, e, vec![p]))?;
            } else if t.t == "punc" && v == "!" && !t.nl && self.peek_in(&[".", "[", "(", ")", ";", ","]) {
                self.i += 1;
            } else {
                break;
            }
        }
        self.rd -= 1;
        Ok(e)
    }

    fn prop_key(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let t = self.tok()?;
        if t.t == "name" || t.t == "str" {
            self.i += 1;
            let v = c.tvs(t)?;
            self.rd -= 1;
            return rc(N::Str(t.pos, v, t.esc));
        }
        if t.t == "num" {
            self.i += 1;
            let n = c.num(t)?;
            let s = lit_num_str(c.py, &n).ok_or(Er::Bail)?;
            self.rd -= 1;
            return rc(N::Str(t.pos, s, false));
        }
        if self.eat("[")? {
            let k = self.assign()?;
            self.expect("]")?;
            self.rd -= 1;
            return Ok(k);
        }
        Err(Er::Parse)
    }

    fn primary(&mut self) -> R<P> {
        enter!(self);
        let r = self.primary_();
        if r.is_ok() { self.rd -= 1; }
        r
    }

    fn primary_(&mut self) -> R<P> {
        let c = self.cx();
        let t = self.tok()?;
        let pos = t.pos;
        match t.t {
            "num" => { self.i += 1; let v = c.num(t)?; return rc(N::Lit(pos, v)); }
            "str" => { self.i += 1; let v = c.tvs(t)?; return rc(N::Str(pos, v, t.esc)); }
            "regex" => {
                self.i += 1;
                if let V::R(b, f) = &t.v { return rc(N::Regex(pos, JStr::from_cps(b), JStr::from_cps(f))); }
                return Err(Er::Bail);
            }
            "tmpl" => {
                self.i += 1;
                let (parts, exprs) = match &t.v { V::T(p, e) => (p, e), _ => return Err(Er::Bail) };
                let ps: Vec<JStr> = parts.iter().map(|p| JStr::from_cps(p)).collect();
                let mut nodes = vec![];
                for toks in exprs {
                    let pts: Vec<PT> = toks.iter().map(pt).collect();
                    let mut sub = Pp::new(&pts, self.rd, self.c);
                    let r = if sub.tok()?.t != "eof" { sub.expression() } else { rc(N::Lit(pos, Lit::Str(JStr::empty()))) };
                    match r {
                        Ok(n) => nodes.push(n),
                        Err(Er::Parse) | Err(Er::Index) => nodes.push(rc(N::Unknown(pos))?),
                        Err(e) => return Err(e),
                    }
                }
                return rc(N::Tmpl(pos, ps, nodes));
            }
            "punc" => {
                let v = Self::sv(t).unwrap_or("");
                if v == "(" {
                    self.i += 1;
                    let old = self.no_in;
                    self.no_in = false;
                    let e = self.expression()?;
                    self.no_in = old;
                    self.expect(")")?;
                    return rc(N::Paren(pos, e));
                }
                if v == "[" {
                    self.i += 1;
                    let mut elems = vec![];
                    while !self.is_("]")? && self.tok()?.t != "eof" {
                        if self.is_(",")? {
                            self.i += 1;
                            elems.push(rc(N::Lit(pos, Lit::Undef))?);
                            continue;
                        }
                        if self.eat("...")? {
                            let p = self.tok()?.pos;
                            let a = self.assign()?;
                            elems.push(rc(N::Spread(p, a))?);
                        } else {
                            elems.push(self.assign()?);
                        }
                        if !self.eat(",")? { break; }
                    }
                    self.expect("]")?;
                    return rc(N::Arr(pos, elems));
                }
                if v == "{" { return self.object(); }
                if v == "#" { self.i += 1; return self.primary(); }
                return Err(Er::Parse);
            }
            "name" => {
                let v = Self::sv(t).unwrap_or("");
                if !t.esc {
                    if v == "function" || (v == "async" && Self::sv(self.peek()) == Some("function") && !self.peek().nl) {
                        return self.function();
                    }
                    if v == "class" { return self.class_(); }
                    if v == "this" { self.i += 1; return rc(N::This(pos)); }
                    if v == "true" || v == "false" || v == "null" {
                        self.i += 1;
                        let lit = if v == "null" { Lit::Null } else { Lit::Bool(v == "true") };
                        return rc(N::Lit(pos, lit));
                    }
                    if v == "import" {
                        self.i += 1;
                        if self.eat(".")? {
                            self.next()?;
                            return rc(N::Lit(pos, Lit::Undef));
                        }
                        let callee = rc(N::Name(pos, JStr::from_str("import"), false))?;
                        let a = self.args()?;
                        return rc(N::Call(pos, callee, a));
                    }
                    if STMT_KEYWORDS.contains(&v) && v != "function" && v != "class" && v != "import" { return Err(Er::Parse); }
                }
                self.i += 1;
                let nv = c.tvs(t)?;
                return rc(N::Name(pos, nv, t.esc));
            }
            _ => Err(Er::Parse),
        }
    }

    fn object(&mut self) -> R<P> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.expect("{")?;
        let mut props = vec![];
        let old = self.no_in;
        self.no_in = false;
        while !self.is_("}")? && self.tok()?.t != "eof" {
            if self.eat("...")? {
                let a = self.assign()?;
                props.push((true, a, None));
            } else {
                while self.tok()?.t == "name" && self.tok_in(&["async", "get", "set"])? && !self.peek_in(&[",", ":", "(", "}", "="]) {
                    self.i += 1;
                }
                self.eat("*")?;
                let kt = self.tok()?;
                let key = self.prop_key()?;
                if self.eat(":")? {
                    let a = self.assign()?;
                    props.push((false, key, Some(a)));
                } else if self.is_("(")? {
                    let ps = self.params()?;
                    let body = self.block()?;
                    let nm = match &*key { N::Str(_, s, _) => Some(s.clone()), _ => None };
                    let f = rc(N::Func(Func { pos: kt.pos, name: nm, params: ps, body: Some(body), expr: None }))?;
                    props.push((false, key, Some(f)));
                } else {
                    let kv = c.tvs(kt)?;
                    let mut val = rc(N::Name(kt.pos, kv, kt.esc))?;
                    if self.eat("=")? {
                        let a = self.assign()?;
                        val = rc(N::Assign(kt.pos, "=", val, a))?;
                    }
                    props.push((false, key, Some(val)));
                }
            }
            if !self.eat(",")? { break; }
        }
        self.no_in = old;
        self.expect("}")?;
        self.rd -= 1;
        rc(N::Obj(pos, props))
    }
}

/// Python's cycle collector held off while it lives, then put back as it was.
pub(crate) struct GcPause(bool);

impl GcPause {
    pub(crate) fn new() -> Self {
        GcPause(unsafe { pyo3::ffi::PyGC_Disable() } == 1)
    }
}

impl Drop for GcPause {
    fn drop(&mut self) {
        if self.0 {
            unsafe { pyo3::ffi::PyGC_Enable() };
        }
    }
}

/// the statements of src as Rust nodes, or None (declined: js.py parses it). num: js._num, for the number forms not
/// read here; frames_left: the Python frames js.py's parser would have left
pub(crate) fn parse_rs(py: Python<'_>, src: &str, num: Option<Bound<'_, PyAny>>, frames_left: usize) -> Option<Vec<P>> {
    let (toks, _) = lex_tokens(py, src);
    let mut toks: Vec<PT> = toks.iter().map(pt).collect();
    if toks.last().map(|t| t.t != "eof").unwrap_or(true) {
        let pos = toks.last().map(|t| t.pos).unwrap_or(0);
        toks.push(PT { t: "eof", s: None, js: None, v: V::Eof, pos, nl: false, esc: false });
    }
    let cx = Ctx { py, num, limit: frames_left.min(3000) };
    let mut p = Pp::new(&toks, 0, &cx);
    p.program().ok()
}

/// js_parse(src, num, num_str, undef, frames_left) -> the statement list js.parse(src) gives, or None (declined: the
/// caller parses with js.py). num / num_str: js._num / js._num_str; undef: js.UNDEF; frames_left: how many Python
/// frames the caller has left before its recursion limit.
#[pyfunction]
pub fn js_parse<'py>(py: Python<'py>, src: &Bound<'py, PyString>, num: Bound<'py, PyAny>, num_str: Bound<'py, PyAny>,
                     undef: Bound<'py, PyAny>, frames_left: usize) -> PyResult<Option<Bound<'py, PyAny>>> {
    let _ = num_str;
    let s = match src.to_str() { Ok(s) => s, Err(_) => return Ok(None) };
    let _gc = GcPause::new();
    let Some(stmts) = parse_rs(py, s, Some(num), frames_left) else { return Ok(None) };
    let tp = ToPy { py, undef };
    let v = stmts.iter().map(|n| tp.node(n)).collect::<PyResult<Vec<_>>>()?;
    Ok(Some(PyList::new(py, v)?.into_any()))
}
