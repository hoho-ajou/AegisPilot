//! behavior/js.py Parser in Rust: the same tuple nodes, built as Python objects. Written to follow js.py line by
//! line (its error recovery included). Declined (None: js.py parses the file) when js.py could behave in a way this
//! does not model: nesting deep enough that Python's recursion limit could cut in, a token index past the end (an
//! IndexError js.py does not recover from), a template token's value inside a node, a lone surrogate.
use crate::jslex::{lex_tokens, Tok, V};
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString, PyTuple};
use std::cell::RefCell;
use std::collections::HashMap;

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
type N<'py> = Bound<'py, PyAny>;

/// a token as the parser reads it
pub(crate) struct PT {
    t: &'static str,
    s: Option<String>,           // name / str / punc: its text
    v: V,
    pos: usize,
    nl: bool,
    esc: bool,
}

fn chars_to_string(v: &[u32]) -> Option<String> {
    let mut s = String::with_capacity(v.len());
    for &c in v { s.push(char::from_u32(c)?); }
    Some(s)
}

fn convert(toks: Vec<Tok>) -> Option<Vec<PT>> {
    let mut out = Vec::with_capacity(toks.len());
    for t in toks {
        let s = match (&t.v, t.t) { (V::S(v), _) => Some(chars_to_string(v)?), _ => None };
        out.push(PT { t: t.t, s, v: t.v, pos: t.pos, nl: t.nl, esc: t.esc });
    }
    Some(out)
}

struct Ctx<'py> {
    py: Python<'py>,
    num: Bound<'py, PyAny>,
    num_str: Bound<'py, PyAny>,
    undef: Bound<'py, PyAny>,
    strs: RefCell<HashMap<String, Bound<'py, PyString>>>,
    limit: usize,
}

impl<'py> Ctx<'py> {
    fn s(&self, x: &str) -> N<'py> {
        if x.len() <= 24 {
            if let Some(o) = self.strs.borrow().get(x) { return o.clone().into_any(); }
            let o = PyString::new(self.py, x);
            self.strs.borrow_mut().insert(x.to_string(), o.clone());
            return o.into_any();
        }
        PyString::new(self.py, x).into_any()
    }
    fn k(&self, x: &'static str) -> N<'py> { PyString::intern(self.py, x).into_any() }
    fn int(&self, x: usize) -> N<'py> { x.into_pyobject(self.py).unwrap().into_any() }
    fn b(&self, x: bool) -> N<'py> { pyo3::types::PyBool::new(self.py, x).to_owned().into_any() }
    fn none(&self) -> N<'py> { self.py.None().into_bound(self.py) }
    fn tup(&self, items: Vec<N<'py>>) -> R<N<'py>> { PyTuple::new(self.py, items).map(|t| t.into_any()).map_err(|_| Er::Bail) }
    fn list(&self, items: Vec<N<'py>>) -> R<N<'py>> { PyList::new(self.py, items).map(|t| t.into_any()).map_err(|_| Er::Bail) }
    fn chars(&self, v: &[u32]) -> R<N<'py>> { let s = chars_to_string(v).ok_or(Er::Bail)?; Ok(self.s(&s)) }
    /// a token's value as js.py's Tok.v
    fn tv(&self, t: &PT) -> R<N<'py>> {
        match &t.v {
            V::S(_) => { let s = t.s.clone().unwrap_or_default(); Ok(self.s(&s)) }
            V::Num(v) => {
                // plain decimal integers (no leading zero, at most 15 digits) are what js.py's _num makes an int of
                if !v.is_empty() && v.len() <= 15 && v.iter().all(|&c| (0x30..=0x39).contains(&c)) && (v.len() == 1 || v[0] != 0x30) {
                    let n = v.iter().fold(0i64, |a, &c| a * 10 + (c - 0x30) as i64);
                    return Ok(n.into_pyobject(self.py).unwrap().into_any());
                }
                let txt = chars_to_string(v).ok_or(Er::Bail)?; self.num.call1((txt,)).map_err(|_| Er::Bail)
            }
            V::R(b, f) => { let b = self.chars(b)?; let f = self.chars(f)?; self.tup(vec![b, f]) }
            V::Eof => Ok(self.none()),
            V::T(..) => Err(Er::Bail),
        }
    }
}

fn kind_of(n: &N) -> R<String> { n.get_item(0).and_then(|x| x.extract::<String>()).map_err(|_| Er::Bail) }
fn item<'py>(n: &N<'py>, i: usize) -> R<N<'py>> { n.get_item(i).map_err(|_| Er::Bail) }

struct P<'a, 'py> {
    toks: &'a [PT],
    i: usize,
    no_in: bool,
    depth: i64,
    m: HashMap<usize, usize>,
    rd: usize,
    c: &'a Ctx<'py>,
}

macro_rules! enter {
    ($s:ident) => {
        $s.rd += 1;
        if $s.rd + 8 >= $s.c.limit { return Err(Er::Bail); }
    };
}

impl<'a, 'py> P<'a, 'py> {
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
        P { toks, i: 0, no_in: false, depth: 0, m, rd, c }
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
    fn program(&mut self) -> R<Vec<N<'py>>> {
        let mut out = vec![];
        while self.tok()?.t != "eof" {
            if self.is_("}")? { self.i += 1; continue; }
            out.extend(self.stmt_safe()?);
        }
        Ok(out)
    }

    fn stmt_safe(&mut self) -> R<Vec<N<'py>>> {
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

    fn block(&mut self) -> R<N<'py>> {
        enter!(self);
        self.expect("{")?;
        let mut out = vec![];
        while !self.is_("}")? && self.tok()?.t != "eof" { out.extend(self.stmt_safe()?); }
        self.expect("}")?;
        self.rd -= 1;
        self.cx().list(out)
    }

    fn statement(&mut self) -> R<N<'py>> {
        enter!(self);
        let r = self.statement_();
        self.rd -= 1;
        r
    }

    fn statement_(&mut self) -> R<N<'py>> {
        let t = self.tok()?;
        let pos = t.pos;
        let c = self.cx();
        if t.t == "punc" {
            if Self::sv(t) == Some("{") { let b = self.block()?; return c.tup(vec![c.k("block"), c.int(pos), b]); }
            if Self::sv(t) == Some(";") { self.i += 1; return c.tup(vec![c.k("empty"), c.int(pos)]); }
        }
        if t.t == "name" && !t.esc {
            let v = Self::sv(t).unwrap_or("");
            if v == "var" || v == "const" || (v == "let" && self.peek().t == "name") || (v == "let" && self.peek_in(&["[", "{"])) {
                self.i += 1;
                let (dpos, decls) = self.declarations()?;
                self.semi()?;
                let kind = c.s(v);
                return c.tup(vec![c.k("var"), c.int(dpos), decls, kind]);
            }
            if v == "function" || (v == "async" && Self::sv(self.peek()) == Some("function") && !self.peek().nl) {
                let f = self.function()?;
                return c.tup(vec![c.k("fundecl"), c.int(pos), f]);
            }
            if v == "class" { let k = self.class_()?; return c.tup(vec![c.k("classdecl"), c.int(pos), k]); }
            if v == "if" {
                self.i += 1;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                let cons = self.statement()?;
                let mut alt = c.none();
                if self.eat("else")? { alt = self.statement()?; }
                return c.tup(vec![c.k("if"), c.int(pos), test, cons, alt]);
            }
            if v == "for" { return self.for_(); }
            if v == "while" {
                self.i += 1;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                let body = self.statement()?;
                return c.tup(vec![c.k("loop"), c.int(pos), c.none(), test, c.none(), body]);
            }
            if v == "do" {
                self.i += 1;
                let body = self.statement()?;
                self.expect("while")?;
                self.expect("(")?;
                let test = self.expression()?;
                self.expect(")")?;
                self.semi()?;
                return c.tup(vec![c.k("loop"), c.int(pos), c.none(), test, c.none(), body, c.b(true)]);
            }
            if v == "return" || v == "throw" {
                self.i += 1;
                let mut e = c.none();
                let tk = self.tok()?;
                if !(self.is_(";")? || self.is_("}")? || tk.t == "eof" || tk.nl) { e = self.expression()?; }
                self.semi()?;
                let kv = c.s(v);
                return c.tup(vec![kv, c.int(pos), e]);
            }
            if v == "break" || v == "continue" {
                self.i += 1;
                let mut label = c.none();
                let tk = self.tok()?;
                if tk.t == "name" && !tk.nl { let n = self.next()?; label = c.tv(n)?; }
                self.semi()?;
                let kv = c.s(v);
                return c.tup(vec![kv, c.int(pos), label]);
            }
            if v == "try" {
                self.i += 1;
                let body = self.block()?;
                let mut param = c.none();
                let mut handler = c.list(vec![])?;
                let mut fin = c.list(vec![])?;
                if self.eat("catch")? {
                    if self.eat("(")? { param = self.binding()?; self.expect(")")?; }
                    handler = self.block()?;
                }
                if self.eat("finally")? { fin = self.block()?; }
                return c.tup(vec![c.k("try"), c.int(pos), body, param, handler, fin]);
            }
            if v == "switch" {
                self.i += 1;
                self.expect("(")?;
                let disc = self.expression()?;
                self.expect(")")?;
                self.expect("{")?;
                let mut cases = vec![];
                while !self.is_("}")? && self.tok()?.t != "eof" {
                    let test = if self.eat("case")? { self.expression()? } else { self.expect("default")?; c.none() };
                    self.expect(":")?;
                    let mut body = vec![];
                    while !(self.is_("case")? || self.is_("default")? || self.is_("}")?) && self.tok()?.t != "eof" {
                        body.extend(self.stmt_safe()?);
                    }
                    let b = c.list(body)?;
                    cases.push(c.tup(vec![test, b])?);
                }
                self.expect("}")?;
                let cs = c.list(cases)?;
                return c.tup(vec![c.k("switch"), c.int(pos), disc, cs]);
            }
            if v == "import" && !self.peek_in(&["(", "."]) { return self.import_(); }
            if v == "export" { return self.export_(); }
            if v == "with" {
                self.i += 1;
                self.expect("(")?;
                let obj = self.expression()?;
                self.expect(")")?;
                let e = c.tup(vec![c.k("expr"), c.int(pos), obj])?;
                let s = self.statement()?;
                let l = c.list(vec![e, s])?;
                return c.tup(vec![c.k("block"), c.int(pos), l]);
            }
            if v == "debugger" { self.i += 1; self.semi()?; return c.tup(vec![c.k("empty"), c.int(pos)]); }
            if Self::sv(self.peek()) == Some(":") && self.peek().t == "punc" && !["true", "false", "null", "this"].contains(&v) {
                self.i += 2;
                return self.statement();
            }
        }
        let e = self.expression()?;
        self.semi()?;
        c.tup(vec![c.k("expr"), c.int(pos), e])
    }

    fn declarations(&mut self) -> R<(usize, N<'py>)> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        let mut decls = vec![];
        loop {
            let pat = self.binding()?;
            let mut init = c.none();
            if self.eat("=")? { init = self.assign()?; }
            decls.push(c.tup(vec![pat, init])?);
            if !self.eat(",")? { break; }
        }
        self.rd -= 1;
        Ok((pos, c.list(decls)?))
    }

    fn for_(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.i += 1;
        self.eat("await")?;
        self.expect("(")?;
        let mut init = c.none();
        if !self.is_(";")? {
            self.no_in = true;
            let tk = self.tok()?;
            if tk.t == "name" && ["var", "let", "const"].contains(&Self::sv(tk).unwrap_or("")) && !self.peek_in(&["in", "of", "="]) {
                let kind = c.tv(self.next()?)?;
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
                    let hv = c.s(&how);
                    return c.tup(vec![c.k("forof"), c.int(pos), hv, pat, it, body, kind]);
                }
                let mut decls = vec![];
                let init_v = if self.eat("=")? { self.assign()? } else { c.none() };
                decls.push(c.tup(vec![pat, init_v])?);
                while self.eat(",")? {
                    let p2 = self.binding()?;
                    let iv = if self.eat("=")? { self.assign()? } else { c.none() };
                    decls.push(c.tup(vec![p2, iv])?);
                }
                let dl = c.list(decls)?;
                init = c.tup(vec![c.k("var"), c.int(pos), dl, kind])?;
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
                    let kv = c.s(&kind);
                    return c.tup(vec![c.k("forof"), c.int(pos), kv, pat, it, body]);
                }
                init = c.tup(vec![c.k("expr"), c.int(pos), e])?;
            }
            self.no_in = false;
        }
        self.expect(";")?;
        let test = if self.is_(";")? { c.none() } else { self.expression()? };
        self.expect(";")?;
        let update = if self.is_(")")? { c.none() } else { self.expression()? };
        self.expect(")")?;
        let body = self.statement()?;
        self.rd -= 1;
        c.tup(vec![c.k("loop"), c.int(pos), init, test, update, body])
    }

    fn import_(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.i += 1;
        let mut specs = vec![];
        if self.tok()?.t == "str" {
            let m = c.tv(self.next()?)?;
            self.semi()?;
            let l = c.list(specs)?;
            self.rd -= 1;
            return c.tup(vec![c.k("import"), c.int(pos), m, l]);
        }
        let tk = self.tok()?;
        if tk.t == "name" && Self::sv(tk) != Some("from") && !self.is_("{")? && !self.is_("*")? {
            if Self::sv(tk) == Some("type") && self.peek().t == "name" && Self::sv(self.peek()) != Some("from") { self.i += 1; }
            let n = c.tv(self.next()?)?;
            specs.push(c.tup(vec![n, c.k("default")])?);
            self.eat(",")?;
        }
        if self.eat("*")? {
            self.expect("as")?;
            let n = c.tv(self.next()?)?;
            specs.push(c.tup(vec![n, c.k("*")])?);
        }
        if self.eat("{")? {
            while !self.is_("}")? && self.tok()?.t != "eof" {
                let imported = c.tv(self.next()?)?;
                let mut local = imported.clone();
                if self.eat("as")? { local = c.tv(self.next()?)?; }
                specs.push(c.tup(vec![local, imported])?);
                if !self.eat(",")? { break; }
            }
            self.expect("}")?;
        }
        self.expect("from")?;
        if self.tok()?.t != "str" { return Err(Er::Parse); }
        let m = c.tv(self.next()?)?;
        if self.is_("assert")? || self.is_("with")? { self.i += 1; self.primary()?; }
        self.semi()?;
        let l = c.list(specs)?;
        self.rd -= 1;
        c.tup(vec![c.k("import"), c.int(pos), m, l])
    }

    fn export_(&mut self) -> R<N<'py>> {
        enter!(self);
        let r = self.export__();
        self.rd -= 1;
        r
    }

    fn export__(&mut self) -> R<N<'py>> {
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.i += 1;
        if self.eat("default")? {
            if self.is_("function")? || (self.is_("async")? && Self::sv(self.peek()) == Some("function")) {
                let f = self.function()?;
                return c.tup(vec![c.k("fundecl"), c.int(pos), f]);
            }
            if self.is_("class")? { let k = self.class_()?; return c.tup(vec![c.k("classdecl"), c.int(pos), k]); }
            let e = self.assign()?;
            self.semi()?;
            return c.tup(vec![c.k("expr"), c.int(pos), e]);
        }
        if self.is_("*")? || self.is_("{")? {
            if self.eat("{")? {
                while !self.is_("}")? && self.tok()?.t != "eof" { self.i += 1; }
                self.expect("}")?;
            } else {
                self.i += 1;
                if self.eat("as")? { self.i += 1; }
            }
            let mut m: Option<N<'py>> = None;
            if self.eat("from")? { m = Some(c.tv(self.next()?)?); }
            self.semi()?;
            // ("import", pos, mod, []) if mod else ("empty", pos): a falsy value ("" / 0 / None) is "empty"
            return match m {
                Some(m) if m.is_truthy().map_err(|_| Er::Bail)? => { let l = c.list(vec![])?; c.tup(vec![c.k("import"), c.int(pos), m, l]) }
                _ => c.tup(vec![c.k("empty"), c.int(pos)]),
            };
        }
        self.statement()
    }

    // ------------------------------------------------------------------ patterns
    fn binding(&mut self) -> R<N<'py>> {
        enter!(self);
        let r = self.binding_();
        self.rd -= 1;
        r
    }

    fn binding_(&mut self) -> R<N<'py>> {
        let c = self.cx();
        let t = self.tok()?;
        if t.t == "name" {
            self.i += 1;
            let v = c.tv(t)?;
            return c.tup(vec![c.k("pname"), v]);
        }
        if self.eat("[")? {
            let mut elems = vec![];
            while !self.is_("]")? && self.tok()?.t != "eof" {
                if self.is_(",")? { self.i += 1; elems.push(c.none()); continue; }
                if self.eat("...")? {
                    let b = self.binding()?;
                    elems.push(c.tup(vec![c.k("prest"), b])?);
                } else {
                    let mut b = self.binding()?;
                    if self.eat("=")? { let d = self.assign()?; b = c.tup(vec![c.k("pdef"), b, d])?; }
                    elems.push(b);
                }
                if !self.eat(",")? { break; }
            }
            self.expect("]")?;
            let l = c.list(elems)?;
            return c.tup(vec![c.k("parr"), l]);
        }
        if self.eat("{")? {
            let mut props = vec![];
            let mut rest = c.none();
            while !self.is_("}")? && self.tok()?.t != "eof" {
                if self.eat("...")? {
                    rest = self.binding()?;
                } else {
                    let key = self.prop_key()?;
                    let mut sub = if self.eat(":")? {
                        self.binding()?
                    } else {
                        let nm = if kind_of(&key)? == "str" { item(&key, 2)? } else { c.s("_") };
                        c.tup(vec![c.k("pname"), nm])?
                    };
                    if self.eat("=")? { let d = self.assign()?; sub = c.tup(vec![c.k("pdef"), sub, d])?; }
                    props.push(c.tup(vec![key, sub])?);
                }
                if !self.eat(",")? { break; }
            }
            self.expect("}")?;
            let l = c.list(props)?;
            return c.tup(vec![c.k("pobj"), l, rest]);
        }
        Err(Er::Parse)
    }

    fn to_pattern(&mut self, e: &N<'py>) -> R<N<'py>> {
        enter!(self);
        let r = self.to_pattern_(e);
        self.rd -= 1;
        r
    }

    fn to_pattern_(&mut self, e: &N<'py>) -> R<N<'py>> {
        let c = self.cx();
        let k = kind_of(e)?;
        if k == "name" { let n = item(e, 2)?; return c.tup(vec![c.k("pname"), n]); }
        if k == "member" { return c.tup(vec![c.k("pmember"), e.clone()]); }
        if k == "arr" {
            let mut out = vec![];
            for x in item(e, 2)?.try_iter().map_err(|_| Er::Bail)? {
                let x = x.map_err(|_| Er::Bail)?;
                if x.is_none() { out.push(c.none()); continue; }
                if kind_of(&x)? == "spread" {
                    let p = self.to_pattern(&item(&x, 2)?)?;
                    out.push(c.tup(vec![c.k("prest"), p])?);
                } else {
                    out.push(self.to_pattern(&x)?);
                }
            }
            let l = c.list(out)?;
            return c.tup(vec![c.k("parr"), l]);
        }
        if k == "obj" {
            let mut props = vec![];
            let mut rest = c.none();
            for p in item(e, 2)?.try_iter().map_err(|_| Er::Bail)? {
                let p = p.map_err(|_| Er::Bail)?;
                let kind = kind_of(&p)?;
                let key = item(&p, 1)?;
                if kind == "spread" {
                    rest = self.to_pattern(&key)?;
                } else {
                    let val = item(&p, 2)?;
                    let pv = self.to_pattern(&val)?;
                    props.push(c.tup(vec![key, pv])?);
                }
            }
            let l = c.list(props)?;
            return c.tup(vec![c.k("pobj"), l, rest]);
        }
        if k == "assign" && item(e, 2)?.extract::<String>().map(|s| s == "=").unwrap_or(false) {
            let p = self.to_pattern(&item(e, 3)?)?;
            let d = item(e, 4)?;
            return c.tup(vec![c.k("pdef"), p, d]);
        }
        Err(Er::Parse)
    }

    // ------------------------------------------------------------------ functions and classes
    fn params(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        self.expect("(")?;
        let mut ps = vec![];
        while !self.is_(")")? && self.tok()?.t != "eof" {
            if self.eat("...")? {
                let b = self.binding()?;
                ps.push(c.tup(vec![c.k("prest"), b])?);
            } else {
                let mut b = self.binding()?;
                if self.eat("=")? { let d = self.assign()?; b = c.tup(vec![c.k("pdef"), b, d])?; }
                ps.push(b);
            }
            if !self.eat(",")? { break; }
        }
        self.expect(")")?;
        self.rd -= 1;
        c.list(ps)
    }

    fn function(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.eat("async")?;
        self.expect("function")?;
        self.eat("*")?;
        let mut name = c.none();
        if self.tok()?.t == "name" && !self.is_("(")? { name = c.tv(self.next()?)?; }
        let ps = self.params()?;
        let body = self.block()?;
        self.rd -= 1;
        c.tup(vec![c.k("func"), c.int(pos), name, ps, body, c.none()])
    }

    fn arrow(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.eat("async")?;
        let ps = if self.is_("(")? {
            self.params()?
        } else {
            let n = c.tv(self.next()?)?;
            let p = c.tup(vec![c.k("pname"), n])?;
            c.list(vec![p])?
        };
        self.expect("=>")?;
        if self.is_("{")? {
            let b = self.block()?;
            self.rd -= 1;
            return c.tup(vec![c.k("func"), c.int(pos), c.none(), ps, b, c.none()]);
        }
        let old = self.no_in;
        self.no_in = false;
        let e = self.assign()?;
        self.no_in = old;
        self.rd -= 1;
        c.tup(vec![c.k("func"), c.int(pos), c.none(), ps, c.none(), e])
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

    fn class_(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        self.expect("class")?;
        let mut name = c.none();
        let tk = self.tok()?;
        if tk.t == "name" && Self::sv(tk) != Some("extends") && !self.is_("{")? { name = c.tv(self.next()?)?; }
        let mut sup = c.none();
        if self.eat("extends")? { sup = self.lhs(false)?; }
        self.expect("{")?;
        let mut methods = vec![];
        let mut fields = vec![];
        while !self.is_("}")? && self.tok()?.t != "eof" {
            if self.eat(";")? { continue; }
            if self.is_("static")? && Self::sv(self.peek()) == Some("{") {
                self.i += 1;
                let p = self.tok()?.pos;
                let b = self.block()?;
                let l = c.list(vec![])?;
                methods.push(c.tup(vec![c.k("func"), c.int(p), c.k("static"), l, b, c.none()])?);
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
                let mname = if kind_of(&key)? == "str" { item(&key, 2)? } else { c.none() };
                methods.push(c.tup(vec![c.k("func"), c.int(mpos), mname, ps, body, c.none()])?);
            } else {
                if self.eat("=")? { fields.push(self.assign()?); }
                self.semi()?;
            }
        }
        self.expect("}")?;
        let ml = c.list(methods)?;
        let fl = c.list(fields)?;
        self.rd -= 1;
        c.tup(vec![c.k("class"), c.int(pos), name, sup, ml, fl])
    }

    // ------------------------------------------------------------------ expressions
    fn expression(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let pos = self.tok()?.pos;
        let e = self.assign()?;
        if self.is_(",")? {
            let mut seq = vec![e];
            while self.eat(",")? { seq.push(self.assign()?); }
            let l = c.list(seq)?;
            self.rd -= 1;
            return c.tup(vec![c.k("seq"), c.int(pos), l]);
        }
        self.rd -= 1;
        Ok(e)
    }

    fn assign(&mut self) -> R<N<'py>> {
        enter!(self);
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH { return Err(Er::Parse); }
        let r = self.assign_();
        if r.is_ok() { self.depth -= 1; self.rd -= 1; }
        r
    }

    fn assign_(&mut self) -> R<N<'py>> {
        let c = self.cx();
        if self.is_arrow()? { return self.arrow(); }
        let pos = self.tok()?.pos;
        if self.is_t("yield", "name")? {
            self.i += 1;
            self.eat("*")?;
            if self.is_(")")? || self.is_("]")? || self.is_("}")? || self.is_(",")? || self.is_(";")? || self.tok()?.nl {
                let u = c.undef.clone();
                return c.tup(vec![c.k("lit"), c.int(pos), u]);
            }
            let a = self.assign()?;
            return c.tup(vec![c.k("unary"), c.int(pos), c.k("await"), a]);
        }
        let left = self.conditional()?;
        let t = self.tok()?;
        let tv = Self::sv(t).unwrap_or("");
        if t.t == "punc" && ASSIGN.contains(&tv) {
            self.i += 1;
            let right = self.assign()?;
            if tv == "=" {
                let lk = kind_of(&left)?;
                if lk == "arr" || lk == "obj" {
                    let p = self.to_pattern(&left)?;
                    return c.tup(vec![c.k("destruct"), c.int(pos), p, right]);
                }
            }
            let op = c.s(tv);
            return c.tup(vec![c.k("assign"), c.int(pos), op, left, right]);
        }
        Ok(left)
    }

    fn conditional(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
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
            return c.tup(vec![c.k("cond"), c.int(pos), test, a, b]);
        }
        self.rd -= 1;
        Ok(test)
    }

    fn binary(&mut self, min_prec: i64) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let mut left = self.unary()?;
        loop {
            let t = self.tok()?;
            let op = match (t.t, Self::sv(t)) {
                ("punc", Some(v)) => v,
                ("name", Some(v)) if v == "instanceof" || v == "in" => v,
                _ => break,
            };
            if op == "in" && self.no_in { break; }
            let p = match binary_prec(op) { Some(p) if p >= min_prec => p, _ => break };
            self.i += 1;
            let right = self.binary(if op == "**" { p } else { p + 1 })?;
            let kind = if op == "&&" || op == "||" || op == "??" { "logic" } else { "bin" };
            let opv = c.s(op);
            left = c.tup(vec![c.k(kind), c.int(t.pos), opv, left, right])?;
        }
        self.rd -= 1;
        Ok(left)
    }

    fn unary(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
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
            let opv = c.s(v);
            return c.tup(vec![c.k("unary"), c.int(t.pos), opv, u]);
        }
        let e = self.lhs(false)?;
        let tk = self.tok()?;
        if tk.t == "punc" && (Self::sv(tk) == Some("++") || Self::sv(tk) == Some("--")) && !tk.nl {
            let n = c.tv(self.next()?)?;
            self.rd -= 1;
            return c.tup(vec![c.k("update"), c.int(t.pos), e, n]);
        }
        self.rd -= 1;
        Ok(e)
    }

    fn args(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        self.expect("(")?;
        let mut out = vec![];
        let old = self.no_in;
        self.no_in = false;
        while !self.is_(")")? && self.tok()?.t != "eof" {
            if self.eat("...")? {
                let p = self.tok()?.pos;
                let a = self.assign()?;
                out.push(c.tup(vec![c.k("spread"), c.int(p), a])?);
            } else {
                out.push(self.assign()?);
            }
            if !self.eat(",")? { break; }
        }
        self.no_in = old;
        self.expect(")")?;
        self.rd -= 1;
        c.list(out)
    }

    fn lhs(&mut self, no_call: bool) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let t = self.tok()?;
        let mut e;
        if t.t == "name" && Self::sv(t) == Some("new") && !t.esc {
            self.i += 1;
            if self.eat(".")? {
                self.next()?;
                let u = c.undef.clone();
                e = c.tup(vec![c.k("lit"), c.int(t.pos), u])?;
            } else {
                let callee = self.lhs(true)?;
                let a = if self.is_("(")? { self.args()? } else { c.list(vec![])? };
                e = c.tup(vec![c.k("new"), c.int(t.pos), callee, a])?;
            }
        } else {
            e = self.primary()?;
        }
        loop {
            let t = self.tok()?;
            let v = Self::sv(t).unwrap_or("\u{0}");
            if t.t == "punc" && (v == "." || v == "?.") {
                self.i += 1;
                if v == "?." && self.is_("(")? {
                    if no_call { break; }
                    let a = self.args()?;
                    e = c.tup(vec![c.k("call"), c.int(t.pos), e, a])?;
                    continue;
                }
                if v == "?." && self.is_("[")? {
                    self.i += 1;
                    let k = self.expression()?;
                    self.expect("]")?;
                    e = c.tup(vec![c.k("member"), c.int(t.pos), e, k, c.b(true)])?;
                    continue;
                }
                self.eat("#")?;
                let nt = self.next()?;
                if nt.t != "name" { return Err(Er::Parse); }
                let nv = c.tv(nt)?;
                let key = c.tup(vec![c.k("str"), c.int(nt.pos), nv, c.b(nt.esc)])?;
                e = c.tup(vec![c.k("member"), c.int(t.pos), e, key, c.b(false)])?;
            } else if t.t == "punc" && v == "[" {
                self.i += 1;
                let old = self.no_in;
                self.no_in = false;
                let k = self.expression()?;
                self.no_in = old;
                self.expect("]")?;
                e = c.tup(vec![c.k("member"), c.int(t.pos), e, k, c.b(true)])?;
            } else if t.t == "punc" && v == "(" && !no_call {
                let a = self.args()?;
                e = c.tup(vec![c.k("call"), c.int(t.pos), e, a])?;
            } else if t.t == "tmpl" && !no_call {
                let p = self.primary()?;
                let l = c.list(vec![p])?;
                e = c.tup(vec![c.k("call"), c.int(t.pos), e, l])?;
            } else if t.t == "punc" && v == "!" && !t.nl && self.peek_in(&[".", "[", "(", ")", ";", ","]) {
                self.i += 1;
            } else {
                break;
            }
        }
        self.rd -= 1;
        Ok(e)
    }

    fn prop_key(&mut self) -> R<N<'py>> {
        enter!(self);
        let c = self.cx();
        let t = self.tok()?;
        if t.t == "name" || t.t == "str" {
            self.i += 1;
            let v = c.tv(t)?;
            self.rd -= 1;
            return c.tup(vec![c.k("str"), c.int(t.pos), v, c.b(t.esc)]);
        }
        if t.t == "num" {
            self.i += 1;
            let n = c.tv(t)?;
            let s = c.num_str.call1((n,)).map_err(|_| Er::Bail)?;
            self.rd -= 1;
            return c.tup(vec![c.k("str"), c.int(t.pos), s, c.b(false)]);
        }
        if self.eat("[")? {
            let k = self.assign()?;
            self.expect("]")?;
            self.rd -= 1;
            return Ok(k);
        }
        Err(Er::Parse)
    }

    fn primary(&mut self) -> R<N<'py>> {
        enter!(self);
        let r = self.primary_();
        if r.is_ok() { self.rd -= 1; }
        r
    }

    fn primary_(&mut self) -> R<N<'py>> {
        let c = self.cx();
        let t = self.tok()?;
        let pos = t.pos;
        match t.t {
            "num" => { self.i += 1; let v = c.tv(t)?; return c.tup(vec![c.k("lit"), c.int(pos), v]); }
            "str" => { self.i += 1; let v = c.tv(t)?; return c.tup(vec![c.k("str"), c.int(pos), v, c.b(t.esc)]); }
            "regex" => {
                self.i += 1;
                if let V::R(b, f) = &t.v { let b = c.chars(b)?; let f = c.chars(f)?; return c.tup(vec![c.k("regex"), c.int(pos), b, f]); }
                return Err(Er::Bail);
            }
            "tmpl" => {
                self.i += 1;
                let (parts, exprs) = match &t.v { V::T(p, e) => (p, e), _ => return Err(Er::Bail) };
                let mut ps = vec![];
                for p in parts { ps.push(c.chars(p)?); }
                let mut nodes = vec![];
                for toks in exprs {
                    let pts = convert_ref(toks).ok_or(Er::Bail)?;
                    let mut sub = P::new(&pts, self.rd, self.c);
                    let r = if sub.tok()?.t != "eof" { sub.expression() } else { let e = c.s(""); c.tup(vec![c.k("lit"), c.int(pos), e]) };
                    match r {
                        Ok(n) => nodes.push(n),
                        Err(Er::Parse) | Err(Er::Index) => nodes.push(c.tup(vec![c.k("unknown"), c.int(pos)])?),
                        Err(e) => return Err(e),
                    }
                }
                let pl = c.list(ps)?;
                let nl = c.list(nodes)?;
                return c.tup(vec![c.k("tmpl"), c.int(pos), pl, nl]);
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
                    return c.tup(vec![c.k("paren"), c.int(pos), e]);
                }
                if v == "[" {
                    self.i += 1;
                    let mut elems = vec![];
                    while !self.is_("]")? && self.tok()?.t != "eof" {
                        if self.is_(",")? {
                            self.i += 1;
                            let u = c.undef.clone();
                            elems.push(c.tup(vec![c.k("lit"), c.int(pos), u])?);
                            continue;
                        }
                        if self.eat("...")? {
                            let p = self.tok()?.pos;
                            let a = self.assign()?;
                            elems.push(c.tup(vec![c.k("spread"), c.int(p), a])?);
                        } else {
                            elems.push(self.assign()?);
                        }
                        if !self.eat(",")? { break; }
                    }
                    self.expect("]")?;
                    let l = c.list(elems)?;
                    return c.tup(vec![c.k("arr"), c.int(pos), l]);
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
                    if v == "this" { self.i += 1; return c.tup(vec![c.k("this"), c.int(pos)]); }
                    if v == "true" || v == "false" || v == "null" {
                        self.i += 1;
                        let lit = if v == "null" { c.none() } else { c.b(v == "true") };
                        return c.tup(vec![c.k("lit"), c.int(pos), lit]);
                    }
                    if v == "import" {
                        self.i += 1;
                        if self.eat(".")? {
                            self.next()?;
                            let u = c.undef.clone();
                            return c.tup(vec![c.k("lit"), c.int(pos), u]);
                        }
                        let callee = c.tup(vec![c.k("name"), c.int(pos), c.k("import"), c.b(false)])?;
                        let a = self.args()?;
                        return c.tup(vec![c.k("call"), c.int(pos), callee, a]);
                    }
                    if STMT_KEYWORDS.contains(&v) && v != "function" && v != "class" && v != "import" { return Err(Er::Parse); }
                }
                self.i += 1;
                let nv = c.tv(t)?;
                return c.tup(vec![c.k("name"), c.int(pos), nv, c.b(t.esc)]);
            }
            _ => Err(Er::Parse),
        }
    }

    fn object(&mut self) -> R<N<'py>> {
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
                props.push(c.tup(vec![c.k("spread"), a, c.none()])?);
            } else {
                while self.tok()?.t == "name" && self.tok_in(&["async", "get", "set"])? && !self.peek_in(&[",", ":", "(", "}", "="]) {
                    self.i += 1;
                }
                self.eat("*")?;
                let kt = self.tok()?;
                let key = self.prop_key()?;
                if self.eat(":")? {
                    let a = self.assign()?;
                    props.push(c.tup(vec![c.k("kv"), key, a])?);
                } else if self.is_("(")? {
                    let ps = self.params()?;
                    let body = self.block()?;
                    let nm = if kind_of(&key)? == "str" { item(&key, 2)? } else { c.none() };
                    let f = c.tup(vec![c.k("func"), c.int(kt.pos), nm, ps, body, c.none()])?;
                    props.push(c.tup(vec![c.k("kv"), key, f])?);
                } else {
                    let kv = c.tv(kt)?;
                    let mut val = c.tup(vec![c.k("name"), c.int(kt.pos), kv, c.b(kt.esc)])?;
                    if self.eat("=")? {
                        let a = self.assign()?;
                        val = c.tup(vec![c.k("assign"), c.int(kt.pos), c.k("="), val, a])?;
                    }
                    props.push(c.tup(vec![c.k("kv"), key, val])?);
                }
            }
            if !self.eat(",")? { break; }
        }
        self.no_in = old;
        self.expect("}")?;
        let l = c.list(props)?;
        self.rd -= 1;
        c.tup(vec![c.k("obj"), c.int(pos), l])
    }
}

fn convert_ref(toks: &[Tok]) -> Option<Vec<PT>> {
    let mut out = Vec::with_capacity(toks.len());
    for t in toks {
        let s = match &t.v { V::S(v) => Some(chars_to_string(v)?), _ => None };
        out.push(PT { t: t.t, s, v: t.v.clone(), pos: t.pos, nl: t.nl, esc: t.esc });
    }
    Some(out)
}

/// Python's cycle collector held off while it lives, then put back as it was. The parser makes a tree (tuples, lists,
/// strings, numbers: no reference cycles, so nothing for the collector to free), and each collection it set off on the
/// way walked every object made so far again: half the parse time. What is collected and when memory comes back is
/// unchanged; the next collection simply runs after the parse.
struct GcPause(bool);

impl GcPause {
    fn new() -> Self {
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

/// js_parse(src, num, num_str, undef, frames_left) -> the statement list js.parse(src) gives, or None (declined: the
/// caller parses with js.py). num / num_str: js._num / js._num_str; undef: js.UNDEF; frames_left: how many Python
/// frames the caller has left before its recursion limit.
#[pyfunction]
pub fn js_parse<'py>(py: Python<'py>, src: &Bound<'py, PyString>, num: Bound<'py, PyAny>, num_str: Bound<'py, PyAny>,
                     undef: Bound<'py, PyAny>, frames_left: usize) -> PyResult<Option<Bound<'py, PyAny>>> {
    let s = match src.to_str() { Ok(s) => s, Err(_) => return Ok(None) };
    let _gc = GcPause::new();
    let (toks, _) = lex_tokens(py, s);
    let mut toks = match convert(toks) { Some(t) => t, None => return Ok(None) };
    if toks.last().map(|t| t.t != "eof").unwrap_or(true) {
        let pos = toks.last().map(|t| t.pos).unwrap_or(0);
        toks.push(PT { t: "eof", s: None, v: V::Eof, pos, nl: false, esc: false });
    }
    let cx = Ctx { py, num, num_str, undef, strs: RefCell::new(HashMap::new()), limit: frames_left.min(3000) };
    let mut p = P::new(&toks, 0, &cx);
    match p.program() {
        Ok(stmts) => Ok(Some(PyList::new(py, stmts)?.into_any())),
        Err(_) => Ok(None),
    }
}
