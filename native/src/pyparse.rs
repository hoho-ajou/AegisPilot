//! Python's parser in Rust: the grammar of Python 3.12 (with 3.13's type parameter defaults and 3.14's unparenthesized
//! `except A, B`), giving the tree `ast.parse` gives (pyast.rs), positions included. Hand-written recursive descent,
//! with the few backtracking points CPython's PEG grammar has (soft keywords `match` / `type`, parenthesized `with`).
//! Error recovery is not needed: a file that does not parse is reported as such, as with `ast.parse`.
use crate::pyast::*;
use crate::pylex::{fscan, lex, FPart, LexErr, Tok, K};
use crate::pynames;

#[derive(Debug)]
pub struct PErr {
    pub pos: u32,
    pub msg: String,
}

impl From<LexErr> for PErr {
    fn from(e: LexErr) -> Self { PErr { pos: e.pos, msg: e.msg.to_string() } }
}

type R<T> = Result<T, PErr>;

const HARD_KW: &[&str] = &["False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is",
    "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while", "with", "yield"];
const MAX_DEPTH: u32 = 200;
/// Links of left-nested chains (`a+a+...`, `a.b.c...`, `f()()...`, `elif` ...) along one path of the tree. Each link is one
/// level of the tree the walkers recurse over; past this the file is declined (Python reads it, with its own recursion
/// limit) instead of a tree deep enough to overflow the stack.
const MAX_CHAIN: u32 = 3000;

/// Parse a whole file.
pub fn parse_module(src: &str) -> R<Vec<Stmt>> {
    let lx = lex(src, 0, src.len(), false)?;
    let mut p = Parser { src, t: lx.toks, norm: lx.norm, i: 0, prev_e: 0, depth: 0, chain: 0 };
    let mut body = Vec::new();
    while p.tok().k != K::End {
        if p.tok().k == K::Newline { p.bump(); continue; }
        if matches!(p.tok().k, K::Indent | K::Dedent) { return p.err("unexpected indent"); }
        body.extend(p.statement()?);
    }
    Ok(body)
}

pub struct Parser<'a> {
    src: &'a str,
    t: Vec<Tok>,
    norm: Vec<String>,
    i: usize,
    prev_e: u32,
    depth: u32,
    chain: u32,
}

fn bx(e: Expr) -> Box<Expr> { Box::new(e) }

impl<'a> Parser<'a> {
    // ---- tokens
    fn tok(&self) -> Tok { self.t[self.i] }
    fn nth(&self, n: usize) -> Tok { self.t[(self.i + n).min(self.t.len() - 1)] }
    fn txt(&self, t: Tok) -> &'a str { &self.src[t.s as usize..t.e as usize] }
    fn tok_is_op(t: Tok, op: &str) -> bool { t.k == K::Op && t.op == op }
    fn tok_is_kw(&self, t: Tok, kw: &str) -> bool { t.k == K::Name && t.op != "N" && self.txt(t) == kw }
    fn is_op(&self, op: &str) -> bool { Self::tok_is_op(self.tok(), op) }
    fn is_kw(&self, kw: &str) -> bool { self.tok_is_kw(self.tok(), kw) }
    fn bump(&mut self) -> Tok {
        let t = self.tok();
        if matches!(t.k, K::Name | K::Num | K::Str | K::Op) { self.prev_e = t.e; }
        if t.k != K::End { self.i += 1; }
        t
    }
    fn eat_op(&mut self, op: &str) -> bool { if self.is_op(op) { self.bump(); true } else { false } }
    fn eat_kw(&mut self, kw: &str) -> bool { if self.is_kw(kw) { self.bump(); true } else { false } }
    fn err<T>(&self, msg: &str) -> R<T> { Err(PErr { pos: self.tok().s, msg: msg.to_string() }) }
    fn expect_op(&mut self, op: &str) -> R<Tok> {
        if self.is_op(op) { Ok(self.bump()) } else { self.err(&format!("expected '{op}'")) }
    }
    fn expect_kw(&mut self, kw: &str) -> R<Tok> {
        if self.is_kw(kw) { Ok(self.bump()) } else { self.err(&format!("expected '{kw}'")) }
    }
    fn is_name(&self, t: Tok) -> bool { t.k == K::Name && (t.op == "N" || !HARD_KW.contains(&self.txt(t))) }
    fn name_of(&self, t: Tok) -> String {
        if t.op == "N" { self.norm[t.n as usize].clone() } else { self.txt(t).to_string() }
    }
    fn name(&mut self) -> R<(String, Tok)> {
        let t = self.tok();
        if !self.is_name(t) { return self.err("expected a name"); }
        self.bump();
        Ok((self.name_of(t), t))
    }
    fn mk(&self, k: E, s: u32) -> Expr { Expr { k, s, e: self.prev_e } }
    fn save(&self) -> (usize, u32) { (self.i, self.prev_e) }
    fn restore(&mut self, s: (usize, u32)) { self.i = s.0; self.prev_e = s.1; }
    fn link(&mut self) -> R<()> {
        self.chain += 1;
        if self.chain > MAX_CHAIN { return self.err("chain too long for the compiled parser"); }
        Ok(())
    }
    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH { return self.err("too many nested parentheses or blocks"); }
        Ok(())
    }

    /// can this token start an expression (one element of a list after a comma)
    fn starts_expr(&self, t: Tok) -> bool {
        match t.k {
            K::Num | K::Str => true,
            K::Name => t.op == "N" || {
                let s = self.txt(t);
                !HARD_KW.contains(&s) || matches!(s, "True" | "False" | "None" | "lambda" | "not" | "await")
            },
            K::Op => matches!(t.op, "(" | "[" | "{" | "-" | "+" | "~" | "*" | "..."),
            _ => false,
        }
    }

    // ---- statements
    fn block(&mut self) -> R<Vec<Stmt>> {
        if self.tok().k == K::Newline {
            self.bump();
            if self.tok().k != K::Indent { return self.err("expected an indented block"); }
            self.bump();
            let mut v = Vec::new();
            while !matches!(self.tok().k, K::Dedent | K::End) {
                if self.tok().k == K::Indent { return self.err("unexpected indent"); }
                v.extend(self.statement()?);
            }
            if self.tok().k == K::Dedent { self.bump(); }
            Ok(v)
        } else {
            self.simple_stmts()
        }
    }

    fn statement(&mut self) -> R<Vec<Stmt>> {
        self.enter()?;
        let r = self.statement_in();
        self.depth -= 1;
        r
    }

    fn statement_in(&mut self) -> R<Vec<Stmt>> {
        let t = self.tok();
        if Self::tok_is_op(t, "@") { return Ok(vec![self.decorated()?]); }
        if t.k == K::Name && t.op != "N" {
            match self.txt(t) {
                "def" => return Ok(vec![self.funcdef(vec![], None)?]),
                "class" => return Ok(vec![self.classdef(vec![])?]),
                "if" => return Ok(vec![self.if_stmt()?]),
                "while" => return Ok(vec![self.while_stmt()?]),
                "for" => return Ok(vec![self.for_stmt(None)?]),
                "try" => return Ok(vec![self.try_stmt()?]),
                "with" => return Ok(vec![self.with_stmt(None)?]),
                "async" => {
                    let n = self.nth(1);
                    self.bump();
                    if self.tok_is_kw(n, "def") { return Ok(vec![self.funcdef(vec![], Some(t))?]); }
                    if self.tok_is_kw(n, "for") { return Ok(vec![self.for_stmt(Some(t))?]); }
                    if self.tok_is_kw(n, "with") { return Ok(vec![self.with_stmt(Some(t))?]); }
                    return self.err("invalid syntax");
                }
                "match" => {
                    if let Some(s) = self.match_stmt()? { return Ok(vec![s]); }
                }
                _ => {}
            }
        }
        self.simple_stmts()
    }

    fn simple_stmts(&mut self) -> R<Vec<Stmt>> {
        let mut v = Vec::new();
        loop {
            v.push(self.simple_stmt()?);
            if self.eat_op(";") {
                if self.tok().k == K::Newline { break; }
                continue;
            }
            break;
        }
        if self.tok().k != K::Newline { return self.err("invalid syntax"); }
        self.bump();
        Ok(v)
    }

    fn simple_stmt(&mut self) -> R<Stmt> {
        let t = self.tok();
        let s = t.s;
        let st = |p: &Self, k: S| Stmt { k, s, e: p.prev_e };
        if t.k == K::Name && t.op != "N" {
            match self.txt(t) {
                "pass" => { self.bump(); return Ok(st(self, S::Pass)); }
                "break" => { self.bump(); return Ok(st(self, S::Break)); }
                "continue" => { self.bump(); return Ok(st(self, S::Continue)); }
                "return" => {
                    self.bump();
                    let v = if self.starts_expr(self.tok()) { Some(self.star_expressions()?) } else { None };
                    return Ok(st(self, S::Return(v)));
                }
                "raise" => {
                    self.bump();
                    let mut exc = None;
                    let mut cause = None;
                    if self.starts_expr(self.tok()) {
                        exc = Some(self.expression()?);
                        if self.eat_kw("from") { cause = Some(self.expression()?); }
                    }
                    return Ok(st(self, S::Raise(exc, cause)));
                }
                "global" | "nonlocal" => {
                    let g = self.txt(t) == "global";
                    self.bump();
                    let mut names = vec![self.name()?.0];
                    while self.eat_op(",") { names.push(self.name()?.0); }
                    return Ok(st(self, if g { S::Global(names) } else { S::Nonlocal(names) }));
                }
                "del" => {
                    self.bump();
                    let mut v = Vec::new();
                    loop {
                        let e = self.bitwise_or()?;
                        v.push(to_target(e, Ctx::Del)?);
                        if !self.eat_op(",") { break; }
                        if !self.starts_expr(self.tok()) { break; }
                    }
                    return Ok(st(self, S::Delete(v)));
                }
                "assert" => {
                    self.bump();
                    let test = self.expression()?;
                    let msg = if self.eat_op(",") { Some(self.expression()?) } else { None };
                    return Ok(st(self, S::Assert(test, msg)));
                }
                "import" => {
                    self.bump();
                    let mut v = Vec::new();
                    loop {
                        let a = self.tok().s;
                        let mut name = self.name()?.0;
                        while self.eat_op(".") { name.push('.'); name.push_str(&self.name()?.0); }
                        let asname = if self.eat_kw("as") { Some(self.name()?.0) } else { None };
                        v.push(Alias { name, asname, s: a, e: self.prev_e });
                        if !self.eat_op(",") { break; }
                    }
                    return Ok(st(self, S::Import(v)));
                }
                "from" => return self.from_import(),
                "type" => {
                    let n = self.nth(1);
                    let n2 = self.nth(2);
                    if self.is_name(n) && (Self::tok_is_op(n2, "=") || Self::tok_is_op(n2, "[")) {
                        self.bump();
                        let (name, nt) = self.name()?;
                        let target = Expr { k: E::Name(name, Ctx::Store), s: nt.s, e: nt.e };
                        let tp = if self.is_op("[") { self.type_params()? } else { vec![] };
                        self.expect_op("=")?;
                        let value = self.expression()?;
                        return Ok(st(self, S::TypeAlias(target, tp, value)));
                    }
                }
                _ => {}
            }
        }
        // expression, assignment, annotated or augmented assignment
        let first_paren = self.is_op("(");
        let first = if self.is_kw("yield") { self.yield_expr()? } else { self.star_expressions()? };
        if self.is_op(":") {
            self.bump();
            let simple = matches!(first.k, E::Name(..)) && !first_paren;
            let target = match first.k {
                E::Name(..) | E::Attribute(..) | E::Subscript(..) => to_target(first, Ctx::Store)?,
                _ => return Err(PErr { pos: first.s, msg: "illegal target for annotation".into() }),
            };
            let ann = self.expression()?;
            let value = if self.eat_op("=") { Some(self.rhs()?) } else { None };
            return Ok(st(self, S::AnnAssign(target, ann, value, simple)));
        }
        if self.tok().k == K::Op {
            let op = match self.tok().op {
                "+=" => Some(Op::Add), "-=" => Some(Op::Sub), "*=" => Some(Op::Mult), "@=" => Some(Op::MatMult),
                "/=" => Some(Op::Div), "%=" => Some(Op::Mod), "&=" => Some(Op::BitAnd), "|=" => Some(Op::BitOr),
                "^=" => Some(Op::BitXor), "<<=" => Some(Op::LShift), ">>=" => Some(Op::RShift), "**=" => Some(Op::Pow),
                "//=" => Some(Op::FloorDiv), _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let target = match first.k {
                    E::Name(..) | E::Attribute(..) | E::Subscript(..) => to_target(first, Ctx::Store)?,
                    _ => return Err(PErr { pos: first.s, msg: "illegal expression for augmented assignment".into() }),
                };
                let value = self.rhs()?;
                return Ok(st(self, S::AugAssign(target, op, value)));
            }
        }
        if self.is_op("=") {
            let mut targets = vec![first];
            let mut value;
            loop {
                self.bump();
                value = self.rhs()?;
                if !self.is_op("=") { break; }
                targets.push(value);
            }
            let targets = targets.into_iter().map(|t| to_target(t, Ctx::Store)).collect::<R<Vec<_>>>()?;
            return Ok(st(self, S::Assign(targets, value)));
        }
        if matches!(first.k, E::Starred(..)) {
            return Err(PErr { pos: first.s, msg: "can't use starred expression here".into() });
        }
        Ok(st(self, S::Expr(first)))
    }

    fn rhs(&mut self) -> R<Expr> {
        if self.is_kw("yield") { self.yield_expr() } else { self.star_expressions() }
    }

    fn from_import(&mut self) -> R<Stmt> {
        let s = self.bump().s;
        let mut level = 0u32;
        loop {
            if self.eat_op(".") { level += 1; } else if self.eat_op("...") { level += 3; } else { break; }
        }
        let module = if self.is_kw("import") {
            if level == 0 { return self.err("invalid syntax"); }
            None
        } else {
            let mut m = self.name()?.0;
            while self.eat_op(".") { m.push('.'); m.push_str(&self.name()?.0); }
            Some(m)
        };
        self.expect_kw("import")?;
        let mut names = Vec::new();
        if self.is_op("*") {
            let t = self.bump();
            names.push(Alias { name: "*".into(), asname: None, s: t.s, e: t.e });
        } else {
            let paren = self.eat_op("(");
            loop {
                let a = self.tok().s;
                let name = self.name()?.0;
                let asname = if self.eat_kw("as") { Some(self.name()?.0) } else { None };
                names.push(Alias { name, asname, s: a, e: self.prev_e });
                if !self.eat_op(",") { break; }
                if paren && self.is_op(")") { break; }
                if !paren && !self.is_name(self.tok()) { return self.err("trailing comma not allowed without surrounding parentheses"); }
            }
            if paren { self.expect_op(")")?; }
        }
        Ok(Stmt { k: S::ImportFrom(module, names, level), s, e: self.prev_e })
    }

    fn decorated(&mut self) -> R<Stmt> {
        let mut decs = Vec::new();
        while self.eat_op("@") {
            decs.push(self.named_expression()?);
            if self.tok().k != K::Newline { return self.err("invalid syntax"); }
            self.bump();
        }
        let t = self.tok();
        if self.tok_is_kw(t, "def") { return self.funcdef(decs, None); }
        if self.tok_is_kw(t, "class") { return self.classdef(decs); }
        if self.tok_is_kw(t, "async") && self.tok_is_kw(self.nth(1), "def") {
            self.bump();
            return self.funcdef(decs, Some(t));
        }
        self.err("invalid syntax")
    }

    fn funcdef(&mut self, decorators: Vec<Expr>, async_tok: Option<Tok>) -> R<Stmt> {
        let d = self.expect_kw("def")?;
        let s = async_tok.map(|t| t.s).unwrap_or(d.s);
        let name = self.name()?.0;
        let type_params = if self.is_op("[") { self.type_params()? } else { vec![] };
        self.expect_op("(")?;
        let args = self.params(false, ")")?;
        self.expect_op(")")?;
        let returns = if self.eat_op("->") { Some(self.expression()?) } else { None };
        self.expect_op(":")?;
        let body = self.block()?;
        let f = FuncDef { name, args, body, decorators, returns, type_params, is_async: async_tok.is_some() };
        Ok(Stmt { k: S::FunctionDef(Box::new(f)), s, e: self.prev_e })
    }

    fn classdef(&mut self, decorators: Vec<Expr>) -> R<Stmt> {
        let s = self.expect_kw("class")?.s;
        let name = self.name()?.0;
        let type_params = if self.is_op("[") { self.type_params()? } else { vec![] };
        let (mut bases, mut keywords) = (vec![], vec![]);
        if self.is_op("(") {
            let o = self.bump().s;
            let (b, k) = self.call_args(o)?;
            bases = b;
            keywords = k;
        }
        self.expect_op(":")?;
        let body = self.block()?;
        let c = ClassDef { name, bases, keywords, body, decorators, type_params };
        Ok(Stmt { k: S::ClassDef(Box::new(c)), s, e: self.prev_e })
    }

    fn type_params(&mut self) -> R<Vec<TypeParam>> {
        self.expect_op("[")?;
        let mut v = Vec::new();
        loop {
            if self.is_op("]") { break; }
            let s = self.tok().s;
            let (k, name) = if self.eat_op("*") {
                (TPK::TypeVarTuple, self.name()?.0)
            } else if self.eat_op("**") {
                (TPK::ParamSpec, self.name()?.0)
            } else {
                let name = self.name()?.0;
                let bound = if self.eat_op(":") { Some(bx(self.expression()?)) } else { None };
                (TPK::TypeVar(bound), name)
            };
            let default = if self.eat_op("=") {
                Some(if matches!(k, TPK::TypeVarTuple) && self.is_op("*") { self.star_expression()? } else { self.expression()? })
            } else { None };
            v.push(TypeParam { k, name, default, s, e: self.prev_e });
            if !self.eat_op(",") { break; }
        }
        self.expect_op("]")?;
        if v.is_empty() { return self.err("type parameter list cannot be empty"); }
        Ok(v)
    }

    fn params(&mut self, lambda: bool, close: &str) -> R<Args> {
        let mut a = Args::default();
        let mut star = false;
        let mut slash = false;
        let mut any_default = false;
        loop {
            if self.is_op(close) { break; }
            if self.is_op("/") {
                if slash || star || a.args.is_empty() { return self.err("invalid syntax: '/'"); }
                self.bump();
                slash = true;
                a.posonly = std::mem::take(&mut a.args);
            } else if self.is_op("**") {
                self.bump();
                let p = self.param(lambda, false)?;
                if self.is_op("=") { return self.err("var-keyword argument cannot have default value"); }
                a.kwarg = Some(p);
                self.eat_op(",");
                if !self.is_op(close) { return self.err("arguments cannot follow var-keyword argument"); }
                break;
            } else if self.is_op("*") {
                if star { return self.err("* argument may appear only once"); }
                self.bump();
                star = true;
                if self.is_op(",") || self.is_op(close) {
                    let n = self.nth(1);
                    if self.is_op(close) || Self::tok_is_op(n, close) || Self::tok_is_op(n, "**") {
                        return self.err("named arguments must follow bare *");
                    }
                } else {
                    let p = self.param(lambda, true)?;
                    if self.is_op("=") { return self.err("var-positional argument cannot have default value"); }
                    a.vararg = Some(p);
                }
            } else {
                let p = self.param(lambda, false)?;
                let d = if self.eat_op("=") { Some(self.expression()?) } else { None };
                if star {
                    a.kwonly.push(p);
                    a.kw_defaults.push(d);
                } else {
                    match d {
                        Some(d) => { any_default = true; a.defaults.push(d); }
                        None if any_default => return self.err("parameter without a default follows parameter with a default"),
                        None => {}
                    }
                    a.args.push(p);
                }
            }
            if !self.eat_op(",") { break; }
        }
        Ok(a)
    }

    fn param(&mut self, lambda: bool, star_ann: bool) -> R<Arg> {
        let (name, t) = self.name()?;
        let annotation = if !lambda && self.eat_op(":") {
            Some(if star_ann && self.is_op("*") { self.star_expression()? } else { self.expression()? })
        } else { None };
        Ok(Arg { name, annotation, s: t.s, e: self.prev_e })
    }

    fn if_stmt(&mut self) -> R<Stmt> {
        let base = self.chain;
        let r = self.if_stmt_();
        self.chain = base;
        r
    }

    fn if_stmt_(&mut self) -> R<Stmt> {
        self.link()?;
        let s = self.bump().s; // if / elif
        let test = self.named_expression()?;
        self.expect_op(":")?;
        let body = self.block()?;
        let orelse = if self.is_kw("elif") {
            vec![self.if_stmt()?]
        } else if self.eat_kw("else") {
            self.expect_op(":")?;
            self.block()?
        } else { vec![] };
        Ok(Stmt { k: S::If(test, body, orelse), s, e: self.prev_e })
    }

    fn while_stmt(&mut self) -> R<Stmt> {
        let s = self.bump().s;
        let test = self.named_expression()?;
        self.expect_op(":")?;
        let body = self.block()?;
        let orelse = self.else_block()?;
        Ok(Stmt { k: S::While(test, body, orelse), s, e: self.prev_e })
    }

    fn else_block(&mut self) -> R<Vec<Stmt>> {
        if self.eat_kw("else") {
            self.expect_op(":")?;
            self.block()
        } else { Ok(vec![]) }
    }

    fn for_stmt(&mut self, async_tok: Option<Tok>) -> R<Stmt> {
        let f = self.expect_kw("for")?;
        let s = async_tok.map(|t| t.s).unwrap_or(f.s);
        let target = self.star_targets()?;
        self.expect_kw("in")?;
        let iter = self.star_expressions()?;
        self.expect_op(":")?;
        let body = self.block()?;
        let orelse = self.else_block()?;
        Ok(Stmt { k: S::For { is_async: async_tok.is_some(), target, iter, body, orelse }, s, e: self.prev_e })
    }

    fn with_item(&mut self) -> R<WithItem> {
        let ctx = self.expression()?;
        let vars = if self.eat_kw("as") {
            let t = self.star_target_one()?;
            if !(self.is_op(",") || self.is_op(")") || self.is_op(":")) { return self.err("invalid syntax"); }
            Some(to_target(t, Ctx::Store)?)
        } else { None };
        Ok(WithItem { ctx, vars })
    }

    fn with_stmt(&mut self, async_tok: Option<Tok>) -> R<Stmt> {
        let w = self.expect_kw("with")?;
        let s = async_tok.map(|t| t.s).unwrap_or(w.s);
        let mut items = None;
        if self.is_op("(") {
            let sv = self.save();
            self.bump();
            let mut v = Vec::new();
            let ok = loop {
                match self.with_item() {
                    Ok(it) => v.push(it),
                    Err(_) => break false,
                }
                if self.eat_op(",") {
                    if self.is_op(")") { break true; }
                    continue;
                }
                break true;
            };
            if ok && self.eat_op(")") && self.is_op(":") { items = Some(v); } else { self.restore(sv); }
        }
        let items = match items {
            Some(v) => v,
            None => {
                let mut v = vec![self.with_item()?];
                while self.eat_op(",") { v.push(self.with_item()?); }
                v
            }
        };
        self.expect_op(":")?;
        let body = self.block()?;
        Ok(Stmt { k: S::With { is_async: async_tok.is_some(), items, body }, s, e: self.prev_e })
    }

    fn try_stmt(&mut self) -> R<Stmt> {
        let s = self.bump().s;
        self.expect_op(":")?;
        let body = self.block()?;
        let mut handlers = Vec::new();
        let mut star = None;
        while self.is_kw("except") {
            let hs = self.bump().s;
            let is_star = self.eat_op("*");
            if *star.get_or_insert(is_star) != is_star {
                return self.err("cannot have both 'except' and 'except*' on the same 'try'");
            }
            let mut typ = None;
            let mut name = None;
            if !self.is_op(":") {
                let ts = self.tok().s;
                let first = self.expression()?;
                typ = Some(if self.is_op(",") {
                    let mut v = vec![first];
                    while self.eat_op(",") {
                        if self.is_op(":") || self.is_kw("as") { break; }
                        v.push(self.expression()?);
                    }
                    Expr { k: E::Tuple(v, Ctx::Load), s: ts, e: self.prev_e }
                } else { first });
                if self.eat_kw("as") { name = Some(self.name()?.0); }
            } else if is_star {
                return self.err("expected one or more exception types");
            }
            self.expect_op(":")?;
            let hb = self.block()?;
            handlers.push(Handler { typ, name, body: hb, s: hs, e: self.prev_e });
        }
        let orelse = if !handlers.is_empty() { self.else_block()? } else { vec![] };
        let finalbody = if self.eat_kw("finally") {
            self.expect_op(":")?;
            self.block()?
        } else { vec![] };
        if handlers.is_empty() && finalbody.is_empty() { return self.err("expected 'except' or 'finally' block"); }
        Ok(Stmt { k: S::Try { body, handlers, orelse, finalbody, star: star.unwrap_or(false) }, s, e: self.prev_e })
    }

    /// `match` is a soft keyword: None (nothing consumed) when this is not a match statement
    fn match_stmt(&mut self) -> R<Option<Stmt>> {
        let sv = self.save();
        let s = self.bump().s;
        let subject = (|| -> R<Expr> {
            let ss = self.tok().s;
            let first = self.star_named_expression()?;
            if self.is_op(",") {
                let mut v = vec![first];
                while self.eat_op(",") {
                    if self.is_op(":") { break; }
                    v.push(self.star_named_expression()?);
                }
                Ok(Expr { k: E::Tuple(v, Ctx::Load), s: ss, e: self.prev_e })
            } else if matches!(first.k, E::Starred(..)) {
                self.err("invalid syntax")
            } else { Ok(first) }
        })();
        let subject = match subject {
            Ok(e) if self.is_op(":") && self.nth(1).k == K::Newline && self.nth(2).k == K::Indent => e,
            _ => { self.restore(sv); return Ok(None); }
        };
        self.bump();
        self.bump();
        self.bump();
        let mut cases = Vec::new();
        while !matches!(self.tok().k, K::Dedent | K::End) {
            if !self.is_kw_soft("case") { return self.err("expected 'case'"); }
            self.bump();
            let pattern = self.patterns()?;
            let guard = if self.eat_kw("if") { Some(self.named_expression()?) } else { None };
            self.expect_op(":")?;
            let body = self.block()?;
            cases.push(Case { pattern, guard, body });
        }
        if self.tok().k == K::Dedent { self.bump(); }
        if cases.is_empty() { return self.err("expected 'case'"); }
        Ok(Some(Stmt { k: S::Match(subject, cases), s, e: self.prev_e }))
    }

    fn is_kw_soft(&self, w: &str) -> bool { let t = self.tok(); t.k == K::Name && t.op != "N" && self.txt(t) == w }

    // ---- patterns
    fn patterns(&mut self) -> R<Pattern> {
        let s = self.tok().s;
        let first = self.maybe_star_pattern()?;
        if self.is_op(",") {
            let mut v = vec![first];
            while self.eat_op(",") {
                if self.is_op(":") || self.is_kw("if") { break; }
                v.push(self.maybe_star_pattern()?);
            }
            return Ok(Pattern { k: P::Sequence(v), s, e: self.prev_e });
        }
        if matches!(first.k, P::Star(..)) { return self.err("invalid syntax"); }
        Ok(first)
    }

    fn maybe_star_pattern(&mut self) -> R<Pattern> {
        if self.is_op("*") {
            let s = self.bump().s;
            let (n, _) = self.name()?;
            return Ok(Pattern { k: P::Star(if n == "_" { None } else { Some(n) }), s, e: self.prev_e });
        }
        self.pattern()
    }

    fn pattern(&mut self) -> R<Pattern> {
        self.enter()?;
        let r = (|| {
            let s = self.tok().s;
            let p = self.or_pattern()?;
            if self.eat_kw("as") {
                let (n, _) = self.name()?;
                if n == "_" { return self.err("cannot use '_' as a target"); }
                return Ok(Pattern { k: P::As(Some(Box::new(p)), Some(n)), s, e: self.prev_e });
            }
            Ok(p)
        })();
        self.depth -= 1;
        r
    }

    fn or_pattern(&mut self) -> R<Pattern> {
        let s = self.tok().s;
        let first = self.closed_pattern()?;
        if !self.is_op("|") { return Ok(first); }
        let mut v = vec![first];
        while self.eat_op("|") { v.push(self.closed_pattern()?); }
        Ok(Pattern { k: P::Or(v), s, e: self.prev_e })
    }

    /// a literal or value usable in a pattern (a number, signed or complex, strings, a dotted name)
    fn pattern_value(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let t = self.tok();
        if t.k == K::Str {
            let e = self.strings()?;
            if matches!(e.k, E::JoinedStr(..)) { return Err(PErr { pos: s, msg: "patterns may only match literals and attribute lookups".into() }); }
            return Ok(e);
        }
        if t.k == K::Name && t.op != "N" && matches!(self.txt(t), "None" | "True" | "False") { return self.atom(); }
        if self.is_name(t) {
            let (n, nt) = self.name()?;
            let mut e = Expr { k: E::Name(n, Ctx::Load), s: nt.s, e: nt.e };
            if !self.is_op(".") { return self.err("invalid pattern key"); }
            while self.eat_op(".") {
                let (a, _) = self.name()?;
                e = Expr { k: E::Attribute(bx(e), a, Ctx::Load), s, e: self.prev_e };
            }
            return Ok(e);
        }
        // signed number, maybe complex
        let neg = self.eat_op("-");
        if self.tok().k != K::Num { return self.err("invalid pattern"); }
        let nt = self.bump();
        let mut e = Expr { k: E::Constant(num_const(self.txt(nt), nt.s)?), s: nt.s, e: nt.e };
        if neg { e = Expr { k: E::UnaryOp(UOp::USub, bx(e)), s, e: self.prev_e }; }
        if self.is_op("+") || self.is_op("-") {
            let op = if self.bump().op == "+" { Op::Add } else { Op::Sub };
            if self.tok().k != K::Num { return self.err("invalid pattern"); }
            let it = self.bump();
            let c = num_const(self.txt(it), it.s)?;
            if !matches!(c, Const::Complex(_)) { return Err(PErr { pos: it.s, msg: "imaginary number required in complex literal".into() }); }
            let r = Expr { k: E::Constant(c), s: it.s, e: it.e };
            e = Expr { k: E::BinOp(bx(e), op, bx(r)), s, e: self.prev_e };
        }
        Ok(e)
    }

    fn closed_pattern(&mut self) -> R<Pattern> {
        let t = self.tok();
        let s = t.s;
        if t.k == K::Name && t.op != "N" && matches!(self.txt(t), "None" | "True" | "False") {
            self.bump();
            let c = match self.txt(t) { "None" => Const::None, "True" => Const::True, _ => Const::False };
            return Ok(Pattern { k: P::Singleton(c), s, e: t.e });
        }
        if t.k == K::Str || t.k == K::Num || Self::tok_is_op(t, "-") {
            let v = self.pattern_value()?;
            return Ok(Pattern { s: v.s, e: v.e, k: P::Value(v) });
        }
        if self.is_name(t) {
            let (n, nt) = self.name()?;
            if !self.is_op(".") && !self.is_op("(") {
                return Ok(Pattern { k: P::As(None, if n == "_" { None } else { Some(n) }), s, e: nt.e });
            }
            let mut cls = Expr { k: E::Name(n, Ctx::Load), s: nt.s, e: nt.e };
            while self.eat_op(".") {
                let (a, _) = self.name()?;
                cls = Expr { k: E::Attribute(bx(cls), a, Ctx::Load), s, e: self.prev_e };
            }
            if !self.is_op("(") {
                return Ok(Pattern { s: cls.s, e: cls.e, k: P::Value(cls) });
            }
            self.bump();
            let (mut pos, mut kn, mut kp) = (vec![], vec![], vec![]);
            loop {
                if self.is_op(")") { break; }
                if self.is_name(self.tok()) && Self::tok_is_op(self.nth(1), "=") {
                    kn.push(self.name()?.0);
                    self.bump();
                    kp.push(self.pattern()?);
                } else {
                    if !kn.is_empty() { return self.err("positional patterns follow keyword patterns"); }
                    pos.push(self.pattern()?);
                }
                if !self.eat_op(",") { break; }
            }
            self.expect_op(")")?;
            return Ok(Pattern { k: P::Class(cls, pos, kn, kp), s, e: self.prev_e });
        }
        if self.eat_op("(") {
            if self.eat_op(")") { return Ok(Pattern { k: P::Sequence(vec![]), s, e: self.prev_e }); }
            let first = self.maybe_star_pattern()?;
            if self.is_op(",") {
                let mut v = vec![first];
                while self.eat_op(",") {
                    if self.is_op(")") { break; }
                    v.push(self.maybe_star_pattern()?);
                }
                self.expect_op(")")?;
                return Ok(Pattern { k: P::Sequence(v), s, e: self.prev_e });
            }
            self.expect_op(")")?;
            if matches!(first.k, P::Star(..)) { return Err(PErr { pos: s, msg: "invalid syntax".into() }); }
            return Ok(first);
        }
        if self.eat_op("[") {
            let mut v = vec![];
            while !self.is_op("]") {
                v.push(self.maybe_star_pattern()?);
                if !self.eat_op(",") { break; }
            }
            self.expect_op("]")?;
            return Ok(Pattern { k: P::Sequence(v), s, e: self.prev_e });
        }
        if self.eat_op("{") {
            let (mut keys, mut pats, mut rest) = (vec![], vec![], None);
            while !self.is_op("}") {
                if self.eat_op("**") {
                    rest = Some(self.name()?.0);
                    self.eat_op(",");
                    break;
                }
                let k = self.pattern_value()?;
                self.expect_op(":")?;
                keys.push(k);
                pats.push(self.pattern()?);
                if !self.eat_op(",") { break; }
            }
            self.expect_op("}")?;
            return Ok(Pattern { k: P::Mapping(keys, pats, rest), s, e: self.prev_e });
        }
        self.err("invalid pattern")
    }

    // ---- expressions
    fn star_expressions(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.star_expression()?;
        if !self.is_op(",") { return Ok(first); }
        let mut v = vec![first];
        while self.eat_op(",") {
            if !self.starts_expr(self.tok()) { break; }
            v.push(self.star_expression()?);
        }
        Ok(self.mk(E::Tuple(v, Ctx::Load), s))
    }

    fn star_expression(&mut self) -> R<Expr> {
        if self.is_op("*") {
            let s = self.bump().s;
            let v = self.bitwise_or()?;
            return Ok(self.mk(E::Starred(bx(v), Ctx::Load), s));
        }
        self.expression()
    }

    fn star_named_expression(&mut self) -> R<Expr> {
        if self.is_op("*") {
            let s = self.bump().s;
            let v = self.bitwise_or()?;
            return Ok(self.mk(E::Starred(bx(v), Ctx::Load), s));
        }
        self.named_expression()
    }

    fn named_expression(&mut self) -> R<Expr> {
        let t = self.tok();
        if self.is_name(t) && Self::tok_is_op(self.nth(1), ":=") {
            let (n, nt) = self.name()?;
            self.bump();
            let v = self.expression()?;
            let target = Expr { k: E::Name(n, Ctx::Store), s: nt.s, e: nt.e };
            return Ok(self.mk(E::NamedExpr(bx(target), bx(v)), t.s));
        }
        let e = self.expression()?;
        if self.is_op(":=") { return Err(PErr { pos: e.s, msg: "cannot use assignment expressions with this target".into() }); }
        Ok(e)
    }

    fn expression(&mut self) -> R<Expr> {
        self.enter()?;
        let r = self.expression_in();
        self.depth -= 1;
        r
    }

    fn expression_in(&mut self) -> R<Expr> {
        if self.is_kw("lambda") {
            let s = self.bump().s;
            let args = self.params(true, ":")?;
            self.expect_op(":")?;
            let body = self.expression()?;
            return Ok(self.mk(E::Lambda(Box::new(args), bx(body)), s));
        }
        let s = self.tok().s;
        let body = self.disjunction()?;
        if self.is_kw("if") {
            self.bump();
            let test = self.disjunction()?;
            self.expect_kw("else")?;
            let orelse = self.expression()?;
            return Ok(self.mk(E::IfExp(bx(test), bx(body), bx(orelse)), s));
        }
        Ok(body)
    }

    fn yield_expr(&mut self) -> R<Expr> {
        let s = self.bump().s;
        if self.eat_kw("from") {
            let v = self.expression()?;
            return Ok(self.mk(E::YieldFrom(bx(v)), s));
        }
        let v = if self.starts_expr(self.tok()) { Some(bx(self.star_expressions()?)) } else { None };
        Ok(self.mk(E::Yield(v), s))
    }

    fn disjunction(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.conjunction()?;
        if !self.is_kw("or") { return Ok(first); }
        let mut v = vec![first];
        while self.eat_kw("or") { v.push(self.conjunction()?); }
        Ok(self.mk(E::BoolOp(false, v), s))
    }

    fn conjunction(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.inversion()?;
        if !self.is_kw("and") { return Ok(first); }
        let mut v = vec![first];
        while self.eat_kw("and") { v.push(self.inversion()?); }
        Ok(self.mk(E::BoolOp(true, v), s))
    }

    fn inversion(&mut self) -> R<Expr> {
        if self.is_kw("not") {
            self.enter()?;
            let s = self.bump().s;
            let v = self.inversion();
            self.depth -= 1;
            return Ok(self.mk(E::UnaryOp(UOp::Not, bx(v?)), s));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.bitwise_or()?;
        let mut ops = vec![];
        let mut cmps = vec![];
        loop {
            let t = self.tok();
            let op = if t.k == K::Op {
                match t.op { "==" => Cmp::Eq, "!=" => Cmp::NotEq, "<" => Cmp::Lt, "<=" => Cmp::LtE, ">" => Cmp::Gt,
                             ">=" => Cmp::GtE, _ => break }
            } else if self.tok_is_kw(t, "in") {
                Cmp::In
            } else if self.tok_is_kw(t, "not") && self.tok_is_kw(self.nth(1), "in") {
                self.bump();
                Cmp::NotIn
            } else if self.tok_is_kw(t, "is") {
                if self.tok_is_kw(self.nth(1), "not") { self.bump(); Cmp::IsNot } else { Cmp::Is }
            } else { break };
            self.bump();
            ops.push(op);
            cmps.push(self.bitwise_or()?);
        }
        if ops.is_empty() { return Ok(first); }
        Ok(self.mk(E::Compare(bx(first), ops, cmps), s))
    }

    fn binary(&mut self, level: u8) -> R<Expr> {
        let base = self.chain;
        let r = self.binary_(level);
        self.chain = base;
        r
    }

    fn binary_(&mut self, level: u8) -> R<Expr> {
        let s = self.tok().s;
        let mut l = if level == 5 { self.factor()? } else { self.binary(level + 1)? };
        loop {
            let t = self.tok();
            if t.k != K::Op { break; }
            let op = match (level, t.op) {
                (0, "|") => Op::BitOr, (1, "^") => Op::BitXor, (2, "&") => Op::BitAnd,
                (3, "<<") => Op::LShift, (3, ">>") => Op::RShift, (4, "+") => Op::Add, (4, "-") => Op::Sub,
                (5, "*") => Op::Mult, (5, "/") => Op::Div, (5, "//") => Op::FloorDiv, (5, "%") => Op::Mod,
                (5, "@") => Op::MatMult, _ => break,
            };
            self.bump();
            self.link()?;
            let r = if level == 5 { self.factor()? } else { self.binary(level + 1)? };
            l = self.mk(E::BinOp(bx(l), op, bx(r)), s);
        }
        Ok(l)
    }

    fn bitwise_or(&mut self) -> R<Expr> { self.binary(0) }

    fn factor(&mut self) -> R<Expr> {
        let t = self.tok();
        if t.k == K::Op && matches!(t.op, "+" | "-" | "~") {
            self.enter()?;
            self.bump();
            let v = self.factor();
            self.depth -= 1;
            let op = match t.op { "+" => UOp::UAdd, "-" => UOp::USub, _ => UOp::Invert };
            return Ok(self.mk(E::UnaryOp(op, bx(v?)), t.s));
        }
        self.power()
    }

    fn power(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let a = if self.is_kw("await") {
            self.bump();
            let p = self.primary()?;
            self.mk(E::Await(bx(p)), s)
        } else { self.primary()? };
        if self.eat_op("**") {
            self.enter()?;
            let r = self.factor();
            self.depth -= 1;
            return Ok(self.mk(E::BinOp(bx(a), Op::Pow, bx(r?)), s));
        }
        Ok(a)
    }

    fn primary(&mut self) -> R<Expr> {
        let base = self.chain;
        let r = self.primary_();
        self.chain = base;
        r
    }

    fn primary_(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let mut e = self.atom()?;
        loop {
            if self.is_op(".") || self.is_op("(") || self.is_op("[") { self.link()?; }
            if self.eat_op(".") {
                let (n, _) = self.name()?;
                e = self.mk(E::Attribute(bx(e), n, Ctx::Load), s);
            } else if self.is_op("(") {
                let o = self.bump().s;
                let (a, k) = self.call_args(o)?;
                e = self.mk(E::Call(bx(e), a, k), s);
            } else if self.eat_op("[") {
                let sl = self.slices()?;
                self.expect_op("]")?;
                e = self.mk(E::Subscript(bx(e), bx(sl), Ctx::Load), s);
            } else { break; }
        }
        Ok(e)
    }

    /// after `(`; consumes the closing `)`
    fn call_args(&mut self, open: u32) -> R<(Vec<Expr>, Vec<Keyword>)> {
        let (mut args, mut kws) = (vec![], vec![]);
        let (mut kw_seen, mut dstar) = (false, false);
        loop {
            if self.eat_op(")") { break; }
            let s = self.tok().s;
            if self.eat_op("*") {
                let v = self.expression()?;
                if dstar { return Err(PErr { pos: s, msg: "iterable argument unpacking follows keyword argument unpacking".into() }); }
                args.push(self.mk(E::Starred(bx(v), Ctx::Load), s));
            } else if self.eat_op("**") {
                let v = self.expression()?;
                kws.push(Keyword { arg: None, value: v, s, e: self.prev_e });
                dstar = true;
            } else if self.is_name(self.tok()) && Self::tok_is_op(self.nth(1), "=") {
                let (n, _) = self.name()?;
                self.bump();
                let v = self.expression()?;
                kws.push(Keyword { arg: Some(n), value: v, s, e: self.prev_e });
                kw_seen = true;
            } else {
                let v = self.named_expression()?;
                if self.is_kw("for") || (self.is_kw("async") && self.tok_is_kw(self.nth(1), "for")) {
                    let gens = self.comp_for()?;
                    if !args.is_empty() || !kws.is_empty() || !self.is_op(")") {
                        return Err(PErr { pos: v.s, msg: "Generator expression must be parenthesized".into() });
                    }
                    self.bump();
                    args.push(Expr { k: E::GeneratorExp(bx(v), gens), s: open, e: self.prev_e });
                    return Ok((args, kws));
                }
                if dstar { return Err(PErr { pos: v.s, msg: "positional argument follows keyword argument unpacking".into() }); }
                if kw_seen { return Err(PErr { pos: v.s, msg: "positional argument follows keyword argument".into() }); }
                args.push(v);
            }
            if !self.eat_op(",") {
                self.expect_op(")")?;
                break;
            }
        }
        Ok((args, kws))
    }

    /// after `[`; leaves the closing `]`
    fn slices(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.slice()?;
        if !self.is_op(",") { return Ok(first); }
        let mut v = vec![first];
        while self.eat_op(",") {
            if self.is_op("]") { break; }
            v.push(self.slice()?);
        }
        Ok(self.mk(E::Tuple(v, Ctx::Load), s))
    }

    fn slice(&mut self) -> R<Expr> {
        let s = self.tok().s;
        if self.eat_op("*") {
            let v = self.bitwise_or()?;
            return Ok(self.mk(E::Starred(bx(v), Ctx::Load), s));
        }
        let lower = if self.is_op(":") { None } else { Some(self.named_expression()?) };
        if !self.is_op(":") { return Ok(lower.unwrap()); }
        self.bump();
        let end = |p: &Self| p.is_op(":") || p.is_op(",") || p.is_op("]");
        let upper = if end(self) { None } else { Some(bx(self.expression()?)) };
        let step = if self.eat_op(":") {
            if self.is_op(",") || self.is_op("]") { None } else { Some(bx(self.expression()?)) }
        } else { None };
        Ok(self.mk(E::Slice(lower.map(bx), upper, step), s))
    }

    fn comp_for(&mut self) -> R<Vec<Comp>> {
        let mut v = vec![];
        loop {
            let is_async = if self.is_kw("async") && self.tok_is_kw(self.nth(1), "for") { self.bump(); true } else { false };
            if !self.eat_kw("for") { break; }
            let target = self.star_targets()?;
            self.expect_kw("in")?;
            let iter = self.disjunction()?;
            let mut ifs = vec![];
            while self.eat_kw("if") { ifs.push(self.disjunction()?); }
            v.push(Comp { target, iter, ifs, is_async });
        }
        if v.is_empty() { return self.err("invalid syntax"); }
        Ok(v)
    }

    fn star_target_one(&mut self) -> R<Expr> {
        if self.is_op("*") {
            let s = self.bump().s;
            if self.is_op("*") { return self.err("invalid syntax"); }
            let v = self.star_target_one()?;
            return Ok(self.mk(E::Starred(bx(v), Ctx::Load), s));
        }
        self.bitwise_or()
    }

    fn star_targets(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let first = self.star_target_one()?;
        if !self.is_op(",") { return to_target(first, Ctx::Store); }
        let mut v = vec![first];
        while self.eat_op(",") {
            let t = self.tok();
            if !(self.is_name(t) || Self::tok_is_op(t, "(") || Self::tok_is_op(t, "[") || Self::tok_is_op(t, "*")) { break; }
            v.push(self.star_target_one()?);
        }
        to_target(self.mk(E::Tuple(v, Ctx::Load), s), Ctx::Store)
    }

    fn atom(&mut self) -> R<Expr> {
        let t = self.tok();
        let s = t.s;
        match t.k {
            K::Num => {
                self.bump();
                Ok(Expr { k: E::Constant(num_const(self.txt(t), t.s)?), s, e: t.e })
            }
            K::Str => self.strings(),
            K::Name => {
                if t.op != "N" {
                    let c = match self.txt(t) {
                        "None" => Some(Const::None), "True" => Some(Const::True), "False" => Some(Const::False), _ => None,
                    };
                    if let Some(c) = c {
                        self.bump();
                        return Ok(Expr { k: E::Constant(c), s, e: t.e });
                    }
                }
                let (n, _) = self.name()?;
                Ok(Expr { k: E::Name(n, Ctx::Load), s, e: t.e })
            }
            K::Op => match t.op {
                "..." => { self.bump(); Ok(Expr { k: E::Constant(Const::Ellipsis), s, e: t.e }) }
                "(" => {
                    self.enter()?;
                    let r = self.paren();
                    self.depth -= 1;
                    r
                }
                "[" => {
                    self.enter()?;
                    let r = self.list();
                    self.depth -= 1;
                    r
                }
                "{" => {
                    self.enter()?;
                    let r = self.brace();
                    self.depth -= 1;
                    r
                }
                _ => self.err("invalid syntax"),
            },
            _ => self.err("invalid syntax"),
        }
    }

    fn paren(&mut self) -> R<Expr> {
        let s = self.bump().s;
        if self.eat_op(")") { return Ok(self.mk(E::Tuple(vec![], Ctx::Load), s)); }
        if self.is_kw("yield") {
            let y = self.yield_expr()?;
            self.expect_op(")")?;
            return Ok(y);
        }
        let first = self.star_named_expression()?;
        if self.is_kw("for") || (self.is_kw("async") && self.tok_is_kw(self.nth(1), "for")) {
            let gens = self.comp_for()?;
            self.expect_op(")")?;
            return Ok(self.mk(E::GeneratorExp(bx(first), gens), s));
        }
        if self.is_op(",") {
            let mut v = vec![first];
            while self.eat_op(",") {
                if self.is_op(")") { break; }
                v.push(self.star_named_expression()?);
            }
            self.expect_op(")")?;
            return Ok(self.mk(E::Tuple(v, Ctx::Load), s));
        }
        self.expect_op(")")?;
        if matches!(first.k, E::Starred(..)) { return Err(PErr { pos: first.s, msg: "cannot use starred expression here".into() }); }
        Ok(first)
    }

    fn list(&mut self) -> R<Expr> {
        let s = self.bump().s;
        if self.eat_op("]") { return Ok(self.mk(E::List(vec![], Ctx::Load), s)); }
        let first = self.star_named_expression()?;
        if self.is_kw("for") || (self.is_kw("async") && self.tok_is_kw(self.nth(1), "for")) {
            let gens = self.comp_for()?;
            self.expect_op("]")?;
            return Ok(self.mk(E::ListComp(bx(first), gens), s));
        }
        let mut v = vec![first];
        while self.eat_op(",") {
            if self.is_op("]") { break; }
            v.push(self.star_named_expression()?);
        }
        self.expect_op("]")?;
        Ok(self.mk(E::List(v, Ctx::Load), s))
    }

    fn brace(&mut self) -> R<Expr> {
        let s = self.bump().s;
        if self.eat_op("}") { return Ok(self.mk(E::Dict(vec![], vec![]), s)); }
        let is_comp = |p: &Self| p.is_kw("for") || (p.is_kw("async") && p.tok_is_kw(p.nth(1), "for"));
        if !self.is_op("**") {
            let first = self.star_named_expression()?;
            if !self.is_op(":") {
                // a set
                if is_comp(self) {
                    let gens = self.comp_for()?;
                    self.expect_op("}")?;
                    return Ok(self.mk(E::SetComp(bx(first), gens), s));
                }
                let mut v = vec![first];
                while self.eat_op(",") {
                    if self.is_op("}") { break; }
                    v.push(self.star_named_expression()?);
                }
                self.expect_op("}")?;
                return Ok(self.mk(E::Set(v), s));
            }
            self.bump();
            let value = self.expression()?;
            if is_comp(self) {
                let gens = self.comp_for()?;
                self.expect_op("}")?;
                return Ok(self.mk(E::DictComp(bx(first), bx(value), gens), s));
            }
            let (mut keys, mut values) = (vec![Some(first)], vec![value]);
            while self.eat_op(",") {
                if self.is_op("}") { break; }
                self.dict_item(&mut keys, &mut values)?;
            }
            self.expect_op("}")?;
            return Ok(self.mk(E::Dict(keys, values), s));
        }
        let (mut keys, mut values) = (vec![], vec![]);
        loop {
            self.dict_item(&mut keys, &mut values)?;
            if !self.eat_op(",") { break; }
            if self.is_op("}") { break; }
        }
        self.expect_op("}")?;
        Ok(self.mk(E::Dict(keys, values), s))
    }

    fn dict_item(&mut self, keys: &mut Vec<Option<Expr>>, values: &mut Vec<Expr>) -> R<()> {
        if self.eat_op("**") {
            keys.push(None);
            values.push(self.bitwise_or()?);
        } else {
            keys.push(Some(self.expression()?));
            self.expect_op(":")?;
            values.push(self.expression()?);
        }
        Ok(())
    }

    // ---- strings
    fn strings(&mut self) -> R<Expr> {
        let s = self.tok().s;
        let b = self.src.as_bytes();
        let mut bytes: Option<bool> = None;
        let mut any_f = false;
        let mut toks = vec![];
        while self.tok().k == K::Str {
            let t = self.bump();
            let mut q = t.s as usize;
            while b[q] != b'\'' && b[q] != b'"' { q += 1; }
            let pre = &b[t.s as usize..q];
            let is_b = pre.iter().any(|c| *c == b'b' || *c == b'B');
            if *bytes.get_or_insert(is_b) != is_b {
                return Err(PErr { pos: t.s, msg: "cannot mix bytes and nonbytes literals".into() });
            }
            any_f |= pre.iter().any(|c| *c == b'f' || *c == b'F');
            toks.push((t, q));
        }
        let e = self.prev_e;
        if bytes == Some(true) {
            let mut out = Vec::new();
            for (t, q) in toks {
                let (raw, body) = self.body(t, q);
                decode_bytes(&self.src[body.0..body.1], raw, &mut out).map_err(|m| PErr { pos: t.s, msg: m.into() })?;
            }
            return Ok(Expr { k: E::Constant(Const::Bytes(out)), s, e });
        }
        if !any_f {
            let mut out = String::new();
            let u = { let (t, q) = toks[0]; b[t.s as usize..q].iter().any(|c| *c == b'u' || *c == b'U') };
            for (t, q) in toks {
                let (raw, body) = self.body(t, q);
                decode_str(&self.src[body.0..body.1], raw, &mut out);
            }
            return Ok(Expr { k: E::Constant(if u { Const::UStr(out) } else { Const::Str(out) }), s, e });
        }
        // an f-string: its literal text (with the plain strings next to it) in `buf`, the source it spans in `bs`
        let mut values = Vec::new();
        let mut buf = Buf { text: String::new(), s: 0, e: 0 };
        for (t, q) in toks {
            let (raw, body) = self.body(t, q);
            let pre = &b[t.s as usize..q];
            if pre.iter().any(|c| *c == b'f' || *c == b'F') {
                let mut parts = Vec::new();
                let triple = body.0 - q == 3;
                fscan(b, body.0, b[q], triple, raw, &mut parts)?;
                self.fparts(parts, raw, &mut buf, &mut values)?;
            } else {
                let mut out = String::new();
                decode_str(&self.src[body.0..body.1], raw, &mut out);
                buf.add(&out, t.s, t.e);
            }
        }
        buf.flush(&mut values);
        Ok(Expr { k: E::JoinedStr(values), s, e })
    }

    /// (raw, body range) of a string token whose quote is at q
    fn body(&self, t: Tok, q: usize) -> (bool, (usize, usize)) {
        let b = self.src.as_bytes();
        let raw = b[t.s as usize..q].iter().any(|c| *c == b'r' || *c == b'R');
        let triple = q + 2 < t.e as usize && b[q + 1] == b[q] && b[q + 2] == b[q] && (t.e as usize - q) >= 6;
        let n = if triple { 3 } else { 1 };
        (raw, (q + n, t.e as usize - n))
    }

    /// An f-string's parts as JoinedStr values. Positions as CPython 3.12 gives them: literal text spans its source,
    /// a replacement field spans `{`..`}`, its format spec `:`..`}`.
    fn fparts(&mut self, parts: Vec<FPart>, raw: bool, buf: &mut Buf, values: &mut Vec<Expr>) -> R<()> {
        for p in parts {
            match p {
                FPart::Lit(a, z, end) => {
                    let mut out = String::new();
                    decode_str(&self.src[a as usize..z as usize], raw, &mut out);
                    buf.add(&out, a, end);
                }
                FPart::Field { s, xe, de, mut conv, spec, e } => {
                    if let Some(de) = de { buf.add(&self.src[s as usize..de as usize], s, de); }
                    buf.flush(values);
                    let x = self.sub_expr(s, xe)?;
                    let spec = match spec {
                        Some((ss, sp)) => {
                            let mut sb = Buf { text: String::new(), s: 0, e: 0 };
                            let mut sv = Vec::new();
                            self.fparts(sp, raw, &mut sb, &mut sv)?;
                            sb.flush(&mut sv);
                            Some(bx(Expr { k: E::JoinedStr(sv), s: ss - 1, e: e - 1 }))
                        }
                        None => None,
                    };
                    if de.is_some() && conv == -1 && spec.is_none() { conv = b'r' as i32; }
                    values.push(Expr { k: E::FormattedValue(bx(x), conv, spec), s: s - 1, e });
                }
            }
        }
        Ok(())
    }

    /// the expression of an f-string's replacement field, src[s..e]
    fn sub_expr(&mut self, s: u32, e: u32) -> R<Expr> {
        let lx = lex(self.src, s as usize, e as usize, true)?;
        let mut p = Parser { src: self.src, t: lx.toks, norm: lx.norm, i: 0, prev_e: s, depth: self.depth + 1, chain: self.chain };
        if p.tok().k == K::End { return Err(PErr { pos: s, msg: "f-string: valid expression required before '}'".into() }); }
        let x = if p.is_kw("yield") { p.yield_expr()? } else { p.star_expressions()? };
        if p.tok().k != K::End { return p.err("f-string: expecting '}'"); }
        Ok(x)
    }
}

/// literal text of an f-string waiting to become a Constant, and the source it came from
struct Buf {
    text: String,
    s: u32,
    e: u32,
}

impl Buf {
    fn add(&mut self, t: &str, s: u32, e: u32) {
        if self.text.is_empty() && self.e == 0 { self.s = s; }
        self.text.push_str(t);
        self.e = e;
    }

    fn flush(&mut self, values: &mut Vec<Expr>) {
        if !self.text.is_empty() {
            values.push(Expr { k: E::Constant(Const::Str(std::mem::take(&mut self.text))), s: self.s, e: self.e });
        }
        self.e = 0;
    }
}

/// an expression as an assignment / deletion target
fn to_target(e: Expr, ctx: Ctx) -> R<Expr> {
    let Expr { k, s, e: end } = e;
    let k = match k {
        E::Name(n, _) => E::Name(n, ctx),
        E::Attribute(v, a, _) => E::Attribute(v, a, ctx),
        E::Subscript(v, i, _) => E::Subscript(v, i, ctx),
        E::Starred(v, _) if ctx == Ctx::Store => E::Starred(bx(to_target(*v, ctx)?), ctx),
        E::Tuple(v, _) => E::Tuple(v.into_iter().map(|x| to_target(x, ctx)).collect::<R<_>>()?, ctx),
        E::List(v, _) => E::List(v.into_iter().map(|x| to_target(x, ctx)).collect::<R<_>>()?, ctx),
        _ => return Err(PErr { pos: s, msg: if ctx == Ctx::Del { "cannot delete expression" } else { "cannot assign to expression" }.into() }),
    };
    Ok(Expr { k, s, e: end })
}

pub fn num_const(text: &str, pos: u32) -> R<Const> {
    let t: String = text.chars().filter(|c| *c != '_').collect();
    let bad = || PErr { pos, msg: "invalid number literal".into() };
    let lower = t.to_ascii_lowercase();
    if lower.ends_with('j') {
        let v: f64 = lower[..lower.len() - 1].parse().map_err(|_| bad())?;
        return Ok(Const::Complex(v));
    }
    let radix = if lower.starts_with("0x") { 16 } else if lower.starts_with("0o") { 8 } else if lower.starts_with("0b") { 2 } else { 10 };
    if radix != 10 {
        return Ok(match i64::from_str_radix(&lower[2..], radix) { Ok(v) => Const::Int(v), Err(_) => Const::BigInt(lower) });
    }
    if lower.contains(['.', 'e']) {
        let v: f64 = lower.parse().map_err(|_| bad())?;
        return Ok(Const::Float(v));
    }
    let digits = lower.trim_start_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    Ok(match digits.parse::<i64>() { Ok(v) => Const::Int(v), Err(_) => Const::BigInt(digits.to_string()) })
}

fn hexval(s: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for c in s { v = v.checked_mul(16)?.checked_add((*c as char).to_digit(16)?)?; }
    Some(v)
}

thread_local! {
    /// set when a string held what a Rust string cannot (a lone surrogate) or an unknown \N{} name: py_parse then
    /// leaves the file to ast.parse, which gives the surrogate or the error
    pub static NOT_EXACT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn bad_char() -> char {
    NOT_EXACT.with(|f| f.set(true));
    '\u{fffd}'
}

/// a string literal's body with its escapes decoded (raw: as written); newlines in it are \n, as CPython reads them
pub fn decode_str(body: &str, raw: bool, out: &mut String) {
    let b = body.as_bytes();
    let mut i = 0;
    let mut lit = 0;
    let flush = |out: &mut String, a: usize, z: usize| {
        let s = &body[a..z];
        if s.contains('\r') { out.push_str(&s.replace("\r\n", "\n").replace('\r', "\n")); } else { out.push_str(s); }
    };
    if raw {
        flush(out, 0, b.len());
        return;
    }
    while i < b.len() {
        if b[i] != b'\\' { i += 1; continue; }
        flush(out, lit, i);
        i += 1;
        if i >= b.len() { out.push('\\'); lit = i; break; }
        let c = b[i];
        i += 1;
        match c {
            b'\n' => {}
            b'\r' => { if i < b.len() && b[i] == b'\n' { i += 1; } }
            b'\\' => out.push('\\'),
            b'\'' => out.push('\''),
            b'"' => out.push('"'),
            b'a' => out.push('\x07'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'v' => out.push('\x0b'),
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                for _ in 0..2 {
                    if i < b.len() && (b'0'..=b'7').contains(&b[i]) { v = v * 8 + (b[i] - b'0') as u32; i += 1; } else { break; }
                }
                out.push(char::from_u32(v).unwrap_or_else(bad_char));
            }
            b'x' | b'u' | b'U' => {
                let n = match c { b'x' => 2, b'u' => 4, _ => 8 };
                match b.get(i..i + n).and_then(hexval) {
                    Some(v) => { out.push(char::from_u32(v).unwrap_or_else(bad_char)); i += n; }
                    None => { out.push('\\'); out.push(c as char); }
                }
            }
            b'N' if i < b.len() && b[i] == b'{' => {
                let z = body[i..].find('}').map(|k| i + k).unwrap_or(b.len());
                out.push(pynames::lookup(&body[i + 1..z]).unwrap_or_else(bad_char));
                i = (z + 1).min(b.len());
            }
            _ => {
                out.push('\\');
                i -= 1; // the character itself is kept, as text
            }
        }
        lit = i;
    }
    if lit < b.len() { flush(out, lit, b.len()); }
}

pub fn decode_bytes(body: &str, raw: bool, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let b = body.as_bytes();
    if b.iter().any(|c| *c >= 0x80) { return Err("bytes can only contain ASCII literal characters"); }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        if c == b'\r' {
            if i < b.len() && b[i] == b'\n' { i += 1; }
            out.push(b'\n');
            continue;
        }
        if c != b'\\' || raw { out.push(c); continue; }
        if i >= b.len() { out.push(b'\\'); break; }
        let d = b[i];
        i += 1;
        match d {
            b'\n' => {}
            b'\r' => { if i < b.len() && b[i] == b'\n' { i += 1; } }
            b'\\' => out.push(b'\\'),
            b'\'' => out.push(b'\''),
            b'"' => out.push(b'"'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(11),
            b'0'..=b'7' => {
                let mut v = (d - b'0') as u32;
                for _ in 0..2 {
                    if i < b.len() && (b'0'..=b'7').contains(&b[i]) { v = v * 8 + (b[i] - b'0') as u32; i += 1; } else { break; }
                }
                out.push((v & 0xff) as u8);
            }
            b'x' => match b.get(i..i + 2).and_then(hexval) {
                Some(v) => { out.push(v as u8); i += 2; }
                None => return Err("invalid \\x escape"),
            },
            _ => { out.push(b'\\'); out.push(d); }
        }
    }
    Ok(())
}
