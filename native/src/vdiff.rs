//! version_diff.import_time_calls' walk of one Python file, on the Rust tree: what runs when the module is imported.
//! Everything outside function bodies and lambdas is walked, as Python's stack walk does (ast.iter_child_nodes, last
//! child first); it gives the import aliases in the order that walk sets them, and every call there as its dotted
//! name (None in Python when the callee is not a dotted name: left out) and whether its first argument is a constant
//! string. Python resolves the names and applies the rule file's prefixes. Declined (None: Python parses the file
//! itself): a file the Rust parser does not take or not exactly (a syntax error, a lone surrogate), or one with syntax
//! the running Python lacks (match before 3.10, except* before 3.11, type statements and parameters before 3.12).
use crate::pyast::*;
use crate::pyparse::parse_module;
use pyo3::prelude::*;
use std::collections::HashSet;

fn dotted(mut f: &Expr) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    while let E::Attribute(v, attr, _) = &f.k { parts.push(attr); f = v; }
    if let E::Name(id, _) = &f.k { parts.push(id); } else { return None; }
    parts.reverse();
    Some(parts.join("."))
}

struct Walk<'a> {
    minor: u32,
    lacks: bool,
    aliases: Vec<(String, String)>,
    calls: HashSet<(String, bool)>,
    exprs: Vec<&'a Expr>,
}

enum N<'a> { S(&'a Stmt), H(&'a Handler), C(&'a Case) }

impl<'a> Walk<'a> {
    fn tparams(&mut self, tp: &'a [TypeParam]) {
        if !tp.is_empty() && self.minor < 12 { self.lacks = true; }
        for t in tp {
            if let TPK::TypeVar(Some(b)) = &t.k { self.exprs.push(b); }
            if let Some(d) = &t.default { self.exprs.push(d); }
        }
    }

    /// statements in the order Python's walk visits them; their expressions are kept for `calls`
    fn stmts(&mut self, body: &'a [Stmt]) {
        let mut stack: Vec<N<'a>> = body.iter().map(N::S).collect();
        while let Some(n) = stack.pop() {
            let s = match n {
                N::H(h) => {
                    if let Some(t) = &h.typ { self.exprs.push(t); }
                    stack.extend(h.body.iter().map(N::S));
                    continue;
                }
                N::C(c) => {
                    if let Some(g) = &c.guard { self.exprs.push(g); }
                    stack.extend(c.body.iter().map(N::S));
                    continue;
                }
                N::S(s) => s,
            };
            match &s.k {
                S::FunctionDef(_) => {}                                   // runs only when called
                S::ClassDef(c) => {
                    self.exprs.extend(c.bases.iter());
                    self.exprs.extend(c.keywords.iter().map(|k| &k.value));
                    self.exprs.extend(c.decorators.iter());
                    self.tparams(&c.type_params);
                    stack.extend(c.body.iter().map(N::S));
                }
                S::Return(e) => self.exprs.extend(e.iter()),
                S::Delete(v) => self.exprs.extend(v.iter()),
                S::Assign(t, v) => { self.exprs.extend(t.iter()); self.exprs.push(v); }
                S::TypeAlias(a, tp, v) => {
                    if self.minor < 12 { self.lacks = true; }
                    self.exprs.push(a); self.tparams(tp); self.exprs.push(v);
                }
                S::AugAssign(a, _, b) => { self.exprs.push(a); self.exprs.push(b); }
                S::AnnAssign(a, b, c, _) => { self.exprs.push(a); self.exprs.push(b); self.exprs.extend(c.iter()); }
                S::For { target, iter, body, orelse, .. } => {
                    self.exprs.push(target); self.exprs.push(iter);
                    stack.extend(body.iter().chain(orelse.iter()).map(N::S));
                }
                S::While(t, b, o) | S::If(t, b, o) => {
                    self.exprs.push(t);
                    stack.extend(b.iter().chain(o.iter()).map(N::S));
                }
                S::With { items, body, .. } => {
                    for it in items { self.exprs.push(&it.ctx); self.exprs.extend(it.vars.iter()); }
                    stack.extend(body.iter().map(N::S));
                }
                S::Match(subj, cases) => {
                    if self.minor < 10 { self.lacks = true; }
                    self.exprs.push(subj);                                // patterns hold no calls
                    stack.extend(cases.iter().map(N::C));
                }
                S::Raise(a, b) => { self.exprs.extend(a.iter()); self.exprs.extend(b.iter()); }
                S::Try { body, handlers, orelse, finalbody, star } => {
                    if *star && self.minor < 11 { self.lacks = true; }
                    stack.extend(body.iter().map(N::S));
                    stack.extend(handlers.iter().map(N::H));
                    stack.extend(orelse.iter().chain(finalbody.iter()).map(N::S));
                }
                S::Assert(a, b) => { self.exprs.push(a); self.exprs.extend(b.iter()); }
                S::Expr(e) => self.exprs.push(e),
                S::Import(names) => {
                    for a in names {
                        let key = a.asname.as_deref().unwrap_or(&a.name).split('.').next().unwrap_or("").to_string();
                        let val = if a.asname.is_some() { a.name.clone() } else { a.name.split('.').next().unwrap_or("").to_string() };
                        self.aliases.push((key, val));
                    }
                }
                S::ImportFrom(module, names, _) => {
                    if let Some(m) = module {
                        for a in names {
                            self.aliases.push((a.asname.clone().unwrap_or_else(|| a.name.clone()), format!("{m}.{}", a.name)));
                        }
                    }
                }
                S::Global(_) | S::Nonlocal(_) | S::Pass | S::Break | S::Continue => {}
            }
        }
    }

    fn calls(&mut self) {
        let mut stack: Vec<&'a Expr> = std::mem::take(&mut self.exprs);
        while let Some(e) = stack.pop() {
            match &e.k {
                E::Lambda(..) => continue,                                // runs only when called
                E::Call(func, args, _) => {
                    if let Some(d) = dotted(func) {
                        let constant = matches!(args.first().map(|a| &a.k), Some(E::Constant(Const::Str(_) | Const::UStr(_))));
                        self.calls.insert((d, constant));
                    }
                }
                _ => {}
            }
            children(e, &mut stack);
        }
    }
}

fn children<'a>(e: &'a Expr, kids: &mut Vec<&'a Expr>) {
    match &e.k {
        E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => kids.extend(v.iter()),
        E::NamedExpr(a, b) | E::BinOp(a, _, b) => { kids.push(a); kids.push(b); }
        E::UnaryOp(_, a) | E::Await(a) | E::YieldFrom(a) | E::Starred(a, _) | E::Attribute(a, _, _) => kids.push(a),
        E::Lambda(..) => {}
        E::IfExp(a, b, c) => { kids.push(a); kids.push(b); kids.push(c); }
        E::Dict(k, v) => { kids.extend(k.iter().flatten()); kids.extend(v.iter()); }
        E::ListComp(a, cs) | E::SetComp(a, cs) | E::GeneratorExp(a, cs) => { kids.push(a); comps(cs, kids); }
        E::DictComp(a, b, cs) => { kids.push(a); kids.push(b); comps(cs, kids); }
        E::Yield(a) => if let Some(a) = a { kids.push(a) },
        E::Compare(a, _, v) => { kids.push(a); kids.extend(v.iter()); }
        E::Call(func, a, kw) => { kids.push(func); kids.extend(a.iter()); kids.extend(kw.iter().map(|k| &k.value)); }
        E::FormattedValue(v, _, spec) => { kids.push(v); if let Some(s) = spec { kids.push(s); } }
        E::Subscript(a, b, _) => { kids.push(a); kids.push(b); }
        E::Slice(a, b, c) => kids.extend([a, b, c].into_iter().flatten().map(|x| &**x)),
        E::Constant(_) | E::Name(..) => {}
    }
}

fn comps<'a>(cs: &'a [Comp], kids: &mut Vec<&'a Expr>) {
    for c in cs { kids.push(&c.target); kids.push(&c.iter); kids.extend(c.ifs.iter()); }
}

type Found = (Vec<(String, String)>, Vec<(String, bool)>);

pub fn import_time(src: &str, minor: u32) -> Option<Found> {
    crate::pyparse::NOT_EXACT.with(|f| f.set(false));
    let parsed = parse_module(src);
    if crate::pyparse::NOT_EXACT.with(|f| f.get()) { return None; }
    let tree = parsed.ok()?;
    let mut w = Walk { minor, lacks: false, aliases: Vec::new(), calls: HashSet::new(), exprs: Vec::new() };
    w.stmts(&tree);
    if w.lacks { return None; }
    w.calls();
    let mut calls: Vec<(String, bool)> = w.calls.into_iter().collect();
    calls.sort();
    Some((w.aliases, calls))
}

/// ([(alias, module path)] in the order Python's walk sets them, [(dotted callee, first argument a constant string)]);
/// None: Python parses this file (see the module notes). `minor`: the running Python's 3.x minor version.
#[pyfunction]
pub fn vd_import_time(py: Python<'_>, src: &str, minor: u32) -> Option<Found> {
    py.allow_threads(|| import_time(src, minor))
}
