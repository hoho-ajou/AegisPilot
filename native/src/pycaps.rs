//! The capability scan of one Python file (guard/profile/analyzer.py `Scanner`), run on the Rust tree of a file parsed
//! by `py_tree`: the same walk (field order, scopes, the If merge, comprehension and lambda scopes), the same calls
//! found, in the same order. Python turns each finding into its records (hashes, sensitive paths, shell words): only
//! the walk is here. A file it cannot be sure about (an integer literal too large for i64 where a value is compared or
//! returned) is declined and the Python scanner reads it.
use crate::pyast::*;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyTuple};
use std::collections::{HashMap, HashSet};

/// a literal() value: a str, or the values of a tuple/list of str and int constants
#[derive(Clone, Debug)]
enum Lit { S(String), L(Vec<LV>) }

#[derive(Clone, Debug)]
enum LV { S(String), I(i64), B(bool) }

impl LV {
    fn num(&self) -> Option<i64> {
        match self { LV::I(i) => Some(*i), LV::B(b) => Some(*b as i64), LV::S(_) => None }
    }
}

impl PartialEq for LV {
    fn eq(&self, o: &LV) -> bool {
        match (self, o) {
            (LV::S(a), LV::S(b)) => a == b,
            _ => self.num().is_some() && self.num() == o.num(),       // Python: 1 == True
        }
    }
}

impl PartialEq for Lit {
    fn eq(&self, o: &Lit) -> bool {
        match (self, o) { (Lit::S(a), Lit::S(b)) => a == b, (Lit::L(a), Lit::L(b)) => a == b, _ => false }
    }
}

impl Lit {
    /// Python's `c in mode` for a str or a list
    fn has(&self, c: &str) -> bool {
        match self { Lit::S(s) => s.contains(c), Lit::L(v) => v.iter().any(|x| matches!(x, LV::S(s) if s == c)) }
    }
}

/// what a scope maps a name to: None, a dotted name, or an object ('path', target) / ('socket', None) / ('session', None)
#[derive(Clone, Debug, PartialEq)]
enum Val { N, S(String), O(u8, Option<Lit>) }

const OBJ_PATH: u8 = 0;
const OBJ_SOCKET: u8 = 1;
const OBJ_SESSION: u8 = 2;

/// one finding: what Scanner.emit was called with
pub struct Emit {
    kind: &'static str,
    pos: (u32, u32),
    target: Option<Lit>,
    confidence: &'static str,
    basis: &'static str,
    extra: Vec<(&'static str, &'static str)>,
    conditional: bool,
    symbol: Option<String>,
    phase: String,
    /// 0: the target as it is, 1: network_target(target), 2: the executable of a command (Python's shlex)
    special: u8,
}

struct Sc<'t> {
    scopes: Vec<HashMap<String, Val>>,
    emits: Vec<Emit>,
    limits: Vec<&'static str>,
    function: Option<String>,
    conditional: u32,
    phase: String,
    fail: bool,
    _t: std::marker::PhantomData<&'t ()>,
}

const HIGH: &str = "high";
const BASIS: &str = "resolved imported or builtin call";

fn names_in(body: &[Stmt]) -> HashSet<String> {
    let mut n = HashSet::new();
    for s in body { ln_stmt(s, &mut n); }
    n
}

// local_names: names bound in this scope, child scopes (def, class, lambda) not entered
fn ln_stmt(s: &Stmt, n: &mut HashSet<String>) {
    match &s.k {
        S::FunctionDef(f) => { n.insert(f.name.clone()); }
        S::ClassDef(c) => { n.insert(c.name.clone()); }
        S::Import(v) => for a in v {
            n.insert(a.asname.clone().unwrap_or_else(|| a.name.split('.').next().unwrap_or("").to_string()));
        },
        S::ImportFrom(_, v, _) => for a in v { n.insert(a.asname.clone().unwrap_or_else(|| a.name.clone())); },
        S::Return(e) => if let Some(e) = e { ln_expr(e, n) },
        S::Delete(v) => for e in v { ln_expr(e, n) },
        S::Assign(t, v) => { for e in t { ln_expr(e, n) } ln_expr(v, n) }
        S::TypeAlias(a, tps, v) => { ln_expr(a, n); ln_tps(tps, n); ln_expr(v, n) }
        S::AugAssign(t, _, v) => { ln_expr(t, n); ln_expr(v, n) }
        S::AnnAssign(t, a, v, _) => { ln_expr(t, n); ln_expr(a, n); if let Some(v) = v { ln_expr(v, n) } }
        S::For { target, iter, body, orelse, .. } => { ln_expr(target, n); ln_expr(iter, n); ln_body(body, n); ln_body(orelse, n) }
        S::While(t, b, o) | S::If(t, b, o) => { ln_expr(t, n); ln_body(b, n); ln_body(o, n) }
        S::With { items, body, .. } => {
            for w in items { ln_expr(&w.ctx, n); if let Some(v) = &w.vars { ln_expr(v, n) } }
            ln_body(body, n)
        }
        S::Match(sub, cases) => {
            ln_expr(sub, n);
            for c in cases { ln_pat(&c.pattern, n); if let Some(g) = &c.guard { ln_expr(g, n) } ln_body(&c.body, n) }
        }
        S::Raise(a, b) => { if let Some(a) = a { ln_expr(a, n) } if let Some(b) = b { ln_expr(b, n) } }
        S::Try { body, handlers, orelse, finalbody, .. } => {
            ln_body(body, n);
            for h in handlers { if let Some(t) = &h.typ { ln_expr(t, n) } ln_body(&h.body, n) }
            ln_body(orelse, n);
            ln_body(finalbody, n);
        }
        S::Assert(a, b) => { ln_expr(a, n); if let Some(b) = b { ln_expr(b, n) } }
        S::Expr(e) => ln_expr(e, n),
        S::Global(_) | S::Nonlocal(_) | S::Pass | S::Break | S::Continue => {}
    }
}

fn ln_body(b: &[Stmt], n: &mut HashSet<String>) { for s in b { ln_stmt(s, n) } }

fn ln_tps(tps: &[TypeParam], n: &mut HashSet<String>) {
    for t in tps {
        if let TPK::TypeVar(Some(b)) = &t.k { ln_expr(b, n) }
        if let Some(d) = &t.default { ln_expr(d, n) }
    }
}

fn ln_pat(p: &Pattern, n: &mut HashSet<String>) {
    match &p.k {
        P::Value(e) => ln_expr(e, n),
        P::Singleton(_) | P::Star(_) => {}
        P::Sequence(v) | P::Or(v) => for x in v { ln_pat(x, n) },
        P::Mapping(k, v, _) => { for e in k { ln_expr(e, n) } for x in v { ln_pat(x, n) } }
        P::Class(c, a, _, k) => { ln_expr(c, n); for x in a { ln_pat(x, n) } for x in k { ln_pat(x, n) } }
        P::As(x, _) => if let Some(x) = x { ln_pat(x, n) },
    }
}

fn ln_comps(g: &[Comp], n: &mut HashSet<String>) {
    for c in g { ln_expr(&c.target, n); ln_expr(&c.iter, n); for i in &c.ifs { ln_expr(i, n) } }
}

fn ln_expr(e: &Expr, n: &mut HashSet<String>) {
    match &e.k {
        E::Name(id, c) => if *c != Ctx::Load { n.insert(id.clone()); },
        E::Constant(_) | E::Lambda(..) => {}
        E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => for x in v { ln_expr(x, n) },
        E::NamedExpr(a, b) | E::BinOp(a, _, b) => { ln_expr(a, n); ln_expr(b, n) }
        E::UnaryOp(_, a) | E::Await(a) | E::YieldFrom(a) | E::Attribute(a, _, _) | E::Starred(a, _) => ln_expr(a, n),
        E::IfExp(a, b, c) => { ln_expr(a, n); ln_expr(b, n); ln_expr(c, n) }
        E::Dict(k, v) => { for x in k.iter().flatten() { ln_expr(x, n) } for x in v { ln_expr(x, n) } }
        E::ListComp(a, g) | E::SetComp(a, g) | E::GeneratorExp(a, g) => { ln_expr(a, n); ln_comps(g, n) }
        E::DictComp(a, b, g) => { ln_expr(a, n); ln_expr(b, n); ln_comps(g, n) }
        E::Yield(a) => if let Some(a) = a { ln_expr(a, n) },
        E::Compare(a, _, v) => { ln_expr(a, n); for x in v { ln_expr(x, n) } }
        E::Call(f, a, k) => { ln_expr(f, n); for x in a { ln_expr(x, n) } for x in k { ln_expr(&x.value, n) } }
        E::FormattedValue(a, _, s) => { ln_expr(a, n); if let Some(s) = s { ln_expr(s, n) } }
        E::Subscript(a, b, _) => { ln_expr(a, n); ln_expr(b, n) }
        E::Slice(a, b, c) => for x in [a, b, c].into_iter().flatten() { ln_expr(x, n) },
    }
}

/// every Name and Attribute below e (ast.walk), e included
fn walk_refs<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    if matches!(e.k, E::Name(..) | E::Attribute(..)) { out.push(e); }
    let mut kids = Vec::new();
    walk_refs_kids(e, &mut kids);
    for k in kids { walk_refs(k, out) }
}

/// the names of the Name nodes with Store context below e (ast.walk, lambdas and comprehensions entered), e included
fn walk_stores<'a>(e: &'a Expr, out: &mut Vec<&'a str>) {
    if let E::Name(id, Ctx::Store) = &e.k { out.push(id) }
    let mut kids = Vec::new();
    walk_refs_kids(e, &mut kids);
    for k in kids { walk_stores(k, out) }
}

/// the expressions ast.iter_child_nodes reaches from e (through arguments, comprehensions and keywords)
fn walk_refs_kids<'a>(e: &'a Expr, kids: &mut Vec<&'a Expr>) {
    match &e.k {
        E::Name(..) | E::Constant(_) => {}
        E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => kids.extend(v),
        E::NamedExpr(a, b) | E::BinOp(a, _, b) | E::Subscript(a, b, _) => { kids.push(a); kids.push(b) }
        E::UnaryOp(_, a) | E::Await(a) | E::YieldFrom(a) | E::Attribute(a, _, _) | E::Starred(a, _) => kids.push(a),
        E::Lambda(args, b) => {
            for d in args.defaults.iter().chain(args.kw_defaults.iter().flatten()) { kids.push(d) }
            for a in args.posonly.iter().chain(&args.args).chain(&args.kwonly).chain(&args.vararg).chain(&args.kwarg) {
                if let Some(x) = &a.annotation { kids.push(x) }
            }
            kids.push(b)
        }
        E::IfExp(a, b, c) => { kids.push(a); kids.push(b); kids.push(c) }
        E::Dict(k, v) => { kids.extend(k.iter().flatten()); kids.extend(v) }
        E::ListComp(a, g) | E::SetComp(a, g) | E::GeneratorExp(a, g) => {
            kids.push(a);
            for c in g { kids.push(&c.target); kids.push(&c.iter); kids.extend(&c.ifs) }
        }
        E::DictComp(a, b, g) => {
            kids.push(a); kids.push(b);
            for c in g { kids.push(&c.target); kids.push(&c.iter); kids.extend(&c.ifs) }
        }
        E::Yield(a) => kids.extend(a.as_deref()),
        E::Compare(a, _, v) => { kids.push(a); kids.extend(v) }
        E::Call(f, a, k) => { kids.push(f); kids.extend(a); kids.extend(k.iter().map(|x| &x.value)) }
        E::FormattedValue(a, _, s) => { kids.push(a); kids.extend(s.as_deref()) }
        E::Slice(a, b, c) => { kids.extend(a.as_deref()); kids.extend(b.as_deref()); kids.extend(c.as_deref()) }
    }
}

fn params(a: &Args) -> Vec<String> {
    let mut v: Vec<String> = a.posonly.iter().chain(&a.args).chain(&a.kwonly).map(|x| x.name.clone()).collect();
    for x in a.vararg.iter().chain(&a.kwarg) { v.push(x.name.clone()) }
    v
}

const OPEN_NAMES: [&str; 2] = ["builtins.open", "io.open"];
const DELETE: [&str; 4] = ["os.remove", "os.unlink", "os.rmdir", "shutil.rmtree"];
const COPY: [&str; 6] = ["shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace"];
const ENV_READ: [&str; 4] = ["os.getenv", "os.environ.get", "os.environ.setdefault", "os.environ.pop"];
const NET: [&str; 13] = ["urllib.request.urlopen", "urllib.request.urlretrieve", "requests.get", "requests.post",
    "requests.put", "requests.patch", "requests.delete", "requests.head", "requests.options", "requests.request",
    "httpx.get", "httpx.post", "socket.create_connection"];
const PROC: [&str; 25] = ["subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call",
    "subprocess.check_output", "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "os.execv",
    "os.execve", "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execvp", "os.execvpe", "os.spawnv", "os.spawnve",
    "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnvp", "os.startfile", "pty.spawn"];
const SHELL: [&str; 4] = ["os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"];

impl<'t> Sc<'t> {
    fn lit(&mut self, e: Option<&Expr>) -> Option<Lit> {
        let e = e?;
        match &e.k {
            E::Constant(Const::Str(s) | Const::UStr(s)) => Some(Lit::S(s.clone())),
            E::Tuple(v, _) | E::List(v, _) => {
                let mut out = Vec::with_capacity(v.len());
                for x in v {
                    match &x.k {
                        E::Constant(Const::Str(s) | Const::UStr(s)) => out.push(LV::S(s.clone())),
                        E::Constant(Const::Int(i)) => out.push(LV::I(*i)),
                        E::Constant(Const::True) => out.push(LV::B(true)),
                        E::Constant(Const::False) => out.push(LV::B(false)),
                        E::Constant(Const::BigInt(_)) => { self.fail = true; return None; }
                        _ => return None,
                    }
                }
                Some(Lit::L(out))
            }
            _ => None,
        }
    }

    fn resolve(&self, e: &Expr) -> Val {
        match &e.k {
            E::Name(id, _) => {
                for s in self.scopes.iter().rev() {
                    if let Some(v) = s.get(id) { return v.clone(); }
                }
                if id == "open" && !self.scopes.iter().any(|s| s.contains_key("*")) {
                    Val::S("builtins.open".into())
                } else {
                    Val::N
                }
            }
            E::Attribute(b, attr, _) => match self.resolve(b) {
                Val::S(s) => Val::S(format!("{s}.{attr}")),
                _ => Val::N,
            },
            _ => Val::N,
        }
    }

    fn object(&mut self, e: &Expr) -> Val {
        match &e.k {
            E::Name(id, _) => {
                for s in self.scopes.iter().rev() {
                    if let Some(v) = s.get(id) {
                        return if matches!(v, Val::O(..)) { v.clone() } else { Val::N };
                    }
                }
                Val::N
            }
            E::Call(f, args, _) => match self.resolve(f) {
                Val::S(n) if n == "pathlib.Path" || n == "pathlib.PosixPath" || n == "pathlib.WindowsPath" => {
                    let l = self.lit(args.first());
                    Val::O(OBJ_PATH, l)
                }
                Val::S(n) if n == "socket.socket" => Val::O(OBJ_SOCKET, None),
                Val::S(n) if n == "requests.Session" => Val::O(OBJ_SESSION, None),
                _ => Val::N,
            },
            _ => Val::N,
        }
    }

    fn set(&mut self, k: &str, v: Val) {
        self.scopes.last_mut().unwrap().insert(k.to_string(), v);
    }

    fn push(&mut self, body: &[Stmt], ps: Vec<String>) {
        let mut m: HashMap<String, Val> = names_in(body).into_iter().map(|k| (k, Val::N)).collect();
        for p in ps { m.insert(p, Val::N); }
        self.scopes.push(m);
    }

    fn emit(&mut self, kind: &'static str, e: &Expr, target: Option<Lit>, conf: &'static str, basis: &'static str,
            extra: Vec<(&'static str, &'static str)>, special: u8) {
        self.emits.push(Emit { kind, pos: (e.s, e.e), target, confidence: conf, basis, extra,
                               conditional: self.conditional > 0, symbol: self.function.clone(),
                               phase: self.phase.clone(), special });
    }

    fn body(&mut self, b: &[Stmt]) { for s in b { self.stmt(s) } }

    fn opt(&mut self, e: Option<&Expr>) { if let Some(e) = e { self.expr(e) } }

    fn stmt(&mut self, s: &Stmt) {
        match &s.k {
            S::FunctionDef(f) => {
                for d in &f.decorators { self.expr(d) }
                for d in &f.args.defaults { self.expr(d) }
                for d in f.args.kw_defaults.iter().flatten() { self.expr(d) }
                let (op, of) = (self.phase.clone(), self.function.clone());
                self.phase = "function_call".into();
                self.function = Some(match &of { Some(o) => format!("{o}.{}", f.name), None => f.name.clone() });
                self.push(&f.body, params(&f.args));
                self.body(&f.body);
                self.scopes.pop();
                self.phase = op;
                self.function = of;
            }
            S::ClassDef(c) => {
                for b in &c.bases { self.expr(b) }
                for d in &c.decorators { self.expr(d) }
                self.push(&c.body, vec![]);
                for n in &c.body {
                    if matches!(n.k, S::FunctionDef(_)) {
                        let cs = self.scopes.pop().unwrap();
                        let of = self.function.clone();
                        self.function = Some(match &of { Some(o) => format!("{o}.{}", c.name), None => c.name.clone() });
                        self.stmt(n);
                        self.function = of;
                        self.scopes.push(cs);
                    } else {
                        self.stmt(n);
                    }
                }
                self.scopes.pop();
            }
            S::Return(e) => self.opt(e.as_ref()),
            S::Delete(v) => for e in v { self.expr(e) },
            S::Assign(targets, value) => {
                self.expr(value);
                let obj = self.object(value);
                for t in targets {
                    self.expr(t);
                    if let E::Name(id, Ctx::Store) = &t.k {
                        self.set(id, obj.clone());
                    } else {
                        let mut names = Vec::new();
                        walk_stores(t, &mut names);
                        for n in names { self.set(n, Val::N) }
                    }
                }
            }
            S::TypeAlias(name, tps, value) => {
                self.expr(name);
                for t in tps {
                    if let TPK::TypeVar(Some(b)) = &t.k { self.expr(b) }
                    if let Some(d) = &t.default { self.expr(d) }
                }
                self.expr(value);
            }
            S::AugAssign(t, _, v) => {
                self.expr(t);
                self.expr(v);
                if let E::Name(id, _) = &t.k { self.set(id, Val::N) }
            }
            S::AnnAssign(t, _, v, _) => {
                if let Some(v) = v { self.expr(v) }
                self.expr(t);
                if let E::Name(id, _) = &t.k {
                    let o = match v { Some(v) => self.object(v), None => Val::N };
                    self.set(id, o);
                }
            }
            S::For { target, iter, body, orelse, .. } => {
                self.expr(target);
                self.expr(iter);
                self.body(body);
                self.body(orelse);
            }
            S::While(t, b, o) => { self.expr(t); self.body(b); self.body(o) }
            S::If(test, b, o) => {
                self.expr(test);
                self.conditional += 1;
                let original = self.scopes.last().unwrap().clone();
                let old_phase = self.phase.clone();
                if let E::Compare(left, _, comps) = &test.k {
                    if matches!(&left.k, E::Name(id, _) if id == "__name__")
                        && comps.iter().any(|c| matches!(&c.k, E::Constant(Const::Str(s) | Const::UStr(s)) if s == "__main__")) {
                        self.phase = "unknown".into();
                    }
                }
                self.body(b);
                self.phase = old_phase;
                let left = std::mem::replace(self.scopes.last_mut().unwrap(), original);
                self.body(o);
                let right = self.scopes.last().unwrap();
                let mut merged = HashMap::with_capacity(left.len().max(right.len()));
                for k in left.keys().chain(right.keys()) {
                    if merged.contains_key(k) { continue; }
                    let (a, b) = (left.get(k).unwrap_or(&Val::N), right.get(k).unwrap_or(&Val::N));
                    merged.insert(k.clone(), if a == b { a.clone() } else { Val::N });
                }
                *self.scopes.last_mut().unwrap() = merged;
                self.conditional -= 1;
            }
            S::With { items, body, .. } => {
                for w in items { self.expr(&w.ctx); self.opt(w.vars.as_ref()) }
                self.body(body);
            }
            S::Match(sub, cases) => {
                self.expr(sub);
                for c in cases {
                    self.pat(&c.pattern);
                    self.opt(c.guard.as_ref());
                    self.body(&c.body);
                }
            }
            S::Raise(a, b) => { self.opt(a.as_ref()); self.opt(b.as_ref()) }
            S::Try { body, handlers, orelse, finalbody, .. } => {
                self.body(body);
                for h in handlers {
                    self.opt(h.typ.as_ref());
                    if let Some(n) = &h.name { self.set(n, Val::N) }
                    self.body(&h.body);
                    if let Some(n) = &h.name { self.set(n, Val::N) }
                }
                self.body(orelse);
                self.body(finalbody);
            }
            S::Assert(a, b) => { self.expr(a); self.opt(b.as_ref()) }
            S::Import(v) => for a in v {
                let first = a.name.split('.').next().unwrap_or("").to_string();
                let val = if a.asname.is_some() { a.name.clone() } else { first.clone() };
                self.set(a.asname.as_deref().unwrap_or(&first), Val::S(val));
            },
            S::ImportFrom(module, v, level) => for a in v {
                if a.name == "*" {
                    self.limits.push("star import cannot be resolved");
                    self.set("*", Val::N);
                } else {
                    let val = match module {
                        Some(m) if !m.is_empty() && *level == 0 => Val::S(format!("{m}.{}", a.name)),
                        _ => Val::N,
                    };
                    self.set(a.asname.as_deref().unwrap_or(&a.name), val);
                }
            },
            S::Expr(e) => self.expr(e),
            S::Global(_) | S::Nonlocal(_) | S::Pass | S::Break | S::Continue => {}
        }
    }

    /// patterns hold constants and dotted names only: visiting them finds and binds nothing, but their values are
    /// expressions the generic walk enters
    fn pat(&mut self, p: &Pattern) {
        match &p.k {
            P::Value(e) => self.expr(e),
            P::Singleton(_) | P::Star(_) => {}
            P::Sequence(v) | P::Or(v) => for x in v { self.pat(x) },
            P::Mapping(k, v, _) => { for e in k { self.expr(e) } for x in v { self.pat(x) } }
            P::Class(c, a, _, k) => { self.expr(c); for x in a { self.pat(x) } for x in k { self.pat(x) } }
            P::As(x, _) => if let Some(x) = x { self.pat(x) },
        }
    }

    fn comp(&mut self, gens: &[Comp], elts: &[&Expr]) {
        self.scopes.push(HashMap::new());
        for g in gens {
            self.expr(&g.iter);
            self.expr(&g.target);
            for c in &g.ifs { self.expr(c) }
        }
        for e in elts { self.expr(e) }
        self.scopes.pop();
    }

    fn expr(&mut self, e: &Expr) {
        match &e.k {
            E::Name(id, c) => if *c != Ctx::Load { self.set(id, Val::N) },
            E::Constant(_) => {}
            E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => for x in v { self.expr(x) },
            E::NamedExpr(a, b) | E::BinOp(a, _, b) => { self.expr(a); self.expr(b) }
            E::UnaryOp(_, a) | E::Await(a) | E::YieldFrom(a) | E::Attribute(a, _, _) | E::Starred(a, _) => self.expr(a),
            E::Lambda(args, body) => {
                let (op, of) = (self.phase.clone(), self.function.take());
                self.phase = "function_call".into();
                self.scopes.push(params(args).into_iter().map(|k| (k, Val::N)).collect());
                self.expr(body);
                self.scopes.pop();
                self.phase = op;
                self.function = of;
            }
            E::IfExp(a, b, c) => { self.expr(a); self.expr(b); self.expr(c) }
            E::Dict(k, v) => { for x in k.iter().flatten() { self.expr(x) } for x in v { self.expr(x) } }
            E::ListComp(a, g) | E::SetComp(a, g) | E::GeneratorExp(a, g) => self.comp(g, &[a]),
            E::DictComp(a, b, g) => self.comp(g, &[a, b]),
            E::Yield(a) => self.opt(a.as_deref()),
            E::Compare(a, _, v) => { self.expr(a); for x in v { self.expr(x) } }
            E::Call(..) => self.call(e),
            E::FormattedValue(a, _, s) => { self.expr(a); self.opt(s.as_deref()) }
            E::Subscript(v, sl, ctx) => {
                if self.resolve(v) == Val::S("os.environ".into()) {
                    let t = self.lit(Some(sl));
                    let k = if *ctx == Ctx::Load { "environment_read" } else { "environment_write" };
                    self.emit(k, e, t, HIGH, BASIS, vec![], 0);
                }
                self.expr(v);
                self.expr(sl);
            }
            E::Slice(a, b, c) => { self.opt(a.as_deref()); self.opt(b.as_deref()); self.opt(c.as_deref()) }
        }
    }

    fn call(&mut self, e: &Expr) {
        let E::Call(func, args, kws) = &e.k else { return };
        let name = match self.resolve(func) { Val::S(s) => Some(s), _ => None };
        let n = name.as_deref().unwrap_or("\0");
        let mut kw: HashMap<Option<&str>, &Expr> = HashMap::new();
        for k in kws { kw.insert(k.arg.as_deref(), &k.value); }
        let get = |k: &str| kw.get(&Some(k)).copied();
        let target_node = args.first().or_else(|| get("file").or_else(|| get("path")).or_else(|| get("url")).or_else(|| get("key")));
        let target = self.lit(target_node);
        if OPEN_NAMES.contains(&n) {
            let mode_node = args.get(1).or_else(|| get("mode"));
            let mode = match mode_node { None => Some(Lit::S("r".into())), Some(m) => self.lit(Some(m)) };
            if let Some(Lit::S(m)) = &mode {
                if m.contains('r') || m.contains('+') { self.emit("file_read", e, target.clone(), HIGH, BASIS, vec![], 0) }
                if m.chars().any(|c| "wax+".contains(c)) { self.emit("file_write", e, target.clone(), HIGH, BASIS, vec![], 0) }
            } else {
                let b = "open call with unresolved access mode";
                self.emit("file_read", e, target.clone(), "low", b, vec![("access_mode", "unknown")], 0);
                self.emit("file_write", e, target.clone(), "low", b, vec![("access_mode", "unknown")], 0);
            }
        } else if DELETE.contains(&n) {
            self.emit("file_delete", e, target.clone(), HIGH, BASIS, vec![], 0);
        } else if COPY.contains(&n) {
            self.emit("file_read", e, target.clone(), HIGH, BASIS, vec![], 0);
            let dst = if args.len() > 1 { self.lit(args.get(1)) } else { self.lit(get("dst")) };
            self.emit("file_write", e, dst, HIGH, BASIS, vec![], 0);
            if matches!(n, "shutil.move" | "os.rename" | "os.replace") {
                self.emit("file_delete", e, target.clone(), HIGH, BASIS, vec![], 0);
            }
        } else if n == "os.open" {
            let flags = args.get(1).or_else(|| get("flags"));
            let mut fl: HashSet<String> = HashSet::new();
            if let Some(f) = flags {
                let mut refs = Vec::new();
                walk_refs(f, &mut refs);
                for r in refs { if let Val::S(s) = self.resolve(r) { fl.insert(s); } }
            }
            let has = |s: &str| fl.contains(s);
            let b = "os.open flags interpreted conservatively";
            if !has("os.O_WRONLY") {
                let am = if has("os.O_RDONLY") || has("os.O_RDWR") { "known" } else { "unknown" };
                self.emit("file_read", e, target.clone(), "medium", b, vec![("access_mode", am)], 0);
            }
            if ["os.O_WRONLY", "os.O_RDWR", "os.O_CREAT", "os.O_TRUNC", "os.O_APPEND"].iter().any(|s| has(s)) || !has("os.O_RDONLY") {
                let am = if has("os.O_WRONLY") || has("os.O_RDWR") { "known" } else { "unknown" };
                self.emit("file_write", e, target.clone(), "medium", b, vec![("access_mode", am)], 0);
            }
        } else if ENV_READ.contains(&n) {
            self.emit("environment_read", e, target.clone(), HIGH, BASIS, vec![], 0);
            if n.ends_with("setdefault") || n.ends_with("pop") {
                self.emit("environment_write", e, target.clone(), HIGH, BASIS, vec![], 0);
            }
        } else if n == "os.putenv" || n == "os.unsetenv" {
            self.emit("environment_write", e, target.clone(), HIGH, BASIS, vec![], 0);
        } else if NET.contains(&n) {
            let t = if n == "requests.request" {
                if args.len() > 1 { self.lit(args.get(1)) } else { self.lit(get("url")) }
            } else { target.clone() };
            self.emit("network_connect", e, t, HIGH, BASIS, vec![], 1);
        } else if PROC.contains(&n) {
            let sh = get("shell");
            let shell = SHELL.contains(&n) || matches!(sh.map(|x| &x.k), Some(E::Constant(Const::True)));
            let status = if shell { "enabled" }
                else if sh.is_some() && !matches!(sh.map(|x| &x.k), Some(E::Constant(_))) { "unknown" }
                else { "disabled" };
            let k = if shell { "shell_execute" } else { "process_execute" };
            self.emit(k, e, target.clone(), HIGH, BASIS, vec![("shell_status", status)], 2);
        } else if let E::Attribute(base, method, _) = &func.k {
            match self.object(base) {
                Val::O(OBJ_PATH, ptarget) => {
                    let kind = match method.as_str() {
                        "read_text" | "read_bytes" => Some("file_read"),
                        "write_text" | "write_bytes" => Some("file_write"),
                        "unlink" | "rmdir" => Some("file_delete"),
                        _ => None,
                    };
                    if let Some(k) = kind {
                        self.emit(k, e, ptarget, HIGH, BASIS, vec![], 0);
                    } else if method == "open" {
                        let mode = if !args.is_empty() { self.lit(args.first()) }
                            else if let Some(m) = get("mode") { self.lit(Some(m)) }
                            else { Some(Lit::S("r".into())) };
                        let kinds: Vec<&'static str> = match &mode {
                            None => vec!["file_read", "file_write"],
                            Some(m) => {
                                let mut v = vec![];
                                if m.has("r") || m.has("+") { v.push("file_read") }
                                if ["w", "a", "x", "+"].iter().any(|c| m.has(c)) { v.push("file_write") }
                                v
                            }
                        };
                        let am = if mode.is_none() { "unknown" } else { "known" };
                        for k in kinds { self.emit(k, e, ptarget.clone(), HIGH, BASIS, vec![("access_mode", am)], 0) }
                    }
                }
                Val::O(OBJ_SOCKET | OBJ_SESSION, _)
                    if matches!(method.as_str(), "connect" | "connect_ex" | "get" | "post" | "put" | "delete" | "request") => {
                    let t = if method == "request" {
                        if args.len() > 1 { self.lit(args.get(1)) } else { self.lit(get("url")) }
                    } else { target.clone() };
                    self.emit("network_connect", e, t, HIGH, BASIS, vec![], 1);
                }
                _ => {}
            }
        }
        if matches!(n, "builtins.exec" | "builtins.eval") || matches!(&func.k, E::Name(id, _) if id == "exec" || id == "eval") {
            self.limits.push("dynamic code not analyzed");
        }
        self.expr(func);
        for a in args { self.expr(a) }
        for k in kws { self.expr(&k.value) }
    }
}

fn lit_obj<'py>(py: Python<'py>, l: &Option<Lit>) -> PyResult<Bound<'py, PyAny>> {
    Ok(match l {
        None => py.None().into_bound(py),
        Some(Lit::S(s)) => s.into_pyobject(py)?.into_any(),
        Some(Lit::L(v)) => {
            let out = PyList::empty(py);
            for x in v {
                match x {
                    LV::S(s) => out.append(s)?,
                    LV::I(i) => out.append(i)?,
                    LV::B(b) => out.append(b)?,
                }
            }
            out.into_any()
        }
    })
}

/// the Scanner's findings of a module made by py_tree: ([(kind, line, col, end_line, end_col, target, confidence,
/// basis, extra, conditional, symbol, phase, special)], limits); None when the tree is not one or the file is declined
#[pyfunction]
pub fn py_caps<'py>(py: Python<'py>, tree: &Bound<'py, PyAny>, phase: &str) -> PyResult<Option<Bound<'py, PyTuple>>> {
    let Some((t, addr, tag)) = crate::pytree::resolve(tree)? else { return Ok(None) };
    if !matches!(unsafe { crate::pytree::np_of(addr, tag) }, Some(crate::pytree::NP::Mod)) {
        return Ok(None);
    }
    let pt = t.get();
    let body = &pt.body;
    let run = || {
        let mut sc = Sc { scopes: vec![], emits: vec![], limits: vec![], function: None, conditional: 0,
                          phase: phase.to_string(), fail: false, _t: std::marker::PhantomData };
        sc.push(body, vec![]);
        sc.body(body);
        if sc.fail { None } else { Some((sc.emits, sc.limits)) }
    };
    let Some((emits, limits)) = run() else { return Ok(None) };
    let out = PyList::empty(py);
    for m in &emits {
        let (l, c) = pt.src.line_col(m.pos.0);
        let (el, ec) = pt.src.line_col(m.pos.1);
        let extra = pyo3::types::PyDict::new(py);
        for (k, v) in &m.extra { extra.set_item(k, v)?; }
        let item = PyTuple::new(py, [
            m.kind.into_pyobject(py)?.into_any(), l.into_pyobject(py)?.into_any(), c.into_pyobject(py)?.into_any(),
            el.into_pyobject(py)?.into_any(), ec.into_pyobject(py)?.into_any(), lit_obj(py, &m.target)?,
            m.confidence.into_pyobject(py)?.into_any(), m.basis.into_pyobject(py)?.into_any(), extra.into_any(),
            pyo3::types::PyBool::new(py, m.conditional).to_owned().into_any(),
            m.symbol.as_deref().into_pyobject(py)?.into_any(), m.phase.as_str().into_pyobject(py)?.into_any(),
            m.special.into_pyobject(py)?.into_any(),
        ])?;
        out.append(item)?;
    }
    let lim = PyList::new(py, limits)?;
    Ok(Some(PyTuple::new(py, [out.into_any(), lim.into_any()])?))
}
