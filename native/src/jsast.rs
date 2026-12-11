//! The syntax tree of behavior/js.py's parser as Rust data. Each node stands for one of js.py's tuple nodes, field for
//! field (to_py gives that tuple back, so js.py's own walk can still be run on the same parse). The compiled walk
//! (jsan.rs) reads these nodes directly.
use crate::jstr::JStr;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyList, PyTuple};
use std::rc::Rc;

pub type P = Rc<N>;
pub type Body = Rc<Vec<P>>;

/// a literal's value (js.py: the third item of a ("lit", pos, value) node)
#[derive(Clone)]
pub enum Lit {
    Undef,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Obj(Rc<Py<PyAny>>),       // an int that does not fit in i64
    Str(JStr),
}

pub struct Func {
    pub pos: usize,
    pub name: Option<JStr>,
    pub params: Vec<P>,
    pub body: Option<Body>,
    pub expr: Option<P>,
}

pub struct Class {
    pub pos: usize,
    pub name: Option<JStr>,
    pub sup: Option<P>,
    pub methods: Vec<P>,          // Func nodes
    pub fields: Vec<P>,
}

pub enum N {
    // ------------------------------------------------------------------ statements
    Block(usize, Body),
    Empty(usize),
    Var(usize, Vec<(P, Option<P>)>, JStr),
    FunDecl(usize, P),
    ClassDecl(usize, P),
    If(usize, P, P, Option<P>),
    Loop(usize, Option<P>, Option<P>, Option<P>, P, bool),   // init, test, update, body, do-while (a 7th item True)
    Return(usize, Option<P>),
    Throw(usize, Option<P>),
    Break(usize, Option<JStr>),
    Continue(usize, Option<JStr>),
    Try(usize, Body, Option<P>, Body, Body),
    Switch(usize, P, Vec<(Option<P>, Body)>),
    Import(usize, JStr, Vec<(JStr, JStr)>),
    ForOf(usize, JStr, P, P, P, Option<JStr>),              // how, pattern, iterable, body, kind (7th item)
    Expr(usize, P),
    // ------------------------------------------------------------------ expressions
    Lit(usize, Lit),
    Str(usize, JStr, bool),
    Regex(usize, JStr, JStr),
    Tmpl(usize, Vec<JStr>, Vec<P>),
    Paren(usize, P),
    Seq(usize, Vec<P>),
    Name(usize, JStr, bool),
    This(usize),
    Unknown(usize),
    Arr(usize, Vec<P>),
    Obj(usize, Vec<(bool, P, Option<P>)>),                   // (spread, key, value): ("spread", e, None) / ("kv", k, v)
    Func(Func),
    Class(Class),
    Spread(usize, P),
    Cond(usize, P, P, P),
    Logic(usize, &'static str, P, P),
    Bin(usize, &'static str, P, P),
    Unary(usize, &'static str, P),
    Update(usize, P, &'static str),
    Assign(usize, &'static str, P, P),
    Destruct(usize, P, P),
    Member(usize, P, P, bool),
    New(usize, P, Vec<P>),
    Call(usize, P, Vec<P>),
    // ------------------------------------------------------------------ patterns
    PName(JStr),
    PDef(P, P),
    PArr(Vec<Option<P>>),
    PObj(Vec<(P, P)>, Option<P>),
    PRest(P),
    PMember(P),
}

/// the operators, as static strings
pub fn op(s: &str) -> &'static str {
    const OPS: &[&str] = &["??", "||", "&&", "|", "^", "&", "==", "!=", "===", "!==", "<", ">", "<=", ">=", "instanceof",
        "in", "<<", ">>", ">>>", "+", "-", "*", "/", "%", "**", "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=",
        ">>>=", "&=", "|=", "^=", "&&=", "||=", "??=", "!", "~", "++", "--", "typeof", "void", "delete", "await"];
    for o in OPS {
        if *o == s {
            return o;
        }
    }
    "?"
}

impl N {
    /// the node's kind, as js.py's first tuple item
    pub fn kind(&self) -> &'static str {
        match self {
            N::Block(..) => "block",
            N::Empty(..) => "empty",
            N::Var(..) => "var",
            N::FunDecl(..) => "fundecl",
            N::ClassDecl(..) => "classdecl",
            N::If(..) => "if",
            N::Loop(..) => "loop",
            N::Return(..) => "return",
            N::Throw(..) => "throw",
            N::Break(..) => "break",
            N::Continue(..) => "continue",
            N::Try(..) => "try",
            N::Switch(..) => "switch",
            N::Import(..) => "import",
            N::ForOf(..) => "forof",
            N::Expr(..) => "expr",
            N::Lit(..) => "lit",
            N::Str(..) => "str",
            N::Regex(..) => "regex",
            N::Tmpl(..) => "tmpl",
            N::Paren(..) => "paren",
            N::Seq(..) => "seq",
            N::Name(..) => "name",
            N::This(..) => "this",
            N::Unknown(..) => "unknown",
            N::Arr(..) => "arr",
            N::Obj(..) => "obj",
            N::Func(..) => "func",
            N::Class(..) => "class",
            N::Spread(..) => "spread",
            N::Cond(..) => "cond",
            N::Logic(..) => "logic",
            N::Bin(..) => "bin",
            N::Unary(..) => "unary",
            N::Update(..) => "update",
            N::Assign(..) => "assign",
            N::Destruct(..) => "destruct",
            N::Member(..) => "member",
            N::New(..) => "new",
            N::Call(..) => "call",
            N::PName(..) => "pname",
            N::PDef(..) => "pdef",
            N::PArr(..) => "parr",
            N::PObj(..) => "pobj",
            N::PRest(..) => "prest",
            N::PMember(..) => "pmember",
        }
    }
    /// the node's position (js.py's second item; patterns have none: 0)
    pub fn pos(&self) -> usize {
        match self {
            N::Block(p, ..) | N::Empty(p) | N::Var(p, ..) | N::FunDecl(p, ..) | N::ClassDecl(p, ..) | N::If(p, ..)
            | N::Loop(p, ..) | N::Return(p, ..) | N::Throw(p, ..) | N::Break(p, ..) | N::Continue(p, ..) | N::Try(p, ..)
            | N::Switch(p, ..) | N::Import(p, ..) | N::ForOf(p, ..) | N::Expr(p, ..) | N::Lit(p, ..) | N::Str(p, ..)
            | N::Regex(p, ..) | N::Tmpl(p, ..) | N::Paren(p, ..) | N::Seq(p, ..) | N::Name(p, ..) | N::This(p)
            | N::Unknown(p) | N::Arr(p, ..) | N::Obj(p, ..) | N::Spread(p, ..) | N::Cond(p, ..) | N::Logic(p, ..)
            | N::Bin(p, ..) | N::Unary(p, ..) | N::Update(p, ..) | N::Assign(p, ..) | N::Destruct(p, ..)
            | N::Member(p, ..) | N::New(p, ..) | N::Call(p, ..) => *p,
            N::Func(f) => f.pos,
            N::Class(c) => c.pos,
            _ => 0,
        }
    }
    pub fn func(&self) -> Option<&Func> {
        match self {
            N::Func(f) => Some(f),
            _ => None,
        }
    }
}

// ============================================================================================================ to_py

pub struct ToPy<'py> {
    pub py: Python<'py>,
    pub undef: Bound<'py, PyAny>,
}

impl<'py> ToPy<'py> {
    fn none(&self) -> Bound<'py, PyAny> {
        self.py.None().into_bound(self.py)
    }
    fn s(&self, s: &JStr) -> PyResult<Bound<'py, PyAny>> {
        Ok(s.to_py(self.py)?.into_any())
    }
    fn k(&self, s: &'static str) -> Bound<'py, PyAny> {
        pyo3::types::PyString::intern(self.py, s).into_any()
    }
    fn int(&self, n: usize) -> Bound<'py, PyAny> {
        n.into_pyobject(self.py).unwrap().into_any()
    }
    fn b(&self, b: bool) -> Bound<'py, PyAny> {
        PyBool::new(self.py, b).to_owned().into_any()
    }
    fn tup(&self, v: Vec<Bound<'py, PyAny>>) -> PyResult<Bound<'py, PyAny>> {
        Ok(PyTuple::new(self.py, v)?.into_any())
    }
    fn list(&self, v: Vec<Bound<'py, PyAny>>) -> PyResult<Bound<'py, PyAny>> {
        Ok(PyList::new(self.py, v)?.into_any())
    }
    fn opt(&self, n: &Option<P>) -> PyResult<Bound<'py, PyAny>> {
        match n {
            Some(n) => self.node(n),
            None => Ok(self.none()),
        }
    }
    fn ostr(&self, s: &Option<JStr>) -> PyResult<Bound<'py, PyAny>> {
        match s {
            Some(s) => self.s(s),
            None => Ok(self.none()),
        }
    }
    pub fn body(&self, b: &[P]) -> PyResult<Bound<'py, PyAny>> {
        let v = b.iter().map(|x| self.node(x)).collect::<PyResult<Vec<_>>>()?;
        self.list(v)
    }
    pub fn lit(&self, l: &Lit) -> PyResult<Bound<'py, PyAny>> {
        Ok(match l {
            Lit::Undef => self.undef.clone(),
            Lit::Null => self.none(),
            Lit::Bool(b) => self.b(*b),
            Lit::Int(i) => i.into_pyobject(self.py)?.into_any(),
            Lit::Float(f) => pyo3::types::PyFloat::new(self.py, *f).into_any(),
            Lit::Obj(o) => o.bind(self.py).clone(),
            Lit::Str(s) => self.s(s)?,
        })
    }
    pub fn node(&self, n: &N) -> PyResult<Bound<'py, PyAny>> {
        let k = self.k(n.kind());
        match n {
            N::Block(p, b) => self.tup(vec![k, self.int(*p), self.body(b)?]),
            N::Empty(p) => self.tup(vec![k, self.int(*p)]),
            N::Var(p, ds, kind) => {
                let d = ds.iter().map(|(pat, init)| self.tup(vec![self.node(pat)?, self.opt(init)?])).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.int(*p), self.list(d)?, self.s(kind)?])
            }
            N::FunDecl(p, f) | N::ClassDecl(p, f) => self.tup(vec![k, self.int(*p), self.node(f)?]),
            N::If(p, t, c, a) => self.tup(vec![k, self.int(*p), self.node(t)?, self.node(c)?, self.opt(a)?]),
            N::Loop(p, i, t, u, b, d) => {
                let mut v = vec![k, self.int(*p), self.opt(i)?, self.opt(t)?, self.opt(u)?, self.node(b)?];
                if *d {
                    v.push(self.b(true));
                }
                self.tup(v)
            }
            N::Return(p, e) | N::Throw(p, e) => self.tup(vec![k, self.int(*p), self.opt(e)?]),
            N::Break(p, l) | N::Continue(p, l) => self.tup(vec![k, self.int(*p), self.ostr(l)?]),
            N::Try(p, b, par, h, f) => {
                self.tup(vec![k, self.int(*p), self.body(b)?, self.opt(par)?, self.body(h)?, self.body(f)?])
            }
            N::Switch(p, d, cases) => {
                let c = cases.iter().map(|(t, b)| self.tup(vec![self.opt(t)?, self.body(b)?])).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.int(*p), self.node(d)?, self.list(c)?])
            }
            N::Import(p, m, specs) => {
                let s = specs.iter().map(|(a, b)| self.tup(vec![self.s(a)?, self.s(b)?])).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.int(*p), self.s(m)?, self.list(s)?])
            }
            N::ForOf(p, how, pat, it, body, kind) => {
                let mut v = vec![k, self.int(*p), self.s(how)?, self.node(pat)?, self.node(it)?, self.node(body)?];
                if let Some(kd) = kind {
                    v.push(self.s(kd)?);
                }
                self.tup(v)
            }
            N::Expr(p, e) => self.tup(vec![k, self.int(*p), self.node(e)?]),
            N::Lit(p, l) => self.tup(vec![k, self.int(*p), self.lit(l)?]),
            N::Str(p, s, e) => self.tup(vec![k, self.int(*p), self.s(s)?, self.b(*e)]),
            N::Regex(p, b, f) => self.tup(vec![k, self.int(*p), self.s(b)?, self.s(f)?]),
            N::Tmpl(p, strs, nodes) => {
                let s = strs.iter().map(|x| self.s(x)).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.int(*p), self.list(s)?, self.body(nodes)?])
            }
            N::Paren(p, e) | N::Spread(p, e) => self.tup(vec![k, self.int(*p), self.node(e)?]),
            N::Seq(p, es) | N::Arr(p, es) => self.tup(vec![k, self.int(*p), self.body(es)?]),
            N::Name(p, s, e) => self.tup(vec![k, self.int(*p), self.s(s)?, self.b(*e)]),
            N::This(p) | N::Unknown(p) => self.tup(vec![k, self.int(*p)]),
            N::Obj(p, props) => {
                let v = props
                    .iter()
                    .map(|(sp, key, val)| {
                        let kind = if *sp { self.k("spread") } else { self.k("kv") };
                        self.tup(vec![kind, self.node(key)?, self.opt(val)?])
                    })
                    .collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.int(*p), self.list(v)?])
            }
            N::Func(f) => {
                let body = match &f.body {
                    Some(b) => self.body(b)?,
                    None => self.none(),
                };
                self.tup(vec![k, self.int(f.pos), self.ostr(&f.name)?, self.body(&f.params)?, body, self.opt(&f.expr)?])
            }
            N::Class(c) => self.tup(vec![
                k,
                self.int(c.pos),
                self.ostr(&c.name)?,
                self.opt(&c.sup)?,
                self.body(&c.methods)?,
                self.body(&c.fields)?,
            ]),
            N::Cond(p, a, b, c) => self.tup(vec![k, self.int(*p), self.node(a)?, self.node(b)?, self.node(c)?]),
            N::Logic(p, o, a, b) | N::Bin(p, o, a, b) | N::Assign(p, o, a, b) => {
                self.tup(vec![k, self.int(*p), self.k(o), self.node(a)?, self.node(b)?])
            }
            N::Unary(p, o, a) => self.tup(vec![k, self.int(*p), self.k(o), self.node(a)?]),
            N::Update(p, a, o) => self.tup(vec![k, self.int(*p), self.node(a)?, self.k(o)]),
            N::Destruct(p, a, b) => self.tup(vec![k, self.int(*p), self.node(a)?, self.node(b)?]),
            N::Member(p, o, key, c) => self.tup(vec![k, self.int(*p), self.node(o)?, self.node(key)?, self.b(*c)]),
            N::New(p, c, a) | N::Call(p, c, a) => self.tup(vec![k, self.int(*p), self.node(c)?, self.body(a)?]),
            N::PName(s) => self.tup(vec![k, self.s(s)?]),
            N::PDef(a, b) => self.tup(vec![k, self.node(a)?, self.node(b)?]),
            N::PArr(items) => {
                let v = items.iter().map(|x| self.opt(x)).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.list(v)?])
            }
            N::PObj(props, rest) => {
                let v = props.iter().map(|(a, b)| self.tup(vec![self.node(a)?, self.node(b)?])).collect::<PyResult<Vec<_>>>()?;
                self.tup(vec![k, self.list(v)?, self.opt(rest)?])
            }
            N::PRest(a) | N::PMember(a) => self.tup(vec![k, self.node(a)?]),
        }
    }
}
