//! The Rust parser's tree as Python dicts, in the shape `ast` nodes take, for checking it against `ast.parse`
//! (tests/test_native.py, the corpus checks): {"_": node type, field: value, ..., "lineno": .., "col_offset": ..}.
use crate::pyast::*;
use crate::pyparse::parse_module;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString};

struct D<'py> {
    py: Python<'py>,
    src: Src,
    int: Bound<'py, PyAny>,
}

type O<'py> = Bound<'py, PyAny>;

impl<'py> D<'py> {
    fn node(&self, kind: &str, s: u32, e: u32, pos: bool) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(self.py);
        d.set_item("_", kind)?;
        if pos {
            let (l, c) = self.src.line_col(s);
            let (el, ec) = self.src.line_col(e);
            d.set_item("lineno", l)?;
            d.set_item("col_offset", c)?;
            d.set_item("end_lineno", el)?;
            d.set_item("end_col_offset", ec)?;
        }
        Ok(d)
    }

    fn list<T>(&self, v: &[T], f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        let l = PyList::empty(self.py);
        for x in v { l.append(f(x)?)?; }
        Ok(l.into_any())
    }

    fn opt<T>(&self, v: &Option<T>, f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        match v { Some(x) => f(x), None => Ok(self.py.None().into_bound(self.py)) }
    }

    fn s(&self, t: &str) -> O<'py> { PyString::new(self.py, t).into_any() }
    fn none(&self) -> O<'py> { self.py.None().into_bound(self.py) }

    fn ctx(c: Ctx) -> &'static str { match c { Ctx::Load => "Load", Ctx::Store => "Store", Ctx::Del => "Del" } }

    fn konst(&self, c: &Const) -> PyResult<O<'py>> {
        let py = self.py;
        Ok(match c {
            Const::None => self.none(),
            Const::True => true.into_pyobject(py)?.to_owned().into_any(),
            Const::False => false.into_pyobject(py)?.to_owned().into_any(),
            Const::Ellipsis => py.Ellipsis().into_bound(py),
            Const::Int(v) => v.into_pyobject(py)?.into_any(),
            Const::BigInt(t) => self.int.call1((t, 0))?,
            Const::Float(v) => v.into_pyobject(py)?.into_any(),
            Const::Complex(v) => py.eval(&std::ffi::CString::new(format!("complex(0, {v:?})")).unwrap(), None, None)?,
            Const::Str(s) | Const::UStr(s) => self.s(s),
            Const::Bytes(b) => PyBytes::new(py, b).into_any(),
        })
    }

    fn expr(&self, x: &Expr) -> PyResult<O<'py>> { self.expr_p(x, true) }

    fn expr_p(&self, x: &Expr, pos: bool) -> PyResult<O<'py>> {
        let n = |k: &str| self.node(k, x.s, x.e, pos);
        let d = match &x.k {
            E::BoolOp(and, v) => { let d = n("BoolOp")?; d.set_item("op", if *and { "And" } else { "Or" })?; d.set_item("values", self.list(v, |e| self.expr(e))?)?; d }
            E::NamedExpr(t, v) => { let d = n("NamedExpr")?; d.set_item("target", self.expr(t)?)?; d.set_item("value", self.expr(v)?)?; d }
            E::BinOp(l, op, r) => { let d = n("BinOp")?; d.set_item("left", self.expr(l)?)?; d.set_item("op", format!("{op:?}"))?; d.set_item("right", self.expr(r)?)?; d }
            E::UnaryOp(op, v) => { let d = n("UnaryOp")?; d.set_item("op", format!("{op:?}"))?; d.set_item("operand", self.expr(v)?)?; d }
            E::Lambda(a, b) => { let d = n("Lambda")?; d.set_item("args", self.args(a)?)?; d.set_item("body", self.expr(b)?)?; d }
            E::IfExp(t, b, o) => { let d = n("IfExp")?; d.set_item("test", self.expr(t)?)?; d.set_item("body", self.expr(b)?)?; d.set_item("orelse", self.expr(o)?)?; d }
            E::Dict(k, v) => { let d = n("Dict")?; d.set_item("keys", self.list(k, |e| self.opt(e, |e| self.expr(e)))?)?; d.set_item("values", self.list(v, |e| self.expr(e))?)?; d }
            E::Set(v) => { let d = n("Set")?; d.set_item("elts", self.list(v, |e| self.expr(e))?)?; d }
            E::ListComp(e, g) | E::SetComp(e, g) | E::GeneratorExp(e, g) => {
                let k = match &x.k { E::ListComp(..) => "ListComp", E::SetComp(..) => "SetComp", _ => "GeneratorExp" };
                let d = n(k)?; d.set_item("elt", self.expr(e)?)?; d.set_item("generators", self.comps(g)?)?; d
            }
            E::DictComp(k, v, g) => { let d = n("DictComp")?; d.set_item("key", self.expr(k)?)?; d.set_item("value", self.expr(v)?)?; d.set_item("generators", self.comps(g)?)?; d }
            E::Await(v) => { let d = n("Await")?; d.set_item("value", self.expr(v)?)?; d }
            E::Yield(v) => { let d = n("Yield")?; d.set_item("value", self.opt(v, |e| self.expr(e))?)?; d }
            E::YieldFrom(v) => { let d = n("YieldFrom")?; d.set_item("value", self.expr(v)?)?; d }
            E::Compare(l, ops, c) => {
                let d = n("Compare")?; d.set_item("left", self.expr(l)?)?;
                d.set_item("ops", self.list(ops, |o| Ok(self.s(&format!("{o:?}"))))?)?;
                d.set_item("comparators", self.list(c, |e| self.expr(e))?)?; d
            }
            E::Call(f, a, k) => { let d = n("Call")?; d.set_item("func", self.expr(f)?)?; d.set_item("args", self.list(a, |e| self.expr(e))?)?; d.set_item("keywords", self.list(k, |k| self.kw(k))?)?; d }
            E::FormattedValue(v, c, sp) => {
                let d = n("FormattedValue")?; d.set_item("value", self.expr(v)?)?; d.set_item("conversion", *c)?;
                d.set_item("format_spec", self.opt(sp, |e| self.expr_p(e, false))?)?; d
            }
            E::JoinedStr(v) => { let d = n("JoinedStr")?; d.set_item("values", self.list(v, |e| self.expr_p(e, false))?)?; d }
            E::Constant(c) => { let d = n("Constant")?; d.set_item("value", self.konst(c)?)?; d }
            E::Attribute(v, a, c) => { let d = n("Attribute")?; d.set_item("value", self.expr(v)?)?; d.set_item("attr", a)?; d.set_item("ctx", Self::ctx(*c))?; d }
            E::Subscript(v, i, c) => { let d = n("Subscript")?; d.set_item("value", self.expr(v)?)?; d.set_item("slice", self.expr(i)?)?; d.set_item("ctx", Self::ctx(*c))?; d }
            E::Starred(v, c) => { let d = n("Starred")?; d.set_item("value", self.expr(v)?)?; d.set_item("ctx", Self::ctx(*c))?; d }
            E::Name(i, c) => { let d = n("Name")?; d.set_item("id", i)?; d.set_item("ctx", Self::ctx(*c))?; d }
            E::List(v, c) | E::Tuple(v, c) => {
                let d = n(if matches!(x.k, E::List(..)) { "List" } else { "Tuple" })?;
                d.set_item("elts", self.list(v, |e| self.expr(e))?)?; d.set_item("ctx", Self::ctx(*c))?; d
            }
            E::Slice(a, b, c) => {
                let d = n("Slice")?;
                d.set_item("lower", self.opt(a, |e| self.expr(e))?)?; d.set_item("upper", self.opt(b, |e| self.expr(e))?)?; d.set_item("step", self.opt(c, |e| self.expr(e))?)?; d
            }
        };
        Ok(d.into_any())
    }

    fn comps(&self, g: &[Comp]) -> PyResult<O<'py>> {
        self.list(g, |c| {
            let d = PyDict::new(self.py);
            d.set_item("_", "comprehension")?;
            d.set_item("target", self.expr(&c.target)?)?;
            d.set_item("iter", self.expr(&c.iter)?)?;
            d.set_item("ifs", self.list(&c.ifs, |e| self.expr(e))?)?;
            d.set_item("is_async", c.is_async as i32)?;
            Ok(d.into_any())
        })
    }

    fn kw(&self, k: &Keyword) -> PyResult<O<'py>> {
        let d = self.node("keyword", k.s, k.e, true)?;
        d.set_item("arg", self.opt(&k.arg, |a| Ok(self.s(a)))?)?;
        d.set_item("value", self.expr(&k.value)?)?;
        Ok(d.into_any())
    }

    fn arg(&self, a: &Arg) -> PyResult<O<'py>> {
        let d = self.node("arg", a.s, a.e, true)?;
        d.set_item("arg", &a.name)?;
        d.set_item("annotation", self.opt(&a.annotation, |e| self.expr(e))?)?;
        Ok(d.into_any())
    }

    fn args(&self, a: &Args) -> PyResult<O<'py>> {
        let d = PyDict::new(self.py);
        d.set_item("_", "arguments")?;
        d.set_item("posonlyargs", self.list(&a.posonly, |x| self.arg(x))?)?;
        d.set_item("args", self.list(&a.args, |x| self.arg(x))?)?;
        d.set_item("vararg", self.opt(&a.vararg, |x| self.arg(x))?)?;
        d.set_item("kwonlyargs", self.list(&a.kwonly, |x| self.arg(x))?)?;
        d.set_item("kw_defaults", self.list(&a.kw_defaults, |x| self.opt(x, |e| self.expr(e)))?)?;
        d.set_item("kwarg", self.opt(&a.kwarg, |x| self.arg(x))?)?;
        d.set_item("defaults", self.list(&a.defaults, |e| self.expr(e))?)?;
        Ok(d.into_any())
    }

    fn tparams(&self, v: &[TypeParam]) -> PyResult<O<'py>> {
        self.list(v, |t| {
            let k = match t.k { TPK::TypeVar(_) => "TypeVar", TPK::ParamSpec => "ParamSpec", TPK::TypeVarTuple => "TypeVarTuple" };
            let d = self.node(k, t.s, t.e, true)?;
            d.set_item("name", &t.name)?;
            if let TPK::TypeVar(b) = &t.k { d.set_item("bound", self.opt(b, |e| self.expr(e))?)?; }
            if let Some(dv) = &t.default { d.set_item("default_value", self.expr(dv)?)?; }
            Ok(d.into_any())
        })
    }

    fn pat(&self, p: &Pattern) -> PyResult<O<'py>> {
        let n = |k: &str| self.node(k, p.s, p.e, true);
        let d = match &p.k {
            P::Value(e) => { let d = n("MatchValue")?; d.set_item("value", self.expr(e)?)?; d }
            P::Singleton(c) => { let d = n("MatchSingleton")?; d.set_item("value", self.konst(c)?)?; d }
            P::Sequence(v) => { let d = n("MatchSequence")?; d.set_item("patterns", self.list(v, |x| self.pat(x))?)?; d }
            P::Mapping(k, v, r) => {
                let d = n("MatchMapping")?; d.set_item("keys", self.list(k, |e| self.expr(e))?)?;
                d.set_item("patterns", self.list(v, |x| self.pat(x))?)?; d.set_item("rest", self.opt(r, |s| Ok(self.s(s)))?)?; d
            }
            P::Class(c, pos, kn, kp) => {
                let d = n("MatchClass")?; d.set_item("cls", self.expr(c)?)?;
                d.set_item("patterns", self.list(pos, |x| self.pat(x))?)?;
                d.set_item("kwd_attrs", self.list(kn, |s| Ok(self.s(s)))?)?;
                d.set_item("kwd_patterns", self.list(kp, |x| self.pat(x))?)?; d
            }
            P::Star(nm) => { let d = n("MatchStar")?; d.set_item("name", self.opt(nm, |s| Ok(self.s(s)))?)?; d }
            P::As(pp, nm) => {
                let d = n("MatchAs")?; d.set_item("pattern", self.opt(pp, |x| self.pat(x))?)?;
                d.set_item("name", self.opt(nm, |s| Ok(self.s(s)))?)?; d
            }
            P::Or(v) => { let d = n("MatchOr")?; d.set_item("patterns", self.list(v, |x| self.pat(x))?)?; d }
        };
        Ok(d.into_any())
    }

    fn body(&self, v: &[Stmt]) -> PyResult<O<'py>> { self.list(v, |s| self.stmt(s)) }

    fn stmt(&self, x: &Stmt) -> PyResult<O<'py>> {
        let n = |k: &str| self.node(k, x.s, x.e, true);
        let d = match &x.k {
            S::FunctionDef(f) => {
                let d = n(if f.is_async { "AsyncFunctionDef" } else { "FunctionDef" })?;
                d.set_item("name", &f.name)?; d.set_item("args", self.args(&f.args)?)?; d.set_item("body", self.body(&f.body)?)?;
                d.set_item("decorator_list", self.list(&f.decorators, |e| self.expr(e))?)?;
                d.set_item("returns", self.opt(&f.returns, |e| self.expr(e))?)?;
                d.set_item("type_params", self.tparams(&f.type_params)?)?; d
            }
            S::ClassDef(c) => {
                let d = n("ClassDef")?;
                d.set_item("name", &c.name)?; d.set_item("bases", self.list(&c.bases, |e| self.expr(e))?)?;
                d.set_item("keywords", self.list(&c.keywords, |k| self.kw(k))?)?; d.set_item("body", self.body(&c.body)?)?;
                d.set_item("decorator_list", self.list(&c.decorators, |e| self.expr(e))?)?;
                d.set_item("type_params", self.tparams(&c.type_params)?)?; d
            }
            S::Return(v) => { let d = n("Return")?; d.set_item("value", self.opt(v, |e| self.expr(e))?)?; d }
            S::Delete(v) => { let d = n("Delete")?; d.set_item("targets", self.list(v, |e| self.expr(e))?)?; d }
            S::Assign(t, v) => { let d = n("Assign")?; d.set_item("targets", self.list(t, |e| self.expr(e))?)?; d.set_item("value", self.expr(v)?)?; d }
            S::TypeAlias(nm, tp, v) => { let d = n("TypeAlias")?; d.set_item("name", self.expr(nm)?)?; d.set_item("type_params", self.tparams(tp)?)?; d.set_item("value", self.expr(v)?)?; d }
            S::AugAssign(t, op, v) => { let d = n("AugAssign")?; d.set_item("target", self.expr(t)?)?; d.set_item("op", format!("{op:?}"))?; d.set_item("value", self.expr(v)?)?; d }
            S::AnnAssign(t, a, v, simple) => {
                let d = n("AnnAssign")?; d.set_item("target", self.expr(t)?)?; d.set_item("annotation", self.expr(a)?)?;
                d.set_item("value", self.opt(v, |e| self.expr(e))?)?; d.set_item("simple", *simple as i32)?; d
            }
            S::For { is_async, target, iter, body, orelse } => {
                let d = n(if *is_async { "AsyncFor" } else { "For" })?;
                d.set_item("target", self.expr(target)?)?; d.set_item("iter", self.expr(iter)?)?;
                d.set_item("body", self.body(body)?)?; d.set_item("orelse", self.body(orelse)?)?; d
            }
            S::While(t, b, o) => { let d = n("While")?; d.set_item("test", self.expr(t)?)?; d.set_item("body", self.body(b)?)?; d.set_item("orelse", self.body(o)?)?; d }
            S::If(t, b, o) => { let d = n("If")?; d.set_item("test", self.expr(t)?)?; d.set_item("body", self.body(b)?)?; d.set_item("orelse", self.body(o)?)?; d }
            S::With { is_async, items, body } => {
                let d = n(if *is_async { "AsyncWith" } else { "With" })?;
                d.set_item("items", self.list(items, |w| {
                    let d = PyDict::new(self.py);
                    d.set_item("_", "withitem")?;
                    d.set_item("context_expr", self.expr(&w.ctx)?)?;
                    d.set_item("optional_vars", self.opt(&w.vars, |e| self.expr(e))?)?;
                    Ok(d.into_any())
                })?)?;
                d.set_item("body", self.body(body)?)?; d
            }
            S::Match(subj, cases) => {
                let d = n("Match")?; d.set_item("subject", self.expr(subj)?)?;
                d.set_item("cases", self.list(cases, |c| {
                    let d = PyDict::new(self.py);
                    d.set_item("_", "match_case")?;
                    d.set_item("pattern", self.pat(&c.pattern)?)?;
                    d.set_item("guard", self.opt(&c.guard, |e| self.expr(e))?)?;
                    d.set_item("body", self.body(&c.body)?)?;
                    Ok(d.into_any())
                })?)?; d
            }
            S::Raise(e, c) => { let d = n("Raise")?; d.set_item("exc", self.opt(e, |e| self.expr(e))?)?; d.set_item("cause", self.opt(c, |e| self.expr(e))?)?; d }
            S::Try { body, handlers, orelse, finalbody, star } => {
                let d = n(if *star { "TryStar" } else { "Try" })?;
                d.set_item("body", self.body(body)?)?;
                d.set_item("handlers", self.list(handlers, |h| {
                    let d = self.node("ExceptHandler", h.s, h.e, true)?;
                    d.set_item("type", self.opt(&h.typ, |e| self.expr(e))?)?;
                    d.set_item("name", self.opt(&h.name, |s| Ok(self.s(s)))?)?;
                    d.set_item("body", self.body(&h.body)?)?;
                    Ok(d.into_any())
                })?)?;
                d.set_item("orelse", self.body(orelse)?)?; d.set_item("finalbody", self.body(finalbody)?)?; d
            }
            S::Assert(t, m) => { let d = n("Assert")?; d.set_item("test", self.expr(t)?)?; d.set_item("msg", self.opt(m, |e| self.expr(e))?)?; d }
            S::Import(v) | S::ImportFrom(_, v, _) => {
                let d = n(if matches!(x.k, S::Import(..)) { "Import" } else { "ImportFrom" })?;
                d.set_item("names", self.list(v, |a| {
                    let d = self.node("alias", a.s, a.e, true)?;
                    d.set_item("name", &a.name)?;
                    d.set_item("asname", self.opt(&a.asname, |s| Ok(self.s(s)))?)?;
                    Ok(d.into_any())
                })?)?;
                if let S::ImportFrom(m, _, level) = &x.k {
                    d.set_item("module", self.opt(m, |s| Ok(self.s(s)))?)?;
                    d.set_item("level", *level)?;
                }
                d
            }
            S::Global(v) | S::Nonlocal(v) => {
                let d = n(if matches!(x.k, S::Global(..)) { "Global" } else { "Nonlocal" })?;
                d.set_item("names", self.list(v, |s| Ok(self.s(s)))?)?; d
            }
            S::Expr(e) => { let d = n("Expr")?; d.set_item("value", self.expr(e)?)?; d }
            S::Pass => n("Pass")?,
            S::Break => n("Break")?,
            S::Continue => n("Continue")?,
        };
        Ok(d.into_any())
    }
}

/// The tree of `src` as dicts, or the syntax error as (message, line, column).
#[pyfunction]
pub fn py_parse_dump<'py>(py: Python<'py>, src: &str) -> PyResult<Bound<'py, PyAny>> {
    match parse_module(src) {
        Ok(body) => {
            let d = D { py, src: Src::new(src), int: py.import("builtins")?.getattr("int")? };
            let m = PyDict::new(py);
            m.set_item("_", "Module")?;
            m.set_item("body", d.body(&body)?)?;
            Ok(m.into_any())
        }
        Err(e) => {
            let (l, c) = Src::new(src).line_col(e.pos.min(src.len() as u32));
            Ok((e.msg, l, c).into_pyobject(py)?.into_any())
        }
    }
}

/// Parse only (no Python objects): whether `src` parses. For timing.
#[pyfunction]
pub fn py_parse_ok(py: Python<'_>, src: &str) -> bool {
    py.allow_threads(|| parse_module(src).is_ok())
}
