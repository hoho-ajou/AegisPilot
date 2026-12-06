//! The Rust parser's tree as the standard library's `ast` objects: what `ast.parse(src)` returns, built from the
//! tree pyparse.rs gives (parsing in Rust is several times faster than CPython's parser; the objects are the same).
//! Nodes are made without calling their constructors (no field checks, no warnings): allocated, then their
//! attributes put in their __dict__, as `ast.parse` leaves them.
use crate::pyast::*;
use crate::pyparse::parse_module;
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::GILOnceCell;
use pyo3::types::{PyBytes, PyList, PyString, PyType};
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// FNV-1a: the tables below are keyed by short names looked up several times per node (SipHash costs more than the rest
/// of the lookup)
#[derive(Default)]
pub(crate) struct Fnv(u64);

impl Hasher for Fnv {
    fn finish(&self) -> u64 { self.0 }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 { 0xcbf29ce484222325 } else { self.0 };
        for b in bytes { h = (h ^ *b as u64).wrapping_mul(0x100000001b3); }
        self.0 = h;
    }
}

pub(crate) type Map<V> = HashMap<&'static str, V, BuildHasherDefault<Fnv>>;

type O<'py> = Bound<'py, PyAny>;

pub(crate) struct Cache {
    pub(crate) types: Map<Py<PyType>>,
    pub(crate) keys: Map<Py<PyString>>,
    pub(crate) singles: Map<Py<PyAny>>,
    pub(crate) int: Py<PyAny>,
    pub(crate) complex: Py<PyAny>,
}

static CACHE: GILOnceCell<Cache> = GILOnceCell::new();

pub(crate) const TYPES: &[&str] = &["Module", "FunctionDef", "AsyncFunctionDef", "ClassDef", "Return", "Delete", "Assign",
    "TypeAlias", "AugAssign", "AnnAssign", "For", "AsyncFor", "While", "If", "With", "AsyncWith", "Match", "Raise",
    "Try", "TryStar", "Assert", "Import", "ImportFrom", "Global", "Nonlocal", "Expr", "Pass", "Break", "Continue",
    "BoolOp", "NamedExpr", "BinOp", "UnaryOp", "Lambda", "IfExp", "Dict", "Set", "ListComp", "SetComp", "DictComp",
    "GeneratorExp", "Await", "Yield", "YieldFrom", "Compare", "Call", "FormattedValue", "JoinedStr", "Constant",
    "Attribute", "Subscript", "Starred", "Name", "List", "Tuple", "Slice", "comprehension", "ExceptHandler",
    "arguments", "arg", "keyword", "alias", "withitem", "match_case", "MatchValue", "MatchSingleton", "MatchSequence",
    "MatchMapping", "MatchClass", "MatchStar", "MatchAs", "MatchOr", "TypeVar", "ParamSpec", "TypeVarTuple"];
const SINGLES: &[&str] = &["Load", "Store", "Del", "And", "Or", "Add", "Sub", "Mult", "MatMult", "Div", "Mod", "Pow",
    "LShift", "RShift", "BitOr", "BitXor", "BitAnd", "FloorDiv", "Invert", "Not", "UAdd", "USub", "Eq", "NotEq", "Lt",
    "LtE", "Gt", "GtE", "Is", "IsNot", "In", "NotIn"];
pub(crate) const KEYS: &[&str] = &["body", "type_ignores", "name", "args", "decorator_list", "returns", "type_comment",
    "type_params", "bases", "keywords", "value", "targets", "target", "op", "annotation", "simple", "iter", "orelse",
    "test", "items", "subject", "cases", "exc", "cause", "handlers", "finalbody", "msg", "names", "module", "level",
    "values", "left", "right", "operand", "keys", "elts", "elt", "generators", "key", "ops", "comparators", "func",
    "conversion", "format_spec", "kind", "attr", "ctx", "slice", "id", "lower", "upper", "step", "ifs", "is_async",
    "type", "posonlyargs", "vararg", "kwonlyargs", "kw_defaults", "kwarg", "defaults", "arg", "asname",
    "context_expr", "optional_vars", "pattern", "guard", "patterns", "rest", "cls", "kwd_attrs", "kwd_patterns",
    "bound", "default_value", "lineno", "col_offset", "end_lineno", "end_col_offset"];

pub(crate) fn cache(py: Python<'_>) -> PyResult<&Cache> {
    CACHE.get_or_try_init(py, || {
        let ast = py.import("ast")?;
        let mut types = Map::default();
        for t in TYPES {
            if let Ok(ty) = ast.getattr(*t) { types.insert(*t, ty.downcast_into::<PyType>()?.unbind()); }
        }
        let mut singles = Map::default();
        for s in SINGLES { singles.insert(*s, ast.getattr(*s)?.call0()?.unbind()); }
        let keys = KEYS.iter().map(|k| (*k, PyString::intern(py, k).unbind())).collect();
        let b = py.import("builtins")?;
        Ok(Cache { types, keys, singles, int: b.getattr("int")?.unbind(), complex: b.getattr("complex")?.unbind() })
    })
}

pub(crate) struct Mk<'py, 'c> {
    py: Python<'py>,
    c: &'c Cache,
    src: Src,
    has_default: bool,
    /// the ints of positions made so far (a line number past 256 is a new object each time otherwise)
    ints: RefCell<Vec<Option<O<'py>>>>,
}

impl<'py, 'c> Mk<'py, 'c> {
    /// a node of type `t` (allocated without its constructor) with these attributes and, given (s, e), its position
    fn node(&self, t: &str, fields: Vec<(&'static str, O<'py>)>, pos: Option<(u32, u32)>) -> PyResult<O<'py>> {
        let py = self.py;
        let ty = self.c.types.get(t).ok_or_else(|| pyo3::exceptions::PyTypeError::new_err(t.to_string()))?.bind(py);
        let o = unsafe {
            let p = ffi::PyType_GenericAlloc(ty.as_type_ptr(), 0);
            if p.is_null() { return Err(PyErr::fetch(py)); }
            Bound::from_owned_ptr(py, p)
        };
        // generic setattr: on Python 3.11+ the attributes go to the object's inline values (no dict is made)
        let set = |k: &str, v: &O<'py>| -> PyResult<()> {
            if unsafe { ffi::PyObject_GenericSetAttr(o.as_ptr(), self.c.keys[k].as_ptr(), v.as_ptr()) } < 0 {
                return Err(PyErr::fetch(py));
            }
            Ok(())
        };
        for (k, v) in fields { set(k, &v)?; }
        if let Some((s, e)) = pos {
            let (l, c) = self.src.line_col(s);
            let (el, ec) = self.src.line_col(e);
            set("lineno", &self.pos_int(l)?)?;
            set("col_offset", &self.pos_int(c)?)?;
            set("end_lineno", &self.pos_int(el)?)?;
            set("end_col_offset", &self.pos_int(ec)?)?;
        }
        Ok(o)
    }

    fn none(&self) -> O<'py> { self.py.None().into_bound(self.py) }
    fn single(&self, s: &str) -> O<'py> { self.c.singles[s].bind(self.py).clone() }
    fn s(&self, t: &str) -> O<'py> { PyString::new(self.py, t).into_any() }
    fn int(&self, v: i64) -> PyResult<O<'py>> { Ok(v.into_pyobject(self.py)?.into_any()) }

    /// a position (line or column): one object per value
    fn pos_int(&self, v: u32) -> PyResult<O<'py>> {
        let i = v as usize;
        let mut ints = self.ints.borrow_mut();
        if i >= ints.len() {
            if i > 1 << 20 { return self.int(v as i64); }
            ints.resize(i + 1, None);
        }
        if let Some(o) = &ints[i] { return Ok(o.clone()); }
        let o = self.int(v as i64)?;
        ints[i] = Some(o.clone());
        Ok(o)
    }
    fn ctx(&self, c: Ctx) -> O<'py> { self.single(match c { Ctx::Load => "Load", Ctx::Store => "Store", Ctx::Del => "Del" }) }

    fn list<T>(&self, v: &[T], f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        let mut out = Vec::with_capacity(v.len());
        for x in v { out.push(f(x)?); }
        Ok(PyList::new(self.py, out)?.into_any())
    }

    fn opt<T>(&self, v: &Option<T>, f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        match v { Some(x) => f(x), None => Ok(self.none()) }
    }

    fn exprs(&self, v: &[Expr]) -> PyResult<O<'py>> { self.list(v, |e| self.expr(e)) }
    fn oexpr(&self, v: &Option<Expr>) -> PyResult<O<'py>> { self.opt(v, |e| self.expr(e)) }
    fn bexpr(&self, v: &Option<Box<Expr>>) -> PyResult<O<'py>> { self.opt(v, |e| self.expr(e)) }
    fn ostr(&self, v: &Option<String>) -> PyResult<O<'py>> { self.opt(v, |s| Ok(self.s(s))) }

    fn konst(&self, c: &Const) -> PyResult<O<'py>> { konst(self.py, self.c, c) }

    pub(crate) fn op(o: Op) -> &'static str {
        match o {
            Op::Add => "Add", Op::Sub => "Sub", Op::Mult => "Mult", Op::MatMult => "MatMult", Op::Div => "Div",
            Op::Mod => "Mod", Op::Pow => "Pow", Op::LShift => "LShift", Op::RShift => "RShift", Op::BitOr => "BitOr",
            Op::BitXor => "BitXor", Op::BitAnd => "BitAnd", Op::FloorDiv => "FloorDiv",
        }
    }

    fn expr(&self, x: &Expr) -> PyResult<O<'py>> {
        let p = Some((x.s, x.e));
        let n = |t: &str, f: Vec<(&'static str, O<'py>)>| self.node(t, f, p);
        match &x.k {
            E::BoolOp(and, v) => n("BoolOp", vec![("op", self.single(if *and { "And" } else { "Or" })), ("values", self.exprs(v)?)]),
            E::NamedExpr(t, v) => n("NamedExpr", vec![("target", self.expr(t)?), ("value", self.expr(v)?)]),
            E::BinOp(l, o, r) => n("BinOp", vec![("left", self.expr(l)?), ("op", self.single(Self::op(*o))), ("right", self.expr(r)?)]),
            E::UnaryOp(o, v) => {
                let o = match o { UOp::Invert => "Invert", UOp::Not => "Not", UOp::UAdd => "UAdd", UOp::USub => "USub" };
                n("UnaryOp", vec![("op", self.single(o)), ("operand", self.expr(v)?)])
            }
            E::Lambda(a, b) => n("Lambda", vec![("args", self.args(a)?), ("body", self.expr(b)?)]),
            E::IfExp(t, b, o) => n("IfExp", vec![("test", self.expr(t)?), ("body", self.expr(b)?), ("orelse", self.expr(o)?)]),
            E::Dict(k, v) => n("Dict", vec![("keys", self.list(k, |e| self.oexpr(e))?), ("values", self.exprs(v)?)]),
            E::Set(v) => n("Set", vec![("elts", self.exprs(v)?)]),
            E::ListComp(e, g) => n("ListComp", vec![("elt", self.expr(e)?), ("generators", self.comps(g)?)]),
            E::SetComp(e, g) => n("SetComp", vec![("elt", self.expr(e)?), ("generators", self.comps(g)?)]),
            E::GeneratorExp(e, g) => n("GeneratorExp", vec![("elt", self.expr(e)?), ("generators", self.comps(g)?)]),
            E::DictComp(k, v, g) => n("DictComp", vec![("key", self.expr(k)?), ("value", self.expr(v)?), ("generators", self.comps(g)?)]),
            E::Await(v) => n("Await", vec![("value", self.expr(v)?)]),
            E::Yield(v) => n("Yield", vec![("value", self.bexpr(v)?)]),
            E::YieldFrom(v) => n("YieldFrom", vec![("value", self.expr(v)?)]),
            E::Compare(l, ops, c) => {
                let ops = self.list(ops, |o| Ok(self.single(match o {
                    Cmp::Eq => "Eq", Cmp::NotEq => "NotEq", Cmp::Lt => "Lt", Cmp::LtE => "LtE", Cmp::Gt => "Gt",
                    Cmp::GtE => "GtE", Cmp::Is => "Is", Cmp::IsNot => "IsNot", Cmp::In => "In", Cmp::NotIn => "NotIn",
                })))?;
                n("Compare", vec![("left", self.expr(l)?), ("ops", ops), ("comparators", self.exprs(c)?)])
            }
            E::Call(f, a, k) => n("Call", vec![("func", self.expr(f)?), ("args", self.exprs(a)?), ("keywords", self.list(k, |k| self.kw(k))?)]),
            E::FormattedValue(v, c, sp) => n("FormattedValue", vec![("value", self.expr(v)?), ("conversion", self.int(*c as i64)?), ("format_spec", self.bexpr(sp)?)]),
            E::JoinedStr(v) => n("JoinedStr", vec![("values", self.exprs(v)?)]),
            E::Constant(c) => n("Constant", vec![("value", self.konst(c)?), ("kind", if matches!(c, Const::UStr(_)) { self.s("u") } else { self.none() })]),
            E::Attribute(v, a, c) => n("Attribute", vec![("value", self.expr(v)?), ("attr", self.s(a)), ("ctx", self.ctx(*c))]),
            E::Subscript(v, i, c) => n("Subscript", vec![("value", self.expr(v)?), ("slice", self.expr(i)?), ("ctx", self.ctx(*c))]),
            E::Starred(v, c) => n("Starred", vec![("value", self.expr(v)?), ("ctx", self.ctx(*c))]),
            E::Name(i, c) => n("Name", vec![("id", self.s(i)), ("ctx", self.ctx(*c))]),
            E::List(v, c) => n("List", vec![("elts", self.exprs(v)?), ("ctx", self.ctx(*c))]),
            E::Tuple(v, c) => n("Tuple", vec![("elts", self.exprs(v)?), ("ctx", self.ctx(*c))]),
            E::Slice(a, b, c) => n("Slice", vec![("lower", self.bexpr(a)?), ("upper", self.bexpr(b)?), ("step", self.bexpr(c)?)]),
        }
    }

    fn comps(&self, g: &[Comp]) -> PyResult<O<'py>> {
        self.list(g, |c| self.node("comprehension", vec![("target", self.expr(&c.target)?), ("iter", self.expr(&c.iter)?),
                                                          ("ifs", self.exprs(&c.ifs)?), ("is_async", self.int(c.is_async as i64)?)], None))
    }

    fn kw(&self, k: &Keyword) -> PyResult<O<'py>> {
        self.node("keyword", vec![("arg", self.ostr(&k.arg)?), ("value", self.expr(&k.value)?)], Some((k.s, k.e)))
    }

    fn arg(&self, a: &Arg) -> PyResult<O<'py>> {
        self.node("arg", vec![("arg", self.s(&a.name)), ("annotation", self.oexpr(&a.annotation)?), ("type_comment", self.none())], Some((a.s, a.e)))
    }

    fn args(&self, a: &Args) -> PyResult<O<'py>> {
        self.node("arguments", vec![
            ("posonlyargs", self.list(&a.posonly, |x| self.arg(x))?), ("args", self.list(&a.args, |x| self.arg(x))?),
            ("vararg", self.opt(&a.vararg, |x| self.arg(x))?), ("kwonlyargs", self.list(&a.kwonly, |x| self.arg(x))?),
            ("kw_defaults", self.list(&a.kw_defaults, |x| self.oexpr(x))?), ("kwarg", self.opt(&a.kwarg, |x| self.arg(x))?),
            ("defaults", self.exprs(&a.defaults)?)], None)
    }

    fn tparams(&self, v: &[TypeParam]) -> PyResult<O<'py>> {
        self.list(v, |t| {
            let (ty, mut f) = match &t.k {
                TPK::TypeVar(b) => ("TypeVar", vec![("name", self.s(&t.name)), ("bound", self.bexpr(b)?)]),
                TPK::ParamSpec => ("ParamSpec", vec![("name", self.s(&t.name))]),
                TPK::TypeVarTuple => ("TypeVarTuple", vec![("name", self.s(&t.name))]),
            };
            if self.has_default { f.push(("default_value", self.oexpr(&t.default)?)); }
            self.node(ty, f, Some((t.s, t.e)))
        })
    }

    fn pat(&self, p: &Pattern) -> PyResult<O<'py>> {
        let pos = Some((p.s, p.e));
        let n = |t: &str, f: Vec<(&'static str, O<'py>)>| self.node(t, f, pos);
        match &p.k {
            P::Value(e) => n("MatchValue", vec![("value", self.expr(e)?)]),
            P::Singleton(c) => n("MatchSingleton", vec![("value", self.konst(c)?)]),
            P::Sequence(v) => n("MatchSequence", vec![("patterns", self.list(v, |x| self.pat(x))?)]),
            P::Mapping(k, v, r) => n("MatchMapping", vec![("keys", self.exprs(k)?), ("patterns", self.list(v, |x| self.pat(x))?), ("rest", self.ostr(r)?)]),
            P::Class(c, ps, kn, kp) => n("MatchClass", vec![("cls", self.expr(c)?), ("patterns", self.list(ps, |x| self.pat(x))?),
                                                            ("kwd_attrs", self.list(kn, |s| Ok(self.s(s)))?), ("kwd_patterns", self.list(kp, |x| self.pat(x))?)]),
            P::Star(nm) => n("MatchStar", vec![("name", self.ostr(nm)?)]),
            P::As(pp, nm) => n("MatchAs", vec![("pattern", self.opt(pp, |x| self.pat(x))?), ("name", self.ostr(nm)?)]),
            P::Or(v) => n("MatchOr", vec![("patterns", self.list(v, |x| self.pat(x))?)]),
        }
    }

    fn body(&self, v: &[Stmt]) -> PyResult<O<'py>> { self.list(v, |s| self.stmt(s)) }

    fn stmt(&self, x: &Stmt) -> PyResult<O<'py>> {
        let p = Some((x.s, x.e));
        let n = |t: &str, f: Vec<(&'static str, O<'py>)>| self.node(t, f, p);
        match &x.k {
            S::FunctionDef(f) => n(if f.is_async { "AsyncFunctionDef" } else { "FunctionDef" }, vec![
                ("name", self.s(&f.name)), ("args", self.args(&f.args)?), ("body", self.body(&f.body)?),
                ("decorator_list", self.exprs(&f.decorators)?), ("returns", self.oexpr(&f.returns)?),
                ("type_comment", self.none()), ("type_params", self.tparams(&f.type_params)?)]),
            S::ClassDef(c) => n("ClassDef", vec![
                ("name", self.s(&c.name)), ("bases", self.exprs(&c.bases)?), ("keywords", self.list(&c.keywords, |k| self.kw(k))?),
                ("body", self.body(&c.body)?), ("decorator_list", self.exprs(&c.decorators)?),
                ("type_params", self.tparams(&c.type_params)?)]),
            S::Return(v) => n("Return", vec![("value", self.oexpr(v)?)]),
            S::Delete(v) => n("Delete", vec![("targets", self.exprs(v)?)]),
            S::Assign(t, v) => n("Assign", vec![("targets", self.exprs(t)?), ("value", self.expr(v)?), ("type_comment", self.none())]),
            S::TypeAlias(nm, tp, v) => n("TypeAlias", vec![("name", self.expr(nm)?), ("type_params", self.tparams(tp)?), ("value", self.expr(v)?)]),
            S::AugAssign(t, o, v) => n("AugAssign", vec![("target", self.expr(t)?), ("op", self.single(Self::op(*o))), ("value", self.expr(v)?)]),
            S::AnnAssign(t, a, v, simple) => n("AnnAssign", vec![("target", self.expr(t)?), ("annotation", self.expr(a)?),
                                                                 ("value", self.oexpr(v)?), ("simple", self.int(*simple as i64)?)]),
            S::For { is_async, target, iter, body, orelse } => n(if *is_async { "AsyncFor" } else { "For" }, vec![
                ("target", self.expr(target)?), ("iter", self.expr(iter)?), ("body", self.body(body)?),
                ("orelse", self.body(orelse)?), ("type_comment", self.none())]),
            S::While(t, b, o) => n("While", vec![("test", self.expr(t)?), ("body", self.body(b)?), ("orelse", self.body(o)?)]),
            S::If(t, b, o) => n("If", vec![("test", self.expr(t)?), ("body", self.body(b)?), ("orelse", self.body(o)?)]),
            S::With { is_async, items, body } => n(if *is_async { "AsyncWith" } else { "With" }, vec![
                ("items", self.list(items, |w| self.node("withitem", vec![("context_expr", self.expr(&w.ctx)?),
                                                                          ("optional_vars", self.oexpr(&w.vars)?)], None))?),
                ("body", self.body(body)?), ("type_comment", self.none())]),
            S::Match(s, cases) => n("Match", vec![("subject", self.expr(s)?), ("cases", self.list(cases, |c| self.node("match_case", vec![
                ("pattern", self.pat(&c.pattern)?), ("guard", self.oexpr(&c.guard)?), ("body", self.body(&c.body)?)], None))?)]),
            S::Raise(e, c) => n("Raise", vec![("exc", self.oexpr(e)?), ("cause", self.oexpr(c)?)]),
            S::Try { body, handlers, orelse, finalbody, star } => n(if *star { "TryStar" } else { "Try" }, vec![
                ("body", self.body(body)?),
                ("handlers", self.list(handlers, |h| self.node("ExceptHandler", vec![("type", self.oexpr(&h.typ)?),
                    ("name", self.ostr(&h.name)?), ("body", self.body(&h.body)?)], Some((h.s, h.e))))?),
                ("orelse", self.body(orelse)?), ("finalbody", self.body(finalbody)?)]),
            S::Assert(t, m) => n("Assert", vec![("test", self.expr(t)?), ("msg", self.oexpr(m)?)]),
            S::Import(v) => n("Import", vec![("names", self.aliases(v)?)]),
            S::ImportFrom(m, v, l) => n("ImportFrom", vec![("module", self.ostr(m)?), ("names", self.aliases(v)?), ("level", self.int(*l as i64)?)]),
            S::Global(v) => n("Global", vec![("names", self.list(v, |s| Ok(self.s(s)))?)]),
            S::Nonlocal(v) => n("Nonlocal", vec![("names", self.list(v, |s| Ok(self.s(s)))?)]),
            S::Expr(e) => n("Expr", vec![("value", self.expr(e)?)]),
            S::Pass => n("Pass", vec![]),
            S::Break => n("Break", vec![]),
            S::Continue => n("Continue", vec![]),
        }
    }

    fn aliases(&self, v: &[Alias]) -> PyResult<O<'py>> {
        self.list(v, |a| self.node("alias", vec![("name", self.s(&a.name)), ("asname", self.ostr(&a.asname)?)], Some((a.s, a.e))))
    }
}

/// `ast.parse(src)` built from the Rust parser; None when it does not parse (the caller asks ast.parse for the error)
#[pyfunction]
pub fn py_parse<'py>(py: Python<'py>, src: &str) -> PyResult<Option<Bound<'py, PyAny>>> {
    // the GIL is kept: the parse is short, and given back while the scan's other threads run, taking it again costs up
    // to a switch interval (5 ms) per file (measured: slower than ast.parse inside a package scan)
    crate::pyparse::NOT_EXACT.with(|f| f.set(false));
    let parsed = parse_module(src);
    if crate::pyparse::NOT_EXACT.with(|f| f.get()) { return Ok(None); }
    let body = match parsed { Ok(b) => b, Err(_) => return Ok(None) };
    let c = cache(py)?;
    let has_default = c.types.get("TypeVar").map(|t| t.bind(py).getattr("_fields").map(|f| f.contains("default_value").unwrap_or(false)).unwrap_or(false)).unwrap_or(false);
    let m = Mk { py, c, src: Src::new(src), has_default, ints: RefCell::new(Vec::new()) };
    let tree = m.node("Module", vec![("body", m.body(&body)?), ("type_ignores", PyList::empty(py).into_any())], None)?;
    Ok(Some(tree))
}

/// a constant's value as `ast.parse` gives it
pub(crate) fn konst<'py>(py: Python<'py>, k: &Cache, c: &Const) -> PyResult<O<'py>> {
    Ok(match c {
        Const::None => py.None().into_bound(py),
        Const::True => true.into_pyobject(py)?.to_owned().into_any(),
        Const::False => false.into_pyobject(py)?.to_owned().into_any(),
        Const::Ellipsis => py.Ellipsis().into_bound(py),
        Const::Int(v) => v.into_pyobject(py)?.into_any(),
        Const::BigInt(t) => k.int.bind(py).call1((t, 0))?,
        Const::Float(v) => v.into_pyobject(py)?.into_any(),
        Const::Complex(v) => k.complex.bind(py).call1((0.0, *v))?,
        Const::Str(s) | Const::UStr(s) => PyString::new(py, s).into_any(),
        Const::Bytes(b) => PyBytes::new(py, b).into_any(),
    })
}

/// whether this Python's TypeVar has default_value (3.13+)
pub(crate) fn has_default(py: Python<'_>, c: &Cache) -> bool {
    c.types.get("TypeVar").map(|t| t.bind(py).getattr("_fields").map(|f| f.contains("default_value").unwrap_or(false)).unwrap_or(false)).unwrap_or(false)
}
