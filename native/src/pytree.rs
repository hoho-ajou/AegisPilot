//! A parsed Python file kept as the Rust tree (pyast.rs), and the standard library's `ast` nodes made from it only
//! when Python asks for them. The compiled walk (pyrun.rs) reads the Rust tree itself; python.py, its handlers and the
//! capability summary get `ast` nodes: `py_tree(src)` gives the module node, and a node's fields (its children: nodes
//! again, made the same way) are made the first time one of them is read. Each Rust node gives one Python object (kept
//! in the tree's cache), so identity holds as in a tree `ast.parse` made: `id(node)` keys memo tables.
//!
//! The objects are instances of subclasses of the `ast` classes (same names, `__module__` "ast", so isinstance,
//! NodeVisitor and ast.dump see the usual classes). A subclass has one slot, `_aegis_n` (a NodeRef: the tree, which
//! node), and for each field a descriptor that makes the node's fields when the field is not there yet (it takes
//! precedence over the `None` class attributes `ast` gives optional fields). Positions are set when the object is made.
//! The tree and its objects refer to each other (cache, slot): both are seen by the cycle collector.
use crate::pyast::*;
use crate::pyobj::{cache as ast_cache, has_default, konst, Cache, Fnv, Mk, TYPES};
use crate::pyparse::parse_module;
use pyo3::exceptions::PyAttributeError;
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::GILOnceCell;
use pyo3::types::{PyDict, PyList, PyString, PyTuple, PyType};
use pyo3::{PyTraverseError, PyVisit};
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasherDefault;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

type O<'py> = Bound<'py, PyAny>;
type FMap<K, V> = HashMap<K, V, BuildHasherDefault<Fnv>>;

/// a node of a tree: which struct of pyast.rs it is and a reference to it
#[derive(Clone, Copy)]
pub enum NP<'t> {
    Mod,
    S(&'t Stmt),
    E(&'t Expr),
    Kw(&'t Keyword),
    Arg(&'t Arg),
    Args(&'t Args),
    Comp(&'t Comp),
    H(&'t Handler),
    Al(&'t Alias),
    W(&'t WithItem),
    Case(&'t Case),
    Pat(&'t Pattern),
    TP(&'t TypeParam),
}

impl<'t> NP<'t> {
    fn tag(&self) -> u8 {
        match self {
            NP::Mod => 0, NP::S(_) => 1, NP::E(_) => 2, NP::Kw(_) => 3, NP::Arg(_) => 4, NP::Args(_) => 5,
            NP::Comp(_) => 6, NP::H(_) => 7, NP::Al(_) => 8, NP::W(_) => 9, NP::Case(_) => 10, NP::Pat(_) => 11,
            NP::TP(_) => 12,
        }
    }

    fn addr(&self) -> usize {
        match *self {
            NP::Mod => 0,
            NP::S(x) => x as *const _ as usize,
            NP::E(x) => x as *const _ as usize,
            NP::Kw(x) => x as *const _ as usize,
            NP::Arg(x) => x as *const _ as usize,
            NP::Args(x) => x as *const _ as usize,
            NP::Comp(x) => x as *const _ as usize,
            NP::H(x) => x as *const _ as usize,
            NP::Al(x) => x as *const _ as usize,
            NP::W(x) => x as *const _ as usize,
            NP::Case(x) => x as *const _ as usize,
            NP::Pat(x) => x as *const _ as usize,
            NP::TP(x) => x as *const _ as usize,
        }
    }

    /// SAFETY: (addr, tag) of a node of a tree that is alive for 't
    unsafe fn from_raw(addr: usize, tag: u8) -> Option<NP<'t>> {
        Some(match tag {
            0 => NP::Mod,
            1 => NP::S(&*(addr as *const Stmt)),
            2 => NP::E(&*(addr as *const Expr)),
            3 => NP::Kw(&*(addr as *const Keyword)),
            4 => NP::Arg(&*(addr as *const Arg)),
            5 => NP::Args(&*(addr as *const Args)),
            6 => NP::Comp(&*(addr as *const Comp)),
            7 => NP::H(&*(addr as *const Handler)),
            8 => NP::Al(&*(addr as *const Alias)),
            9 => NP::W(&*(addr as *const WithItem)),
            10 => NP::Case(&*(addr as *const Case)),
            11 => NP::Pat(&*(addr as *const Pattern)),
            12 => NP::TP(&*(addr as *const TypeParam)),
            _ => return None,
        })
    }

    /// the byte offsets (start, end) of a node that has a position
    pub fn span(&self) -> Option<(u32, u32)> {
        match *self {
            NP::S(x) => Some((x.s, x.e)),
            NP::E(x) => Some((x.s, x.e)),
            NP::Kw(x) => Some((x.s, x.e)),
            NP::Arg(x) => Some((x.s, x.e)),
            NP::H(x) => Some((x.s, x.e)),
            NP::Al(x) => Some((x.s, x.e)),
            NP::Pat(x) => Some((x.s, x.e)),
            NP::TP(x) => Some((x.s, x.e)),
            _ => None,
        }
    }

    fn type_name(&self) -> &'static str {
        match *self {
            NP::Mod => "Module",
            NP::S(x) => stmt_type(x),
            NP::E(x) => expr_type(x),
            NP::Kw(_) => "keyword",
            NP::Arg(_) => "arg",
            NP::Args(_) => "arguments",
            NP::Comp(_) => "comprehension",
            NP::H(_) => "ExceptHandler",
            NP::Al(_) => "alias",
            NP::W(_) => "withitem",
            NP::Case(_) => "match_case",
            NP::Pat(p) => match p.k {
                P::Value(_) => "MatchValue", P::Singleton(_) => "MatchSingleton", P::Sequence(_) => "MatchSequence",
                P::Mapping(..) => "MatchMapping", P::Class(..) => "MatchClass", P::Star(_) => "MatchStar",
                P::As(..) => "MatchAs", P::Or(_) => "MatchOr",
            },
            NP::TP(t) => match t.k { TPK::TypeVar(_) => "TypeVar", TPK::ParamSpec => "ParamSpec", TPK::TypeVarTuple => "TypeVarTuple" },
        }
    }
}

pub fn stmt_type(x: &Stmt) -> &'static str {
    match &x.k {
        S::FunctionDef(f) => if f.is_async { "AsyncFunctionDef" } else { "FunctionDef" },
        S::ClassDef(_) => "ClassDef", S::Return(_) => "Return", S::Delete(_) => "Delete", S::Assign(..) => "Assign",
        S::TypeAlias(..) => "TypeAlias", S::AugAssign(..) => "AugAssign", S::AnnAssign(..) => "AnnAssign",
        S::For { is_async, .. } => if *is_async { "AsyncFor" } else { "For" },
        S::While(..) => "While", S::If(..) => "If",
        S::With { is_async, .. } => if *is_async { "AsyncWith" } else { "With" },
        S::Match(..) => "Match", S::Raise(..) => "Raise",
        S::Try { star, .. } => if *star { "TryStar" } else { "Try" },
        S::Assert(..) => "Assert", S::Import(_) => "Import", S::ImportFrom(..) => "ImportFrom", S::Global(_) => "Global",
        S::Nonlocal(_) => "Nonlocal", S::Expr(_) => "Expr", S::Pass => "Pass", S::Break => "Break", S::Continue => "Continue",
    }
}

pub fn expr_type(x: &Expr) -> &'static str {
    match &x.k {
        E::BoolOp(..) => "BoolOp", E::NamedExpr(..) => "NamedExpr", E::BinOp(..) => "BinOp", E::UnaryOp(..) => "UnaryOp",
        E::Lambda(..) => "Lambda", E::IfExp(..) => "IfExp", E::Dict(..) => "Dict", E::Set(_) => "Set",
        E::ListComp(..) => "ListComp", E::SetComp(..) => "SetComp", E::DictComp(..) => "DictComp",
        E::GeneratorExp(..) => "GeneratorExp", E::Await(_) => "Await", E::Yield(_) => "Yield", E::YieldFrom(_) => "YieldFrom",
        E::Compare(..) => "Compare", E::Call(..) => "Call", E::FormattedValue(..) => "FormattedValue",
        E::JoinedStr(_) => "JoinedStr", E::Constant(_) => "Constant", E::Attribute(..) => "Attribute",
        E::Subscript(..) => "Subscript", E::Starred(..) => "Starred", E::Name(..) => "Name", E::List(..) => "List",
        E::Tuple(..) => "Tuple", E::Slice(..) => "Slice",
    }
}

/// the lazy subclasses of the ast classes
struct Lazy {
    types: crate::pyobj::Map<Py<PyType>>,
    ptrs: HashSet<usize>,
    slot: Py<PyString>,
    has_default: bool,
}

static LAZY: GILOnceCell<Lazy> = GILOnceCell::new();

fn lazy(py: Python<'_>) -> PyResult<&Lazy> {
    LAZY.get_or_try_init(py, || {
        let c = ast_cache(py)?;
        let ty = py.import("builtins")?.getattr("type")?;
        let slot = PyString::intern(py, "_aegis_n");
        let mut types = crate::pyobj::Map::default();
        let mut ptrs = HashSet::new();
        for t in TYPES {
            let base = match c.types.get(*t) { Some(b) => b.bind(py), None => continue };
            let ns = PyDict::new(py);
            ns.set_item("__slots__", PyTuple::new(py, [&slot])?)?;
            ns.set_item("__module__", "ast")?;
            ns.set_item("__qualname__", *t)?;
            ns.set_item("__doc__", base.getattr("__doc__")?)?;
            for f in base.getattr("_fields")?.try_iter()? {
                let f = f?.downcast_into::<PyString>()?;
                // read on the class it is what the ast class gives (None for an optional field: ast.dump leaves such
                // a field out when it is None)
                let dflt = base.getattr(&f).ok().map(|d| d.unbind());
                ns.set_item(&f, Py::new(py, LazyField { name: f.clone().unbind(), dflt })?)?;
            }
            let sub = ty.call1((*t, PyTuple::new(py, [base])?, ns))?.downcast_into::<PyType>()?;
            ptrs.insert(sub.as_ptr() as usize);
            types.insert(*t, sub.unbind());
        }
        Ok(Lazy { types, ptrs, slot: slot.unbind(), has_default: has_default(py, c) })
    })
}

/// What the slot of a node object holds: its tree and which node it is
#[pyclass(frozen, module = "aegis_native")]
pub struct NodeRef {
    tree: Py<PyTree>,
    addr: usize,
    tag: u8,
    filled: AtomicBool,
}

#[pymethods]
impl NodeRef {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.tree)
    }
}

/// a field of a lazy node class: reading it makes the node's fields (once), then it is the instance's attribute
#[pyclass(frozen, module = "aegis_native")]
pub struct LazyField {
    name: Py<PyString>,
    dflt: Option<Py<PyAny>>,
}

#[pymethods]
impl LazyField {
    fn __get__(slf: &Bound<'_, Self>, obj: Option<&Bound<'_, PyAny>>, _tp: Option<&Bound<'_, PyAny>>) -> PyResult<PyObject> {
        let py = slf.py();
        let name = slf.get().name.bind(py);
        let obj = match obj {
            Some(o) if !o.is_none() => o,
            _ => return match &slf.get().dflt {
                Some(d) => Ok(d.clone_ref(py)),
                None => Err(PyAttributeError::new_err(name.clone().unbind())),
            },
        };
        if !fill_obj(obj)? {
            return Err(PyAttributeError::new_err(name.clone().unbind()));
        }
        unsafe {
            let p = ffi::PyObject_GenericGetAttr(obj.as_ptr(), name.as_ptr());
            if p.is_null() {
                return Err(PyErr::fetch(py));
            }
            Ok(PyObject::from_owned_ptr(py, p))
        }
    }
}

/// the fields of a node object made now; false when they were made before
fn fill_obj(obj: &Bound<'_, PyAny>) -> PyResult<bool> {
    let py = obj.py();
    let l = lazy(py)?;
    let r = obj.getattr(l.slot.bind(py))?;
    let r = r.downcast::<NodeRef>()?.get();
    if r.filled.load(Ordering::Acquire) {
        return Ok(false);
    }
    let tree = r.tree.bind(py);
    // SAFETY: the NodeRef holds the tree
    let np = unsafe { NP::from_raw(r.addr, r.tag) }.ok_or_else(|| PyAttributeError::new_err("node"))?;
    let fields = tree.get().fields(tree, np)?;
    let d = unsafe {
        let p = ffi::PyObject_GenericGetDict(obj.as_ptr(), std::ptr::null_mut());
        if p.is_null() {
            return Err(PyErr::fetch(py));
        }
        Bound::from_owned_ptr(py, p).downcast_into::<PyDict>()?
    };
    let keys = &ast_cache(py)?.keys;
    for (k, v) in fields {
        let k = keys[k].bind(py);
        if !d.contains(k)? {
            d.set_item(k, v)?;
        }
    }
    r.filled.store(true, Ordering::Release);
    Ok(true)
}

/// A parsed file: the Rust tree, and the Python objects made from it so far
#[pyclass(frozen, module = "aegis_native")]
pub struct PyTree {
    pub body: Vec<Stmt>,
    pub src: Src,
    cache: Mutex<FMap<(usize, u8), Py<PyAny>>>,
    strs: Mutex<FMap<usize, Py<PyString>>>,
    consts: Mutex<FMap<usize, Py<PyAny>>>,
}

#[pymethods]
impl PyTree {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Ok(c) = self.cache.try_lock() {
            for o in c.values() {
                visit.call(o)?;
            }
        }
        Ok(())
    }

    fn __clear__(&self) {
        if let Ok(mut c) = self.cache.try_lock() {
            c.clear();
        }
    }
}

impl PyTree {
    /// the Python object of a node (made the first time, without its fields)
    pub fn obj<'py>(&self, slf: &Bound<'py, PyTree>, np: NP<'_>) -> PyResult<O<'py>> {
        let py = slf.py();
        let key = (np.addr(), np.tag());
        if let Some(o) = self.cache.lock().map_err(lock_err)?.get(&key) {
            return Ok(o.bind(py).clone());
        }
        let l = lazy(py)?;
        let c = ast_cache(py)?;
        let t = np.type_name();
        let ty = l.types.get(t).ok_or_else(|| pyo3::exceptions::PyTypeError::new_err(t))?.bind(py);
        let o = unsafe {
            let p = ffi::PyType_GenericAlloc(ty.as_type_ptr(), 0);
            if p.is_null() {
                return Err(PyErr::fetch(py));
            }
            Bound::from_owned_ptr(py, p)
        };
        let set = |k: &Bound<'py, PyString>, v: &O<'py>| -> PyResult<()> {
            if unsafe { ffi::PyObject_GenericSetAttr(o.as_ptr(), k.as_ptr(), v.as_ptr()) } < 0 {
                return Err(PyErr::fetch(py));
            }
            Ok(())
        };
        let r = Py::new(py, NodeRef { tree: slf.clone().unbind(), addr: key.0, tag: key.1, filled: AtomicBool::new(false) })?;
        set(l.slot.bind(py), r.bind(py).as_any())?;
        if let Some((s, e)) = np.span() {
            let (ln, co) = self.src.line_col(s);
            let (el, ec) = self.src.line_col(e);
            for (k, v) in [("lineno", ln), ("col_offset", co), ("end_lineno", el), ("end_col_offset", ec)] {
                set(c.keys[k].bind(py), &v.into_pyobject(py)?.into_any())?;
            }
        }
        let mut cache = self.cache.lock().map_err(lock_err)?;
        if let Some(other) = cache.get(&key) {
            return Ok(other.bind(py).clone());
        }
        cache.insert(key, o.clone().unbind());
        Ok(o)
    }

    /// an identifier of the tree as a Python str (one object per place in the tree)
    pub fn name<'py>(&self, py: Python<'py>, s: &String) -> PyResult<Bound<'py, PyString>> {
        let key = s.as_ptr() as usize;
        if let Some(o) = self.strs.lock().map_err(lock_err)?.get(&key) {
            return Ok(o.bind(py).clone());
        }
        let o = PyString::new(py, s);
        self.strs.lock().map_err(lock_err)?.insert(key, o.clone().unbind());
        Ok(o)
    }

    /// the value of a constant of the tree (one object per place for those made each time otherwise)
    pub fn konst<'py>(&self, py: Python<'py>, c: &Const) -> PyResult<O<'py>> {
        if !matches!(c, Const::Str(_) | Const::UStr(_) | Const::Bytes(_) | Const::BigInt(_) | Const::Float(_) | Const::Complex(_)) {
            return konst(py, ast_cache(py)?, c);
        }
        let key = c as *const Const as usize;
        if let Some(o) = self.consts.lock().map_err(lock_err)?.get(&key) {
            return Ok(o.bind(py).clone());
        }
        let o = konst(py, ast_cache(py)?, c)?;
        self.consts.lock().map_err(lock_err)?.insert(key, o.clone().unbind());
        Ok(o)
    }

    /// (line, column, end line, end column) of a byte span, as ast gives them
    pub fn pos(&self, (s, e): (u32, u32)) -> (u32, u32, u32, u32) {
        let (l, c) = self.src.line_col(s);
        let (el, ec) = self.src.line_col(e);
        (l, c, el, ec)
    }

    /// the fields of a node: its values, its children as their objects (without fields yet)
    fn fields<'py>(&self, slf: &Bound<'py, PyTree>, np: NP<'_>) -> PyResult<Vec<(&'static str, O<'py>)>> {
        let py = slf.py();
        let c = ast_cache(py)?;
        let f = Fill { py, t: self, slf, c, has_default: lazy(py)?.has_default };
        f.fields(np)
    }
}

fn lock_err<T>(_: T) -> PyErr {
    pyo3::exceptions::PyRuntimeError::new_err("tree lock")
}

struct Fill<'a, 'py> {
    py: Python<'py>,
    t: &'a PyTree,
    slf: &'a Bound<'py, PyTree>,
    c: &'a Cache,
    has_default: bool,
}

impl<'a, 'py> Fill<'a, 'py> {
    fn o(&self, np: NP<'_>) -> PyResult<O<'py>> { self.t.obj(self.slf, np) }
    fn e(&self, x: &Expr) -> PyResult<O<'py>> { self.o(NP::E(x)) }
    fn none(&self) -> O<'py> { self.py.None().into_bound(self.py) }
    fn single(&self, s: &str) -> O<'py> { self.c.singles[s].bind(self.py).clone() }
    fn s(&self, s: &String) -> PyResult<O<'py>> { Ok(self.t.name(self.py, s)?.into_any()) }
    fn int(&self, v: i64) -> PyResult<O<'py>> { Ok(v.into_pyobject(self.py)?.into_any()) }
    fn ctx(&self, c: Ctx) -> O<'py> { self.single(match c { Ctx::Load => "Load", Ctx::Store => "Store", Ctx::Del => "Del" }) }
    fn list<T>(&self, v: &[T], f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        let mut out = Vec::with_capacity(v.len());
        for x in v { out.push(f(x)?); }
        Ok(PyList::new(self.py, out)?.into_any())
    }
    fn opt<T>(&self, v: &Option<T>, f: impl Fn(&T) -> PyResult<O<'py>>) -> PyResult<O<'py>> {
        match v { Some(x) => f(x), None => Ok(self.none()) }
    }
    fn exprs(&self, v: &[Expr]) -> PyResult<O<'py>> { self.list(v, |e| self.e(e)) }
    fn oexpr(&self, v: &Option<Expr>) -> PyResult<O<'py>> { self.opt(v, |e| self.e(e)) }
    fn bexpr(&self, v: &Option<Box<Expr>>) -> PyResult<O<'py>> { self.opt(v, |e| self.e(e)) }
    fn ostr(&self, v: &Option<String>) -> PyResult<O<'py>> { self.opt(v, |s| self.s(s)) }
    fn body(&self, v: &[Stmt]) -> PyResult<O<'py>> { self.list(v, |s| self.o(NP::S(s))) }
    fn comps(&self, g: &[Comp]) -> PyResult<O<'py>> { self.list(g, |x| self.o(NP::Comp(x))) }
    fn kws(&self, k: &[Keyword]) -> PyResult<O<'py>> { self.list(k, |x| self.o(NP::Kw(x))) }
    fn pats(&self, v: &[Pattern]) -> PyResult<O<'py>> { self.list(v, |x| self.o(NP::Pat(x))) }
    fn tps(&self, v: &[TypeParam]) -> PyResult<O<'py>> { self.list(v, |x| self.o(NP::TP(x))) }
    fn arg(&self, a: &Arg) -> PyResult<O<'py>> { self.o(NP::Arg(a)) }

    fn fields(&self, np: NP<'_>) -> PyResult<Vec<(&'static str, O<'py>)>> {
        Ok(match np {
            NP::Mod => vec![("body", self.body(&self.t.body)?), ("type_ignores", PyList::empty(self.py).into_any())],
            NP::S(x) => self.stmt(x)?,
            NP::E(x) => self.expr(x)?,
            NP::Kw(k) => vec![("arg", self.ostr(&k.arg)?), ("value", self.e(&k.value)?)],
            NP::Arg(a) => vec![("arg", self.s(&a.name)?), ("annotation", self.oexpr(&a.annotation)?), ("type_comment", self.none())],
            NP::Args(a) => vec![
                ("posonlyargs", self.list(&a.posonly, |x| self.arg(x))?), ("args", self.list(&a.args, |x| self.arg(x))?),
                ("vararg", self.opt(&a.vararg, |x| self.arg(x))?), ("kwonlyargs", self.list(&a.kwonly, |x| self.arg(x))?),
                ("kw_defaults", self.list(&a.kw_defaults, |x| self.oexpr(x))?), ("kwarg", self.opt(&a.kwarg, |x| self.arg(x))?),
                ("defaults", self.exprs(&a.defaults)?)],
            NP::Comp(g) => vec![("target", self.e(&g.target)?), ("iter", self.e(&g.iter)?), ("ifs", self.exprs(&g.ifs)?),
                                ("is_async", self.int(g.is_async as i64)?)],
            NP::H(h) => vec![("type", self.oexpr(&h.typ)?), ("name", self.ostr(&h.name)?), ("body", self.body(&h.body)?)],
            NP::Al(a) => vec![("name", self.s(&a.name)?), ("asname", self.ostr(&a.asname)?)],
            NP::W(w) => vec![("context_expr", self.e(&w.ctx)?), ("optional_vars", self.oexpr(&w.vars)?)],
            NP::Case(c) => vec![("pattern", self.o(NP::Pat(&c.pattern))?), ("guard", self.oexpr(&c.guard)?), ("body", self.body(&c.body)?)],
            NP::Pat(p) => match &p.k {
                P::Value(e) => vec![("value", self.e(e)?)],
                P::Singleton(c) => vec![("value", konst(self.py, self.c, c)?)],
                P::Sequence(v) => vec![("patterns", self.pats(v)?)],
                P::Mapping(k, v, r) => vec![("keys", self.exprs(k)?), ("patterns", self.pats(v)?), ("rest", self.ostr(r)?)],
                P::Class(c, ps, kn, kp) => vec![("cls", self.e(c)?), ("patterns", self.pats(ps)?),
                                                ("kwd_attrs", self.list(kn, |s| self.s(s))?), ("kwd_patterns", self.pats(kp)?)],
                P::Star(n) => vec![("name", self.ostr(n)?)],
                P::As(pp, n) => vec![("pattern", self.opt(pp, |x| self.o(NP::Pat(x)))?), ("name", self.ostr(n)?)],
                P::Or(v) => vec![("patterns", self.pats(v)?)],
            },
            NP::TP(t) => {
                let mut f = match &t.k {
                    TPK::TypeVar(b) => vec![("name", self.s(&t.name)?), ("bound", self.bexpr(b)?)],
                    _ => vec![("name", self.s(&t.name)?)],
                };
                if self.has_default {
                    f.push(("default_value", self.oexpr(&t.default)?));
                }
                f
            }
        })
    }

    fn expr(&self, x: &Expr) -> PyResult<Vec<(&'static str, O<'py>)>> {
        Ok(match &x.k {
            E::BoolOp(and, v) => vec![("op", self.single(if *and { "And" } else { "Or" })), ("values", self.exprs(v)?)],
            E::NamedExpr(t, v) => vec![("target", self.e(t)?), ("value", self.e(v)?)],
            E::BinOp(l, o, r) => vec![("left", self.e(l)?), ("op", self.single(Mk::op(*o))), ("right", self.e(r)?)],
            E::UnaryOp(o, v) => {
                let o = match o { UOp::Invert => "Invert", UOp::Not => "Not", UOp::UAdd => "UAdd", UOp::USub => "USub" };
                vec![("op", self.single(o)), ("operand", self.e(v)?)]
            }
            E::Lambda(a, b) => vec![("args", self.o(NP::Args(a))?), ("body", self.e(b)?)],
            E::IfExp(t, b, o) => vec![("test", self.e(t)?), ("body", self.e(b)?), ("orelse", self.e(o)?)],
            E::Dict(k, v) => vec![("keys", self.list(k, |e| self.oexpr(e))?), ("values", self.exprs(v)?)],
            E::Set(v) => vec![("elts", self.exprs(v)?)],
            E::ListComp(e, g) | E::SetComp(e, g) | E::GeneratorExp(e, g) => vec![("elt", self.e(e)?), ("generators", self.comps(g)?)],
            E::DictComp(k, v, g) => vec![("key", self.e(k)?), ("value", self.e(v)?), ("generators", self.comps(g)?)],
            E::Await(v) | E::YieldFrom(v) => vec![("value", self.e(v)?)],
            E::Yield(v) => vec![("value", self.bexpr(v)?)],
            E::Compare(l, ops, c) => {
                let ops = self.list(ops, |o| Ok(self.single(cmp_name(*o))))?;
                vec![("left", self.e(l)?), ("ops", ops), ("comparators", self.exprs(c)?)]
            }
            E::Call(f, a, k) => vec![("func", self.e(f)?), ("args", self.exprs(a)?), ("keywords", self.kws(k)?)],
            E::FormattedValue(v, c, sp) => vec![("value", self.e(v)?), ("conversion", self.int(*c as i64)?), ("format_spec", self.bexpr(sp)?)],
            E::JoinedStr(v) => vec![("values", self.exprs(v)?)],
            E::Constant(c) => vec![("value", self.t.konst(self.py, c)?),
                                   ("kind", if matches!(c, Const::UStr(_)) { PyString::new(self.py, "u").into_any() } else { self.none() })],
            E::Attribute(v, a, c) => vec![("value", self.e(v)?), ("attr", self.s(a)?), ("ctx", self.ctx(*c))],
            E::Subscript(v, i, c) => vec![("value", self.e(v)?), ("slice", self.e(i)?), ("ctx", self.ctx(*c))],
            E::Starred(v, c) => vec![("value", self.e(v)?), ("ctx", self.ctx(*c))],
            E::Name(i, c) => vec![("id", self.s(i)?), ("ctx", self.ctx(*c))],
            E::List(v, c) | E::Tuple(v, c) => vec![("elts", self.exprs(v)?), ("ctx", self.ctx(*c))],
            E::Slice(a, b, c) => vec![("lower", self.bexpr(a)?), ("upper", self.bexpr(b)?), ("step", self.bexpr(c)?)],
        })
    }

    fn stmt(&self, x: &Stmt) -> PyResult<Vec<(&'static str, O<'py>)>> {
        Ok(match &x.k {
            S::FunctionDef(f) => vec![
                ("name", self.s(&f.name)?), ("args", self.o(NP::Args(&f.args))?), ("body", self.body(&f.body)?),
                ("decorator_list", self.exprs(&f.decorators)?), ("returns", self.oexpr(&f.returns)?),
                ("type_comment", self.none()), ("type_params", self.tps(&f.type_params)?)],
            S::ClassDef(c) => vec![
                ("name", self.s(&c.name)?), ("bases", self.exprs(&c.bases)?), ("keywords", self.kws(&c.keywords)?),
                ("body", self.body(&c.body)?), ("decorator_list", self.exprs(&c.decorators)?),
                ("type_params", self.tps(&c.type_params)?)],
            S::Return(v) => vec![("value", self.oexpr(v)?)],
            S::Delete(v) => vec![("targets", self.exprs(v)?)],
            S::Assign(t, v) => vec![("targets", self.exprs(t)?), ("value", self.e(v)?), ("type_comment", self.none())],
            S::TypeAlias(n, tp, v) => vec![("name", self.e(n)?), ("type_params", self.tps(tp)?), ("value", self.e(v)?)],
            S::AugAssign(t, o, v) => vec![("target", self.e(t)?), ("op", self.single(Mk::op(*o))), ("value", self.e(v)?)],
            S::AnnAssign(t, a, v, simple) => vec![("target", self.e(t)?), ("annotation", self.e(a)?), ("value", self.oexpr(v)?),
                                                   ("simple", self.int(*simple as i64)?)],
            S::For { target, iter, body, orelse, .. } => vec![("target", self.e(target)?), ("iter", self.e(iter)?),
                ("body", self.body(body)?), ("orelse", self.body(orelse)?), ("type_comment", self.none())],
            S::While(t, b, o) | S::If(t, b, o) => vec![("test", self.e(t)?), ("body", self.body(b)?), ("orelse", self.body(o)?)],
            S::With { items, body, .. } => vec![("items", self.list(items, |w| self.o(NP::W(w)))?), ("body", self.body(body)?),
                                                ("type_comment", self.none())],
            S::Match(s, cases) => vec![("subject", self.e(s)?), ("cases", self.list(cases, |c| self.o(NP::Case(c)))?)],
            S::Raise(e, c) => vec![("exc", self.oexpr(e)?), ("cause", self.oexpr(c)?)],
            S::Try { body, handlers, orelse, finalbody, .. } => vec![("body", self.body(body)?),
                ("handlers", self.list(handlers, |h| self.o(NP::H(h)))?), ("orelse", self.body(orelse)?),
                ("finalbody", self.body(finalbody)?)],
            S::Assert(t, m) => vec![("test", self.e(t)?), ("msg", self.oexpr(m)?)],
            S::Import(v) => vec![("names", self.list(v, |a| self.o(NP::Al(a)))?)],
            S::ImportFrom(m, v, l) => vec![("module", self.ostr(m)?), ("names", self.list(v, |a| self.o(NP::Al(a)))?),
                                           ("level", self.int(*l as i64)?)],
            S::Global(v) | S::Nonlocal(v) => vec![("names", self.list(v, |s| self.s(s))?)],
            S::Expr(e) => vec![("value", self.e(e)?)],
            S::Pass | S::Break | S::Continue => vec![],
        })
    }
}

pub fn cmp_name(o: Cmp) -> &'static str {
    match o {
        Cmp::Eq => "Eq", Cmp::NotEq => "NotEq", Cmp::Lt => "Lt", Cmp::LtE => "LtE", Cmp::Gt => "Gt", Cmp::GtE => "GtE",
        Cmp::Is => "Is", Cmp::IsNot => "IsNot", Cmp::In => "In", Cmp::NotIn => "NotIn",
    }
}

/// the tree and node of an object made here; None for any other object (a node ast.parse or Python code made)
pub fn resolve<'py>(o: &Bound<'py, PyAny>) -> PyResult<Option<(Bound<'py, PyTree>, usize, u8)>> {
    let py = o.py();
    let l = lazy(py)?;
    let t = unsafe { ffi::Py_TYPE(o.as_ptr()) } as usize;
    if !l.ptrs.contains(&t) {
        return Ok(None);
    }
    let r = o.getattr(l.slot.bind(py))?;
    let r = r.downcast::<NodeRef>()?.get();
    Ok(Some((r.tree.bind(py).clone(), r.addr, r.tag)))
}

/// SAFETY: (addr, tag) from resolve, the tree kept alive while the result is used
pub unsafe fn np_of<'t>(addr: usize, tag: u8) -> Option<NP<'t>> {
    NP::from_raw(addr, tag)
}

/// The module node of `src` made lazily from the Rust parser's tree; None when it does not parse (the caller asks
/// ast.parse for the error), as py_parse
#[pyfunction]
pub fn py_tree<'py>(py: Python<'py>, src: &str) -> PyResult<Option<Bound<'py, PyAny>>> {
    crate::pyparse::NOT_EXACT.with(|f| f.set(false));
    let parsed = parse_module(src);
    if crate::pyparse::NOT_EXACT.with(|f| f.get()) {
        return Ok(None);
    }
    let body = match parsed { Ok(b) => b, Err(_) => return Ok(None) };
    let t = Bound::new(py, PyTree { body, src: Src::new(src), cache: Mutex::new(FMap::default()),
                                     strs: Mutex::new(FMap::default()), consts: Mutex::new(FMap::default()) })?;
    let m = t.get().obj(&t, NP::Mod)?;
    Ok(Some(m))
}
