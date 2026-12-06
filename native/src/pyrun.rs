//! behavior/python.py Interp, the Python front end's walk, in Rust. It works on the same Python objects as python.py
//! (Val, Scope, Func, ClassInfo) and reads a file's tree from the Rust parser (pytree: the nodes python.py sees are
//! made from it only when a Python method is handed one, once per node); a tree that did not come from there (ast.parse's,
//! eval'd code's, nodes made in Python) goes to python.py's own methods. It follows python.py's methods line by line, and calls
//! python.py itself for what is not walked here (decoders, files, network, processes, eval'd code, most built-in
//! handlers; reading and parsing a file). Child modules: pyvals (values, subscripts, operators, f-strings, assignment),
//! pymeth (methods of values and objects), pyimp (imports, a module's run, unreached functions), pyhand (built-ins).
//! Python's own operations go through the Python C API, so values,
//! results and the exceptions that make python.py skip a statement or an expression are the same.
//!
//! Python frames: python.py skips what a RecursionError cuts off. The walk here pushes no Python frames; it counts the
//! frames python.py would have (VD, shared with jsan) and, before that count comes near the recursion limit, hands the
//! method it is about to run to python.py's own method (Interp.<name>) at the same depth (padded with the frames that
//! do not exist), so everything near the limit runs exactly as python.py would run it.
use crate::jsan::{BAIL_AT, REG, VD};
use crate::pyslots::{detect_slots, is_type, slot};
use pyo3::exceptions::{
    PyAssertionError, PyAttributeError, PyIndexError, PyKeyError, PyLookupError, PyMemoryError, PyOverflowError,
    PyRecursionError, PySystemError, PyTypeError, PyUnicodeError, PyValueError, PyZeroDivisionError,
};
use pyo3::ffi;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyFrozenSet, PyList, PySet, PySlice, PyString, PyTuple};
use crate::pyast::{Arg, Args, Cmp, Comp, Const, Expr, FuncDef, Handler, Keyword, Op, Pattern, Stmt, TypeParam, UOp, E, P, S, TPK};
use crate::pytree::{PyTree, NP};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

type B<'py> = Bound<'py, PyAny>;
type R<T> = PyResult<T>;

/// a tree the walk reads (kept alive by the walk's A)
pub(crate) type Tp<'py> = &'py Py<PyTree>;

/// a node of a tree
pub(crate) struct N<'py, X> {
    pub(crate) t: Tp<'py>,
    pub(crate) n: &'py X,
}

impl<X> Clone for N<'_, X> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<X> Copy for N<'_, X> {}

impl<'py, X> N<'py, X> {
    /// another node of the same tree
    fn at<Y>(&self, y: &'py Y) -> N<'py, Y> {
        N { t: self.t, n: y }
    }
}

pub(crate) type Ex<'py> = N<'py, Expr>;
pub(crate) type St<'py> = N<'py, Stmt>;

/// the node handed to python.py's methods and handlers (made as a Python object only when one is called)
#[derive(Clone)]
pub(crate) enum PN<'py> {
    Py(B<'py>),
    E(Ex<'py>),
    S(St<'py>),
}

thread_local! {
    static HAND_AT: Cell<i64> = const { Cell::new(0) };
    // sys.getrecursionlimit() when the walk was entered from Python
    static LIMIT: Cell<i64> = const { Cell::new(1000) };
    /// for each region open from Python: the frame it was entered from and that frame's depth (a nested entry counts
    /// only the frames back to it)
    static FRM: std::cell::RefCell<Vec<(usize, i64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// the methods of Interp the walk stands for (RsInterp's descriptors)
#[derive(Clone, Copy)]
enum Mth {
    Ev, Block, Stmt, Branch, Invoke, Apply, Generic, Assign, Name, Attr, IterItems,
    LocalModule, LoadModule, Imp, RunModule, Leftovers, RunHanded, ArgvOther,
}

const MTH_NAMES: &[(&str, Mth)] = &[
    ("ev", Mth::Ev), ("block", Mth::Block), ("stmt", Mth::Stmt), ("branch", Mth::Branch), ("invoke", Mth::Invoke),
    ("apply", Mth::Apply), ("generic", Mth::Generic), ("assign", Mth::Assign), ("name", Mth::Name),
    ("attr", Mth::Attr), ("iter_items", Mth::IterItems), ("local_module", Mth::LocalModule),
    ("load_module", Mth::LoadModule), ("imp", Mth::Imp), ("run_module", Mth::RunModule), ("leftovers", Mth::Leftovers),
    ("run_handed", Mth::RunHanded), ("argv_names_other_command", Mth::ArgvOther),
];

#[pyclass(frozen)]
pub struct PyEngine {
    interp: Py<PyAny>,          // python.Interp: its methods, for what is not walked here
    val_type: Py<PyAny>,
    noval: Py<PyAny>,
    scope_type: Py<PyAny>,
    func_type: Py<PyAny>,
    classinfo_type: Py<PyAny>,
    ret_exc: Py<PyAny>,
    brk_exc: Py<PyAny>,
    cont_exc: Py<PyAny>,
    limit_exc: Py<PyAny>,
    pad: Py<PyAny>,
    ast_assign: Py<PyAny>,
    ast_name: Py<PyAny>,
    ast_store: Py<PyAny>,
    ast_constant: Py<PyAny>,
    slice_type: Py<PyAny>,
    // python.py helpers and tables
    merge: Py<PyAny>,
    canon_py: Py<PyAny>,
    canon_cache: Py<PyAny>,
    stdlib_ref: Py<PyAny>,
    handlers: Py<PyAny>,
    h_http: Py<PyAny>,
    ctypes_rx: Py<PyAny>,
    builtins: Py<PyAny>,
    dangerous: Py<PyAny>,
    http_modules: Py<PyAny>,
    http_verbs: Py<PyAny>,
    libc: Py<PyAny>,
    fs_empty: Py<PyAny>,
    fs_secret: Py<PyAny>,
    fs_secret_env: Py<PyAny>,
    set_net: Py<PyAny>,
    fs_sock: Py<PyAny>,
    s_opaque: Py<PyAny>,
    fmt_ok: Py<PyAny>,
    path_tags: Py<PyAny>,
    dict_type: Py<PyAny>,
    home_env: Py<PyAny>,
    sysinfo_env: Py<PyAny>,
    is_secret_env: Py<PyAny>,
    stdlib: Py<PyAny>,
    const_origin: Py<PyAny>,
    path_class: Py<PyAny>,
    codecs_decode: Py<PyAny>,
    never_local: Py<PyAny>,
    h_builtin: Py<PyAny>,
    analyze_source: Py<PyAny>,
    tables: pymeth::MethTables,
    // byte offsets of the __slots__ of Val (c, tags, ref, meta) and Scope (vars, parent, globs, self_val, cls)
    vslots: Option<[isize; 4]>,
    sslots: Option<[isize; 5]>,
    fslots: Option<[isize; 5]>,
}

fn attr<'py>(m: &B<'py>, n: &str) -> R<Py<PyAny>> {
    Ok(m.getattr(n)?.unbind())
}

macro_rules! g {
    ($a:expr, $f:ident) => {
        $a.e.$f.bind($a.py)
    };
}

#[pymethods]
impl PyEngine {
    #[new]
    fn new(pym: &Bound<'_, PyAny>, values: &Bound<'_, PyAny>, ast: &Bound<'_, PyAny>) -> R<Self> {
        let py = pym.py();
        let builtins = py.import("builtins")?;
        let re = py.import("re")?;
        let fs = |names: &[&str]| -> R<Py<PyAny>> {
            let v: Vec<B> = names.iter().map(|n| pym.getattr(*n)).collect::<R<_>>()?;
            Ok(PyFrozenSet::new(py, v.iter())?.into_any().unbind())
        };
        let interp = pym.getattr("Interp")?;
        Ok(PyEngine {
            interp: interp.clone().unbind(),
            val_type: attr(values, "Val")?,
            noval: attr(values, "NOVAL")?,
            scope_type: attr(pym, "Scope")?,
            func_type: attr(pym, "Func")?,
            classinfo_type: attr(pym, "ClassInfo")?,
            ret_exc: attr(pym, "_Return")?,
            brk_exc: attr(pym, "_Break")?,
            cont_exc: attr(pym, "_Continue")?,
            limit_exc: attr(pym, "LimitExceeded")?,
            pad: attr(pym, "_pad")?,
            ast_assign: attr(ast, "Assign")?,
            ast_name: attr(ast, "Name")?,
            ast_store: attr(ast, "Store")?,
            ast_constant: attr(ast, "Constant")?,
            slice_type: attr(builtins.as_any(), "slice")?,
            merge: attr(pym, "merge")?,
            canon_py: attr(pym, "canon")?,
            canon_cache: attr(pym, "_CANON")?,
            stdlib_ref: attr(pym, "_stdlib_ref")?,
            handlers: attr(pym, "HANDLERS")?,
            h_http: attr(&interp, "h_http")?,
            ctypes_rx: re.call_method1("compile", (r"ctypes\.(cdll|pydll|windll|oledll)\.\w+",))?.unbind(),
            builtins: attr(pym, "BUILTINS")?,
            dangerous: attr(pym, "DANGEROUS")?,
            http_modules: attr(pym, "HTTP_MODULES")?,
            http_verbs: attr(pym, "HTTP_VERBS")?,
            libc: attr(pym, "LIBC")?,
            fs_empty: PyFrozenSet::empty(py)?.into_any().unbind(),
            fs_secret: fs(&["SECRET"])?,
            fs_secret_env: fs(&["SECRET_ENV"])?,
            set_net: fs(&["NET", "NET_FILE"])?,
            fs_sock: fs(&["SOCK"])?,
            s_opaque: attr(pym, "OPAQUE")?,
            fmt_ok: attr(pym, "_fmt_ok")?,
            path_tags: attr(pym, "path_tags")?,
            dict_type: attr(builtins.as_any(), "dict")?,
            home_env: attr(pym, "HOME_ENV")?,
            sysinfo_env: attr(pym, "SYSINFO_ENV")?,
            is_secret_env: attr(pym, "is_secret_env")?,
            stdlib: attr(pym, "_STDLIB")?,
            const_origin: attr(pym, "const_origin")?,
            path_class: attr(values, "path_class")?,
            codecs_decode: py.import("codecs")?.getattr("decode")?.unbind(),
            never_local: attr(pym, "NEVER_LOCAL")?,
            h_builtin: attr(pym, "_h_builtin")?,
            analyze_source: attr(pym, "analyze_source")?,
            tables: pymeth::MethTables::new(pym)?,
            vslots: detect_slots(py, &values.getattr("Val")?, &["c", "tags", "ref", "meta"]).map(|v| [v[0], v[1], v[2], v[3]]),
            sslots: detect_slots(py, &pym.getattr("Scope")?, &["vars", "parent", "globs", "self_val", "cls"])
                .map(|v| [v[0], v[1], v[2], v[3], v[4]]),
            fslots: detect_slots(py, &pym.getattr("Func")?, &["node", "scope", "interp", "cls", "name"])
                .map(|v| [v[0], v[1], v[2], v[3], v[4]]),
        })
    }

    /// whether the slot layouts of Val and Scope were measured (read directly) or are read by name
    #[getter]
    fn slots_measured(&self) -> (bool, bool) {
        (self.vslots.is_some(), self.sslots.is_some())
    }

    /// the descriptor that stands for Interp.<name> on RsInterp
    fn method(slf: Bound<'_, Self>, name: &str) -> R<PyMeth> {
        let m = MTH_NAMES.iter().find(|(n, _)| *n == name).map(|(_, m)| *m)
            .ok_or_else(|| PyValueError::new_err(format!("no compiled method {name}")))?;
        Ok(PyMeth { eng: slf.unbind(), m })
    }
}

/// RsInterp.<name>: binds like a function, pushes no Python frame
#[pyclass(frozen)]
pub struct PyMeth {
    eng: Py<PyEngine>,
    m: Mth,
}

#[pymethods]
impl PyMeth {
    fn __get__(slf: Bound<'_, Self>, obj: Option<B<'_>>, _tp: Option<B<'_>>) -> R<PyObject> {
        let py = slf.py();
        match obj {
            None => Ok(slf.into_any().unbind()),
            Some(o) if o.is_none() => Ok(slf.into_any().unbind()),
            Some(o) => {
                let me = slf.get();
                Ok(Py::new(py, PyBoundMeth { eng: me.eng.clone_ref(py), m: me.m, obj: o.unbind() })?.into_any())
            }
        }
    }
}

#[pyclass(frozen)]
pub struct PyBoundMeth {
    eng: Py<PyEngine>,
    m: Mth,
    obj: Py<PyAny>,
}

/// positional argument i, else keyword `name`, else the default
fn arg<'py>(args: &Bound<'py, PyTuple>, kw: Option<&Bound<'py, PyDict>>, i: usize, name: &str) -> R<Option<B<'py>>> {
    if i < args.len() {
        return Ok(Some(args.get_item(i)?));
    }
    if let Some(k) = kw {
        if let Some(v) = k.get_item(name)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn need<'py>(x: Option<B<'py>>, name: &str) -> R<B<'py>> {
    x.ok_or_else(|| PyTypeError::new_err(format!("missing argument {name}")))
}

#[pymethods]
impl PyBoundMeth {
    #[pyo3(signature = (*args, **kw))]
    fn __call__<'py>(&self, py: Python<'py>, args: Bound<'py, PyTuple>, kw: Option<Bound<'py, PyDict>>) -> R<B<'py>> {
        let e = self.eng.get();
        let obj = self.obj.bind(py).clone();
        let kw = kw.as_ref();
        let (a, _g) = A::enter(e, obj)?;
        let p = |i: usize, n: &str| -> R<B<'py>> { need(arg(&args, kw, i, n)?, n) };
        let o = |i: usize, n: &str| -> R<Option<B<'py>>> { arg(&args, kw, i, n) };
        match self.m {
            Mth::Ev => ev_obj(&a, &p(0, "node")?, &p(1, "sc")?, &p(2, "ph")?),
            Mth::Block => {
                let definite = match o(3, "definite")? { Some(d) => d.is_truthy()?, None => true };
                block(&a, &Bd::Py(p(0, "stmts")?), &p(1, "sc")?, &p(2, "ph")?, definite).map(|_| a.none())
            }
            Mth::Stmt => stmt_obj(&a, &p(0, "st")?, &p(1, "sc")?, &p(2, "ph")?).map(|_| a.none()),
            Mth::Branch => {
                let bodies: Vec<Bd> = p(0, "bodies")?.try_iter()?.map(|b| b.map(Bd::Py)).collect::<R<_>>()?;
                branch(&a, &bodies, &p(1, "sc")?, &p(2, "ph")?).map(|_| a.none())
            }
            Mth::Invoke => {
                let sv = o(4, "self_val")?.filter(|x| !x.is_none());
                let force = match o(5, "force")? { Some(f) => f.is_truthy()?, None => false };
                invoke(&a, &p(0, "fn")?, &p(1, "args")?, &p(2, "kw")?, &p(3, "ph")?, sv.as_ref(), force)
            }
            Mth::Apply => apply(&a, &p(0, "fv")?, &p(1, "args")?, &p(2, "kw")?, &p(3, "sc")?, &p(4, "ph")?, &PN::Py(p(5, "node")?)),
            Mth::Generic => generic(&a, &p(0, "fv")?, &p(1, "args")?, &p(2, "kw")?, &p(3, "ph")?),
            Mth::Assign => assign_obj(&a, &p(0, "t")?, &p(1, "v")?, &p(2, "sc")?, &p(3, "ph")?).map(|_| a.none()),
            Mth::Name => name(&a, &p(0, "n")?, &p(1, "sc")?),
            Mth::Attr => attr_(&a, &p(0, "base")?, &p(1, "a")?, &PN::Py(p(2, "node")?), &p(3, "sc")?),
            Mth::IterItems => Ok(iter_items(&a, &p(0, "v")?)?.map(|l| l.into_any()).unwrap_or_else(|| a.none())),
            Mth::LocalModule => Ok(pyimp::local_module(&a, &p(0, "name")?)?.unwrap_or_else(|| a.none())),
            Mth::LoadModule => pyimp::load_module(&a, &p(0, "name")?, &p(1, "ph")?),
            Mth::Imp => pyimp::imp_obj(&a, &p(0, "st")?, &p(1, "sc")?, &p(2, "ph")?).map(|_| a.none()),
            Mth::RunModule => {
                let env = o(1, "env")?.unwrap_or_else(|| a.none());
                let defer = match o(2, "defer")? { Some(d) => d.is_truthy()?, None => false };
                pyimp::run_module(&a, &p(0, "tree")?, &env, defer).map(|_| a.none())
            }
            Mth::Leftovers => pyimp::leftovers(&a).map(|_| a.none()),
            Mth::RunHanded => pyimp::run_handed(&a, &p(0, "fv")?, &p(1, "ph")?).map(|_| a.none()),
            Mth::ArgvOther => Ok(pyo3::types::PyBool::new(py, pyimp::argv_obj(&a, &p(0, "t")?, &p(1, "sc")?)?).to_owned().into_any()),
        }
    }
}

/// The interpreter being walked (an Interp of python.py) and what is read from it on every step.
struct A<'a, 'py> {
    py: Python<'py>,
    e: &'a PyEngine,
    it: B<'py>,
    d: Bound<'py, PyDict>,
    ctx: B<'py>,
    sh: B<'py>,
    max_steps: i64,
    max_iter: i64,
    max_depth: i64,
    max_string: i64,
    // Interp.steps / .iters, kept here during the walk and written back before Python code that can read them
    steps: Cell<i64>,
    iters: Cell<i64>,
    /// the trees whose nodes the walk holds, alive until it returns (by the tree's address)
    keep: RefCell<HashMap<usize, Box<Py<PyTree>>>>,
}

impl Drop for A<'_, '_> {
    fn drop(&mut self) {
        let _ = self.sync_out();
    }
}

/// One entry from Python: the frames that exist at this point, and the frames python.py would have that do not.
struct Region {
    saved: i64,
}

impl Drop for Region {
    fn drop(&mut self) {
        FRM.with(|f| f.borrow_mut().pop());
        REG.with(|r| r.borrow_mut().pop());
        VD.with(|v| v.set(self.saved));
    }
}

struct Fr;

impl Drop for Fr {
    fn drop(&mut self) {
        VD.with(|v| v.set(v.get() - 1));
    }
}

/// the depth of the frame calling in from Python (the frames on the stack, it included) and that frame: counted back
/// to the frame the innermost open region was entered from, else to the bottom
fn real_depth(py: Python<'_>) -> R<(i64, usize)> {
    // SAFETY: a borrowed reference to the current frame (or NULL), taken with the GIL held
    let first = unsafe { ffi::PyEval_GetFrame() } as *mut ffi::PyObject;
    let mut f = match unsafe { Bound::from_borrowed_ptr_or_opt(py, first) } {
        Some(f) => f,
        None => return Ok((0, 0)),
    };
    let top = FRM.with(|x| x.borrow().last().copied());
    let mut n = 0;
    let back = intern!(py, "f_back");
    loop {
        if let Some((p, d)) = top {
            if f.as_ptr() as usize == p {
                return Ok((d + n, first as usize));
            }
        }
        n += 1;
        let b = f.getattr(back)?;
        if b.is_none() {
            return Ok((n, first as usize));
        }
        f = b;
    }
}

/// an instance of a __slots__ class made without its __init__: the slots at `offs` set to `vals` (new references)
fn alloc_slots<'py, const N: usize>(py: Python<'py>, tp: &Py<PyAny>, offs: &[isize; N], vals: [&B<'py>; N]) -> R<B<'py>> {
    let o = unsafe {
        let p = ffi::PyType_GenericAlloc(tp.as_ptr() as *mut ffi::PyTypeObject, 0);
        if p.is_null() {
            return Err(PyErr::fetch(py));
        }
        Bound::from_owned_ptr(py, p)
    };
    unsafe {
        let base = o.as_ptr() as *mut u8;
        for (off, x) in offs.iter().zip(vals) {
            *(base.offset(*off) as *mut *mut ffi::PyObject) = x.clone().into_ptr();
        }
    }
    Ok(o)
}

fn dint(d: &Bound<'_, PyDict>, k: &Bound<'_, PyString>) -> R<i64> {
    match d.get_item(k)? {
        Some(v) => v.extract(),
        None => Err(PyAttributeError::new_err(k.to_string())),
    }
}

fn lim(l: &B<'_>, k: &str) -> R<i64> {
    l.get_item(k)?.extract()
}

impl<'a, 'py> A<'a, 'py> {
    /// a call of an RsInterp method from Python: the method's own frame (which does not exist) is pushed by the
    /// walk's function itself, so VD is the caller's depth here
    fn enter(e: &'a PyEngine, it: B<'py>) -> R<(Self, Region)> {
        let py = it.py();
        let (r, frame) = real_depth(py)?;
        let saved = VD.with(|v| v.get());
        let top = REG.with(|g| g.borrow().last().copied());
        let vd = match top {
            None => {
                let l: i64 = py.import("sys")?.call_method0("getrecursionlimit")?.extract()?;
                BAIL_AT.with(|b| b.set(l.min(3000) - 60));
                LIMIT.with(|x| x.set(l));
                r
            }
            Some(t) => r + (saved - t).max(0),
        };
        HAND_AT.with(|h| h.set(BAIL_AT.with(|b| b.get()) - 90));
        REG.with(|g| g.borrow_mut().push(r));
        FRM.with(|f| f.borrow_mut().push((frame, r)));
        VD.with(|v| v.set(vd));
        let guard = Region { saved };
        let d = it.getattr(intern!(py, "__dict__"))?.downcast_into::<PyDict>()?;
        let ctx = d.get_item(intern!(py, "ctx"))?.ok_or_else(|| PyAttributeError::new_err("ctx"))?;
        let sh = d.get_item(intern!(py, "sh"))?.ok_or_else(|| PyAttributeError::new_err("sh"))?;
        let l = d.get_item(intern!(py, "lim"))?.ok_or_else(|| PyAttributeError::new_err("lim"))?;
        let a = A {
            py,
            e,
            max_steps: lim(&l, "max_steps")?,
            max_iter: lim(&l, "max_iter")?,
            max_depth: lim(&l, "max_depth")?,
            max_string: lim(&l, "max_string")?,
            steps: Cell::new(dint(&d, intern!(py, "steps"))?),
            iters: Cell::new(dint(&d, intern!(py, "iters"))?),
            it,
            d,
            ctx,
            sh,
            keep: RefCell::new(HashMap::new()),
        };
        Ok((a, guard))
    }

    /// the next frame would come near the recursion limit: the method is python.py's from here
    #[inline]
    fn deep(&self) -> bool {
        VD.with(|v| v.get()) + 1 > HAND_AT.with(|h| h.get())
    }

    #[inline]
    fn fr(&self) -> Fr {
        VD.with(|c| c.set(c.get() + 1));
        Fr
    }

    fn limit(&self, why: &str) -> PyErr {
        match self.e.limit_exc.bind(self.py).call1((why,)) {
            Ok(v) => PyErr::from_value(v),
            Err(e) => e,
        }
    }

    fn exc(&self, cls: &Py<PyAny>, args: Option<B<'py>>) -> PyErr {
        let r = match args {
            Some(x) => cls.bind(self.py).call1((x,)),
            None => cls.bind(self.py).call0(),
        };
        match r {
            Ok(v) => PyErr::from_value(v),
            Err(e) => e,
        }
    }

    /// Interp.tick()
    fn tick(&self) -> R<()> {
        let s = self.steps.get() + 1;
        self.steps.set(s);
        if s > self.max_steps {
            return Err(self.limit("step limit"));
        }
        if s % 2000 == 0 {
            self.ctx.call_method0(intern!(self.py, "check_time"))?;
        }
        Ok(())
    }

    fn sync_out(&self) -> R<()> {
        self.d.set_item(intern!(self.py, "steps"), self.steps.get())?;
        self.d.set_item(intern!(self.py, "iters"), self.iters.get())
    }

    fn sync_in(&self) -> R<()> {
        self.steps.set(dint(&self.d, intern!(self.py, "steps"))?);
        self.iters.set(dint(&self.d, intern!(self.py, "iters"))?);
        Ok(())
    }

    /// Python code that can read or change steps / iters (or walk this interpreter again)
    fn callout(&self, f: impl FnOnce() -> R<B<'py>>) -> R<B<'py>> {
        self.sync_out()?;
        let r = f();
        self.sync_in()?;
        r
    }

    /// python.py's Interp.<name> on this interpreter, called where the walk is
    fn pym(&self, name: &Bound<'py, PyString>, args: Vec<B<'py>>) -> R<B<'py>> {
        let mut all = vec![self.it.clone()];
        all.extend(args);
        self.callout(|| g!(self, interp).getattr(name)?.call1(PyTuple::new(self.py, all)?))
    }

    /// python.py's Interp.<name> run at the depth it has there: given the frames that do not exist first
    fn hand(&self, name: &Bound<'py, PyString>, args: Vec<B<'py>>) -> R<B<'py>> {
        let f = g!(self, interp).getattr(name)?;
        let mut all = vec![self.it.clone()];
        all.extend(args);
        self.callout(|| {
            let hidden = REG.with(|r| r.borrow().last().map(|top| VD.with(|v| v.get()) - top).unwrap_or(0));
            if hidden <= 0 {
                return f.call1(PyTuple::new(self.py, all)?);
            }
            let vd = VD.with(|v| v.get());
            REG.with(|g| g.borrow_mut().push(vd));
            let mut padded = vec![(hidden - 1).into_pyobject(self.py)?.into_any(), f.clone()];
            padded.extend(all);
            let r = g!(self, pad).call1(PyTuple::new(self.py, padded)?);
            REG.with(|g| g.borrow_mut().pop());
            r
        })
    }

    /// python.py's method: at its own depth near the limit (hand), else called where the walk is (pym)
    fn hand_or_pym(&self, name: &Bound<'py, PyString>, args: Vec<B<'py>>) -> R<B<'py>> {
        if self.deep() {
            self.hand(name, args)
        } else {
            self.pym(name, args)
        }
    }

    fn none(&self) -> B<'py> {
        self.py.None().into_bound(self.py)
    }

    fn pstr(&self, s: &str) -> B<'py> {
        PyString::new(self.py, s).into_any()
    }


    // ------------------------------------------------------------------------------------------------ values
    /// Val(c, tags, ref, meta) with tags a frozenset
    fn val(&self, c: &B<'py>, tags: &B<'py>, r: &B<'py>, meta: &B<'py>) -> R<B<'py>> {
        let py = self.py;
        let t = if tags.is_exact_instance_of::<PyFrozenSet>() {
            tags.clone()
        } else {
            PyFrozenSet::new(py, tags.try_iter()?.collect::<R<Vec<_>>>()?.iter())?.into_any()
        };
        if let Some(s) = self.e.vslots {
            return alloc_slots(py, &self.e.val_type, &s, [c, &t, r, meta]);
        }
        g!(self, val_type).call1((c, t, r, meta))
    }

    /// Func(node, scope, interp, cls): the name is the def's (None: a lambda)
    fn func(&self, node: &B<'py>, name: Option<B<'py>>, sc: &B<'py>, cls: &B<'py>) -> R<B<'py>> {
        let py = self.py;
        if let Some(s) = self.e.fslots {
            let name = match name { Some(n) => n, None => self.pstr("<lambda>") };
            return alloc_slots(py, &self.e.func_type, &s, [node, sc, &self.it, cls, &name]);
        }
        g!(self, func_type).call1((node, sc, &self.it, cls))
    }

    // ------------------------------------------------------------------------------------------------ trees
    /// a tree held until the walk returns
    fn hold(&self, t: Bound<'py, PyTree>) -> Tp<'py> {
        let key = t.as_ptr() as usize;
        let mut k = self.keep.borrow_mut();
        let b = k.entry(key).or_insert_with(|| Box::new(t.unbind()));
        // SAFETY: the box is neither dropped nor moved while self lives, and self lives shorter than 'py
        unsafe { &*(b.as_ref() as *const Py<PyTree>) }
    }

    /// the tree and node of a node object made from a tree (None: any other object)
    fn res(&self, o: &B<'py>) -> R<Option<(Tp<'py>, NP<'py>)>> {
        Ok(match crate::pytree::resolve(o)? {
            None => None,
            Some((t, addr, tag)) => {
                let t = self.hold(t);
                // SAFETY: the tree is held
                unsafe { crate::pytree::np_of(addr, tag) }.map(|np| (t, np))
            }
        })
    }

    /// a node's Python object
    fn ob(&self, t: Tp<'py>, np: NP<'py>) -> R<B<'py>> {
        t.get().obj(t.bind(self.py), np)
    }
    fn obe(&self, x: Ex<'py>) -> R<B<'py>> {
        self.ob(x.t, NP::E(x.n))
    }
    fn obs(&self, x: St<'py>) -> R<B<'py>> {
        self.ob(x.t, NP::S(x.n))
    }
    fn pn(&self, p: &PN<'py>) -> R<B<'py>> {
        match p {
            PN::Py(o) => Ok(o.clone()),
            PN::E(x) => self.obe(*x),
            PN::S(x) => self.obs(*x),
        }
    }
    /// an identifier of a tree as a str
    fn nm(&self, t: Tp<'py>, s: &String) -> R<B<'py>> {
        Ok(t.get().name(self.py, s)?.into_any())
    }

    /// Val(c)
    fn v1(&self, c: &B<'py>) -> R<B<'py>> {
        self.val(c, g!(self, fs_empty), &self.none(), &self.none())
    }
    /// Val(c, tags)
    fn vt(&self, c: &B<'py>, tags: &B<'py>) -> R<B<'py>> {
        self.val(c, tags, &self.none(), &self.none())
    }
    /// Val()
    fn unknown(&self) -> R<B<'py>> {
        self.v1(g!(self, noval))
    }
    /// Val(None)
    fn vnone(&self) -> R<B<'py>> {
        self.v1(&self.none())
    }
    /// V(NOVAL, tags)
    fn nov(&self, tags: &B<'py>) -> R<B<'py>> {
        self.vt(g!(self, noval), tags)
    }
    /// V(c, tags, ref, **meta): meta None when empty
    fn vm(&self, c: &B<'py>, tags: &B<'py>, r: &B<'py>, meta: &[(&Bound<'py, PyString>, B<'py>)]) -> R<B<'py>> {
        if meta.is_empty() {
            return self.val(c, tags, r, &self.none());
        }
        let d = PyDict::new(self.py);
        for (k, v) in meta {
            d.set_item(*k, v)?;
        }
        self.val(c, tags, r, &d.into_any())
    }
    /// V(ref=r, **meta)
    fn vref(&self, r: &B<'py>, meta: &[(&Bound<'py, PyString>, B<'py>)]) -> R<B<'py>> {
        self.vm(g!(self, noval), g!(self, fs_empty), r, meta)
    }

    #[inline]
    fn vget(&self, v: &B<'py>, i: usize, name: &Bound<'py, PyString>) -> R<B<'py>> {
        if let Some(s) = self.e.vslots {
            if is_type(v, &self.e.val_type) {
                if let Some(x) = slot(self.py, v, s[i]) {
                    return Ok(x);
                }
            }
        }
        v.getattr(name)
    }
    fn c(&self, v: &B<'py>) -> R<B<'py>> {
        self.vget(v, 0, intern!(self.py, "c"))
    }
    fn tags(&self, v: &B<'py>) -> R<B<'py>> {
        self.vget(v, 1, intern!(self.py, "tags"))
    }
    fn rf(&self, v: &B<'py>) -> R<B<'py>> {
        self.vget(v, 2, intern!(self.py, "ref"))
    }
    fn vmeta(&self, v: &B<'py>) -> R<B<'py>> {
        self.vget(v, 3, intern!(self.py, "meta"))
    }
    fn known(&self, v: &B<'py>) -> R<bool> {
        Ok(!self.c(v)?.is(g!(self, noval)))
    }
    fn is_noval(&self, c: &B<'py>) -> bool {
        c.is(g!(self, noval))
    }
    fn is_val(&self, v: &B<'py>) -> R<bool> {
        if is_type(v, &self.e.val_type) {
            return Ok(true);
        }
        v.is_instance(g!(self, val_type))
    }

    /// M(v, key): v.meta.get(key) when meta is a dict, else None (as a Python object)
    fn m(&self, v: &B<'py>, k: &Bound<'py, PyString>) -> R<B<'py>> {
        let meta = self.vmeta(v)?;
        if let Ok(d) = meta.downcast::<PyDict>() {
            if let Some(x) = d.get_item(k)? {
                return Ok(x);
            }
        }
        Ok(self.none())
    }

    /// a slot of a Scope (vars, parent, globs, self_val, cls)
    fn sget(&self, s: &B<'py>, i: usize, name: &Bound<'py, PyString>) -> R<B<'py>> {
        if let Some(o) = self.e.sslots {
            if is_type(s, &self.e.scope_type) {
                if let Some(x) = slot(self.py, s, o[i]) {
                    return Ok(x);
                }
            }
        }
        s.getattr(name)
    }
    fn svars(&self, s: &B<'py>) -> R<Bound<'py, PyDict>> {
        Ok(self.sget(s, 0, intern!(self.py, "vars"))?.downcast_into::<PyDict>()?)
    }
    fn sparent(&self, s: &B<'py>) -> R<B<'py>> {
        self.sget(s, 1, intern!(self.py, "parent"))
    }
    fn sglobs(&self, s: &B<'py>) -> R<B<'py>> {
        self.sget(s, 2, intern!(self.py, "globs"))
    }
    /// Scope.get(name)
    fn sc_get(&self, s: &B<'py>, n: &B<'py>) -> R<Option<B<'py>>> {
        let mut s = s.clone();
        while !s.is_none() {
            if let Some(v) = self.svars(&s)?.get_item(n)? {
                return Ok(Some(v));
            }
            s = self.sparent(&s)?;
        }
        Ok(None)
    }
    /// Scope.module()
    fn sc_module(&self, s: &B<'py>) -> R<B<'py>> {
        let mut s = s.clone();
        loop {
            let p = self.sparent(&s)?;
            if p.is_none() {
                return Ok(s);
            }
            s = p;
        }
    }
    /// Scope.set(name, v)
    fn sc_set(&self, s: &B<'py>, n: &B<'py>, v: &B<'py>) -> R<()> {
        let target = if self.sglobs(s)?.contains(n)? { self.sc_module(s)? } else { s.clone() };
        self.svars(&target)?.set_item(n, v)
    }
    /// Scope(parent, self_val, cls)
    fn scope(&self, parent: &B<'py>, self_val: &B<'py>, cls: &B<'py>) -> R<B<'py>> {
        if let Some(s) = self.e.sslots {
            let py = self.py;
            let vars = PyDict::new(py).into_any();
            let globs = PySet::empty(py)?.into_any();
            return alloc_slots(py, &self.e.scope_type, &s, [&vars, parent, &globs, self_val, cls]);
        }
        g!(self, scope_type).call1((parent, self_val, cls))
    }

    /// T(*vals): the union of the tags of the Vals among vals
    fn t_of<'b, I: IntoIterator<Item = &'b B<'py>>>(&self, vals: I) -> R<B<'py>>
    where
        'py: 'b,
    {
        let mut out: Option<B<'py>> = None;
        let mut set: Option<Bound<'py, PySet>> = None;
        for v in vals {
            if !self.is_val(v)? {
                continue;
            }
            let t = self.tags(v)?;
            if let Some(s) = &set {
                for x in t.try_iter()? {
                    s.add(x?)?;
                }
            } else if let Some(o) = &out {
                if t.len()? > 0 {
                    let s = PySet::empty(self.py)?;
                    for x in o.try_iter()? {
                        s.add(x?)?;
                    }
                    for x in t.try_iter()? {
                        s.add(x?)?;
                    }
                    set = Some(s);
                }
            } else {
                out = Some(t);
            }
        }
        if let Some(s) = set {
            return Ok(PyFrozenSet::new(self.py, s.iter())?.into_any());
        }
        match out {
            Some(o) if o.is_exact_instance_of::<PyFrozenSet>() => Ok(o),
            Some(o) => Ok(PyFrozenSet::new(self.py, o.try_iter()?.collect::<R<Vec<_>>>()?.iter())?.into_any()),
            None => Ok(g!(self, fs_empty).clone()),
        }
    }

    /// conc(v): the plain value of a known Val (containers recursively), else NOVAL
    fn conc(&self, v: &B<'py>) -> R<B<'py>> {
        self.conc_d(v, 0)
    }
    fn conc_d(&self, v: &B<'py>, depth: i64) -> R<B<'py>> {
        let noval = g!(self, noval);
        if !self.is_val(v)? || depth > 20 {
            return Ok(noval.clone());
        }
        let c = self.c(v)?;
        if c.is(noval) {
            return Ok(c);
        }
        let is_list = c.is_instance_of::<PyList>();
        if is_list || c.is_instance_of::<PyTuple>() {
            let mut out = Vec::new();
            for x in c.try_iter()? {
                let x = x?;
                let y = if self.is_val(&x)? { self.conc_d(&x, depth + 1)? } else { x };
                out.push(y);
            }
            if out.iter().any(|x| x.is(noval)) {
                return Ok(noval.clone());
            }
            return Ok(if is_list { PyList::new(self.py, out)?.into_any() } else { PyTuple::new(self.py, out)?.into_any() });
        }
        if let Ok(d) = c.downcast::<PyDict>() {
            let out = PyDict::new(self.py);
            for (k, x) in d.iter() {
                let y = if self.is_val(&x)? { self.conc_d(&x, depth + 1)? } else { x };
                if y.is(noval) {
                    return Ok(noval.clone());
                }
                out.set_item(k, y)?;
            }
            return Ok(out.into_any());
        }
        Ok(c)
    }

    fn merge(&self, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
        self.merge_v(x, y)
    }

    /// canon(ref)
    fn canon(&self, r: &B<'py>) -> R<B<'py>> {
        if !r.is_truthy()? {
            return Ok(r.clone());
        }
        if let Ok(d) = g!(self, canon_cache).downcast::<PyDict>() {
            if let Some(x) = d.get_item(r)? {
                if !x.is_none() {
                    return Ok(x);
                }
            }
        }
        g!(self, canon_py).call1((r,))
    }

    fn emit(&self, finding: &str, ph: &B<'py>, node: &PN<'py>) -> R<()> {
        self.pym(intern!(self.py, "emit"), vec![self.pstr(finding), ph.clone(), self.pn(node)?]).map(|_| ())
    }

    fn element(&self, v: &B<'py>) -> R<B<'py>> {
        pyvals::element(self, v)
    }

    fn is_ctrl(&self, e: &PyErr) -> bool {
        let py = self.py;
        e.is_instance(py, g!(self, ret_exc)) || e.is_instance(py, g!(self, brk_exc)) || e.is_instance(py, g!(self, cont_exc))
            || e.is_instance(py, g!(self, limit_exc))
    }

    fn in_auto(&self, ph: &B<'py>) -> bool {
        matches!(ph.downcast::<PyString>().ok().and_then(|s| s.to_str().ok()), Some("install" | "interpreter_start" | "import"))
    }
}

fn eqs(x: &B<'_>, s: &str) -> bool {
    x.downcast::<PyString>().ok().and_then(|p| p.to_str().ok()) == Some(s)
}

fn as_str<'b>(x: &'b B<'_>) -> Option<&'b str> {
    x.downcast::<PyString>().ok().and_then(|s| s.to_str().ok())
}

fn len_of(x: &B<'_>) -> R<usize> {
    x.len()
}

fn items_of<'py>(x: &B<'py>) -> R<Vec<B<'py>>> {
    if let Ok(l) = x.downcast::<PyList>() {
        return Ok(l.iter().collect());
    }
    x.try_iter()?.collect()
}

// ==================================================================================================== statements

/// a body of statements the walk runs: a slice of the tree, two slices one after the other (a loop's body and its
/// else), an except clause that binds a name (python.py puts `name = None` before its body), or a list from Python
#[derive(Clone)]
enum Bd<'py> {
    S(Tp<'py>, &'py [Stmt]),
    Cat(Tp<'py>, &'py [Stmt], &'py [Stmt]),
    H(N<'py, Handler>),
    Py(B<'py>),
}

impl<'a, 'py> A<'a, 'py> {
    /// a body as the Python list python.py's method takes
    fn bd_obj(&self, b: &Bd<'py>) -> R<B<'py>> {
        let py = self.py;
        let out = PyList::empty(py);
        match b {
            Bd::S(t, v) => {
                for s in v.iter() {
                    out.append(self.ob(t, NP::S(s))?)?;
                }
            }
            Bd::Cat(t, x, y) => {
                for s in x.iter().chain(y.iter()) {
                    out.append(self.ob(t, NP::S(s))?)?;
                }
            }
            Bd::H(h) => {
                out.append(synth_assign_obj(self, *h)?)?;
                for s in h.n.body.iter() {
                    out.append(self.ob(h.t, NP::S(s))?)?;
                }
            }
            Bd::Py(l) => return Ok(l.clone()),
        }
        Ok(out.into_any())
    }
}

/// `name = None` of an except clause as the ast.Assign python.py makes
fn synth_assign_obj<'py>(a: &A<'_, 'py>, h: N<'py, Handler>) -> R<B<'py>> {
    let py = a.py;
    let hname = a.nm(h.t, h.n.name.as_ref().ok_or_else(|| PyAttributeError::new_err("name"))?)?;
    let target = g!(a, ast_name).call1((&hname, g!(a, ast_store).call0()?))?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("targets", PyList::new(py, [target])?)?;
    kwargs.set_item("value", g!(a, ast_constant).call1((py.None(),))?)?;
    kwargs.set_item("lineno", h.t.get().pos((h.n.s, h.n.e)).0)?;
    kwargs.set_item("col_offset", 0)?;
    g!(a, ast_assign).call((), Some(&kwargs))
}

/// Interp.block
fn block<'py>(a: &A<'_, 'py>, bd: &Bd<'py>, sc: &B<'py>, ph: &B<'py>, definite: bool) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "block"), vec![a.bd_obj(bd)?, sc.clone(), ph.clone(), definite.into_pyobject(a.py)?.to_owned().into_any()]).map(|_| ());
    }
    let _f = a.fr();
    // a statement's result: Ok(true) when the rest of an indefinite body is not run
    let step = |r: R<()>| -> R<bool> {
        match r {
            Ok(()) => Ok(false),
            Err(e) if !definite && (e.is_instance(a.py, g!(a, ret_exc)) || e.is_instance(a.py, g!(a, brk_exc))
                || e.is_instance(a.py, g!(a, cont_exc))) => Ok(true),
            Err(e) => Err(e),
        }
    };
    match bd {
        Bd::S(t, v) => {
            for s in v.iter() {
                if step(stmt(a, N { t, n: s }, sc, ph))? {
                    return Ok(());
                }
            }
        }
        Bd::Cat(t, x, y) => {
            for s in x.iter().chain(y.iter()) {
                if step(stmt(a, N { t, n: s }, sc, ph))? {
                    return Ok(());
                }
            }
        }
        Bd::H(h) => {
            if step(synth_stmt(a, *h, sc, ph))? {
                return Ok(());
            }
            for s in h.n.body.iter() {
                if step(stmt(a, h.at(s), sc, ph))? {
                    return Ok(());
                }
            }
        }
        Bd::Py(l) => {
            for st in items_of(l)? {
                if step(stmt_obj(a, &st, sc, ph))? {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Interp.branch: alternative bodies run on copies of the scope, what they bind merged
fn branch<'py>(a: &A<'_, 'py>, bodies: &[Bd<'py>], sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        let mut l = Vec::new();
        for b in bodies {
            l.push(a.bd_obj(b)?);
        }
        let l = PyList::new(a.py, l)?.into_any();
        return a.hand(intern!(a.py, "branch"), vec![l, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let py = a.py;
    let mut outs: Vec<Bound<'py, PyDict>> = Vec::new();
    let parent = a.sparent(sc)?;
    let self_val = a.sget(sc, 3, intern!(py, "self_val"))?;
    let cls = a.sget(sc, 4, intern!(py, "cls"))?;
    for body in bodies {
        let s2 = a.scope(&parent, &self_val, &cls)?;
        let vars = a.svars(sc)?.copy()?;
        s2.setattr(intern!(py, "vars"), &vars)?;
        s2.setattr(intern!(py, "globs"), a.sglobs(sc)?)?;
        match block(a, body, &s2, ph, true) {
            Ok(()) => {}
            Err(e) if e.is_instance(py, g!(a, ret_exc)) => {
                let v = e.value(py).getattr(intern!(py, "val"))?;
                record_return(a, sc, &v)?;
            }
            Err(e) if e.is_instance(py, g!(a, brk_exc)) || e.is_instance(py, g!(a, cont_exc)) => {}
            Err(e) => return Err(e),
        }
        outs.push(a.svars(&s2)?);
    }
    let keys = if outs.is_empty() {
        PySet::empty(py)?.into_any()
    } else {
        PySet::empty(py)?.call_method1(intern!(py, "union"), PyTuple::new(py, &outs)?)?
    };
    let scv = a.svars(sc)?;
    for k in keys.try_iter()? {
        let k = k?;
        let mut vals: Vec<B> = Vec::new();
        for o in &outs {
            if let Some(x) = o.get_item(&k)? {
                vals.push(x);
            }
        }
        if scv.contains(&k)? && vals.len() < outs.len() {
            vals.push(scv.get_item(&k)?.ok_or_else(|| PyKeyError::new_err(k.clone().unbind()))?);
        }
        let mut v = vals[0].clone();
        for w in &vals[1..] {
            v = a.merge(&v, w)?;
        }
        scv.set_item(&k, v)?;
    }
    Ok(())
}

/// Interp._record_return
fn record_return<'py>(a: &A<'_, 'py>, sc: &B<'py>, v: &B<'py>) -> R<()> {
    if let Some(r) = a.svars(sc)?.get_item(intern!(a.py, "#returns"))? {
        if let Ok(l) = r.downcast::<PyList>() {
            l.append(v)?;
        }
    }
    Ok(())
}

fn err_in(py: Python<'_>, e: &PyErr, stmt_level: bool) -> bool {
    if e.is_instance_of::<PyRecursionError>(py) {
        return true;
    }
    let common = e.is_instance_of::<PyValueError>(py) || e.is_instance_of::<PyTypeError>(py)
        || e.is_instance_of::<PyAttributeError>(py) || e.is_instance_of::<PyKeyError>(py)
        || e.is_instance_of::<PyIndexError>(py) || e.is_instance_of::<PyOverflowError>(py)
        || e.is_instance_of::<PyZeroDivisionError>(py) || e.is_instance_of::<PyUnicodeError>(py);
    if stmt_level {
        common || e.is_instance_of::<PyAssertionError>(py)
    } else {
        common || e.is_instance_of::<PyMemoryError>(py) || e.is_instance_of::<PySystemError>(py)
            || e.is_instance_of::<PyLookupError>(py)
    }
}

/// a statement handed over from Python: one of a tree's is walked here, any other one (a node Python code made, a
/// tree ast.parse made) is python.py's
fn stmt_obj<'py>(a: &A<'_, 'py>, o: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    match a.res(o)? {
        Some((t, NP::S(s))) => stmt(a, N { t, n: s }, sc, ph),
        _ => a.hand_or_pym(intern!(a.py, "stmt"), vec![o.clone(), sc.clone(), ph.clone()]).map(|_| ()),
    }
}

/// the errors Interp.stmt skips a statement for
fn stmt_err<'py>(a: &A<'_, 'py>, r: R<()>) -> R<()> {
    match r {
        Ok(()) => Ok(()),
        Err(e) if a.is_ctrl(&e) => Err(e),
        Err(e) if err_in(a.py, &e, true) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Interp.stmt: a statement whose values cannot be combined is skipped
fn stmt<'py>(a: &A<'_, 'py>, st: St<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "stmt"), vec![a.obs(st)?, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    a.tick()?;
    let r = match &st.n.k {
        // not walked here (python.py's _stmt)
        S::TypeAlias(..) => a.pym(intern!(a.py, "_stmt"), vec![a.obs(st)?, sc.clone(), ph.clone()]).map(|_| ()),
        _ => stmt_(a, st, sc, ph),
    };
    stmt_err(a, r)
}

/// stmt(`name = None`) for the name an except clause binds (the walk of python.py's ast.Assign)
fn synth_stmt<'py>(a: &A<'_, 'py>, h: N<'py, Handler>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    let py = a.py;
    if a.deep() {
        return a.hand(intern!(py, "stmt"), vec![synth_assign_obj(a, h)?, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    a.tick()?;
    let r = (|| -> R<()> {
        if a.deep() {
            return a.hand(intern!(py, "_stmt"), vec![synth_assign_obj(a, h)?, sc.clone(), ph.clone()]).map(|_| ());
        }
        let _f = a.fr();
        let v = ev_const(a, &a.none(), sc, ph)?;
        let hname = a.nm(h.t, h.n.name.as_ref().ok_or_else(|| PyAttributeError::new_err("name"))?)?;
        if a.deep() {
            let target = g!(a, ast_name).call1((&hname, g!(a, ast_store).call0()?))?;
            return a.hand(intern!(py, "assign"), vec![target, v, sc.clone(), ph.clone()]).map(|_| ());
        }
        let _f = a.fr();
        a.sc_set(sc, &hname, &v)
    })();
    stmt_err(a, r)
}

/// Interp._stmt
fn stmt_<'py>(a: &A<'_, 'py>, st: St<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "_stmt"), vec![a.obs(st)?, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let py = a.py;
    let t = st.t;
    match &st.n.k {
        S::Expr(e) => {
            ev(a, st.at(e), sc, ph)?;
        }
        S::Assign(targets, value) => {
            let v = ev(a, st.at(value), sc, ph)?;
            for x in targets {
                assign(a, st.at(x), &v, sc, ph)?;
            }
        }
        S::AnnAssign(target, _, value, _) => {
            if let Some(value) = value {
                let v = ev(a, st.at(value), sc, ph)?;
                assign(a, st.at(target), &v, sc, ph)?;
            }
        }
        S::AugAssign(target, op, value) => {
            let cur = match &target.k {
                E::Name(id, _) if a.sc_get(sc, &a.nm(t, id)?)?.is_none() => a.unknown()?,
                _ => ev(a, st.at(target), sc, ph)?,
            };
            let rhs = ev(a, st.at(value), sc, ph)?;
            let v = binop(a, *op, &cur, &rhs)?;
            assign(a, st.at(target), &v, sc, ph)?;
        }
        S::Import(_) | S::ImportFrom(..) => {
            pyimp::imp(a, st, sc, ph)?;
        }
        S::FunctionDef(f) => {
            let cls = a.sget(sc, 4, intern!(py, "cls"))?;
            let fnc = a.func(&a.obs(st)?, Some(a.nm(t, &f.name)?), sc, &cls)?;
            a.d.get_item(intern!(py, "funcs"))?.ok_or_else(|| PyAttributeError::new_err("funcs"))?
                .downcast_into::<PyList>()?.append(&fnc)?;
            let fv = a.vref(&a.pstr("#func"), &[(intern!(py, "func"), fnc.clone())])?;
            for d in &f.decorators {
                let dv = ev(a, st.at(d), sc, ph)?;
                let dref = a.rf(&dv)?;
                let c = a.canon(&dref)?;
                let dfunc = a.m(&dv, intern!(py, "func"))?;
                if eqs(&c, "atexit.register") || a.m(&dv, intern!(py, "invokes"))?.is_truthy()? {
                    invoke(a, &fnc, &PyList::empty(py).into_any(), &PyDict::new(py).into_any(), ph, None, false)?;
                } else if !dfunc.is_none() {
                    let bound = a.m(&dv, intern!(py, "bound"))?;
                    let args = PyList::new(py, [&fv])?.into_any();
                    let sv = if bound.is_none() { None } else { Some(bound) };
                    invoke(a, &dfunc, &args, &PyDict::new(py).into_any(), ph, sv.as_ref(), false)?;
                } else if a.in_auto(ph) && !a.stdlib_ref(&dref)? {
                    pyimp::run_handed(a, &fv, ph)?;
                }
            }
            a.svars(sc)?.set_item(a.nm(t, &f.name)?, fv)?;
        }
        S::ClassDef(c) => {
            for b in &c.bases {
                ev(a, st.at(b), sc, ph)?;
            }
            let inner = a.scope(sc, &a.none(), &a.none())?;
            let name = a.nm(t, &c.name)?;
            let ci = g!(a, classinfo_type).call1((&name, &inner))?;
            inner.setattr(intern!(py, "cls"), &ci)?;
            let cv = a.vref(&a.pstr("#class"), &[(intern!(py, "cls"), ci)])?;
            a.svars(sc)?.set_item(&name, cv)?;
            block(a, &Bd::S(t, &c.body), &inner, ph, false)?;
        }
        S::Return(value) => {
            let v = match value { Some(x) => ev(a, st.at(x), sc, ph)?, None => a.vnone()? };
            return Err(a.exc(&a.e.ret_exc, Some(v)));
        }
        S::If(test, body, orelse) => if_(a, st, st.at(test), body, orelse, sc, ph)?,
        S::For { target, iter, body, orelse, .. } => for_(a, st, st.at(target), st.at(iter), body, orelse, sc, ph)?,
        S::While(test, body, orelse) => {
            ev(a, st.at(test), sc, ph)?;
            branch(a, &[Bd::Cat(t, body, orelse)], sc, ph)?;
        }
        S::With { items, body, .. } => {
            for item in items {
                let v = ev(a, st.at(&item.ctx), sc, ph)?;
                if let Some(ov) = &item.vars {
                    assign(a, st.at(ov), &v, sc, ph)?;
                }
            }
            block(a, &Bd::S(t, body), sc, ph, true)?;
        }
        S::Try { body, handlers, orelse, finalbody, .. } => {
            block(a, &Bd::S(t, body), sc, ph, true)?;
            let mut hs: Vec<Bd> = Vec::new();
            for h in handlers {
                if h.name.as_ref().is_some_and(|n| !n.is_empty()) {
                    hs.push(Bd::H(st.at(h)));
                } else {
                    hs.push(Bd::S(t, &h.body));
                }
            }
            if !hs.is_empty() {
                hs.push(Bd::S(t, &[]));
                branch(a, &hs, sc, ph)?;
            }
            block(a, &Bd::S(t, orelse), sc, ph, false)?;
            block(a, &Bd::S(t, finalbody), sc, ph, true)?;
        }
        S::Global(names) => {
            let mut l = Vec::new();
            for n in names {
                l.push(a.nm(t, n)?);
            }
            a.sglobs(sc)?.call_method1(intern!(py, "update"), (PyList::new(py, l)?,))?;
        }
        S::Nonlocal(_) | S::Delete(_) | S::Pass => {}
        S::Raise(exc, _) => {
            if let Some(x) = exc {
                ev(a, st.at(x), sc, ph)?;
            }
        }
        S::Break => return Err(a.exc(&a.e.brk_exc, None)),
        S::Continue => return Err(a.exc(&a.e.cont_exc, None)),
        S::Assert(test, _) => {
            ev(a, st.at(test), sc, ph)?;
        }
        S::Match(subject, cases) => {
            ev(a, st.at(subject), sc, ph)?;
            let mut bodies: Vec<Bd> = Vec::new();
            for c in cases {
                bodies.push(Bd::S(t, &c.body));
            }
            bodies.push(Bd::S(t, &[]));
            branch(a, &bodies, sc, ph)?;
        }
        S::TypeAlias(..) => {}
    }
    Ok(())
}

/// a str constant's text
fn const_str(c: &Const) -> Option<&str> {
    match c {
        Const::Str(s) | Const::UStr(s) => Some(s),
        _ => None,
    }
}

/// Interp.if_
#[allow(clippy::too_many_arguments)]
fn if_<'py>(a: &A<'_, 'py>, st: St<'py>, t: Ex<'py>, body: &'py [Stmt], orelse: &'py [Stmt], sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "if_"), vec![a.obs(st)?, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let tp = st.t;
    let (body, orelse) = (Bd::S(tp, body), Bd::S(tp, orelse));
    if let E::Compare(left, ops, comps) = &t.n.k {
        if let E::Name(id, _) = &left.k {
            if id == "__name__" && comps.len() == 1 {
                if let E::Constant(c0) = &comps[0].k {
                    if const_str(c0) == Some("__main__") && ops[0] == Cmp::Eq {
                        if eqs(ph, "import") {
                            branch(a, &[body], sc, &a.pstr("command"))?;
                            block(a, &orelse, sc, ph, false)?;
                            return Ok(());
                        }
                        if eqs(ph, "install") {
                            block(a, &body, sc, ph, true)?;
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    if eqs(ph, "install") && pyimp::argv_other(a, t, sc)? {
        branch(a, &[body], sc, &a.pstr("command"))?;
        block(a, &orelse, sc, ph, true)?;
        return Ok(());
    }
    let tv = ev(a, t, sc, ph)?;
    let c = a.conc(&tv)?;
    if !a.is_noval(&c) && !c.is_instance_of::<PyList>() && !c.is_instance_of::<PyDict>() && a.rf(&tv)?.is_none() {
        let which = if c.is_truthy()? { body } else { orelse };
        block(a, &which, sc, ph, true)?;
    } else {
        branch(a, &[body, orelse], sc, ph)?;
    }
    Ok(())
}

/// Interp.iter_items
fn iter_items<'py>(a: &A<'_, 'py>, v: &B<'py>) -> R<Option<Bound<'py, PyList>>> {
    let _f = a.fr();
    let py = a.py;
    let c = a.c(v)?;
    if a.is_noval(&c) {
        return Ok(None);
    }
    let tags = a.tags(v)?;
    if let Ok(s) = c.downcast::<PyString>() {
        if (s.len()? as i64) > a.max_iter {
            return Ok(None);
        }
        let out = PyList::empty(py);
        for ch in c.try_iter()? {
            out.append(a.vt(&ch?, &tags)?)?;
        }
        return Ok(Some(out));
    }
    if let Ok(b) = c.downcast::<PyBytes>() {
        if (b.len()? as i64) > a.max_iter {
            return Ok(None);
        }
        let out = PyList::empty(py);
        for x in c.try_iter()? {
            out.append(a.vt(&x?, &tags)?)?;
        }
        return Ok(Some(out));
    }
    if c.is_instance_of::<PyList>() || c.is_instance_of::<PyTuple>() {
        return Ok(Some(PyList::new(py, c.try_iter()?.collect::<R<Vec<_>>>()?)?));
    }
    if let Ok(d) = c.downcast::<PyDict>() {
        let out = PyList::empty(py);
        for k in d.keys() {
            out.append(a.vt(&k, &tags)?)?;
        }
        return Ok(Some(out));
    }
    Ok(None)
}

/// Interp.for_
#[allow(clippy::too_many_arguments)]
fn for_<'py>(a: &A<'_, 'py>, st: St<'py>, target: Ex<'py>, iter: Ex<'py>, body: &'py [Stmt], orelse: &'py [Stmt],
             sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "for_"), vec![a.obs(st)?, sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let py = a.py;
    let it = ev(a, iter, sc, ph)?;
    let items = iter_items(a, &it)?;
    let (bodyb, orelseb) = (Bd::S(st.t, body), Bd::S(st.t, orelse));
    if let Some(items) = items {
        let n = items.len() as i64;
        if n <= 256 && a.iters.get() + n <= a.max_iter {
            let r = (|| -> R<()> {
                for item in items.iter() {
                    a.iters.set(a.iters.get() + 1);
                    a.tick()?;
                    assign(a, target, &item, sc, ph)?;
                    match block(a, &bodyb, sc, ph, true) {
                        Ok(()) => {}
                        Err(e) if e.is_instance(py, g!(a, cont_exc)) => continue,
                        Err(e) => return Err(e),
                    }
                }
                block(a, &orelseb, sc, ph, false)
            })();
            return match r {
                Err(e) if e.is_instance(py, g!(a, brk_exc)) => Ok(()),
                other => other,
            };
        }
    }
    let elem = a.element(&it)?;
    assign(a, target, &elem, sc, ph)?;
    branch(a, &[Bd::Cat(st.t, body, orelse)], sc, ph)
}

/// an assignment target handed over from Python (python.py's when it is not of a tree)
fn assign_obj<'py>(a: &A<'_, 'py>, t: &B<'py>, v: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    match a.res(t)? {
        Some((tp, NP::E(x))) => assign(a, N { t: tp, n: x }, v, sc, ph),
        _ => a.hand_or_pym(intern!(a.py, "assign"), vec![t.clone(), v.clone(), sc.clone(), ph.clone()]).map(|_| ()),
    }
}

/// Interp.assign
fn assign<'py>(a: &A<'_, 'py>, t: Ex<'py>, v: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    if a.deep() {
        return a.hand(intern!(a.py, "assign"), vec![a.obe(t)?, v.clone(), sc.clone(), ph.clone()]).map(|_| ());
    }
    let py = a.py;
    match &t.n.k {
        E::Name(id, _) => {
            let _f = a.fr();
            a.sc_set(sc, &a.nm(t.t, id)?, v)
        }
        E::Starred(x, _) => {
            let _f = a.fr();
            assign(a, t.at(x), v, sc, ph)
        }
        E::Tuple(elts, _) | E::List(elts, _) => {
            let _f = a.fr();
            let c = a.c(v)?;
            let items = if !a.is_noval(&c) && (c.is_instance_of::<PyList>() || c.is_instance_of::<PyTuple>()) {
                iter_items(a, v)?
            } else {
                None
            };
            let star = elts.iter().position(|e| matches!(e.k, E::Starred(..)));
            let inner = |e: &'py Expr| -> &'py Expr { if let E::Starred(x, _) = &e.k { x } else { e } };
            if let Some(items) = items.filter(|it| it.len() == elts.len() || star.is_some()) {
                let il = items.as_any();
                match star {
                    None => {
                        for (e, x) in elts.iter().zip(items.iter()) {
                            assign(a, t.at(e), &x, sc, ph)?;
                        }
                    }
                    Some(star) => {
                        let after = (elts.len() - star - 1) as isize;
                        let n = items.len() as isize;
                        for (e, x) in elts[..star].iter().zip(items.iter()) {
                            assign(a, t.at(e), &x, sc, ph)?;
                        }
                        let mid = il.get_item(PySlice::new(py, star as isize, n - after, 1))?;
                        let midv = items_of(&mid)?;
                        let tags = a.t_of(midv.iter())?;
                        let ml = PyList::new(py, &midv)?.into_any();
                        assign(a, t.at(inner(&elts[star])), &a.vt(&ml, &tags)?, sc, ph)?;
                        // items[len(items) - after:] (a negative start counts from the end)
                        let tail = items_of(&il.get_item(PySlice::new(py, n - after, isize::MAX, 1))?)?;
                        for (e, x) in elts[star + 1..].iter().zip(tail.iter()) {
                            assign(a, t.at(e), x, sc, ph)?;
                        }
                    }
                }
            } else {
                let elem = a.element(v)?;
                let pair = a.m(v, intern!(py, "pair"))?;
                for (i, e) in elts.iter().enumerate() {
                    let target = t.at(inner(e));
                    if pair.is_truthy()? && i < len_of(&pair)? {
                        assign(a, target, &pair.get_item(i)?, sc, ph)?;
                    } else {
                        assign(a, target, &elem, sc, ph)?;
                    }
                }
            }
            Ok(())
        }
        E::Attribute(..) | E::Subscript(..) => {
            let _f = a.fr();
            assign_more(a, t, v, sc, ph)
        }
        _ => a.pym(intern!(py, "assign"), vec![a.obe(t)?, v.clone(), sc.clone(), ph.clone()]).map(|_| ()),
    }
}

// =================================================================================================== expressions

/// an expression handed over from Python (python.py's when it is not of a tree)
fn ev_obj<'py>(a: &A<'_, 'py>, node: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    match a.res(node)? {
        Some((t, NP::E(x))) => ev(a, N { t, n: x }, sc, ph),
        _ if node.is_none() => {
            if a.deep() {
                return a.hand(intern!(a.py, "ev"), vec![node.clone(), sc.clone(), ph.clone()]);
            }
            let _f = a.fr();
            a.vnone()
        }
        _ => a.hand_or_pym(intern!(a.py, "ev"), vec![node.clone(), sc.clone(), ph.clone()]),
    }
}

/// the errors Interp.ev makes an expression unknown for
fn ev_err<'py>(a: &A<'_, 'py>, r: R<B<'py>>) -> R<B<'py>> {
    match r {
        Ok(v) => Ok(v),
        Err(e) if a.is_ctrl(&e) => Err(e),
        Err(e) if err_in(a.py, &e, false) => a.unknown(),
        Err(e) => Err(e),
    }
}

/// Interp.ev: an expression whose values cannot be combined is unknown
fn ev<'py>(a: &A<'_, 'py>, x: Ex<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "ev"), vec![a.obe(x)?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    a.tick()?;
    let r = match &x.n.k {
        // python.py's _ev (it walks it as an f-string of one part)
        E::FormattedValue(..) => a.pym(intern!(a.py, "_ev"), vec![a.obe(x)?, sc.clone(), ph.clone()]),
        _ => ev_(a, x, sc, ph),
    };
    ev_err(a, r)
}

/// ev(ast.Constant(c)) of python.py for a constant it makes (no node of a tree)
fn ev_const<'py>(a: &A<'_, 'py>, c: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    let mk = || g!(a, ast_constant).call1((c,));
    if a.deep() {
        return a.hand(intern!(a.py, "ev"), vec![mk()?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    a.tick()?;
    let r = (|| -> R<B<'py>> {
        if a.deep() {
            return a.hand(intern!(a.py, "_ev"), vec![mk()?, sc.clone(), ph.clone()]);
        }
        let _f = a.fr();
        a.v1(c)
    })();
    ev_err(a, r)
}

/// Interp._ev
fn ev_<'py>(a: &A<'_, 'py>, x: Ex<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "_ev"), vec![a.obe(x)?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let t = x.t;
    match &x.n.k {
        E::Constant(c) => a.v1(&t.get().konst(py, c)?),
        E::Name(id, _) => name(a, &a.nm(t, id)?, sc),
        E::Attribute(v, at, _) => {
            let base = ev(a, x.at(v), sc, ph)?;
            attr_(a, &base, &a.nm(t, at)?, &PN::E(x), sc)
        }
        E::Call(f, args, kws) => call(a, x, x.at(f), args, kws, sc, ph),
        E::BinOp(..) => binop_chain(a, x, sc, ph),
        E::JoinedStr(_) => fstring(a, x, sc, ph),
        E::List(elts, _) | E::Tuple(elts, _) | E::Set(elts) => {
            let mut items: Vec<B> = Vec::new();
            for e in elts {
                if let E::Starred(inner, _) = &e.k {
                    let v = ev(a, x.at(inner), sc, ph)?;
                    match iter_items(a, &v)? {
                        Some(sub) => items.extend(sub.iter()),
                        None => items.push(a.element(&v)?),
                    }
                } else {
                    items.push(ev(a, x.at(e), sc, ph)?);
                }
            }
            let tags = a.t_of(items.iter())?;
            let c = if matches!(x.n.k, E::Tuple(..)) { PyTuple::new(py, &items)?.into_any() } else { PyList::new(py, &items)?.into_any() };
            a.vt(&c, &tags)
        }
        E::Dict(keys, values) => {
            let d = PyDict::new(py);
            let tags = PySet::empty(py)?;
            let (mut ok, mut open) = (true, false);
            for (kn, xn) in keys.iter().zip(values.iter()) {
                let xv = ev(a, x.at(xn), sc, ph)?;
                for t in a.tags(&xv)?.try_iter()? {
                    tags.add(t?)?;
                }
                let kn = match kn {
                    Some(k) => k,
                    None => {
                        if eqs(&a.rf(&xv)?, "os.environ") {
                            for t in g!(a, fs_secret).try_iter()? {
                                tags.add(t?)?;
                            }
                        }
                        let xc = a.c(&xv)?;
                        if !a.is_noval(&xc) && xc.is_instance_of::<PyDict>() {
                            d.call_method1(intern!(py, "update"), (&xc,))?;
                            open = open || a.m(&xv, intern!(py, "open"))?.is_truthy()?;
                        } else {
                            open = true;
                        }
                        continue;
                    }
                };
                let kv = ev(a, x.at(kn), sc, ph)?;
                for t in a.tags(&kv)?.try_iter()? {
                    tags.add(t?)?;
                }
                let kc = a.c(&kv)?;
                let simple = !a.is_noval(&kc)
                    && (kc.is_instance_of::<PyString>() || kc.is_instance_of::<pyo3::types::PyInt>()
                        || kc.is_instance_of::<PyBytes>() || kc.is_instance_of::<pyo3::types::PyFloat>()
                        || kc.is_none());
                if simple {
                    d.set_item(&kc, &xv)?;
                } else {
                    ok = false;
                }
            }
            let tfs = PyFrozenSet::new(py, tags.iter())?.into_any();
            if !ok {
                return a.nov(&tfs);
            }
            if open {
                let m = PyDict::new(py);
                m.set_item(intern!(py, "open"), true)?;
                return a.val(&d.into_any(), &tfs, &a.none(), &m.into_any());
            }
            a.vt(&d.into_any(), &tfs)
        }
        E::Subscript(v, sl, _) => {
            let base = ev(a, x.at(v), sc, ph)?;
            subscript(a, &base, &Key::N(x.at(sl)), sc, ph)
        }
        E::Slice(lo, up, step) => {
            let mut parts = Vec::new();
            for p in [lo, up, step] {
                parts.push(match p { Some(p) => ev(a, x.at(p), sc, ph)?, None => a.vnone()? });
            }
            let mut cs = Vec::new();
            for p in &parts {
                cs.push(a.conc(p)?);
            }
            if cs.iter().all(|c| !a.is_noval(c)) {
                let s = g!(a, slice_type).call1(PyTuple::new(py, &cs)?)?;
                return a.v1(&s);
            }
            a.unknown()
        }
        E::Compare(left, ops, comps) => {
            let left = ev(a, x.at(left), sc, ph)?;
            let mut vals = vec![a.conc(&left)?];
            let mut rights = Vec::new();
            for c in comps {
                rights.push(ev(a, x.at(c), sc, ph)?);
            }
            for r in &rights {
                vals.push(a.conc(r)?);
            }
            let plain = |x: &B<'py>| {
                x.is_instance_of::<PyString>() || x.is_instance_of::<PyBytes>() || x.is_instance_of::<pyo3::types::PyInt>()
                    || x.is_instance_of::<pyo3::types::PyFloat>() || x.is_none() || x.is_instance_of::<PyTuple>()
                    || x.is_instance_of::<PyList>()
            };
            if vals.iter().all(|x| !a.is_noval(x)) && vals.iter().all(plain) {
                let mut ok: B = true.into_pyobject(py)?.to_owned().into_any();
                for (i, op) in ops.iter().enumerate() {
                    if i + 1 >= vals.len() {
                        break;
                    }
                    if !ok.is_truthy()? {
                        continue;
                    }
                    ok = compare(a, *op, &vals[i], &vals[i + 1])?;
                }
                return a.v1(&ok.is_truthy()?.into_pyobject(py)?.to_owned().into_any());
            }
            a.unknown()
        }
        E::BoolOp(and, values) => {
            let is_or = !*and;
            let mut vals = Vec::new();
            for v in values {
                vals.push(ev(a, x.at(v), sc, ph)?);
            }
            let mut broke = false;
            for v in &vals {
                let c = a.conc(v)?;
                if a.is_noval(&c) || a.rf(v)?.is_truthy()? {
                    broke = true;
                    break;
                }
                let t = c.is_truthy()?;
                if is_or && t {
                    return Ok(v.clone());
                }
                if !is_or && !t {
                    return Ok(v.clone());
                }
            }
            if !broke {
                return Ok(vals.last().cloned().ok_or_else(|| PyIndexError::new_err("list index out of range"))?);
            }
            let mut out = vals[0].clone();
            for w in &vals[1..] {
                out = a.merge(&out, w)?;
            }
            Ok(out)
        }
        E::UnaryOp(op, operand) => {
            let v = ev(a, x.at(operand), sc, ph)?;
            let c = a.conc(&v)?;
            if a.is_noval(&c) {
                return if *op != UOp::Not { a.nov(&a.tags(&v)?) } else { a.unknown() };
            }
            let r = unsafe {
                let p = match op {
                    UOp::Not => {
                        let t = ffi::PyObject_Not(c.as_ptr());
                        if t < 0 {
                            return Err(PyErr::fetch(py));
                        }
                        let b = if t == 1 { ffi::Py_True() } else { ffi::Py_False() };
                        ffi::Py_IncRef(b);
                        b
                    }
                    UOp::USub => ffi::PyNumber_Negative(c.as_ptr()),
                    UOp::UAdd => ffi::PyNumber_Positive(c.as_ptr()),
                    UOp::Invert => ffi::PyNumber_Invert(c.as_ptr()),
                };
                if p.is_null() {
                    return Err(PyErr::fetch(py));
                }
                Bound::from_owned_ptr(py, p)
            };
            a.wrap(&r, &a.tags(&v)?, false)
        }
        E::IfExp(test, body, orelse) => {
            let tv = ev(a, x.at(test), sc, ph)?;
            let c = a.conc(&tv)?;
            if !a.is_noval(&c) && a.rf(&tv)?.is_none() && !c.is_instance_of::<PyList>() && !c.is_instance_of::<PyDict>() {
                let which = if c.is_truthy()? { body } else { orelse };
                return ev(a, x.at(which), sc, ph);
            }
            let p = ev(a, x.at(body), sc, ph)?;
            let q = ev(a, x.at(orelse), sc, ph)?;
            a.merge(&p, &q)
        }
        E::Lambda(..) => {
            let fnc = a.func(&a.obe(x)?, None, sc, &a.none())?;
            a.vref(&a.pstr("#func"), &[(intern!(py, "func"), fnc)])
        }
        E::ListComp(..) | E::SetComp(..) | E::GeneratorExp(..) | E::DictComp(..) => comp(a, x, sc, ph),
        E::Await(v) | E::YieldFrom(v) | E::Starred(v, _) => ev(a, x.at(v), sc, ph),
        E::Yield(value) => {
            let v = match value { Some(v) => ev(a, x.at(v), sc, ph)?, None => a.vnone()? };
            record_return(a, sc, &v)?;
            a.unknown()
        }
        E::NamedExpr(target, value) => {
            let v = ev(a, x.at(value), sc, ph)?;
            assign(a, x.at(target), &v, sc, ph)?;
            Ok(v)
        }
        E::FormattedValue(..) => a.unknown(),
    }
}

/// _compare(op, a, b) (one frame in python.py; a leaf)
fn compare<'py>(a: &A<'_, 'py>, op: Cmp, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    use pyo3::basic::CompareOp as C;
    let py = a.py;
    let b = |v: bool| -> R<B<'py>> { Ok(v.into_pyobject(py)?.to_owned().into_any()) };
    match op {
        Cmp::Eq => x.rich_compare(y, C::Eq),
        Cmp::NotEq => x.rich_compare(y, C::Ne),
        Cmp::Lt => x.rich_compare(y, C::Lt),
        Cmp::LtE => x.rich_compare(y, C::Le),
        Cmp::Gt => x.rich_compare(y, C::Gt),
        Cmp::GtE => x.rich_compare(y, C::Ge),
        Cmp::Is => b(x.is(y) || (x.rich_compare(y, C::Eq)?.is_truthy()? && x.is_none())),
        Cmp::IsNot => b(!(x.is(y) || (x.rich_compare(y, C::Eq)?.is_truthy()? && x.is_none()))),
        Cmp::In => b(y.contains(x)?),
        Cmp::NotIn => b(!y.contains(x)?),
    }
}

/// Interp.name
fn name<'py>(a: &A<'_, 'py>, n: &B<'py>, sc: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "name"), vec![n.clone(), sc.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    if let Some(v) = a.sc_get(sc, n)? {
        return Ok(v);
    }
    if g!(a, builtins).contains(n)? {
        let r = PyString::new(py, "builtins.").into_any().add(n)?;
        return a.vref(&r, &[]);
    }
    let stars = a.svars(&a.sc_module(sc)?)?.get_item(intern!(py, "#stars"))?;
    if let Some(stars) = stars {
        let sc_ = a.c(&stars)?;
        if sc_.is_truthy()? {
            let m = sc_.get_item(-1)?;
            let r = PyString::new(py, &format!("{}.{}", m.str()?, n.str()?)).into_any();
            return a.vref(&r, &[]);
        }
    }
    a.unknown()
}

/// Interp.attr
fn attr_<'py>(a: &A<'_, 'py>, base: &B<'py>, at: &B<'py>, node: &PN<'py>, sc: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let r = a.rf(base)?;
    let rs = as_str(&r).map(|s| s.to_string());
    let rs = rs.as_deref();
    if a.deep() {
        return a.hand(intern!(py, "attr"), vec![base.clone(), at.clone(), a.pn(node)?, sc.clone()]);
    }
    if matches!(rs, Some("#path" | "#file")) {
        let _f = a.fr();
        if let Some(v) = attr_path(a, base, at, rs.unwrap_or(""))? {
            return Ok(v);
        }
    } else if matches!(rs, Some("#path" | "#file")) {
        return a.pym(intern!(py, "attr"), vec![base.clone(), at.clone(), a.pn(node)?, sc.clone()]);
    }
    let _f = a.fr();
    let hidden = a.m(base, intern!(py, "hidden"))?;
    if rs == Some("#mod") {
        let interp = a.m(base, intern!(py, "interp"))?;
        let nm = PyString::new(py, &format!("{}.{}", a.m(base, intern!(py, "mod"))?.str()?, at.str()?)).into_any();
        if !interp.is_none() {
            let gv = interp.getattr(intern!(py, "glob"))?.getattr(intern!(py, "vars"))?;
            if gv.contains(at)? {
                return gv.get_item(at);
            }
        }
        if pyimp::local_module(a, &nm)?.is_some() {
            let phase = a.d.get_item(intern!(py, "phase"))?.ok_or_else(|| PyAttributeError::new_err("phase"))?;
            return pyimp::load_module(a, &nm, &phase);
        }
        return a.unknown();
    }
    if matches!(rs, Some("#inst" | "#class")) {
        let ci = a.m(base, intern!(py, "cls"))?;
        if ci.is_instance(g!(a, classinfo_type))? {
            let attrs = ci.getattr(intern!(py, "attrs"))?;
            if attrs.contains(at)? {
                return attrs.get_item(at);
            }
            let svars = a.svars(&ci.getattr(intern!(py, "scope"))?)?;
            if let Some(v) = svars.get_item(at)? {
                if !v.is_none() {
                    let fnc = a.m(&v, intern!(py, "func"))?;
                    if !fnc.is_none() && rs == Some("#inst") {
                        return a.vref(&a.pstr("#func"), &[(intern!(py, "func"), fnc), (intern!(py, "bound"), base.clone())]);
                    }
                    return Ok(v);
                }
            }
        }
        return a.vref(&a.pstr("#meth"), &[(intern!(py, "self"), base.clone()), (intern!(py, "name"), at.clone())]);
    }
    if let Some(s) = rs {
        if !s.is_empty() && !s.starts_with('#') {
            let full = a.canon(&PyString::new(py, &format!("{}.{}", s, at.str()?)).into_any())?;
            let fs = as_str(&full).unwrap_or("").to_string();
            if fs.starts_with("ctypes.") && !eqs(at, "LoadLibrary")
                && !g!(a, ctypes_rx).call_method1(intern!(py, "fullmatch"), (&full,))?.is_none()
            {
                return a.vref(&a.pstr("#dll"), &[]);
            }
            match fs.as_str() {
                "os.environ" => return a.val(g!(a, noval), g!(a, fs_secret), &full, &a.none()),
                "sys.executable" => return a.v1(&a.pstr("python")),
                "os.sep" => return a.v1(&a.pstr("/")),
                "os.linesep" => return a.v1(&a.pstr("\n")),
                "os.curdir" => return a.v1(&a.pstr(".")),
                "os.name" | "sys.platform" | "sys.version" | "sys.argv" | "sys.prefix" => return a.unknown(),
                "sys.path" => return a.vref(&full, &[]),
                _ => {}
            }
            if hidden.is_truthy()? {
                return a.vref(&full, &[(intern!(py, "hidden"), true.into_pyobject(py)?.to_owned().into_any())]);
            }
            return a.vref(&full, &[]);
        }
    }
    if rs == Some("#loader") && eqs(at, "loader") {
        return Ok(base.clone());
    }
    if rs == Some("#dll") {
        let libc = g!(a, libc);
        if libc.contains(at)? {
            return a.vref(&libc.get_item(at)?, &[]);
        }
        return a.vref(&a.pstr("#dll"), &[]);
    }
    if rs == Some("#func") && !a.m(base, intern!(py, "func"))?.is_none() && eqs(at, "__call__") {
        return Ok(base.clone());
    }
    let c = a.c(base)?;
    if !a.is_noval(&c) && c.is_instance_of::<PyDict>()
        && matches!(as_str(at), Some("get" | "items" | "keys" | "values" | "update" | "setdefault" | "pop" | "copy"))
    {
        return a.vref(&a.pstr("#meth"), &[(intern!(py, "self"), base.clone()), (intern!(py, "name"), at.clone())]);
    }
    let tags = if rs != Some("os.environ") { a.tags(base)? } else { g!(a, fs_empty).clone() };
    a.vm(g!(a, noval), &tags, &a.pstr("#meth"), &[(intern!(py, "self"), base.clone()), (intern!(py, "name"), at.clone())])
}

/// Interp.src: the source text of a one-line node
fn src<'py>(a: &A<'_, 'py>, x: Ex<'py>) -> R<B<'py>> {
    let _f = a.fr();
    let py = a.py;
    let empty = || PyString::new(py, "").into_any();
    let (ln, col, end, ecol) = x.t.get().pos((x.n.s, x.n.e));
    let lines = a.d.get_item(intern!(py, "lines"))?.ok_or_else(|| PyAttributeError::new_err("lines"))?;
    if ln == 0 || ln != end || ln as usize > len_of(&lines)? {
        return Ok(empty());
    }
    let mut bl = a.d.get_item(intern!(py, "_blines"))?.unwrap_or_else(|| a.none());
    if bl.is_none() {
        bl = PyDict::new(py).into_any();
        a.d.set_item(intern!(py, "_blines"), &bl)?;
    }
    let b = match bl.get_item(ln) {
        Ok(b) if !b.is_none() => b,
        _ => {
            let line = lines.get_item(ln as usize - 1)?;
            let b = line.call_method1(intern!(py, "encode"), ("utf-8", "surrogatepass"))?;
            bl.set_item(ln, &b)?;
            b
        }
    };
    let s = (|| -> R<B<'py>> {
        let part = b.get_item(PySlice::new(py, col as isize, ecol as isize, 1))?;
        part.call_method1(intern!(py, "decode"), ("utf-8",))
    })();
    match s {
        Ok(s) => Ok(s),
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyUnicodeDecodeError>(py) || e.is_instance_of::<PyTypeError>(py) => Ok(empty()),
        Err(e) => Err(e),
    }
}

/// Interp.call
#[allow(clippy::too_many_arguments)]
fn call<'py>(a: &A<'_, 'py>, x: Ex<'py>, func: Ex<'py>, argn: &'py [Expr], kws: &'py [Keyword], sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "call"), vec![a.obe(x)?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let fv = ev(a, func, sc, ph)?;
    let args = PyList::empty(py);
    let kw = PyDict::new(py);
    for e in argn {
        if let E::Starred(inner, _) = &e.k {
            let v = ev(a, x.at(inner), sc, ph)?;
            match iter_items(a, &v)? {
                Some(items) => {
                    for i in items.iter() {
                        args.append(i)?;
                    }
                }
                None => args.append(a.element(&v)?)?,
            }
        } else {
            args.append(ev(a, x.at(e), sc, ph)?)?;
        }
    }
    for k in kws {
        let v = ev(a, x.at(&k.value), sc, ph)?;
        match &k.arg {
            None => {
                let c = a.c(&v)?;
                if eqs(&a.rf(&v)?, "os.environ") {
                    kw.set_item("**", a.nov(g!(a, fs_secret))?)?;
                } else if !a.is_noval(&c) && c.is_instance_of::<PyDict>() {
                    let upd = PyDict::new(py);
                    for (p, q) in c.downcast::<PyDict>()?.iter() {
                        upd.set_item(p.str()?, q)?;
                    }
                    kw.call_method1(intern!(py, "update"), (upd,))?;
                } else {
                    kw.set_item("**", &v)?;
                }
            }
            Some(karg) => kw.set_item(a.nm(x.t, karg)?, &v)?,
        }
    }
    let mut hidden = a.m(&fv, intern!(py, "hidden"))?.is_truthy()?;
    if let E::Name(id, _) = &func.n.k {
        let seg = src(a, func)?;
        if seg.is_truthy()? && as_str(&seg) != Some(id.as_str()) {
            hidden = true;
        }
    }
    let fref = a.rf(&fv)?;
    if let E::Call(inner, _, _) = &func.n.k {
        if fref.is_truthy()? && as_str(&fref).is_some_and(|s| s.starts_with("builtins.")) {
            if let E::Name(id, _) = &inner.k {
                if id == "eval" || id == "getattr" {
                    hidden = true;
                }
            }
        }
    }
    let node = PN::E(x);
    if hidden && g!(a, dangerous).contains(a.canon(&fref)?)? {
        a.emit("hidden_call", ph, &node)?;
    }
    apply(a, &fv, &args.into_any(), &kw.into_any(), sc, ph, &node)
}

/// Interp.apply
fn apply<'py>(a: &A<'_, 'py>, fv: &B<'py>, args: &B<'py>, kw: &B<'py>, sc: &B<'py>, ph: &B<'py>, node: &PN<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "apply"), vec![fv.clone(), args.clone(), kw.clone(), sc.clone(), ph.clone(), a.pn(node)?]);
    }
    let _f = a.fr();
    let py = a.py;
    let r = a.canon(&a.rf(fv)?)?;
    let fnc = a.m(fv, intern!(py, "func"))?;
    if !fnc.is_none() {
        let bound = a.m(fv, intern!(py, "bound"))?;
        let sv = if bound.is_none() { None } else { Some(bound) };
        return invoke(a, &fnc, args, kw, ph, sv.as_ref(), false);
    }
    let rs = as_str(&r).map(|s| s.to_string());
    match rs.as_deref() {
        Some("#class") => {
            let ci = a.m(fv, intern!(py, "cls"))?;
            let inst = a.vref(&a.pstr("#inst"), &[(intern!(py, "cls"), ci.clone())])?;
            let init = if ci.is_instance(g!(a, classinfo_type))? {
                a.svars(&ci.getattr(intern!(py, "scope"))?)?.get_item("__init__")?
            } else {
                None
            };
            if let Some(init) = init.filter(|i| !i.is_none()) {
                let f = a.m(&init, intern!(py, "func"))?;
                if !f.is_none() {
                    invoke(a, &f, args, kw, ph, Some(&inst), false)?;
                }
            }
            return Ok(inst);
        }
        Some("#meth") => {
            let me = a.m(fv, intern!(py, "self"))?;
            let nm = a.m(fv, intern!(py, "name"))?;
            return pymeth::method(a, &me, &nm, fv, args, kw, sc, ph, node);
        }
        Some("#codefn") => {
            let code = a.m(fv, intern!(py, "code"))?;
            let code = if code.is_truthy()? { code } else { a.unknown()? };
            a.pym(intern!(py, "exec_code"), vec![code, ph.clone(), a.pn(node)?, sc.clone()])?;
            return a.unknown();
        }
        _ => {}
    }
    if !r.is_none() {
        let s = rs.as_deref().ok_or_else(|| PyTypeError::new_err("ref"))?;
        let first = s.chars().next().ok_or_else(|| PyIndexError::new_err("string index out of range"))?;
        if first != '#' {
            let mut h = g!(a, handlers).get_item(&r).ok().filter(|h| !h.is_none());
            if h.is_none() {
                if let Some((m, verb)) = s.rsplit_once('.') {
                    if g!(a, http_modules).contains(m)? && g!(a, http_verbs).contains(verb)? {
                        h = Some(g!(a, h_http).clone());
                    }
                }
            }
            if let Some(h) = h {
                if !a.deep() && h.is(g!(a, h_builtin)) {
                    return pyhand::builtin(a, s, args, kw);
                }
                let all = PyTuple::new(py, [a.it.clone(), r.clone(), args.clone(), kw.clone(), sc.clone(), ph.clone(), a.pn(node)?])?;
                return a.callout(|| h.call1(all));
            }
        }
    }
    generic(a, fv, args, kw, ph)
}

/// _blob(v): a constant big enough to hide code in
fn blob<'py>(a: &A<'_, 'py>, v: &B<'py>) -> R<bool> {
    let c = a.c(v)?;
    if a.is_noval(&c) {
        return Ok(false);
    }
    if c.is_instance_of::<PyString>() || c.is_instance_of::<PyBytes>() {
        return Ok(c.len()? >= 24);
    }
    if c.is_instance_of::<PyList>() || c.is_instance_of::<PyTuple>() {
        return Ok(c.len()? >= 16);
    }
    Ok(false)
}

/// Interp.generic: an unknown callable
fn generic<'py>(a: &A<'_, 'py>, fv: &B<'py>, args: &B<'py>, kw: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "generic"), vec![fv.clone(), args.clone(), kw.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let argv = items_of(args)?;
    let kwv: Vec<B> = items_of(&kw.call_method0(intern!(py, "values"))?)?;
    let fref = a.rf(fv)?;
    if a.in_auto(ph) && !a.stdlib_ref(&fref)? {
        for x in argv.iter().chain(kwv.iter()) {
            if !a.m(x, intern!(py, "func"))?.is_none() {
                pyimp::run_handed(a, &x, ph)?;
            }
        }
    }
    let tags = PySet::empty(py)?;
    let opaque = g!(a, s_opaque);
    for t in a.tags(fv)?.try_iter()? {
        let t = t?;
        if !t.eq(opaque)? {
            tags.add(t)?;
        }
    }
    for x in argv.iter().chain(kwv.iter()) {
        if !eqs(&a.rf(x)?, "os.environ") && a.m(x, intern!(py, "func"))?.is_none() {
            for t in a.tags(x)?.try_iter()? {
                tags.add(t?)?;
            }
        }
    }
    let is_meth = eqs(&fref, "#meth");
    if !argv.is_empty() {
        let mut all_known = true;
        for x in &argv {
            if !a.known(x)? || a.is_noval(&a.conc(x)?) {
                all_known = false;
                break;
            }
        }
        if all_known {
            let mut any_blob = false;
            for x in &argv {
                if blob(a, x)? {
                    any_blob = true;
                    break;
                }
            }
            if any_blob {
                let owner_ok = !is_meth || {
                    let s = a.m(fv, intern!(py, "self"))?;
                    !s.is_none() && a.known(&s)?
                };
                if owner_ok {
                    tags.add(opaque)?;
                }
            }
        }
    }
    let fsv = PyFrozenSet::new(py, tags.iter())?.into_any();
    let out = if !is_meth { fsv.sub(g!(a, fs_sock))? } else { fsv };
    a.nov(&out)
}

/// the node of a local function: a def of a tree, a lambda of a tree, or any other (python.py's)
enum FnNode<'py> {
    Def(N<'py, Stmt>, &'py FuncDef),
    Lambda(Ex<'py>, &'py Args, &'py Expr),
    Other,
}

impl<'a, 'py> A<'a, 'py> {
    fn fn_node(&self, node: &B<'py>) -> R<FnNode<'py>> {
        Ok(match self.res(node)? {
            Some((t, NP::S(s))) => match &s.k {
                S::FunctionDef(f) => FnNode::Def(N { t, n: s }, f),
                _ => FnNode::Other,
            },
            Some((t, NP::E(e))) => match &e.k {
                E::Lambda(args, body) => FnNode::Lambda(N { t, n: e }, args, body),
                _ => FnNode::Other,
            },
            _ => FnNode::Other,
        })
    }
}

/// a yield in a function's body (not in the functions and classes in it): python.py's _is_generator
fn body_yields(v: &[Stmt]) -> bool {
    v.iter().any(stmt_yields)
}

fn stmt_yields(s: &Stmt) -> bool {
    let e = |x: &Expr| expr_yields(x);
    let oe = |x: &Option<Expr>| x.as_ref().is_some_and(expr_yields);
    match &s.k {
        S::FunctionDef(_) | S::ClassDef(_) => false,
        S::Return(v) => oe(v),
        S::Delete(v) => v.iter().any(e),
        S::Assign(t, v) => t.iter().any(e) || e(v),
        S::TypeAlias(n, tp, v) => e(n) || tp_yields(tp) || e(v),
        S::AugAssign(t, _, v) => e(t) || e(v),
        S::AnnAssign(t, an, v, _) => e(t) || e(an) || oe(v),
        S::For { target, iter, body, orelse, .. } => e(target) || e(iter) || body_yields(body) || body_yields(orelse),
        S::While(t, b, o) | S::If(t, b, o) => e(t) || body_yields(b) || body_yields(o),
        S::With { items, body, .. } => items.iter().any(|w| e(&w.ctx) || oe(&w.vars)) || body_yields(body),
        S::Match(sub, cases) => e(sub) || cases.iter().any(|c| pat_yields(&c.pattern) || oe(&c.guard) || body_yields(&c.body)),
        S::Raise(x, c) => oe(x) || oe(c),
        S::Try { body, handlers, orelse, finalbody, .. } => body_yields(body)
            || handlers.iter().any(|h| oe(&h.typ) || body_yields(&h.body)) || body_yields(orelse) || body_yields(finalbody),
        S::Assert(t, m) => e(t) || oe(m),
        S::Expr(x) => e(x),
        S::Import(_) | S::ImportFrom(..) | S::Global(_) | S::Nonlocal(_) | S::Pass | S::Break | S::Continue => false,
    }
}

fn tp_yields(v: &[TypeParam]) -> bool {
    v.iter().any(|t| matches!(&t.k, TPK::TypeVar(Some(b)) if expr_yields(b)) || t.default.as_ref().is_some_and(expr_yields))
}

fn pat_yields(p: &Pattern) -> bool {
    match &p.k {
        P::Value(x) => expr_yields(x),
        P::Singleton(_) | P::Star(_) => false,
        P::Sequence(v) | P::Or(v) => v.iter().any(pat_yields),
        P::Mapping(k, v, _) => k.iter().any(expr_yields) || v.iter().any(pat_yields),
        P::Class(c, ps, _, kp) => expr_yields(c) || ps.iter().any(pat_yields) || kp.iter().any(pat_yields),
        P::As(pp, _) => pp.as_ref().is_some_and(|x| pat_yields(x)),
    }
}

fn comps_yield(g: &[Comp]) -> bool {
    g.iter().any(|c| expr_yields(&c.target) || expr_yields(&c.iter) || c.ifs.iter().any(expr_yields))
}

fn expr_yields(x: &Expr) -> bool {
    let e = |x: &Expr| expr_yields(x);
    let be = |x: &Option<Box<Expr>>| x.as_ref().is_some_and(|y| expr_yields(y));
    match &x.k {
        E::Yield(_) | E::YieldFrom(_) => true,
        E::Lambda(..) => false,
        E::BoolOp(_, v) | E::Set(v) | E::JoinedStr(v) | E::List(v, _) | E::Tuple(v, _) => v.iter().any(e),
        E::NamedExpr(p, q) | E::BinOp(p, _, q) => e(p) || e(q),
        E::UnaryOp(_, v) | E::Await(v) | E::Attribute(v, _, _) | E::Starred(v, _) => e(v),
        E::IfExp(p, q, r) => e(p) || e(q) || e(r),
        E::Dict(k, v) => k.iter().any(|k| k.as_ref().is_some_and(expr_yields)) || v.iter().any(e),
        E::ListComp(p, g) | E::SetComp(p, g) | E::GeneratorExp(p, g) => e(p) || comps_yield(g),
        E::DictComp(p, q, g) => e(p) || e(q) || comps_yield(g),
        E::Compare(l, _, c) => e(l) || c.iter().any(e),
        E::Call(f, args, kws) => e(f) || args.iter().any(e) || kws.iter().any(|k| e(&k.value)),
        E::FormattedValue(v, _, sp) => e(v) || be(sp),
        E::Constant(_) | E::Name(..) => false,
        E::Subscript(v, s, _) => e(v) || e(s),
        E::Slice(p, q, r) => be(p) || be(q) || be(r),
    }
}

/// Interp.invoke: a local function run with its arguments
fn invoke<'py>(a: &A<'_, 'py>, fnc: &B<'py>, args: &B<'py>, kw: &B<'py>, ph: &B<'py>, self_val: Option<&B<'py>>, force: bool) -> R<B<'py>> {
    let py = a.py;
    if a.deep() {
        let sv = self_val.cloned().unwrap_or_else(|| a.none());
        return a.hand(intern!(py, "invoke"), vec![fnc.clone(), args.clone(), kw.clone(), ph.clone(), sv,
                                                  force.into_pyobject(py)?.to_owned().into_any()]);
    }
    let node = fnc.getattr(intern!(py, "node"))?;
    let fnode = a.fn_node(&node)?;
    let (tp, an) = match &fnode {
        FnNode::Def(s, f) => (s.t, &f.args),
        FnNode::Lambda(x, args, _) => (x.t, *args),
        FnNode::Other => {
            // a function of a tree ast.parse made: python.py's invoke, where the walk is
            let sv = self_val.cloned().unwrap_or_else(|| a.none());
            return a.pym(intern!(py, "invoke"), vec![fnc.clone(), args.clone(), kw.clone(), ph.clone(), sv,
                                                     force.into_pyobject(py)?.to_owned().into_any()]);
        }
    };
    let _f = a.fr();
    let sh = &a.sh;
    let limit = if a.in_auto(ph) { a.max_depth } else { 2 };
    let argv = items_of(args)?;
    let kwd = kw.downcast::<PyDict>()?;
    let kwv: Vec<B> = kwd.values().iter().collect();
    let allv: Vec<B> = argv.iter().chain(kwv.iter()).cloned().collect();
    let all = PyList::new(py, allv)?;
    let passed = a.arg_tags(&all.iter().collect::<Vec<_>>())?;
    let node_id = (node.as_ptr() as usize).into_pyobject(py)?.into_any();
    let call_depth: i64 = sh.getattr(intern!(py, "call_depth"))?.extract()?;
    let entered = sh.getattr(intern!(py, "entered"))?;
    let ret_net = sh.getattr(intern!(py, "ret_net"))?;
    if call_depth >= limit && !force {
        entered.call_method1(intern!(py, "add"), (&node_id,))?;
        let prev = ret_net.call_method1(intern!(py, "get"), (&node_id, g!(a, fs_empty)))?;
        return a.nov(&passed.bitor(prev)?);
    }
    let mut sa = Vec::new();
    for x in &argv {
        sa.push(a.sig(x)?);
    }
    let kws = PyList::empty(py);
    for (k, v) in kwd.iter() {
        kws.append(PyTuple::new(py, [k, a.sig(&v)?])?)?;
    }
    kws.sort()?;
    let cls_id = match self_val {
        Some(s) => (a.m(s, intern!(py, "cls"))?.as_ptr() as usize).into_pyobject(py)?.into_any(),
        None => a.none(),
    };
    let sig = PyTuple::new(py, [node_id.clone(), ph.clone(), PyTuple::new(py, sa)?.into_any(),
                                PyTuple::new(py, kws.iter())?.into_any(), cls_id])?;
    let cache = sh.getattr(intern!(py, "cache"))?;
    if let Some(v) = cache.downcast::<PyDict>()?.get_item(&sig)? {
        return Ok(v);
    }
    cache.set_item(&sig, a.nov(&passed)?)?;
    entered.call_method1(intern!(py, "add"), (&node_id,))?;
    let interp = fnc.getattr(intern!(py, "interp"))?;
    let fscope = fnc.getattr(intern!(py, "scope"))?;
    let scope = a.scope(&fscope, &self_val.cloned().unwrap_or_else(|| a.none()), &fnc.getattr(intern!(py, "cls"))?)?;
    let vars = a.svars(&scope)?;
    vars.set_item("#returns", PyList::empty(py))?;
    let allp: Vec<&'py Arg> = an.posonly.iter().chain(an.args.iter()).collect();
    let mut params: Vec<B> = Vec::new();
    for p in &allp {
        params.push(a.nm(tp, &p.name)?);
    }
    let mut pstart = 0;
    if let Some(sv) = self_val {
        if !params.is_empty() {
            vars.set_item(&params[0], sv)?;
            pstart = 1;
        }
    }
    let params = &params[pstart..];
    let same = interp.is(&a.it);
    // interp.ev(...) of the function's own interpreter (another file's: through its method)
    let iev = |n: &'py Expr, s: &B<'py>| -> R<B<'py>> {
        let x = N { t: tp, n };
        if same {
            ev(a, x, s, ph)
        } else {
            let o = a.obe(x)?;
            a.callout(|| interp.call_method1(intern!(py, "ev"), (o, s, ph)))
        }
    };
    let defaults = &an.defaults;
    let nd = defaults.len();
    for (i, p) in params.iter().enumerate() {
        if i < argv.len() {
            vars.set_item(p, &argv[i])?;
        } else if let Some(v) = kwd.get_item(p)? {
            vars.set_item(p, v)?;
        } else {
            let j = allp.len() as isize - nd as isize;
            let ps = as_str(p).unwrap_or("");
            let idx = allp.iter().position(|x| x.name == ps).map(|q| q as isize);
            let idx = idx.ok_or_else(|| PyErr::new::<pyo3::exceptions::PyStopIteration, _>(""))?;
            if idx >= j && nd > 0 {
                let v = iev(&defaults[(idx - j) as usize], &fscope)?;
                vars.set_item(p, v)?;
            } else {
                let v = match kwd.get_item("**")? { Some(v) => v, None => a.unknown()? };
                vars.set_item(p, v)?;
            }
        }
    }
    if let Some(va) = &an.vararg {
        let rest: Vec<B> = argv.iter().skip(params.len()).cloned().collect();
        let tags = a.t_of(rest.iter())?;
        vars.set_item(a.nm(tp, &va.name)?, a.vt(&PyTuple::new(py, &rest)?.into_any(), &tags)?)?;
    }
    for (i, p) in an.kwonly.iter().enumerate() {
        let pa = a.nm(tp, &p.name)?;
        if let Some(v) = kwd.get_item(&pa)? {
            vars.set_item(&pa, v)?;
        } else {
            match an.kw_defaults.get(i).ok_or_else(|| PyIndexError::new_err("list index out of range"))? {
                Some(d) => vars.set_item(&pa, iev(d, &fscope)?)?,
                None => vars.set_item(&pa, a.unknown()?)?,
            }
        }
    }
    if let Some(kwa) = &an.kwarg {
        let pl = PyList::new(py, params)?;
        let extra = PyDict::new(py);
        for (k, v) in kwd.iter() {
            if !pl.contains(&k)? {
                extra.set_item(k, v)?;
            }
        }
        let ev_: Vec<B> = extra.values().iter().collect();
        let tags = a.t_of(ev_.iter())?;
        vars.set_item(a.nm(tp, &kwa.name)?, a.vt(&extra.into_any(), &tags)?)?;
    }
    sh.setattr(intern!(py, "call_depth"), sh.getattr(intern!(py, "call_depth"))?.add(1)?)?;
    let run = (|| -> R<B<'py>> {
        let (st, f) = match &fnode {
            FnNode::Lambda(_, _, body) => return iev(body, &scope),
            FnNode::Def(st, f) => (*st, *f),
            FnNode::Other => unreachable!(),
        };
        let mut ret: Option<B> = None;
        let body = Bd::S(tp, &f.body);
        let r = if same {
            block(a, &body, &scope, ph, true)
        } else {
            let l = a.bd_obj(&body)?;
            a.callout(|| interp.call_method1(intern!(py, "block"), (&l, &scope, ph, true))).map(|_| ())
        };
        match r {
            Ok(()) => {}
            Err(e) if e.is_instance(py, g!(a, ret_exc)) => ret = Some(e.value(py).getattr(intern!(py, "val"))?),
            Err(e) if e.is_instance(py, g!(a, brk_exc)) || e.is_instance(py, g!(a, cont_exc)) => {}
            Err(e) => return Err(e),
        }
        let rets = match vars.get_item("#returns")? { Some(r) => items_of(&r)?, None => Vec::new() };
        for r in rets {
            ret = Some(match ret { None => r, Some(x) => a.merge(&x, &r)? });
        }
        let mut ret = match ret { Some(r) => r, None => a.vnone()? };
        let (l0, _, l1, _) = tp.get().pos((st.n.s, st.n.e));
        if a.may_yield(&interp, l0 as i64, l1 as i64)? && body_yields(&f.body) {
            let c = a.c(&ret)?;
            if !(!a.is_noval(&c) && c.is_instance_of::<PyList>()) {
                ret = a.nov(&a.tags(&ret)?)?;
            }
        }
        Ok(ret)
    })();
    sh.setattr(intern!(py, "call_depth"), sh.getattr(intern!(py, "call_depth"))?.sub(1)?)?;
    let ret = run?;
    cache.set_item(&sig, &ret)?;
    let net = a.tags(&ret)?.bitand(g!(a, set_net))?.sub(&passed)?;
    if net.is_truthy()? {
        let prev = ret_net.call_method1(intern!(py, "get"), (&node_id, g!(a, fs_empty)))?;
        ret_net.set_item(&node_id, prev.bitor(&net)?)?;
    }
    Ok(ret)
}


/// Interp.binop_chain: left-deep chains of + iteratively
fn binop_chain<'py>(a: &A<'_, 'py>, x: Ex<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "binop_chain"), vec![a.obe(x)?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let mut chain: Vec<&'py Expr> = Vec::new();
    let mut cur: &'py Expr = x.n;
    while let E::BinOp(l, Op::Add, r) = &cur.k {
        if chain.len() >= 100000 {
            break;
        }
        chain.push(r);
        cur = l;
    }
    let (left, op, right) = match &x.n.k {
        E::BinOp(l, o, r) => (l, *o, r),
        _ => return Err(PyAttributeError::new_err("left")),
    };
    if !chain.is_empty() && op == Op::Add {
        let mut acc = ev(a, x.at(cur), sc, ph)?;
        for right in chain.iter().rev() {
            let r = ev(a, x.at(*right), sc, ph)?;
            acc = binop(a, Op::Add, &acc, &r)?;
        }
        return Ok(acc);
    }
    let l = ev(a, x.at(left), sc, ph)?;
    let r = ev(a, x.at(right), sc, ph)?;
    binop(a, op, &l, &r)
}

/// Interp.comp: comprehensions over known items
fn comp<'py>(a: &A<'_, 'py>, x: Ex<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand(intern!(a.py, "comp"), vec![a.obe(x)?, sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let mut st = CompState { results: Vec::new(), keys: Vec::new(), complete: true };
    let inner = a.scope(sc, &a.sget(sc, 3, intern!(py, "self_val"))?, &a.sget(sc, 4, intern!(py, "cls"))?)?;
    inner.setattr(intern!(py, "globs"), PySet::empty(py)?)?;
    let (gens, is_dict): (&'py [Comp], bool) = match &x.n.k {
        E::ListComp(_, g) | E::SetComp(_, g) | E::GeneratorExp(_, g) => (g, false),
        E::DictComp(_, _, g) => (g, true),
        _ => return a.unknown(),
    };
    comp_rec(a, x, gens, 0, &inner, ph, &mut st)?;
    let tags = a.t_of(st.results.iter())?.bitor(a.t_of(st.keys.iter())?)?;
    if !st.complete {
        let mut out = a.nov(&tags)?;
        for r in st.results.iter().take(16) {
            out = a.merge(&out, r)?;
        }
        let alts = a.m(&out, intern!(py, "alts"))?;
        if alts.is_truthy()? {
            return a.vm(g!(a, noval), &tags, &a.none(), &[(intern!(py, "alts"), alts)]);
        }
        return a.nov(&tags);
    }
    if is_dict {
        let d = PyDict::new(py);
        for (kv, v) in st.keys.iter().zip(st.results.iter()) {
            let kc = a.conc(kv)?;
            if a.is_noval(&kc) || kc.is_instance_of::<PyList>() || kc.is_instance_of::<PyDict>() {
                return a.nov(&tags);
            }
            d.set_item(kc, v)?;
        }
        return a.vt(&d.into_any(), &tags);
    }
    a.vt(&PyList::new(py, &st.results)?.into_any(), &tags)
}

struct CompState<'py> {
    results: Vec<B<'py>>,
    keys: Vec<B<'py>>,
    complete: bool,
}

#[allow(clippy::too_many_arguments)]
fn comp_rec<'py>(a: &A<'_, 'py>, x: Ex<'py>, gens: &'py [Comp], i: usize, inner: &B<'py>, ph: &B<'py>, st: &mut CompState<'py>) -> R<()> {
    let _f = a.fr();
    if i == gens.len() {
        match &x.n.k {
            E::DictComp(k, v, _) => {
                st.keys.push(ev(a, x.at(k), inner, ph)?);
                st.results.push(ev(a, x.at(v), inner, ph)?);
            }
            E::ListComp(e, _) | E::SetComp(e, _) | E::GeneratorExp(e, _) => {
                st.results.push(ev(a, x.at(e), inner, ph)?);
            }
            _ => {}
        }
        return Ok(());
    }
    let py = a.py;
    let g = &gens[i];
    let it = ev(a, x.at(&g.iter), inner, ph)?;
    let items = iter_items(a, &it)?;
    let target = x.at(&g.target);
    let ifs = &g.ifs;
    let items = match items {
        Some(l) if a.iters.get() + l.len() as i64 <= a.max_iter => l,
        _ => {
            st.complete = false;
            let mut elem = a.element(&it)?;
            if a.m(&it, intern!(py, "environ"))?.is_truthy()? && !ifs.is_empty() {
                elem = a.nov(g!(a, fs_secret_env))?;
            }
            assign(a, target, &elem, inner, ph)?;
            for cond in ifs {
                ev(a, x.at(cond), inner, ph)?;
            }
            return comp_rec(a, x, gens, i + 1, inner, ph, st);
        }
    };
    let start = a.steps.get();
    let n_items = items.len();
    for (n, item) in items.iter().enumerate() {
        if n == 64 && n_items > 1024 && (a.steps.get() - start) > 64 * 40 {
            st.complete = false;
            break;
        }
        a.iters.set(a.iters.get() + 1);
        a.tick()?;
        assign(a, target, &item, inner, ph)?;
        let mut keep = true;
        for cond in ifs {
            let c = a.conc(&ev(a, x.at(cond), inner, ph)?)?;
            if a.is_noval(&c) {
                st.complete = false;
            } else if !c.is_truthy()? {
                keep = false;
            }
        }
        if keep {
            comp_rec(a, x, gens, i + 1, inner, ph, st)?;
        }
    }
    Ok(())
}

// after the macros it uses
#[path = "pyvals.rs"]
mod pyvals;
use pyvals::*;
#[path = "pymeth.rs"]
mod pymeth;
#[path = "pyimp.rs"]
mod pyimp;
#[path = "pyhand.rs"]
mod pyhand;
