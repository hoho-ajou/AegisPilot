//! behavior/js.py Analyzer, the abstract interpreter's walk, in Rust. It works on the same Python objects as js.py
//! (Val, Scope, Func, the parser's tuple nodes), follows js.py's methods line by line, and calls js.py itself for the
//! parts that are not walked here (the decoders, files, network, processes, string and list methods, eval'd code,
//! js_exact). Python's own operations (arithmetic, comparison, int(), float()) go through the Python C API, so values,
//! results and the exceptions that make js.py skip a statement are the same.
//!
//! Python frames: js.py runs deep inside Python's recursion limit and skips what a RecursionError cuts off. The walk
//! here pushes no Python frames, so it counts the frames js.py would have (VD) and gives the file back to js.py
//! (NativeBail, the caller reruns it in Python) before that count comes near the limit; Python code it calls that
//! could itself go deep (eval'd code, processes, exact runs) is first given the missing frames (js._pad), and
//! js._frames_left adds them (hidden()).
use pyo3::exceptions::{PyException, PyOverflowError, PyRecursionError, PyTypeError, PyValueError, PyZeroDivisionError};
use pyo3::ffi;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyFrozenSet, PyInt, PyList, PySet, PyString, PyTuple};
use std::cell::{Cell, RefCell};

type B<'py> = Bound<'py, PyAny>;
type R<T> = PyResult<T>;

thread_local! {
    pub(crate) static VD: Cell<i64> = const { Cell::new(0) };
    pub(crate) static REG: RefCell<Vec<i64>> = const { RefCell::new(Vec::new()) };
    pub(crate) static BAIL_AT: Cell<i64> = const { Cell::new(0) };
}

/// Python frames js.py would have below the current point that do not exist here (0 outside the walk).
#[pyfunction]
pub fn js_hidden() -> i64 {
    REG.with(|r| r.borrow().last().map(|top| VD.with(|v| v.get()) - top).unwrap_or(0).max(0))
}

#[pyclass(frozen)]
pub struct JsEngine {
    val_type: Py<PyAny>,
    noval: Py<PyAny>,
    undef: Py<PyAny>,
    unknown: Py<PyAny>,
    func_type: Py<PyAny>,
    scope_type: Py<PyAny>,
    limit_exc: Py<PyAny>,
    bail_exc: Py<PyAny>,
    analyzer: Py<PyAny>,        // js.Analyzer: the Python methods, for what is not walked here
    getframe: Py<PyAny>,
    getlimit: Py<PyAny>,
    pad: Py<PyAny>,
    fs_empty: Py<PyAny>,
    fs_over: Py<PyAny>,
    fs_opaque: Py<PyAny>,
    fs_credauto: Py<PyAny>,
    fs_net: Py<PyAny>,
    fs_secret: Py<PyAny>,
    fs_secret_env: Py<PyAny>,
    fs_sysinfo: Py<PyAny>,
    fs_env: Py<PyAny>,
    fs_local: Py<PyAny>,
    ph: Py<PyAny>,
    global_names: Py<PyAny>,
    global_objects: Py<PyAny>,
    aliases: Py<PyAny>,
    func_globals: Py<PyAny>,
    exec_refs: Py<PyAny>,
    proc_methods: Py<PyAny>,
    interop: Py<PyAny>,
    env_home: Py<PyAny>,
    env_sysinfo: Py<PyAny>,
    http_mods: Py<PyAny>,
    client_mods: Py<PyAny>,
    // js.py functions
    path_tags: Py<PyAny>,
    num_str: Py<PyAny>,
    to_num_py: Py<PyAny>,
    to_str_py: Py<PyAny>,
    js_mod: Py<PyAny>,
    radix: Py<PyAny>,
    is_secret_env: Py<PyAny>,
    try_call: Py<PyAny>,
    exact: Py<PyAny>,           // behavior.js_exact: PACKAGE_STEPS / FAILS_PER_FUNC, read at each use
    mod_name: Py<PyAny>,
    // byte offsets of the __slots__ of Val (c, tags, ref, meta), Scope (vars, parent) and Func (node, scope, calls) in
    // their instances, measured on this interpreter (None: not measured, read by name)
    vslots: Option<[isize; 4]>,
    sslots: Option<[isize; 2]>,
    fslots: Option<[isize; 3]>,
    fname: Option<isize>,       // the slot of Func.name
}

/// Where each named __slots__ attribute of instances of `tp` is stored: found by setting each on a new instance to an
/// object of its own and looking for it. None unless this is CPython with the GIL and the instances hold exactly a
/// header and these slots.
pub(crate) fn detect_slots(py: Python<'_>, tp: &B<'_>, names: &[&str]) -> Option<Vec<isize>> {
    let sys = py.import("sys").ok()?;
    let imp = sys.getattr("implementation").ok()?.getattr("name").ok()?;
    if as_str(&imp) != Some("cpython") {
        return None;
    }
    let gil_off = py.import("sysconfig").ok()?.call_method1("get_config_var", ("Py_GIL_DISABLED",)).ok()?;
    if gil_off.is_truthy().ok()? {
        return None;
    }
    let word = std::mem::size_of::<*mut ffi::PyObject>() as isize;
    let basic: isize = tp.getattr("__basicsize__").ok()?.extract().ok()?;
    let item: isize = tp.getattr("__itemsize__").ok()?.extract().ok()?;
    let dictoff: isize = tp.getattr("__dictoffset__").ok()?.extract().ok()?;
    let weakoff: isize = tp.getattr("__weakrefoffset__").ok()?.extract().ok()?;
    if item != 0 || dictoff != 0 || weakoff != 0 || basic != 2 * word + word * names.len() as isize {
        return None;
    }
    let inst = tp.call_method1("__new__", (tp,)).ok()?;
    let object = py.import("builtins").ok()?.getattr("object").ok()?;
    let marks: Vec<B> = names.iter().map(|_| object.call0()).collect::<R<_>>().ok()?;
    for (n, m) in names.iter().zip(&marks) {
        inst.setattr(*n, m).ok()?;
    }
    unsafe {
        let base = inst.as_ptr() as *const u8;
        if *(base.offset(word) as *const *mut ffi::PyObject) != tp.as_ptr() {
            return None;                                // the type pointer is not where a plain header has it
        }
        let mut out = Vec::new();
        for m in &marks {
            let mut found = None;
            let mut off = 2 * word;
            while off < basic {
                if *(base.offset(off) as *const *mut ffi::PyObject) == m.as_ptr() {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(off);
                }
                off += word;
            }
            out.push(found?);
        }
        Some(out)
    }
}

#[inline]
pub(crate) fn slot<'py>(py: Python<'py>, o: &B<'py>, off: isize) -> Option<B<'py>> {
    unsafe {
        let p = *((o.as_ptr() as *const u8).offset(off) as *const *mut ffi::PyObject);
        if p.is_null() {
            None
        } else {
            Some(Bound::from_borrowed_ptr(py, p))
        }
    }
}

#[inline]
pub(crate) fn is_type(o: &B<'_>, tp: &Py<PyAny>) -> bool {
    unsafe { ffi::Py_TYPE(o.as_ptr()) as *mut ffi::PyObject == tp.as_ptr() }
}

macro_rules! g {
    ($a:expr, $f:ident) => {
        $a.e.$f.bind($a.py)
    };
}

fn attr<'py>(m: &B<'py>, n: &str) -> R<Py<PyAny>> {
    Ok(m.getattr(n)?.unbind())
}

#[pymethods]
impl JsEngine {
    #[new]
    fn new(js: &Bound<'_, PyAny>, values: &Bound<'_, PyAny>, exact: &Bound<'_, PyAny>) -> R<Self> {
        let py = js.py();
        let sys = py.import("sys")?;
        let fs = |names: &[&str]| -> R<Py<PyAny>> {
            let v: Vec<B> = names.iter().map(|n| js.getattr(*n)).collect::<R<_>>()?;
            Ok(PyFrozenSet::new(py, v.iter())?.into_any().unbind())
        };
        Ok(JsEngine {
            val_type: attr(values, "Val")?,
            noval: attr(values, "NOVAL")?,
            undef: attr(js, "UNDEF")?,
            unknown: attr(values, "UNKNOWN")?,
            func_type: attr(js, "Func")?,
            scope_type: attr(js, "Scope")?,
            limit_exc: attr(js, "LimitExceeded")?,
            bail_exc: attr(js, "NativeBail")?,
            analyzer: attr(js, "Analyzer")?,
            getframe: attr(&sys.as_any(), "_getframe")?,
            getlimit: attr(&sys.as_any(), "getrecursionlimit")?,
            pad: attr(js, "_pad")?,
            fs_empty: PyFrozenSet::empty(py)?.into_any().unbind(),
            fs_over: fs(&["OVER"])?,
            fs_opaque: fs(&["OPAQUE"])?,
            fs_credauto: fs(&["CRED_PATH", "AUTOSTART_PATH"])?,
            fs_net: fs(&["NET"])?,
            fs_secret: fs(&["SECRET"])?,
            fs_secret_env: fs(&["SECRET_ENV"])?,
            fs_sysinfo: fs(&["SYSINFO"])?,
            fs_env: fs(&["ENV"])?,
            fs_local: fs(&["LOCAL"])?,
            ph: attr(js, "PH")?,
            global_names: attr(js, "GLOBAL_NAMES")?,
            global_objects: attr(js, "GLOBAL_OBJECTS")?,
            aliases: attr(js, "ALIASES")?,
            func_globals: attr(js, "FUNC_GLOBALS")?,
            exec_refs: attr(js, "EXEC_REFS")?,
            proc_methods: attr(js, "PROC_METHODS")?,
            interop: attr(js, "INTEROP")?,
            env_home: attr(js, "ENV_HOME")?,
            env_sysinfo: attr(js, "ENV_SYSINFO")?,
            http_mods: attr(js, "HTTP_MODS")?,
            client_mods: attr(js, "CLIENT_MODS")?,
            path_tags: attr(js, "_path_tags")?,
            num_str: attr(js, "_num_str")?,
            to_num_py: attr(js, "_to_num")?,
            to_str_py: attr(js, "_to_str")?,
            js_mod: attr(js, "_js_mod")?,
            radix: attr(js, "_radix")?,
            is_secret_env: attr(js, "is_secret_env")?,
            try_call: attr(exact, "try_call")?,
            exact: exact.clone().unbind(),
            mod_name: attr(js, "_mod")?,
            vslots: detect_slots(py, &values.getattr("Val")?, &["c", "tags", "ref", "meta"]).map(|v| [v[0], v[1], v[2], v[3]]),
            sslots: detect_slots(py, &js.getattr("Scope")?, &["vars", "parent"]).map(|v| [v[0], v[1]]),
            fslots: detect_slots(py, &js.getattr("Func")?, &["node", "scope", "name", "calls"]).map(|v| [v[0], v[1], v[3]]),
            fname: detect_slots(py, &js.getattr("Func")?, &["node", "scope", "name", "calls"]).map(|v| v[2]),
        })
    }

    /// whether the slot layouts of Val, Scope and Func were measured (read directly) or are read by name
    #[getter]
    fn slots_measured(&self) -> (bool, bool, bool) {
        (self.vslots.is_some(), self.sslots.is_some(), self.fslots.is_some())
    }

    fn run(&self, an: B<'_>, stmts: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        run_(&a, &stmts)
    }
    fn ev<'py>(&self, an: B<'py>, n: B<'py>, scope: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        ev_(&a, &n, &scope)
    }
    fn exec(&self, an: B<'_>, s: B<'_>, scope: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        exec_(&a, &s, &scope)
    }
    fn exec_list(&self, an: B<'_>, stmts: B<'_>, scope: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        exec_list_(&a, &stmts, &scope)
    }
    fn hoist(&self, an: B<'_>, stmts: B<'_>, scope: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        hoist_(&a, &stmts, &scope)
    }
    fn make_func<'py>(&self, an: B<'py>, node: B<'py>, scope: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        make_func_(&a, &node, &scope)
    }
    #[pyo3(signature = (an, pat, v, scope, declare=false))]
    fn bind(&self, an: B<'_>, pat: B<'_>, v: B<'_>, scope: B<'_>, declare: bool) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        bind_(&a, &pat, &v, &scope, declare)
    }
    fn assign_to(&self, an: B<'_>, target: B<'_>, v: B<'_>, scope: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        assign_to_(&a, &target, &v, &scope)
    }
    fn member<'py>(&self, an: B<'py>, obj: B<'py>, key: B<'py>, hidden: B<'py>, pos: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let k = if key.is_none() { None } else { Some(key) };
        member_(&a, &obj, k.as_ref(), hidden.is_truthy()?, &pos)
    }
    fn key_of<'py>(&self, an: B<'py>, n: B<'py>, scope: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let (k, h) = key_of_(&a, &n, &scope)?;
        let k = k.unwrap_or_else(|| a.none());
        Ok(PyTuple::new(a.py, [k, PyBool::new(a.py, h).to_owned().into_any()])?.into_any())
    }
    fn concat<'py>(&self, an: B<'py>, parts: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let p = seq_vec(&parts)?;
        concat_(&a, &p)
    }
    fn alts<'py>(&self, an: B<'py>, x: B<'py>, y: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        alts_(&a, &x, &y)
    }
    fn binop<'py>(&self, an: B<'py>, op: B<'py>, x: B<'py>, y: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        binop_(&a, &op, &x, &y)
    }
    fn eval_args<'py>(&self, an: B<'py>, nodes: B<'py>, scope: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let v = eval_args_(&a, &nodes, &scope)?;
        Ok(PyList::new(a.py, v)?.into_any())
    }
    #[pyo3(signature = (an, f, args, this=None, leftover=false))]
    fn invoke<'py>(&self, an: B<'py>, f: B<'py>, args: B<'py>, this: Option<B<'py>>, leftover: bool) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let args = seq_vec(&args)?;
        let this = this.filter(|t| !t.is_none());
        let f = if f.is_none() { None } else { Some(f) };
        invoke_(&a, f.as_ref(), &args, this.as_ref(), leftover)
    }
    fn callback<'py>(&self, an: B<'py>, v: B<'py>, args: B<'py>) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let args = seq_vec(&args)?;
        Ok(callback_(&a, &v, &args)?.unwrap_or_else(|| a.none()))
    }
    fn run_callbacks(&self, an: B<'_>, args: B<'_>, cb_args: B<'_>) -> R<()> {
        let (a, _g) = A::enter(self, an)?;
        let args = seq_vec(&args)?;
        let cb = seq_vec(&cb_args)?;
        run_callbacks_(&a, &args, &cb)
    }
    #[pyo3(signature = (an, fnv, args, recv, n, new=false))]
    fn apply<'py>(&self, an: B<'py>, fnv: B<'py>, args: B<'py>, recv: B<'py>, n: B<'py>, new: bool) -> R<B<'py>> {
        let (a, _g) = A::enter(self, an)?;
        let args = seq_vec(&args)?;
        let recv = if recv.is_none() { None } else { Some(recv) };
        apply_(&a, &fnv, &args, recv.as_ref(), &n, new)
    }
}

fn seq_vec<'py>(x: &B<'py>) -> R<Vec<B<'py>>> {
    if let Ok(l) = x.downcast::<PyList>() {
        return Ok(l.iter().collect());
    }
    x.try_iter()?.collect()
}

/// The analyzer being walked (an Analyzer of js.py) and what is read from it on every step.
struct A<'a, 'py> {
    py: Python<'py>,
    e: &'a JsEngine,
    an: B<'py>,
    d: Bound<'py, PyDict>,
    ctx: B<'py>,
    max_steps: i64,
    max_iter: i64,
    max_string: i64,
    call_depth_limit: i64,
    // Analyzer.steps / .iters, kept here during the walk and written back before Python code that can read them
    steps: Cell<i64>,
    iters: Cell<i64>,
}

impl Drop for A<'_, '_> {
    fn drop(&mut self) {
        let _ = self.sync_out();
    }
}

/// One entry from Python: the frames js.py has at this point (the calling wrapper's frame included) and those it would
/// have that do not exist.
struct Region {
    saved: i64,
}

impl Drop for Region {
    fn drop(&mut self) {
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

fn real_depth(e: &JsEngine, py: Python<'_>) -> R<i64> {
    let mut f = e.getframe.bind(py).call0()?;
    let mut n = 0;
    let back = intern!(py, "f_back");
    while !f.is_none() {
        n += 1;
        f = f.getattr(back)?;
    }
    Ok(n)
}

fn dint(d: &Bound<'_, PyDict>, k: &Bound<'_, PyString>) -> R<i64> {
    match d.get_item(k)? {
        Some(v) => v.extract(),
        None => Err(pyo3::exceptions::PyAttributeError::new_err(k.to_string())),
    }
}

impl<'a, 'py> A<'a, 'py> {
    fn enter(e: &'a JsEngine, an: B<'py>) -> R<(Self, Region)> {
        let py = an.py();
        let r = real_depth(e, py)?;
        let saved = VD.with(|v| v.get());
        let top = REG.with(|g| g.borrow().last().copied());
        let vd = match top {
            None => {
                let lim: i64 = e.getlimit.bind(py).call0()?.extract()?;
                BAIL_AT.with(|b| b.set(lim.min(3000) - 60));
                r
            }
            Some(t) => r + (saved - t).max(0),
        };
        REG.with(|g| g.borrow_mut().push(r));
        VD.with(|v| v.set(vd));
        let guard = Region { saved };
        let d = an.getattr(intern!(py, "__dict__"))?.downcast_into::<PyDict>()?;
        let ctx = d.get_item(intern!(py, "ctx"))?.ok_or_else(|| PyTypeError::new_err("ctx"))?;
        let a = A {
            py,
            e,
            max_steps: dint(&d, intern!(py, "max_steps"))?,
            max_iter: dint(&d, intern!(py, "max_iter"))?,
            max_string: dint(&d, intern!(py, "max_string"))?,
            call_depth_limit: dint(&d, intern!(py, "call_depth_limit"))?,
            steps: Cell::new(dint(&d, intern!(py, "steps"))?),
            iters: Cell::new(dint(&d, intern!(py, "iters"))?),
            an,
            d,
            ctx,
        };
        if vd > BAIL_AT.with(|b| b.get()) {
            return Err(a.bail());
        }
        Ok((a, guard))
    }

    fn fr(&self) -> R<Fr> {
        let v = VD.with(|c| {
            let n = c.get() + 1;
            c.set(n);
            n
        });
        let f = Fr;
        if v > BAIL_AT.with(|b| b.get()) {
            return Err(self.bail());
        }
        Ok(f)
    }

    fn bail(&self) -> PyErr {
        match self.e.bail_exc.bind(self.py).call0() {
            Ok(v) => PyErr::from_value(v),
            Err(e) => e,
        }
    }

    fn limit(&self, why: &str) -> PyErr {
        match self.e.limit_exc.bind(self.py).call1((why,)) {
            Ok(v) => PyErr::from_value(v),
            Err(e) => e,
        }
    }

    fn get(&self, k: &Bound<'py, PyString>) -> R<B<'py>> {
        self.d.get_item(k)?.ok_or_else(|| pyo3::exceptions::PyAttributeError::new_err(k.to_string()))
    }

    /// Analyzer.step() / the step at the top of ev()
    fn step(&self) -> R<()> {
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

    fn iters(&self) -> R<i64> {
        Ok(self.iters.get())
    }

    fn set_iters(&self, n: i64) -> R<()> {
        self.iters.set(n);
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

    /// Python code that can read or change steps / iters (or walk this analyzer again)
    fn callout(&self, f: impl FnOnce() -> R<B<'py>>) -> R<B<'py>> {
        self.sync_out()?;
        let r = f();
        self.sync_in()?;
        r
    }

    /// a Python call that can go deep (eval'd code, a process line, an exact run): given the frames js.py would
    /// have below it first
    fn padded(&self, f: &B<'py>, args: Vec<B<'py>>) -> R<B<'py>> {
        self.callout(|| {
            let hidden = js_hidden();
            if hidden <= 1 {
                return f.call1(PyTuple::new(self.py, args)?);
            }
            let vd = VD.with(|v| v.get());
            REG.with(|g| g.borrow_mut().push(vd));
            let mut all = vec![(hidden - 1).into_pyobject(self.py)?.into_any(), f.clone()];
            all.extend(args);
            let r = g!(self, pad).call1(PyTuple::new(self.py, all)?);
            REG.with(|g| g.borrow_mut().pop());
            r
        })
    }

    /// the Python method of js.Analyzer (not walked here) on this analyzer
    fn py_method(&self, name: &Bound<'py, PyString>, args: Vec<B<'py>>) -> R<B<'py>> {
        let mut all = vec![self.an.clone()];
        all.extend(args);
        self.callout(|| g!(self, analyzer).getattr(name)?.call1(PyTuple::new(self.py, all)?))
    }

    fn none(&self) -> B<'py> {
        self.py.None().into_bound(self.py)
    }

    fn pystr(&self, s: &str) -> B<'py> {
        PyString::new(self.py, s).into_any()
    }

    fn int(&self, n: i64) -> B<'py> {
        n.into_pyobject(self.py).map(|x| x.into_any()).unwrap_or_else(|_| self.none())
    }

    fn pbool(&self, b: bool) -> B<'py> {
        PyBool::new(self.py, b).to_owned().into_any()
    }

    // ------------------------------------------------------------------------------------------------ values
    /// Val(c, tags, ref, meta) with tags already a frozenset
    fn val(&self, c: &B<'py>, tags: &B<'py>, r: &B<'py>, meta: &B<'py>) -> R<B<'py>> {
        let py = self.py;
        let o = unsafe {
            let tp = self.e.val_type.as_ptr() as *mut ffi::PyTypeObject;
            let p = ffi::PyType_GenericAlloc(tp, 0);
            if p.is_null() {
                return Err(PyErr::fetch(py));
            }
            Bound::from_owned_ptr(py, p)
        };
        let t = if tags.is_exact_instance_of::<PyFrozenSet>() { tags.clone() } else { PyFrozenSet::new(py, tags.try_iter()?.collect::<R<Vec<_>>>()?.iter())?.into_any() };
        if let Some(s) = self.e.vslots {
            unsafe {
                let base = o.as_ptr() as *mut u8;
                for (off, x) in s.iter().zip([c, &t, r, meta]) {
                    *(base.offset(*off) as *mut *mut ffi::PyObject) = x.clone().into_ptr();
                }
            }
            return Ok(o);
        }
        o.setattr(intern!(py, "c"), c)?;
        o.setattr(intern!(py, "tags"), t)?;
        o.setattr(intern!(py, "ref"), r)?;
        o.setattr(intern!(py, "meta"), meta)?;
        Ok(o)
    }

    /// slot i of a Val (read by name when it is not a plain Val or the layout was not measured)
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

    fn v1(&self, c: &B<'py>) -> R<B<'py>> {
        self.val(c, g!(self, fs_empty), &self.none(), &self.none())
    }

    fn vt(&self, c: &B<'py>, tags: &B<'py>) -> R<B<'py>> {
        self.val(c, tags, &self.none(), &self.none())
    }

    fn nov(&self, tags: &B<'py>) -> R<B<'py>> {
        self.val(g!(self, noval), tags, &self.none(), &self.none())
    }

    fn nov0(&self) -> R<B<'py>> {
        self.nov(g!(self, fs_empty))
    }

    fn undef(&self) -> R<B<'py>> {
        self.v1(g!(self, undef))
    }

    fn unknown(&self) -> B<'py> {
        g!(self, unknown).clone()
    }

    /// Val(NOVAL, tags, ref, meta)
    fn novm(&self, tags: &B<'py>, r: &B<'py>, meta: &B<'py>) -> R<B<'py>> {
        self.val(g!(self, noval), tags, r, meta)
    }

    fn dict1(&self, k: &Bound<'py, PyString>, v: &B<'py>) -> R<B<'py>> {
        let d = PyDict::new(self.py);
        d.set_item(k, v)?;
        Ok(d.into_any())
    }

    fn hidden_meta(&self, hidden: bool) -> R<B<'py>> {
        if hidden {
            self.dict1(intern!(self.py, "hidden"), &self.pbool(true))
        } else {
            Ok(self.none())
        }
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
    /// a slot of a Scope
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
    /// a slot of a Func (node, scope, calls)
    fn fget(&self, f: &B<'py>, i: usize, name: &Bound<'py, PyString>) -> R<B<'py>> {
        if let Some(o) = self.e.fslots {
            if is_type(f, &self.e.func_type) {
                if let Some(x) = slot(self.py, f, o[i]) {
                    return Ok(x);
                }
            }
        }
        f.getattr(name)
    }
    fn known(&self, v: &B<'py>) -> R<bool> {
        Ok(!self.c(v)?.is(g!(self, noval)))
    }
    fn is_noval(&self, c: &B<'py>) -> bool {
        c.is(g!(self, noval))
    }
    fn is_undef(&self, c: &B<'py>) -> bool {
        c.is(g!(self, undef))
    }

    /// _meta(v, k): the value under k when v.meta is a dict (None when missing or None)
    fn meta(&self, v: &B<'py>, k: &Bound<'py, PyString>) -> R<Option<B<'py>>> {
        let m = self.vmeta(&v)?;
        if let Ok(d) = m.downcast::<PyDict>() {
            if let Some(x) = d.get_item(k)? {
                if !x.is_none() {
                    return Ok(Some(x));
                }
            }
        }
        Ok(None)
    }

    /// _with_meta(v, k=x)
    fn with_meta(&self, v: &B<'py>, k: &Bound<'py, PyString>, x: &B<'py>) -> R<B<'py>> {
        let m = self.vmeta(&v)?;
        let d = if let Ok(d) = m.downcast::<PyDict>() { d.copy()? } else { PyDict::new(self.py) };
        d.set_item(k, x)?;
        self.val(&self.c(v)?, &self.tags(v)?, &self.rf(v)?, &d.into_any())
    }

    fn is_val(&self, v: &B<'py>) -> R<bool> {
        if v.get_type().is(g!(self, val_type)) {
            return Ok(true);
        }
        v.is_instance(g!(self, val_type))
    }

    /// _tags(*vals): the tags of the values and of what they hold (three levels, 200 items a level)
    fn tags_of(&self, vals: &[B<'py>]) -> R<B<'py>> {
        let mut acc = Acc { one: None, set: None };
        self.tags_into(vals.iter(), 0, &mut acc)?;
        acc.done(self)
    }

    fn tags_into<'b, I: Iterator<Item = &'b B<'py>>>(&self, vals: I, depth: i64, acc: &mut Acc<'py>) -> R<()>
    where
        'py: 'b,
    {
        for v in vals {
            if !self.is_val(v)? {
                continue;
            }
            acc.add(self, &self.tags(v)?)?;
            if depth < 3 {
                let c = self.c(v)?;
                if let Ok(l) = c.downcast::<PyList>() {
                    let items: Vec<B> = l.iter().take(200).collect();
                    let mut sub = Acc { one: None, set: None };
                    self.tags_into(items.iter(), depth + 1, &mut sub)?;
                    let t = sub.done(self)?;
                    acc.add(self, &t)?;
                } else if let Ok(d) = c.downcast::<PyDict>() {
                    let items: Vec<B> = d.values().iter().take(200).collect();
                    let mut sub = Acc { one: None, set: None };
                    self.tags_into(items.iter(), depth + 1, &mut sub)?;
                    let t = sub.done(self)?;
                    acc.add(self, &t)?;
                }
            }
        }
        Ok(())
    }

    /// x | y of two frozensets
    fn tor(&self, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
        if y.len()? == 0 && x.is_exact_instance_of::<PyFrozenSet>() {
            return Ok(x.clone());
        }
        if x.len()? == 0 && y.is_exact_instance_of::<PyFrozenSet>() {
            return Ok(y.clone());
        }
        x.bitor(y)
    }

    fn tsub(&self, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
        if x.len()? == 0 {
            return Ok(x.clone());
        }
        x.sub(y)
    }

    /// mk(c, tags, **meta): a value dropped at a cap is OVER
    fn mk(&self, c: &B<'py>, tags: &B<'py>, meta: Option<&B<'py>>) -> R<B<'py>> {
        let _f = self.fr()?;
        if c.is_instance_of::<PyString>() || c.is_instance_of::<PyBytes>() || c.is_instance_of::<PyByteArray>() {
            if c.len()? as i64 > self.max_string {
                return self.nov(&self.tor(tags, g!(self, fs_over))?);
            }
        }
        if let Ok(l) = c.downcast::<PyList>() {
            if l.len() as i64 > self.max_iter {
                let items: Vec<B> = l.iter().take(100).collect();
                let t = self.tags_of(&items)?;
                return self.nov(&self.tor(&self.tor(&t, tags)?, g!(self, fs_over))?);
            }
        }
        let m = match meta {
            Some(m) if m.is_truthy()? => m.clone(),
            _ => self.none(),
        };
        self.val(c, tags, &self.none(), &m)
    }
}

struct Acc<'py> {
    one: Option<B<'py>>,
    set: Option<Bound<'py, PySet>>,
}

impl<'py> Acc<'py> {
    fn add(&mut self, a: &A<'_, 'py>, t: &B<'py>) -> R<()> {
        if t.len()? == 0 {
            return Ok(());
        }
        if let Some(s) = &self.set {
            for x in t.try_iter()? {
                s.add(x?)?;
            }
            return Ok(());
        }
        match &self.one {
            None => {
                self.one = Some(t.clone());
            }
            Some(o) => {
                if o.is(t) || o.eq(t)? {
                    return Ok(());
                }
                let s = PySet::empty(a.py)?;
                for x in o.try_iter()? {
                    s.add(x?)?;
                }
                for x in t.try_iter()? {
                    s.add(x?)?;
                }
                self.set = Some(s);
            }
        }
        Ok(())
    }

    fn done(self, a: &A<'_, 'py>) -> R<B<'py>> {
        if let Some(s) = self.set {
            return Ok(PyFrozenSet::new(a.py, s.iter())?.into_any());
        }
        match self.one {
            Some(o) if o.is_exact_instance_of::<PyFrozenSet>() => Ok(o),
            Some(o) => Ok(PyFrozenSet::new(a.py, o.try_iter()?.collect::<R<Vec<_>>>()?.iter())?.into_any()),
            None => Ok(g!(a, fs_empty).clone()),
        }
    }
}

// ---------------------------------------------------------------------------------------------------- small helpers

fn it<'py>(n: &B<'py>, i: usize) -> R<B<'py>> {
    if let Ok(t) = n.downcast::<PyTuple>() {
        if i < t.len() {
            return t.get_item(i);
        }
    }
    n.get_item(i)
}

fn len_of(n: &B<'_>) -> R<usize> {
    n.len()
}

/// the text of a str object (None: not a str, or not valid UTF-8 - a lone surrogate - which equals no name here)
fn as_str<'b>(x: &'b B<'_>) -> Option<&'b str> {
    x.downcast::<PyString>().ok().and_then(|s| s.to_str().ok())
}

fn is_str(x: &B<'_>) -> bool {
    x.is_instance_of::<PyString>()
}

fn is_list(x: &B<'_>) -> bool {
    x.is_instance_of::<PyList>()
}

fn is_dict(x: &B<'_>) -> bool {
    x.is_instance_of::<PyDict>()
}

fn is_bool(x: &B<'_>) -> bool {
    x.is_instance_of::<PyBool>()
}

/// isinstance(x, (int, float)) and not a bool
fn is_num(x: &B<'_>) -> bool {
    (x.is_instance_of::<PyInt>() || x.is_instance_of::<PyFloat>()) && !is_bool(x)
}

fn kind<'b>(n: &'b B<'_>) -> R<Option<String>> {
    let k = it(n, 0)?;
    Ok(as_str(&k).map(|s| s.to_string()))
}

fn eqs(x: &B<'_>, s: &str) -> bool {
    as_str(x) == Some(s)
}

impl<'a, 'py> A<'a, 'py> {
    /// _truthy(c)
    fn truthy(&self, c: &B<'py>) -> R<bool> {
        if self.is_undef(c) || c.is_none() || self.is_noval(c) {
            return Ok(false);
        }
        if is_bool(c) {
            return c.is_truthy();
        }
        if let Ok(f) = c.downcast::<PyFloat>() {
            let v = f.value();
            return Ok(!(v.is_nan() || v == 0.0));
        }
        if c.is_instance_of::<PyInt>() || is_str(c) {
            return c.is_truthy();
        }
        Ok(true)
    }

    /// _to_num(c) (None: not a number)
    fn to_num(&self, c: &B<'py>) -> R<Option<B<'py>>> {
        if is_bool(c) {
            return Ok(Some(self.int(if c.is_truthy()? { 1 } else { 0 })));
        }
        if c.is_instance_of::<PyInt>() || c.is_instance_of::<PyFloat>() {
            return Ok(Some(c.clone()));
        }
        if c.is_none() {
            return Ok(Some(self.int(0)));
        }
        if self.is_undef(c) {
            return Ok(Some(PyFloat::new(self.py, f64::NAN).into_any()));
        }
        if is_str(c) {
            let r = g!(self, to_num_py).call1((c,))?;
            return Ok(if r.is_none() { None } else { Some(r) });
        }
        Ok(None)
    }

    /// _to_str(c) (None: not known as text)
    fn to_str(&self, c: &B<'py>) -> R<Option<B<'py>>> {
        if is_str(c) {
            return Ok(Some(c.clone()));
        }
        let r = g!(self, to_str_py).call1((c,))?;
        Ok(if r.is_none() { None } else { Some(r) })
    }

    /// _int32(x) of a number
    fn int32(&self, x: &B<'py>) -> R<i64> {
        let wrap = |v: i64| -> i64 {
            let m = v & 0xFFFF_FFFF;
            if m & 0x8000_0000 != 0 {
                m - (1i64 << 32)
            } else {
                m
            }
        };
        if let Ok(f) = x.downcast::<PyFloat>() {
            let v = f.value();
            if !v.is_finite() {
                return Ok(0);
            }
            let t = v.trunc() % 4294967296.0;
            let t = if t < 0.0 { t + 4294967296.0 } else { t };
            return Ok(wrap(t as i64));
        }
        if let Ok(v) = x.extract::<i64>() {
            return Ok(wrap(v));
        }
        let m: i64 = x.bitand(0xFFFF_FFFFi64)?.extract()?;
        Ok(wrap(m))
    }

    fn scope_vars(&self, scope: &B<'py>) -> R<Bound<'py, PyDict>> {
        Ok(self.sget(scope, 0, intern!(self.py, "vars"))?.downcast_into::<PyDict>()?)
    }

    /// Scope.lookup(name)
    fn lookup(&self, scope: &B<'py>, name: &B<'py>) -> R<Option<B<'py>>> {
        let _f = self.fr()?;
        let mut s = scope.clone();
        while !s.is_none() {
            let vars = self.sget(&s, 0, intern!(self.py, "vars"))?;
            if let Ok(d) = vars.downcast::<PyDict>() {
                if let Some(v) = d.get_item(name)? {
                    return Ok(Some(v));
                }
            } else if vars.contains(name)? {
                return Ok(Some(vars.get_item(name)?));
            }
            s = self.sget(&s, 1, intern!(self.py, "parent"))?;
        }
        Ok(None)
    }

    /// Scope.assign(name, v)
    fn sassign(&self, scope: &B<'py>, name: &B<'py>, v: &B<'py>) -> R<()> {
        let _f = self.fr()?;
        let mut s = scope.clone();
        while !s.is_none() {
            let vars = self.sget(&s, 0, intern!(self.py, "vars"))?;
            if vars.contains(name)? {
                vars.set_item(name, v)?;
                return Ok(());
            }
            let parent = self.sget(&s, 1, intern!(self.py, "parent"))?;
            if parent.is_none() {
                vars.set_item(name, v)?;
                return Ok(());
            }
            s = parent;
        }
        Ok(())
    }
}

// ======================================================================================================= expressions

/// Analyzer.ev called from another walked method (its own frame)
fn ev<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    ev_(a, n, scope)
}

fn ev_<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    if n.is_none() {
        return a.undef();
    }
    a.step()?;
    let k = it(n, 0)?;
    if !is_str(&k) {
        return Err(PyTypeError::new_err("node kind"));    // "e_" + k in js.py
    }
    let Some(k) = as_str(&k) else {
        return Ok(a.unknown());                         // no e_<kind> method: unknown
    };
    let known = matches!(k, "lit" | "str" | "unknown" | "regex" | "paren" | "this" | "seq" | "name" | "tmpl" | "arr" | "obj"
        | "func" | "class" | "spread" | "cond" | "logic" | "unary" | "update" | "bin" | "assign" | "destruct" | "member"
        | "new" | "call");
    if !known {
        return Ok(a.unknown());
    }
    let _f = a.fr()?;                                  // the e_<kind> method's frame
    let py = a.py;
    match k {
        "lit" => a.v1(&it(n, 2)?),
        "str" => a.mk(&it(n, 2)?, g!(a, fs_empty), None),
        "unknown" => Ok(a.unknown()),
        "regex" => {
            let t = PyTuple::new(py, [it(n, 2)?, it(n, 3)?])?.into_any();
            a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(py, "regex"), &t)?)
        }
        "paren" | "spread" => ev(a, &it(n, 2)?, scope),
        "this" => Ok(a.lookup(scope, &a.pystr("this"))?.unwrap_or_else(|| a.unknown())),
        "seq" => {
            let mut v = a.unknown();
            for x in it(n, 2)?.try_iter()? {
                v = ev(a, &x?, scope)?;
            }
            Ok(v)
        }
        "name" => e_name(a, n, scope),
        "tmpl" => {
            let strs = it(n, 2)?;
            let nodes = it(n, 3)?;
            let nn = len_of(&nodes)?;
            let mut parts = Vec::new();
            for (i, s) in strs.try_iter()?.enumerate() {
                parts.push(a.v1(&s?)?);
                if i < nn {
                    parts.push(ev(a, &nodes.get_item(i)?, scope)?);
                }
            }
            concat(a, &parts)
        }
        "arr" => e_arr(a, n, scope),
        "obj" => e_obj(a, n, scope),
        "func" => make_func(a, n, scope),
        "class" => e_class(a, n, scope),
        "cond" => {
            let t = ev(a, &it(n, 2)?, scope)?;
            let tc = a.c(&t)?;
            if !a.is_noval(&tc) && !is_list(&tc) && !is_dict(&tc) {
                let b = if a.truthy(&tc)? { it(n, 3)? } else { it(n, 4)? };
                return ev(a, &b, scope);
            }
            let x = ev(a, &it(n, 3)?, scope)?;
            let y = ev(a, &it(n, 4)?, scope)?;
            alts(a, &x, &y)
        }
        "logic" => e_logic_(a, n, scope),
        "unary" => e_unary(a, n, scope),
        "update" => {
            let target = it(n, 2)?;
            let v = ev(a, &target, scope)?;
            let c = a.c(&v)?;
            let num = if !a.is_noval(&c) { a.to_num(&c)? } else { None };
            if let Some(num) = num {
                let tk = kind(&target)?;
                if matches!(tk.as_deref(), Some("name") | Some("member")) {
                    let r = num.add(1i64)?;
                    assign_to(a, &target, &a.v1(&r)?, scope)?;
                }
            }
            Ok(v)
        }
        "bin" => {
            let x = ev(a, &it(n, 3)?, scope)?;
            let y = ev(a, &it(n, 4)?, scope)?;
            binop(a, &it(n, 2)?, &x, &y)
        }
        "assign" => e_assign(a, n, scope),
        "destruct" => {
            let v = ev(a, &it(n, 3)?, scope)?;
            bind(a, &it(n, 2)?, &v, scope, false)?;
            Ok(v)
        }
        "member" => {
            let obj = ev(a, &it(n, 2)?, scope)?;
            let (key, hidden) = key_of(a, n, scope)?;
            member(a, &obj, key.as_ref(), hidden, &it(n, 1)?)
        }
        "new" => e_new(a, n, scope),
        "call" => e_call(a, n, scope),
        _ => Ok(a.unknown()),
    }
}

fn e_name<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let name = it(n, 2)?;
    if let Some(v) = a.lookup(scope, &name)? {
        if it(n, 3)?.is_truthy()? && a.rf(&v)?.is_truthy()? {
            return a.with_meta(&v, intern!(py, "hidden"), &a.pbool(true));
        }
        return Ok(v);
    }
    if g!(a, global_objects).contains(&name)? {
        return a.novm(g!(a, fs_empty), &a.pystr("global"), &a.none());
    }
    if g!(a, global_names).contains(&name)? {
        let m = a.hidden_meta(it(n, 3)?.is_truthy()?)?;
        return a.novm(g!(a, fs_empty), &name, &m);
    }
    match as_str(&name) {
        Some("undefined") => a.undef(),
        Some("NaN") => a.v1(&PyFloat::new(py, f64::NAN).into_any()),
        Some("Infinity") => a.v1(&PyFloat::new(py, f64::INFINITY).into_any()),
        _ => Ok(a.unknown()),
    }
}

fn e_arr<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let mut out: Vec<B<'py>> = Vec::new();
    for e in it(n, 2)?.try_iter()? {
        let e = e?;
        if eqs(&it(&e, 0)?, "spread") {
            let v = ev(a, &it(&e, 2)?, scope)?;
            let c = a.c(&v)?;
            if let Ok(l) = c.downcast::<PyList>() {
                out.extend(l.iter());
            } else if is_str(&c) {
                let t = a.tags(&v)?;
                let s = c.get_item(pyo3::types::PySlice::new(a.py, 0, 10000, 1))?;
                for ch in s.try_iter()? {
                    out.push(a.vt(&ch?, &t)?);
                }
            } else {
                let mut all = vec![v];
                all.extend(out.iter().cloned());
                return a.nov(&a.tags_of(&all)?);
            }
        } else {
            out.push(ev(a, &e, scope)?);
        }
        if out.len() as i64 > a.max_iter {
            let t = a.tags_of(&out[..100.min(out.len())])?;
            return a.nov(&a.tor(&t, g!(a, fs_over))?);
        }
    }
    a.v1(&PyList::new(a.py, out)?.into_any())
}

fn e_obj<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let out = PyDict::new(a.py);
    let mut tags = Acc { one: None, set: None };
    for p in it(n, 2)?.try_iter()? {
        let p = p?;
        let pk = it(&p, 0)?;
        let key = it(&p, 1)?;
        let val = it(&p, 2)?;
        if eqs(&pk, "spread") {
            let v = ev(a, &key, scope)?;
            let c = a.c(&v)?;
            if let Ok(d) = c.downcast::<PyDict>() {
                out.update(d.as_mapping())?;
            } else {
                tags.add(a, &a.tags_of(&[v])?)?;
            }
            continue;
        }
        let kv = if eqs(&it(&key, 0)?, "str") { a.v1(&it(&key, 2)?)? } else { ev(a, &key, scope)? };
        let kc = a.c(&kv)?;
        let name = if is_str(&kc) {
            Some(kc)
        } else if kc.is_instance_of::<PyInt>() || kc.is_instance_of::<PyFloat>() {
            Some(g!(a, num_str).call1((kc,))?)
        } else {
            None
        };
        let v = ev(a, &val, scope)?;
        match name {
            Some(nm) => out.set_item(nm, v)?,
            None => tags.add(a, &a.tags_of(&[v])?)?,
        }
    }
    let t = tags.done(a)?;
    a.vt(&out.into_any(), &t)
}

fn e_class<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let mut ctor = a.none();
    let methods = PyDict::new(py);
    for m in it(n, 4)?.try_iter()? {
        let m = m?;
        let fv = make_func(a, &m, scope)?;
        let mname = it(&m, 2)?;
        if eqs(&mname, "constructor") {
            ctor = fv;
        } else if mname.is_truthy()? {
            methods.set_item(mname, fv)?;
        }
    }
    for fe in it(n, 5)?.try_iter()? {
        ev(a, &fe?, scope)?;
    }
    let supn = it(n, 3)?;
    let sup = if !supn.is_none() { ev(a, &supn, scope)? } else { a.none() };
    let meta = PyDict::new(py);
    meta.set_item(intern!(py, "cls"), ctor)?;
    meta.set_item(intern!(py, "methods"), methods)?;
    meta.set_item(intern!(py, "sup"), sup)?;
    a.novm(g!(a, fs_empty), &a.none(), &meta.into_any())
}

fn alts<'py>(a: &A<'_, 'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    alts_(a, x, y)
}

fn alts_<'py>(a: &A<'_, 'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let xc = a.c(x)?;
    let yc = a.c(y)?;
    if !a.is_noval(&xc) && !a.is_noval(&yc) && xc.get_type().is(&yc.get_type()) && !is_list(&xc) && !is_dict(&xc) && xc.eq(&yc)? {
        return a.vt(&xc, &a.tor(&a.tags(x)?, &a.tags(y)?)?);
    }
    let xr = a.rf(x)?;
    if xr.is_truthy()? && xr.eq(a.rf(y)?)? {
        return Ok(x.clone());
    }
    let k = intern!(py, "alts");
    let al = PyList::empty(py);
    for (v, m) in [(x, a.meta(x, k)?), (y, a.meta(y, k)?)] {
        match m {
            Some(m) if m.is_truthy()? => {
                for i in m.try_iter()? {
                    al.append(i?)?;
                }
            }
            _ => al.append(v)?,
        }
    }
    let al = al.get_slice(0, 6);
    let t = a.tags_of(&[x.clone(), y.clone()])?;
    a.novm(&t, &a.none(), &a.dict1(k, &al.into_any())?)
}

fn e_logic_<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let x = ev(a, &it(n, 3)?, scope)?;
    let op = it(n, 2)?;
    let op = as_str(&op).unwrap_or("").to_string();
    let xc = a.c(&x)?;
    if !a.is_noval(&xc) && !is_list(&xc) && !is_dict(&xc) {
        if op == "||" {
            return if a.truthy(&xc)? { Ok(x) } else { ev(a, &it(n, 4)?, scope) };
        }
        if op == "&&" {
            return if a.truthy(&xc)? { ev(a, &it(n, 4)?, scope) } else { Ok(x) };
        }
        return if !xc.is_none() && !a.is_undef(&xc) { Ok(x) } else { ev(a, &it(n, 4)?, scope) };
    }
    if op == "&&" {
        let y = ev(a, &it(n, 4)?, scope)?;
        let t = a.tor(&a.tags(&y)?, &a.tags(&x)?)?;
        return a.val(&a.c(&y)?, &t, &a.rf(&y)?, &a.vmeta(&y)?);
    }
    let keep = !a.is_noval(&xc)
        || a.rf(&x)?.is_truthy()?
        || a.meta(&x, intern!(py, "fn"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false)
        || a.meta(&x, intern!(py, "obj"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false);
    if keep {
        ev(a, &it(n, 4)?, scope)?;
        return Ok(x);
    }
    let y = ev(a, &it(n, 4)?, scope)?;
    alts(a, &x, &y)
}

/// is the error one of these Python exception types
fn err_is(py: Python<'_>, e: &PyErr, which: &[u8]) -> bool {
    which.iter().any(|w| match w {
        b'T' => e.is_instance_of::<PyTypeError>(py),
        b'V' => e.is_instance_of::<PyValueError>(py),
        b'O' => e.is_instance_of::<PyOverflowError>(py),
        b'Z' => e.is_instance_of::<PyZeroDivisionError>(py),
        _ => false,
    })
}

fn e_unary<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let op_o = it(n, 2)?;
    let op = as_str(&op_o).unwrap_or("").to_string();
    let v = ev(a, &it(n, 3)?, scope)?;
    if op == "await" {
        if let Some(p) = a.meta(&v, intern!(py, "promise"))? {
            return Ok(p);
        }
        return Ok(v);
    }
    if op == "typeof" {
        return a.nov0();
    }
    if op == "void" || op == "delete" {
        return a.undef();
    }
    let c = a.c(&v)?;
    let vt = a.tags(&v)?;
    if a.is_noval(&c) {
        return a.nov(&vt);
    }
    let r: R<Option<B<'py>>> = (|| {
        if op == "!" {
            return Ok(Some(a.v1(&a.pbool(!a.truthy(&c)?))?));
        }
        let Some(num) = a.to_num(&c)? else {
            return Ok(Some(a.nov(&vt)?));
        };
        match op.as_str() {
            "-" => Ok(Some(a.vt(&num.neg()?, &vt)?)),
            "+" => Ok(Some(a.vt(&num, &vt)?)),
            "~" => Ok(Some(a.vt(&a.int(!a.int32(&num)?), &vt)?)),
            "++" | "--" => {
                let r = num.add(if op == "++" { 1i64 } else { -1i64 })?;
                let target = it(n, 3)?;
                if matches!(kind(&target)?.as_deref(), Some("name") | Some("member")) {
                    assign_to(a, &target, &a.v1(&r)?, scope)?;
                }
                Ok(Some(a.v1(&r)?))
            }
            _ => Ok(None),
        }
    })();
    match r {
        Ok(Some(x)) => Ok(x),
        Ok(None) => a.nov(&vt),
        Err(e) if err_is(py, &e, b"TVO") => a.nov(&vt),
        Err(e) => Err(e),
    }
}

fn e_assign<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let op_o = it(n, 2)?;
    let op = as_str(&op_o).unwrap_or("").to_string();
    let target = it(n, 3)?;
    let v = if op == "=" {
        ev(a, &it(n, 4)?, scope)?
    } else {
        let cur = ev(a, &target, scope)?;
        if op == "||=" || op == "&&=" || op == "??=" {
            let cc = a.c(&cur)?;
            let left = if !a.is_noval(&cc) {
                PyTuple::new(py, [a.pystr("lit"), it(n, 1)?, cc])?.into_any()
            } else {
                target.clone()
            };
            let node = PyTuple::new(py, [a.pystr("logic"), it(n, 1)?, a.pystr(&op[..op.len() - 1]), left, it(n, 4)?])?;
            let _f = a.fr()?;
            e_logic_(a, &node.into_any(), scope)?
        } else {
            let y = ev(a, &it(n, 4)?, scope)?;
            let bop = op_o.get_slice_str(-1)?;
            binop(a, &bop, &cur, &y)?
        }
    };
    if matches!(kind(&target)?.as_deref(), Some("name") | Some("member") | Some("paren")) {
        assign_to(a, &target, &v, scope)?;
    }
    Ok(v)
}

trait SliceStr<'py> {
    fn get_slice_str(&self, end: isize) -> R<B<'py>>;
}

impl<'py> SliceStr<'py> for B<'py> {
    /// self[:end] (end < 0 counts from the end)
    fn get_slice_str(&self, end: isize) -> R<B<'py>> {
        let py = self.py();
        let n = self.len()? as isize;
        let e = if end < 0 { (n + end).max(0) } else { end.min(n) };
        self.get_item(pyo3::types::PySlice::new(py, 0, e, 1))
    }
}

fn binop<'py>(a: &A<'_, 'py>, op: &B<'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    binop_(a, op, x, y)
}

fn binop_<'py>(a: &A<'_, 'py>, op_o: &B<'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let op = as_str(op_o).unwrap_or("").to_string();
    let xc = a.c(x)?;
    let yc = a.c(y)?;
    let xk = !a.is_noval(&xc);
    let yk = !a.is_noval(&yc);
    if op == "+" {
        let strish = |c: &B<'py>| is_str(c) || is_list(c) || is_dict(c);
        if xk && yk && !(strish(&xc) || strish(&yc)) {
            if let (Some(p), Some(q)) = (a.to_num(&xc)?, a.to_num(&yc)?) {
                return a.vt(&p.add(&q)?, &a.tor(&a.tags(x)?, &a.tags(y)?)?);
            }
        }
        return concat(a, &[x.clone(), y.clone()]);
    }
    if !(xk && yk) {
        return a.nov(&a.tags_of(&[x.clone(), y.clone()])?);
    }
    let tags = a.tor(&a.tags(x)?, &a.tags(y)?)?;
    let r: R<B<'py>> = (|| {
        if matches!(op.as_str(), "===" | "==" | "!==" | "!=") {
            let eq = js_eq(a, &xc, &yc)?;
            return if op == "===" || op == "==" { a.v1(&eq) } else { a.v1(&a.pbool(!eq.is_truthy()?)) };
        }
        let cmp = matches!(op.as_str(), "<" | ">" | "<=" | ">=");
        if cmp && is_str(&xc) && is_str(&yc) {
            return a.v1(&compare(&xc, &yc, &op)?);
        }
        if op == "in" || op == "instanceof" {
            return a.nov0();
        }
        let (Some(xn), Some(yn)) = (a.to_num(&xc)?, a.to_num(&yc)?) else {
            return a.nov(&tags);
        };
        match op.as_str() {
            "-" => return a.vt(&xn.sub(&yn)?, &tags),
            "*" => return a.vt(&xn.mul(&yn)?, &tags),
            "/" => {
                let r = if yn.is_truthy()? { xn.div(&yn)? } else { PyFloat::new(py, f64::NAN).into_any() };
                return a.vt(&r, &tags);
            }
            "%" => return a.vt(&g!(a, js_mod).call1((xn, yn))?, &tags),
            "**" => {
                let big = yn.abs()?.gt(1024i64)? || xn.abs()?.gt(1e15f64)?;
                if big {
                    return a.nov(&tags);
                }
                return a.vt(&xn.pow(&yn, py.None())?, &tags);
            }
            _ => {}
        }
        if cmp {
            return a.v1(&compare(&xn, &yn, &op)?);
        }
        let xi = a.int32(&xn)?;
        let yi = a.int32(&yn)?;
        let wrap = |v: i64| -> i64 {
            let m = v & 0xFFFF_FFFF;
            if m & 0x8000_0000 != 0 { m - (1i64 << 32) } else { m }
        };
        let r = match op.as_str() {
            "&" => wrap(xi & yi),
            "|" => wrap(xi | yi),
            "^" => wrap(xi ^ yi),
            "<<" => wrap(xi << (yi & 31)),
            ">>" => xi >> (yi & 31),
            ">>>" => (xi & 0xFFFF_FFFF) >> (yi & 31),
            _ => return a.nov(&tags),
        };
        a.vt(&a.int(r), &tags)
    })();
    match r {
        Err(e) if err_is(py, &e, b"TVOZ") => a.nov(&tags),
        r => r,
    }
}

fn compare<'py>(x: &B<'py>, y: &B<'py>, op: &str) -> R<B<'py>> {
    use pyo3::basic::CompareOp;
    // js.py builds {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y} first: all four comparisons run
    let lt = x.rich_compare(y, CompareOp::Lt)?;
    let gt = x.rich_compare(y, CompareOp::Gt)?;
    let le = x.rich_compare(y, CompareOp::Le)?;
    let ge = x.rich_compare(y, CompareOp::Ge)?;
    Ok(match op {
        "<" => lt,
        ">" => gt,
        "<=" => le,
        _ => ge,
    })
}

/// _js_eq(x, y)
fn js_eq<'py>(a: &A<'_, 'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    use pyo3::basic::CompareOp;
    if is_list(x) || is_dict(x) || is_list(y) || is_dict(y) {
        return Ok(a.pbool(x.is(y)));
    }
    if is_bool(x) || is_bool(y) {
        if is_bool(x) && is_bool(y) {
            return Ok(a.pbool(x.is(y)));
        }
    }
    x.rich_compare(y, CompareOp::Eq)
}

fn concat<'py>(a: &A<'_, 'py>, parts: &[B<'py>]) -> R<B<'py>> {
    let _f = a.fr()?;
    concat_(a, parts)
}

fn concat_<'py>(a: &A<'_, 'py>, parts: &[B<'py>]) -> R<B<'py>> {
    let py = a.py;
    let tags = a.tags_of(parts)?;
    let texts = PyList::empty(py);
    let mut known = true;
    let mut total = 0usize;
    for p in parts {
        let c = a.c(p)?;
        let s = if !a.is_noval(&c) { a.to_str(&c)? } else { None };
        let s = match s {
            Some(s) => s,
            None => {
                known = false;
                match a.meta(p, intern!(py, "partial"))? {
                    Some(h) if h.is_truthy()? => h,
                    _ => g!(a, ph).clone(),
                }
            }
        };
        total += s.len()?;
        texts.append(s)?;
    }
    let empty = PyString::new(py, "");
    if known {
        if total as i64 > a.max_string {
            return a.nov(&a.tor(&tags, g!(a, fs_over))?);
        }
        let s = empty.call_method1(intern!(py, "join"), (texts,))?;
        return a.vt(&s, &tags);
    }
    let hint = empty.call_method1(intern!(py, "join"), (texts,))?.get_slice_str(600)?;
    let pt = path_tags(a, &hint)?;
    let t = a.tor(&tags, &pt)?;
    a.novm(&t, &a.none(), &a.dict1(intern!(py, "partial"), &hint)?)
}

/// js._path_tags(hint) for a str: its own first test made here (empty, or no '/' or '\' and no "currentversion" in
/// hint.lower(): nothing), the rest by js.py. Only ASCII letters lower to the letters of "currentversion" alone (U+0130
/// lowers to two characters), so an ASCII case-insensitive search answers that test exactly.
fn path_tags<'py>(a: &A<'_, 'py>, hint: &B<'py>) -> R<B<'py>> {
    // a str with a lone surrogate (no UTF-8 form) goes to js.py
    if let Some(t) = hint.downcast::<PyString>().ok().and_then(|s| s.to_cow().ok()) {
        if t.is_empty() {
            return Ok(g!(a, fs_empty).clone());
        }
        let b = t.as_bytes();
        if !b.iter().any(|&c| c == b'/' || c == b'\\')
            && !b.windows(14).any(|w| w.eq_ignore_ascii_case(b"currentversion"))
        {
            return Ok(g!(a, fs_empty).clone());
        }
    }
    g!(a, path_tags).call1((hint,))
}

/// key_of(n, scope): (key, hidden) of a member node
fn key_of<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<(Option<B<'py>>, bool)> {
    let _f = a.fr()?;
    key_of_(a, n, scope)
}

fn key_of_<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<(Option<B<'py>>, bool)> {
    let py = a.py;
    let k = it(n, 3)?;
    if !it(n, 4)?.is_truthy()? || eqs(&it(&k, 0)?, "str") {
        return Ok((Some(it(&k, 2)?), it(&k, 3)?.is_truthy()?));
    }
    let v = ev(a, &k, scope)?;
    let c = a.c(&v)?;
    if is_str(&c) {
        return Ok((Some(c), true));
    }
    if is_num(&c) {
        if let Ok(f) = c.downcast::<PyFloat>() {
            let x = f.value();
            if x.is_finite() && x.trunc() == x {
                return Ok((Some(PyFloat::new(py, x).into_any().call_method0(intern!(py, "__int__"))?), false));
            }
            return Ok((Some(c), false));
        }
        if c.extract::<i64>().is_ok() {
            return Ok((Some(c), false));
        }
        // float(v.c) of a huge int: OverflowError as in js.py
        let fl = c.call_method0(intern!(py, "__float__"))?;
        let ok = fl.call_method0(intern!(py, "is_integer"))?.is_truthy()?;
        return Ok((Some(if ok { c.call_method0(intern!(py, "__int__"))? } else { c }), false));
    }
    Ok((None, true))
}

// ===================================================================================================== member access

fn member<'py>(a: &A<'_, 'py>, obj: &B<'py>, key: Option<&B<'py>>, hidden: bool, pos: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    member_(a, obj, key, hidden, pos)
}

fn member_<'py>(a: &A<'_, 'py>, obj: &B<'py>, key: Option<&B<'py>>, hidden: bool, _pos: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let hidden = hidden || a.meta(obj, intern!(py, "hidden"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false);
    let Some(key) = key else {
        return a.nov(&a.tags_of(&[obj.clone()])?);
    };
    let r = a.rf(obj)?;
    if r.is_truthy()? {
        let rs = as_str(&r).map(|s| s.to_string());
        let ks = as_str(key).map(|s| s.to_string());
        let key_is_str = is_str(key);
        if rs.as_deref() == Some("global") && key_is_str {
            let globals = a.get(intern!(py, "globals"))?;
            if let Some(v) = a.scope_vars(&globals)?.get_item(key)? {
                return Ok(v);
            }
            if g!(a, global_objects).contains(key)? {
                return Ok(obj.clone());
            }
            return a.novm(g!(a, fs_empty), key, &a.hidden_meta(hidden)?);
        }
        if rs.as_deref() == Some("process.env") {
            let _f = a.fr()?;
            return env_var(a, key);
        }
        if rs.as_deref() == Some("process") && matches!(ks.as_deref(), Some("execPath") | Some("argv0")) {
            return a.v1(&a.pystr("node"));
        }
        if !key_is_str {
            return a.nov(&a.tags(obj)?);
        }
        if matches!(rs.as_deref(), Some("exports") | Some("module.exports")) {
            let ex = a.get(intern!(py, "exports"))?;
            if ex.contains(key)? {
                return ex.get_item(key);
            }
        }
        if rs.as_deref() == Some("module") && ks.as_deref() == Some("exports") {
            let me = a.get(intern!(py, "module_exports"))?;
            if !me.is_none() {
                return Ok(me);
            }
        }
        if ks.as_deref() == Some("default") {
            return Ok(obj.clone());
        }
        if ks.as_deref() == Some("constructor") && (g!(a, func_globals).contains(&r)? || g!(a, exec_refs).contains(&r)?) {
            return a.novm(g!(a, fs_empty), &a.pystr("Function"), &a.hidden_meta(hidden)?);
        }
        let full0 = r.add(".")?.add(key)?;
        let full = g!(a, aliases).call_method1(intern!(py, "get"), (&full0, &full0))?;
        if eqs(&full, "process.env") {
            return a.novm(g!(a, fs_secret), &full, &a.none());
        }
        return a.novm(&a.tags(obj)?, &full, &a.hidden_meta(hidden)?);
    }
    let f = a.meta(obj, intern!(py, "fn"))?;
    if f.is_some() || a.meta(obj, intern!(py, "cls"))?.is_some() {
        let ks = as_str(key);
        if ks == Some("constructor") {
            return a.novm(g!(a, fs_empty), &a.pystr("Function"), &a.hidden_meta(hidden)?);
        }
        if matches!(ks, Some("call") | Some("apply") | Some("bind")) {
            let t = PyTuple::new(py, [obj.clone(), key.clone()])?.into_any();
            return a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(py, "bound"), &t)?);
        }
        let methods = match a.meta(obj, intern!(py, "methods"))? {
            Some(m) if m.is_truthy()? => m,
            _ => PyDict::new(py).into_any(),
        };
        if methods.contains(key)? {
            return methods.get_item(key);
        }
        return a.nov(&a.tags(obj)?);
    }
    let c = a.c(obj)?;
    let recv_meta = |a: &A<'_, 'py>, tags: &B<'py>| -> R<B<'py>> {
        let m = PyDict::new(py);
        m.set_item(intern!(py, "recv"), obj)?;
        m.set_item(intern!(py, "name"), key)?;
        a.novm(tags, &a.none(), &m.into_any())
    };
    if let Ok(d) = c.downcast::<PyDict>() {
        if let Some(v) = d.get_item(key)? {
            return Ok(v);
        }
        if eqs(key, "constructor") {
            return a.novm(g!(a, fs_empty), &a.pystr("Object"), &a.none());
        }
        return recv_meta(a, &a.tags(obj)?);
    }
    let cl = is_list(&c);
    let cs = is_str(&c);
    if cl || cs || c.is_instance_of::<PyBytes>() || c.is_instance_of::<PyByteArray>() {
        if eqs(key, "length") {
            return a.vt(&a.int(c.len()? as i64), &a.tags(obj)?);
        }
        if key.is_instance_of::<PyInt>() {
            let n = c.len()? as i64;
            let k: Option<i64> = key.extract().ok();
            // 0 <= key < len(c)
            let inside = match k {
                Some(k) => 0 <= k && k < n,
                None => false,                          // a huge int: outside
            };
            if inside {
                let x = c.get_item(key)?;
                if cl {
                    return Ok(x);
                }
                return a.vt(&x, &a.tags(obj)?);
            }
        }
        if eqs(key, "constructor") {
            return a.novm(g!(a, fs_empty), &a.pystr(if cs { "String" } else { "Array" }), &a.none());
        }
        return recv_meta(a, &a.tags(obj)?);
    }
    let kind = a.meta(obj, intern!(py, "obj"))?;
    let ks = kind.as_ref().and_then(|k| as_str(k).map(|s| s.to_string()));
    if ks.as_deref() == Some("child") && matches!(as_str(key), Some("stdout") | Some("stderr") | Some("stdin")) {
        let m = PyDict::new(py);
        m.set_item(intern!(py, "obj"), "childio")?;
        m.set_item(intern!(py, "child"), obj)?;
        m.set_item(intern!(py, "io"), key)?;
        return a.novm(&a.tags(obj)?, &a.none(), &m.into_any());
    }
    if ks.as_deref() == Some("res") {
        return a.nov(&a.tor(&a.tags(obj)?, g!(a, fs_net))?);
    }
    recv_meta(a, &a.tsub(&a.tags(obj)?, g!(a, fs_credauto))?)
}

fn env_var<'py>(a: &A<'_, 'py>, key: &B<'py>) -> R<B<'py>> {
    if !is_str(key) {
        return a.nov(g!(a, fs_secret_env));
    }
    if let Some(v) = g!(a, env_home).downcast::<PyDict>()?.get_item(key)? {
        return a.v1(&v);
    }
    if g!(a, env_sysinfo).contains(key)? {
        return a.nov(g!(a, fs_sysinfo));
    }
    if g!(a, is_secret_env).call1((key,))?.is_truthy()? {
        return a.nov(g!(a, fs_secret_env));
    }
    a.nov(g!(a, fs_env))
}

// ============================================================================================================= calls

fn make_func<'py>(a: &A<'_, 'py>, node: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    make_func_(a, node, scope)
}

/// a new instance of a __slots__ class with its slots set (the objects given, owned references taken): what calling
/// the class does when its __init__ only stores these (js.Func, js.Scope); None when the layout was not measured
fn new_slotted<'py>(py: Python<'py>, tp: &Py<PyAny>, slots: &[(isize, &B<'py>)]) -> R<B<'py>> {
    unsafe {
        let o = ffi::PyType_GenericAlloc(tp.as_ptr() as *mut ffi::PyTypeObject, 0);
        if o.is_null() {
            return Err(PyErr::fetch(py));
        }
        for (off, v) in slots {
            ffi::Py_INCREF(v.as_ptr());
            *((o as *mut u8).offset(*off) as *mut *mut ffi::PyObject) = v.as_ptr();
        }
        Ok(Bound::from_owned_ptr(py, o))
    }
}

/// Func(node, scope): node, scope, name = node[2], calls = 0
fn new_func<'py>(a: &A<'_, 'py>, node: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    if let (Some(o), Some(no)) = (a.e.fslots, a.e.fname) {
        if let Ok(t) = node.downcast::<PyTuple>() {
            if t.len() > 2 {
                let name = t.get_item(2)?;
                let zero = 0i64.into_pyobject(py)?.into_any();
                return new_slotted(py, &a.e.func_type, &[(o[0], node), (o[1], scope), (no, &name), (o[2], &zero)]);
            }
        }
    }
    g!(a, func_type).call1((node, scope))
}

/// Scope(parent): vars = {}, parent
fn new_scope<'py>(a: &A<'_, 'py>, parent: &B<'py>) -> R<B<'py>> {
    if let Some(o) = a.e.sslots {
        let vars = PyDict::new(a.py).into_any();
        return new_slotted(a.py, &a.e.scope_type, &[(o[0], &vars), (o[1], parent)]);
    }
    g!(a, scope_type).call1((parent,))
}

/// js_exact.try_call's own first test, made here: True when it would give None at once (the package's exact steps are
/// used up, or this function gave up FAILS_PER_FUNC times) - then neither the frames nor the call are needed
fn exact_closed<'py>(a: &A<'_, 'py>, nid: &B<'py>) -> R<bool> {
    let py = a.py;
    let ex = g!(a, exact);
    let steps = match a.ctx.getattr(intern!(py, "exact_steps")) {
        Ok(v) => v,
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) => 0i64.into_pyobject(py)?.into_any(),
        Err(e) => return Err(e),
    };
    if steps.ge(ex.getattr(intern!(py, "PACKAGE_STEPS"))?)? {
        return Ok(true);
    }
    let fails = a.an.getattr(intern!(py, "exact_fails"))?.call_method1(intern!(py, "get"), (nid, 0i64))?;
    fails.ge(ex.getattr(intern!(py, "FAILS_PER_FUNC"))?)
}

fn make_func_<'py>(a: &A<'_, 'py>, node: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let f = new_func(a, node, scope)?;
    a.get(intern!(a.py, "funcs"))?.call_method1(intern!(a.py, "append"), (&f,))?;
    func_val(a, &f)
}

fn func_val<'py>(a: &A<'_, 'py>, f: &B<'py>) -> R<B<'py>> {
    a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(a.py, "fn"), f)?)
}

fn e_new<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let callee = ev(a, &it(n, 2)?, scope)?;
    let args = eval_args(a, &it(n, 3)?, scope)?;
    let cls = a.meta(&callee, intern!(py, "cls"))?;
    let methods = a.meta(&callee, intern!(py, "methods"))?;
    if cls.is_some() || methods.is_some() {
        let m = match methods {
            Some(m) if m.is_truthy()? => m,
            _ => PyDict::new(py).into_any(),
        };
        let inst = a.v1(&py.get_type::<PyDict>().call1((m,))?)?;
        if let Some(cls) = cls {
            let f = a.meta(&cls, intern!(py, "fn"))?;
            invoke(a, f.as_ref(), &args, Some(&inst), false)?;
        }
        return Ok(inst);
    }
    apply(a, &callee, &args, None, n, true)
}

/// _callee_name(n): the plain name a call goes to
fn callee_name<'py>(n: &B<'py>) -> R<Option<B<'py>>> {
    let mut n = n.clone();
    loop {
        let k = it(&n, 0)?;
        if eqs(&k, "paren") {
            n = it(&n, 2)?;
        } else if eqs(&k, "seq") {
            n = it(&n, 2)?.get_item(-1)?;
        } else {
            break;
        }
    }
    let k = it(&n, 0)?;
    if eqs(&k, "name") {
        return Ok(Some(it(&n, 2)?));
    }
    if eqs(&k, "member") && !it(&n, 4)?.is_truthy()? {
        return Ok(Some(it(&it(&n, 3)?, 2)?));
    }
    Ok(None)
}

fn e_call<'py>(a: &A<'_, 'py>, n: &B<'py>, scope: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let callee = it(n, 2)?;
    let mut recv: Option<B<'py>> = None;
    let fnv;
    if eqs(&it(&callee, 0)?, "member") {
        let r = ev(a, &it(&callee, 2)?, scope)?;
        let (key, hidden) = key_of(a, &callee, scope)?;
        fnv = member(a, &r, key.as_ref(), hidden, &it(&callee, 1)?)?;
        recv = Some(r);
    } else {
        let mut f = ev(a, &callee, scope)?;
        if eqs(&it(&callee, 0)?, "paren") && eqs(&it(&it(&callee, 2)?, 0)?, "seq") && eqs(&a.rf(&f)?, "eval") {
            f = a.with_meta(&f, intern!(py, "indirect"), &a.pbool(true))?;
        }
        fnv = f;
    }
    let args = eval_args(a, &it(n, 3)?, scope)?;
    let helper = {
        let _f = a.fr()?;
        callee_name(&callee)?
    };
    if let Some(h) = &helper {
        if g!(a, interop).contains(h)? && !args.is_empty() {
            let a0 = &args[0];
            let local = a.meta(a0, intern!(py, "local"))?;
            if a.rf(a0)?.is_truthy()? || local.map(|l| l.is_truthy()).transpose()?.unwrap_or(false) {
                return Ok(a0.clone());
            }
        }
        if eqs(h, "__createBinding") && args.len() > 2 && matches!(as_str(&a.rf(&args[0])?), Some("exports") | Some("module.exports")) {
            let key = if args.len() > 3 && a.known(&args[3])? { &args[3] } else { &args[2] };
            let kc = a.c(key)?;
            if is_str(&kc) {
                let m = member(a, &args[1], Some(&kc), false, &it(n, 1)?)?;
                a.get(intern!(py, "exports"))?.set_item(&kc, m)?;
            }
            return a.undef();
        }
    }
    apply(a, &fnv, &args, recv.as_ref(), n, false)
}

fn eval_args<'py>(a: &A<'_, 'py>, nodes: &B<'py>, scope: &B<'py>) -> R<Vec<B<'py>>> {
    let _f = a.fr()?;
    eval_args_(a, nodes, scope)
}

fn eval_args_<'py>(a: &A<'_, 'py>, nodes: &B<'py>, scope: &B<'py>) -> R<Vec<B<'py>>> {
    let mut out = Vec::new();
    for x in nodes.try_iter()? {
        let x = x?;
        if eqs(&it(&x, 0)?, "spread") {
            let v = ev(a, &it(&x, 2)?, scope)?;
            let c = a.c(&v)?;
            if let Ok(l) = c.downcast::<PyList>() {
                out.extend(l.iter().take(1000));
            } else {
                out.push(a.nov(&a.tags_of(&[v])?)?);
            }
        } else {
            out.push(ev(a, &x, scope)?);
        }
    }
    Ok(out)
}

/// js_exact.simple_arg(v, _meta)
fn simple_arg<'py>(a: &A<'_, 'py>, v: &B<'py>) -> R<bool> {
    if a.meta(v, intern!(a.py, "fn"))?.is_some() {
        return Ok(true);
    }
    let c = a.c(v)?;
    if a.is_noval(&c) {
        return Ok(false);
    }
    if let Ok(l) = c.downcast::<PyList>() {
        if l.len() > 4096 {
            return Ok(false);
        }
        for x in l.iter().take(64) {
            if !a.is_val(&x)? {
                return Ok(false);
            }
            let xc = a.c(&x)?;
            if a.is_noval(&xc) || is_list(&xc) || is_dict(&xc) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    Ok(!is_dict(&c))
}

fn invoke<'py>(a: &A<'_, 'py>, f: Option<&B<'py>>, args: &[B<'py>], this: Option<&B<'py>>, leftover: bool) -> R<B<'py>> {
    let _f = a.fr()?;
    invoke_(a, f, args, this, leftover)
}

fn invoke_<'py>(a: &A<'_, 'py>, f: Option<&B<'py>>, args: &[B<'py>], this: Option<&B<'py>>, leftover: bool) -> R<B<'py>> {
    let py = a.py;
    let Some(f) = f else {
        return Ok(a.unknown());
    };
    let node = a.fget(&f, 0, intern!(py, "node"))?;
    let nid = (node.as_ptr() as usize).into_pyobject(py)?.into_any();
    let reached = a.get(intern!(py, "reached"))?;
    if !leftover && this.is_none() {
        let mut all = true;
        for x in args {
            if !simple_arg(a, x)? {
                all = false;
                break;
            }
        }
        if all && !exact_closed(a, &nid)? {
            let tc = g!(a, try_call);
            let fl = PyList::new(py, args)?.into_any();
            // an exact run can recurse as deep as the limit allows (a default parameter calling its own function):
            // it gets the frames js.py would have below it, wherever the walk is
            let r = a.padded(tc, vec![a.an.clone(), f.clone(), fl])?;
            if !r.is_none() {
                reached.call_method1(intern!(py, "add"), (&nid,))?;
                return Ok(r);
            }
        }
    }
    let stack = a.get(intern!(py, "stack"))?;
    if !leftover {
        let calls: i64 = a.fget(&f, 2, intern!(py, "calls"))?.extract()?;
        if stack.contains(f)? || stack.len()? as i64 >= a.call_depth_limit || calls > 24 {
            return a.nov(&a.tags_of(args)?);
        }
    }
    let calls = a.fget(&f, 2, intern!(py, "calls"))?.add(1i64)?;
    f.setattr(intern!(py, "calls"), calls)?;
    reached.call_method1(intern!(py, "add"), (&nid,))?;
    let sc = new_scope(a, &a.fget(&f, 1, intern!(py, "scope"))?)?;
    let vars = a.scope_vars(&sc)?;
    vars.set_item("arguments", a.v1(&PyList::new(py, args)?.into_any())?)?;
    if let Some(t) = this {
        vars.set_item("this", t)?;
    }
    for (i, p) in it(&node, 3)?.try_iter()?.enumerate() {
        let p = p?;
        if eqs(&it(&p, 0)?, "prest") {
            let rest = if i < args.len() { &args[i..] } else { &[] };
            bind(a, &it(&p, 1)?, &a.v1(&PyList::new(py, rest)?.into_any())?, &sc, true)?;
            break;
        }
        let v = if i < args.len() { args[i].clone() } else { a.undef()? };
        bind(a, &p, &v, &sc, true)?;
    }
    let name = it(&node, 2)?;
    if name.is_truthy()? && !it(&node, 4)?.is_none() && !vars.contains(&name)? {
        let fv = {
            let _f = a.fr()?;
            func_val(a, f)?
        };
        vars.call_method1(intern!(py, "setdefault"), (&name, fv))?;
    }
    stack.call_method1(intern!(py, "append"), (f,))?;
    let returns = a.get(intern!(py, "returns"))?;
    let mine = PyList::empty(py);
    returns.call_method1(intern!(py, "append"), (&mine,))?;
    let saved = a.get(intern!(py, "cur_scope"))?;
    a.d.set_item(intern!(py, "cur_scope"), &sc)?;
    let body: R<Vec<B<'py>>> = (|| {
        let expr = it(&node, 5)?;
        if !expr.is_none() {
            Ok(vec![ev(a, &expr, &sc)?])
        } else {
            let stmts = it(&node, 4)?;
            hoist(a, &stmts, &sc)?;
            exec_list(a, &stmts, &sc)?;
            let rv = returns.get_item(-1)?;
            seq_vec(&rv)
        }
    })();
    // finally
    let p1 = stack.call_method0(intern!(py, "pop"));
    let p2 = returns.call_method0(intern!(py, "pop"));
    let p3 = a.d.set_item(intern!(py, "cur_scope"), saved);
    let rv = body?;
    p1?;
    p2?;
    p3?;
    if rv.is_empty() {
        return a.undef();
    }
    if rv.len() == 1 {
        return Ok(rv[0].clone());
    }
    let mut out = rv[0].clone();
    for v in rv.iter().skip(1).take(4) {
        out = alts(a, &out, v)?;
    }
    Ok(out)
}

fn callback<'py>(a: &A<'_, 'py>, v: &B<'py>, args: &[B<'py>]) -> R<Option<B<'py>>> {
    let _f = a.fr()?;
    callback_(a, v, args)
}

fn callback_<'py>(a: &A<'_, 'py>, v: &B<'py>, args: &[B<'py>]) -> R<Option<B<'py>>> {
    match a.meta(v, intern!(a.py, "fn"))? {
        Some(f) => Ok(Some(invoke(a, Some(&f), args, None, false)?)),
        None => Ok(None),
    }
}

fn run_callbacks<'py>(a: &A<'_, 'py>, args: &[B<'py>], cb: &[B<'py>]) -> R<()> {
    let _f = a.fr()?;
    run_callbacks_(a, args, cb)
}

fn run_callbacks_<'py>(a: &A<'_, 'py>, args: &[B<'py>], cb: &[B<'py>]) -> R<()> {
    let k = intern!(a.py, "fn");
    for x in args {
        if a.meta(x, k)?.is_some() {
            callback(a, x, cb)?;
        } else {
            let c = a.c(x)?;
            if let Ok(d) = c.downcast::<PyDict>() {
                let vals: Vec<B> = d.values().iter().take(20).collect();
                for y in vals {
                    if a.meta(&y, k)?.is_some() {
                        callback(a, &y, cb)?;
                    }
                }
            }
        }
    }
    Ok(())
}

const SRC_REFS: &[&str] = &["process.cwd", "JSON.stringify", "String", "Object.keys", "Object.values", "Object.entries",
    "Object.assign", "Array.from", "Object.fromEntries", "console.log", "console.error", "console.warn", "console.info",
    "console.debug"];
const DEC_REFS: &[&str] = &["atob", "btoa", "decodeURIComponent", "decodeURI", "unescape", "encodeURIComponent", "encodeURI",
    "escape", "String.fromCharCode", "String.fromCodePoint", "parseInt", "Number.parseInt", "Number", "parseFloat",
    "Number.parseFloat", "Buffer.from", "Buffer", "Buffer.alloc", "Uint8Array", "Uint8Array.from", "TextEncoder",
    "Buffer.concat", "TextDecoder", "JSON.parse"];
const NET_REFS: &[&str] = &["fetch", "undici.fetch", "WebSocket", "ws", "ws.WebSocket", "XMLHttpRequest"];
const TIMER_REFS: &[&str] = &["setTimeout", "setInterval", "setImmediate", "queueMicrotask", "process.nextTick", "Promise",
    "process.on", "process.once", "process.addListener"];
const VM_METHS: &[&str] = &["runInNewContext", "runInThisContext", "runInContext", "Script", "compileFunction",
    "SourceTextModule"];
const OBJ_METHODS: &[&str] = &["on", "once", "addListener", "addEventListener", "then", "catch", "finally", "pipe", "write",
    "end", "send", "connect", "update", "final", "decode", "open", "setRequestHeader"];

fn apply<'py>(a: &A<'_, 'py>, fnv: &B<'py>, args: &[B<'py>], recv: Option<&B<'py>>, n: &B<'py>, new: bool) -> R<B<'py>> {
    let _f = a.fr()?;
    apply_(a, fnv, args, recv, n, new)
}

fn apply_<'py>(a: &A<'_, 'py>, fnv: &B<'py>, args: &[B<'py>], recv: Option<&B<'py>>, n: &B<'py>, new: bool) -> R<B<'py>> {
    let py = a.py;
    let _pos = it(n, 1)?;
    if let Some(f) = a.meta(fnv, intern!(py, "fn"))? {
        let this = match recv {
            Some(r) if a.is_val(r)? && is_dict(&a.c(r)?) => Some(r),
            _ => None,
        };
        return invoke(a, Some(&f), args, this, false);
    }
    let mut bound = a.meta(fnv, intern!(py, "bound"))?;
    let r = a.rf(fnv)?;
    if bound.is_none() && r.is_truthy()? {
        let parts = r.call_method1(intern!(py, "rsplit"), (".", 1))?;
        if parts.len()? == 2 {
            let how = parts.get_item(1)?;
            if matches!(as_str(&how), Some("call") | Some("apply") | Some("bind")) {
                let head = parts.get_item(0)?;
                let target_ref = g!(a, aliases).call_method1(intern!(py, "get"), (&head, &head))?;
                let t = a.novm(g!(a, fs_empty), &target_ref, &a.vmeta(&fnv)?)?;
                bound = Some(PyTuple::new(py, [t, how])?.into_any());
            }
        }
    }
    if let Some(b) = bound {
        let target = b.get_item(0)?;
        let how = b.get_item(1)?;
        if b.len()? != 2 {
            return Err(PyValueError::new_err("unpack"));
        }
        if eqs(&how, "call") {
            let rest = if args.len() > 1 { &args[1..] } else { &[] };
            return apply(a, &target, rest, None, n, false);
        }
        if eqs(&how, "apply") {
            let rest: Vec<B> = if args.len() > 1 {
                match a.c(&args[1])?.downcast::<PyList>() {
                    Ok(l) => l.iter().collect(),
                    Err(_) => vec![],
                }
            } else {
                vec![]
            };
            return apply(a, &target, &rest, None, n, false);
        }
        return Ok(target);
    }
    if r.is_truthy()? {
        let got = if as_str(&r).is_some() {
            call_ref(a, fnv, args, n, new)?
        } else {
            let al = PyList::new(py, args)?.into_any();
            let x = a.py_method(intern!(py, "call_ref"), vec![fnv.clone(), al, n.clone(), a.pbool(new)])?;
            if x.is_none() { None } else { Some(x) }
        };
        if let Some(x) = got {
            return Ok(x);
        }
    }
    if let Some(rv) = recv {
        if let Some(x) = call_method(a, rv, n, args, fnv)? {
            return Ok(x);
        }
    }
    // an unknown function: its callbacks run now, its result carries what went in
    let at = a.tags_of(args)?;
    let mut tags = match recv {
        Some(rv) => a.tor(&a.tsub(&a.tags_of(&[rv.clone()])?, g!(a, fs_opaque))?, &at)?,
        None => at,
    };
    tags = a.tsub(&tags, g!(a, fs_credauto))?;
    if !args.is_empty() {
        let mut all_lit = true;
        let mut any_blob = false;
        for x in args {
            let c = a.c(x)?;
            let ok = !a.is_noval(&c) && (is_str(&c) || c.is_instance_of::<PyInt>() || c.is_instance_of::<PyFloat>()
                || c.is_instance_of::<PyBytes>() || is_list(&c));
            if !ok {
                all_lit = false;
                break;
            }
        }
        if all_lit {
            for x in args {
                let c = a.c(x)?;
                if ((is_str(&c) || c.is_instance_of::<PyBytes>()) && c.len()? >= 24) || (is_list(&c) && c.len()? >= 16) {
                    any_blob = true;
                    break;
                }
            }
        }
        if all_lit && any_blob {
            let rk = match recv {
                None => true,
                Some(rv) => a.known(rv)?,
            };
            if rk {
                tags = a.tor(&tags, g!(a, fs_opaque))?;
            }
        }
    }
    let callee = if len_of(n)? > 2 { Some(it(n, 2)?) } else { None };
    let mut name: Option<B> = None;
    if recv.is_some() {
        if let Some(cl) = &callee {
            if cl.is_instance_of::<PyTuple>() && eqs(&it(cl, 0)?, "member") {
                let k = it(cl, 3)?;
                if k.is_instance_of::<PyTuple>() && eqs(&it(&k, 0)?, "str") {
                    name = Some(it(&k, 2)?);
                }
            }
        }
    }
    if let Some(nm) = &name {
        if matches!(as_str(nm), Some("map") | Some("flatMap")) && !args.is_empty() && a.meta(&args[0], intern!(py, "fn"))?.is_some() {
            let r = callback(a, &args[0], &[a.nov(&tags)?, a.nov0()?])?;
            let t = match r {
                Some(r) if a.is_val(&r)? => a.tags_of(&[r])?,
                _ => g!(a, fs_empty).clone(),
            };
            return a.nov(&t);
        }
    }
    let u = a.nov(&tags)?;
    run_callbacks(a, args, &[u.clone(), u])?;
    a.nov(&tags)
}

fn require<'py>(a: &A<'_, 'py>, a0: &B<'py>) -> R<B<'py>> {
    let _f = a.fr()?;
    let py = a.py;
    let c = a.c(a0)?;
    let name = if a.is_noval(&c) {
        None
    } else if is_str(&c) {
        Some(c)
    } else {
        let s = a0.call_method0(intern!(py, "s"))?;
        if s.is_none() { None } else { Some(s) }
    };
    let Some(name) = name else {
        return a.nov(&a.tags_of(&[a0.clone()])?);
    };
    let dots = PyTuple::new(py, [".", "/"])?;
    if name.call_method1(intern!(py, "startswith"), (dots,))?.is_truthy()? {
        return a.novm(g!(a, fs_local), &a.none(), &a.dict1(intern!(py, "local"), &name)?);
    }
    let m = g!(a, mod_name).call1((name,))?;
    a.novm(g!(a, fs_empty), &m, &a.none())
}

fn call_ref<'py>(a: &A<'_, 'py>, fnv: &B<'py>, args: &[B<'py>], n: &B<'py>, new: bool) -> R<Option<B<'py>>> {
    let _f = a.fr()?;
    let py = a.py;
    let r = a.rf(fnv)?;
    let rs = as_str(&r).unwrap_or("").to_string();
    let pos = it(n, 1)?;
    let hidden = a.meta(fnv, intern!(py, "hidden"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false);
    let a0 = if !args.is_empty() { args[0].clone() } else { a.undef()? };
    let a1 = if args.len() > 1 { args[1].clone() } else { a.undef()? };
    let (head, meth) = match rs.rfind('.') {
        Some(i) => (rs[..i].to_string(), rs[i + 1..].to_string()),
        None => (String::new(), rs.clone()),
    };
    let meth_o = a.pystr(&meth);
    let is_proc = head == "child_process" && g!(a, proc_methods).contains(&meth_o)?;
    if hidden && (g!(a, exec_refs).contains(&r)? || is_proc) {
        a.py_method(intern!(py, "emit"), vec![a.pystr("hidden_call"), pos.clone()])?;
    }
    let al = || PyList::new(py, args).map(|l| l.into_any());
    if rs == "import" {
        let analyzer = g!(a, analyzer);
        let f = analyzer.getattr(intern!(py, "import_code"))?;
        if a.padded(&f, vec![a.an.clone(), a0.clone(), pos.clone()])?.is_truthy()? {
            return Ok(Some(a.nov(&a.tags_of(&[a0])?)?));
        }
    }
    if rs == "require" || rs == "import" {
        let rv = require(a, &a0)?;
        let mut literal = false;
        if len_of(n)? > 3 {
            let al = it(n, 3)?;
            if is_list(&al) && al.is_truthy()? {
                let first = al.get_item(0)?;
                literal = eqs(&it(&first, 0)?, "str") && !it(&first, 3)?.is_truthy()?;
            }
        }
        if (hidden || !literal) && a.rf(&rv)?.is_truthy()? {
            return Ok(Some(a.with_meta(&rv, intern!(py, "hidden"), &a.pbool(true))?));
        }
        return Ok(Some(rv));
    }
    let exec_code = |v: &B<'py>, se: bool| -> R<B<'py>> {
        let f = g!(a, analyzer).getattr(intern!(py, "exec_code"))?;
        a.padded(&f, vec![a.an.clone(), v.clone(), pos.clone(), a.pbool(se)])
    };
    if rs == "eval" {
        let ind = a.meta(fnv, intern!(py, "indirect"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false);
        return Ok(Some(exec_code(&a0, !ind)?));
    }
    if rs == "Function" || rs == "Function.prototype.constructor" || rs.ends_with(".constructor.constructor") {
        let body = match args.last() {
            Some(b) => b.clone(),
            None => a.v1(&a.pystr(""))?,
        };
        exec_code(&body, false)?;
        return Ok(Some(a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(py, "fn"), &a.none())?)?));
    }
    if head == "vm" && VM_METHS.contains(&meth.as_str()) {
        exec_code(&a0, false)?;
        return Ok(Some(a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(py, "obj"), &a.pystr("vmscript"))?)?));
    }
    if is_proc {
        let f = g!(a, analyzer).getattr(intern!(py, "run_process"))?;
        return Ok(Some(a.padded(&f, vec![a.an.clone(), meth_o, al()?, pos.clone()])?));
    }
    if TIMER_REFS.contains(&rs.as_str()) {
        if rs == "Promise" {
            let noop = a.novm(g!(a, fs_empty), &a.none(), &a.dict1(intern!(py, "fn"), &a.none())?)?;
            run_callbacks(a, args, &[noop.clone(), noop])?;
            return Ok(Some(a.nov0()?));
        }
        let u = a.nov0()?;
        run_callbacks(a, args, &[u.clone(), u])?;
        return Ok(Some(a.nov0()?));
    }
    let list_c = |v: &B<'py>| -> R<Vec<B<'py>>> {
        Ok(match a.c(v)?.downcast::<PyList>() {
            Ok(l) => l.iter().collect(),
            Err(_) => vec![],
        })
    };
    if rs == "Reflect.apply" {
        let rest = if args.len() > 2 { list_c(&args[2])? } else { vec![] };
        return Ok(Some(apply(a, &a0, &rest, None, n, false)?));
    }
    if rs == "Reflect.construct" {
        let rest = list_c(&a1)?;
        return Ok(Some(apply(a, &a0, &rest, None, n, true)?));
    }
    let _ = new;
    let hm = || -> R<Vec<B<'py>>> { Ok(vec![r.clone(), a.pystr(&head), meth_o.clone(), al()?]) };
    if head == "os" || SRC_REFS.contains(&rs.as_str()) {
        let mut v = hm()?;
        v.push(pos.clone());
        let x = a.py_method(intern!(py, "call_source"), v)?;
        if !x.is_none() {
            return Ok(Some(x));
        }
    }
    if DEC_REFS.contains(&rs.as_str()) || head == "zlib" || head == "crypto" {
        let x = a.py_method(intern!(py, "call_decoder"), hm()?)?;
        if !x.is_none() {
            return Ok(Some(x));
        }
    }
    if matches!(head.as_str(), "fs" | "fs.promises" | "fs-extra" | "graceful-fs" | "path") || rs == "fs" {
        let mut v = hm()?;
        v.push(pos.clone());
        let x = a.py_method(intern!(py, "call_fs"), v)?;
        if !x.is_none() {
            return Ok(Some(x));
        }
    }
    let modn = rs.split('.').next().unwrap_or("").to_string();
    if g!(a, http_mods).contains(a.pystr(&head))? || NET_REFS.contains(&rs.as_str()) || g!(a, client_mods).contains(a.pystr(&modn))?
        || matches!(head.as_str(), "dns" | "dns.promises" | "net" | "tls" | "dgram")
    {
        let mut v = hm()?;
        v.push(pos.clone());
        v.push(n.clone());
        let x = a.py_method(intern!(py, "call_net"), v)?;
        if !x.is_none() {
            return Ok(Some(x));
        }
    }
    Ok(None)
}

fn call_method<'py>(a: &A<'_, 'py>, recv: &B<'py>, n: &B<'py>, args: &[B<'py>], fnv: &B<'py>) -> R<Option<B<'py>>> {
    let _f = a.fr()?;
    let py = a.py;
    let callee = it(n, 2)?;
    if !eqs(&it(&callee, 0)?, "member") {
        return Ok(None);
    }
    let k = it(&callee, 3)?;
    let name = if !it(&callee, 4)?.is_truthy()? || eqs(&it(&k, 0)?, "str") {
        let x = it(&k, 2)?;
        if x.is_none() { None } else { Some(x) }
    } else {
        a.meta(fnv, intern!(py, "name"))?
    };
    let Some(name) = name else {
        return Ok(None);
    };
    let c = a.c(recv)?;
    let kind = a.meta(recv, intern!(py, "obj"))?.unwrap_or_else(|| a.none());
    let pos = it(n, 1)?;
    let ns = as_str(&name).map(|s| s.to_string());
    let al = || PyList::new(py, args).map(|l| l.into_any());
    if ns.as_deref().map(|s| OBJ_METHODS.contains(&s)).unwrap_or(false) {
        let r = a.py_method(intern!(py, "object_method"), vec![recv.clone(), kind, name.clone(), al()?, pos])?;
        if !r.is_none() {
            return Ok(Some(r));
        }
    }
    let which = if is_str(&c) {
        Some(intern!(py, "str_method"))
    } else if is_list(&c) {
        Some(intern!(py, "list_method"))
    } else if c.is_instance_of::<PyBytes>() || c.is_instance_of::<PyByteArray>() {
        Some(intern!(py, "bytes_method"))
    } else {
        None
    };
    if let Some(m) = which {
        let r = a.py_method(m, vec![recv.clone(), name, al()?])?;
        return Ok(if r.is_none() { None } else { Some(r) });
    }
    if is_num(&c) && ns.as_deref() == Some("toString") {
        let radix = match args.first() {
            Some(a0) => {
                let ac = a.c(a0)?;
                if !a.is_noval(&ac) && !a.is_undef(&ac) {
                    match a.to_num(&ac)? {
                        Some(x) if x.is_truthy()? => py.get_type::<PyInt>().call1((x,))?,
                        _ => a.int(10),
                    }
                } else {
                    a.int(10)
                }
            }
            None => a.int(10),
        };
        return Ok(Some(a.vt(&g!(a, radix).call1((c, radix))?, &a.tags(recv)?)?));
    }
    if a.meta(recv, intern!(py, "buf"))?.map(|v| v.is_truthy()).transpose()?.unwrap_or(false) && ns.as_deref() == Some("toString") {
        return Ok(Some(a.nov(&a.tags(recv)?)?));
    }
    Ok(None)
}

// ======================================================================================================== statements

fn exec<'py>(a: &A<'_, 'py>, s: &B<'py>, scope: &B<'py>) -> R<()> {
    let _f = a.fr()?;
    exec_(a, s, scope)
}

fn exec_<'py>(a: &A<'_, 'py>, s: &B<'py>, scope: &B<'py>) -> R<()> {
    let py = a.py;
    {
        let _f = a.fr()?;                              // step()
        a.step()?;
    }
    let k = it(s, 0)?;
    let ks = as_str(&k).unwrap_or("");
    match ks {
        "expr" => {
            ev(a, &it(s, 2)?, scope)?;
        }
        "var" => {
            for d in it(s, 2)?.try_iter()? {
                let d = d?;
                let (pat, init) = unpack2(&d)?;
                let v = if !init.is_none() { ev(a, &init, scope)? } else { a.undef()? };
                bind(a, &pat, &v, scope, true)?;
            }
        }
        "block" => {
            let b = it(s, 2)?;
            hoist(a, &b, scope)?;
            exec_list(a, &b, scope)?;
        }
        "if" => {
            ev(a, &it(s, 2)?, scope)?;
            exec(a, &it(s, 3)?, scope)?;
            let e = it(s, 4)?;
            if !e.is_none() {
                exec(a, &e, scope)?;
            }
        }
        "loop" => {
            let init = it(s, 2)?;
            if !init.is_none() {
                exec(a, &init, scope)?;
            }
            let test = it(s, 3)?;
            if !test.is_none() {
                ev(a, &test, scope)?;
            }
            exec(a, &it(s, 5)?, scope)?;
            let upd = it(s, 4)?;
            if !upd.is_none() {
                ev(a, &upd, scope)?;
            }
        }
        "forof" => {
            let itv = ev(a, &it(s, 4)?, scope)?;
            let c = a.c(&itv)?;
            let mut items: Option<B> = None;
            if eqs(&it(s, 2)?, "of") {
                if is_list(&c) {
                    items = Some(c.clone());
                } else if is_str(&c) && c.len()? <= 1000 {
                    let t = a.tags(&itv)?;
                    let l = PyList::empty(py);
                    for ch in c.try_iter()? {
                        l.append(a.vt(&ch?, &t)?)?;
                    }
                    items = Some(l.into_any());
                }
            } else if let Ok(d) = c.downcast::<PyDict>() {
                let l = PyList::empty(py);
                for key in d.keys() {
                    l.append(a.v1(&key)?)?;
                }
                items = Some(l.into_any());
            }
            let pat = it(s, 3)?;
            let body = it(s, 5)?;
            let go = match &items {
                Some(l) => {
                    let n = l.len()? as i64;
                    n > 0 && a.iters()? + n <= a.max_iter && n <= 64
                }
                None => false,
            };
            if go {
                let l = items.unwrap();
                let mut i = 0usize;
                while i < l.len()? && i < 64 {
                    a.set_iters(a.iters()? + 1)?;
                    bind(a, &pat, &l.get_item(i)?, scope, true)?;
                    exec(a, &body, scope)?;
                    i += 1;
                }
            } else {
                bind(a, &pat, &a.nov(&a.tags_of(&[itv])?)?, scope, true)?;
                exec(a, &body, scope)?;
            }
        }
        "return" | "throw" => {
            let e = it(s, 2)?;
            let v = if !e.is_none() { ev(a, &e, scope)? } else { a.undef()? };
            if ks == "return" {
                let returns = a.get(intern!(py, "returns"))?;
                if returns.is_truthy()? {
                    returns.get_item(-1)?.call_method1(intern!(py, "append"), (v,))?;
                }
            }
        }
        "try" => {
            let b = it(s, 2)?;
            hoist(a, &b, scope)?;
            let before = a.get(intern!(py, "net_calls"))?;
            exec_list(a, &b, scope)?;
            let cp = it(s, 3)?;
            if !cp.is_none() {
                let now = a.get(intern!(py, "net_calls"))?;
                let err = if now.gt(&before)? {
                    a.novm(g!(a, fs_net), &a.none(), &a.dict1(intern!(py, "obj"), &a.pystr("res"))?)?
                } else {
                    a.unknown()
                };
                bind(a, &cp, &err, scope, true)?;
            }
            for i in [4usize, 5] {
                let b = it(s, i)?;
                hoist(a, &b, scope)?;
                exec_list(a, &b, scope)?;
            }
        }
        "switch" => {
            ev(a, &it(s, 2)?, scope)?;
            for case in it(s, 3)?.try_iter()? {
                let case = case?;
                let (test, body) = unpack2(&case)?;
                if !test.is_none() {
                    ev(a, &test, scope)?;
                }
                hoist(a, &body, scope)?;
                exec_list(a, &body, scope)?;
            }
        }
        "classdecl" => {
            let cn = it(s, 2)?;
            let v = ev(a, &cn, scope)?;
            let name = it(&cn, 2)?;
            if name.is_truthy()? {
                a.scope_vars(scope)?.set_item(name, v)?;
            }
        }
        "import" => {
            let m = it(s, 2)?;
            if m.is_none() {
                return Ok(());
            }
            let pos = it(s, 1)?;
            let mv = require(a, &a.v1(&m)?)?;
            let vars = a.scope_vars(scope)?;
            for sp in it(s, 3)?.try_iter()? {
                let sp = sp?;
                let (local, imported) = unpack2(&sp)?;
                if matches!(as_str(&imported), Some("default") | Some("*")) {
                    vars.set_item(local, &mv)?;
                } else {
                    let x = member(a, &mv, Some(&imported), false, &pos)?;
                    vars.set_item(local, x)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn unpack2<'py>(x: &B<'py>) -> R<(B<'py>, B<'py>)> {
    if let Ok(t) = x.downcast::<PyTuple>() {
        if t.len() == 2 {
            return Ok((t.get_item(0)?, t.get_item(1)?));
        }
        return Err(PyValueError::new_err("unpack"));
    }
    let v: Vec<B> = x.try_iter()?.collect::<R<_>>()?;
    if v.len() != 2 {
        return Err(PyValueError::new_err("unpack"));
    }
    Ok((v[0].clone(), v[1].clone()))
}

fn exec_list<'py>(a: &A<'_, 'py>, stmts: &B<'py>, scope: &B<'py>) -> R<()> {
    let _f = a.fr()?;
    exec_list_(a, stmts, scope)
}

fn exec_list_<'py>(a: &A<'_, 'py>, stmts: &B<'py>, scope: &B<'py>) -> R<()> {
    let py = a.py;
    let one = |s: &B<'py>| -> R<()> {
        match exec(a, s, scope) {
            Ok(()) => Ok(()),
            Err(e) => {
                if e.is_instance(py, g!(a, limit_exc)) {
                    return Err(e);
                }
                if e.is_instance_of::<PyRecursionError>(py) || e.is_instance_of::<PyException>(py) {
                    return Ok(());                      // a statement that cannot be followed is skipped
                }
                Err(e)
            }
        }
    };
    if let Ok(l) = stmts.downcast::<PyList>() {
        let mut i = 0;
        while i < l.len() {
            let s = l.get_item(i)?;
            one(&s)?;
            i += 1;
        }
        return Ok(());
    }
    for s in stmts.try_iter()? {
        one(&s?)?;
    }
    Ok(())
}

fn hoist<'py>(a: &A<'_, 'py>, stmts: &B<'py>, scope: &B<'py>) -> R<()> {
    let _f = a.fr()?;
    hoist_(a, stmts, scope)
}

fn hoist_<'py>(a: &A<'_, 'py>, stmts: &B<'py>, scope: &B<'py>) -> R<()> {
    for s in stmts.try_iter()? {
        let s = s?;
        let k = it(&s, 0)?;
        if eqs(&k, "fundecl") {
            let f = it(&s, 2)?;
            let name = it(&f, 2)?;
            if name.is_truthy()? {
                let v = make_func(a, &f, scope)?;
                a.scope_vars(scope)?.set_item(name, v)?;
            }
        } else if eqs(&k, "classdecl") {
            let c = it(&s, 2)?;
            let name = it(&c, 2)?;
            if name.is_truthy()? {
                a.scope_vars(scope)?.call_method1(intern!(a.py, "setdefault"), (name, a.unknown()))?;
            }
        }
    }
    Ok(())
}

fn bind<'py>(a: &A<'_, 'py>, pat: &B<'py>, v: &B<'py>, scope: &B<'py>, declare: bool) -> R<()> {
    let _f = a.fr()?;
    bind_(a, pat, v, scope, declare)
}

fn bind_<'py>(a: &A<'_, 'py>, pat: &B<'py>, v: &B<'py>, scope: &B<'py>, declare: bool) -> R<()> {
    let py = a.py;
    let k = it(pat, 0)?;
    match as_str(&k).unwrap_or("") {
        "pname" => {
            let name = it(pat, 1)?;
            if declare {
                a.scope_vars(scope)?.set_item(name, v)?;
            } else {
                a.sassign(scope, &name, v)?;
            }
        }
        "pdef" => {
            let v2 = if a.is_undef(&a.c(v)?) { ev(a, &it(pat, 2)?, scope)? } else { v.clone() };
            bind(a, &it(pat, 1)?, &v2, scope, declare)?;
        }
        "parr" => {
            let c = a.c(v)?;
            let items = c.downcast::<PyList>().ok().cloned();
            for (i, sub) in it(pat, 1)?.try_iter()?.enumerate() {
                let sub = sub?;
                if sub.is_none() {
                    continue;
                }
                if eqs(&it(&sub, 0)?, "prest") {
                    let rest = match &items {
                        Some(l) => {
                            let sl = l.get_slice(i, l.len().max(i));
                            a.mk(&sl.into_any(), g!(a, fs_empty), None)?
                        }
                        None => a.nov(&a.tags_of(&[v.clone()])?)?,
                    };
                    bind(a, &it(&sub, 1)?, &rest, scope, declare)?;
                    break;
                }
                let item = match &items {
                    Some(l) => {
                        if i < l.len() { l.get_item(i)? } else { a.undef()? }
                    }
                    None => a.nov(&a.tags_of(&[v.clone()])?)?,
                };
                bind(a, &sub, &item, scope, declare)?;
            }
        }
        "pobj" => {
            for p in it(pat, 1)?.try_iter()? {
                let p = p?;
                let (key, sub) = unpack2(&p)?;
                let kv = if !eqs(&it(&key, 0)?, "str") { ev(a, &key, scope)? } else { a.v1(&it(&key, 2)?)? };
                let kc = a.c(&kv)?;
                let item = if is_str(&kc) {
                    member(a, v, Some(&kc), false, &a.int(0))?
                } else {
                    a.nov(&a.tags_of(&[v.clone()])?)?
                };
                bind(a, &sub, &item, scope, declare)?;
            }
            let rest = it(pat, 2)?;
            if !rest.is_none() {
                bind(a, &rest, &a.nov(&a.tags_of(&[v.clone()])?)?, scope, declare)?;
            }
        }
        "prest" => bind(a, &it(pat, 1)?, v, scope, declare)?,
        "pmember" => assign_to(a, &it(pat, 1)?, v, scope)?,
        _ => {}
    }
    let _ = py;
    Ok(())
}

fn assign_to<'py>(a: &A<'_, 'py>, target: &B<'py>, v: &B<'py>, scope: &B<'py>) -> R<()> {
    let _f = a.fr()?;
    assign_to_(a, target, v, scope)
}

fn assign_to_<'py>(a: &A<'_, 'py>, target: &B<'py>, v: &B<'py>, scope: &B<'py>) -> R<()> {
    let py = a.py;
    let k = it(target, 0)?;
    match as_str(&k).unwrap_or("") {
        "name" => {
            a.sassign(scope, &it(target, 2)?, v)?;
        }
        "member" => {
            let obj = ev(a, &it(target, 2)?, scope)?;
            let (key, _) = key_of(a, target, scope)?;
            let key = key.unwrap_or_else(|| a.none());
            let r = a.rf(&obj)?;
            let rs = as_str(&r).map(|s| s.to_string());
            let c = a.c(&obj)?;
            if matches!(rs.as_deref(), Some("exports") | Some("module.exports")) && is_str(&key) {
                a.get(intern!(py, "exports"))?.set_item(&key, v)?;
            } else if rs.as_deref() == Some("module") && eqs(&key, "exports") {
                a.d.set_item(intern!(py, "module_exports"), v)?;
            } else if is_dict(&c) && is_str(&key) {
                if c.len()? < 10000 {
                    c.set_item(&key, v)?;
                }
            } else if is_list(&c) && (key.is_instance_of::<PyInt>() || key.is_instance_of::<PyFloat>()) && {
                let ik = py.get_type::<PyInt>().call1((&key,))?;
                let n = c.len()? as i64;
                ik.ge(0i64)? && ik.lt(n + 1)? && n < a.max_iter
            } {
                let ik: i64 = py.get_type::<PyInt>().call1((&key,))?.extract()?;
                let l = c.downcast::<PyList>()?;
                if ik as usize == l.len() {
                    l.append(v)?;
                } else {
                    l.set_item(ik as usize, v)?;
                }
            } else if !r.is_none() && (g!(a, global_objects).contains(&r)? || rs.as_deref() == Some("global")) {
                if is_str(&key) {
                    let globals = a.get(intern!(py, "globals"))?;
                    a.scope_vars(&globals)?.set_item(&key, v)?;
                }
            }
        }
        "paren" => assign_to(a, &it(target, 2)?, v, scope)?,
        _ => {}
    }
    Ok(())
}

fn run_<'py>(a: &A<'_, 'py>, stmts: &B<'py>) -> R<()> {
    let py = a.py;
    let globals = a.get(intern!(py, "globals"))?;
    hoist(a, stmts, &globals)?;
    exec_list(a, stmts, &globals)?;
    a.an.setattr(intern!(py, "phase"), "call")?;
    let funcs = a.get(intern!(py, "funcs"))?;
    let reached = a.get(intern!(py, "reached"))?;
    let mut k = 0usize;
    while k < funcs.len()? {
        let f = funcs.get_item(k)?;
        k += 1;
        let node = a.fget(&f, 0, intern!(py, "node"))?;
        let nid = (node.as_ptr() as usize).into_pyobject(py)?;
        if reached.contains(nid)? {
            continue;
        }
        invoke(a, Some(&f), &[], None, true)?;
    }
    Ok(())
}
