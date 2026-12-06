//! The compiled JavaScript walk as js.py calls it: js_init (once, with the js module), js_tree (the parse, kept as Rust
//! data), js_run (the walk of one source on that tree: jsan.rs, jsbuiltin.rs, jsexact.rs). Python objects appear only
//! here and where the walk calls the Context, the policy's classifiers or Python's codecs.
use crate::jsan::{An, Rt, BAIL_AT, REG, VD};
use crate::jsast::P;
use crate::jstr::JStr;
use crate::jsval::*;
use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};
use std::cell::RefCell;
use std::collections::HashSet;

thread_local! {
    static JSMOD: RefCell<Option<Py<PyAny>>> = const { RefCell::new(None) };
}

/// the module js_init was last given, for the threads that did not call it (the scan's worker threads)
static JSMOD_ALL: std::sync::Mutex<Option<Py<PyAny>>> = std::sync::Mutex::new(None);

/// this thread's copies of what js_init set up, made on its first js_tree or js_run
fn ensure_init(py: Python<'_>) -> PyResult<()> {
    if JSMOD.with(|m| m.borrow().is_some()) {
        return Ok(());
    }
    let js = JSMOD_ALL.lock().ok().and_then(|m| m.as_ref().map(|m| m.clone_ref(py)));
    match js {
        Some(js) => js_init(js.bind(py)),
        None => Err(pyo3::exceptions::PyRuntimeError::new_err("js_init was not called")),
    }
}

fn jsmod(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    JSMOD.with(|m| m.borrow().as_ref().map(|m| m.clone_ref(py).into_bound(py)))
        .ok_or_else(|| pyo3::exceptions::PyRuntimeError::new_err("js_init was not called"))
}

/// js_init(js): the js module whose exceptions, UNDEF and helpers the walk uses
#[pyfunction]
pub fn js_init(js: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = js.py();
    let re = py.import("re")?;
    EXC.with(|x| {
        *x.borrow_mut() = Some(Excs {
            limit: js.getattr("LimitExceeded")?.unbind(),
            bail: js.getattr("NativeBail")?.unbind(),
            re_error: re.getattr("error")?.unbind(),
        });
        Ok::<_, PyErr>(())
    })?;
    PYX.with(|x| {
        *x.borrow_mut() = Some(Pyx { undef: js.getattr("UNDEF")?.unbind() });
        Ok::<_, PyErr>(())
    })?;
    PYX_FN.with(|x| {
        *x.borrow_mut() = Some(PyFns { to_num: js.getattr("_to_num")?.unbind(), radix: js.getattr("_radix")?.unbind() });
        Ok::<_, PyErr>(())
    })?;
    JSMOD.with(|m| *m.borrow_mut() = Some(js.clone().unbind()));
    if let Ok(mut m) = JSMOD_ALL.lock() {
        *m = Some(js.clone().unbind());
    }
    Ok(())
}

/// A parsed source, kept as Rust nodes for js_run.
#[pyclass(unsendable)]
pub struct JsTree {
    stmts: Vec<P>,
}

/// js_tree(src, frames_left) -> the parse of src (the nodes js.parse would give), or None: declined, js.py parses
#[pyfunction]
pub fn js_tree(py: Python<'_>, src: &Bound<'_, PyString>, frames_left: usize) -> PyResult<Option<JsTree>> {
    ensure_init(py)?;
    let Ok(s) = src.to_str() else { return Ok(None) };
    let num = jsmod(py)?.getattr("_num").ok();
    Ok(crate::jsparse::parse_rs(py, s, num, frames_left).map(|stmts| JsTree { stmts }))
}

/// the Python frames below the caller (sys._getframe() chain)
fn real_depth(py: Python<'_>) -> PyResult<i64> {
    let sys = py.import("sys")?;
    let mut f = sys.getattr("_getframe")?.call0()?;
    let mut n = 0;
    while !f.is_none() {
        n += 1;
        f = f.getattr("f_back")?;
    }
    Ok(n)
}

struct Region {
    saved: i64,
}

impl Drop for Region {
    fn drop(&mut self) {
        REG.with(|r| r.borrow_mut().pop());
        VD.with(|v| v.set(self.saved));
    }
}

struct Arena;

impl Drop for Arena {
    fn drop(&mut self) {
        crate::jsarena::leave();
    }
}

fn strs(o: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut out = vec![];
    for x in o.try_iter()? {
        if let Ok(s) = x?.extract::<String>() {
            out.push(s);
        }
    }
    Ok(out)
}

fn native_bail(py: Python<'_>) -> PyErr {
    match jsmod(py).and_then(|m| m.getattr("NativeBail")?.call0()) {
        Ok(v) => PyErr::from_value(v),
        Err(e) => e,
    }
}

/// js_run(tree, ctx, text, file, phase, depth, line_base): js.Analyzer(ctx, text, file, phase, depth, line_base).run on
/// the tree. Returns when the walk ends (a failure inside ends it quietly, as analyze_source does); raises
/// LimitExceeded, or NativeBail when the file is given back to js.py (the Context then has to be put back).
#[pyfunction]
#[pyo3(signature = (tree, ctx, text, file, phase, depth, line_base))]
#[allow(clippy::too_many_arguments)]
pub fn js_run(py: Python<'_>, tree: PyRef<'_, JsTree>, ctx: Bound<'_, PyAny>, text: &Bound<'_, PyString>,
              file: &Bound<'_, PyString>, phase: &str, depth: i64, line_base: Option<i64>) -> PyResult<()> {
    ensure_init(py)?;
    let js = jsmod(py)?;
    // frames: those that exist (from here down), and those a compiled walk around this call stands for
    let r = real_depth(py)?;
    let saved = VD.with(|v| v.get());
    let top = REG.with(|g| g.borrow().last().copied());
    let vd = match top {
        None => {
            let lim: i64 = py.import("sys")?.getattr("getrecursionlimit")?.call0()?.extract()?;
            BAIL_AT.with(|b| b.set(lim.min(3000) - 60));
            r
        }
        Some(t) => r + (saved - t).max(0),
    };
    REG.with(|g| g.borrow_mut().push(r));
    VD.with(|v| v.set(vd));
    let _region = Region { saved };
    if vd > BAIL_AT.with(|b| b.get()) {
        return Err(native_bail(py));
    }
    let lim = ctx.getattr("limits")?;
    let int = |k: &str| -> PyResult<i64> { py.get_type::<PyInt>().call1((lim.get_item(k)?,))?.extract() };
    let max_depth = int("max_depth")?;
    let pol = ctx.getattr("pol")?;
    let exact = js.getattr("js_exact")?;
    let rt = Rt {
        py,
        ctx: ctx.clone(),
        max_string: int("max_string")?,
        max_iter: int("max_iter")?,
        max_steps: int("max_steps")?,
        max_depth,
        call_depth_limit: (2 * max_depth).max(0) as usize,
        auto: strs(&pol.getattr("auto")?)?,
        interpreters: strs(&pol.getattr("interpreters")?)?.into_iter().collect::<HashSet<_>>(),
        build: strs(&pol.getattr("build")?)?.into_iter().collect::<HashSet<_>>(),
        h: js.clone(),
        path_class_f: js.getattr("path_class")?,
        endpoint_class_f: js.getattr("endpoint_class")?,
        is_secret_env_f: js.getattr("is_secret_env")?,
        pad: js.getattr("_pad")?,
        package_steps: exact.getattr("PACKAGE_STEPS")?.extract()?,
        fails_per_func: exact.getattr("FAILS_PER_FUNC")?.extract()?,
        pc_cache: RefCell::new(FxMap::default()),
    };
    let text = JStr::from_py(text)?;
    let file = JStr::from_py(file)?;
    crate::jsarena::enter();
    let _arena = Arena;
    let res = {
        let mut an = An::new(&rt, text, file, phase, depth, line_base, None);
        an.run(&tree.stmts)
    };
    match res {
        Ok(()) => Ok(()),
        Err(E::Bail) => Err(native_bail(py)),
        Err(E::Limit(e)) | Err(E::Fatal(e)) => Err(e),
        Err(_) => Ok(()),
    }
}
