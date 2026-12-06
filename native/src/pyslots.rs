//! Direct reads of __slots__ attributes of Python objects (the compiled Python walk reads the analyzer's own objects).
use pyo3::ffi;
use pyo3::prelude::*;

type B<'py> = Bound<'py, PyAny>;

fn as_str(o: &B<'_>) -> Option<String> {
    o.extract::<String>().ok()
}

/// Where each named __slots__ attribute of instances of `tp` is stored: found by setting each on a new instance to an
/// object of its own and looking for it. None unless this is CPython with the GIL and the instances hold exactly a
/// header and these slots.
pub(crate) fn detect_slots(py: Python<'_>, tp: &B<'_>, names: &[&str]) -> Option<Vec<isize>> {
    let sys = py.import("sys").ok()?;
    let imp = sys.getattr("implementation").ok()?.getattr("name").ok()?;
    if as_str(&imp).as_deref() != Some("cpython") {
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
    let marks: Vec<B> = names.iter().map(|_| object.call0()).collect::<PyResult<_>>().ok()?;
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

