//! python.py's handlers of built-in calls in Rust: _h_builtin (str, list, dict, len, json.dumps ...). The results are
//! made by the same Python builtins, called through the C-API, so values and exceptions are python.py's.
use super::*;

fn arg_ref_is<'py>(a: &A<'_, 'py>, args: &[B<'py>], r: &str) -> R<bool> {
    for x in args {
        if eqs(&a.rf(x)?, r) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_seq(c: &B<'_>) -> bool {
    c.is_instance_of::<PyList>() || c.is_instance_of::<PyTuple>()
}

/// Val(list(items), ...) / Val(tuple(items), ...)
fn list_of<'py>(a: &A<'_, 'py>, items: Vec<B<'py>>) -> R<B<'py>> {
    Ok(PyList::new(a.py, items)?.into_any())
}

/// zip(*[a.c for a in args]) as Vals of tuples: [Val(tuple(t), T(*t)) ...]
fn zip_vals<'py>(a: &A<'_, 'py>, cs: &[B<'py>]) -> R<B<'py>> {
    let py = a.py;
    let z = py.import("builtins")?.getattr(intern!(py, "zip"))?.call1(PyTuple::new(py, cs)?)?;
    let mut out = Vec::new();
    for t in z.try_iter()? {
        let t = t?;
        let items: Vec<B> = t.try_iter()?.collect::<R<_>>()?;
        let tags = a.t_of(items.iter())?;
        out.push(a.vt(&t, &tags)?);
    }
    list_of(a, out)
}

/// [Val((Val(i), x), x.tags) for i, x in enumerate(items)]
fn enum_vals<'py>(a: &A<'_, 'py>, items: &[B<'py>]) -> R<B<'py>> {
    let py = a.py;
    let mut out = Vec::new();
    for (i, x) in items.iter().enumerate() {
        let pair = PyTuple::new(py, [a.v1(&(i as i64).into_pyobject(py)?.into_any())?, x.clone()])?.into_any();
        out.push(a.vt(&pair, &a.tags(x)?)?);
    }
    list_of(a, out)
}

fn is_exc(py: Python<'_>, e: &PyErr) -> bool {
    e.is_instance_of::<pyo3::exceptions::PyException>(py)
}

/// _h_builtin(self, ref, args, kw, sc, ph, node)
pub(crate) fn builtin<'py>(a: &A<'_, 'py>, r: &str, args: &B<'py>, kw: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    let _f = a.fr();
    let name = r.rsplit('.').next().unwrap_or(r);
    let argv: Vec<B> = items_of(args)?;
    let kwd = kw.downcast::<PyDict>()?;
    let none = a.none();
    let sec = || a.fs_of(&["SECRET"]);
    if name == "dict" && arg_ref_is(a, &argv, "os.environ")? {
        return a.vm(g!(a, noval), &sec()?, &a.pstr("os.environ"), &[]);
    }
    if matches!(name, "str" | "repr" | "list" | "tuple" | "sorted" | "dumps" | "iter" | "set" | "format")
        && arg_ref_is(a, &argv, "os.environ")?
    {
        return a.nov(&sec()?);
    }
    if matches!(name, "isinstance" | "hasattr" | "callable" | "print" | "type" | "any" | "all") {
        return a.unknown();
    }
    let kvals: Vec<B> = kwd.values().iter().collect();
    let mut tags = a.t_of(argv.iter().chain(kvals.iter()))?;
    if matches!(name, "repr" | "dumps" | "ascii") {
        tags = tags.sub(a.fs_of(&["NET", "DECODED"])?)?;
    }
    let cargs: Vec<B> = argv.iter().map(|x| a.conc(x)).collect::<R<_>>()?;
    let mut unknown = cargs.iter().any(|c| a.is_noval(c));
    if !unknown {
        for v in &kvals {
            if a.is_noval(&a.conc(v)?) {
                unknown = true;
                break;
            }
        }
    }
    let listish = matches!(name, "list" | "tuple" | "sorted" | "reversed" | "iter" | "set" | "frozenset");
    if unknown {
        if listish && !argv.is_empty() {
            let a0 = &argv[0];
            if let Some(items) = iter_items(a, a0)? {
                let mut items: Vec<B> = items.iter().collect();
                if name == "reversed" {
                    items.reverse();
                }
                let t = a.t_of(items.iter())?.bitor(a.tags(a0)?)?;
                return a.vt(&list_of(a, items)?, &t);
            }
            let alts = a.m(a0, intern!(py, "alts"))?;
            if alts.is_truthy()? {
                return a.vm(g!(a, noval), &tags, &none, &[(intern!(py, "alts"), alts)]);
            }
            return a.vm(g!(a, noval), &tags, &none, &[(intern!(py, "partial"), a.m(a0, intern!(py, "partial"))?)]);
        }
        if matches!(name, "str" | "format") && !argv.is_empty() && a.m(&argv[0], intern!(py, "partial"))?.is_truthy()? {
            return Ok(argv[0].clone());
        }
        if name == "zip" {
            let mut all = true;
            for x in &argv {
                if !(a.known(x)? && is_seq(&a.c(x)?)) {
                    all = false;
                    break;
                }
            }
            if all {
                let cs: Vec<B> = argv.iter().map(|x| a.c(x)).collect::<R<_>>()?;
                return a.vt(&zip_vals(a, &cs)?, &tags);
            }
        }
        if name == "enumerate" && !argv.is_empty() && a.known(&argv[0])? && is_seq(&a.c(&argv[0])?) {
            let items: Vec<B> = a.c(&argv[0])?.try_iter()?.collect::<R<_>>()?;
            return a.vt(&enum_vals(a, &items)?, &tags);
        }
        if name == "dict" && !kwd.is_empty() {
            return a.vt(&kwd.copy()?.into_any(), &tags);
        }
        if name == "next" && !argv.is_empty() {
            return element(a, &argv[0]);
        }
        if name == "str" && !argv.is_empty() && eqs(&a.rf(&argv[0])?, "#path") {
            let a0 = &argv[0];
            if a.known(a0)? {
                return a.val(&a.c(a0)?, &a.tags(a0)?, &none, &a.vmeta(a0)?);
            }
            return a.vm(g!(a, noval), &a.tags(a0)?, &none, &[(intern!(py, "partial"), a.m(a0, intern!(py, "partial"))?)]);
        }
        return a.nov(&tags);
    }
    let bi = py.import("builtins")?;
    let first = || cargs.first().cloned().ok_or_else(|| PyIndexError::new_err("list index out of range"));
    match name {
        "range" => {
            let rg = match bi.getattr(intern!(py, "range"))?.call1(PyTuple::new(py, &cargs)?) {
                Ok(x) => x,
                Err(e) if e.is_instance_of::<PyTypeError>(py) || e.is_instance_of::<PyValueError>(py) => return a.unknown(),
                Err(e) => return Err(e),
            };
            if rg.len()? as i64 > a.max_iter {
                return a.unknown();
            }
            let mut out = Vec::new();
            for i in rg.try_iter()? {
                out.push(a.v1(&i?)?);
            }
            return a.v1(&list_of(a, out)?);
        }
        "dumps" | "loads" => {
            let json = py.import("json")?;
            let r = if name == "dumps" {
                let kws = PyDict::new(py);
                for (k, v) in kwd.iter() {
                    if eqs(&k, "indent") || eqs(&k, "sort_keys") {
                        kws.set_item(k, a.conc(&v)?)?;
                    }
                }
                let c0 = first()?;
                json.getattr(intern!(py, "dumps"))?.call((c0,), Some(&kws))
            } else {
                json.getattr(intern!(py, "loads"))?.call1((first()?,))
            };
            let r = r.and_then(|x| a.wrap(&x, &tags, true));
            return match r {
                Ok(v) => Ok(v),
                Err(e) if e.is_instance_of::<PyTypeError>(py) || e.is_instance_of::<PyValueError>(py) => a.nov(&tags),
                Err(e) => Err(e),
            };
        }
        _ => {}
    }
    if name == "str" && !argv.is_empty() && eqs(&a.rf(&argv[0])?, "#path") {
        return a.vt(&cargs[0], &tags);
    }
    if name == "str" && cargs.len() >= 2 && cargs[0].is_instance_of::<PyBytes>() {
        return match cargs[0].call_method1(intern!(py, "decode"), (&cargs[1],)) {
            Ok(s) => a.vt(&s, &tags),
            Err(e) if is_exc(py, &e) => a.nov(&tags),
            Err(e) => Err(e),
        };
    }
    if listish && !argv.is_empty() {
        let items = match iter_items(a, &argv[0])? {
            Some(l) => l,
            None => return a.nov(&tags),
        };
        let mut items: Vec<B> = items.iter().collect();
        if name == "reversed" {
            items.reverse();
        }
        if name == "sorted" {
            let rev = match kwd.get_item("reverse")? {
                Some(v) => a.conc(&v)?.is_truthy()?,
                None => false,
            };
            // sorted(items, key=conc, reverse=rev): the order of the keys, sorted by Python
            let keys = PyList::new(py, items.iter().map(|x| a.conc(x)).collect::<R<Vec<_>>>()?)?;
            let skw = PyDict::new(py);
            skw.set_item("key", keys.getattr(intern!(py, "__getitem__"))?)?;
            skw.set_item("reverse", rev)?;
            let idx = bi.getattr(intern!(py, "range"))?.call1((items.len(),))?;
            let order = match bi.getattr(intern!(py, "sorted"))?.call((idx,), Some(&skw)) {
                Ok(o) => o,
                Err(e) if e.is_instance_of::<PyTypeError>(py) => return a.nov(&tags),
                Err(e) => return Err(e),
            };
            let mut sorted = Vec::with_capacity(items.len());
            for i in order.try_iter()? {
                sorted.push(items[i?.extract::<usize>()?].clone());
            }
            items = sorted;
        }
        let c = if name == "tuple" { PyTuple::new(py, items)?.into_any() } else { list_of(a, items)? };
        return a.vt(&c, &tags);
    }
    if name == "dict" {
        let items: Vec<B> = if !argv.is_empty() {
            match iter_items(a, &argv[0])? { Some(l) => l.iter().collect(), None => Vec::new() }
        } else {
            Vec::new()
        };
        let d = PyDict::new(py);
        let c0 = argv.first().map(|x| a.c(x)).transpose()?;
        if !argv.is_empty() && a.known(&argv[0])? && c0.as_ref().is_some_and(|c| c.is_instance_of::<PyDict>()) {
            d.call_method1(intern!(py, "update"), (c0.unwrap(),))?;
        } else if !items.is_empty() {
            for it in &items {
                let pair = a.conc(it)?;
                if !is_seq(&pair) || pair.len()? != 2 {
                    return a.nov(&tags);
                }
                let ic = a.c(it)?;
                let v = if is_seq(&ic) { ic.get_item(1)? } else { a.wrap(&pair.get_item(1)?, g!(a, fs_empty), false)? };
                d.set_item(pair.get_item(0)?, v)?;
            }
        }
        d.call_method1(intern!(py, "update"), (kwd,))?;
        return a.vt(&d.into_any(), &tags);
    }
    if name == "zip" {
        let cs: Vec<B> = argv.iter().map(|x| a.c(x)).collect::<R<_>>()?;
        if cs.iter().all(is_seq) {
            return a.vt(&zip_vals(a, &cs)?, &tags);
        }
        return a.nov(&tags);
    }
    if name == "enumerate" {
        let a0 = argv.first().ok_or_else(|| PyIndexError::new_err("list index out of range"))?;
        let items: Vec<B> = match iter_items(a, a0)? { Some(l) => l.iter().collect(), None => Vec::new() };
        return a.vt(&enum_vals(a, &items)?, &tags);
    }
    if name == "next" {
        let items = if !argv.is_empty() { iter_items(a, &argv[0])? } else { None };
        return match items {
            Some(l) if !l.is_empty() => l.get_item(0),
            _ => a.unknown(),
        };
    }
    if name == "int" && cargs.len() == 2 && (cargs[0].is_instance_of::<PyString>() || cargs[0].is_instance_of::<PyBytes>())
        && cargs[0].len()? > 5000
    {
        return a.nov(&tags);
    }
    if name == "pow" && cargs.len() >= 2 && cargs[1].is_instance_of::<pyo3::types::PyInt>() && cargs[1].gt(4096)?
        && cargs.len() == 2
    {
        return a.nov(&tags);
    }
    let known = matches!(name, "str" | "repr" | "ascii" | "format" | "int" | "float" | "bool" | "hex" | "oct" | "bin"
        | "len" | "sum" | "min" | "max" | "abs" | "round" | "divmod" | "pow");
    if !known {
        return a.nov(&tags);
    }
    if name == "format" && cargs.len() > 1 && !a.fmt_ok(&cargs[1].str()?.into_any())? {
        return a.nov(&tags);
    }
    match bi.getattr(name).and_then(|f| f.call1(PyTuple::new(py, &cargs)?)).and_then(|x| a.wrap(&x, &tags, true)) {
        Ok(v) => Ok(v),
        Err(e) if is_exc(py, &e) => a.nov(&tags),
        Err(e) => Err(e),
    }
}
