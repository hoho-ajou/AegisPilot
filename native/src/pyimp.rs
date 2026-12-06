//! python.py's imports (imp, local_module, load_module) and the walk of a module (run_module, leftovers, run_handed,
//! relevant, argv_names_other_command) in Rust. Reading and analyzing another file of the package stays the Context's
//! and analyze_source's (Python): it is called from here as python.py calls it.
use super::*;

fn ctx_attr<'py>(a: &A<'_, 'py>, n: &Bound<'py, PyString>) -> R<B<'py>> {
    a.ctx.getattr(n)
}

/// the first dotted part of a name
fn top_of(s: &str) -> &str {
    s.split('.').next().unwrap_or("")
}

/// Interp.local_module(name): the name when it is a module of the package (never one of the standard library or
/// the HTTP clients), else None
pub(crate) fn local_module<'py>(a: &A<'_, 'py>, name: &B<'py>) -> R<Option<B<'py>>> {
    let _f = a.fr();
    let s = match as_str(name) {
        Some(s) => s,
        None => {
            if !name.is_truthy()? {
                return Ok(None);
            }
            let r = a.pym(intern!(a.py, "local_module"), vec![name.clone()])?;
            return Ok(if r.is_none() { None } else { Some(r) });
        }
    };
    if s.is_empty() || g!(a, never_local).contains(top_of(s))? {
        return Ok(None);
    }
    if ctx_attr(a, intern!(a.py, "modules"))?.contains(name)? {
        return Ok(Some(name.clone()));
    }
    Ok(None)
}

/// Interp.load_module(name, ph): the module's top level runs once per phase; its names are reachable
pub(crate) fn load_module<'py>(a: &A<'_, 'py>, name: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "load_module"), vec![name.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let modules = ctx_attr(a, intern!(py, "modules"))?;
    let s = name.str()?.to_string();
    let parts: Vec<&str> = s.split('.').collect();
    for i in 1..parts.len() {
        let parent = PyString::new(py, &parts[..i].join(".")).into_any();
        if modules.contains(&parent)? {
            load_module(a, &parent, ph)?;
        }
    }
    let pr = modules.get_item(name)?;
    let (path, rel) = (pr.get_item(0)?, pr.get_item(1)?);
    let mut mph = if eqs(ph, "install") || eqs(ph, "interpreter_start") { ph.clone() } else { a.pstr("import") };
    if ctx_attr(a, intern!(py, "held"))?.contains(&rel)? && !a.in_auto(ph) {
        mph = a.pstr("call");
    }
    let key = PyTuple::new(py, [rel.clone(), mph.clone()])?.into_any();
    let scopes = ctx_attr(a, intern!(py, "py_scopes"))?;
    let mut interp = scopes.call_method1(intern!(py, "get"), (&key,))?;
    let phases = ctx_attr(a, intern!(py, "module_phases"))?;
    let sh = &a.sh;
    let ld = intern!(py, "load_depth");
    if interp.is_none() && !phases.contains(&key)? && sh.getattr(ld)?.lt(8)? {
        let text = a.callout(|| a.ctx.call_method1(intern!(py, "read_python"), (&path, &rel, &mph)))?;
        phases.call_method1(intern!(py, "add"), (&key,))?;
        if text.is_none() {
            a.callout(|| a.ctx.call_method1(intern!(py, "unread"), (&rel, &mph, "size limit")))?;
        } else {
            sh.setattr(ld, sh.getattr(ld)?.add(1)?)?;
            let kw = PyDict::new(py);
            kw.set_item("loaded", true)?;
            let r = a.callout(|| g!(a, analyze_source).call((&a.ctx, &text, &rel, &mph), Some(&kw)));
            let res: R<()> = match r {
                Ok(_) => Ok(()),
                Err(e) if e.is_instance(py, g!(a, limit_exc)) => e
                    .value(py)
                    .str()
                    .and_then(|why| a.callout(|| a.ctx.call_method1(intern!(py, "unread"), (&rel, &mph, why))))
                    .map(|_| ()),
                Err(e) if e.is_instance_of::<pyo3::exceptions::PySyntaxError>(py) || e.is_instance_of::<PyValueError>(py)
                    || e.is_instance_of::<PyRecursionError>(py) || e.is_instance_of::<PyMemoryError>(py) => Ok(()),
                Err(e) => Err(e),
            };
            // the finally of python.py
            let undo = sh.getattr(ld).and_then(|v| v.sub(1)).and_then(|v| sh.setattr(ld, v));
            res?;
            undo?;
            interp = scopes.call_method1(intern!(py, "get"), (&key,))?;
        }
    }
    a.vref(&a.pstr("#mod"), &[(intern!(py, "mod"), name.clone()), (intern!(py, "interp"), interp)])
}

/// Interp.imp_downloaded (python.py's: it reads the downloaded folders)
fn imp_downloaded<'py>(a: &A<'_, 'py>, name: &B<'py>, ph: &B<'py>, node: &B<'py>) -> R<()> {
    if name.is_truthy()? && a.sh.getattr(intern!(a.py, "file_tags"))?.is_truthy()? {
        a.pym(intern!(a.py, "imp_downloaded"), vec![name.clone(), ph.clone(), node.clone()])?;
    }
    Ok(())
}

/// M(mv, "interp").glob.vars, when the module value has an interpreter
fn mod_vars<'py>(a: &A<'_, 'py>, mv: &B<'py>) -> R<Option<Bound<'py, PyDict>>> {
    let interp = a.m(mv, intern!(a.py, "interp"))?;
    if interp.is_none() {
        return Ok(None);
    }
    let g = interp.getattr(intern!(a.py, "glob"))?;
    Ok(Some(a.svars(&g)?))
}

/// Interp.imp(st, sc, ph)
pub(crate) fn imp<'py>(a: &A<'_, 'py>, st: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "imp"), vec![st.clone(), sc.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let names = items_of(&st.getattr(intern!(py, "names"))?)?;
    let modules = ctx_attr(a, intern!(py, "modules"))?;
    let mref = a.pstr("#mod");
    if a.kind(st) == Some(K::Import) {
        for al in &names {
            let an = al.getattr(intern!(py, "name"))?;
            let asname = al.getattr(intern!(py, "asname"))?;
            let local = local_module(a, &an)?;
            if local.is_none() {
                imp_downloaded(a, &an, ph, st)?;
            }
            let ans = an.str()?.to_string();
            let top = PyString::new(py, top_of(&ans)).into_any();
            if let Some(local) = local {
                let mv = load_module(a, &local, ph)?;
                if asname.is_truthy()? {
                    a.sc_set(sc, &asname, &mv)?;
                } else {
                    let v = if modules.contains(&top)? {
                        load_module(a, &top, ph)?
                    } else {
                        a.vref(&mref, &[(intern!(py, "mod"), top.clone())])?
                    };
                    a.sc_set(sc, &top, &v)?;
                }
            } else {
                let target = if asname.is_truthy()? { asname.clone() } else { top.clone() };
                let r = a.canon(if asname.is_truthy()? { &an } else { &top })?;
                a.sc_set(sc, &target, &a.vref(&r, &[])?)?;
            }
        }
        return Ok(());
    }
    let m0 = st.getattr(intern!(py, "module"))?;
    let mut m = if m0.is_truthy()? { m0.str()?.to_string() } else { String::new() };
    let level: i64 = st.getattr(intern!(py, "level"))?.extract::<Option<i64>>()?.unwrap_or(0);
    if level != 0 {
        let pkg = a.d.get_item(intern!(py, "pkg"))?.map(|p| p.str().map(|s| s.to_string())).transpose()?.unwrap_or_default();
        let base: Vec<&str> = if !pkg.is_empty() { pkg.split('.').collect() } else { Vec::new() };
        let up = level - 1;
        // base[:len(base) - up] as Python slices it: a stop below zero counts from the end again
        let base: Vec<&str> = if up != 0 {
            let n = base.len() as i64;
            let mut stop = n - up;
            if stop < 0 {
                stop = (n + stop).max(0);
            }
            base[..(stop.min(n) as usize)].to_vec()
        } else {
            base
        };
        let mut parts: Vec<&str> = base.into_iter().filter(|p| !p.is_empty()).collect();
        let mm = m.clone();
        if !mm.is_empty() {
            parts.push(&mm);
        }
        m = parts.join(".");
    }
    let mod_ = PyString::new(py, &m).into_any();
    let local = if !m.is_empty() { local_module(a, &mod_)? } else { None };
    if local.is_none() && a.sh.getattr(intern!(py, "file_tags"))?.is_truthy()? {
        let near = level != 0 || {
            let t = top_of(&m).to_string();
            let mut any = false;
            for k in modules.try_iter()? {
                let k = k?;
                if top_of(&k.str()?.to_string()) == t {
                    any = true;
                    break;
                }
            }
            any
        };
        if near {
            imp_downloaded(a, &mod_, ph, st)?;
        }
    }
    for al in &names {
        let an = al.getattr(intern!(py, "name"))?;
        let ans = an.str()?.to_string();
        if ans == "*" {
            if let Some(local) = &local {
                let mv = load_module(a, local, ph)?;
                if let Some(vars) = mod_vars(a, &mv)? {
                    for kv in vars.items().iter() {
                        let (k, v) = (kv.get_item(0)?, kv.get_item(1)?);
                        if !k.str()?.to_string().starts_with('_') {
                            a.sc_set(sc, &k, &v)?;
                        }
                    }
                }
            } else {
                let mvars = a.svars(&a.sc_module(sc)?)?;
                let dflt = a.vt(&PyList::empty(py).into_any(), g!(a, fs_empty))?;
                let stars = mvars.call_method1(intern!(py, "setdefault"), ("#stars", dflt))?;
                a.c(&stars)?.call_method1(intern!(py, "append"), (a.canon(&mod_)?,))?;
            }
            continue;
        }
        let asname = al.getattr(intern!(py, "asname"))?;
        let nm = if asname.is_truthy()? { asname } else { an.clone() };
        let sub = PyString::new(py, &if !m.is_empty() { format!("{m}.{ans}") } else { ans.clone() }).into_any();
        let sub_local = if local.is_some() || level != 0 { local_module(a, &sub)? } else { None };
        if local.is_some() || (level != 0 && sub_local.is_some()) {
            if sub_local.is_some() {
                let v = load_module(a, &sub, ph)?;
                a.sc_set(sc, &nm, &v)?;
                continue;
            }
            let mv = load_module(a, local.as_ref().unwrap_or(&mod_), ph)?;
            let v = match mod_vars(a, &mv)? { Some(vars) => vars.get_item(&an)?, None => None };
            let v = match v { Some(v) if !v.is_none() => v, _ => a.unknown()? };
            a.sc_set(sc, &nm, &v)?;
        } else if level != 0 {
            a.sc_set(sc, &nm, &a.unknown()?)?;
        } else {
            a.sc_set(sc, &nm, &a.vref(&a.canon(&sub)?, &[])?)?;
        }
    }
    Ok(())
}

// ============================================================================================ the walk of a module

/// Interp.run_module(tree, env, defer)
pub(crate) fn run_module<'py>(a: &A<'_, 'py>, tree: &B<'py>, env: &B<'py>, defer: bool) -> R<()> {
    let py = a.py;
    if a.deep() {
        let d = pyo3::types::PyBool::new(py, defer).to_owned().into_any();
        return a.hand(intern!(py, "run_module"), vec![tree.clone(), env.clone(), d]).map(|_| ());
    }
    let _f = a.fr();
    let glob = a.d.get_item(intern!(py, "glob"))?.ok_or_else(|| PyAttributeError::new_err("glob"))?;
    if env.is_truthy()? {
        let gv = a.svars(&glob)?;
        for (k, v) in env.downcast::<PyDict>()?.iter() {
            gv.call_method1(intern!(py, "setdefault"), (k, v))?;
        }
    }
    let phase = a.d.get_item(intern!(py, "phase"))?.ok_or_else(|| PyAttributeError::new_err("phase"))?;
    block(a, &tree.getattr(intern!(py, "body"))?, &glob, &phase, true)?;
    if defer {
        ctx_attr(a, intern!(py, "py_pending"))?.call_method1(intern!(py, "append"), (&a.it,))?;
        Ok(())
    } else {
        leftovers(a)
    }
}

/// bisect over an ascending list of ints: one of them in a..=b
fn any_in(l: &B<'_>, a0: i64, b0: i64) -> R<bool> {
    let l = l.downcast::<PyList>()?;
    let (mut lo, mut hi) = (0usize, l.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        let x: i64 = l.get_item(mid)?.extract()?;
        if x < a0 {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo < l.len() {
        let x: i64 = l.get_item(lo)?.extract()?;
        return Ok(x <= b0);
    }
    Ok(false)
}

/// Interp.relevant(node): the lines are found by python.py once per file, the lookup is here
fn relevant<'py>(a: &A<'_, 'py>, node: &B<'py>) -> R<bool> {
    let py = a.py;
    let gi = |n: &Bound<'py, PyString>| -> R<i64> {
        match node.getattr(n) {
            Ok(v) => Ok(v.extract::<Option<i64>>()?.unwrap_or(0)),
            Err(e) if e.is_instance_of::<PyAttributeError>(py) => Ok(0),
            Err(e) => Err(e),
        }
    };
    let (a0, b0) = (gi(intern!(py, "lineno"))?, gi(intern!(py, "end_lineno"))?);
    if a0 == 0 || b0 == 0 {
        return Ok(true);
    }
    let rel = a.d.get_item(intern!(py, "_rel_lines"))?;
    let rel = match rel {
        Some(r) if !r.is_none() => r,
        _ => return a.pym(intern!(py, "relevant"), vec![node.clone()])?.is_truthy(),
    };
    if any_in(&rel, a0, b0)? {
        return Ok(true);
    }
    if !a.sh.getattr(intern!(py, "file_tags"))?.is_truthy()? {
        return Ok(false);
    }
    match a.d.get_item(intern!(py, "_imp_lines"))? {
        Some(r) if !r.is_none() => any_in(&r, a0, b0),
        _ => a.pym(intern!(py, "relevant"), vec![node.clone()])?.is_truthy(),
    }
}

fn is_static<'py>(a: &A<'_, 'py>, fnode: &B<'py>) -> R<bool> {
    for d in items_of(&fnode.getattr(intern!(a.py, "decorator_list"))?)? {
        if a.kind(&d) == Some(K::Name) && eqs(&d.getattr(intern!(a.py, "id"))?, "staticmethod") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn n_params<'py>(a: &A<'_, 'py>, fnode: &B<'py>) -> R<i64> {
    let args = fnode.getattr(intern!(a.py, "args"))?;
    Ok((args.getattr(intern!(a.py, "posonlyargs"))?.len()? + args.getattr(intern!(a.py, "args"))?.len()?) as i64)
}

fn unknowns<'py>(a: &A<'_, 'py>, n: i64) -> R<B<'py>> {
    let mut v = Vec::new();
    for _ in 0..n.max(0) {
        v.push(a.unknown()?);
    }
    Ok(PyList::new(a.py, v)?.into_any())
}

/// Interp.leftovers: the functions no code reached, run with unknown arguments
pub(crate) fn leftovers<'py>(a: &A<'_, 'py>) -> R<()> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "leftovers"), vec![]).map(|_| ());
    }
    let _f = a.fr();
    let phase = a.d.get_item(intern!(py, "phase"))?.ok_or_else(|| PyAttributeError::new_err("phase"))?;
    let mut ph = if matches!(as_str(&phase), Some("install" | "interpreter_start" | "command")) { phase } else { a.pstr("call") };
    if a.d.get_item(intern!(py, "loaded"))?.map(|l| l.is_truthy()).transpose()?.unwrap_or(false) {
        ph = a.pstr("call");
    }
    let call = eqs(&ph, "call");
    let funcs = a.d.get_item(intern!(py, "funcs"))?.ok_or_else(|| PyAttributeError::new_err("funcs"))?.downcast_into::<PyList>()?;
    let entered = a.sh.getattr(intern!(py, "entered"))?;
    let mut done = 0;
    while done < funcs.len() {
        let fnc = funcs.get_item(done)?;
        done += 1;
        let fnode = fnc.getattr(intern!(py, "node"))?;
        if entered.contains(fnode.as_ptr() as usize)? {
            continue;
        }
        if call && !relevant(a, &fnode)? {
            continue;
        }
        let n = n_params(a, &fnode)?;
        let cls = fnc.getattr(intern!(py, "cls"))?;
        let sv = if !cls.is_none() && !is_static(a, &fnode)? {
            Some(a.vref(&a.pstr("#inst"), &[(intern!(py, "cls"), cls)])?)
        } else {
            None
        };
        let args = unknowns(a, n - if sv.is_some() { 1 } else { 0 })?;
        match invoke(a, &fnc, &args, &PyDict::new(py).into_any(), &ph, sv.as_ref(), true) {
            Ok(_) => {}
            Err(e) if e.is_instance(py, g!(a, limit_exc)) => return Err(e),
            Err(e) if e.is_instance_of::<PyRecursionError>(py) || e.is_instance_of::<PyMemoryError>(py) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Interp.run_handed(fv, ph): a local function handed to code the analysis cannot see into, run with unknown arguments
pub(crate) fn run_handed<'py>(a: &A<'_, 'py>, fv: &B<'py>, ph: &B<'py>) -> R<()> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "run_handed"), vec![fv.clone(), ph.clone()]).map(|_| ());
    }
    let _f = a.fr();
    let fnc = a.m(fv, intern!(py, "func"))?;
    if fnc.is_none() {
        return Ok(());
    }
    let fnode = fnc.getattr(intern!(py, "node"))?;
    let n = n_params(a, &fnode)?;
    let mut sv = a.m(fv, intern!(py, "bound"))?;
    if sv.is_none() {
        let cls = fnc.getattr(intern!(py, "cls"))?;
        if !cls.is_none() && !is_static(a, &fnode)? {
            sv = a.vref(&a.pstr("#inst"), &[(intern!(py, "cls"), cls)])?;
        }
    }
    let sv = if sv.is_none() { None } else { Some(sv) };
    let args = unknowns(a, n - if sv.is_some() { 1 } else { 0 })?;
    match invoke(a, &fnc, &args, &PyDict::new(py).into_any(), ph, sv.as_ref(), false) {
        Ok(_) => Ok(()),
        Err(e) if e.is_instance(py, g!(a, limit_exc)) => Err(e),
        Err(e) if e.is_instance_of::<PyRecursionError>(py) || e.is_instance_of::<PyMemoryError>(py) => Ok(()),
        Err(e) => Err(e),
    }
}

/// strs(n) of argv_names_other_command: the literal strings of a constant or a display of constants
fn lit_strs<'py>(a: &A<'_, 'py>, n: &B<'py>) -> R<Option<Vec<B<'py>>>> {
    let py = a.py;
    match a.kind(n) {
        Some(K::Constant) => {
            let v = n.getattr(intern!(py, "value"))?;
            Ok(if v.is_instance_of::<PyString>() { Some(vec![v]) } else { None })
        }
        Some(K::List | K::Tuple | K::Set) => {
            let elts = items_of(&n.getattr(intern!(py, "elts"))?)?;
            if elts.is_empty() {
                return Ok(None);
            }
            let mut out = Vec::new();
            for e in &elts {
                if a.kind(e) != Some(K::Constant) {
                    return Ok(None);
                }
                let v = e.getattr(intern!(py, "value"))?;
                if !v.is_instance_of::<PyString>() {
                    return Ok(None);
                }
                out.push(v);
            }
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

/// argv(n, sub_only) of argv_names_other_command: n (or the value n subscripts) is sys.argv
fn is_argv<'py>(a: &A<'_, 'py>, n: &B<'py>, sc: &B<'py>, sub_only: bool) -> R<bool> {
    let _f = a.fr();
    let py = a.py;
    let mut n = n.clone();
    if a.kind(&n) == Some(K::Subscript) {
        n = n.getattr(intern!(py, "value"))?;
    } else if sub_only {
        return Ok(false);
    }
    if a.kind(&n) == Some(K::Attribute) && eqs(&n.getattr(intern!(py, "attr"))?, "argv") {
        let v = n.getattr(intern!(py, "value"))?;
        if a.kind(&v) == Some(K::Name) {
            let r = name(a, &v.getattr(intern!(py, "id"))?, sc)?;
            return Ok(eqs(&a.canon(&a.rf(&r)?)?, "sys"));
        }
    }
    if a.kind(&n) == Some(K::Name) {
        let r = name(a, &n.getattr(intern!(py, "id"))?, sc)?;
        return Ok(eqs(&a.canon(&a.rf(&r)?)?, "sys.argv"));
    }
    Ok(false)
}

/// Interp.argv_names_other_command(t, sc)
pub(crate) fn argv_other<'py>(a: &A<'_, 'py>, t: &B<'py>, sc: &B<'py>) -> R<bool> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "argv_names_other_command"), vec![t.clone(), sc.clone()])?.is_truthy();
    }
    let _f = a.fr();
    let pip = ctx_attr(a, intern!(py, "pol"))?.getattr(intern!(py, "pip_commands"))?;
    if pip.is_none() || a.d.get_item(intern!(py, "argv_written"))?.map(|x| x.is_truthy()).transpose()?.unwrap_or(false) {
        return Ok(false);
    }
    if a.kind(t) == Some(K::BoolOp) && a.kind(&t.getattr(intern!(py, "op"))?) == Some(K::And) {
        for x in items_of(&t.getattr(intern!(py, "values"))?)? {
            if argv_other(a, &x, sc)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if a.kind(t) != Some(K::Compare) {
        return Ok(false);
    }
    let ops = items_of(&t.getattr(intern!(py, "ops"))?)?;
    if ops.len() != 1 {
        return Ok(false);
    }
    let left = t.getattr(intern!(py, "left"))?;
    let right = t.getattr(intern!(py, "comparators"))?.get_item(0)?;
    let lits = match a.kind(&ops[0]) {
        Some(K::Eq) => {
            if is_argv(a, &left, sc, false)? {
                lit_strs(a, &right)?
            } else if is_argv(a, &right, sc, false)? {
                lit_strs(a, &left)?
            } else {
                None
            }
        }
        Some(K::In) => {
            if a.kind(&left) == Some(K::Constant) && is_argv(a, &right, sc, false)? {
                lit_strs(a, &left)?
            } else if is_argv(a, &left, sc, true)? {
                lit_strs(a, &right)?
            } else {
                None
            }
        }
        _ => None,
    };
    let lits = match lits {
        Some(l) if !l.is_empty() => l,
        _ => return Ok(false),
    };
    for x in &lits {
        if pip.contains(x)? || x.call_method1(intern!(py, "startswith"), ("-",))?.is_truthy()? {
            return Ok(false);
        }
    }
    Ok(true)
}
