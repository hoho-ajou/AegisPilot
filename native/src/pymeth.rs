//! python.py's Interp.method / value_method / partial_method in Rust: the methods of the values the analysis knows
//! (lists, dicts, strings, the environment, sockets and files by their #ref). What a method of a file, a socket, a
//! path or an HTTP client does stays python.py's (file_method, sock_method, path_method, h_http, send, taint_path):
//! it is called from here as pyrun calls python.py.
use super::*;
use pyo3::exceptions::PyException;
use pyo3::types::PyInt;
use std::collections::HashSet;

fn hs(items: &B<'_>, norm: impl Fn(&str) -> String) -> R<HashSet<String>> {
    let mut out = HashSet::new();
    for x in items.try_iter()? {
        let x = x?;
        if let Some(s) = as_str(&x) {
            out.insert(norm(s));
        }
    }
    Ok(out)
}

/// the tables of python.py value_method reads, as Rust sets
pub(crate) struct MethTables {
    pub text_codecs: HashSet<String>,  // {x.replace("_", "-") for x in TEXT_CODECS}
    pub decode_codecs: HashSet<String>,
    pub safe_str: HashSet<String>,
}

impl MethTables {
    pub(crate) fn new(pym: &B<'_>) -> R<Self> {
        Ok(MethTables {
            text_codecs: hs(&pym.getattr("TEXT_CODECS")?, |s| s.replace('_', "-"))?,
            decode_codecs: hs(&pym.getattr("DECODE_CODECS")?, |s| s.to_string())?,
            safe_str: hs(&pym.getattr("SAFE_STR")?, |s| s.to_string())?,
        })
    }
}

fn is_exc(py: Python<'_>, e: &PyErr) -> bool {
    e.is_instance_of::<PyException>(py)
}

impl<'a, 'py> A<'a, 'py> {
    /// conc(x) if conc(x) is not NOVAL else (text(x) or PH)
    fn conc_or_text(&self, x: &B<'py>) -> R<B<'py>> {
        let c = self.conc(x)?;
        if !self.is_noval(&c) {
            return Ok(c);
        }
        let t = self.text(x)?;
        Ok(if t.is_truthy()? { t } else { self.pstr("XUNKX") })
    }

    /// text(i) or PH for each item
    fn texts_or_ph(&self, items: &Bound<'py, PyList>) -> R<Bound<'py, PyList>> {
        let out = PyList::empty(self.py);
        for i in items.iter() {
            let t = self.text(&i)?;
            out.append(if t.is_truthy()? { t } else { self.pstr("XUNKX") })?;
        }
        Ok(out)
    }

    /// texts(v)
    fn texts(&self, v: &B<'py>) -> R<Vec<B<'py>>> {
        let mut all = vec![v.clone()];
        all.extend(self.m_items(v, intern!(self.py, "alts"))?);
        let mut out = Vec::new();
        for a in &all {
            let t = self.text(a)?;
            if t.is_instance_of::<PyString>() {
                out.push(t);
            }
        }
        Ok(out)
    }

    /// V(NOVAL, tags, partial=p)
    fn partial_v(&self, tags: &B<'py>, p: B<'py>) -> R<B<'py>> {
        self.vm(g!(self, noval), tags, &self.none(), &[(intern!(self.py, "partial"), p)])
    }

    pub(crate) fn set_tags(&self, obj: &B<'py>, more: &B<'py>) -> R<()> {
        obj.setattr(intern!(self.py, "tags"), self.tags(obj)?.bitor(more)?)
    }
}

/// args[i] if there is one, else kw[name], else the default (python.py's _arg)
fn arg_of<'py>(a: &A<'_, 'py>, args: &[B<'py>], kw: &Bound<'py, PyDict>, i: usize, name: &str, default: Option<B<'py>>) -> R<B<'py>> {
    if args.len() > i {
        return Ok(args[i].clone());
    }
    if let Some(v) = kw.get_item(name)? {
        return Ok(v);
    }
    match default {
        Some(d) => Ok(d),
        None => a.unknown(),
    }
}

/// Interp.method(obj, name, fv, args, kw, sc, ph, node)
#[allow(clippy::too_many_arguments)]
pub(crate) fn method<'py>(a: &A<'_, 'py>, obj: &B<'py>, name: &B<'py>, fv: &B<'py>, args: &B<'py>, kw: &B<'py>,
                          sc: &B<'py>, ph: &B<'py>, node: &B<'py>) -> R<B<'py>> {
    let py = a.py;
    if a.deep() {
        return a.hand_or_pym(intern!(py, "method"), vec![obj.clone(), name.clone(), fv.clone(), args.clone(), kw.clone(),
                                                         sc.clone(), ph.clone(), node.clone()]);
    }
    let _f = a.fr();
    if obj.is_none() {
        return generic(a, fv, args, kw, ph);
    }
    let nm = as_str(name).map(|s| s.to_string());
    let nm = match nm {
        Some(n) => n,
        None => return a.pym(intern!(py, "method"), vec![obj.clone(), name.clone(), fv.clone(), args.clone(), kw.clone(),
                                                         sc.clone(), ph.clone(), node.clone()]),
    };
    let n = nm.as_str();
    let argv = items_of(args)?;
    let kwd = kw.downcast::<PyDict>()?;
    let r = a.rf(obj)?;
    let rs = as_str(&r).map(|s| s.to_string());
    let otags = a.tags(obj)?;
    let pymeth = |m: &Bound<'py, PyString>, xs: Vec<B<'py>>| a.pym(m, xs);
    match rs.as_deref() {
        Some("os.environ") => {
            if matches!(n, "get" | "setdefault" | "pop" | "__getitem__") {
                let k = if !argv.is_empty() { argv[0].clone() } else { a.unknown()? };
                return env_get(a, &k, argv.get(1));
            }
            if n == "copy" {
                return Ok(obj.clone());
            }
            if matches!(n, "items" | "keys" | "values" | "__iter__" | "__repr__" | "__str__") {
                return a.vm(g!(a, noval), &a.fs_of(&["SECRET"])?, &a.none(), &[(intern!(py, "environ"), a.bool_(true))]);
            }
            return a.unknown();
        }
        Some("#file") => {
            return pymeth(intern!(py, "file_method"), vec![obj.clone(), name.clone(), args.clone(), kw.clone(), ph.clone(), node.clone()]);
        }
        Some("#loader") => {
            let pv = a.m(obj, intern!(py, "path"))?;
            let pv = if pv.is_truthy()? { pv } else { a.unknown()? };
            let f = pymeth(intern!(py, "open_file"), vec![pv.clone(), a.pstr("r"), ph.clone(), node.clone()])?;
            let code = a.vm(g!(a, noval), &a.tags(&f)?, &a.none(), &[(intern!(py, "fromfile"), pv)])?;
            if matches!(n, "load_module" | "exec_module") {
                pymeth(intern!(py, "exec_code"), vec![code, ph.clone(), node.clone(), sc.clone()])?;
                return a.unknown();
            }
            return if matches!(n, "get_code" | "get_source" | "get_data") { Ok(code) } else { a.unknown() };
        }
        Some("#sock") => {
            return pymeth(intern!(py, "sock_method"), vec![obj.clone(), name.clone(), args.clone(), kw.clone(), ph.clone(), node.clone()]);
        }
        Some("#http") => {
            if g!(a, http_verbs).contains(name)? {
                let m = a.m(obj, intern!(py, "mod"))?;
                let m = if m.is_truthy()? { m } else { a.pstr("requests") };
                let refn = PyString::new(py, &format!("{}.{}", m.str()?, n)).into_any();
                let kwa = PyDict::new(py);
                kwa.set_item("base", a.m(obj, intern!(py, "base"))?)?;
                let all = PyTuple::new(py, [refn, args.clone(), kw.clone(), sc.clone(), ph.clone(), node.clone()])?;
                return a.callout(|| a.it.getattr(intern!(py, "h_http"))?.call(all, Some(&kwa)));
            }
            return a.nov(&otags);
        }
        Some("#httpconn") => {
            if matches!(n, "request" | "putrequest" | "send") {
                let host = a.m(obj, intern!(py, "host"))?;
                let host = if host.is_truthy()? { host } else { a.unknown()? };
                let path = if argv.len() > 1 {
                    argv[1].clone()
                } else {
                    match kwd.get_item("url")? { Some(u) => u, None => a.v1(&a.pstr(""))? }
                };
                let th = a.text(&host)?;
                let tp = a.text(&path)?;
                let target = (if th.is_truthy()? { th } else { a.pstr("XUNKX") }).add(if tp.is_truthy()? { tp } else { a.pstr("") })?;
                let tv = if !target.contains("XUNKX")? { a.v1(&target)? } else { a.partial_v(g!(a, fs_empty), target)? };
                let payload = PyList::new(py, argv.iter().cloned().chain(kwd.values().iter()).collect::<Vec<_>>())?.into_any();
                pymeth(intern!(py, "send"), vec![tv, payload, ph.clone(), node.clone()])?;
                return a.unknown();
            }
            if n == "getresponse" {
                return a.nov(&a.fs_of(&["NET"])?);
            }
            return a.nov(&otags);
        }
        Some("#smtp") => {
            if matches!(n, "sendmail" | "send_message") {
                let host = a.m(obj, intern!(py, "host"))?;
                let host = if host.is_truthy()? { host } else { a.unknown()? };
                let payload = PyList::new(py, argv.iter().cloned().chain(kwd.values().iter()).collect::<Vec<_>>())?.into_any();
                pymeth(intern!(py, "send"), vec![host, payload, ph.clone(), node.clone()])?;
            }
            return a.unknown();
        }
        Some("#request") => {
            if matches!(n, "add_header" | "add_unredirected_header") {
                let meta = a.vmeta(obj)?;
                let prev = meta.call_method1(intern!(py, "get"), ("payload", PyList::empty(py)))?;
                let mut l: Vec<B> = prev.try_iter()?.collect::<R<_>>()?;
                l.extend(argv.iter().cloned());
                meta.set_item("payload", PyList::new(py, l)?)?;
            }
            return a.unknown();
        }
        Some("#path") => {
            return pymeth(intern!(py, "path_method"), vec![obj.clone(), name.clone(), args.clone(), kw.clone(), sc.clone(), ph.clone(), node.clone()]);
        }
        Some("#fernet") => {
            if matches!(n, "decrypt" | "decrypt_at_time") && !argv.is_empty() {
                let tok = &argv[0];
                let mut t = a.tags(tok)?.bitor(&otags)?;
                if g!(a, const_origin).call1((tok,))?.is_truthy()? {
                    t = t.bitor(a.fs_of(&["DECODED"])?)?;
                }
                return a.nov(&t);
            }
            return a.nov(&otags);
        }
        Some("#opener") if n == "open" => {
            let all = vec![a.pstr("urllib.request.urlopen"), args.clone(), kw.clone(), sc.clone(), ph.clone(), node.clone()];
            return pymeth(intern!(py, "h_urlopen"), all);
        }
        Some("#zip") => {
            if otags.contains("NET")? {
                if matches!(n, "extractall" | "extract") {
                    let p = arg_of(a, &argv, kwd, if n == "extractall" { 0 } else { 1 }, "path", None)?;
                    pymeth(intern!(py, "taint_path"), vec![p, a.fs_of(&["NET"])?])?;
                    return a.unknown();
                }
                if matches!(n, "open" | "read" | "extractfile" | "getmembers" | "getnames" | "namelist" | "infolist" | "__enter__") {
                    return if n == "__enter__" { Ok(obj.clone()) } else { a.nov(&a.fs_of(&["NET"])?) };
                }
            }
            if n == "write" && !argv.is_empty() {
                for t in a.texts(&argv[0])? {
                    if eqs(&g!(a, path_class).call1((t,))?, "credential") {
                        pymeth(intern!(py, "taint_path"), vec![a.m(obj, intern!(py, "path"))?, a.fs_of(&["SECRET"])?])?;
                    }
                }
                if a.tags(&argv[0])?.contains("CRED_PATH")? {
                    pymeth(intern!(py, "taint_path"), vec![a.m(obj, intern!(py, "path"))?, a.fs_of(&["SECRET"])?])?;
                }
            }
            if n == "writestr" && argv.len() > 1 {
                let t = a.tags(&argv[1])?.bitand(a.fs_of(&["SECRET", "SECRET_ENV", "SYSINFO"])?)?;
                pymeth(intern!(py, "taint_path"), vec![a.m(obj, intern!(py, "path"))?, t])?;
            }
            return a.unknown();
        }
        Some("#proc") => {
            if matches!(n, "communicate" | "read") || n.starts_with("read") {
                return a.nov(&otags);
            }
            if n == "stdin" || n == "write" {
                return a.unknown();
            }
            return a.nov(&otags);
        }
        _ => {}
    }
    if a.known(obj)? {
        if let Some(r) = value_method(a, obj, n, &argv, kwd, ph)? {
            return Ok(r);
        }
    }
    let partial = a.m(obj, intern!(py, "partial"))?;
    if !partial.is_none() && matches!(n, "format" | "join" | "strip" | "rstrip" | "lstrip" | "encode" | "decode" | "replace") {
        return partial_method(a, obj, &partial, n, &argv, kwd);
    }
    if n == "decode" && !otags.contains("DECODED")? && !argv.is_empty() {
        let s = a.conc(&argv[0])?.str()?.to_string().replace('-', "_");
        let low = PyString::new(py, &s).call_method0(intern!(py, "lower"))?;
        if a.e.tables.decode_codecs.contains(as_str(&low).unwrap_or("")) {
            return a.nov(&otags.bitor(a.fs_of(&["DECODED"])?)?);
        }
    }
    if matches!(n, "read" | "readline" | "readlines" | "recv" | "json" | "text" | "content" | "iter_content" | "iter_lines"
        | "getvalue" | "fetchall" | "fetchone")
    {
        return a.nov(&otags.sub(g!(a, fs_sock))?);
    }
    let alts = a.m(obj, intern!(py, "alts"))?;
    if alts.is_truthy()? {
        let mut out: Option<B> = None;
        for x in alts.get_item(PySlice::new(py, 0, 8, 1))?.try_iter()? {
            let x = x?;
            let mv = a.vref(&a.pstr("#meth"), &[(intern!(py, "self"), x.clone()), (intern!(py, "name"), name.clone())])?;
            let r = method(a, &x, name, &mv, args, kw, sc, ph, node)?;
            out = Some(match out { None => r, Some(o) => a.merge_v(&o, &r)? });
        }
        if let Some(o) = out {
            let ot = a.tags(&o)?;
            if otags.contains("BUILD")? && !ot.contains("BUILD")? {
                return a.val(&a.c(&o)?, &ot.bitor(a.fs_of(&["BUILD"])?)?, &a.rf(&o)?, &a.vmeta(&o)?);
            }
            return Ok(o);
        }
    }
    let gv = a.val(g!(a, noval), &otags, &a.pstr("#meth"), &a.none())?;
    let out = generic(a, &gv, args, kw, ph)?;
    if n == "fileno" && otags.contains("SOCK")? {
        return a.nov(&a.fs_of(&["SOCK"])?);
    }
    Ok(out)
}

/// Interp.value_method: a method of a known list, dict, string or bytes; None when it is not one of them
pub(crate) fn value_method<'py>(a: &A<'_, 'py>, obj: &B<'py>, n: &str, args: &[B<'py>], kw: &Bound<'py, PyDict>, ph: &B<'py>) -> R<Option<B<'py>>> {
    let _f = a.fr();
    let py = a.py;
    let c = a.c(obj)?;
    let mut cargs = Vec::new();
    for x in args {
        cargs.push(a.conc(x)?);
    }
    let ckw = PyDict::new(py);
    for (k, v) in kw.iter() {
        ckw.set_item(k, a.conc(&v)?)?;
    }
    let kwv: Vec<B> = kw.values().iter().collect();
    let otags = a.tags(obj)?;
    let mut tags = otags.bitor(a.t_of(args.iter().chain(kwv.iter()))?)?;
    let vnone = || a.vnone();
    let _ = ph;
    if let Ok(l) = c.downcast::<PyList>() {
        match n {
            "append" if !args.is_empty() => {
                l.append(&args[0])?;
                a.set_tags(obj, &a.tags(&args[0])?)?;
                return Ok(Some(vnone()?));
            }
            "extend" if !args.is_empty() => {
                if let Some(items) = iter_items(a, &args[0])? {
                    l.call_method1(intern!(py, "extend"), (items,))?;
                }
                a.set_tags(obj, &a.tags(&args[0])?)?;
                return Ok(Some(vnone()?));
            }
            "insert" if args.len() == 2 && cargs[0].is_instance_of::<PyInt>() => {
                l.call_method1(intern!(py, "insert"), (&cargs[0], &args[1]))?;
                a.set_tags(obj, &a.tags(&args[1])?)?;
                return Ok(Some(vnone()?));
            }
            "reverse" => {
                l.reverse()?;
                return Ok(Some(vnone()?));
            }
            "pop" => {
                let i = if !args.is_empty() { cargs[0].clone() } else { (-1i64).into_pyobject(py)?.into_any() };
                return match l.call_method1(intern!(py, "pop"), (i,)) {
                    Ok(v) => Ok(Some(v)),
                    Err(e) if e.is_instance_of::<PyIndexError>(py) || e.is_instance_of::<PyTypeError>(py) => Ok(Some(a.nov(&otags)?)),
                    Err(e) => Err(e),
                };
            }
            "copy" => return Ok(Some(a.vt(&PyList::new(py, l.iter())?.into_any(), &otags)?)),
            "index" if !args.is_empty() => {
                let pc = a.conc(obj)?;
                if a.is_noval(&pc) {
                    return Ok(Some(a.unknown()?));
                }
                return match pc.call_method1(intern!(py, "index"), (&cargs[0],)) {
                    Ok(i) => Ok(Some(a.v1(&i)?)),
                    Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(Some(a.unknown()?)),
                    Err(e) => Err(e),
                };
            }
            _ => return Ok(None),
        }
    }
    if let Ok(d) = c.downcast::<PyDict>() {
        match n {
            "get" if !args.is_empty() => {
                let k = &cargs[0];
                if a.is_noval(k) {
                    return Ok(Some(a.nov(&otags)?));
                }
                if d.contains(k)? {
                    return Ok(Some(d.as_any().get_item(k)?));
                }
                return Ok(Some(if args.len() > 1 { args[1].clone() } else { vnone()? }));
            }
            "items" => {
                let out = PyList::empty(py);
                for (k, v) in d.iter() {
                    let kv = a.vt(&k, &otags)?;
                    let pair = PyTuple::new(py, [kv, v.clone()])?.into_any();
                    out.append(a.vt(&pair, &otags.bitor(v.getattr(intern!(py, "tags"))?)?)?)?;
                }
                return Ok(Some(a.vt(&out.into_any(), &otags)?));
            }
            "keys" => {
                let out = PyList::empty(py);
                for k in d.keys().iter() {
                    out.append(a.v1(&k)?)?;
                }
                return Ok(Some(a.vt(&out.into_any(), &otags)?));
            }
            "values" => return Ok(Some(a.vt(&PyList::new(py, d.values().iter())?.into_any(), &otags)?)),
            "update" => {
                if !args.is_empty() {
                    let ac = a.c(&args[0])?;
                    if !a.is_noval(&ac) && ac.is_instance_of::<PyDict>() {
                        d.call_method1(intern!(py, "update"), (&ac,))?;
                        a.set_tags(obj, &a.tags(&args[0])?)?;
                        return Ok(Some(vnone()?));
                    }
                }
                let upd = PyDict::new(py);
                for (k, v) in kw.iter() {
                    upd.set_item(k, v)?;
                }
                d.call_method1(intern!(py, "update"), (upd,))?;
                a.set_tags(obj, &a.t_of(args.iter().chain(kwv.iter()))?)?;
                if !args.is_empty() || kw.contains("**")? {
                    obj.setattr(intern!(py, "meta"), a.meta_with(obj, intern!(py, "open"), a.bool_(true))?)?;
                }
                return Ok(Some(vnone()?));
            }
            "setdefault" if !args.is_empty() && !a.is_noval(&cargs[0]) => {
                let dflt = if args.len() > 1 { args[1].clone() } else { vnone()? };
                return Ok(Some(d.call_method1(intern!(py, "setdefault"), (&cargs[0], dflt))?));
            }
            "pop" if !args.is_empty() && !a.is_noval(&cargs[0]) => {
                let dflt = if args.len() > 1 { args[1].clone() } else { vnone()? };
                return Ok(Some(d.call_method1(intern!(py, "pop"), (&cargs[0], dflt))?));
            }
            "copy" => return Ok(Some(a.vt(&d.copy()?.into_any(), &otags)?)),
            _ => return Ok(None),
        }
    }
    let is_str = c.is_instance_of::<PyString>();
    if !(is_str || c.is_instance_of::<PyBytes>()) || !a.e.tables.safe_str.contains(n) {
        return Ok(None);
    }
    let any_unknown = cargs.iter().any(|x| a.is_noval(x)) || ckw.values().iter().any(|x| a.is_noval(&x));
    if any_unknown {
        if n == "join" && !args.is_empty() {
            if let Some(items) = iter_items(a, &args[0])? {
                if is_str {
                    let p = c.call_method1(intern!(py, "join"), (a.texts_or_ph(&items)?,))?;
                    return Ok(Some(a.partial_v(&tags.bitor(a.path_tags(&p)?)?, p)?));
                }
            }
            return Ok(Some(a.nov(&tags)?));
        }
        if n == "format" && is_str && a.fmt_ok(&c)? {
            let mut vals = Vec::new();
            for x in args {
                vals.push(a.conc_or_text(x)?);
            }
            let kvals = PyDict::new(py);
            for (k, v) in kw.iter() {
                kvals.set_item(k, a.conc_or_text(&v)?)?;
            }
            return match c.call_method(intern!(py, "format"), PyTuple::new(py, vals)?, Some(&kvals)) {
                Ok(p) => Ok(Some(a.partial_v(&tags.bitor(a.path_tags(&p)?)?, p)?)),
                Err(e) if e.is_instance_of::<PyIndexError>(py) || e.is_instance_of::<PyKeyError>(py)
                    || e.is_instance_of::<PyValueError>(py) || e.is_instance_of::<PyTypeError>(py)
                    || e.is_instance_of::<PyAttributeError>(py) => Ok(Some(a.nov(&tags)?)),
                Err(e) => Err(e),
            };
        }
        if n == "replace" && is_str {
            return Ok(Some(a.partial_v(&tags, c.clone())?));
        }
        return Ok(Some(a.nov(&tags)?));
    }
    let lim_str = a.max_string;
    if matches!(n, "encode" | "decode") {
        let cv = if !cargs.is_empty() {
            cargs[0].clone()
        } else {
            match ckw.get_item("encoding")? { Some(x) => x, None => a.pstr("utf-8") }
        };
        let codec = cv.str()?.call_method0(intern!(py, "lower"))?;
        let cs = as_str(&codec).unwrap_or("").to_string();
        if !a.e.tables.text_codecs.contains(&cs.replace('_', "-")) {
            if a.e.tables.decode_codecs.contains(&cs.replace('-', "_")) {
                let dec = tags.bitor(a.fs_of(&["DECODED"])?)?;
                let r = (|| -> R<B<'py>> {
                    let r = g!(a, codecs_decode).call1((&c, &codec))?;
                    a.wrap(&r, &dec, true)
                })();
                return match r {
                    Ok(v) => Ok(Some(v)),
                    Err(e) if is_exc(py, &e) => Ok(Some(a.nov(&dec)?)),
                    Err(e) => Err(e),
                };
            }
            return Ok(Some(a.nov(&tags)?));
        }
    }
    let int0 = !cargs.is_empty() && cargs[0].is_instance_of::<PyInt>();
    if matches!(n, "center" | "ljust" | "rjust" | "zfill") && int0 && cargs[0].gt(lim_str)? {
        return Ok(Some(a.nov(&tags)?));
    }
    if n == "expandtabs" && int0 && cargs[0].gt(64)? {
        return Ok(Some(a.nov(&tags)?));
    }
    if matches!(n, "format" | "format_map") && is_str && !a.fmt_ok(&c)? {
        return Ok(Some(a.nov(&tags)?));
    }
    if n == "replace" && cargs.len() >= 2 {
        let (old, new) = (&cargs[0], &cargs[1]);
        let grow = (|| -> R<B<'py>> {
            let cnt = if old.is_truthy()? {
                c.call_method1(intern!(py, "count"), (old,))?
            } else {
                (c.len()? as i64 + 1).into_pyobject(py)?.into_any()
            };
            let d = new.len()? as i64 - old.len()? as i64;
            cnt.mul(d.max(0))
        })();
        let grow = match grow {
            Ok(g) => g,
            Err(e) if e.is_instance_of::<PyTypeError>(py) => return Ok(Some(a.nov(&tags)?)),
            Err(e) => return Err(e),
        };
        if grow.add(c.len()?)?.gt(lim_str)? {
            return Ok(Some(a.nov(&tags)?));
        }
    }
    if n == "join" && !cargs.is_empty() {
        let seq = &cargs[0];
        let total = (|| -> R<i64> {
            let mut t = 0i64;
            for x in seq.try_iter()? {
                t += x?.len()? as i64;
            }
            Ok(t + c.len()? as i64 * (seq.len()? as i64 - 1).max(0))
        })();
        let total = match total {
            Ok(t) => t,
            Err(e) if e.is_instance_of::<PyTypeError>(py) => return Ok(Some(a.nov(&tags)?)),
            Err(e) => return Err(e),
        };
        if total > lim_str {
            return Ok(Some(a.nov(&tags)?));
        }
        let items: Vec<B> = match iter_items(a, &args[0])? { Some(l) => l.iter().collect(), None => Vec::new() };
        tags = tags.bitor(a.t_of(items.iter())?)?;
    }
    let r = (|| -> R<B<'py>> {
        let f = if matches!(n, "maketrans" | "fromhex") { c.get_type().into_any().getattr(n)? } else { c.getattr(n)? };
        f.call(PyTuple::new(py, &cargs)?, Some(&ckw))
    })();
    let r = match r {
        Ok(r) => r,
        Err(e) if is_exc(py, &e) => return Ok(Some(a.nov(&tags)?)),
        Err(e) => return Err(e),
    };
    if n == "fromhex" {
        tags = tags.bitor(a.fs_of(&["DECODED"])?)?;
    }
    Ok(Some(a.wrap(&r, &tags, true)?))
}

/// Interp.partial_method: a string method on a partly known string
pub(crate) fn partial_method<'py>(a: &A<'_, 'py>, obj: &B<'py>, partial: &B<'py>, n: &str, args: &[B<'py>], kw: &Bound<'py, PyDict>) -> R<B<'py>> {
    let _f = a.fr();
    let py = a.py;
    let kwv: Vec<B> = kw.values().iter().collect();
    let tags = a.tags(obj)?.bitor(a.t_of(args.iter().chain(kwv.iter()))?)?;
    if n == "format" {
        let mut vals = Vec::new();
        for x in args {
            vals.push(a.conc_or_text(x)?);
        }
        let kv = PyDict::new(py);
        for (k, v) in kw.iter() {
            let c = a.conc(&v)?;
            kv.set_item(k, if a.is_noval(&c) { a.pstr("XUNKX") } else { c })?;
        }
        let p = match partial.call_method(intern!(py, "format"), PyTuple::new(py, vals)?, Some(&kv)) {
            Ok(p) => p,
            Err(e) if is_exc(py, &e) => partial.clone(),
            Err(e) => return Err(e),
        };
        return a.partial_v(&tags.bitor(a.path_tags(&p)?)?, p);
    }
    if n == "join" && !args.is_empty() {
        if let Some(items) = iter_items(a, &args[0])? {
            let p = partial.call_method1(intern!(py, "join"), (a.texts_or_ph(&items)?,))?;
            return a.partial_v(&tags.bitor(a.path_tags(&p)?)?, p);
        }
    }
    if n == "replace" && args.len() >= 2 {
        let (x, y) = (a.conc(&args[0])?, a.conc(&args[1])?);
        if x.is_instance_of::<PyString>() && y.is_instance_of::<PyString>() {
            let p = partial.call_method1(intern!(py, "replace"), (x, y))?;
            return a.partial_v(&tags.bitor(a.path_tags(&p)?)?, p);
        }
    }
    if matches!(n, "strip" | "rstrip" | "lstrip") && args.is_empty() {
        let p = partial.call_method0(n)?;
        return a.partial_v(&tags, p);
    }
    a.partial_v(&tags, partial.clone())
}
