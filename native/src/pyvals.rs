//! python.py's value helpers and the Interp methods on values (subscript, binop, f-strings, element, assignment to
//! attributes and items), in Rust: the same steps on the same objects as python.py, as pyrun's walk does.
use super::*;
use pyo3::types::{PyFloat, PyInt};

/// an ASCII-only check of _fmt_ok: no run of 6 digits and fewer than 2000 "{" (None: not ASCII, python.py decides)
fn fmt_ok_ascii(s: &str) -> Option<bool> {
    if !s.is_ascii() {
        return None;
    }
    let mut run = 0;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            run += 1;
            if run >= 6 {
                return Some(false);
            }
        } else {
            run = 0;
        }
    }
    Some(s.bytes().filter(|&b| b == b'{').count() < 2000)
}

pub(crate) fn same_type(x: &B<'_>, y: &B<'_>) -> bool {
    unsafe { ffi::Py_TYPE(x.as_ptr()) == ffi::Py_TYPE(y.as_ptr()) }
}

/// isinstance(x, (str, bytes, int, float, bool, type(None)))
fn scalar(x: &B<'_>) -> bool {
    x.is_instance_of::<PyString>() || x.is_instance_of::<PyBytes>() || x.is_instance_of::<PyInt>()
        || x.is_instance_of::<PyFloat>() || x.is_none()
}

fn is_num(x: &B<'_>) -> bool {
    x.is_instance_of::<PyInt>() || x.is_instance_of::<PyFloat>()
}

impl<'a, 'py> A<'a, 'py> {
    pub(crate) fn bool_(&self, v: bool) -> B<'py> {
        pyo3::types::PyBool::new(self.py, v).to_owned().into_any()
    }

    pub(crate) fn fs_of(&self, items: &[&str]) -> R<B<'py>> {
        Ok(PyFrozenSet::new(self.py, items.iter().map(|s| PyString::new(self.py, s)))?.into_any())
    }

    /// M(v, key, default): Some(value) when v.meta is a dict holding key (the value may be None)
    pub(crate) fn m_raw(&self, v: &B<'py>, k: &Bound<'py, PyString>) -> R<Option<B<'py>>> {
        let meta = self.vmeta(v)?;
        if let Ok(d) = meta.downcast::<PyDict>() {
            return d.get_item(k);
        }
        Ok(None)
    }

    /// list(M(v, key, ())): the items, or the error list() gives for a value that is not iterable
    pub(crate) fn m_items(&self, v: &B<'py>, k: &Bound<'py, PyString>) -> R<Vec<B<'py>>> {
        match self.m_raw(v, k)? {
            None => Ok(Vec::new()),
            Some(x) => x.try_iter()?.collect(),
        }
    }

    /// _fmt_ok(s)
    pub(crate) fn fmt_ok(&self, s: &B<'py>) -> R<bool> {
        if let Some(t) = as_str(s) {
            if let Some(r) = fmt_ok_ascii(t) {
                return Ok(r);
            }
        }
        g!(self, fmt_ok).call1((s,))?.is_truthy()
    }

    /// path_tags(p)
    pub(crate) fn path_tags(&self, p: &B<'py>) -> R<B<'py>> {
        if !p.is_instance_of::<PyString>() {
            return Ok(g!(self, fs_empty).clone());
        }
        g!(self, path_tags).call1((p,))
    }

    /// merge(a, b) (python.py)
    pub(crate) fn merge_v(&self, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
        if x.is(y) {
            return Ok(x.clone());
        }
        let py = self.py;
        let (xc, yc) = (self.c(x)?, self.c(y)?);
        let (xr, yr) = (self.rf(x)?, self.rf(y)?);
        if !(xr.is_none() || xr.is_instance_of::<PyString>()) || !(yr.is_none() || yr.is_instance_of::<PyString>()) {
            return g!(self, merge).call1((x, y));
        }
        let (xk, yk) = (!self.is_noval(&xc), !self.is_noval(&yc));
        let (xt, yt) = (self.tags(x)?, self.tags(y)?);
        if xk && yk && same_type(&xc, &yc) && scalar(&xc) && xc.eq(&yc)? {
            if xt.ge(&yt)? {
                return Ok(x.clone());
            }
            return self.val(&xc, &xt.bitor(&yt)?, &xr, &self.vmeta(x)?);
        }
        let (xe, ye) = (eqs(&xr, "os.environ"), eqs(&yr, "os.environ"));
        if xe != ye {
            let e = if xe { x } else { y };
            return self.val(g!(self, noval), &xt.bitor(&yt)?, &self.pstr("os.environ"), &self.vmeta(e)?);
        }
        let (xrt, yrt) = (xr.is_truthy()?, yr.is_truthy()?);
        if xrt && !yrt && !yk {
            return self.val(&xc, &xt.bitor(&yt)?, &xr, &self.vmeta(x)?);
        }
        if yrt && !xrt && !xk {
            return self.val(&yc, &xt.bitor(&yt)?, &yr, &self.vmeta(y)?);
        }
        if xrt && xr.eq(&yr)? && !as_str(&xr).unwrap_or("").starts_with('#') {
            return self.val(g!(self, noval), &xt.bitor(&yt)?, &xr, &self.vmeta(x)?);
        }
        let k_alts = intern!(py, "alts");
        let mut alts: Vec<B> = Vec::new();
        for (v, known) in [(x, xk), (y, yk)] {
            let mut cand = if known { vec![v.clone()] } else { Vec::new() };
            cand.extend(self.m_items(v, k_alts)?);
            for c in cand {
                if alts.len() < 16 && !alts.iter().any(|z| z.is(&c)) {
                    alts.push(c);
                }
            }
        }
        let k_partial = intern!(py, "partial");
        let px = self.m(x, k_partial)?;
        let partial = if px.is_truthy()? { px } else { self.m(y, k_partial)? };
        let meta = PyDict::new(py);
        if !alts.is_empty() {
            meta.set_item(k_alts, PyList::new(py, alts)?)?;
        }
        if partial.is_truthy()? {
            meta.set_item(k_partial, partial)?;
        }
        let meta = if meta.is_empty() { self.none() } else { meta.into_any() };
        self.val(g!(self, noval), &xt.bitor(&yt)?, &self.none(), &meta)
    }

    /// _size_ok(x, lim)
    fn size_ok(&self, x: &B<'py>) -> R<bool> {
        if x.is_instance_of::<PyString>() || x.is_instance_of::<PyBytes>() || x.is_instance_of::<pyo3::types::PyByteArray>() {
            return Ok(x.len()? as i64 <= self.max_string);
        }
        if x.is_instance_of::<PyInt>() && !x.is_instance_of::<pyo3::types::PyBool>() {
            let bits: i64 = x.call_method0(intern!(self.py, "bit_length"))?.extract()?;
            return Ok(bits <= 65536);
        }
        if x.is_instance_of::<PyList>() || x.is_instance_of::<PyTuple>() || x.is_instance_of::<PyDict>()
            || x.is_instance_of::<PySet>() || x.is_instance_of::<PyFrozenSet>()
        {
            return Ok(x.len()? as i64 <= self.max_iter);
        }
        Ok(true)
    }

    /// wrap(x, tags, lim) (lim: whether the size limit is checked)
    pub(crate) fn wrap(&self, x: &B<'py>, tags: &B<'py>, lim: bool) -> R<B<'py>> {
        self.wrap_d(x, tags, lim, 1)
    }

    fn wrap_d(&self, x: &B<'py>, tags: &B<'py>, lim: bool, depth: i64) -> R<B<'py>> {
        self.rec_check(depth)?;
        let py = self.py;
        if lim && !self.size_ok(x)? {
            let t = PyFrozenSet::new(py, tags.try_iter()?.collect::<R<Vec<_>>>()?.iter())?.into_any();
            return self.nov(&t.bitor(self.fs_of(&["OPAQUE"])?)?);
        }
        let is_list = x.is_instance_of::<PyList>();
        if is_list || x.is_instance_of::<PyTuple>() || x.is_instance_of::<PySet>() || x.is_instance_of::<PyFrozenSet>() {
            let mut items = Vec::new();
            for i in x.try_iter()? {
                items.push(self.wrap_d(&i?, tags, false, depth + 1)?);
            }
            let c = if x.is_instance_of::<PyTuple>() { PyTuple::new(py, items)?.into_any() } else { PyList::new(py, items)?.into_any() };
            return self.vt(&c, tags);
        }
        if let Ok(d) = x.downcast::<PyDict>() {
            let out = PyDict::new(py);
            for (k, i) in d.iter() {
                out.set_item(k, self.wrap_d(&i, tags, false, depth + 1)?)?;
            }
            return self.vt(&out.into_any(), tags);
        }
        let x = if x.is_instance_of::<pyo3::types::PyByteArray>() {
            PyBytes::new(py, &x.extract::<Vec<u8>>()?).into_any()
        } else {
            x.clone()
        };
        if scalar(&x) || x.is_instance_of::<pyo3::types::PyComplex>() {
            return self.vt(&x, tags);
        }
        self.nov(tags)
    }

    /// a RecursionError where python.py's recursive helper would get one: `depth` frames below the current one
    pub(crate) fn rec_check(&self, depth: i64) -> R<()> {
        if VD.with(|v| v.get()) + depth > LIMIT.with(|l| l.get()) {
            return Err(PyRecursionError::new_err("maximum recursion depth exceeded"));
        }
        Ok(())
    }

    /// _sig(v)
    pub(crate) fn sig(&self, v: &B<'py>) -> R<B<'py>> {
        let py = self.py;
        let c0 = self.c(v)?;
        let mut c = if self.is_noval(&c0) { c0 } else { self.conc(v)? };
        if !self.is_noval(&c) {
            if c.is_instance_of::<PyString>() || c.is_instance_of::<PyBytes>() {
                c = c.get_item(PySlice::new(py, 0, 64, 1))?;
            } else if !(is_num(&c) || c.is_none()) {
                c = self.pstr("#");
            }
        }
        let c = if self.is_noval(&c) { self.pstr("?") } else { c };
        let tl = PyList::new(py, self.tags(v)?.try_iter()?.collect::<R<Vec<_>>>()?)?;
        tl.sort()?;
        let partial = self.m(v, intern!(py, "partial"))?;
        let p = if partial.is_truthy()? { partial.get_item(PySlice::new(py, 0, 64, 1))? } else { self.pstr("") };
        Ok(PyTuple::new(py, [c, tl.to_tuple().into_any(), self.rf(v)?, p])?.into_any())
    }

    /// _arg_tags(vals): the tags of the Vals among vals, but the environment object's
    pub(crate) fn arg_tags(&self, vals: &[B<'py>]) -> R<B<'py>> {
        let mut keep = Vec::new();
        for v in vals {
            if self.is_val(v)? && !eqs(&self.rf(v)?, "os.environ") {
                keep.push(v.clone());
            }
        }
        self.t_of(keep.iter())
    }

    /// _may_yield(interp, node)
    pub(crate) fn may_yield(&self, interp: &B<'py>, node: &B<'py>) -> R<bool> {
        let py = self.py;
        if !interp.getattr(intern!(py, "has_yield"))?.is_truthy()? {
            return Ok(false);
        }
        let ga = |n: &Bound<'py, PyString>| -> R<B<'py>> {
            match node.getattr(n) {
                Ok(v) => Ok(v),
                Err(e) if e.is_instance_of::<PyAttributeError>(py) => Ok(self.none()),
                Err(e) => Err(e),
            }
        };
        let (a0, b0) = (ga(intern!(py, "lineno"))?, ga(intern!(py, "end_lineno"))?);
        if !interp.getattr(intern!(py, "lines_exact"))?.is_truthy()? || !a0.is_truthy()? || !b0.is_truthy()? {
            return Ok(true);
        }
        let lines = interp.getattr(intern!(py, "lines"))?;
        let part = lines.get_item(g!(self, slice_type).call1((a0.sub(1)?, b0))?)?;
        for ln in part.try_iter()? {
            if ln?.contains("yield")? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// _stdlib_ref(ref)
    pub(crate) fn stdlib_ref(&self, r: &B<'py>) -> R<bool> {
        if !(r.is_none() || r.is_instance_of::<PyString>()) {
            return g!(self, stdlib_ref).call1((r,))?.is_truthy();
        }
        let s = match as_str(r) {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(false),
        };
        if s.starts_with('#') {
            return Ok(false);
        }
        let c = self.canon(r)?;
        let cs = as_str(&c).unwrap_or("");
        let top = cs.split('.').next().unwrap_or("");
        g!(self, stdlib).contains(top)
    }

    /// text(v): the known text (bytes decoded leniently) or the partial text of an unknown string, else None
    pub(crate) fn text(&self, v: &B<'py>) -> R<B<'py>> {
        let c = self.c(v)?;
        if c.is_instance_of::<PyString>() {
            return Ok(c);
        }
        if c.is_instance_of::<PyBytes>() || c.is_instance_of::<pyo3::types::PyByteArray>() {
            let b = PyBytes::new(self.py, &c.extract::<Vec<u8>>()?);
            return b.call_method1(intern!(self.py, "decode"), ("utf-8", "replace"));
        }
        self.m(v, intern!(self.py, "partial"))
    }

    /// cands(v): the known values v may hold
    pub(crate) fn cands(&self, v: &B<'py>) -> R<Vec<B<'py>>> {
        if self.known(v)? {
            return Ok(vec![v.clone()]);
        }
        let mut out = Vec::new();
        for x in self.m_items(v, intern!(self.py, "alts"))? {
            if self.known(&x)? {
                out.push(x);
            }
        }
        Ok(out)
    }

    /// dict(meta or {}, key=value)
    pub(crate) fn meta_with(&self, v: &B<'py>, k: &Bound<'py, PyString>, x: B<'py>) -> R<B<'py>> {
        let meta = self.vmeta(v)?;
        let kw = PyDict::new(self.py);
        kw.set_item(k, x)?;
        let base = if meta.is_truthy()? { meta } else { PyDict::new(self.py).into_any() };
        g!(self, dict_type).call((base,), Some(&kw))
    }
}

// ============================================================================================ methods on values

/// Interp.element: an unknown element of an iterable
pub(crate) fn element<'py>(a: &A<'_, 'py>, it: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand_or_pym(intern!(a.py, "element"), vec![it.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    if eqs(&a.rf(it)?, "os.environ") {
        return a.vm(g!(a, noval), &a.fs_of(&["SECRET"])?, &a.none(), &[(intern!(py, "environ"), a.bool_(true))]);
    }
    let partial = a.m(it, intern!(py, "partial"))?;
    let tags = a.tags(it)?;
    if partial.is_truthy()? || tags.contains("CRED_PATH")? {
        return a.vm(g!(a, noval), &tags, &a.none(), &[(intern!(py, "partial"), partial)]);
    }
    if let Some(items) = iter_items(a, it)? {
        if !items.is_empty() {
            let mut v = items.get_item(0)?;
            for w in items.iter().skip(1).take(15) {
                v = a.merge_v(&v, &w)?;
            }
            return Ok(v);
        }
    }
    let alts = a.m(it, intern!(py, "alts"))?;
    if alts.is_truthy()? {
        let mut v = a.nov(&tags)?;
        for x in alts.try_iter()? {
            if let Some(items) = iter_items(a, &x?)? {
                for w in items.iter().take(16) {
                    v = a.merge_v(&v, &w)?;
                }
            }
        }
        return Ok(v);
    }
    a.vm(g!(a, noval), &tags.sub(g!(a, fs_sock))?, &a.none(), &[(intern!(py, "src"), it.clone())])
}

/// Interp.env_get(key, default)
pub(crate) fn env_get<'py>(a: &A<'_, 'py>, key: &B<'py>, default: Option<&B<'py>>) -> R<B<'py>> {
    if a.deep() {
        let d = default.cloned().unwrap_or_else(|| a.none());
        return a.hand_or_pym(intern!(a.py, "env_get"), vec![key.clone(), d]);
    }
    let _f = a.fr();
    let py = a.py;
    let mut names = Vec::new();
    for c in a.cands(key)? {
        let cc = a.c(&c)?;
        if cc.is_instance_of::<PyString>() {
            names.push(cc);
        }
    }
    if names.is_empty() {
        return match default {
            Some(d) => a.nov(&a.tags(d)?),
            None => a.nov(g!(a, fs_empty)),
        };
    }
    let n = &names[0];
    let up = n.call_method0(intern!(py, "upper"))?;
    let home = g!(a, home_env);
    if home.contains(&up)? {
        return a.v1(&home.get_item(&up)?);
    }
    if g!(a, sysinfo_env).contains(&up)? {
        return a.nov(&a.fs_of(&["SYSINFO"])?);
    }
    if g!(a, is_secret_env).call1((n,))?.is_truthy()? {
        return a.vm(g!(a, noval), &a.fs_of(&["SECRET_ENV"])?, &a.none(), &[(intern!(py, "envname"), n.clone())]);
    }
    a.nov(&a.fs_of(&["ENV"])?)
}

/// Interp.subscript(base, sl, sc, ph)
pub(crate) fn subscript<'py>(a: &A<'_, 'py>, base: &B<'py>, sl: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand_or_pym(intern!(a.py, "subscript"), vec![base.clone(), sl.clone(), sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let key = ev(a, sl, sc, ph)?;
    let kc = a.conc(&key)?;
    let r = a.rf(base)?;
    let rs = as_str(&r).map(|s| s.to_string());
    let rs = rs.as_deref();
    let kstr = kc.is_instance_of::<PyString>();
    let hidden = || (intern!(py, "hidden"), a.bool_(true));
    if rs == Some("os.environ") {
        return env_get(a, &key, None);
    }
    if rs == Some("sys.modules") && kstr {
        return a.vref(&a.canon(&kc)?, &[hidden()]);
    }
    if matches!(rs, Some("builtins" | "builtins.__dict__")) && kstr {
        return a.vref(&a.pstr("builtins.").add(&kc)?, &[hidden()]);
    }
    if rs == Some("#globals") && kstr {
        let v = name(a, &kc, sc)?;
        let vr = a.rf(&v)?;
        if vr.is_truthy()? {
            return a.val(&a.c(&v)?, &a.tags(&v)?, &vr, &a.meta_with(&v, intern!(py, "hidden"), a.bool_(true))?);
        }
        return Ok(v);
    }
    if rs == Some("#vars") && kstr {
        let inner = a.m(base, intern!(py, "of"))?;
        if !inner.is_none() {
            let ir = a.rf(&inner)?;
            if ir.is_truthy()? {
                let full = if !eqs(&ir, "builtins") {
                    a.canon(&PyString::new(py, &format!("{}.{}", ir.str()?, kc.str()?)).into_any())?
                } else {
                    a.pstr("builtins.").add(&kc)?
                };
                return a.vref(&full, &[hidden()]);
            }
        }
    }
    let tags = a.tags(base)?;
    let c = a.c(base)?;
    if !a.is_noval(&c) && !a.is_noval(&kc) {
        let got = (|| -> R<Option<B<'py>>> {
            if c.is_instance_of::<PyString>() || c.is_instance_of::<PyBytes>() {
                let r = c.get_item(&kc)?;
                return Ok(Some(if a.size_ok(&r)? { a.vt(&r, &tags)? } else { a.nov(&tags)? }));
            }
            let is_list = c.is_instance_of::<PyList>();
            if is_list || c.is_instance_of::<PyTuple>() {
                let r = c.get_item(&kc)?;
                if kc.is_instance_of::<PySlice>() {
                    let items: Vec<B> = r.try_iter()?.collect::<R<_>>()?;
                    let out = if is_list { PyList::new(py, items)?.into_any() } else { PyTuple::new(py, items)?.into_any() };
                    return Ok(Some(a.vt(&out, &tags)?));
                }
                return Ok(Some(if a.is_val(&r)? { r } else { a.wrap(&r, &tags, false)? }));
            }
            if let Ok(d) = c.downcast::<PyDict>() {
                // dict.get: an unhashable key is a TypeError
                let r = d.as_any().call_method1(intern!(py, "get"), (&kc,))?;
                return Ok(Some(if a.is_val(&r)? { r } else if r.is_none() { a.unknown()? } else { a.wrap(&r, &tags, false)? }));
            }
            Ok(None)
        })();
        match got {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => {}
            Err(e) if e.is_instance_of::<PyIndexError>(py) || e.is_instance_of::<PyTypeError>(py)
                || e.is_instance_of::<PyValueError>(py) || e.is_instance_of::<PyKeyError>(py) => return a.nov(&tags),
            Err(e) => return Err(e),
        }
    }
    if a.m(base, intern!(py, "partial"))?.is_truthy()? && kc.is_instance_of::<PySlice>() {
        return a.nov(&tags);
    }
    if rs == Some("#meth") && eqs(&a.m(base, intern!(py, "name"))?, "__dict__") {
        let owner = a.m(base, intern!(py, "self"))?;
        if !owner.is_none() && eqs(&a.rf(&owner)?, "builtins") && kstr {
            return a.vref(&a.pstr("builtins.").add(&kc)?, &[hidden()]);
        }
    }
    let alts = a.m(base, intern!(py, "alts"))?;
    if alts.is_truthy()? && !a.is_noval(&kc) {
        let mut out: Option<B> = None;
        for x in alts.try_iter()? {
            let node = g!(a, ast_constant).call1((&kc,))?;
            let r = subscript(a, &x?, &node, sc, ph)?;
            out = Some(match out { None => r, Some(o) => a.merge_v(&o, &r)? });
        }
        if let Some(o) = out {
            return Ok(o);
        }
    }
    if rs != Some("os.environ") {
        a.nov(&tags.sub(g!(a, fs_sock))?)
    } else {
        a.nov(g!(a, fs_empty))
    }
}

/// Interp.mkpath(p, *srcs)
pub(crate) fn mkpath<'py>(a: &A<'_, 'py>, p: &B<'py>, srcs: &[&B<'py>]) -> R<B<'py>> {
    let _f = a.fr();
    let tags = a.t_of(srcs.iter().copied())?.bitor(a.path_tags(p)?)?;
    let path = a.pstr("#path");
    if p.is_instance_of::<PyString>() && p.contains("XUNKX")? {
        return a.vm(g!(a, noval), &tags, &path, &[(intern!(a.py, "partial"), p.clone())]);
    }
    if p.is_instance_of::<PyString>() {
        return a.val(p, &tags, &path, &a.none());
    }
    a.val(g!(a, noval), &tags, &path, &a.none())
}

/// Interp.binop(op, a, b)
pub(crate) fn binop<'py>(a: &A<'_, 'py>, op: &B<'py>, x: &B<'py>, y: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand_or_pym(intern!(a.py, "binop"), vec![op.clone(), x.clone(), y.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let ok = a.kind(op);
    let tags = a.tags(x)?.bitor(a.tags(y)?)?;
    if eqs(&a.rf(x)?, "#path") && ok == Some(K::Div) {
        let ph_ = a.pstr("XUNKX");
        let ta = a.text(x)?;
        let tb = a.text(y)?;
        let pa = if ta.is_truthy()? { ta } else { ph_.clone() };
        let pb = if tb.is_truthy()? { tb } else { ph_ };
        let abs = pb.call_method1(intern!(py, "startswith"), (("/", "~"),))?.is_truthy()?;
        let p = if abs { pb } else { pa.call_method1(intern!(py, "rstrip"), ("/",))?.add("/")?.add(&pb)? };
        return mkpath(a, &p, &[x, y]);
    }
    let (ca, cb) = (a.conc(x)?, a.conc(y)?);
    let (xk, yk) = (a.known(x)?, a.known(y)?);
    if !a.is_noval(&ca) && !a.is_noval(&cb) {
        if ok == Some(K::Mod) && (ca.is_instance_of::<PyString>() || ca.is_instance_of::<PyBytes>()) {
            if ca.is_instance_of::<PyString>() && !a.fmt_ok(&ca)? {
                return a.nov(&tags);
            }
            return a.wrap(&ca.rem(&cb)?, &tags, true);
        }
        if ok == Some(K::Mult) {
            let n = if cb.is_instance_of::<PyInt>() { Some(&cb) } else if ca.is_instance_of::<PyInt>() { Some(&ca) } else { None };
            let seq = if !ca.is_instance_of::<PyInt>() { &ca } else { &cb };
            if let Some(n) = n {
                if seq.hasattr(intern!(py, "__len__"))? {
                    let m = if n.lt(0)? { 0i64.into_pyobject(py)?.into_any() } else { n.clone() };
                    let size = seq.len()?.into_pyobject(py)?.into_any().mul(m)?;
                    if size.gt(a.max_string)? {
                        return a.nov(&tags);
                    }
                }
            }
        }
        let (ai, bi) = (ca.is_instance_of::<PyInt>(), cb.is_instance_of::<PyInt>());
        if matches!(ok, Some(K::LShift | K::Pow)) && bi && (cb.gt(4096)? || cb.lt(0)?) && ai && ca.abs()?.gt(1)? {
            return a.nov(&tags);
        }
        if ok == Some(K::Pow) && ai && bi {
            let bits = ca.abs()?.call_method0(intern!(py, "bit_length"))?;
            let m = if cb.lt(0)? { 0i64.into_pyobject(py)?.into_any() } else { cb.clone() };
            if bits.mul(m)?.gt(65536)? {
                return a.nov(&tags);
            }
        }
        let r = match ok {
            Some(K::Add) => {
                if (ca.is_instance_of::<PyList>() || ca.is_instance_of::<PyTuple>()) && xk && yk {
                    let (xc, yc) = (a.c(x)?, a.c(y)?);
                    let mut items: Vec<B> = xc.try_iter()?.collect::<R<_>>()?;
                    for i in yc.try_iter()? {
                        items.push(i?);
                    }
                    let out = if xc.is_instance_of::<PyTuple>() { PyTuple::new(py, items)?.into_any() } else { PyList::new(py, items)?.into_any() };
                    return a.vt(&out, &tags);
                }
                ca.add(&cb)?
            }
            Some(K::Sub) => ca.sub(&cb)?,
            Some(K::Mult) => ca.mul(&cb)?,
            Some(K::FloorDiv) => ca.floor_div(&cb)?,
            Some(K::Div) => ca.div(&cb)?,
            Some(K::Mod) => ca.rem(&cb)?,
            Some(K::Pow) => ca.pow(&cb, py.None())?,
            Some(K::LShift) => ca.lshift(&cb)?,
            Some(K::RShift) => ca.rshift(&cb)?,
            Some(K::BitXor) => ca.bitxor(&cb)?,
            Some(K::BitAnd) => ca.bitand(&cb)?,
            Some(K::BitOr) => ca.bitor(&cb)?,
            _ => return a.nov(&tags.bitor(a.fs_of(&["OPAQUE"])?)?),
        };
        return a.wrap(&r, &tags, true);
    }
    let (xc, yc) = (a.c(x)?, a.c(y)?);
    if ok == Some(K::Add) && xk && yk && (xc.is_instance_of::<PyList>() || xc.is_instance_of::<PyTuple>()) && same_type(&xc, &yc) {
        let mut items: Vec<B> = xc.try_iter()?.collect::<R<_>>()?;
        for i in yc.try_iter()? {
            items.push(i?);
        }
        let out = if xc.is_instance_of::<PyTuple>() { PyTuple::new(py, items)?.into_any() } else { PyList::new(py, items)?.into_any() };
        return a.vt(&out, &tags);
    }
    if ok == Some(K::Add) {
        let (ta, tb) = (a.text(x)?, a.text(y)?);
        if (!ta.is_none() || !tb.is_none()) && !(is_num(&ca) || is_num(&cb)) {
            let ph_ = a.pstr("XUNKX");
            let p = (if !ta.is_none() { ta } else { ph_.clone() }).add(if !tb.is_none() { tb } else { ph_ })?;
            let t = tags.bitor(a.path_tags(&p)?)?;
            let cut = p.get_item(PySlice::new(py, 0, a.max_string as isize, 1))?;
            return a.vm(g!(a, noval), &t, &a.none(), &[(intern!(py, "partial"), cut)]);
        }
        if xk && xc.is_instance_of::<PyList>() {
            return a.vm(g!(a, noval), &tags, &a.none(), &[(intern!(py, "head"), xc)]);
        }
        if yk && yc.is_instance_of::<PyList>() {
            return a.nov(&tags);
        }
    }
    if ok == Some(K::Mod) && xk && xc.is_instance_of::<PyString>() {
        return format_partial(a, &xc, y, "%");
    }
    a.nov(&tags)
}

/// Interp.format_partial(fmt, args, how)
pub(crate) fn format_partial<'py>(a: &A<'_, 'py>, fmt: &B<'py>, args: &B<'py>, how: &str) -> R<B<'py>> {
    let _f = a.fr();
    let py = a.py;
    if !a.fmt_ok(fmt)? {
        return a.nov(&a.tags(args)?);
    }
    let ac = a.c(args)?;
    let items: Vec<B> = if !a.is_noval(&ac) && ac.is_instance_of::<PyTuple>() {
        match iter_items(a, args)? { Some(l) => l.iter().collect(), None => Vec::new() }
    } else {
        vec![args.clone()]
    };
    let mut vals = Vec::new();
    for x in &items {
        let c = a.conc(x)?;
        if !a.is_noval(&c) {
            vals.push(c);
        } else {
            let t = a.text(x)?;
            vals.push(if t.is_truthy()? { t } else { a.pstr("XUNKX") });
        }
    }
    let p = if how == "%" {
        match fmt.rem(PyTuple::new(py, vals)?) {
            Ok(p) => p,
            Err(e) if e.is_instance_of::<PyTypeError>(py) || e.is_instance_of::<PyValueError>(py) => {
                return a.nov(&a.t_of(items.iter())?);
            }
            Err(e) => return Err(e),
        }
    } else {
        fmt.clone()
    };
    let t = a.t_of(items.iter())?.bitor(a.path_tags(&p)?)?;
    a.vm(g!(a, noval), &t, &a.none(), &[(intern!(py, "partial"), p)])
}

/// Interp.fstring(node, sc, ph)
pub(crate) fn fstring<'py>(a: &A<'_, 'py>, node: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<B<'py>> {
    if a.deep() {
        return a.hand_or_pym(intern!(a.py, "fstring"), vec![node.clone(), sc.clone(), ph.clone()]);
    }
    let _f = a.fr();
    let py = a.py;
    let parts = PyList::empty(py);
    let tags = PySet::empty(py)?;
    let mut known = true;
    let ph_ = a.pstr("XUNKX");
    for v in items_of(&node.getattr(intern!(py, "values"))?)? {
        match a.kind(&v) {
            Some(K::Constant) => {
                parts.append(v.getattr(intern!(py, "value"))?.str()?)?;
            }
            Some(K::FormattedValue) => {
                let x = ev(a, &v.getattr(intern!(py, "value"))?, sc, ph)?;
                for t in a.tags(&x)?.try_iter()? {
                    tags.add(t?)?;
                }
                let mut c = a.conc(&x)?;
                let fs = v.getattr(intern!(py, "format_spec"))?;
                let spec = if !fs.is_none() {
                    let sv = fstring(a, &fs, sc, ph)?;
                    if a.known(&sv)? { a.c(&sv)? } else { a.pstr("") }
                } else {
                    a.pstr("")
                };
                if a.is_noval(&c) || a.rf(&x)?.is_truthy()? || !a.fmt_ok(&spec)? {
                    known = false;
                    let t = a.text(&x)?;
                    parts.append(if t.is_truthy()? { t } else { ph_.clone() })?;
                    continue;
                }
                let r = (|| -> R<B<'py>> {
                    let conv: i64 = v.getattr(intern!(py, "conversion"))?.extract()?;
                    if conv == 'r' as i64 {
                        c = c.repr()?.into_any();
                    } else if conv == 's' as i64 {
                        c = c.str()?.into_any();
                    } else if conv == 'a' as i64 {
                        c = unsafe {
                            let p = ffi::PyObject_ASCII(c.as_ptr());
                            if p.is_null() {
                                return Err(PyErr::fetch(py));
                            }
                            Bound::from_owned_ptr(py, p)
                        };
                    }
                    unsafe {
                        let p = ffi::PyObject_Format(c.as_ptr(), spec.as_ptr());
                        if p.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        Ok(Bound::from_owned_ptr(py, p))
                    }
                })();
                match r {
                    Ok(s) => parts.append(s)?,
                    Err(e) if e.is_instance_of::<PyTypeError>(py) || e.is_instance_of::<PyValueError>(py) => {
                        known = false;
                        parts.append(&ph_)?;
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => {}
        }
    }
    let s = PyString::new(py, "").call_method1(intern!(py, "join"), (parts,))?;
    let tfs = PyFrozenSet::new(py, tags.iter())?.into_any();
    if s.len()? as i64 > a.max_string {
        return a.nov(&tfs);
    }
    if known {
        return a.vt(&s, &tfs);
    }
    let t = tfs.bitor(a.path_tags(&s)?)?;
    a.vm(g!(a, noval), &t, &a.none(), &[(intern!(py, "partial"), s)])
}

/// Interp.assign for an attribute or an item target (the other targets are pyrun's assign)
pub(crate) fn assign_more<'py>(a: &A<'_, 'py>, k: Option<K>, t: &B<'py>, v: &B<'py>, sc: &B<'py>, ph: &B<'py>) -> R<()> {
    let py = a.py;
    match k {
        Some(K::Attribute) => {
            let tv = t.getattr(intern!(py, "value"))?;
            let at = t.getattr(intern!(py, "attr"))?;
            let base = ev(a, &tv, sc, ph)?;
            let ci = a.m(&base, intern!(py, "cls"))?;
            if ci.is_instance(g!(a, classinfo_type))? {
                ci.getattr(intern!(py, "attrs"))?.set_item(&at, v)?;
            } else if !a.m(&base, intern!(py, "file"))?.is_none() && eqs(&at, "name") {
            } else if let Ok(obj) = a.m(&base, intern!(py, "obj"))?.downcast_into::<PyDict>() {
                obj.set_item(&at, v)?;
            } else if a.kind(&tv) == Some(K::Name) && a.rf(&base)?.is_none() {
                let key = PyString::new(py, &format!("{}.{}", tv.getattr(intern!(py, "id"))?.str()?, at.str()?)).into_any();
                a.sc_set(sc, &key, v)?;
            }
            Ok(())
        }
        Some(K::Subscript) => {
            let tv = t.getattr(intern!(py, "value"))?;
            let base = ev(a, &tv, sc, ph)?;
            let key = ev(a, &t.getattr(intern!(py, "slice"))?, sc, ph)?;
            let bc = a.c(&base)?;
            let kc = a.c(&key)?;
            let (bk, kk) = (!a.is_noval(&bc), !a.is_noval(&kc));
            let k_tags = intern!(py, "tags");
            if bk && bc.is_instance_of::<PyDict>() && kk
                && (kc.is_instance_of::<PyString>() || kc.is_instance_of::<PyInt>() || kc.is_instance_of::<PyBytes>())
            {
                bc.set_item(&kc, v)?;
                base.setattr(k_tags, a.tags(&base)?.bitor(a.tags(v)?)?)?;
            } else if bk && bc.is_instance_of::<PyDict>() {
                base.setattr(intern!(py, "meta"), a.meta_with(&base, intern!(py, "open"), a.bool_(true))?)?;
            } else if bk && bc.is_instance_of::<PyList>() && kk && kc.is_instance_of::<PyInt>() {
                match bc.set_item(&kc, v) {
                    Ok(()) => base.setattr(k_tags, a.tags(&base)?.bitor(a.tags(v)?)?)?,
                    Err(e) if e.is_instance_of::<PyIndexError>(py) => {}
                    Err(e) => return Err(e),
                }
            } else if eqs(&a.rf(&base)?, "os.environ") {
            } else if a.tags(v)?.sub(a.fs_of(&["LOCAL"])?)?.is_truthy()? && a.kind(&tv) == Some(K::Name) {
                if let Some(cur) = a.sc_get(sc, &tv.getattr(intern!(py, "id"))?)? {
                    if a.rf(&cur)?.is_none() {
                        let r = (|| -> R<()> { cur.setattr(k_tags, cur.getattr(k_tags)?.bitor(a.tags(v)?)?) })();
                        match r {
                            Ok(()) => {}
                            Err(e) if e.is_instance_of::<PyAttributeError>(py) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Interp.attr for a #path or #file base (what is not one of them is pyrun's attr_)
pub(crate) fn attr_path<'py>(a: &A<'_, 'py>, base: &B<'py>, at: &B<'py>, rs: &str) -> R<Option<B<'py>>> {
    let py = a.py;
    if rs == "#path" {
        let s = a.c(base)?;
        let s = if s.is_instance_of::<PyString>() {
            s
        } else if s.is_instance_of::<PyBytes>() || s.is_instance_of::<pyo3::types::PyByteArray>() {
            PyBytes::new(py, &s.extract::<Vec<u8>>()?).call_method1(intern!(py, "decode"), ("utf-8", "replace"))?
        } else {
            a.none()
        };
        let p = if s.is_truthy()? {
            s
        } else {
            let pa = a.m(base, intern!(py, "partial"))?;
            if pa.is_truthy()? { pa } else { a.pstr("") }
        };
        let atn = as_str(at).unwrap_or("");
        if atn == "parent" {
            let st = p.call_method1(intern!(py, "rstrip"), ("/",))?;
            let q = if st.contains("/")? {
                st.call_method1(intern!(py, "rsplit"), ("/", 1))?.get_item(0)?
            } else {
                a.pstr(".")
            };
            return Ok(Some(mkpath(a, &q, &[base])?));
        }
        if matches!(atn, "name" | "stem" | "suffix") {
            let mut last = p.call_method1(intern!(py, "rstrip"), ("/",))?.call_method1(intern!(py, "rsplit"), ("/", 1))?.get_item(-1)?;
            if atn == "stem" {
                last = last.call_method1(intern!(py, "rsplit"), (".", 1))?.get_item(0)?;
            }
            if atn == "suffix" {
                last = if last.contains(".")? {
                    a.pstr(".").add(last.call_method1(intern!(py, "rsplit"), (".", 1))?.get_item(1)?)?
                } else {
                    a.pstr("")
                };
            }
            let tags = a.tags(base)?;
            return Ok(Some(if a.known(base)? { a.vt(&last, &tags)? } else { a.nov(&tags)? }));
        }
        return Ok(None);
    }
    if rs == "#file" && eqs(at, "name") {
        let pv = a.m(base, intern!(py, "path"))?;
        let pv = if pv.is_truthy()? { pv } else { a.unknown()? };
        let written = match a.m_raw(base, intern!(py, "written"))? { Some(w) => w, None => g!(a, fs_empty).clone() };
        let extra = if written.contains("NET")? { a.fs_of(&["NET_FILE"])? } else { g!(a, fs_empty).clone() };
        return Ok(Some(a.val(&a.c(&pv)?, &a.tags(&pv)?.bitor(extra)?, &a.none(), &a.vmeta(&pv)?)?));
    }
    Ok(None)
}
