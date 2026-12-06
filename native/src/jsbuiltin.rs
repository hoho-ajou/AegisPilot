//! behavior/js.py Analyzer's built-ins in Rust (call_ref and what it leads to: processes, sources, decoders, files,
//! network, methods of strings / arrays / buffers / objects), line by line as js.py has them. Python's codecs, regexes
//! and json are called through small helpers in js.py (_rs_*), so their results and errors are Python's own.
use crate::jsan::*;
use crate::jsast::N;
use crate::jstr::{py_range, JStr, SB};
use crate::jsval::*;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};
use std::rc::Rc;

fn js(s: &str) -> JStr {
    JStr::from_str(s)
}

fn arg(args: &[V], i: usize) -> V {
    args.get(i).cloned().unwrap_or_else(undef)
}

fn kind_is(v: &V, k: &str) -> bool {
    v.obj() == Some(k)
}

const EXEC_REFS: &[&str] = &["eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext",
    "vm.Script", "vm.compileFunction", "vm.SourceTextModule"];
const PROC_METHODS: &[&str] = &["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"];
const HTTP_MODS: &[&str] = &["http", "https", "http2"];
const CLIENT_MODS: &[&str] = &["axios", "node-fetch", "got", "request", "undici", "superagent", "needle", "cross-fetch",
    "isomorphic-fetch", "phin", "bent"];
const SEND_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "request", "fetch", "options"];
const SHELL_PROGS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe",
    "pwsh", "/bin/sh", "/bin/bash", "/bin/zsh"];

fn b64encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if ch.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if ch.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// enc of Buffer / TextEncoder calls: (a.s() or "utf8").lower().replace("-", "")
fn enc_of(py: Python<'_>, a: &V) -> R<String> {
    if let C::Str(s) = &a.c {
        let s = if s.is_empty() { js("utf8") } else { s.clone() };
        let low = match s.lower_ascii() {
            Some(l) => l,
            None => {
                let o = s.to_py(py).r(py)?.call_method0("lower").r(py)?;
                JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?
            }
        };
        return Ok(low.to_string_lossy().replace('-', ""));
    }
    Ok("utf8".into())
}

impl<'a, 'py> An<'a, 'py> {
    fn ph(&self) -> JStr {
        JStr::ch(PH)
    }

    // ---------------------------------------------------------------- built-ins by name
    pub fn call_ref(&mut self, fnv: &V, args: &[V], n: &Site, new: bool) -> R<Option<V>> {
        let _fr = fr()?;
        let r = fnv.r.clone().unwrap_or_else(JStr::empty);
        let pos = match n {
            Site::Node(x) => x.pos(),
            Site::Synth => 0,
        };
        let hidden = fnv.hidden();
        let a0 = arg(args, 0);
        let a1 = arg(args, 1);
        let (head, meth) = rpartition(&r);
        if hidden && (r.in_list(EXEC_REFS) || (head.eq_str("child_process") && meth.in_list(PROC_METHODS))) {
            self.emit("hidden_call", pos)?;
        }
        if r.eq_str("import") && self.import_code(&a0, pos)? {
            return Ok(Some(unk(tags_of(&[&a0]))));
        }
        if r.eq_str("require") || r.eq_str("import") {
            let rv = self.require(&a0, pos)?;
            let literal = match n {
                Site::Node(x) => match &**x {
                    N::Call(_, _, a) | N::New(_, _, a) => match a.first().map(|x| &**x) {
                        Some(N::Str(_, _, esc)) => !*esc,
                        _ => false,
                    },
                    _ => false,
                },
                Site::Synth => false,
            };
            let has_ref = rv.r.as_ref().map(|x| !x.is_empty()).unwrap_or(false);
            return Ok(Some(if (hidden || !literal) && has_ref { with_meta(&rv, |m| m.hidden = true) } else { rv }));
        }
        if r.eq_str("eval") {
            let indirect = fnv.meta().map(|m| m.indirect).unwrap_or(false);
            return Ok(Some(self.exec_code(&a0, pos, !indirect)?));
        }
        if r.eq_str("Function") || r.eq_str("Function.prototype.constructor") || r.ends_with_str(".constructor.constructor") {
            let body = args.last().cloned().unwrap_or_else(|| sv(JStr::empty()));
            self.exec_code(&body, pos, false)?;
            return Ok(Some(metav(C::NoVal, 0, Meta::default())));
        }
        if head.eq_str("vm")
            && meth.in_list(&["runInNewContext", "runInThisContext", "runInContext", "Script", "compileFunction", "SourceTextModule"])
        {
            self.exec_code(&a0, pos, false)?;
            return Ok(Some(metav(C::NoVal, 0, Meta { obj: Some("vmscript"), ..Default::default() })));
        }
        if head.eq_str("child_process") && meth.in_list(PROC_METHODS) {
            return Ok(Some(self.run_process(&meth, args, pos)?));
        }
        if r.in_list(&["setTimeout", "setInterval", "setImmediate", "queueMicrotask", "process.nextTick", "Promise",
            "process.on", "process.once", "process.addListener"])
        {
            if r.eq_str("Promise") {
                let noop = metav(C::NoVal, 0, Meta::default());
                self.run_callbacks(args, &[noop.clone(), noop])?;
                return Ok(Some(unk(0)));
            }
            let u = unk(0);
            self.run_callbacks(args, &[u.clone(), u])?;
            return Ok(Some(unk(0)));
        }
        if r.eq_str("Reflect.apply") {
            let rest = match args.get(2).map(|a| &a.c) {
                Some(C::List(l)) => l.borrow().clone(),
                _ => vec![],
            };
            return Ok(Some(self.apply(&a0, rest, None, n, false)?));
        }
        if r.eq_str("Reflect.construct") {
            let rest = match &a1.c {
                C::List(l) => l.borrow().clone(),
                _ => vec![],
            };
            return Ok(Some(self.apply(&a0, rest, None, n, true)?));
        }
        let _ = new;
        if let Some(v) = self.call_source(&r, &head, &meth, args, pos)? {
            return Ok(Some(v));
        }
        if let Some(v) = self.call_decoder(&r, &head, &meth, args)? {
            return Ok(Some(v));
        }
        if let Some(v) = self.call_fs(&r, &head, &meth, args, pos)? {
            return Ok(Some(v));
        }
        if let Some(v) = self.call_net(&r, &head, &meth, args, pos)? {
            return Ok(Some(v));
        }
        Ok(None)
    }

    fn import_code(&mut self, a0: &V, pos: usize) -> R<bool> {
        let _fr = fr()?;
        let py = self.py;
        let s = if a0.known() { a0.s(py)? } else { None };
        if let Some(s) = s {
            let f = self.rt.helper("_rs_data_url")?;
            let r = f.call1((s.to_py(py).r(py)?,)).r(py)?;
            if r.is_instance_of::<pyo3::types::PyBool>() {
                return Ok(false);
            }
            let code = r.get_item(0).r(py)?;
            let v = if code.is_none() {
                unk(a0.tags | DECODED)
            } else {
                let c = JStr::from_py(code.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?;
                self.mk(C::Str(c), a0.tags | DECODED, None)
            };
            self.exec_code(&v, pos, false)?;
            return Ok(true);
        }
        let hint = a0.partial().cloned().unwrap_or_else(JStr::empty);
        let low = lower(py, &hint)?;
        if low.starts_with_str("data:") || low.starts_with_str("blob:") || a0.tags & (NET | DECODED) != 0 {
            self.tag_exec(&unk(tags_of(&[a0])), pos)?;
            return Ok(true);
        }
        Ok(false)
    }

    // ---------------------------------------------------------------- processes
    fn run_process(&mut self, meth: &JStr, args: &[V], pos: usize) -> R<V> {
        let _fr = fr()?;
        let py = self.py;
        let a0 = arg(args, 0);
        let mut argv: Vec<V> = vec![];
        let mut opts: Option<V> = None;
        let execish = meth.eq_str("exec") || meth.eq_str("execSync");
        let cmd_vals: Vec<V> = if execish {
            if args.len() > 1 && args[1].c.is_dict() {
                opts = Some(args[1].clone());
            }
            vec![a0.clone()]
        } else {
            let mut prog = a0.clone();
            let rest = args.get(1).cloned();
            if let Some(rest) = &rest {
                if let C::List(l) = &rest.c {
                    argv = l.borrow().clone();
                    if args.len() > 2 && args[2].c.is_dict() {
                        opts = Some(args[2].clone());
                    }
                } else if rest.c.is_dict() {
                    opts = Some(rest.clone());
                } else if !rest.known() && rest.fn_().is_none() {
                    argv = vec![rest.clone()];
                }
            }
            if meth.eq_str("fork") {
                prog = sv(js("node"));
                let mut a = vec![a0.clone()];
                a.extend(argv);
                argv = a;
            }
            let mut c = vec![prog];
            c.extend(argv.iter().cloned());
            c
        };
        let mut tags = tags_vec(&cmd_vals);
        let prog_v = cmd_vals[0].clone();
        let variants: Vec<V> = match prog_v.alts() {
            Some(a) => (**a).clone(),
            None => vec![prog_v.clone()],
        };
        let mut programs: Vec<String> = vec![];
        let mut sysinfo = false;
        let mut network = false;
        let mut any_known = false;
        for pv in variants.iter().take(4) {
            let C::Str(pc) = &pv.c else { continue };
            any_known = true;
            let text = if execish {
                pc.clone()
            } else {
                let mut sb = SB::new();
                let mut all = vec![pv.clone()];
                all.extend(argv.iter().cloned());
                for (i, x) in all.iter().enumerate() {
                    if i > 0 {
                        sb.push(' ' as u32);
                    }
                    sb.push_str(&self.shquote(x)?);
                }
                sb.done()
            };
            let r = self.shell(&text, pos)?;
            programs.extend(r.0);
            sysinfo |= r.1;
            network |= r.2;
        }
        if !any_known {
            let hint = prog_v.partial().cloned().filter(|h| !h.is_empty());
            if let (Some(h), true) = (hint, execish) {
                let r = self.shell(&replace_cp(&h, PH, '?' as u32), pos)?;
                let progs_r = r.0.clone();
                programs.extend(r.0);
                sysinfo |= r.1;
                any_known = !progs_r.is_empty() && progs_r[0] != "?" && !progs_r[0].is_empty();
            }
            if !any_known {
                if !execish {
                    tags &= !(OPAQUE | ENV);
                }
                self.tag_exec(&unk(tags), pos)?;
            }
        } else {
            let unknown: Vec<V> = cmd_vals.iter().filter(|x| !x.known()).cloned().collect();
            let ut = tags_vec(&unknown);
            let progs: Vec<&String> = programs.iter().filter(|p| !p.is_empty()).collect();
            if ut & (NET | DECODED) != 0 && !progs.is_empty() {
                let p0 = progs[0];
                if self.rt.interpreters.contains(p0)
                    || ["python", "node", "perl", "ruby"].iter().any(|x| p0.starts_with(x))
                {
                    self.tag_exec(&unk(ut & (NET | DECODED)), pos)?;
                }
            }
        }
        for p in &programs {
            if !p.is_empty() && p != "?" && !self.rt.build.contains(p) && !p.starts_with("python") {
                self.emit("install_process", pos)?;
                break;
            }
        }
        let shell_child = programs.iter().take(1).any(|p| {
            SHELL_PROGS.contains(&p.as_str()) || SHELL_PROGS.contains(&p.rsplit('/').next().unwrap_or(""))
        });
        if shell_child {
            if let Some(o) = &opts {
                if tags_of(&[o]) & SOCK != 0 {
                    self.emit("remote_shell", pos)?;
                }
            }
        }
        let mut out_tags = 0;
        if sysinfo {
            out_tags |= SYSINFO;
        }
        if network {
            out_tags |= NET;
        }
        let out = metav(C::NoVal, out_tags, Meta { obj: Some("child"), shell: shell_child, ..Default::default() });
        let cbs: Vec<V> = args.iter().filter(|a| a.fn_().is_some()).cloned().collect();
        for cb in cbs {
            self.callback(&cb, vec![unk(0), unk(out_tags), unk(0)])?;
        }
        let _ = py;
        if meth.in_list(&["execSync", "execFileSync", "spawnSync"]) {
            return Ok(unk(out_tags));
        }
        Ok(out)
    }

    /// ctx.shell(text, phase, file, line, depth): (programs, sysinfo, network)
    fn shell(&mut self, text: &JStr, pos: usize) -> R<(Vec<String>, bool, bool)> {
        let py = self.py;
        let f = self.rt.ctx.getattr("shell").r(py)?;
        let line = self.line(pos);
        let args = vec![
            text.to_py(py).r(py)?.into_any(),
            PyString::new(py, &self.phase).into_any(),
            self.file.to_py(py).r(py)?.into_any(),
            line.into_pyobject(py).r(py)?.into_any(),
            self.depth.into_pyobject(py).r(py)?.into_any(),
        ];
        let r = self.rt.padded(&f, args)?;
        let get = |k: &str| -> R<Option<Bound<'py, PyAny>>> {
            let g = r.call_method1("get", (k,)).r(py)?;
            Ok(if g.is_none() { None } else { Some(g) })
        };
        let mut progs = vec![];
        if let Some(p) = get("programs")? {
            for x in p.try_iter().r(py)? {
                let x = x.r(py)?;
                let s = x.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?;
                progs.push(JStr::from_py(s).r(py)?.to_string_lossy());
            }
        }
        let sysinfo = match get("sysinfo")? {
            Some(x) => x.is_truthy().r(py)?,
            None => false,
        };
        let network = match get("network")? {
            Some(x) => x.is_truthy().r(py)?,
            None => false,
        };
        Ok((progs, sysinfo, network))
    }

    /// _quote(v)
    fn shquote(&self, v: &V) -> R<JStr> {
        let py = self.py;
        let s = if v.known() { to_str(py, &v.c)? } else { None };
        let s = match s {
            Some(s) => s,
            None => replace_cp(&v.partial().cloned().filter(|h| !h.is_empty()).unwrap_or_else(|| JStr::ch(PH)), PH, '?' as u32),
        };
        let f = self.rt.helper("_rs_shquote")?;
        let r = f.call1((s.to_py(py).r(py)?,)).r(py)?;
        JStr::from_py(r.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
    }

    // ---------------------------------------------------------------- sources
    fn call_source(&mut self, r: &JStr, head: &JStr, meth: &JStr, args: &[V], _pos: usize) -> R<Option<V>> {
        let _fr = fr()?;
        let py = self.py;
        if head.eq_str("os") {
            if meth.eq_str("homedir") {
                return Ok(Some(svt(js("~"), SYSINFO)));
            }
            if meth.in_list(&["hostname", "userInfo", "networkInterfaces", "cpus"]) {
                return Ok(Some(unk(SYSINFO)));
            }
            if meth.eq_str("tmpdir") {
                return Ok(Some(sv(js("/tmp"))));
            }
            if meth.in_list(&["platform", "type", "arch", "release", "endianness", "EOL", "totalmem", "freemem", "uptime"]) {
                return Ok(Some(unk(0)));
            }
        }
        if r.eq_str("process.cwd") {
            return Ok(Some(unk(SYSINFO)));
        }
        if r.in_list(&["JSON.stringify", "String", "Object.keys", "Object.values", "Object.entries", "Object.assign",
            "Array.from", "Object.fromEntries"])
        {
            let a0 = arg(args, 0);
            if r.eq_str("JSON.stringify") {
                if let Some(o) = to_py_obj(py, &a0, 0)? {
                    let f = self.rt.helper("_rs_json_dumps")?;
                    match self.rt.padded(&f, vec![o]) {
                        Ok(s) => {
                            let s = JStr::from_py(s.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?;
                            return Ok(Some(self.mk(C::Str(s), tags_of(&[&a0]) & !(NET | DECODED), None)));
                        }
                        Err(E::Ex(K::Type | K::Value)) => {}
                        Err(e) => return Err(e),
                    }
                }
                return Ok(Some(unk(tags_vec(args) & !(NET | DECODED))));
            }
            if r.eq_str("String") {
                let s = if a0.known() { to_str(py, &a0.c)? } else { None };
                return Ok(Some(match s {
                    Some(s) => self.mk(C::Str(s), a0.tags, None),
                    None => unk(tags_of(&[&a0])),
                }));
            }
            if r.in_list(&["Object.keys", "Object.values", "Object.entries"]) {
                if let C::Dict(d) = &a0.c {
                    let d = d.borrow();
                    let n = d.len().min(self.rt.max_iter.max(0) as usize);
                    let out: Vec<V> = if r.eq_str("Object.keys") {
                        d.keys[..n].iter().map(|k| sv(k.clone())).collect()
                    } else if r.eq_str("Object.values") {
                        d.vals[..n].to_vec()
                    } else {
                        (0..n)
                            .map(|i| val(C::List(crate::jsarena::list(vec![sv(d.keys[i].clone()), d.vals[i].clone()]))))
                            .collect()
                    };
                    drop(d);
                    return Ok(Some(valt(C::List(crate::jsarena::list(out)), a0.tags)));
                }
            }
            if r.eq_str("Array.from") && matches!(a0.c, C::List(_) | C::Str(_)) {
                let items: Vec<V> = match &a0.c {
                    C::List(l) => l.borrow().clone(),
                    C::Str(s) => (0..s.len().min(10000)).map(|i| svt(JStr::ch(s.at(i)), a0.tags)).collect(),
                    _ => unreachable!(),
                };
                if args.len() > 1 && args[1].fn_().is_some() {
                    return Ok(Some(self.map_items(items, &args[1], a0.tags)?));
                }
                return Ok(Some(valt(C::List(crate::jsarena::list(items)), a0.tags)));
            }
            if r.eq_str("Object.assign") && !args.is_empty() {
                if let C::Dict(d) = &a0.c {
                    for src in &args[1..] {
                        if let C::Dict(s) = &src.c {
                            let s = s.borrow().clone();
                            d.borrow_mut().update(&s);
                        } else {
                            return Ok(Some(unk(tags_vec(args))));
                        }
                    }
                    return Ok(Some(a0.clone()));
                }
            }
            return Ok(Some(unk(tags_vec(args))));
        }
        if r.in_list(&["console.log", "console.error", "console.warn", "console.info", "console.debug"]) {
            return Ok(Some(undef()));
        }
        Ok(None)
    }

    pub fn map_items(&mut self, items: Vec<V>, f: &V, tags: T) -> R<V> {
        let _fr = fr()?;
        if self.iters + items.len() as i64 > self.rt.max_iter {
            return Ok(unk(tags_vec(&items[..50.min(items.len())]) | tags));
        }
        self.iters += items.len() as i64;
        let mut out = Vec::with_capacity(items.len());
        for (i, it) in items.into_iter().enumerate() {
            out.push(self.apply(f, vec![it, val(C::Int(i as i64))], None, &Site::Synth, false)?);
        }
        Ok(valt(C::List(crate::jsarena::list(out)), tags))
    }

    // ---------------------------------------------------------------- decoders
    pub fn call_decoder(&mut self, r: &JStr, head: &JStr, meth: &JStr, args: &[V]) -> R<Option<V>> {
        let _fr = fr()?;
        let py = self.py;
        let a0 = arg(args, 0);
        let a1 = arg(args, 1);
        let pl = a0.partial().map(|p| p.iter().filter(|&c| c != PH).count()).unwrap_or(0);
        let cnst = a0.known() || pl >= 24 || a0.tags & (OPAQUE | LOCAL | DECODED) != 0;
        let dec = if cnst { DECODED } else { 0 };
        let sarg = |a: &V| -> R<Option<JStr>> { if a.known() { a.s(py) } else { Ok(None) } };
        if r.eq_str("atob") {
            if let Some(s) = sarg(&a0)? {
                match self.call_str("_rs_atob", &s) {
                    Ok(o) => return Ok(Some(self.mk(C::Str(o), a0.tags | dec, None))),
                    Err(E::Ex(K::Value | K::Type)) => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(Some(unk(tags_of(&[&a0]) | dec)));
        }
        if r.eq_str("btoa") {
            if let Some(s) = sarg(&a0)? {
                match self.call_str("_rs_btoa", &s) {
                    Ok(o) => return Ok(Some(self.mk(C::Str(o), a0.tags, None))),
                    Err(E::Ex(K::Value)) => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(Some(unk(tags_of(&[&a0]))));
        }
        if r.in_list(&["decodeURIComponent", "decodeURI", "unescape"]) {
            if let Some(s) = sarg(&a0)? {
                let o = self.call_str(if r.eq_str("unescape") { "_rs_unescape" } else { "_rs_unquote" }, &s)?;
                return Ok(Some(self.mk(C::Str(o), a0.tags | dec, None)));
            }
            return Ok(Some(unk(tags_of(&[&a0]) | dec)));
        }
        if r.in_list(&["encodeURIComponent", "encodeURI", "escape"]) {
            if let Some(s) = sarg(&a0)? {
                let o = self.call_str("_rs_quote", &s)?;
                return Ok(Some(self.mk(C::Str(o), a0.tags, None)));
            }
            return Ok(Some(unk(tags_of(&[&a0]))));
        }
        if r.eq_str("String.fromCharCode") || r.eq_str("String.fromCodePoint") {
            let mask: i64 = if r.ends_with_str("Code") { 0xFFFF } else { 0x10FFFF };
            let mut sb = SB::new();
            for a in args {
                let vals: Vec<V> = match &a.c {
                    C::List(l) => l.borrow().clone(),
                    _ => vec![a.clone()],
                };
                for x in vals {
                    let num = if x.known() { to_num(py, &x.c)? } else { None };
                    let Some(num) = num else { return Ok(Some(unk(tags_vec(args) | dec))) };
                    match py_int(py, &num) {
                        Ok(C::Int(i)) => sb.push((i & mask) as u32),
                        Ok(C::Py(p)) => {
                            let v = p.0.bind(py).bitand(mask).r(py)?;
                            sb.push(v.extract::<i64>().r(py)? as u32);
                        }
                        Ok(_) => return ex(K::Type),
                        Err(E::Ex(K::Value | K::Overflow)) => return Ok(Some(unk(tags_vec(args) | dec))),
                        Err(e) => return Err(e),
                    }
                }
            }
            return Ok(Some(self.mk(C::Str(sb.done()), tags_vec(args) | dec, None)));
        }
        if r.in_list(&["parseInt", "Number.parseInt", "Number", "parseFloat", "Number.parseFloat"]) {
            let s = if a0.known() { to_str(py, &a0.c)? } else { None };
            let Some(s) = s else { return Ok(Some(unk(tags_of(&[&a0])))) };
            let given = a1.known() && !matches!(a1.c, C::Undef);
            let rn = if given { to_num(py, &a1.c)? } else { None };
            let rn_py = match &rn {
                Some(c) => c_to_py(py, c)?,
                None => py.None().into_bound(py),
            };
            let f = self.rt.helper("_rs_parse_num")?;
            let res = f.call1((r.to_py(py).r(py)?, s.to_py(py).r(py)?, given, rn_py)).r(py);
            return Ok(Some(match res {
                Ok(t) => {
                    let c = c_from_py(py, &t.get_item(0).r(py)?)?;
                    let keep: bool = t.get_item(1).r(py)?.is_truthy().r(py)?;
                    valt(c, if keep { a0.tags } else { 0 })
                }
                Err(E::Ex(K::Value | K::Type)) => val(C::Float(f64::NAN)),
                Err(e) => return Err(e),
            }));
        }
        if r.in_list(&["Buffer.from", "Buffer", "Buffer.alloc", "Uint8Array", "Uint8Array.from", "TextEncoder"]) {
            let enc = if a1.known() { enc_of(py, &a1)? } else { "utf8".into() };
            let bufm = || Meta { buf: true, ..Default::default() };
            if let C::List(l) = &a0.c {
                let items = l.borrow().clone();
                let mut data = Vec::with_capacity(items.len());
                for x in &items {
                    let n = to_num(py, &x.c)?;
                    let b = match n {
                        None => return Ok(Some(unk(tags_of(&[&a0]) | dec))),
                        Some(n) => match py_int(py, &n) {
                            Ok(C::Int(i)) => (i & 0xFF) as u8,
                            Ok(C::Py(p)) => p.0.bind(py).bitand(0xFF).r(py)?.extract::<i64>().r(py)? as u8,
                            Ok(_) | Err(E::Ex(K::Type | K::Value)) => return Ok(Some(unk(tags_of(&[&a0]) | dec))),
                            Err(e) => return Err(e),
                        },
                    };
                    data.push(b);
                }
                return Ok(Some(self.mk(C::Bytes(Rc::from(data)), tags_of(&[&a0]) | dec, Some(bufm()))));
            }
            if let C::Bytes(b) = &a0.c {
                return Ok(Some(self.mk(C::Bytes(b.clone()), a0.tags, Some(bufm()))));
            }
            let s = sarg(&a0)?;
            let decoding = enc == "base64" || enc == "base64url" || enc == "hex";
            let Some(s) = s else {
                return Ok(Some(metav(C::NoVal, tags_of(&[&a0]) | if decoding { dec } else { 0 }, bufm())));
            };
            let f = self.rt.helper("_rs_buf")?;
            let res = f.call1((PyString::new(py, &enc), s.to_py(py).r(py)?)).r(py);
            return Ok(Some(match res {
                Ok(b) => {
                    let b = b.downcast::<PyBytes>().map_err(|_| E::Ex(K::Type))?.as_bytes().to_vec();
                    self.mk(C::Bytes(Rc::from(b)), a0.tags | if decoding { dec } else { 0 }, Some(bufm()))
                }
                Err(E::Ex(K::Value | K::Type)) => unk(a0.tags | dec),
                Err(e) => return Err(e),
            }));
        }
        if r.eq_str("Buffer.concat") {
            if let C::List(l) = &a0.c {
                let items = l.borrow().clone();
                if items.iter().all(|x| matches!(x.c, C::Bytes(_))) {
                    let mut data = vec![];
                    for x in &items {
                        if let C::Bytes(b) = &x.c {
                            data.extend_from_slice(b);
                        }
                    }
                    return Ok(Some(self.mk(C::Bytes(Rc::from(data)), tags_of(&[&a0]), Some(Meta { buf: true, ..Default::default() }))));
                }
            }
            return Ok(Some(metav(C::NoVal, tags_of(&[&a0]), Meta { buf: true, ..Default::default() })));
        }
        if head.eq_str("zlib")
            && meth.in_list(&["inflateSync", "inflateRawSync", "gunzipSync", "unzipSync", "brotliDecompressSync", "inflate",
                "gunzip", "unzip", "inflateRaw"])
        {
            if let C::Bytes(data) = &a0.c {
                if !meth.starts_with_str("brotli") {
                    let wbits: i64 = if meth.eq_str("inflateRawSync") || meth.eq_str("inflateRaw") { -15 } else { 47 };
                    let f = self.rt.helper("_rs_inflate")?;
                    let o = f.call1((PyBytes::new(py, data), wbits, self.rt.max_string)).r(py)?;
                    if !o.is_none() {
                        let b = o.downcast::<PyBytes>().map_err(|_| E::Ex(K::Type))?.as_bytes().to_vec();
                        return Ok(Some(self.mk(C::Bytes(Rc::from(b)), a0.tags | dec, Some(Meta { buf: true, ..Default::default() }))));
                    }
                }
            }
            let rv = metav(C::NoVal, tags_of(&[&a0]) | dec, Meta { buf: true, ..Default::default() });
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[unk(0), rv.clone()])?;
            return Ok(Some(rv));
        }
        if head.eq_str("crypto") && meth.in_list(&["createDecipheriv", "createDecipher", "privateDecrypt", "publicDecrypt"]) {
            return Ok(Some(metav(C::NoVal, tags_vec(args) | dec, Meta { obj: Some("decipher"), ..Default::default() })));
        }
        if r.eq_str("TextDecoder") {
            return Ok(Some(metav(C::NoVal, 0, Meta { obj: Some("textdecoder"), ..Default::default() })));
        }
        if r.eq_str("JSON.parse") {
            if let Some(s) = sarg(&a0)? {
                let f = self.rt.helper("_rs_json_loads")?;
                match self.rt.padded(&f, vec![s.to_py(py).r(py)?.into_any()]) {
                    Ok(o) => return Ok(Some(from_py_val(py, &o, a0.tags, 0)?)),
                    Err(E::Ex(K::Value | K::Recursion)) => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(Some(unk(tags_of(&[&a0]))));
        }
        Ok(None)
    }

    /// a js.py helper taking one str and giving one str
    fn call_str(&self, name: &str, s: &JStr) -> R<JStr> {
        let py = self.py;
        let f = self.rt.helper(name)?;
        let o = f.call1((s.to_py(py).r(py)?,)).r(py)?;
        JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
    }

    // ---------------------------------------------------------------- files
    fn hint_of(&self, p: &V) -> R<Option<JStr>> {
        if p.known() {
            p.s(self.py)
        } else {
            Ok(p.partial().cloned())
        }
    }

    fn file_tags(&mut self, p: &V) -> R<T> {
        let _fr = fr()?;
        let hint = self.hint_of(p)?;
        let cls = match &hint {
            Some(h) => self.rt.path_class(&replace_cp(h, PH, 'x' as u32))?,
            None => None,
        };
        if p.tags & CRED_PATH != 0 || cls == Some("credential") {
            return Ok(SECRET);
        }
        if let (true, Some(h)) = (p.known(), &hint) {
            let py = self.py;
            if self.rt.ctx.call_method1("was_downloaded", (h.to_py(py).r(py)?,)).r(py)?.is_truthy().r(py)? {
                return Ok(NET);
            }
        }
        if cls == Some("local") && p.known() {
            return Ok(LOCAL);
        }
        Ok(0)
    }

    fn write_file(&mut self, p: &V, data: Option<&V>, pos: usize) -> R<()> {
        let _fr = fr()?;
        let hint = self.hint_of(p)?;
        let cls = match &hint {
            Some(h) => self.rt.path_class(&replace_cp(h, PH, 'x' as u32))?,
            None => None,
        };
        if cls == Some("autostart") || p.tags & AUTOSTART_PATH != 0 {
            self.emit("persistence", pos)?;
        }
        if let (Some(d), true, Some(h)) = (data, p.known(), &hint) {
            if tags_of(&[d]) & NET != 0 {
                let py = self.py;
                self.rt.ctx.call_method1("add_downloaded", (h.to_py(py).r(py)?,)).r(py)?;
            }
        }
        Ok(())
    }

    fn call_fs(&mut self, r: &JStr, head: &JStr, meth: &JStr, args: &[V], pos: usize) -> R<Option<V>> {
        let _fr = fr()?;
        let py = self.py;
        if !head.in_list(&["fs", "fs.promises", "fs-extra", "graceful-fs"]) && !r.eq_str("fs") {
            if head.eq_str("path") {
                return self.call_path(meth, args).map(Some);
            }
            return Ok(None);
        }
        let a0 = arg(args, 0);
        let a1 = arg(args, 1);
        if meth.in_list(&["readFileSync", "readFile", "readJson", "readJsonSync", "createReadStream", "readlinkSync"]) {
            let tags = self.file_tags(&a0)?;
            let rv = if meth.eq_str("createReadStream") {
                metav(C::NoVal, tags, Meta { obj: Some("stream"), ..Default::default() })
            } else {
                unk(tags)
            };
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[unk(0), unk(tags)])?;
            if head.eq_str("fs.promises") || (meth.eq_str("readFile") && !rest.iter().any(|a| a.fn_().is_some())) {
                return Ok(Some(metav(C::NoVal, tags, Meta { promise: Some(unk(tags)), ..Default::default() })));
            }
            return Ok(Some(rv));
        }
        if meth.in_list(&["readdirSync", "readdir", "globSync", "statSync", "existsSync", "lstatSync"]) {
            let hint = self.hint_of(&a0)?;
            let cls = match &hint {
                Some(h) => self.rt.path_class(&replace_cp(h, PH, 'x' as u32))?,
                None => None,
            };
            let extra = if cls == Some("credential") || a0.tags & CRED_PATH != 0 { CRED_PATH } else { 0 };
            if meth.in_list(&["existsSync", "statSync", "lstatSync"]) {
                return Ok(Some(unk(0)));
            }
            let rv = unk(extra);
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[unk(0), rv.clone()])?;
            return Ok(Some(rv));
        }
        if meth.in_list(&["writeFileSync", "writeFile", "appendFileSync", "appendFile", "outputFileSync", "outputFile",
            "writeJsonSync", "writeJson"])
        {
            self.write_file(&a0, Some(&a1), pos)?;
            let rest: Vec<V> = args.iter().skip(2).cloned().collect();
            self.run_callbacks(&rest, &[unk(0)])?;
            return Ok(Some(undef()));
        }
        if meth.eq_str("createWriteStream") {
            self.write_file(&a0, None, pos)?;
            return Ok(Some(metav(C::NoVal, 0, Meta { obj: Some("wstream"), path: Some(a0.clone()), ..Default::default() })));
        }
        if meth.in_list(&["copyFileSync", "copyFile", "renameSync", "rename", "cpSync", "symlinkSync", "linkSync"]) {
            let st = self.file_tags(&a0)?;
            let d = unk(st);
            self.write_file(&a1, if st & NET != 0 { Some(&d) } else { None }, pos)?;
            return Ok(Some(undef()));
        }
        if meth.eq_str("chmodSync") || meth.eq_str("chmod") {
            if let C::Str(s) = &a0.c {
                self.rt.ctx.call_method1("mark_executable", (s.to_py(py).r(py)?,)).r(py)?;
            }
            return Ok(Some(undef()));
        }
        Ok(Some(unk(0)))
    }

    fn call_path(&mut self, meth: &JStr, args: &[V]) -> R<V> {
        let _fr = fr()?;
        if meth.in_list(&["join", "resolve", "normalize", "posix.join", "win32.join"]) {
            let mut parts = vec![];
            let slash = sv(js("/"));
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    parts.push(slash.clone());
                }
                parts.push(a.clone());
            }
            let v = self.concat(&parts)?;
            if let C::Str(s) = &v.c {
                return Ok(svt(path_norm(s), v.tags));
            }
            return Ok(v);
        }
        let a0 = arg(args, 0);
        let C::Str(s0) = &a0.c else { return Ok(unk(tags_of(&[&a0]))) };
        let s = replace_cp(s0, '\\' as u32, '/' as u32);
        let n = s.len();
        let last_slash = (0..n).rev().find(|&i| s.at(i) == '/' as u32);
        if meth.eq_str("dirname") {
            return Ok(svt(match last_slash {
                Some(i) => s.slice(0, i),
                None => js("."),
            }, a0.tags));
        }
        if meth.eq_str("basename") {
            let mut e = n;
            while e > 0 && s.at(e - 1) == '/' as u32 {
                e -= 1;
            }
            let t = s.slice(0, e);
            let st = (0..t.len()).rev().find(|&i| t.at(i) == '/' as u32).map(|i| i + 1).unwrap_or(0);
            let mut b = t.slice(st, t.len());
            if let Some(C::Str(suf)) = args.get(1).map(|a| &a.c) {
                if b.ends_with(suf) {
                    // b[:-len(suf)] (an empty suffix: b[:-0], the empty string)
                    b = if suf.is_empty() { JStr::empty() } else { b.slice(0, b.len() - suf.len()) };
                }
            }
            return Ok(svt(b, a0.tags));
        }
        if meth.eq_str("extname") {
            let st = last_slash.map(|i| i + 1).unwrap_or(0);
            let b = s.slice(st, n);
            let has_dot = (1..b.len()).any(|i| b.at(i) == '.' as u32);
            if has_dot {
                let d = (0..b.len()).rev().find(|&i| b.at(i) == '.' as u32).unwrap();
                let mut sb = SB::new();
                sb.push('.' as u32);
                sb.push_str(&b.slice(d + 1, b.len()));
                return Ok(svt(sb.done(), a0.tags));
            }
            return Ok(svt(JStr::empty(), a0.tags));
        }
        Ok(unk(a0.tags))
    }

    // ---------------------------------------------------------------- network
    fn send(&mut self, target: Option<&V>, payload: &[V], pos: usize) -> R<()> {
        let _fr = fr()?;
        let mut tags = tags_vec(payload);
        if let Some(t) = target {
            tags |= tags_of(&[t]);
        }
        let mut cls: Option<String> = None;
        if let Some(t) = target {
            let alts: Vec<V> = match t.alts() {
                Some(a) => (**a).clone(),
                None => vec![t.clone()],
            };
            for x in &alts {
                let hint = self.hint_of(x)?;
                if let Some(h) = hint {
                    cls = self.rt.endpoint_class(&replace_cp(&h, PH, 'x' as u32))?;
                    if cls.is_some() {
                        break;
                    }
                }
            }
        }
        if tags & SECRET != 0 || (tags & SECRET_ENV != 0 && cls.is_some()) {
            self.emit("secret_exfil", pos)?;
        }
        if tags & SYSINFO != 0 {
            self.emit(if cls.is_some() { "suspicious_send" } else { "sysinfo_beacon" }, pos)?;
        } else if matches!(cls.as_deref(), Some("collector") | Some("messenger")) && self.auto {
            self.emit("suspicious_send", pos)?;
        }
        Ok(())
    }

    fn url_of(&mut self, v: &V) -> R<Option<V>> {
        let _fr = fr()?;
        if let C::Dict(d) = &v.c {
            let d = d.borrow().clone();
            if d.pos_str("url").is_some() || d.pos_str("uri").is_some() {
                // d.get("url") or d.get("uri"): a Val is always true
                return Ok(d.get_str("url").or(d.get_str("uri")).cloned());
            }
            let mut parts = vec![
                d.get_str("protocol").cloned().unwrap_or_else(|| sv(js("https:"))),
                sv(js("//")),
                d.get_str("hostname").or(d.get_str("host")).cloned().unwrap_or_else(|| sv(JStr::ch(PH))),
            ];
            if let Some(p) = d.get_str("port") {
                parts.push(sv(js(":")));
                parts.push(p.clone());
            }
            if let Some(p) = d.get_str("path") {
                parts.push(p.clone());
            }
            return Ok(Some(self.concat(&parts)?));
        }
        Ok(Some(v.clone()))
    }

    fn call_net(&mut self, r: &JStr, head: &JStr, meth: &JStr, args: &[V], pos: usize) -> R<Option<V>> {
        let _fr = fr()?;
        let a0 = arg(args, 0);
        let a1 = arg(args, 1);
        let net_res = metav(C::NoVal, NET, Meta { obj: Some("res"), ..Default::default() });
        if head.in_list(HTTP_MODS) && (meth.eq_str("get") || meth.eq_str("request")) {
            self.net_calls += 1;
            let url = self.url_of(&a0)?;
            let opts = if a1.c.is_dict() { Some(a1.clone()) } else { None };
            let mut payload = vec![a0.clone()];
            if let Some(o) = &opts {
                payload.push(o.clone());
            }
            if meth.eq_str("get") {
                self.send(url.as_ref(), &payload, pos)?;
            }
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[net_res])?;
            return Ok(Some(metav(C::NoVal, NET, Meta {
                obj: Some("req"),
                url: Some(Url::V(url)),
                pay: Some(Rc::new(payload)),
                sent: meth.eq_str("get"),
                ..Default::default()
            })));
        }
        let m0 = {
            let n = r.len();
            let i = (0..n).find(|&i| r.at(i) == '.' as u32).unwrap_or(n);
            r.slice(0, i)
        };
        let is_default = {
            let mut sb = SB::new();
            sb.push_str(&m0);
            sb.push_rs(".default");
            *r == sb.done()
        };
        if r.eq_str("fetch") || r.eq_str("undici.fetch")
            || (m0.in_list(CLIENT_MODS) && (*r == m0 || meth.in_list(SEND_METHODS) || is_default))
        {
            self.net_calls += 1;
            let url = self.url_of(&a0)?;
            let payload = args.to_vec();
            self.send(url.as_ref(), &payload, pos)?;
            self.run_callbacks(args, &[unk(0), net_res.clone(), unk(NET)])?;
            return Ok(Some(metav(C::NoVal, NET, Meta { obj: Some("promise"), promise: Some(net_res), ..Default::default() })));
        }
        if (head.eq_str("dns") || head.eq_str("dns.promises")) && (meth.starts_with_str("resolve") || meth.eq_str("lookup") || meth.eq_str("reverse")) {
            self.send(Some(&a0), &[a0.clone()], pos)?;
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[unk(0), unk(NET)])?;
            return Ok(Some(unk(NET)));
        }
        if (head.eq_str("net") || head.eq_str("tls")) && meth.in_list(&["connect", "createConnection", "Socket"]) {
            let mut host = if a0.known() && (a0.c.is_num() || matches!(a0.c, C::Bool(_))) {
                Some(a1.clone())
            } else if matches!(a0.c, C::Str(_)) {
                Some(a0.clone())
            } else {
                None
            };
            if let C::Dict(d) = &a0.c {
                let d = d.borrow();
                host = d.get_str("host").or(d.get_str("hostname")).cloned();
            }
            let sock = metav(C::NoVal, SOCK, Meta { obj: Some("sock"), host: Some(Rc::new(std::cell::RefCell::new(host))), ..Default::default() });
            self.run_callbacks(args, &[])?;
            return Ok(Some(sock));
        }
        if head.eq_str("dgram") && meth.eq_str("createSocket") {
            return Ok(Some(metav(C::NoVal, SOCK, Meta { obj: Some("dgram"), host: Some(Rc::new(std::cell::RefCell::new(None))), ..Default::default() })));
        }
        if r.in_list(&["WebSocket", "ws", "ws.WebSocket"]) {
            return Ok(Some(metav(C::NoVal, NET, Meta {
                obj: Some("req"),
                url: Some(Url::V(Some(a0.clone()))),
                pay: Some(Rc::new(vec![a0.clone()])),
                sent: false,
                ..Default::default()
            })));
        }
        if r.eq_str("XMLHttpRequest") {
            return Ok(Some(metav(C::NoVal, NET, Meta { obj: Some("xhr"), url: Some(Url::Box(Rc::new(std::cell::RefCell::new(None)))), ..Default::default() })));
        }
        Ok(None)
    }

    // ---------------------------------------------------------------- methods of values and objects
    pub fn call_method(&mut self, recv: &V, n: &Site, args: &[V], fnv: &V) -> R<Option<V>> {
        let _fr = fr()?;
        let Some(callee) = n.callee() else {
            return Ok(None);
        };
        let N::Member(_, _, k, computed) = &**callee else { return Ok(None) };
        let name: Option<Key> = match &**k {
            N::Str(_, s, _) => Some(Key::S(s.clone())),
            _ if !*computed => return ex(K::Index),
            _ => fnv.meta().and_then(|m| m.name.clone()),
        };
        let Some(name) = name else { return Ok(None) };
        let a0 = arg(args, 0);
        let kind = recv.obj();
        let pos = n.callee().map(|_| match n {
            Site::Node(x) => x.pos(),
            Site::Synth => 0,
        }).unwrap_or(0);
        if name.in_list(&["on", "once", "addListener", "addEventListener", "then", "catch", "finally", "pipe", "write",
            "end", "send", "connect", "update", "final", "decode", "open", "setRequestHeader"])
        {
            let nm = name.s().unwrap().clone();
            if let Some(r) = self.object_method(recv, kind, &nm, args, pos)? {
                return Ok(Some(r));
            }
        }
        match &recv.c {
            C::Str(_) => {
                return match &name {
                    Key::S(nm) => self.str_method(recv, nm, args),
                    _ => Ok(None),
                };
            }
            C::List(_) => {
                return match &name {
                    Key::S(nm) => self.list_method(recv, nm, args).map(Some),
                    _ => Ok(Some(unk(recv.tags))),
                };
            }
            C::Bytes(_) => {
                return match &name {
                    Key::S(nm) => self.bytes_method(recv, nm, args).map(Some),
                    _ => Ok(Some(unk(recv.tags))),
                };
            }
            _ => {}
        }
        if recv.c.is_num() && name.is("toString") {
            let radix = if a0.known() && !matches!(a0.c, C::Undef) {
                let n = to_num(self.py, &a0.c)?;
                match n {
                    Some(n) if py_truthy_num(&n) =>n,
                    _ => C::Int(10),
                }
            } else {
                C::Int(10)
            };
            let radix = int_i64(self.py, &radix)?;
            return Ok(Some(svt(radix_str(self.py, &recv.c, radix)?, recv.tags)));
        }
        if recv.meta().map(|m| m.buf).unwrap_or(false) && name.is("toString") {
            return Ok(Some(unk(recv.tags)));
        }
        Ok(None)
    }

    fn object_method(&mut self, recv: &V, kind: Option<&'static str>, name: &JStr, args: &[V], pos: usize) -> R<Option<V>> {
        let _fr = fr()?;
        let py = self.py;
        let a0 = arg(args, 0);
        let tags = recv.tags & !(CRED_PATH | AUTOSTART_PATH);
        if name.in_list(&["on", "once", "addListener", "addEventListener"]) {
            let ev_name = if a0.known() { a0.s(py)? } else { None };
            let evd = ev_name.as_ref().map(|e| e.in_list(&["data", "message", "response"])).unwrap_or(false);
            let mut data = unk(tags | if matches!(kind, Some("res") | Some("req") | Some("sock")) && evd { NET } else { 0 });
            if kind == Some("req") && ev_name.as_ref().map(|e| e.eq_str("response")).unwrap_or(false) {
                data = metav(C::NoVal, NET, Meta { obj: Some("res"), ..Default::default() });
            }
            let rest: Vec<V> = args.iter().skip(1).cloned().collect();
            self.run_callbacks(&rest, &[data.clone(), data])?;
            return Ok(Some(recv.clone()));
        }
        if name.in_list(&["then", "catch", "finally"]) {
            let inner = recv.meta().and_then(|m| m.promise.clone()).unwrap_or_else(|| unk(tags));
            if name.eq_str("then") {
                let r = match args.first() {
                    Some(f) => self.callback(f, vec![inner])?,
                    None => None,
                };
                for extra in args.iter().skip(1) {
                    self.callback(extra, vec![unk(0)])?;
                }
                let res = r.unwrap_or_else(|| unk(tags));
                return Ok(Some(metav(C::NoVal, tags_of(&[&res]) | tags, Meta { obj: Some("promise"), promise: Some(res), ..Default::default() })));
            }
            self.run_callbacks(args, &[unk(0)])?;
            return Ok(Some(recv.clone()));
        }
        if name.eq_str("pipe") {
            let dest = a0.clone();
            let dkind = dest.obj();
            if dkind == Some("wstream") && recv.tags & NET != 0 {
                if let Some(p) = dest.meta().and_then(|m| m.path.clone()) {
                    if let C::Str(s) = &p.c {
                        self.rt.ctx.call_method1("add_downloaded", (s.to_py(py).r(py)?,)).r(py)?;
                    }
                }
            }
            let shell_of = |v: &V| v.meta().and_then(|m| m.child.as_ref()).map(|c| c.meta().map(|m| m.shell).unwrap_or(false)).unwrap_or(false);
            let child_src = kind == Some("childio") && shell_of(recv);
            let child_dst = dkind == Some("childio") && shell_of(&dest);
            if (child_src && dest.tags & SOCK != 0) || (child_dst && recv.tags & SOCK != 0) {
                self.emit("remote_shell", pos)?;
            }
            if dkind == Some("childio") && recv.tags & NET != 0 && shell_of(&dest) {
                self.emit("download_exec", pos)?;
            }
            return Ok(Some(dest));
        }
        if kind == Some("req") && name.in_list(&["write", "end", "send"]) {
            let mut pay: Vec<V> = args.iter().filter(|x| x.fn_().is_none()).cloned().collect();
            if let Some(p) = recv.meta().and_then(|m| m.pay.clone()) {
                pay.extend(p.iter().cloned());
            }
            let target = match recv.meta().and_then(|m| m.url.clone()) {
                Some(Url::V(v)) => v,
                Some(Url::Box(_)) => return ex(K::Type),
                None => None,
            };
            self.send(target.as_ref(), &pay, pos)?;
            self.run_callbacks(args, &[unk(0)])?;
            return Ok(Some(recv.clone()));
        }
        if kind == Some("xhr") && name.eq_str("open") {
            if let Some(Url::Box(b)) = recv.meta().and_then(|m| m.url.clone()) {
                if args.len() > 1 {
                    *b.borrow_mut() = Some(args[1].clone());
                }
            }
            return Ok(Some(undef()));
        }
        if kind == Some("xhr") && name.eq_str("send") {
            let target = match recv.meta().and_then(|m| m.url.clone()) {
                Some(Url::Box(b)) => b.borrow().clone(),
                _ => None,
            };
            let mut pay = args.to_vec();
            if let Some(t) = &target {
                pay.push(t.clone());
            }
            self.send(target.as_ref(), &pay, pos)?;
            return Ok(Some(undef()));
        }
        if matches!(kind, Some("sock") | Some("dgram")) && name.in_list(&["connect", "write", "end", "send"]) {
            let bx = recv.meta().and_then(|m| m.host.clone()).unwrap_or_else(|| Rc::new(std::cell::RefCell::new(None)));
            if name.eq_str("connect") {
                let a1 = arg(args, 1);
                let h = if a0.known() && (a0.c.is_num() || matches!(a0.c, C::Bool(_))) {
                    Some(a1)
                } else if let C::Dict(d) = &a0.c {
                    d.borrow().get_str("host").cloned()
                } else {
                    Some(a0.clone())
                };
                *bx.borrow_mut() = h;
                self.run_callbacks(args, &[])?;
                return Ok(Some(recv.clone()));
            }
            let pay: Vec<V> = args.iter().filter(|x| x.fn_().is_none()).cloned().collect();
            let mut target = bx.borrow().clone();
            if kind == Some("dgram") && args.len() >= 3 {
                target = Some(args[2].clone());
            }
            self.send(target.as_ref(), &pay, pos)?;
            return Ok(Some(recv.clone()));
        }
        if kind == Some("decipher") && (name.eq_str("update") || name.eq_str("final")) {
            let mut all = vec![recv.clone()];
            all.extend(args.iter().cloned());
            return Ok(Some(unk(tags_vec(&all) | DECODED)));
        }
        if kind == Some("textdecoder") && name.eq_str("decode") {
            if let C::Bytes(b) = &a0.c {
                let s = utf8_replace(py, b)?;
                return Ok(Some(self.mk(C::Str(s), a0.tags, None)));
            }
            return Ok(Some(unk(tags_of(&[&a0]))));
        }
        Ok(None)
    }

    pub fn str_method(&mut self, recv: &V, name: &JStr, args: &[V]) -> R<Option<V>> {
        let _fr = fr()?;
        let tags = recv.tags;
        let r = self.str_method_(recv, name, args);
        match r {
            Err(E::Ex(K::Type | K::Value | K::Re | K::Index | K::Overflow)) => Ok(Some(unk(tags))),
            r => r,
        }
    }

    fn str_method_(&mut self, recv: &V, name: &JStr, args: &[V]) -> R<Option<V>> {
        let py = self.py;
        let C::Str(s) = &recv.c else { return Ok(None) };
        let s = s.clone();
        let tags = recv.tags;
        // a = [x.c if x.known else NOVAL for x in args]
        let a: Vec<C> = args.iter().map(|x| x.c.clone()).collect();
        let a0 = a.first().cloned().unwrap_or(C::Undef);
        let a1 = a.get(1).cloned().unwrap_or(C::Undef);
        let nm = name.as_ascii().unwrap_or("");
        if !name.is_ascii() {
            return Ok(None);
        }
        // int(_to_num(x) or 0)
        let int_or0 = |x: &C| -> R<i64> {
            let n = to_num(py, x)?;
            match n {
                Some(n) if py_truthy_num(&n) =>int_i64(py, &n),
                _ => Ok(0),
            }
        };
        let int_of = |x: &C| -> R<i64> {
            match to_num(py, x)? {
                Some(n) => int_i64(py, &n),
                None => ex(K::Type),
            }
        };
        match nm {
            "toString" | "valueOf" | "toLocaleString" | "normalize" => return Ok(Some(recv.clone())),
            "toLowerCase" | "toLocaleLowerCase" => return Ok(Some(svt(lower(py, &s)?, tags))),
            "toUpperCase" | "toLocaleUpperCase" => return Ok(Some(svt(upper(py, &s)?, tags))),
            "trim" => return Ok(Some(svt(s.strip(true, true), tags))),
            "trimStart" | "trimLeft" => return Ok(Some(svt(s.strip(true, false), tags))),
            "trimEnd" | "trimRight" => return Ok(Some(svt(s.strip(false, true), tags))),
            "split" => {
                if matches!(a0, C::Undef) {
                    return Ok(Some(valt(C::List(crate::jsarena::list(vec![recv.clone()])), tags)));
                }
                if let C::Str(sep) = &a0 {
                    let parts: Vec<JStr> = if sep.is_empty() {
                        (0..s.len()).map(|i| JStr::ch(s.at(i))).collect()
                    } else {
                        s.split(sep)
                    };
                    if parts.len() as i64 > self.rt.max_iter {
                        return Ok(Some(unk(tags)));
                    }
                    let v: Vec<V> = parts.into_iter().map(|p| svt(p, tags)).collect();
                    return Ok(Some(valt(C::List(crate::jsarena::list(v)), tags)));
                }
                if let Some(rx) = args[0].regex().cloned() {
                    let f = self.rt.helper("_rs_re_split")?;
                    let o = self.rt.padded(&f, vec![rx.0.to_py(py).r(py)?.into_any(), s.to_py(py).r(py)?.into_any()])?;
                    let l = o.downcast::<PyList>().map_err(|_| E::Ex(K::Type))?;
                    let mut v = vec![];
                    for x in l.iter().take(self.rt.max_iter.max(0) as usize) {
                        let x = JStr::from_py(x.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?;
                        v.push(svt(x, tags));
                    }
                    return Ok(Some(valt(C::List(crate::jsarena::list(v)), tags)));
                }
                return Ok(Some(unk(tags)));
            }
            "slice" | "substring" | "substr" => {
                let n = s.len() as i64;
                let mut st = if matches!(a0, C::Undef) { 0 } else { int_or0(&a0)? };
                if nm == "substr" {
                    let ln = if matches!(a1, C::Undef | C::NoVal) { n } else { int_of(&a1)? };
                    st = if st < 0 { st + n } else { st };
                    let b = st.max(0);
                    let e = b.saturating_add(ln.max(0));
                    let (x, y) = py_range(s.len(), b, e);
                    return Ok(Some(svt(if x < y { s.slice(x, y) } else { JStr::empty() }, tags)));
                }
                let mut en = if matches!(a1, C::Undef | C::NoVal) { n } else { int_of(&a1)? };
                if nm == "substring" {
                    st = st.min(n).max(0);
                    en = en.min(n).max(0);
                    let (a, b) = (st.min(en), st.max(en));
                    st = a;
                    en = b;
                }
                let (x, y) = py_range(s.len(), st, en);
                return Ok(Some(svt(if x < y { s.slice(x, y) } else { JStr::empty() }, tags)));
            }
            "charAt" | "at" => {
                let i = int_or0(&a0)?;
                if nm == "charAt" && i < 0 {
                    return Ok(Some(svt(JStr::empty(), tags)));
                }
                let n = s.len() as i64;
                let j = if i < 0 { i + n } else { i };
                if 0 <= j && j < n {
                    return Ok(Some(svt(JStr::ch(s.at(j as usize)), tags)));
                }
                return Ok(Some(if nm == "charAt" { svt(JStr::empty(), tags) } else { valt(C::Undef, tags) }));
            }
            "charCodeAt" | "codePointAt" => {
                let i = if matches!(a0, C::Undef) { 0 } else { int_or0(&a0)? };
                let n = s.len() as i64;
                return Ok(Some(if 0 <= i && i < n {
                    valt(C::Int(s.at(i as usize) as i64), tags)
                } else {
                    valt(C::Float(f64::NAN), tags)
                }));
            }
            "concat" => {
                let mut parts = vec![recv.clone()];
                parts.extend(args.iter().cloned());
                return Ok(Some(self.concat(&parts)?));
            }
            "indexOf" | "lastIndexOf" | "includes" | "startsWith" | "endsWith" | "search" => {
                let C::Str(sub) = &a0 else { return Ok(Some(unk(0))) };
                let c = match nm {
                    "indexOf" | "search" => C::Int(s.find(sub)),
                    "lastIndexOf" => C::Int(s.rfind_in(sub, 0, s.len())),
                    "includes" => C::Bool(s.contains(sub)),
                    "startsWith" => C::Bool(s.starts_with(sub)),
                    _ => C::Bool(s.ends_with(sub)),
                };
                return Ok(Some(val(c)));
            }
            "repeat" => {
                let k = int_or0(&a0)?;
                if k < 0 || (s.len() as i128) * (k as i128) > self.rt.max_string as i128 {
                    return Ok(Some(unk(tags)));
                }
                return Ok(Some(svt(s.repeat(k as usize), tags)));
            }
            "padStart" | "padEnd" => {
                let w = int_or0(&a0)?;
                let fill = match &a1 {
                    C::Str(f) => f.clone(),
                    _ => js(" "),
                };
                if w > self.rt.max_string || fill.is_empty() {
                    return Ok(Some(unk(tags)));
                }
                let need = (w - s.len() as i64).max(0) as usize;
                let mut sb = SB::new();
                let mut k = 0usize;
                let fl = fill.len();
                let total = if w > 0 { (fl as i64 * w).min(need as i64) as usize } else { 0 };
                while k < total {
                    sb.push(fill.at(k % fl));
                    k += 1;
                }
                let pad = sb.done();
                return Ok(Some(svt(if nm == "padStart" { pad.add(&s) } else { s.add(&pad) }, tags)));
            }
            "replace" | "replaceAll" => {
                if args.len() > 1 && args[1].fn_().is_some() {
                    return Ok(Some(self.replace_fn(recv, args)?));
                }
                let rep_tags = tags_vec(&{
                    let mut v = vec![recv.clone()];
                    v.extend(args.iter().cloned());
                    v
                });
                let C::Str(a1s) = &a1 else { return Ok(Some(unk(rep_tags))) };
                if let C::Str(a0s) = &a0 {
                    if a0s.is_empty() {
                        return Ok(Some(if nm == "replace" { svt(a1s.add(&s), rep_tags) } else { unk(rep_tags) }));
                    }
                    let out = if nm == "replace" {
                        s.replace(a0s, a1s, 1)
                    } else {
                        if (s.count(a0s) as i128) * (a1s.len() as i128 + 1) + s.len() as i128 > self.rt.max_string as i128 {
                            return Ok(Some(unk(rep_tags)));
                        }
                        s.replace(a0s, a1s, -1)
                    };
                    return Ok(Some(self.mk(C::Str(out), rep_tags, None)));
                }
                if let Some(rx) = args[0].regex().cloned() {
                    let f = self.rt.helper("_rs_re_sub")?;
                    let o = self.rt.padded(&f, vec![
                        rx.0.to_py(py).r(py)?.into_any(),
                        rx.1.to_py(py).r(py)?.into_any(),
                        a1s.to_py(py).r(py)?.into_any(),
                        s.to_py(py).r(py)?.into_any(),
                    ])?;
                    let out = JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?;
                    return Ok(Some(self.mk(C::Str(out), rep_tags, None)));
                }
                return Ok(Some(unk(rep_tags)));
            }
            "match" => return Ok(Some(unk(tags))),
            "localeCompare" => return Ok(Some(unk(0))),
            _ => {}
        }
        Ok(None)
    }

    fn replace_fn(&mut self, recv: &V, args: &[V]) -> R<V> {
        let _fr = fr()?;
        let r = self.replace_fn_(recv, args);
        match r {
            Err(E::Ex(K::Re | K::Type)) => Ok(unk(tags_of(&[recv]))),
            r => r,
        }
    }

    fn replace_fn_(&mut self, recv: &V, args: &[V]) -> R<V> {
        let py = self.py;
        let Some(rx) = args[0].regex().cloned() else { return Ok(unk(tags_of(&[recv]))) };
        let C::Str(s) = &recv.c else { return ex(K::Type) };
        let s = s.clone();
        let f = args[1].clone();
        let h = self.rt.helper("_rs_finditer")?;
        let ms = self.rt.padded(&h, vec![rx.0.to_py(py).r(py)?.into_any(), rx.1.to_py(py).r(py)?.into_any(), s.to_py(py).r(py)?.into_any()])?;
        let ms = ms.downcast::<PyList>().map_err(|_| E::Ex(K::Type))?.clone();
        let global = rx.1.contains_cp('g' as u32);
        let mut out = SB::new();
        let mut last = 0usize;
        let mut count = 0;
        for m in ms.iter() {
            count += 1;
            if count > 2000 || self.iters > self.rt.max_iter {
                return Ok(unk(tags_of(&[recv])));
            }
            self.iters += 1;
            let t = m.downcast::<PyTuple>().map_err(|_| E::Ex(K::Type))?;
            let start: usize = t.get_item(0).r(py)?.extract().r(py)?;
            let end: usize = t.get_item(1).r(py)?.extract().r(py)?;
            if start > last {
                out.push_str(&s.slice(last, start));
            }
            let g0 = JStr::from_py(t.get_item(2).r(py)?.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?;
            let mut cargs = vec![sv(g0)];
            let groups = t.get_item(3).r(py)?;
            for g in groups.try_iter().r(py)? {
                let g = g.r(py)?;
                cargs.push(if g.is_none() {
                    undef()
                } else {
                    sv(JStr::from_py(g.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?)
                });
            }
            let r = self.apply(&f, cargs, None, &Site::Synth, false)?;
            let rs = if r.known() { to_str(py, &r.c)? } else { None };
            let Some(rs) = rs else { return Ok(unk(tags_of(&[recv, &r]))) };
            out.push_str(&rs);
            last = end;
            if !global {
                break;
            }
        }
        if last < s.len() {
            out.push_str(&s.slice(last, s.len()));
        }
        Ok(self.mk(C::Str(out.done()), recv.tags, None))
    }

    pub fn list_method(&mut self, recv: &V, name: &JStr, args: &[V]) -> R<V> {
        let _fr = fr()?;
        let py = self.py;
        let C::List(items) = &recv.c else { return ex(K::Type) };
        let items = items.clone();
        let tags = recv.tags;
        let a0 = arg(args, 0);
        let nm = if name.is_ascii() { name.as_ascii().unwrap() } else { "" };
        match nm {
            "join" => {
                let sep = if args.is_empty() || matches!(a0.c, C::Undef) {
                    js(",")
                } else if a0.known() {
                    match to_str(py, &a0.c)? {
                        Some(s) if !s.is_empty() => s,
                        _ => JStr::empty(),
                    }
                } else {
                    return Ok(unk(tags_of(&[recv, &a0])));
                };
                let list = items.borrow().clone();
                let mut strs: Vec<JStr> = Vec::with_capacity(list.len());
                for x in &list {
                    if x.known() && matches!(x.c, C::Null | C::Undef) {
                        strs.push(JStr::empty());
                        continue;
                    }
                    let s = if x.known() { to_str(py, &x.c)? } else { None };
                    match s {
                        Some(s) => strs.push(s),
                        None => {
                            let sepv = sv(sep.clone());
                            let mut parts = vec![];
                            for (i, x) in list.iter().enumerate() {
                                if i > 0 {
                                    parts.push(sepv.clone());
                                }
                                parts.push(x.clone());
                            }
                            return self.concat(&parts);
                        }
                    }
                }
                let mut refs: Vec<&JStr> = Vec::with_capacity(strs.len() * 2);
                for (i, s) in strs.iter().enumerate() {
                    if i > 0 {
                        refs.push(&sep);
                    }
                    refs.push(s);
                }
                let total: usize = refs.iter().map(|s| s.len()).sum();
                if total as i64 > self.rt.max_string {
                    return Ok(unk(tags_of(&[recv]) | OVER));
                }
                return Ok(self.mk(C::Str(JStr::concat(&refs)), tags_of(&[recv]), None));
            }
            "reverse" => {
                items.borrow_mut().reverse();
                return Ok(recv.clone());
            }
            "slice" => {
                let st = if a0.known() && !matches!(a0.c, C::Undef) {
                    match to_num(py, &a0.c)? {
                        Some(n) if py_truthy_num(&n) =>int_i64(py, &n)?,
                        _ => 0,
                    }
                } else {
                    0
                };
                let len = items.borrow().len() as i64;
                let en = if args.len() > 1 && args[1].known() && !matches!(args[1].c, C::Undef) {
                    match to_num(py, &args[1].c)? {
                        Some(n) => int_i64(py, &n)?,
                        None => return ex(K::Type),
                    }
                } else {
                    len
                };
                let (x, y) = py_range(len as usize, st, en);
                let part: Vec<V> = if x < y { items.borrow()[x..y].to_vec() } else { vec![] };
                return Ok(valt(C::List(crate::jsarena::list(part)), tags));
            }
            "concat" => {
                let mut out = items.borrow().clone();
                for x in args {
                    match &x.c {
                        C::List(l) => {
                            let l = l.borrow().clone();
                            out.extend(l);
                        }
                        _ => out.push(x.clone()),
                    }
                }
                let mut all = vec![recv.clone()];
                all.extend(args.iter().cloned());
                let t = tags_vec(&all);
                return Ok(self.mk(C::List(crate::jsarena::list(out)), t, None));
            }
            "push" | "unshift" => {
                let len = items.borrow().len();
                if ((len + args.len()) as i64) < self.rt.max_iter {
                    let mut l = items.borrow_mut();
                    if nm == "push" {
                        l.extend(args.iter().cloned());
                    } else {
                        let mut v = args.to_vec();
                        v.extend(l.drain(..));
                        *l = v;
                    }
                }
                return Ok(val(C::Int(items.borrow().len() as i64)));
            }
            "pop" | "shift" => {
                let mut l = items.borrow_mut();
                if l.is_empty() {
                    return Ok(undef());
                }
                return Ok(if nm == "pop" { l.pop().unwrap() } else { l.remove(0) });
            }
            _ => {}
        }
        if ["map", "forEach", "filter", "flatMap", "some", "every", "find"].contains(&nm) && a0.fn_().is_some() {
            let snapshot = items.borrow().clone();
            let r = self.map_items(snapshot, &a0, tags)?;
            if nm == "forEach" {
                return Ok(undef());
            }
            if nm == "filter" {
                if let C::List(rl) = &r.c {
                    let cur = items.borrow().clone();
                    let rl = rl.borrow().clone();
                    let mut out = vec![];
                    for (item, keep) in cur.iter().zip(rl.iter()) {
                        if !keep.known() {
                            return Ok(unk(tags_of(&[recv])));
                        }
                        if truthy(&keep.c) {
                            out.push(item.clone());
                        }
                    }
                    return Ok(valt(C::List(crate::jsarena::list(out)), tags));
                }
            }
            if nm == "map" {
                return Ok(r);
            }
            return Ok(unk(tags_of(&[&r, recv])));
        }
        if nm == "map" && a0.r.as_ref().map(|r| !r.is_empty()).unwrap_or(false) {
            let snapshot = items.borrow().clone();
            return self.map_items(snapshot, &a0, tags);
        }
        if nm == "reduce" && a0.fn_().is_some() {
            let cur = items.borrow().clone();
            let mut acc = if args.len() > 1 { args[1].clone() } else { cur.first().cloned().unwrap_or_else(undef) };
            let rest: Vec<V> = if args.len() > 1 { cur } else { cur.iter().skip(1).cloned().collect() };
            if self.iters + rest.len() as i64 > self.rt.max_iter {
                return Ok(unk(tags_of(&[recv])));
            }
            self.iters += rest.len() as i64;
            for (i, x) in rest.into_iter().enumerate() {
                acc = self.apply(&a0, vec![acc, x, val(C::Int(i as i64))], None, &Site::Synth, false)?;
            }
            return Ok(acc);
        }
        if nm == "includes" || nm == "indexOf" {
            return Ok(unk(0));
        }
        if nm == "toString" {
            return self.list_method(recv, &js("join"), &[]);
        }
        if nm == "fill" || nm == "sort" || nm == "flat" {
            return Ok(recv.clone());
        }
        Ok(unk(tags))
    }

    pub fn bytes_method(&mut self, recv: &V, name: &JStr, args: &[V]) -> R<V> {
        let _fr = fr()?;
        let py = self.py;
        let C::Bytes(data) = &recv.c else { return ex(K::Type) };
        let data = data.clone();
        let a0 = arg(args, 0);
        let enc = if a0.known() { enc_of(py, &a0)? } else { "utf8".into() };
        let bufm = || Meta { buf: true, ..Default::default() };
        if name.eq_str("toString") {
            let s = match enc.as_str() {
                "base64" => js(&b64encode(&data)),
                "hex" => js(&hex(&data)),
                "latin1" | "binary" | "ascii" => JStr::from_latin1(&data),
                "utf16le" | "ucs2" => {
                    let f = self.rt.helper("_rs_utf16")?;
                    let o = f.call1((PyBytes::new(py, &data),)).r(py)?;
                    JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)?
                }
                _ => utf8_replace(py, &data)?,
            };
            return Ok(self.mk(C::Str(s), recv.tags, None));
        }
        if name.eq_str("slice") || name.eq_str("subarray") {
            let st = if a0.known() && !matches!(a0.c, C::Undef) {
                match to_num(py, &a0.c)? {
                    Some(n) if py_truthy_num(&n) =>int_i64(py, &n)?,
                    _ => 0,
                }
            } else {
                0
            };
            let en = if args.len() > 1 && args[1].known() {
                match to_num(py, &args[1].c)? {
                    Some(n) => int_i64(py, &n)?,
                    None => return ex(K::Type),
                }
            } else {
                data.len() as i64
            };
            let (x, y) = py_range(data.len(), st, en);
            let part: Vec<u8> = if x < y { data[x..y].to_vec() } else { vec![] };
            return Ok(metav(C::Bytes(Rc::from(part)), recv.tags, bufm()));
        }
        if name.eq_str("reverse") {
            let mut d = data.to_vec();
            d.reverse();
            return Ok(metav(C::Bytes(Rc::from(d)), recv.tags, bufm()));
        }
        if name.eq_str("map") && a0.fn_().is_some() {
            let items: Vec<V> = data.iter().map(|b| val(C::Int(*b as i64))).collect();
            let r = self.map_items(items, &a0, recv.tags)?;
            if let C::List(l) = &r.c {
                let l = l.borrow().clone();
                let mut out = Vec::with_capacity(l.len());
                let mut ok = true;
                for x in &l {
                    let n = to_num(py, &x.c)?;
                    match n.map(|n| py_int(py, &n)) {
                        Some(Ok(C::Int(i))) => out.push((i & 0xFF) as u8),
                        Some(Ok(C::Py(p))) => out.push(p.0.bind(py).bitand(0xFF).r(py)?.extract::<i64>().r(py)? as u8),
                        Some(Err(E::Ex(K::Type | K::Value))) | None | Some(Ok(_)) => {
                            ok = false;
                            break;
                        }
                        Some(Err(e)) => return Err(e),
                    }
                }
                if ok {
                    return Ok(metav(C::Bytes(Rc::from(out)), recv.tags, bufm()));
                }
            }
            return Ok(metav(C::NoVal, recv.tags, bufm()));
        }
        Ok(unk(recv.tags))
    }
}

/// path.join's clean-up: re.sub(r"/+", "/"), then re.sub(r"(^|/)\./", r"\1")
fn path_norm(s: &JStr) -> JStr {
    let mut a: Vec<u32> = vec![];
    for c in s.iter() {
        if c == '/' as u32 && a.last() == Some(&('/' as u32)) {
            continue;
        }
        a.push(c);
    }
    let mut out: Vec<u32> = vec![];
    let n = a.len();
    let mut i = 0;
    let dot = '.' as u32;
    let sl = '/' as u32;
    while i < n {
        if i == 0 && n >= 2 && a[0] == dot && a[1] == sl {
            i = 2;
            continue;
        }
        if a[i] == sl && i + 2 < n && a[i + 1] == dot && a[i + 2] == sl {
            out.push(sl);
            i += 3;
            continue;
        }
        out.push(a[i]);
        i += 1;
    }
    JStr::from_cps(&out)
}

/// s.lower() (Python's, for any text)
pub fn lower(py: Python<'_>, s: &JStr) -> R<JStr> {
    if let Some(l) = s.lower_ascii() {
        return Ok(l);
    }
    let o = s.to_py(py).r(py)?.call_method0("lower").r(py)?;
    JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
}

pub fn upper(py: Python<'_>, s: &JStr) -> R<JStr> {
    if let Some(l) = s.upper_ascii() {
        return Ok(l);
    }
    let o = s.to_py(py).r(py)?.call_method0("upper").r(py)?;
    JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
}

/// js._radix(n, radix)
pub fn radix_str(py: Python<'_>, n: &C, radix: i64) -> R<JStr> {
    match n {
        C::Int(i) if (2..=36).contains(&radix) => {
            const D: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
            if *i == 0 {
                return Ok(JStr::from_str("0"));
            }
            let neg = *i < 0;
            let mut x = i.unsigned_abs();
            let mut out = vec![];
            while x > 0 {
                out.push(D[(x % radix as u64) as usize]);
                x /= radix as u64;
            }
            if neg {
                out.push(b'-');
            }
            out.reverse();
            Ok(JStr::from_str(std::str::from_utf8(&out).unwrap()))
        }
        C::Py(p) if p.1 && (2..=36).contains(&radix) => {
            let h = crate::jsval::PYX_FN.with(|x| x.borrow().as_ref().map(|f| f.radix.clone_ref(py))).expect("radix");
            let o = h.bind(py).call1((p.0.bind(py), radix)).r(py)?;
            JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
        }
        _ => num_str(py, n),
    }
}

/// _to_py(v): the value as plain Python data (None where js.py gives NOVAL)
pub fn to_py_obj<'py>(py: Python<'py>, v: &V, depth: u32) -> R<Option<Bound<'py, PyAny>>> {
    if depth > 20 || !v.known() {
        return Ok(None);
    }
    Ok(Some(match &v.c {
        C::Undef => py.None().into_bound(py),
        C::List(l) => {
            let l = l.borrow().clone();
            let out = PyList::empty(py);
            let mut bad = false;
            for x in &l {
                match to_py_obj(py, x, depth + 1)? {
                    Some(o) => out.append(o).r(py)?,
                    None => bad = true,
                }
            }
            if bad {
                return Ok(None);
            }
            out.into_any()
        }
        C::Dict(d) => {
            let d = d.borrow().clone();
            let out = PyDict::new(py);
            let mut bad = false;
            for (k, x) in d.keys.iter().zip(d.vals.iter()) {
                match to_py_obj(py, x, depth + 1)? {
                    Some(o) => out.set_item(k.to_py(py).r(py)?, o).r(py)?,
                    None => bad = true,
                }
            }
            if bad {
                return Ok(None);
            }
            out.into_any()
        }
        C::Bytes(b) => {
            let out = PyDict::new(py);
            out.set_item("type", "Buffer").r(py)?;
            let l = PyList::new(py, b.iter().map(|x| *x as i64)).r(py)?;
            out.set_item("data", l).r(py)?;
            out.into_any()
        }
        c => c_to_py(py, c)?,
    }))
}

/// _from_py(x, tags): json data as values
pub fn from_py_val(py: Python<'_>, x: &Bound<'_, PyAny>, tags: T, depth: u32) -> R<V> {
    if depth > 30 {
        return Ok(unk(tags));
    }
    if let Ok(l) = x.downcast::<PyList>() {
        let mut out = vec![];
        for i in l.iter() {
            out.push(from_py_val(py, &i, tags, depth + 1)?);
        }
        return Ok(valt(C::List(crate::jsarena::list(out)), tags));
    }
    if let Ok(d) = x.downcast::<PyDict>() {
        let mut out = OMap::new();
        for (k, i) in d.iter() {
            let ks = k.str().r(py)?;
            out.insert(JStr::from_py(&ks).r(py)?, from_py_val(py, &i, tags, depth + 1)?);
        }
        return Ok(valt(C::Dict(crate::jsarena::dict(out)), tags));
    }
    Ok(valt(c_from_py(py, x)?, tags))
}
