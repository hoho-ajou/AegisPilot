//! behavior/js.py Analyzer in Rust, on Rust data: the syntax tree of jsast.rs, the values / scopes / functions of
//! jsval.rs. It follows js.py's methods line by line (the same values, the same findings, the same statements skipped
//! where js.py's code raises); Python is called only at the edges: the Context (findings, shell lines, downloaded and
//! executable files, the time check), the policy's classifiers and Python's own codecs / regexes / json.
//!
//! Python frames: js.py runs deep inside Python's recursion limit and skips what a RecursionError cuts off. The walk
//! here pushes no Python frames, so it counts the frames js.py would have (VD) and gives the file back to js.py
//! (NativeBail: analyze_source runs it again in Python) before that count comes near the limit; Python code it calls
//! that could itself go deep (eval'd code's shell lines, json, regexes) is first given the missing frames (js._pad), and
//! js._frames_left adds them (js_hidden()).
use crate::jsast::{Body, Lit, N, P};
use crate::jstr::{JStr, SB};
use crate::jsval::*;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString, PyTuple};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;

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

pub struct Fr;

impl Drop for Fr {
    fn drop(&mut self) {
        VD.with(|v| v.set(v.get() - 1));
    }
}

/// one more Python frame (js.py's method call); the file goes back to js.py when the count nears the limit
pub fn fr() -> R<Fr> {
    let v = VD.with(|c| {
        let n = c.get() + 1;
        c.set(n);
        n
    });
    let f = Fr;
    if v > BAIL_AT.with(|b| b.get()) {
        return Err(E::Bail);
    }
    Ok(f)
}

pub fn fr_n(n: i64) -> R<FrN> {
    let v = VD.with(|c| {
        let x = c.get() + n;
        c.set(x);
        x
    });
    let f = FrN(n);
    if v > BAIL_AT.with(|b| b.get()) {
        return Err(E::Bail);
    }
    Ok(f)
}

pub struct FrN(i64);

impl Drop for FrN {
    fn drop(&mut self) {
        VD.with(|v| v.set(v.get() - self.0));
    }
}

// ------------------------------------------------------------------------------------------------ constants
fn js(s: &str) -> JStr {
    JStr::from_str(s)
}

const GLOBAL_NAMES: &[&str] = &["require", "eval", "Function", "process", "Buffer", "atob", "btoa", "String", "Array",
    "Object", "JSON", "Math", "Number", "parseInt", "parseFloat", "decodeURIComponent", "decodeURI", "unescape", "escape",
    "encodeURIComponent", "encodeURI", "fetch", "setTimeout", "setInterval", "setImmediate", "queueMicrotask", "Promise",
    "Reflect", "console", "module", "exports", "Date", "RegExp", "Symbol", "Error", "WebSocket", "XMLHttpRequest",
    "TextDecoder", "TextEncoder", "URL", "URLSearchParams", "Boolean", "Uint8Array", "import", "navigator", "location",
    "document"];
const GLOBAL_OBJECTS: &[&str] = &["global", "globalThis", "window", "self", "GLOBAL", "root"];
const NOT_FUNC_GLOBALS: &[&str] = &["process", "console", "module", "exports", "JSON", "Math", "Reflect", "navigator",
    "location", "document"];
const EXEC_REFS: &[&str] = &["eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext",
    "vm.Script", "vm.compileFunction", "vm.SourceTextModule"];
const PROC_METHODS: &[&str] = &["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"];
const HTTP_MODS: &[&str] = &["http", "https", "http2"];
const CLIENT_MODS: &[&str] = &["axios", "node-fetch", "got", "request", "undici", "superagent", "needle", "cross-fetch",
    "isomorphic-fetch", "phin", "bent"];
const SEND_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "request", "fetch", "options"];
const ENV_SYSINFO: &[&str] = &["USER", "USERNAME", "LOGNAME", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN", "PWD", "INIT_CWD"];
const SHELL_PROGS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe",
    "pwsh", "/bin/sh", "/bin/bash", "/bin/zsh"];
const INTEROP: &[&str] = &["__importDefault", "__importStar", "__toESM", "__toCommonJS", "_interopRequireDefault",
    "_interopRequireWildcard", "_interop_require_default", "_interop_require_wildcard"];

fn env_home(k: &JStr) -> Option<&'static str> {
    Some(match k.as_ascii()? {
        "HOME" | "USERPROFILE" | "HOMEPATH" => "~",
        "APPDATA" => "~/appdata/roaming",
        "LOCALAPPDATA" => "~/appdata/local",
        _ => return None,
    })
}

fn alias(s: &JStr) -> JStr {
    match s.as_ascii() {
        Some("process.mainModule.require") | Some("module.require") => js("require"),
        Some("Function.prototype.constructor") => js("Function"),
        Some("process.mainModule.constructor._load") | Some("module.constructor._load") => js("require"),
        _ => s.clone(),
    }
}

fn func_global(r: &JStr) -> bool {
    r.in_list(GLOBAL_NAMES) && !r.in_list(NOT_FUNC_GLOBALS)
}

/// _mod(name)
fn mod_name(n: &JStr) -> JStr {
    let n = if n.starts_with_str("node:") { n.slice(5, n.len()) } else { n.clone() };
    match n.as_ascii() {
        Some("fs/promises") => js("fs.promises"),
        Some("dns/promises") => js("dns.promises"),
        Some("timers/promises") => js("timers"),
        _ => n,
    }
}

/// str.rpartition('.')
pub fn rpartition(s: &JStr) -> (JStr, JStr) {
    let n = s.len();
    let mut i = n;
    while i > 0 {
        if s.at(i - 1) == '.' as u32 {
            return (s.slice(0, i - 1), s.slice(i, n));
        }
        i -= 1;
    }
    (JStr::empty(), s.clone())
}

pub const PH: u32 = 0;

/// a call site: a call / new node, or js.py's ("call", 0)
#[derive(Clone)]
pub enum Site {
    Node(P),
    Synth,
}

impl Site {
    pub fn pos(&self) -> usize {
        match self {
            Site::Node(n) => n.pos(),
            Site::Synth => 0,
        }
    }
    pub fn callee(&self) -> Option<&P> {
        match self {
            Site::Node(n) => match &**n {
                N::Call(_, c, _) | N::New(_, c, _) => Some(c),
                _ => None,
            },
            Site::Synth => None,
        }
    }
    pub fn arg_nodes(&self) -> Option<&Vec<P>> {
        match self {
            Site::Node(n) => match &**n {
                N::Call(_, _, a) | N::New(_, _, a) => Some(a),
                _ => None,
            },
            Site::Synth => None,
        }
    }
}

// ------------------------------------------------------------------------------------------------ the run
/// what every analyzer of one js_run shares: the Context, the policy, js.py's helpers
pub struct Rt<'py> {
    pub py: Python<'py>,
    pub ctx: Bound<'py, PyAny>,
    pub max_string: i64,
    pub max_iter: i64,
    pub max_steps: i64,
    pub max_depth: i64,
    pub call_depth_limit: usize,
    pub auto: Vec<String>,
    pub interpreters: HashSet<String>,
    pub build: HashSet<String>,
    pub h: Bound<'py, PyAny>,              // js module
    pub path_class_f: Bound<'py, PyAny>,
    pub endpoint_class_f: Bound<'py, PyAny>,
    pub is_secret_env_f: Bound<'py, PyAny>,
    pub pad: Bound<'py, PyAny>,
    pub package_steps: i64,
    pub fails_per_func: u32,
    pub pc_cache: RefCell<FxMap<JStr, Option<&'static str>>>,
}

impl<'py> Rt<'py> {
    pub fn helper(&self, name: &str) -> R<Bound<'py, PyAny>> {
        self.h.getattr(name).r(self.py)
    }

    /// a Python call that can go deep: given the frames js.py would have below it first
    pub fn padded(&self, f: &Bound<'py, PyAny>, args: Vec<Bound<'py, PyAny>>) -> R<Bound<'py, PyAny>> {
        let py = self.py;
        let hidden = js_hidden();
        if hidden <= 1 {
            return f.call1(PyTuple::new(py, args).r(py)?).r(py);
        }
        let vd = VD.with(|v| v.get());
        REG.with(|g| g.borrow_mut().push(vd));
        let mut all = vec![(hidden - 1).into_pyobject(py).r(py)?.into_any(), f.clone()];
        all.extend(args);
        let r = PyTuple::new(py, all).r(py).and_then(|t| self.pad.call1(t).r(py));
        REG.with(|g| g.borrow_mut().pop());
        r
    }

    pub fn path_class(&self, s: &JStr) -> R<Option<&'static str>> {
        if let Some(r) = self.pc_cache.borrow().get(s) {
            return Ok(*r);
        }
        let py = self.py;
        let r = self.path_class_f.call1((s.to_py(py).r(py)?,)).r(py)?;
        let out = if r.is_none() {
            None
        } else {
            match r.extract::<String>().r(py)?.as_str() {
                "credential" => Some("credential"),
                "autostart" => Some("autostart"),
                "local" => Some("local"),
                _ => Some("other"),
            }
        };
        if s.len() <= 4096 {
            let mut c = self.pc_cache.borrow_mut();
            if c.len() >= 65536 {
                c.clear();
            }
            c.insert(s.clone(), out);
        }
        Ok(out)
    }

    pub fn endpoint_class(&self, s: &JStr) -> R<Option<String>> {
        let py = self.py;
        let r = self.endpoint_class_f.call1((s.to_py(py).r(py)?,)).r(py)?;
        if r.is_none() {
            return Ok(None);
        }
        let s: String = r.extract().r(py)?;
        Ok(if s.is_empty() { None } else { Some(s) })
    }

    pub fn is_secret_env(&self, s: &JStr) -> R<bool> {
        let py = self.py;
        self.is_secret_env_f.call1((s.to_py(py).r(py)?,)).r(py)?.is_truthy().r(py)
    }

    pub fn check_time(&self) -> R<()> {
        self.ctx.call_method0("check_time").r(self.py)?;
        Ok(())
    }
}

pub struct An<'a, 'py> {
    pub rt: &'a Rt<'py>,
    pub py: Python<'py>,
    pub text: JStr,
    pub file: JStr,
    pub depth: i64,
    pub line_base: Option<i64>,
    pub phase: String,
    pub auto: bool,
    pub steps: i64,
    pub iters: i64,
    pub stack: Vec<Rc<Func>>,
    pub returns: Vec<Vec<V>>,
    pub funcs: Vec<Rc<Func>>,
    pub reached: HashSet<usize>,
    pub nl: Vec<usize>,
    pub globals: Rc<Scope>,
    pub cur_scope: Rc<Scope>,
    pub fn_props: FxMap<usize, crate::jsexact::Props>,
    pub var_names: FxMap<usize, (Body, Rc<Vec<JStr>>)>,
    pub exact_fails: FxMap<usize, u32>,
    pub exports: OMap<V>,
    pub module_exports: Option<V>,
    pub net_calls: i64,
    pub keep: Vec<P>,                      // nodes whose address is a key above: kept alive (no address reuse)
}

fn newlines(t: &JStr) -> Vec<usize> {
    let mut out = vec![];
    for (i, c) in t.iter().enumerate() {
        if c == '\n' as u32 {
            out.push(i);
        }
    }
    out
}

impl<'a, 'py> An<'a, 'py> {
    pub fn new(rt: &'a Rt<'py>, text: JStr, file: JStr, phase: &str, depth: i64, line_base: Option<i64>,
               scope: Option<Rc<Scope>>) -> Self {
        let nl = if line_base.is_none() { newlines(&text) } else { vec![] };
        let fresh = scope.is_none();
        let globals = scope.unwrap_or_else(|| crate::jsarena::scope(None));
        if fresh {
            let rel_dir = match (0..file.len()).rev().find(|&i| file.at(i) == '/' as u32) {
                Some(i) => file.slice(0, i),
                None => js("."),
            };
            globals.set(js("__dirname"), sv(rel_dir));
            globals.set(js("__filename"), sv(file.clone()));
        }
        let auto = rt.auto.iter().any(|p| p == phase);
        An {
            rt,
            py: rt.py,
            text,
            file,
            depth,
            line_base,
            phase: phase.to_string(),
            auto,
            steps: 0,
            iters: 0,
            stack: vec![],
            returns: vec![],
            funcs: vec![],
            reached: HashSet::new(),
            nl,
            cur_scope: globals.clone(),
            globals,
            fn_props: FxMap::default(),
            var_names: FxMap::default(),
            exact_fails: FxMap::default(),
            exports: OMap::new(),
            module_exports: None,
            net_calls: 0,
            keep: vec![],
        }
    }

    pub fn set_phase(&mut self, p: &str) {
        self.phase = p.to_string();
        self.auto = self.rt.auto.iter().any(|x| x == p);
    }

    // ---------------------------------------------------------------- bookkeeping
    pub fn step(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > self.rt.max_steps {
            return Err(self.limit("step limit"));
        }
        if self.steps % 2000 == 0 {
            self.rt.check_time()?;
        }
        Ok(())
    }

    pub fn limit(&self, why: &str) -> E {
        let py = self.py;
        let exc = EXC.with(|x| x.borrow().as_ref().map(|e| e.limit.clone_ref(py))).expect("exc");
        match exc.bind(py).call1((why,)) {
            Ok(v) => E::Limit(PyErr::from_value(v)),
            Err(e) => E::Limit(e),
        }
    }

    pub fn line(&self, pos: usize) -> i64 {
        if let Some(b) = self.line_base {
            return if b == 0 { 1 } else { b };
        }
        self.nl.partition_point(|&x| x <= pos) as i64 + 1
    }

    pub fn emit(&mut self, finding: &str, pos: usize) -> R<()> {
        let detail = if self.line_base.is_some() {
            self.text.slice(0, self.text.len().min(160))
        } else {
            let t = &self.text;
            let n = t.len();
            let p = pos.min(n);
            let mut start = 0;
            let mut i = p;
            while i > 0 {
                if t.at(i - 1) == '\n' as u32 {
                    start = i;
                    break;
                }
                i -= 1;
            }
            if pos as i64 - start as i64 > 80 {
                start = pos - 40;
            }
            let mut end = None;
            for j in pos..n {
                if t.at(j) == '\n' as u32 {
                    end = Some(j);
                    break;
                }
            }
            let end = match end {
                None => n,
                Some(e) => e.min(start + 200),
            };
            let (a, b) = crate::jstr::py_range(n, start as i64, end as i64);
            if a < b { t.slice(a, b) } else { JStr::empty() }
        };
        let py = self.py;
        let line = self.line(pos);
        self.rt
            .ctx
            .call_method1("emit", (finding, self.phase.as_str(), self.file.to_py(py).r(py)?, line, detail.to_py(py).r(py)?))
            .r(py)?;
        Ok(())
    }

    /// mk(c, tags, **meta)
    pub fn mk(&self, c: C, tags: T, m: Option<Meta>) -> V {
        match &c {
            C::Str(s) if s.len() as i64 > self.rt.max_string => return unk(tags | OVER),
            C::Bytes(b) if b.len() as i64 > self.rt.max_string => return unk(tags | OVER),
            C::List(l) => {
                let l = l.borrow();
                if l.len() as i64 > self.rt.max_iter {
                    let t = tags_vec(&l[..100.min(l.len())]);
                    return unk(t | tags | OVER);
                }
            }
            _ => {}
        }
        Rc::new(Val { c, tags, r: None, m: m.map(Rc::new) })
    }

    fn mk_list(&self, v: Vec<V>, tags: T) -> V {
        self.mk(C::List(crate::jsarena::list(v)), tags, None)
    }

    // ---------------------------------------------------------------- program
    pub fn run(&mut self, stmts: &[P]) -> R<()> {
        let _f = fr()?;
        let g = self.globals.clone();
        self.hoist(stmts, &g)?;
        self.exec_list(stmts, &g)?;
        self.set_phase("call");
        let mut k = 0;
        while k < self.funcs.len() {
            let f = self.funcs[k].clone();
            k += 1;
            if self.reached.contains(&(Rc::as_ptr(&f.node) as usize)) {
                continue;
            }
            self.invoke(Some(&f), vec![], None, true)?;
        }
        Ok(())
    }

    pub fn hoist(&mut self, stmts: &[P], scope: &Rc<Scope>) -> R<()> {
        let _f = fr()?;
        for s in stmts {
            match &**s {
                N::FunDecl(_, f) => {
                    if let Some(name) = f.func().and_then(|x| x.name.clone()).filter(|n| !n.is_empty()) {
                        let v = self.make_func(f, scope);
                        scope.set(name, v);
                    }
                }
                N::ClassDecl(_, c) => {
                    if let N::Class(k) = &**c {
                        if let Some(name) = k.name.clone().filter(|n| !n.is_empty()) {
                            let mut vars = scope.vars.borrow_mut();
                            vars.entry(name).or_insert_with(|| unk(0));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn make_func(&mut self, node: &P, scope: &Rc<Scope>) -> V {
        let f = Func::new(node.clone(), scope.clone());
        self.funcs.push(f.clone());
        func_val(&f)
    }

    pub fn exec_list(&mut self, stmts: &[P], scope: &Rc<Scope>) -> R<()> {
        let _f = fr()?;
        for s in stmts {
            match self.exec(s, scope) {
                Ok(()) => {}
                Err(E::Ex(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn exec(&mut self, s: &P, scope: &Rc<Scope>) -> R<()> {
        let _f = fr()?;
        self.step()?;
        match &**s {
            N::Expr(_, e) => {
                self.ev(Some(e), scope)?;
            }
            N::Var(_, decls, _) => {
                for (pat, init) in decls {
                    let v = match init {
                        Some(i) => self.ev(Some(i), scope)?,
                        None => undef(),
                    };
                    self.bind(pat, v, scope, true)?;
                }
            }
            N::Block(_, b) => {
                self.hoist(b, scope)?;
                self.exec_list(b, scope)?;
            }
            N::If(_, t, c, a) => {
                self.ev(Some(t), scope)?;
                self.exec(c, scope)?;
                if let Some(a) = a {
                    self.exec(a, scope)?;
                }
            }
            N::Loop(_, init, test, update, body, _) => {
                if let Some(i) = init {
                    self.exec(i, scope)?;
                }
                if let Some(t) = test {
                    self.ev(Some(t), scope)?;
                }
                self.exec(body, scope)?;
                if let Some(u) = update {
                    self.ev(Some(u), scope)?;
                }
            }
            N::ForOf(_, how, pat, it, body, _) => {
                let itv = self.ev(Some(it), scope)?;
                enum Items {
                    Live(L),
                    Vals(Vec<V>),
                }
                let mut items: Option<Items> = None;
                if how.eq_str("of") {
                    match &itv.c {
                        C::List(l) => items = Some(Items::Live(l.clone())),
                        C::Str(s) if s.len() <= 1000 => {
                            items = Some(Items::Vals(s.iter().map(|ch| svt(JStr::ch(ch), itv.tags)).collect()))
                        }
                        _ => {}
                    }
                } else if let C::Dict(d) = &itv.c {
                    items = Some(Items::Vals(d.borrow().keys.iter().map(|k| sv(k.clone())).collect()));
                }
                let len = |it: &Items| match it {
                    Items::Live(l) => l.borrow().len(),
                    Items::Vals(v) => v.len(),
                };
                match items {
                    Some(it) if len(&it) > 0 && self.iters + len(&it) as i64 <= self.rt.max_iter && len(&it) <= 64 => {
                        let mut n = 0;
                        while n < len(&it) && n < 64 {
                            self.iters += 1;
                            let x = match &it {
                                Items::Live(l) => l.borrow()[n].clone(),
                                Items::Vals(v) => v[n].clone(),
                            };
                            self.bind(pat, x, scope, true)?;
                            self.exec(body, scope)?;
                            n += 1;
                        }
                    }
                    _ => {
                        let t = tags_of(&[&itv]);
                        self.bind(pat, unk(t), scope, true)?;
                        self.exec(body, scope)?;
                    }
                }
            }
            N::Return(_, e) | N::Throw(_, e) => {
                let v = match e {
                    Some(e) => self.ev(Some(e), scope)?,
                    None => undef(),
                };
                if matches!(&**s, N::Return(..)) {
                    if let Some(r) = self.returns.last_mut() {
                        r.push(v);
                    }
                }
            }
            N::Try(_, body, param, handler, fin) => {
                self.hoist(body, scope)?;
                let before = self.net_calls;
                self.exec_list(body, scope)?;
                if let Some(p) = param {
                    let err = if self.net_calls > before {
                        metav(C::NoVal, NET, Meta { obj: Some("res"), ..Default::default() })
                    } else {
                        unk(0)
                    };
                    self.bind(p, err, scope, true)?;
                }
                self.hoist(handler, scope)?;
                self.exec_list(handler, scope)?;
                self.hoist(fin, scope)?;
                self.exec_list(fin, scope)?;
            }
            N::Switch(_, d, cases) => {
                self.ev(Some(d), scope)?;
                for (test, body) in cases {
                    if let Some(t) = test {
                        self.ev(Some(t), scope)?;
                    }
                    self.hoist(body, scope)?;
                    self.exec_list(body, scope)?;
                }
            }
            N::ClassDecl(_, c) => {
                let v = self.ev(Some(c), scope)?;
                if let N::Class(k) = &**c {
                    if let Some(name) = k.name.clone().filter(|n| !n.is_empty()) {
                        scope.set(name, v);
                    }
                }
            }
            N::Import(pos, m, specs) => {
                let modv = self.require(&sv(m.clone()), *pos)?;
                for (local, imported) in specs {
                    if imported.eq_str("default") || imported.eq_str("*") {
                        scope.set(local.clone(), modv.clone());
                    } else {
                        let v = self.member(&modv, Some(Key::S(imported.clone())), false)?;
                        scope.set(local.clone(), v);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    // ---------------------------------------------------------------- binding
    pub fn bind(&mut self, pat: &P, v: V, scope: &Rc<Scope>, declare: bool) -> R<()> {
        let _f = fr()?;
        match &**pat {
            N::PName(n) => {
                if declare {
                    scope.set(n.clone(), v);
                } else {
                    scope.assign(n, v);
                }
            }
            N::PDef(p, d) => {
                let v = if matches!(v.c, C::Undef) { self.ev(Some(d), scope)? } else { v };
                self.bind(p, v, scope, declare)?;
            }
            N::PArr(subs) => {
                let items: Option<L> = if let C::List(l) = &v.c { Some(l.clone()) } else { None };
                for (i, sub) in subs.iter().enumerate() {
                    let Some(sub) = sub else { continue };
                    if let N::PRest(inner) = &**sub {
                        let rest = match &items {
                            Some(l) => {
                                let l = l.borrow();
                                let part: Vec<V> = l.iter().skip(i).cloned().collect();
                                drop(l);
                                self.mk_list(part, 0)
                            }
                            None => unk(tags_of(&[&v])),
                        };
                        self.bind(inner, rest, scope, declare)?;
                        break;
                    }
                    let item = match &items {
                        Some(l) => {
                            let l = l.borrow();
                            if i < l.len() { l[i].clone() } else { undef() }
                        }
                        None => unk(tags_of(&[&v])),
                    };
                    self.bind(sub, item, scope, declare)?;
                }
            }
            N::PObj(props, rest) => {
                for (key, sub) in props {
                    let kv = match &**key {
                        N::Str(_, s, _) => sv(s.clone()),
                        _ => self.ev(Some(key), scope)?,
                    };
                    let item = match &kv.c {
                        C::Str(s) => self.member(&v, Some(Key::S(s.clone())), false)?,
                        _ => unk(tags_of(&[&v])),
                    };
                    self.bind(sub, item, scope, declare)?;
                }
                if let Some(r) = rest {
                    self.bind(r, unk(tags_of(&[&v])), scope, declare)?;
                }
            }
            N::PRest(p) => self.bind(p, v, scope, declare)?,
            N::PMember(t) => self.assign_to(t, v, scope)?,
            _ => {}
        }
        Ok(())
    }

    pub fn assign_to(&mut self, target: &P, v: V, scope: &Rc<Scope>) -> R<()> {
        let _f = fr()?;
        match &**target {
            N::Name(_, n, _) => scope.assign(n, v),
            N::Member(_, o, _, _) => {
                let obj = self.ev(Some(o), scope)?;
                let key = self.key_of(target, scope)?.0;
                let r_ex = obj.rf("exports") || obj.rf("module.exports");
                if r_ex && matches!(key, Some(Key::S(_))) {
                    if let Some(Key::S(k)) = key {
                        self.exports.insert(k, v);
                    }
                } else if obj.rf("module") && matches!(&key, Some(k) if k.is("exports")) {
                    self.module_exports = Some(v);
                } else if let (C::Dict(d), Some(Key::S(k))) = (&obj.c, &key) {
                    if d.borrow().len() < 10000 {
                        d.borrow_mut().insert(k.clone(), v);
                    }
                } else if let (C::List(l), Some(k @ (Key::I(_) | Key::F(_) | Key::Big(_)))) = (&obj.c, &key) {
                    // isinstance(key, (int, float)) and 0 <= int(key) < len + 1 and len < max_iter
                    let len = l.borrow().len() as i64;
                    let ik = match k {
                        Key::I(i) => Some(*i),
                        Key::F(f) => {
                            if f.is_nan() {
                                return ex(K::Value);
                            }
                            if f.is_infinite() {
                                return ex(K::Overflow);
                            }
                            Some(f.trunc() as i64)
                        }
                        _ => None,
                    };
                    if let Some(ik) = ik {
                        if 0 <= ik && ik < len + 1 && len < self.rt.max_iter {
                            let mut lm = l.borrow_mut();
                            if ik == len {
                                lm.push(v);
                            } else {
                                lm[ik as usize] = v;
                            }
                        }
                    }
                } else if obj.r.as_ref().map(|r| r.in_list(GLOBAL_OBJECTS) || r.eq_str("global")).unwrap_or(false) {
                    if let Some(Key::S(k)) = key {
                        self.globals.set(k, v);
                    }
                }
            }
            N::Paren(_, e) => self.assign_to(e, v, scope)?,
            _ => {}
        }
        Ok(())
    }

    // ---------------------------------------------------------------- expressions
    pub fn ev(&mut self, n: Option<&P>, scope: &Rc<Scope>) -> R<V> {
        let Some(n) = n else { return Ok(undef()) };
        let _f = fr_n(2)?;
        self.steps += 1;
        if self.steps > self.rt.max_steps {
            return Err(self.limit("step limit"));
        }
        if self.steps % 2000 == 0 {
            self.rt.check_time()?;
        }
        match &**n {
            N::Lit(_, l) => Ok(val(lit_c(l))),
            N::Str(_, s, _) => Ok(self.mk(C::Str(s.clone()), 0, None)),
            N::Unknown(_) => Ok(unk(0)),
            N::Regex(_, b, f) => Ok(metav(C::NoVal, 0, Meta { regex: Some((b.clone(), f.clone())), ..Default::default() })),
            N::Paren(_, e) => self.ev(Some(e), scope),
            N::This(_) => Ok(scope.lookup(&js("this")).unwrap_or_else(|| unk(0))),
            N::Seq(_, xs) => {
                let mut v = unk(0);
                for x in xs {
                    v = self.ev(Some(x), scope)?;
                }
                Ok(v)
            }
            N::Name(_, name, esc) => self.e_name(name, *esc, scope),
            N::Tmpl(_, strs, exprs) => {
                let mut parts = vec![];
                for (i, s) in strs.iter().enumerate() {
                    parts.push(sv(s.clone()));
                    if i < exprs.len() {
                        parts.push(self.ev(Some(&exprs[i]), scope)?);
                    }
                }
                self.concat(&parts)
            }
            N::Arr(_, elems) => self.e_arr(elems, scope),
            N::Obj(_, props) => self.e_obj(props, scope),
            N::Func(_) => Ok(self.make_func(n, scope)),
            N::Class(k) => {
                let mut ctor = None;
                let mut methods = OMap::new();
                for m in &k.methods {
                    let fv = self.make_func(m, scope);
                    let name = m.func().and_then(|f| f.name.clone());
                    match name {
                        Some(nm) if nm.eq_str("constructor") => ctor = Some(fv),
                        Some(nm) if !nm.is_empty() => methods.insert(nm, fv),
                        _ => {}
                    }
                }
                for fe in &k.fields {
                    self.ev(Some(fe), scope)?;
                }
                let sup = match &k.sup {
                    Some(s) => Some(self.ev(Some(s), scope)?),
                    None => None,
                };
                Ok(metav(C::NoVal, 0, Meta { cls: ctor, methods: Some(Rc::new(methods)), sup, ..Default::default() }))
            }
            N::Spread(_, e) => self.ev(Some(e), scope),
            N::Cond(_, t, a, b) => {
                let tv = self.ev(Some(t), scope)?;
                if tv.known() && !tv.c.is_ld() {
                    return self.ev(Some(if truthy(&tv.c) { a } else { b }), scope);
                }
                let av = self.ev(Some(a), scope)?;
                let bv = self.ev(Some(b), scope)?;
                self.alts(&av, &bv)
            }
            N::Logic(_, op, a, b) => {
                let av = self.ev(Some(a), scope)?;
                self.e_logic(op, av, b, scope)
            }
            N::Unary(_, op, e) => self.e_unary(op, e, scope),
            N::Update(_, t, _) => {
                let v = self.ev(Some(t), scope)?;
                let num = if v.known() { to_num(self.py, &v.c)? } else { None };
                if let Some(num) = num {
                    if matches!(&**t, N::Name(..) | N::Member(..)) {
                        let r = self.arith("+", &num, &C::Int(1))?;
                        self.assign_to(t, val(r), scope)?;
                    }
                }
                Ok(v)
            }
            N::Bin(_, op, a, b) => {
                let av = self.ev(Some(a), scope)?;
                let bv = self.ev(Some(b), scope)?;
                self.binop(op, &av, &bv)
            }
            N::Assign(_, op, target, rhs) => {
                let v = if *op == "=" {
                    self.ev(Some(rhs), scope)?
                } else {
                    let cur = self.ev(Some(target), scope)?;
                    if *op == "||=" || *op == "&&=" || *op == "??=" {
                        let lop = &op[..op.len() - 1];
                        // e_logic(("logic", pos, op, ("lit", pos, cur.c) if cur.known else target, rhs)): the left
                        // side evaluated again (a literal of cur's content, or the target)
                        let _g = fr_n(3)?;
                        let av = if cur.known() {
                            self.steps_tick()?;
                            val(cur.c.clone())
                        } else {
                            self.ev(Some(target), scope)?
                        };
                        self.e_logic(lop, av, rhs, scope)?
                    } else {
                        let r = self.ev(Some(rhs), scope)?;
                        self.binop(&op[..op.len() - 1], &cur, &r)?
                    }
                };
                if matches!(&**target, N::Name(..) | N::Member(..) | N::Paren(..)) {
                    self.assign_to(target, v.clone(), scope)?;
                }
                Ok(v)
            }
            N::Destruct(_, p, e) => {
                let v = self.ev(Some(e), scope)?;
                self.bind(p, v.clone(), scope, false)?;
                Ok(v)
            }
            N::Member(pos, o, _, _) => {
                let obj = self.ev(Some(o), scope)?;
                let (key, hidden) = self.key_of(n, scope)?;
                let _ = pos;
                self.member(&obj, key, hidden)
            }
            N::New(_, c, a) => {
                let callee = self.ev(Some(c), scope)?;
                let args = self.eval_args(a, scope)?;
                let cls = callee.meta().and_then(|m| m.cls.clone());
                let methods = callee.meta().and_then(|m| m.methods.clone());
                if cls.is_some() || methods.is_some() {
                    let d = match &methods {
                        Some(m) => (**m).clone(),
                        None => OMap::new(),
                    };
                    let inst = val(C::Dict(crate::jsarena::dict(d)));
                    if let Some(cls) = cls {
                        let f = cls.fn_().cloned();
                        self.invoke(f.as_ref(), args, Some(inst.clone()), false)?;
                    }
                    return Ok(inst);
                }
                self.apply(&callee, args, None, &Site::Node(n.clone()), true)
            }
            N::Call(..) => self.e_call(n, scope),
            _ => Ok(unk(0)),
        }
    }

    /// the step at the top of ev() for a node made on the fly (js.py builds one and calls ev on it)
    fn steps_tick(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > self.rt.max_steps {
            return Err(self.limit("step limit"));
        }
        if self.steps % 2000 == 0 {
            self.rt.check_time()?;
        }
        Ok(())
    }

    fn e_name(&mut self, name: &JStr, esc: bool, scope: &Rc<Scope>) -> R<V> {
        if let Some(v) = scope.lookup(name) {
            if esc && v.r.as_ref().map(|r| !r.is_empty()).unwrap_or(false) {
                return Ok(with_meta(&v, |m| m.hidden = true));
            }
            return Ok(v);
        }
        if name.in_list(GLOBAL_OBJECTS) {
            return Ok(refv(js("global"), 0, None));
        }
        if name.in_list(GLOBAL_NAMES) {
            return Ok(refv(name.clone(), 0, hidden_meta(esc)));
        }
        if name.eq_str("undefined") {
            return Ok(undef());
        }
        if name.eq_str("NaN") {
            return Ok(val(C::Float(f64::NAN)));
        }
        if name.eq_str("Infinity") {
            return Ok(val(C::Float(f64::INFINITY)));
        }
        Ok(unk(0))
    }

    fn e_arr(&mut self, elems: &[P], scope: &Rc<Scope>) -> R<V> {
        let mut out: Vec<V> = vec![];
        for e in elems {
            if let N::Spread(_, inner) = &**e {
                let v = self.ev(Some(inner), scope)?;
                match &v.c {
                    C::List(l) => out.extend(l.borrow().iter().cloned()),
                    C::Str(s) => {
                        let n = s.len().min(10000);
                        for i in 0..n {
                            out.push(svt(JStr::ch(s.at(i)), v.tags));
                        }
                    }
                    _ => {
                        let mut t = tags_of(&[&v]);
                        t |= tags_vec(&out);
                        return Ok(unk(t));
                    }
                }
            } else {
                out.push(self.ev(Some(e), scope)?);
            }
            if out.len() as i64 > self.rt.max_iter {
                return Ok(unk(tags_vec(&out[..100.min(out.len())]) | OVER));
            }
        }
        Ok(val(C::List(crate::jsarena::list(out))))
    }

    fn e_obj(&mut self, props: &[(bool, P, Option<P>)], scope: &Rc<Scope>) -> R<V> {
        let mut out = OMap::new();
        let mut tags = 0;
        for (spread, key, valn) in props {
            if *spread {
                let v = self.ev(Some(key), scope)?;
                if let C::Dict(d) = &v.c {
                    let d = d.borrow().clone();
                    out.update(&d);
                } else {
                    tags |= tags_of(&[&v]);
                }
                continue;
            }
            let kv = match &**key {
                N::Str(_, s, _) => sv(s.clone()),
                _ => self.ev(Some(key), scope)?,
            };
            let name = match &kv.c {
                C::Str(s) => Some(s.clone()),
                C::Int(_) | C::Float(_) | C::Bool(_) => Some(num_str(self.py, &kv.c)?),
                C::Py(p) if p.1 => Some(num_str(self.py, &kv.c)?),
                _ => None,
            };
            let v = self.ev(valn.as_ref(), scope)?;
            match name {
                Some(nm) => out.insert(nm, v),
                None => tags |= tags_of(&[&v]),
            }
        }
        Ok(valt(C::Dict(crate::jsarena::dict(out)), tags))
    }

    pub fn alts(&mut self, a: &V, b: &V) -> R<V> {
        let _f = fr()?;
        if a.known() && b.known() && same_type(&a.c, &b.c) && !a.c.is_ld() && py_eq(self.py, &a.c, &b.c)? {
            return Ok(valt(a.c.clone(), a.tags | b.tags));
        }
        if let (Some(ra), Some(rb)) = (&a.r, &b.r) {
            if !ra.is_empty() && ra == rb {
                return Ok(a.clone());
            }
        }
        let mut al: Vec<V> = match a.alts() {
            Some(x) => (**x).clone(),
            None => vec![a.clone()],
        };
        match b.alts() {
            Some(x) => al.extend(x.iter().cloned()),
            None => al.push(b.clone()),
        }
        al.truncate(6);
        Ok(metav(C::NoVal, tags_of(&[a, b]), Meta { alts: Some(Rc::new(al)), ..Default::default() }))
    }

    fn e_logic(&mut self, op: &str, a: V, bn: &P, scope: &Rc<Scope>) -> R<V> {
        if a.known() && !a.c.is_ld() {
            if op == "||" {
                return if truthy(&a.c) { Ok(a) } else { self.ev(Some(bn), scope) };
            }
            if op == "&&" {
                return if truthy(&a.c) { self.ev(Some(bn), scope) } else { Ok(a) };
            }
            return if !matches!(a.c, C::Null | C::Undef) { Ok(a) } else { self.ev(Some(bn), scope) };
        }
        if op == "&&" {
            let b = self.ev(Some(bn), scope)?;
            return Ok(Rc::new(Val { c: b.c.clone(), tags: b.tags | a.tags, r: b.r.clone(), m: b.m.clone() }));
        }
        let has_ref = a.r.as_ref().map(|r| !r.is_empty()).unwrap_or(false);
        if a.known() || has_ref || a.fn_().is_some() || a.obj().is_some() {
            self.ev(Some(bn), scope)?;
            return Ok(a);
        }
        let b = self.ev(Some(bn), scope)?;
        self.alts(&a, &b)
    }

    fn e_unary(&mut self, op: &str, e: &P, scope: &Rc<Scope>) -> R<V> {
        let v = self.ev(Some(e), scope)?;
        if op == "await" {
            if let Some(p) = v.meta().and_then(|m| m.promise.clone()) {
                return Ok(p);
            }
            return Ok(v);
        }
        if op == "typeof" {
            return Ok(unk(0));
        }
        if op == "void" || op == "delete" {
            return Ok(undef());
        }
        if !v.known() {
            return Ok(unk(v.tags));
        }
        let r: R<V> = (|| {
            if op == "!" {
                return Ok(val(C::Bool(!truthy(&v.c))));
            }
            let Some(num) = to_num(self.py, &v.c)? else { return Ok(unk(v.tags)) };
            match op {
                "-" => Ok(valt(self.neg(&num)?, v.tags)),
                "+" => Ok(valt(num, v.tags)),
                "~" => Ok(valt(C::Int(!int32(self.py, &num)?), v.tags)),
                "++" | "--" => {
                    let r = self.arith(if op == "++" { "+" } else { "-" }, &num, &C::Int(1))?;
                    if matches!(&**e, N::Name(..) | N::Member(..)) {
                        self.assign_to(e, val(r.clone()), scope)?;
                    }
                    Ok(val(r))
                }
                _ => Ok(unk(v.tags)),
            }
        })();
        match r {
            Err(E::Ex(K::Type | K::Value | K::Overflow)) => Ok(unk(v.tags)),
            r => r,
        }
    }

    fn neg(&self, x: &C) -> R<C> {
        match x {
            C::Int(i) => match i.checked_neg() {
                Some(n) => Ok(C::Int(n)),
                None => py_op(self.py, "-", &C::Int(0), x),
            },
            C::Float(f) => Ok(C::Float(-f)),
            _ => {
                let o = c_to_py(self.py, x)?.neg().r(self.py)?;
                c_from_py(self.py, &o)
            }
        }
    }

    /// x op y for numbers from _to_num, as Python computes it
    pub fn arith(&self, op: &str, x: &C, y: &C) -> R<C> {
        let py = self.py;
        if matches!(x, C::Py(_)) || matches!(y, C::Py(_)) {
            return py_op(py, op, x, y);
        }
        match (x, y) {
            (C::Int(a), C::Int(b)) => {
                let r = match op {
                    "+" => a.checked_add(*b),
                    "-" => a.checked_sub(*b),
                    "*" => a.checked_mul(*b),
                    _ => None,
                };
                match r {
                    Some(r) => Ok(C::Int(r)),
                    None => py_op(py, op, x, y),
                }
            }
            _ => {
                let a = num_f(x).ok_or(E::Ex(K::Type))?;
                let b = num_f(y).ok_or(E::Ex(K::Type))?;
                Ok(C::Float(match op {
                    "+" => a + b,
                    "-" => a - b,
                    "*" => a * b,
                    _ => return py_op(py, op, x, y),
                }))
            }
        }
    }

    pub fn binop(&mut self, op: &str, a: &V, b: &V) -> R<V> {
        let _f = fr()?;
        let py = self.py;
        if op == "+" {
            if a.known() && b.known() && !(is_strish(&a.c) || is_strish(&b.c)) {
                let x = to_num(py, &a.c)?;
                let y = to_num(py, &b.c)?;
                if let (Some(x), Some(y)) = (x, y) {
                    return Ok(valt(self.arith("+", &x, &y)?, a.tags | b.tags));
                }
            }
            return self.concat(&[a.clone(), b.clone()]);
        }
        if !(a.known() && b.known()) {
            return Ok(unk(tags_of(&[a, b])));
        }
        let tags = a.tags | b.tags;
        let r: R<V> = (|| {
            let (x, y) = (&a.c, &b.c);
            if matches!(op, "===" | "==" | "!==" | "!=") {
                let eq = js_eq(py, x, y)?;
                return Ok(val(C::Bool(if op == "===" || op == "==" { eq } else { !eq })));
            }
            if matches!(op, "<" | ">" | "<=" | ">=") {
                if let (C::Str(s), C::Str(t)) = (x, y) {
                    let o = s.cmp(t);
                    return Ok(val(C::Bool(cmp_op(op, o))));
                }
            }
            if op == "in" || op == "instanceof" {
                return Ok(unk(0));
            }
            let (Some(xn), Some(yn)) = (to_num(py, x)?, to_num(py, y)?) else { return Ok(unk(tags)) };
            match op {
                "-" | "*" => return Ok(valt(self.arith(op, &xn, &yn)?, tags)),
                "/" => {
                    if !truthy_num(&xn, &yn) {
                        return Ok(valt(C::Float(f64::NAN), tags));
                    }
                    return Ok(valt(self.div(&xn, &yn)?, tags));
                }
                "%" => return Ok(valt(self.js_mod(&xn, &yn)?, tags)),
                "**" => {
                    if self.abs_gt(&yn, 1024.0)? || self.abs_gt(&xn, 1e15)? {
                        return Ok(unk(tags));
                    }
                    return Ok(valt(py_op(py, "**", &xn, &yn)?, tags));
                }
                "<" | ">" | "<=" | ">=" => return Ok(val(C::Bool(self.num_cmp(op, &xn, &yn)?))),
                _ => {}
            }
            let xi = int32(py, &xn)?;
            let yi = int32(py, &yn)?;
            let i32w = |v: i64| -> i64 { int32(py, &C::Int(v)).unwrap_or(0) };
            let r = match op {
                "&" => i32w(xi & yi),
                "|" => i32w(xi | yi),
                "^" => i32w(xi ^ yi),
                "<<" => i32w(xi << (yi & 31)),
                ">>" => xi >> (yi & 31),
                ">>>" => (xi & 0xFFFF_FFFF) >> (yi & 31),
                _ => return Ok(unk(tags)),
            };
            Ok(valt(C::Int(r), tags))
        })();
        match r {
            Err(E::Ex(K::Type | K::Value | K::Overflow | K::ZeroDiv)) => Ok(unk(tags)),
            r => r,
        }
    }

    pub fn div(&self, x: &C, y: &C) -> R<C> {
        match (x, y) {
            (C::Int(a), C::Int(b)) if a.unsigned_abs() <= (1 << 53) && b.unsigned_abs() <= (1 << 53) => {
                if *b == 0 {
                    return ex(K::ZeroDiv);
                }
                Ok(C::Float(*a as f64 / *b as f64))
            }
            (C::Int(_), C::Int(_)) | (C::Py(_), _) | (_, C::Py(_)) => py_op(self.py, "/", x, y),
            _ => {
                let a = num_f(x).ok_or(E::Ex(K::Type))?;
                let b = num_f(y).ok_or(E::Ex(K::Type))?;
                if b == 0.0 {
                    return ex(K::ZeroDiv);
                }
                Ok(C::Float(a / b))
            }
        }
    }

    /// js._js_mod
    pub fn js_mod(&self, x: &C, y: &C) -> R<C> {
        let py = self.py;
        let yz = match y {
            C::Int(0) => true,
            C::Float(f) => *f == 0.0,
            C::Bool(false) => true,
            _ => false,
        };
        if yz {
            return Ok(C::Float(f64::NAN));
        }
        let fx = self.to_f(x)?;
        let fy = self.to_f(y)?;
        let r = if fy.is_infinite() && fx.is_finite() {
            fx
        } else {
            let r = fx % fy;
            if r.is_nan() && !fx.is_nan() && !fy.is_nan() {
                return ex(K::Value);
            }
            r
        };
        let xi = matches!(x, C::Int(_) | C::Bool(_) | C::Py(PyNum(_, true)));
        let yi = matches!(y, C::Int(_) | C::Bool(_) | C::Py(PyNum(_, true)));
        if xi && yi {
            return py_int(py, &C::Float(r));
        }
        Ok(C::Float(r))
    }

    /// float(x) of an int / float (OverflowError past the float range)
    pub fn to_f(&self, x: &C) -> R<f64> {
        match x {
            C::Int(i) => Ok(*i as f64),
            C::Float(f) => Ok(*f),
            C::Bool(b) => Ok(*b as i64 as f64),
            C::Py(p) if p.1 => p.0.bind(self.py).extract::<f64>().map_err(|_| E::Ex(K::Overflow)),
            _ => ex(K::Type),
        }
    }

    fn abs_gt(&self, x: &C, lim: f64) -> R<bool> {
        match x {
            C::Int(i) => Ok((i.unsigned_abs() as f64) > lim),
            C::Float(f) => Ok(f.abs() > lim),
            _ => {
                let o = c_to_py(self.py, x)?.call_method0("__abs__").r(self.py)?;
                o.gt(lim).r(self.py)
            }
        }
    }

    pub fn num_cmp(&self, op: &str, x: &C, y: &C) -> R<bool> {
        use std::cmp::Ordering;
        let o: Option<Ordering> = match (x, y) {
            (C::Int(a), C::Int(b)) => Some(a.cmp(b)),
            (C::Int(a), C::Float(f)) => int_float_cmp(*a, *f),
            (C::Float(f), C::Int(a)) => int_float_cmp(*a, *f).map(|o| o.reverse()),
            (C::Float(a), C::Float(b)) => a.partial_cmp(b),
            _ => return py_cmp(self.py, op, x, y),
        };
        Ok(match o {
            None => false,
            Some(o) => cmp_op(op, o),
        })
    }

    /// concat(parts)
    pub fn concat(&mut self, parts: &[V]) -> R<V> {
        let _f = fr()?;
        let py = self.py;
        let tags = tags_vec(parts);
        let mut texts: Vec<JStr> = Vec::with_capacity(parts.len());
        let mut known = true;
        for p in parts {
            let s = if p.known() { to_str(py, &p.c)? } else { None };
            let s = match s {
                Some(s) => s,
                None => {
                    known = false;
                    match p.partial() {
                        Some(h) if !h.is_empty() => h.clone(),
                        _ => JStr::ch(PH),
                    }
                }
            };
            texts.push(s);
        }
        let total: usize = texts.iter().map(|t| t.len()).sum();
        if known {
            if total as i64 > self.rt.max_string {
                return Ok(unk(tags | OVER));
            }
            if texts.len() == 1 {
                return Ok(svt(texts.pop().unwrap(), tags));
            }
            let refs: Vec<&JStr> = texts.iter().collect();
            return Ok(svt(JStr::concat(&refs), tags));
        }
        let mut sb = SB::new();
        let mut left = 600usize;
        for t in &texts {
            if left == 0 {
                break;
            }
            let n = t.len().min(left);
            if n == t.len() {
                sb.push_str(t);
            } else {
                sb.push_str(&t.slice(0, n));
            }
            left -= n;
        }
        let hint = sb.done();
        let pt = self.path_tags(&hint)?;
        Ok(metav(C::NoVal, tags | pt, Meta { partial: Some(hint), ..Default::default() }))
    }

    /// _path_tags(hint)
    pub fn path_tags(&self, hint: &JStr) -> R<T> {
        if hint.is_empty() {
            return Ok(0);
        }
        let has_slash = hint.contains_cp('/' as u32) || hint.contains_cp('\\' as u32);
        if !has_slash && !ascii_lower_contains(hint, "currentversion") {
            return Ok(0);
        }
        let probe = replace_cp(hint, PH, 'x' as u32);
        Ok(match self.rt.path_class(&probe)? {
            Some("credential") => CRED_PATH,
            Some("autostart") => AUTOSTART_PATH,
            _ => 0,
        })
    }

    // ---------------------------------------------------------------- member access
    /// key_of(n): (key, hidden) of a member node
    pub fn key_of(&mut self, n: &P, scope: &Rc<Scope>) -> R<(Option<Key>, bool)> {
        let _f = fr()?;
        let N::Member(_, _, k, computed) = &**n else { return Ok((None, true)) };
        if !*computed {
            if let N::Str(_, s, esc) = &**k {
                return Ok((Some(Key::S(s.clone())), *esc));
            }
            return ex(K::Type);
        }
        if let N::Str(_, s, esc) = &**k {
            return Ok((Some(Key::S(s.clone())), *esc));
        }
        let v = self.ev(Some(k), scope)?;
        Ok(match &v.c {
            C::Str(s) => (Some(Key::S(s.clone())), true),
            C::Int(i) => (Some(Key::I(*i)), false),
            C::Float(f) => {
                if f.is_finite() && f.trunc() == *f {
                    // int(v.c)
                    match py_int(self.py, &v.c)? {
                        C::Int(i) => (Some(Key::I(i)), false),
                        C::Py(p) => (Some(Key::Big(p)), false),
                        _ => (None, true),
                    }
                } else {
                    (Some(Key::F(*f)), false)
                }
            }
            C::Py(p) if p.1 => {
                // float(v.c).is_integer(): OverflowError past the float range
                p.0.bind(self.py).extract::<f64>().map_err(|_| E::Ex(K::Overflow))?;
                (Some(Key::Big(p.clone())), false)
            }
            _ => (None, true),
        })
    }

    pub fn member(&mut self, obj: &V, key: Option<Key>, hidden: bool) -> R<V> {
        let _f = fr()?;
        let hidden = hidden || obj.hidden();
        let Some(key) = key else { return Ok(unk(tags_of(&[obj]))) };
        if let Some(r) = obj.r.as_ref().filter(|r| !r.is_empty()) {
            if r.eq_str("global") {
                if let Key::S(k) = &key {
                    if let Some(v) = self.globals.vars.borrow().get(k) {
                        return Ok(v.clone());
                    }
                    if k.in_list(GLOBAL_OBJECTS) {
                        return Ok(obj.clone());
                    }
                    return Ok(refv(k.clone(), 0, hidden_meta(hidden)));
                }
            }
            if r.eq_str("process.env") {
                return self.env_var(&key);
            }
            if r.eq_str("process") && key.in_list(&["execPath", "argv0"]) {
                return Ok(sv(js("node")));
            }
            let Key::S(k) = &key else { return Ok(unk(obj.tags)) };
            if (r.eq_str("exports") || r.eq_str("module.exports")) && self.exports.has(k) {
                return Ok(self.exports.get(k).unwrap().clone());
            }
            if r.eq_str("module") && k.eq_str("exports") {
                if let Some(m) = &self.module_exports {
                    return Ok(m.clone());
                }
            }
            if k.eq_str("default") {
                return Ok(obj.clone());
            }
            if k.eq_str("constructor") && (func_global(r) || r.in_list(EXEC_REFS)) {
                return Ok(refv(js("Function"), 0, hidden_meta(hidden)));
            }
            let mut sb = SB::new();
            sb.push_str(r);
            sb.push('.' as u32);
            sb.push_str(k);
            let full = alias(&sb.done());
            if full.eq_str("process.env") {
                return Ok(refv(js("process.env"), SECRET, None));
            }
            return Ok(refv(full, obj.tags, hidden_meta(hidden)));
        }
        let m = obj.meta();
        if obj.fn_().is_some() || m.and_then(|m| m.cls.as_ref()).is_some() {
            if key.is("constructor") {
                return Ok(refv(js("Function"), 0, hidden_meta(hidden)));
            }
            for b in ["call", "apply", "bind"] {
                if key.is(b) {
                    return Ok(metav(C::NoVal, 0, Meta { bound: Some((obj.clone(), b)), ..Default::default() }));
                }
            }
            if let (Some(ms), Key::S(k)) = (m.and_then(|m| m.methods.as_ref()), &key) {
                if let Some(v) = ms.get(k) {
                    return Ok(v.clone());
                }
            }
            return Ok(unk(obj.tags));
        }
        match &obj.c {
            C::Dict(d) => {
                if let Key::S(k) = &key {
                    if let Some(v) = d.borrow().get(k) {
                        return Ok(v.clone());
                    }
                }
                if key.is("constructor") {
                    return Ok(refv(js("Object"), 0, None));
                }
                return Ok(metav(C::NoVal, obj.tags, Meta { recv: Some(obj.clone()), name: Some(key), ..Default::default() }));
            }
            C::List(_) | C::Str(_) | C::Bytes(_) => {
                let len = match &obj.c {
                    C::List(l) => l.borrow().len(),
                    C::Str(s) => s.len(),
                    C::Bytes(b) => b.len(),
                    _ => 0,
                };
                if key.is("length") {
                    return Ok(valt(C::Int(len as i64), obj.tags));
                }
                if let Key::I(i) = key {
                    if 0 <= i && (i as usize) < len {
                        return Ok(match &obj.c {
                            C::List(l) => l.borrow()[i as usize].clone(),
                            C::Str(s) => svt(JStr::ch(s.at(i as usize)), obj.tags),
                            C::Bytes(b) => valt(C::Int(b[i as usize] as i64), obj.tags),
                            _ => unreachable!(),
                        });
                    }
                }
                if key.is("constructor") {
                    return Ok(refv(js(if matches!(obj.c, C::Str(_)) { "String" } else { "Array" }), 0, None));
                }
                return Ok(metav(C::NoVal, obj.tags, Meta { recv: Some(obj.clone()), name: Some(key), ..Default::default() }));
            }
            _ => {}
        }
        let kind = obj.obj();
        if kind == Some("child") && key.in_list(&["stdout", "stderr", "stdin"]) {
            let io = match key.s().and_then(|s| s.as_ascii()) {
                Some("stdout") => "stdout",
                Some("stderr") => "stderr",
                _ => "stdin",
            };
            return Ok(metav(C::NoVal, obj.tags, Meta { obj: Some("childio"), child: Some(obj.clone()), io: Some(io), ..Default::default() }));
        }
        if kind == Some("res") {
            return Ok(unk(obj.tags | NET));
        }
        Ok(metav(C::NoVal, obj.tags & !(CRED_PATH | AUTOSTART_PATH), Meta { recv: Some(obj.clone()), name: Some(key), ..Default::default() }))
    }

    fn env_var(&mut self, key: &Key) -> R<V> {
        let _f = fr()?;
        let Key::S(k) = key else { return Ok(unk(SECRET_ENV)) };
        if let Some(h) = env_home(k) {
            return Ok(sv(js(h)));
        }
        if k.in_list(ENV_SYSINFO) {
            return Ok(unk(SYSINFO));
        }
        if self.rt.is_secret_env(k)? {
            return Ok(unk(SECRET_ENV));
        }
        Ok(unk(ENV))
    }

    // ---------------------------------------------------------------- calls
    fn e_call(&mut self, n: &P, scope: &Rc<Scope>) -> R<V> {
        let N::Call(pos, callee_node, argn) = &**n else { return Ok(unk(0)) };
        let mut recv = None;
        let fnv = if let N::Member(_, o, _, _) = &**callee_node {
            let r = self.ev(Some(o), scope)?;
            let (key, hidden) = self.key_of(callee_node, scope)?;
            let f = self.member(&r, key, hidden)?;
            recv = Some(r);
            f
        } else {
            let mut f = self.ev(Some(callee_node), scope)?;
            if let N::Paren(_, inner) = &**callee_node {
                if matches!(&**inner, N::Seq(..)) && f.rf("eval") {
                    f = with_meta(&f, |m| m.indirect = true);
                }
            }
            f
        };
        let args = self.eval_args(argn, scope)?;
        let helper = callee_name(callee_node);
        if let Some(h) = &helper {
            if h.in_list(INTEROP) && !args.is_empty() {
                let a = &args[0];
                if a.r.as_ref().map(|r| !r.is_empty()).unwrap_or(false)
                    || a.meta().and_then(|m| m.local.as_ref()).map(|l| !l.is_empty()).unwrap_or(false)
                {
                    return Ok(a.clone());
                }
            }
            if h.eq_str("__createBinding") && args.len() > 2 && (args[0].rf("exports") || args[0].rf("module.exports")) {
                let key = if args.len() > 3 && args[3].known() { args[3].clone() } else { args[2].clone() };
                if let C::Str(k) = &key.c {
                    let v = self.member(&args[1], Some(Key::S(k.clone())), false)?;
                    self.exports.insert(k.clone(), v);
                }
                let _ = pos;
                return Ok(undef());
            }
        }
        self.apply(&fnv, args, recv, &Site::Node(n.clone()), false)
    }

    pub fn eval_args(&mut self, nodes: &[P], scope: &Rc<Scope>) -> R<Vec<V>> {
        let _f = fr()?;
        let mut out = vec![];
        for a in nodes {
            if let N::Spread(_, inner) = &**a {
                let v = self.ev(Some(inner), scope)?;
                if let C::List(l) = &v.c {
                    out.extend(l.borrow().iter().take(1000).cloned());
                } else {
                    out.push(unk(tags_of(&[&v])));
                }
            } else {
                out.push(self.ev(Some(a), scope)?);
            }
        }
        Ok(out)
    }

    pub fn invoke(&mut self, f: Option<&Rc<Func>>, args: Vec<V>, this: Option<V>, leftover: bool) -> R<V> {
        let _fr = fr()?;
        let Some(f) = f else { return Ok(unk(0)) };
        let nid = Rc::as_ptr(&f.node) as usize;
        if !leftover && this.is_none() {
            let simple = {
                let _g = fr_n(2)?;
                args.iter().all(crate::jsexact::simple_arg)
            };
            if simple {
                if let Some(r) = crate::jsexact::try_call(self, f, &args)? {
                    self.reached.insert(nid);
                    return Ok(r);
                }
            }
        }
        if !leftover
            && (self.stack.iter().any(|s| Rc::ptr_eq(s, f)) || self.stack.len() >= self.rt.call_depth_limit || f.calls.get() > 24)
        {
            return Ok(unk(tags_vec(&args)));
        }
        f.calls.set(f.calls.get() + 1);
        self.reached.insert(nid);
        let sc = crate::jsarena::scope(Some(f.scope.clone()));
        sc.set(js("arguments"), val(C::List(crate::jsarena::list(args.clone()))));
        if let Some(t) = this {
            sc.set(js("this"), t);
        }
        let fd = f.f();
        for (i, p) in fd.params.iter().enumerate() {
            if let N::PRest(inner) = &**p {
                let rest: Vec<V> = args.iter().skip(i).cloned().collect();
                self.bind(inner, val(C::List(crate::jsarena::list(rest))), &sc, true)?;
                break;
            }
            let a = if i < args.len() { args[i].clone() } else { undef() };
            self.bind(p, a, &sc, true)?;
        }
        if let Some(name) = fd.name.as_ref().filter(|n| !n.is_empty()) {
            if fd.body.is_some() && !sc.has(name) {
                sc.set(name.clone(), func_val(f));
            }
        }
        self.stack.push(f.clone());
        self.returns.push(vec![]);
        let saved = std::mem::replace(&mut self.cur_scope, sc.clone());
        let r: R<Vec<V>> = (|| {
            if let Some(e) = &fd.expr {
                Ok(vec![self.ev(Some(e), &sc)?])
            } else {
                let b = fd.body.clone().unwrap();
                self.hoist(&b, &sc)?;
                self.exec_list(&b, &sc)?;
                Ok(self.returns.last().cloned().unwrap_or_default())
            }
        })();
        self.stack.pop();
        self.returns.pop();
        self.cur_scope = saved;
        let rv = r?;
        if rv.is_empty() {
            return Ok(undef());
        }
        if rv.len() == 1 {
            return Ok(rv[0].clone());
        }
        let mut out = rv[0].clone();
        for v in rv.iter().skip(1).take(4) {
            out = self.alts(&out, v)?;
        }
        Ok(out)
    }

    pub fn callback(&mut self, v: &V, args: Vec<V>) -> R<Option<V>> {
        let _fr = fr()?;
        match v.fn_().cloned() {
            Some(f) => Ok(Some(self.invoke(Some(&f), args, None, false)?)),
            None => Ok(None),
        }
    }

    pub fn run_callbacks(&mut self, args: &[V], cb_args: &[V]) -> R<()> {
        let _fr = fr()?;
        for a in args {
            if a.fn_().is_some() {
                self.callback(a, cb_args.to_vec())?;
            } else if let C::Dict(d) = &a.c {
                let vals: Vec<V> = d.borrow().vals.iter().take(20).cloned().collect();
                for x in vals {
                    if x.fn_().is_some() {
                        self.callback(&x, cb_args.to_vec())?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn apply(&mut self, fnv: &V, args: Vec<V>, recv: Option<V>, n: &Site, new: bool) -> R<V> {
        let _fr = fr()?;
        if let Some(f) = fnv.fn_().cloned() {
            let this = match &recv {
                Some(r) if r.c.is_dict() => Some(r.clone()),
                _ => None,
            };
            return self.invoke(Some(&f), args, this, false);
        }
        let mut bound = fnv.meta().and_then(|m| m.bound.clone());
        if bound.is_none() {
            if let Some(r) = fnv.r.as_ref().filter(|r| !r.is_empty()) {
                let (head, how) = rpartition(r);
                if r.contains_cp('.' as u32) && how.in_list(&["call", "apply", "bind"]) {
                    let h: &'static str = match how.as_ascii() {
                        Some("call") => "call",
                        Some("apply") => "apply",
                        _ => "bind",
                    };
                    let target = Rc::new(Val { c: C::NoVal, tags: 0, r: Some(alias(&head)), m: fnv.m.clone() });
                    bound = Some((target, h));
                }
            }
        }
        if let Some((target, how)) = bound {
            if how == "call" {
                let rest: Vec<V> = args.iter().skip(1).cloned().collect();
                return self.apply(&target, rest, None, n, false);
            }
            if how == "apply" {
                let rest: Vec<V> = match args.get(1).map(|a| &a.c) {
                    Some(C::List(l)) => l.borrow().clone(),
                    _ => vec![],
                };
                return self.apply(&target, rest, None, n, false);
            }
            return Ok(target);
        }
        if fnv.r.as_ref().map(|r| !r.is_empty()).unwrap_or(false) {
            if let Some(r) = self.call_ref(fnv, &args, n, new)? {
                return Ok(r);
            }
        }
        if let Some(rv) = &recv {
            if let Some(r) = self.call_method(rv, n, &args, fnv)? {
                return Ok(r);
            }
        }
        let mut tags = match &recv {
            Some(r) => (tags_of(&[r]) & !OPAQUE) | tags_vec(&args),
            None => tags_vec(&args),
        };
        tags &= !(CRED_PATH | AUTOSTART_PATH);
        if !args.is_empty()
            && args.iter().all(|a| a.known() && matches!(a.c, C::Str(_) | C::Int(_) | C::Float(_) | C::Bool(_) | C::Py(PyNum(_, true)) | C::Bytes(_) | C::List(_)))
            && args.iter().any(|a| match &a.c {
                C::Str(s) => s.len() >= 24,
                C::Bytes(b) => b.len() >= 24,
                C::List(l) => l.borrow().len() >= 16,
                _ => false,
            })
            && recv.as_ref().map(|r| r.known()).unwrap_or(true)
        {
            tags |= OPAQUE;
        }
        let name = match (&recv, n.callee()) {
            (Some(_), Some(c)) => match &**c {
                N::Member(_, _, k, _) => match &**k {
                    N::Str(_, s, _) => Some(s.clone()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        if let Some(nm) = &name {
            if (nm.eq_str("map") || nm.eq_str("flatMap")) && !args.is_empty() && args[0].fn_().is_some() {
                let a0 = args[0].clone();
                let r = self.callback(&a0, vec![unk(tags), unk(0)])?;
                return Ok(unk(match r {
                    Some(r) => tags_of(&[&r]),
                    None => 0,
                }));
            }
        }
        let u = unk(tags);
        self.run_callbacks(&args, &[u.clone(), u])?;
        Ok(unk(tags))
    }

    pub fn require(&mut self, a0: &V, _pos: usize) -> R<V> {
        let _fr = fr()?;
        let name = if a0.known() { a0.s(self.py)? } else { None };
        let Some(name) = name else { return Ok(unk(tags_of(&[a0]))) };
        if name.starts_with_str(".") || name.starts_with_str("/") {
            return Ok(metav(C::NoVal, LOCAL, Meta { local: Some(name), ..Default::default() }));
        }
        Ok(refv(mod_name(&name), 0, None))
    }

    // ---------------------------------------------------------------- code execution
    pub fn exec_code(&mut self, v: &V, pos: usize, scope_eval: bool) -> R<V> {
        let _fr = fr()?;
        let mut recovered = false;
        let mut result = unk(0);
        let alts: Vec<V> = match v.alts() {
            Some(a) => (**a).clone(),
            None => vec![v.clone()],
        };
        for alt in &alts {
            let s = if alt.known() { alt.s(self.py)? } else { None };
            let Some(s) = s else { continue };
            recovered = true;
            if self.depth + 1 > self.rt.max_depth {
                continue;
            }
            let parent = if scope_eval { self.cur_scope.clone() } else { self.globals.clone() };
            let line = self.line(pos);
            let mut sub = An::new(self.rt, s.clone(), self.file.clone(), &self.phase.clone(), self.depth + 1, Some(line),
                                  Some(crate::jsarena::scope(Some(parent))));
            sub.steps = self.steps;
            sub.iters = self.iters;
            let r: R<()> = (|| {
                let stmts = self.parse_sub(&s)?;
                sub.funcs = vec![];
                let g = sub.globals.clone();
                sub.hoist(&stmts, &g)?;
                if scope_eval && stmts.len() == 1 {
                    if let N::Expr(_, e) = &*stmts[0] {
                        result = sub.ev(Some(e), &g)?;
                        sub.phase_leftovers()?;
                        sub.keep.extend(stmts);
                        return Ok(());
                    }
                }
                sub.exec_list(&stmts, &g)?;
                sub.phase_leftovers()?;
                sub.keep.extend(stmts);
                Ok(())
            })();
            match r {
                Ok(()) | Err(E::Ex(_)) => {}
                Err(e) => return Err(e),
            }
            self.steps = sub.steps;
            self.iters = sub.iters;
        }
        if !recovered {
            if !matches!(v.c, C::Str(_) | C::Bytes(_)) && v.known() {
                return Ok(result);
            }
            self.tag_exec(v, pos)?;
        }
        Ok(result)
    }

    /// parse(s, ctx.check_time) of eval'd code: the compiled parser, or the file back to js.py where it declines
    fn parse_sub(&self, s: &JStr) -> R<Vec<P>> {
        let _g = fr_n(3)?;
        let Some(text) = s.to_rust() else { return Err(E::Bail) };
        let limit = BAIL_AT.with(|b| b.get()) + 60;
        let left = (limit - VD.with(|v| v.get()) - 20).max(0) as usize;
        let num = self.rt.h.getattr("_num").ok();
        match crate::jsparse::parse_rs(self.py, &text, num, left) {
            Some(st) => {
                self.rt.check_time()?;
                Ok(st)
            }
            None => Err(E::Bail),
        }
    }

    pub fn phase_leftovers(&mut self) -> R<()> {
        let _fr = fr()?;
        let saved = self.phase.clone();
        self.set_phase("call");
        let mut k = 0;
        while k < self.funcs.len() {
            let f = self.funcs[k].clone();
            k += 1;
            if !self.reached.contains(&(Rc::as_ptr(&f.node) as usize)) {
                let r = self.invoke(Some(&f), vec![], None, true);
                if let Err(e) = r {
                    self.set_phase(&saved);
                    return Err(e);
                }
            }
        }
        self.set_phase(&saved);
        Ok(())
    }

    pub fn tag_exec(&mut self, v: &V, pos: usize) -> R<()> {
        let _fr = fr()?;
        let tags = tags_of(&[v]);
        if tags & NET != 0 {
            self.emit("download_exec", pos)?;
        }
        if tags & DECODED != 0 {
            self.emit("decode_exec", pos)?;
        }
        if tags & (NET | DECODED | LOCAL) == 0 && tags & (OPAQUE | ENV | OVER) != 0 && self.auto {
            self.emit("unreadable_exec", pos)?;
        }
        Ok(())
    }
}

pub fn lit_c(l: &Lit) -> C {
    match l {
        Lit::Undef => C::Undef,
        Lit::Null => C::Null,
        Lit::Bool(b) => C::Bool(*b),
        Lit::Int(i) => C::Int(*i),
        Lit::Float(f) => C::Float(*f),
        Lit::Obj(o) => C::Py(PyNum(o.clone(), true)),
        Lit::Str(s) => C::Str(s.clone()),
    }
}

fn same_type(a: &C, b: &C) -> bool {
    match (a, b) {
        (C::Py(x), C::Py(y)) => x.1 == y.1,
        (C::Py(x), C::Int(_)) | (C::Int(_), C::Py(x)) => x.1,
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

fn truthy_num(_x: &C, y: &C) -> bool {
    // `xn / yn if yn else nan`: only the divisor's truth counts
    match y {
        C::Int(i) => *i != 0,
        C::Float(f) => *f != 0.0,
        C::Bool(b) => *b,
        _ => true,
    }
}

pub fn cmp_op(op: &str, o: std::cmp::Ordering) -> bool {
    use std::cmp::Ordering::*;
    match op {
        "<" => o == Less,
        ">" => o == Greater,
        "<=" => o != Greater,
        _ => o != Less,
    }
}

fn ascii_lower_contains(h: &JStr, needle: &str) -> bool {
    let n: Vec<u32> = needle.bytes().map(|b| b as u32).collect();
    let v: Vec<u32> = h.iter().map(|c| if (65..=90).contains(&c) { c + 32 } else { c }).collect();
    if n.len() > v.len() {
        return false;
    }
    v.windows(n.len()).any(|w| w == &n[..])
}

pub fn replace_cp(s: &JStr, from: u32, to: u32) -> JStr {
    if !s.contains_cp(from) {
        return s.clone();
    }
    let mut sb = SB::new();
    for c in s.iter() {
        sb.push(if c == from { to } else { c });
    }
    sb.done()
}

/// _callee_name(n)
pub fn callee_name(n: &P) -> Option<JStr> {
    let mut n = n.clone();
    loop {
        let next = match &*n {
            N::Paren(_, e) => e.clone(),
            N::Seq(_, xs) => xs.last()?.clone(),
            _ => break,
        };
        n = next;
    }
    match &*n {
        N::Name(_, s, _) => Some(s.clone()),
        N::Member(_, _, k, false) => match &**k {
            N::Str(_, s, _) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

// keep the unused-import lint quiet for types only used by other modules through this one
#[allow(dead_code)]
fn _unused(_: &PyDict, _: &PyList, _: &PyString) {}
