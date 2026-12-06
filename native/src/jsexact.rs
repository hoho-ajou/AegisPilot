//! behavior/js_exact.py in Rust: exact runs of small pure functions, on the values of jsval.rs. The walk follows
//! js_exact.Exact method by method (the same steps counted, the same places it gives up); see that file for what it is
//! for. A run that gives up (Bail, a throw that is not caught, a Python error js_exact's try_call catches) leaves the
//! abstract walk to handle the call, exactly as js_exact does.
use crate::jsan::{fr, rpartition, An};
use crate::jsast::{Body, Lit, N, P};
use crate::jstr::{py_range, JStr, SB};
use crate::jsval::*;
use pyo3::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;

const RUN_STEPS: i64 = 1_000_000;
const MAX_DEPTH: u32 = 60;
const MAX_LEN: i64 = 200_000;
const MAX_CONVERT: i64 = 4_000;
const LAZY_DICT: usize = 32;
const SAFE: i64 = 1 << 53;

fn js(s: &str) -> JStr {
    JStr::from_str(s)
}

// ------------------------------------------------------------------------------------------------ values
/// a property key as js_exact has it: a str, or an int (an index)
#[derive(Clone, PartialEq)]
pub enum PK {
    S(JStr),
    I(i64),
}

impl PK {
    fn is(&self, s: &str) -> bool {
        matches!(self, PK::S(k) if k.eq_str(s))
    }
    fn in_list(&self, l: &[&str]) -> bool {
        matches!(self, PK::S(k) if k.in_list(l))
    }
    /// str(key)
    fn text(&self) -> JStr {
        match self {
            PK::S(s) => s.clone(),
            PK::I(i) => js(&i.to_string()),
        }
    }
}

/// JArr: a list that can also hold named properties
pub struct JArr {
    pub items: RefCell<Vec<X>>,
    pub props: RefCell<Option<FxMap<JStr, X>>>,
}

/// LDict: a large object of the abstract walk, read item by item
pub struct LD {
    pub val: V,
    pub writes: RefCell<OMap<X>>,
}

/// Fn: `func` is the abstract Func it came from (env None), else a closure made in this run
pub struct XFn {
    pub node: P,
    pub env: Option<Rc<Env>>,
    pub func: Option<Rc<Func>>,
    pub val: RefCell<Option<V>>,
    pub props: RefCell<Vec<(PK, X)>>,
}

pub struct Env {
    pub vars: RefCell<FxMap<JStr, X>>,
    pub parent: Option<Rc<Env>>,
    pub ascope: Option<Rc<Scope>>,
    pub reg: Cell<bool>,
}

impl Env {
    fn has(&self, k: &JStr) -> bool {
        self.vars.borrow().contains_key(k)
    }
    fn set(&self, k: JStr, x: X) {
        self.vars.borrow_mut().insert(k, x);
    }
}

pub type XD = Rc<RefCell<OMap<X>>>;

/// a js_exact value (Python object): None, UNDEF, bool, int, float, a complex (Py), str, bytes, JArr, dict, LDict,
/// Fn, Builtin, Regex
#[derive(Clone)]
pub enum X {
    Undef,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Py(Rc<Py<PyAny>>),
    Str(JStr),
    Bytes(Rc<[u8]>),
    Arr(Rc<JArr>),
    Dict(XD),
    LDict(Rc<LD>),
    Fn(Rc<XFn>),
    Builtin(Rc<str>),
    Regex(Rc<(JStr, JStr)>),
}

/// properties set on an abstract function by exact runs (an.fn_props)
pub type Props = (Rc<Func>, Vec<(PK, X)>);

fn new_env(parent: Option<Rc<Env>>, ascope: Option<Rc<Scope>>) -> Rc<Env> {
    Rc::new(Env { vars: RefCell::new(FxMap::default()), parent, ascope, reg: Cell::new(false) })
}

pub fn jarr(v: Vec<X>) -> Rc<JArr> {
    let a = Rc::new(JArr { items: RefCell::new(v), props: RefCell::new(None) });
    crate::jsarena::reg_xarr(&a);
    a
}

pub fn xdict(m: OMap<X>) -> XD {
    let d = Rc::new(RefCell::new(m));
    crate::jsarena::reg_xdict(&d);
    d
}

fn new_fn(node: P, env: Option<Rc<Env>>, func: Option<Rc<Func>>, val: Option<V>, props: Vec<(PK, X)>) -> Rc<XFn> {
    let f = Rc::new(XFn { node, env, func, val: RefCell::new(val), props: RefCell::new(props) });
    crate::jsarena::reg_xfn(&f);
    f
}

fn ptr<T>(r: &Rc<T>) -> usize {
    Rc::as_ptr(r) as *const u8 as usize
}

fn bail<T>() -> R<T> {
    Err(E::XBail)
}

fn throw<T>(msg: &str) -> R<T> {
    Err(E::XThrow(X::Str(js(msg))))
}

fn is_num(x: &X) -> bool {
    matches!(x, X::Int(_) | X::Float(_))
}

/// _num of a float
fn xnum_f(f: f64) -> X {
    if f.is_finite() && f.trunc() == f && f.abs() <= SAFE as f64 {
        X::Int(f as i64)
    } else {
        X::Float(f)
    }
}

/// _num of an int
fn xnum_i(i: i128) -> X {
    if i.abs() <= SAFE as i128 {
        X::Int(i as i64)
    } else {
        X::Float(i as f64)
    }
}

fn xf(x: &X) -> f64 {
    match x {
        X::Int(i) => *i as f64,
        X::Float(f) => *f,
        X::Bool(b) => *b as i64 as f64,
        _ => f64::NAN,
    }
}

fn is_nan(x: &X) -> bool {
    matches!(x, X::Float(f) if f.is_nan())
}

fn num_cmp(a: &X, b: &X) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (X::Int(x), X::Int(y)) => Some(x.cmp(y)),
        (X::Int(x), X::Float(y)) => int_float_cmp(*x, *y),
        (X::Float(x), X::Int(y)) => int_float_cmp(*y, *x).map(|o| o.reverse()),
        _ => xf(a).partial_cmp(&xf(b)),
    }
}

fn num_eq(a: &X, b: &X) -> bool {
    num_cmp(a, b) == Some(std::cmp::Ordering::Equal)
}

fn xc(x: &X) -> C {
    match x {
        X::Undef => C::Undef,
        X::Null => C::Null,
        X::Bool(b) => C::Bool(*b),
        X::Int(i) => C::Int(*i),
        X::Float(f) => C::Float(*f),
        X::Str(s) => C::Str(s.clone()),
        X::Bytes(b) => C::Bytes(b.clone()),
        _ => C::NoVal,
    }
}

/// the chars of a str, each a str
fn chars(s: &JStr) -> Vec<X> {
    s.iter().map(|c| X::Str(JStr::ch(c))).collect()
}

fn in_ranges(r: &[(u32, u32)], c: u32) -> bool {
    let i = r.partition_point(|&(_, hi)| hi < c);
    i < r.len() && r[i].0 <= c
}

fn isdigit(c: u32) -> bool {
    if c < 128 { (0x30..=0x39).contains(&c) } else { in_ranges(crate::tables::ISDIGIT, c) }
}

fn nd(c: u32) -> bool {
    if c < 128 { (0x30..=0x39).contains(&c) } else { in_ranges(crate::tables::ND, c) }
}

/// the int a list key stands for: `key.lstrip("-").isdigit()` (lstrip: get; not: put), then `key == str(int(key))`
/// (int() raising ValueError as Python's)
fn list_key(s: &JStr, lstrip: bool) -> R<Option<i64>> {
    let n = s.len();
    let mut i = 0;
    if lstrip {
        while i < n && s.at(i) == '-' as u32 {
            i += 1;
        }
    }
    if i == n || !(i..n).all(|k| isdigit(s.at(k))) {
        return Ok(None);
    }
    if i > 1 || !(i..n).all(|k| nd(s.at(k))) {
        return ex(K::Value);
    }
    let Some(a) = s.as_ascii() else { return Ok(None) };
    let d = &a[i..];
    if d.len() > 1 && d.starts_with('0') || (i == 1 && d == "0") {
        return Ok(None);
    }
    let v: i64 = d.parse().unwrap_or(i64::MAX / 2);
    Ok(Some(if i == 1 { -v } else { v }))
}

const BUILTINS: &[&str] = &["String", "Number", "Boolean", "parseInt", "parseFloat", "isNaN", "isFinite", "Math", "Array",
    "Object", "atob", "btoa", "decodeURIComponent", "decodeURI", "encodeURIComponent", "encodeURI", "unescape", "escape",
    "String.fromCharCode", "String.fromCodePoint", "Array.isArray", "Array.from", "Object.keys", "Object.values",
    "Number.parseInt", "Number.parseFloat", "Number.isInteger", "Math.floor", "Math.ceil", "Math.round", "Math.abs",
    "Math.max", "Math.min", "Math.pow", "Math.trunc", "Math.sqrt", "Math.sign", "Math.imul", "Math.log", "Math.log2"];
const DECODERS: &[&str] = &["atob", "decodeURIComponent", "decodeURI", "unescape", "String.fromCharCode",
    "String.fromCodePoint"];
const VIA_ABSTRACT: &[&str] = &["parseInt", "parseFloat", "Number.parseInt", "Number.parseFloat", "btoa",
    "encodeURIComponent", "encodeURI", "escape"];
const STR_METHODS: &[&str] = &["charAt", "charCodeAt", "codePointAt", "at", "indexOf", "lastIndexOf", "includes",
    "startsWith", "endsWith", "slice", "substring", "substr", "split", "toUpperCase", "toLocaleUpperCase", "toLowerCase",
    "toLocaleLowerCase", "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "toString", "valueOf", "concat",
    "repeat", "padStart", "padEnd", "replace", "replaceAll"];
const METHOD_KINDS: &[&str] = &["str", "arr", "num", "fn", "buf", "obj"];
const ARR_METHODS: &[&str] = &["push", "pop", "shift", "unshift", "reverse", "slice", "splice", "concat", "join",
    "toString", "indexOf", "includes", "lastIndexOf", "map", "forEach", "filter", "some", "every", "find", "findIndex",
    "reduce", "fill"];
const BAD_GET: &[&str] = &["constructor", "__proto__", "prototype", "__defineGetter__", "caller", "callee"];
const BAD_OBJ: &[&str] = &["toString", "valueOf", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString"];

fn builtin(name: &str) -> X {
    X::Builtin(Rc::from(name))
}

// ------------------------------------------------------------------------------------------------ entry
/// simple_arg: an argument the exact run can take (a literal, a short array of literals, a function)
pub fn simple_arg(v: &V) -> bool {
    if v.fn_().is_some() {
        return true;
    }
    match &v.c {
        C::NoVal => false,
        C::List(l) => {
            let l = l.borrow();
            l.len() <= 4096 && l.iter().take(64).all(|x| x.known() && !x.c.is_ld())
        }
        C::Dict(_) => false,
        _ => true,
    }
}

fn exact_steps(ctx: &Bound<'_, PyAny>) -> i64 {
    ctx.getattr("exact_steps").ok().and_then(|v| v.extract::<i64>().ok()).unwrap_or(0)
}

/// try_call: the result of running abstract Func f exactly on args, or None (then the abstract walk runs it)
pub fn try_call(an: &mut An, f: &Rc<Func>, args: &[V]) -> R<Option<V>> {
    let _f = fr()?;
    let py = an.py;
    let ctx = an.rt.ctx.clone();
    let package_steps = an.rt.package_steps;
    let nid = ptr(&f.node);
    let done = exact_steps(&ctx);
    if done >= package_steps || an.exact_fails.get(&nid).copied().unwrap_or(0) >= an.rt.fails_per_func {
        return Ok(None);
    }
    let budget = RUN_STEPS.min(package_steps - done);
    if budget <= 0 {
        return Ok(None);
    }
    let mut ex = Ex::new(an, budget);
    let r = ex.call_abstract(f, args);
    let steps = ex.steps;
    drop(ex);
    let out = match r {
        Ok(v) => Ok(Some(v)),
        Err(E::XBail | E::XThrow(_) | E::XBreak | E::XContinue | E::XReturn(_)) => {
            *an.exact_fails.entry(nid).or_insert(0) += 1;
            Ok(None)
        }
        Err(E::Ex(k)) if k != K::Other => {
            *an.exact_fails.entry(nid).or_insert(0) += 1;
            Ok(None)
        }
        Err(e) => Err(e),
    };
    let now = exact_steps(&ctx);
    ctx.setattr("exact_steps", now + steps).r(py)?;
    out
}

struct Memo {
    x: FxMap<usize, V>,
    env: FxMap<usize, Rc<Scope>>,
}

pub struct Ex<'b, 'a, 'py> {
    an: &'b mut An<'a, 'py>,
    py: Python<'py>,
    steps: i64,
    converted: i64,
    lazy_written: Vec<Rc<LD>>,
    next_check: i64,
    depth: u32,
    overlay: Vec<(Rc<Scope>, JStr, X)>,
    overlay_ix: FxMap<(usize, JStr), usize>,
    conv: FxMap<usize, (V, X)>,
    back: FxMap<usize, V>,
    objs: FxMap<usize, X>,
    dirty: HashSet<usize>,
    tags: T,
    decoded: bool,
    fn_cache: FxMap<usize, Rc<XFn>>,
    created: Vec<(P, Rc<Env>)>,
    created_ix: HashSet<usize>,
    ran: HashSet<usize>,
    budget: i64,
    max_string: i64,
}

impl<'b, 'a, 'py> Ex<'b, 'a, 'py> {
    fn new(an: &'b mut An<'a, 'py>, budget: i64) -> Self {
        let py = an.py;
        let max_string = an.rt.max_string;
        Ex {
            an,
            py,
            steps: 0,
            converted: 0,
            lazy_written: vec![],
            next_check: 4096,
            depth: 0,
            overlay: vec![],
            overlay_ix: FxMap::default(),
            conv: FxMap::default(),
            back: FxMap::default(),
            objs: FxMap::default(),
            dirty: HashSet::new(),
            tags: 0,
            decoded: false,
            fn_cache: FxMap::default(),
            created: vec![],
            created_ix: HashSet::new(),
            ran: HashSet::new(),
            budget,
            max_string,
        }
    }

    // ------------------------------------------------------------------------- abstract <-> exact
    fn to_x(&mut self, v: &V, depth: u32) -> R<X> {
        let _f = fr()?;
        let key = ptr(v);
        if let Some((_, x)) = self.conv.get(&key) {
            return Ok(x.clone());
        }
        if let Some(f) = v.fn_() {
            self.tags |= v.tags;
            let fk = ptr(f);
            if let Some(x) = self.fn_cache.get(&fk) {
                return Ok(X::Fn(x.clone()));
            }
            let props = self.an.fn_props.get(&fk).map(|p| p.1.clone()).unwrap_or_default();
            let x = new_fn(f.node.clone(), None, Some(f.clone()), Some(v.clone()), props);
            self.fn_cache.insert(fk, x.clone());
            return Ok(X::Fn(x));
        }
        if let Some(r) = &v.r {
            if !r.is_empty() && !v.known() {
                let name = alias_of(r);
                if let Some(a) = name.as_ascii() {
                    if BUILTINS.contains(&a) && !v.hidden() {
                        return Ok(builtin(a));
                    }
                }
                return bail();
            }
        }
        if let Some(rx) = v.regex() {
            return Ok(X::Regex(Rc::new(rx.clone())));
        }
        if !v.known() || depth > 12 {
            return bail();
        }
        self.tags |= v.tags;
        match &v.c {
            C::Null => Ok(X::Null),
            C::Undef => Ok(X::Undef),
            C::Bool(b) => Ok(X::Bool(*b)),
            C::Int(i) => Ok(xnum_i(*i as i128)),
            C::Float(f) => Ok(xnum_f(*f)),
            C::Py(p) if p.1 => {
                let f: f64 = p.0.bind(self.py).extract().r(self.py)?;
                Ok(X::Float(f))
            }
            C::Str(s) => {
                if s.len() as i64 > self.max_string || s.max_cp() > 0xFFFF {
                    return bail();
                }
                let x = X::Str(s.clone());
                self.conv.insert(key, (v.clone(), x.clone()));
                Ok(x)
            }
            C::Bytes(b) => Ok(X::Bytes(b.clone())),
            C::Dict(d) if d.borrow().len() > LAZY_DICT => {
                let x = X::LDict(Rc::new(LD { val: v.clone(), writes: RefCell::new(OMap::new()) }));
                self.conv.insert(key, (v.clone(), x.clone()));
                Ok(x)
            }
            C::List(l) => {
                let items = l.borrow().clone();
                self.converted += items.len() as i64 + 1;
                if self.converted > MAX_CONVERT {
                    return bail();
                }
                self.tick(4 * (items.len() as i64 + 1))?;
                let a = jarr(vec![]);
                let x = X::Arr(a.clone());
                self.conv.insert(key, (v.clone(), x.clone()));
                self.back.insert(ptr(&a), v.clone());
                self.objs.insert(ptr(&a), x.clone());
                for i in &items {
                    let y = self.to_x(i, depth + 1)?;
                    a.items.borrow_mut().push(y);
                }
                Ok(x)
            }
            C::Dict(d) => {
                let (keys, vals) = {
                    let d = d.borrow();
                    (d.keys.clone(), d.vals.clone())
                };
                self.converted += keys.len() as i64 + 1;
                if self.converted > MAX_CONVERT {
                    return bail();
                }
                self.tick(4 * (keys.len() as i64 + 1))?;
                let o = xdict(OMap::new());
                let x = X::Dict(o.clone());
                self.conv.insert(key, (v.clone(), x.clone()));
                self.back.insert(ptr(&o), v.clone());
                self.objs.insert(ptr(&o), x.clone());
                for (k, i) in keys.into_iter().zip(vals.iter()) {
                    let y = self.to_x(i, depth + 1)?;
                    o.borrow_mut().insert(k, y);
                }
                Ok(x)
            }
            _ => bail(),
        }
    }

    fn to_val(&mut self, x: &X, memo: &mut Memo) -> R<V> {
        let _f = fr()?;
        let id = match x {
            X::Arr(a) => Some(ptr(a)),
            X::Dict(d) => Some(ptr(d)),
            X::Fn(f) => Some(ptr(f)),
            _ => None,
        };
        if let Some(i) = id {
            if let Some(v) = memo.x.get(&i) {
                return Ok(v.clone());
            }
        }
        Ok(match x {
            X::Str(s) => self.an.mk(C::Str(s.clone()), 0, None),
            X::Null => val(C::Null),
            X::Undef => val(C::Undef),
            X::Bool(b) => val(C::Bool(*b)),
            X::Int(i) => val(C::Int(*i)),
            X::Float(f) => val(C::Float(*f)),
            X::Bytes(b) => metav(C::Bytes(b.clone()), 0, Meta { buf: true, ..Default::default() }),
            X::Arr(a) => {
                let i = ptr(a);
                let old = self.back.get(&i).cloned();
                if old.is_some() && !self.dirty.contains(&i) {
                    return Ok(old.unwrap());
                }
                let v = old.unwrap_or_else(|| val(C::List(crate::jsarena::list(vec![]))));
                memo.x.insert(i, v.clone());
                let items = a.items.borrow().clone();
                let mut out = Vec::with_capacity(items.len());
                for y in &items {
                    out.push(self.to_val(y, memo)?);
                }
                if let C::List(l) = &v.c {
                    *l.borrow_mut() = out;
                }
                v
            }
            X::Dict(d) => {
                let i = ptr(d);
                let old = self.back.get(&i).cloned();
                if old.is_some() && !self.dirty.contains(&i) {
                    return Ok(old.unwrap());
                }
                let v = old.unwrap_or_else(|| val(C::Dict(crate::jsarena::dict(OMap::new()))));
                memo.x.insert(i, v.clone());
                let (keys, vals) = {
                    let d = d.borrow();
                    (d.keys.clone(), d.vals.clone())
                };
                let mut items = OMap::new();
                for (k, y) in keys.into_iter().zip(vals.iter()) {
                    let w = self.to_val(y, memo)?;
                    items.insert(k, w);
                }
                if let C::Dict(o) = &v.c {
                    let mut o = o.borrow_mut();
                    o.clear();
                    o.update(&items);
                }
                v
            }
            X::LDict(l) => {
                let (keys, vals) = {
                    let w = l.writes.borrow();
                    (w.keys.clone(), w.vals.clone())
                };
                for (k, y) in keys.into_iter().zip(vals.iter()) {
                    let w = self.to_val(y, memo)?;
                    if let C::Dict(o) = &l.val.c {
                        o.borrow_mut().insert(k, w);
                    }
                }
                l.writes.borrow_mut().clear();
                l.val.clone()
            }
            X::Fn(f) => {
                if let Some(func) = &f.func {
                    let props = f.props.borrow().clone();
                    if !props.is_empty() {
                        self.an.fn_props.insert(ptr(func), (func.clone(), props));
                    }
                    return Ok(f.val.borrow().clone().unwrap_or_else(|| unk(0)));
                }
                let Some(env) = &f.env else { return ex(K::Attr) };
                let sc = self.env_scope(env, memo)?;
                let func = Func::new(f.node.clone(), sc);
                let v = func_val(&func);
                memo.x.insert(ptr(f), v.clone());
                v
            }
            X::Builtin(n) => refv(js(n), 0, None),
            X::Regex(r) => metav(C::NoVal, 0, Meta { regex: Some((r.0.clone(), r.1.clone())), ..Default::default() }),
            X::Py(_) => unk(0),
        })
    }

    fn env_scope(&mut self, env: &Rc<Env>, memo: &mut Memo) -> R<Rc<Scope>> {
        let _f = fr()?;
        let id = ptr(env);
        if let Some(s) = memo.env.get(&id) {
            return Ok(s.clone());
        }
        let parent = match &env.parent {
            Some(p) => Some(self.env_scope(p, memo)?),
            None => env.ascope.clone(),
        };
        let sc = crate::jsarena::scope(parent);
        memo.env.insert(id, sc.clone());
        let vars: Vec<(JStr, X)> = env.vars.borrow().iter().map(|(k, x)| (k.clone(), x.clone())).collect();
        for (k, x) in vars {
            let v = self.to_val(&x, memo)?;
            sc.set(k, v);
        }
        Ok(sc)
    }

    fn commit(&mut self) -> R<Memo> {
        let _f = fr()?;
        let mut memo = Memo { x: FxMap::default(), env: FxMap::default() };
        let ov = std::mem::take(&mut self.overlay);
        for (sc, name, x) in &ov {
            let v = self.to_val(x, &mut memo)?;
            sc.set(name.clone(), v);
        }
        let dirty: Vec<usize> = self.dirty.iter().copied().collect();
        for i in dirty {
            if let Some(o) = self.objs.get(&i).cloned() {
                self.to_val(&o, &mut memo)?;
            }
        }
        for l in std::mem::take(&mut self.lazy_written) {
            self.to_val(&X::LDict(l), &mut memo)?;
        }
        for (node, env) in std::mem::take(&mut self.created) {
            if !self.ran.contains(&ptr(&node)) {
                let sc = self.env_scope(&env, &mut memo)?;
                self.an.funcs.push(Func::new(node, sc));
            }
        }
        self.an.reached.extend(self.ran.iter().copied());
        Ok(memo)
    }

    fn call_abstract(&mut self, f: &Rc<Func>, args: &[V]) -> R<V> {
        let _f = fr()?;
        let mut xargs = Vec::with_capacity(args.len());
        for a in args {
            xargs.push(self.to_x(a, 0)?);
        }
        let fnx = match self.fn_cache.get(&ptr(f)) {
            Some(x) => x.clone(),
            None => match self.to_x(&func_val(f), 0)? {
                X::Fn(x) => x,
                _ => return bail(),
            },
        };
        if fnx.val.borrow().is_none() {
            *fnx.val.borrow_mut() = Some(func_val(f));
        }
        let r = self.call(&X::Fn(fnx), xargs, X::Undef)?;
        let mut memo = self.commit()?;
        let out = self.to_val(&r, &mut memo)?;
        let tags = self.tags | if self.decoded { DECODED } else { 0 };
        if tags != 0 && out.known() {
            return Ok(Rc::new(Val { c: out.c.clone(), tags: out.tags | tags, r: out.r.clone(), m: out.m.clone() }));
        }
        Ok(out)
    }

    fn tick(&mut self, n: i64) -> R<()> {
        self.steps += n;
        if self.steps > self.budget {
            return bail();
        }
        if self.steps >= self.next_check {
            self.next_check = self.steps + 4096;
            self.an.rt.check_time()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------- names
    fn lookup(&mut self, name: &JStr, env: &Rc<Env>) -> R<X> {
        let _f = fr()?;
        let mut e = env.clone();
        loop {
            if let Some(x) = e.vars.borrow().get(name) {
                return Ok(x.clone());
            }
            let p = match &e.parent {
                None => return self.lookup_abstract(name, e.ascope.clone()),
                Some(p) => p.clone(),
            };
            e = p;
        }
    }

    fn overlay_get(&self, s: &Rc<Scope>, name: &JStr) -> Option<X> {
        if self.overlay_ix.is_empty() {
            return None;
        }
        self.overlay_ix.get(&(ptr(s), name.clone())).map(|&i| self.overlay[i].2.clone())
    }

    fn overlay_has(&self, s: &Rc<Scope>, name: &JStr) -> bool {
        !self.overlay_ix.is_empty() && self.overlay_ix.contains_key(&(ptr(s), name.clone()))
    }

    fn declared(&mut self, name: &JStr, f: &Rc<XFn>) -> bool {
        let mut e = f.env.clone();
        while let Some(en) = e {
            if en.has(name) {
                return true;
            }
            if en.parent.is_none() {
                return self.js_scope_has(name, en.ascope.clone());
            }
            e = en.parent.clone();
        }
        match &f.func {
            Some(func) => self.js_scope_has(name, Some(func.scope.clone())),
            None => false,
        }
    }

    fn js_scope_has(&self, name: &JStr, scope: Option<Rc<Scope>>) -> bool {
        let mut s = scope;
        while let Some(sc) = s {
            if sc.has(name) || self.overlay_has(&sc, name) {
                return true;
            }
            s = sc.parent.clone();
        }
        false
    }

    fn lookup_abstract(&mut self, name: &JStr, scope: Option<Rc<Scope>>) -> R<X> {
        let _f = fr()?;
        let mut s = scope;
        while let Some(sc) = s {
            if let Some(x) = self.overlay_get(&sc, name) {
                return Ok(x);
            }
            let v = sc.vars.borrow().get(name).cloned();
            if let Some(v) = v {
                return self.to_x(&v, 0);
            }
            s = sc.parent.clone();
        }
        match name.as_ascii() {
            Some("undefined") => Ok(X::Undef),
            Some("NaN") => Ok(X::Float(f64::NAN)),
            Some("Infinity") => Ok(X::Float(f64::INFINITY)),
            Some(n) if BUILTINS.contains(&n) => Ok(builtin(n)),
            _ => bail(),
        }
    }

    fn assign(&mut self, name: &JStr, x: X, env: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let mut e = env.clone();
        loop {
            if e.has(name) {
                e.set(name.clone(), x);
                return Ok(());
            }
            let p = match &e.parent {
                None => break,
                Some(p) => p.clone(),
            };
            e = p;
        }
        let mut s = e.ascope.clone();
        let mut root = s.clone();
        while let Some(sc) = s.clone() {
            if self.overlay_has(&sc, name) || sc.has(name) {
                break;
            }
            root = Some(sc.clone());
            s = sc.parent.clone();
        }
        let Some(target) = s.or(root) else { return bail() };
        let k = (ptr(&target), name.clone());
        match self.overlay_ix.get(&k) {
            Some(&i) => self.overlay[i].2 = x,
            None => {
                self.overlay_ix.insert(k, self.overlay.len());
                self.overlay.push((target, name.clone(), x));
            }
        }
        Ok(())
    }

    fn mutate(&mut self, id: usize) {
        self.dirty.insert(id);
    }

    // ------------------------------------------------------------------------- calls
    fn call(&mut self, fx: &X, args: Vec<X>, this: X) -> R<X> {
        let _f = fr()?;
        self.tick(1)?;
        let f = match fx {
            X::Builtin(n) => {
                let n = n.clone();
                return self.builtin(&n, args);
            }
            X::Fn(f) => f.clone(),
            _ => return throw("TypeError: not a function"),
        };
        if self.depth >= MAX_DEPTH {
            return bail();
        }
        let node = f.node.clone();
        self.ran.insert(ptr(&node));
        let Some(fd) = node.func() else { return ex(K::Type) };
        let env = new_env(f.env.clone(), f.func.as_ref().map(|x| x.scope.clone()));
        if f.env.is_none() && f.func.is_none() {
            return bail();
        }
        env.set(js("arguments"), X::Arr(jarr(args.clone())));
        if !matches!(this, X::Undef) {
            env.set(js("this"), this);
        }
        for (i, p) in fd.params.iter().enumerate() {
            if let N::PRest(inner) = &**p {
                let rest = args.get(i..).map(|s| s.to_vec()).unwrap_or_default();
                self.bind(inner, X::Arr(jarr(rest)), &env, &env, true)?;
                break;
            }
            let a = args.get(i).cloned().unwrap_or(X::Undef);
            self.bind(p, a, &env, &env, true)?;
        }
        if let Some(name) = fd.name.as_ref().filter(|n| !n.is_empty()) {
            if fd.body.is_some() && !env.has(name) && !self.declared(name, &f) {
                env.set(name.clone(), X::Fn(f.clone()));
            }
        }
        self.depth += 1;
        let r = self.call_body(fd, &env);
        self.depth -= 1;
        r
    }

    fn call_body(&mut self, fd: &crate::jsast::Func, env: &Rc<Env>) -> R<X> {
        if let Some(e) = &fd.expr {
            return self.ev(e, env);
        }
        let Some(body) = fd.body.clone() else { return ex(K::Type) };
        self.hoist_vars(&body, env)?;
        match self.block(&body, env, env) {
            Ok(()) => Ok(X::Undef),
            Err(E::XReturn(v)) => Ok(v),
            Err(E::XBreak | E::XContinue) => bail(),
            Err(e) => Err(e),
        }
    }

    fn builtin(&mut self, name: &str, args: Vec<X>) -> R<X> {
        let _f = fr()?;
        let a0 = args.first().cloned().unwrap_or(X::Undef);
        if let Some(m) = name.strip_prefix("Math.") {
            let mut nums = Vec::with_capacity(args.len());
            for a in &args {
                nums.push(self.to_number(a)?);
            }
            return match self.math(m, &nums) {
                Err(E::Ex(K::Value | K::Overflow | K::Type)) => bail(),
                r => r,
            };
        }
        match name {
            "String" => {
                if args.is_empty() {
                    Ok(X::Str(JStr::empty()))
                } else {
                    Ok(X::Str(self.to_string(&a0)?))
                }
            }
            "Number" => {
                if args.is_empty() {
                    Ok(X::Int(0))
                } else {
                    self.to_number(&a0)
                }
            }
            "Boolean" => Ok(X::Bool(truthy_x(&a0))),
            "isNaN" | "isFinite" => {
                let n = self.to_number(&a0)?;
                let f = xf(&n);
                Ok(X::Bool(if name == "isNaN" { f.is_nan() } else { f.is_finite() }))
            }
            "Number.isInteger" => Ok(X::Bool(is_num(&a0) && {
                let f = xf(&a0);
                f.is_finite() && f.trunc() == f
            })),
            "Array.isArray" => Ok(X::Bool(matches!(a0, X::Arr(_)))),
            "Array" => {
                if args.len() == 1 && is_num(&a0) {
                    let X::Int(n) = a0 else { return bail() };
                    if !(0..=MAX_LEN).contains(&n) {
                        return bail();
                    }
                    return Ok(X::Arr(jarr(vec![X::Undef; n as usize])));
                }
                Ok(X::Arr(jarr(args)))
            }
            "Array.from" => match &a0 {
                X::Arr(a) if args.len() < 2 => Ok(X::Arr(jarr(a.items.borrow().clone()))),
                X::Str(s) if args.len() < 2 => Ok(X::Arr(jarr(chars(s)))),
                _ => bail(),
            },
            "Object.keys" | "Object.values" => match &a0 {
                X::Dict(d) => {
                    let d = d.borrow();
                    let v: Vec<X> = if name == "Object.keys" {
                        d.keys.iter().map(|k| X::Str(k.clone())).collect()
                    } else {
                        d.vals.clone()
                    };
                    drop(d);
                    Ok(X::Arr(jarr(v)))
                }
                X::Arr(a) if name == "Object.keys" => {
                    let n = a.items.borrow().len();
                    Ok(X::Arr(jarr((0..n).map(|i| X::Str(js(&i.to_string()))).collect())))
                }
                _ => bail(),
            },
            _ if DECODERS.contains(&name) || VIA_ABSTRACT.contains(&name) => self.via_abstract(name, &args),
            _ => bail(),
        }
    }

    fn math(&mut self, m: &str, nums: &[X]) -> R<X> {
        let py = self.py;
        if m == "max" || m == "min" {
            if nums.iter().any(is_nan) {
                return Ok(X::Float(f64::NAN));
            }
            if nums.is_empty() {
                return Ok(X::Float(if m == "max" { f64::NEG_INFINITY } else { f64::INFINITY }));
            }
            let mut cur = nums[0].clone();
            for n in &nums[1..] {
                let o = num_cmp(n, &cur);
                let better = if m == "max" { o == Some(std::cmp::Ordering::Greater) } else { o == Some(std::cmp::Ordering::Less) };
                if better {
                    cur = n.clone();
                }
            }
            return Ok(renum(&cur));
        }
        let x = nums.first().cloned().unwrap_or(X::Float(f64::NAN));
        if m == "pow" {
            let y = nums.get(1).cloned().unwrap_or(X::Float(f64::NAN));
            if xf(&y).abs() > 1024.0 {
                return bail();
            }
            let base = match (&x, &y) {
                (X::Int(_), X::Int(j)) if *j >= 0 => x.clone(),
                _ => X::Float(xf(&x)),
            };
            return self.py_pow(&base, &y);
        }
        if m == "imul" {
            let y = nums.get(1).cloned().unwrap_or(X::Int(0));
            let a = int32(py, &xc(&x))?;
            let b = int32(py, &xc(&y))?;
            return Ok(X::Int(int32(py, &C::Int(a.wrapping_mul(b)))?));
        }
        let f = xf(&x);
        if !f.is_finite() {
            return Ok(if ["floor", "ceil", "round", "trunc", "abs"].contains(&m) { x } else { X::Float(f64::NAN) });
        }
        Ok(match m {
            "floor" | "ceil" | "trunc" => match x {
                X::Int(i) => xnum_i(i as i128),
                _ => xnum_f(match m {
                    "floor" => f.floor(),
                    "ceil" => f.ceil(),
                    _ => f.trunc(),
                }),
            },
            "round" => xnum_f((f + 0.5).floor()),
            "abs" => match x {
                X::Int(i) => xnum_i((i as i128).abs()),
                _ => xnum_f(f.abs()),
            },
            "sign" => X::Int((f > 0.0) as i64 - (f < 0.0) as i64),
            "sqrt" => {
                if f >= 0.0 {
                    xnum_f(f.sqrt())
                } else {
                    X::Float(f64::NAN)
                }
            }
            "log" | "log2" => {
                if f > 0.0 {
                    xnum_f(if m == "log" { f.ln() } else { f.log2() })
                } else {
                    X::Float(f64::NAN)
                }
            }
            _ => return bail(),
        })
    }

    /// _num(x ** y) with Python's operator
    fn py_pow(&mut self, x: &X, y: &X) -> R<X> {
        let py = self.py;
        let r = py_op(py, "**", &xc(x), &xc(y))?;
        self.from_num(r)
    }

    /// _num of a Python number
    fn from_num(&mut self, c: C) -> R<X> {
        Ok(match c {
            C::Int(i) => xnum_i(i as i128),
            C::Float(f) => xnum_f(f),
            C::Bool(b) => X::Int(b as i64),
            C::Py(p) if p.1 => X::Float(p.0.bind(self.py).extract::<f64>().r(self.py)?),
            C::Py(p) => X::Py(p.0.clone()),
            _ => return bail(),
        })
    }

    fn via_abstract(&mut self, name: &str, args: &[X]) -> R<X> {
        let _f = fr()?;
        for a in args {
            let ok = match a {
                X::Str(_) | X::Bool(_) | X::Int(_) | X::Float(_) | X::Null | X::Undef => true,
                X::Arr(l) => l.items.borrow().iter().all(is_num),
                _ => false,
            };
            if !ok {
                return bail();
            }
        }
        if name == "decodeURIComponent" || name == "decodeURI" {
            if let Some(X::Str(s)) = args.first() {
                let n = s.len();
                for i in 0..n {
                    if s.at(i) == '%' as u32 {
                        let hex = |k: usize| k < n && s.at(k) < 128 && (s.at(k) as u8).is_ascii_hexdigit();
                        if !(hex(i + 1) && hex(i + 2)) {
                            return throw("URIError: malformed URI sequence");
                        }
                    }
                }
                let Some(t) = s.to_rust() else { return ex(K::Value) };
                let b = t.as_bytes();
                let mut out = Vec::with_capacity(b.len());
                let mut i = 0;
                while i < b.len() {
                    if b[i] == b'%' && i + 2 < b.len() {
                        let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                        if let Some(h) = h {
                            out.push(h);
                            i += 3;
                            continue;
                        }
                    }
                    out.push(b[i]);
                    i += 1;
                }
                let Ok(raw) = std::str::from_utf8(&out) else { return throw("URIError: malformed URI sequence") };
                self.decoded = true;
                return Ok(X::Str(js(raw)));
            }
        }
        let mut vals = Vec::with_capacity(args.len());
        for a in args {
            vals.push(match a {
                X::Arr(l) => {
                    let items: Vec<V> = l.items.borrow().iter().map(|x| val(xc(x))).collect();
                    val(C::List(crate::jsarena::list(items)))
                }
                _ => val(xc(a)),
            });
        }
        let full = js(name);
        let (head, meth) = rpartition(&full);
        let r = self.an.call_decoder(&full, &head, &meth, &vals)?;
        let Some(r) = r else { return bail() };
        if !r.known() {
            return bail();
        }
        let out = match &r.c {
            C::Str(s) => X::Str(s.clone()),
            C::Bool(b) => X::Bool(*b),
            C::Int(_) | C::Float(_) => self.from_num(r.c.clone())?,
            C::Py(p) if p.1 => self.from_num(r.c.clone())?,
            _ => return bail(),
        };
        if DECODERS.contains(&name) {
            self.decoded = true;
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------- statements
    fn hoist_vars(&mut self, stmts: &Body, env: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let names = self.var_names(stmts)?;
        for n in names.iter() {
            if !env.has(n) {
                env.set(n.clone(), X::Undef);
            }
        }
        Ok(())
    }

    fn var_names(&mut self, stmts: &Body) -> R<Rc<Vec<JStr>>> {
        let _f = fr()?;
        let key = ptr(stmts);
        if let Some((_, v)) = self.an.var_names.get(&key) {
            return Ok(v.clone());
        }
        let mut out = vec![];
        let mut todo: Vec<P> = stmts.iter().cloned().collect();
        while let Some(s) = todo.pop() {
            match &*s {
                N::Var(_, decls, kind) => {
                    if kind.eq_str("var") {
                        for (pat, _) in decls {
                            pat_names(pat, &mut out)?;
                        }
                    }
                }
                N::Block(_, b) => todo.extend(b.iter().cloned()),
                N::If(_, _, c, a) => {
                    todo.push(c.clone());
                    if let Some(a) = a {
                        todo.push(a.clone());
                    }
                }
                N::Loop(_, init, _, _, body, _) => {
                    if let Some(i) = init {
                        todo.push(i.clone());
                    }
                    todo.push(body.clone());
                }
                N::ForOf(_, _, pat, _, body, kind) => {
                    if kind.as_ref().is_some_and(|k| k.eq_str("var")) {
                        pat_names(pat, &mut out)?;
                    }
                    todo.push(body.clone());
                }
                N::Try(_, b, _, h, f) => {
                    todo.extend(b.iter().cloned());
                    todo.extend(h.iter().cloned());
                    todo.extend(f.iter().cloned());
                }
                N::Switch(_, _, cases) => {
                    for (_, body) in cases {
                        todo.extend(body.iter().cloned());
                    }
                }
                _ => {}
            }
        }
        let v = Rc::new(out);
        self.an.var_names.insert(key, (stmts.clone(), v.clone()));
        Ok(v)
    }

    fn block(&mut self, stmts: &[P], env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        for s in stmts {
            if let N::FunDecl(_, f) = &**s {
                if let Some(name) = f.func().and_then(|x| x.name.as_ref()).filter(|n| !n.is_empty()) {
                    let x = self.make_fn(f, env);
                    env.set(name.clone(), x);
                }
            }
        }
        for s in stmts {
            self.stmt(s, env, fenv)?;
        }
        Ok(())
    }

    fn stmt(&mut self, s: &P, env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        self.tick(1)?;
        match &**s {
            N::Expr(_, e) => {
                self.ev(e, env)?;
            }
            N::Var(_, decls, kind) => {
                let is_var = kind.eq_str("var");
                for (pat, init) in decls {
                    if init.is_none() && is_var {
                        continue;
                    }
                    let v = match init {
                        Some(i) => self.ev(i, env)?,
                        None => X::Undef,
                    };
                    let target = if is_var { fenv } else { env };
                    self.bind(pat, v, target, env, !is_var)?;
                }
            }
            N::Block(_, b) => {
                let e = new_env(Some(env.clone()), None);
                self.block(b, &e, fenv)?;
            }
            N::If(_, t, c, a) => {
                let v = self.ev(t, env)?;
                if truthy_x(&v) {
                    self.stmt(c, env, fenv)?;
                } else if let Some(a) = a {
                    self.stmt(a, env, fenv)?;
                }
            }
            N::Loop(..) => self.loop_(s, env, fenv)?,
            N::ForOf(..) => self.forof(s, env, fenv)?,
            N::Return(_, e) => {
                let v = match e {
                    Some(e) => self.ev(e, env)?,
                    None => X::Undef,
                };
                return Err(E::XReturn(v));
            }
            N::Throw(_, e) => {
                let v = match e {
                    Some(e) => self.ev(e, env)?,
                    None => X::Undef,
                };
                return Err(E::XThrow(v));
            }
            N::Break(_, l) => {
                return if l.is_some() { bail() } else { Err(E::XBreak) };
            }
            N::Continue(_, l) => {
                return if l.is_some() { bail() } else { Err(E::XContinue) };
            }
            N::Try(..) => self.try_(s, env, fenv)?,
            N::Switch(..) => self.switch(s, env, fenv)?,
            N::FunDecl(..) | N::Empty(_) => {}
            _ => return bail(),
        }
        Ok(())
    }

    fn loop_(&mut self, s: &P, env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let N::Loop(_, init, test, update, body, dowhile) = &**s else { return bail() };
        let lenv = new_env(Some(env.clone()), None);
        if let Some(i) = init {
            self.stmt(i, &lenv, fenv)?;
        }
        let mut do_first = *dowhile;
        loop {
            if !do_first {
                if let Some(t) = test {
                    let v = self.ev(t, &lenv)?;
                    if !truthy_x(&v) {
                        break;
                    }
                }
            }
            do_first = false;
            let be = new_env(Some(lenv.clone()), None);
            match self.stmt(body, &be, fenv) {
                Ok(()) | Err(E::XContinue) => {}
                Err(E::XBreak) => break,
                Err(e) => return Err(e),
            }
            if let Some(u) = update {
                self.ev(u, &lenv)?;
            }
        }
        Ok(())
    }

    fn forof(&mut self, s: &P, env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let N::ForOf(_, how, pat, it, body, kind) = &**s else { return bail() };
        let itv = self.ev(it, env)?;
        let items: Vec<X> = if how.eq_str("of") {
            match &itv {
                X::Arr(a) => a.items.borrow().clone(),
                X::Str(s) => chars(s),
                _ => return bail(),
            }
        } else {
            match &itv {
                X::Dict(d) => d.borrow().keys.iter().map(|k| X::Str(k.clone())).collect(),
                X::Arr(a) => {
                    let n = a.items.borrow().len();
                    (0..n).map(|i| X::Str(js(&i.to_string()))).collect()
                }
                X::Str(s) => (0..s.len()).map(|i| X::Str(js(&i.to_string()))).collect(),
                _ => return bail(),
            }
        };
        for x in items {
            self.tick(1)?;
            let lenv = new_env(Some(env.clone()), None);
            match kind {
                None => self.assign_pattern(pat, x, env)?,
                Some(k) => {
                    let is_var = k.eq_str("var");
                    let target = if is_var { fenv.clone() } else { lenv.clone() };
                    self.bind(pat, x, &target, &lenv, !is_var)?;
                }
            }
            match self.stmt(body, &lenv, fenv) {
                Ok(()) | Err(E::XContinue) => {}
                Err(E::XBreak) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn try_(&mut self, s: &P, env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let N::Try(_, b, param, handler, fin) = &**s else { return bail() };
        let te = new_env(Some(env.clone()), None);
        let r = match self.block(b, &te, fenv) {
            Err(E::XThrow(v)) => {
                if param.is_none() && handler.is_empty() && !fin.is_empty() {
                    Err(E::XThrow(v))
                } else {
                    let ce = new_env(Some(env.clone()), None);
                    match param {
                        Some(p) => self.bind(p, v, &ce, &ce, true),
                        None => Ok(()),
                    }
                    .and_then(|_| self.block(handler, &ce, fenv))
                }
            }
            other => other,
        };
        if !fin.is_empty() {
            if matches!(r, Err(E::Bail) | Err(E::Fatal(_))) {
                return r;
            }
            let fe = new_env(Some(env.clone()), None);
            self.block(fin, &fe, fenv)?;
        }
        r
    }

    fn switch(&mut self, s: &P, env: &Rc<Env>, fenv: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        let N::Switch(_, d, cases) = &**s else { return bail() };
        let dv = self.ev(d, env)?;
        let senv = new_env(Some(env.clone()), None);
        let mut matched = None;
        for (i, (t, _)) in cases.iter().enumerate() {
            if let Some(t) = t {
                let tv = self.ev(t, &senv)?;
                if self.strict_eq(&dv, &tv)? {
                    matched = Some(i);
                    break;
                }
            }
        }
        if matched.is_none() {
            matched = cases.iter().position(|(t, _)| t.is_none());
        }
        let Some(m) = matched else { return Ok(()) };
        for (_, body) in &cases[m..] {
            match self.block(body, &senv, fenv) {
                Ok(()) => {}
                Err(E::XBreak) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------- binding
    fn bind(&mut self, pat: &P, v: X, target: &Rc<Env>, env: &Rc<Env>, declare: bool) -> R<()> {
        let _f = fr()?;
        match &**pat {
            N::PName(name) => {
                if declare || target.has(name) {
                    target.set(name.clone(), v);
                } else {
                    self.assign(name, v, env)?;
                }
            }
            N::PDef(p, d) => {
                let v = if matches!(v, X::Undef) { self.ev(d, env)? } else { v };
                self.bind(p, v, target, env, declare)?;
            }
            N::PArr(items) => {
                if !matches!(v, X::Arr(_) | X::Str(_)) {
                    return throw("TypeError: not iterable");
                }
                let len = |v: &X| match v {
                    X::Arr(a) => a.items.borrow().len(),
                    X::Str(s) => s.len(),
                    _ => 0,
                };
                let item = |v: &X, i: usize| match v {
                    X::Arr(a) => a.items.borrow()[i].clone(),
                    X::Str(s) => X::Str(JStr::ch(s.at(i))),
                    _ => X::Undef,
                };
                for (i, sub) in items.iter().enumerate() {
                    let Some(sub) = sub else { continue };
                    if let N::PRest(inner) = &**sub {
                        let n = len(&v);
                        let rest: Vec<X> = (i.min(n)..n).map(|k| item(&v, k)).collect();
                        self.bind(inner, X::Arr(jarr(rest)), target, env, declare)?;
                        break;
                    }
                    let x = if i < len(&v) { item(&v, i) } else { X::Undef };
                    self.bind(sub, x, target, env, declare)?;
                }
            }
            N::PObj(props, rest) => {
                if rest.is_some() {
                    return bail();
                }
                for (key, sub) in props {
                    let name = match &**key {
                        N::Str(_, s, _) => PK::S(s.clone()),
                        _ => {
                            let k = self.ev(key, env)?;
                            self.prop_key(&k)?
                        }
                    };
                    let x = self.get(&v, &name)?;
                    self.bind(sub, x, target, env, declare)?;
                }
            }
            N::PRest(p) => self.bind(p, v, target, env, declare)?,
            _ => return bail(),
        }
        Ok(())
    }

    fn assign_pattern(&mut self, pat: &P, v: X, env: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        match &**pat {
            N::PName(n) => self.assign(n, v, env),
            N::PMember(t) => self.set_target(t, v, env),
            _ => bail(),
        }
    }

    fn set_target(&mut self, t: &P, v: X, env: &Rc<Env>) -> R<()> {
        let _f = fr()?;
        match &**t {
            N::Name(_, n, _) => self.assign(n, v, env),
            N::Member(_, o, _, _) => {
                let obj = self.ev(o, env)?;
                let key = self.member_key(t, env)?;
                self.put(&obj, &key, v)
            }
            N::Paren(_, e) => self.set_target(e, v, env),
            _ => bail(),
        }
    }

    // ------------------------------------------------------------------------- values
    fn to_number(&mut self, x: &X) -> R<X> {
        let _f = fr()?;
        Ok(match x {
            X::Int(_) | X::Float(_) => x.clone(),
            X::Bool(b) => X::Int(*b as i64),
            X::Null => X::Int(0),
            X::Undef => X::Float(f64::NAN),
            X::Str(s) => self.str_num(s)?,
            X::Arr(a) => {
                let items = a.items.borrow().clone();
                match items.len() {
                    0 => X::Int(0),
                    1 => {
                        let s = match &items[0] {
                            X::Null | X::Undef => JStr::empty(),
                            y => self.to_string(y)?,
                        };
                        self.to_number(&X::Str(s))?
                    }
                    _ => X::Float(f64::NAN),
                }
            }
            X::Dict(_) | X::Fn(_) | X::Builtin(_) | X::Regex(_) => X::Float(f64::NAN),
            _ => return bail(),
        })
    }

    fn str_num(&mut self, s: &JStr) -> R<X> {
        let t = s.strip(true, true);
        if t.is_empty() {
            return Ok(X::Int(0));
        }
        if let Some(a) = t.as_ascii() {
            if let Some(x) = ascii_num(a) {
                return Ok(x);
            }
        }
        // other digits, long hex / octal / binary: js_exact's own code
        let py = self.py;
        let f = self.an.rt.h.getattr("js_exact").r(py)?.getattr("Exact").r(py)?.getattr("to_number").r(py)?;
        let o = f.call1((py.None(), s.to_py(py).r(py)?)).r(py)?;
        let c = c_from_py(py, &o)?;
        Ok(match c {
            C::Int(i) => X::Int(i),
            C::Float(f) => X::Float(f),
            _ => return bail(),
        })
    }

    fn to_string(&mut self, x: &X) -> R<JStr> {
        let _f = fr()?;
        Ok(match x {
            X::Str(s) => s.clone(),
            X::Bool(b) => js(if *b { "true" } else { "false" }),
            X::Int(i) => js(&i.to_string()),
            X::Float(f) => js(&num_str_f(*f)),
            X::Null => js("null"),
            X::Undef => js("undefined"),
            X::Arr(a) => {
                let items = a.items.borrow().clone();
                self.tick(items.len() as i64)?;
                let mut sb = SB::new();
                for (i, y) in items.iter().enumerate() {
                    if i > 0 {
                        sb.push(',' as u32);
                    }
                    if !matches!(y, X::Null | X::Undef) {
                        let s = self.to_string(y)?;
                        sb.push_str(&s);
                    }
                }
                sb.done()
            }
            X::Dict(_) | X::LDict(_) => js("[object Object]"),
            _ => return bail(),
        })
    }

    fn strict_eq(&mut self, a: &X, b: &X) -> R<bool> {
        if is_num(a) && is_num(b) {
            return Ok(num_eq(a, b));
        }
        Ok(match (a, b) {
            (X::Arr(x), X::Arr(y)) => Rc::ptr_eq(x, y),
            (X::Dict(x), X::Dict(y)) => Rc::ptr_eq(x, y),
            (X::Fn(x), X::Fn(y)) => Rc::ptr_eq(x, y),
            (X::Builtin(x), X::Builtin(y)) => Rc::ptr_eq(x, y),
            (X::LDict(x), X::LDict(y)) => Rc::ptr_eq(x, y),
            (X::Regex(x), X::Regex(y)) => Rc::ptr_eq(x, y),
            (X::Str(x), X::Str(y)) => x == y,
            (X::Bool(x), X::Bool(y)) => x == y,
            (X::Null, X::Null) | (X::Undef, X::Undef) => true,
            (X::Bytes(x), X::Bytes(y)) => x == y,
            (X::Py(x), X::Py(y)) => {
                let py = self.py;
                x.bind(py).eq(y.bind(py)).r(py)?
            }
            _ => false,
        })
    }

    fn loose_eq(&mut self, a: &X, b: &X) -> R<bool> {
        let _f = fr()?;
        let an = matches!(a, X::Null | X::Undef);
        let bn = matches!(b, X::Null | X::Undef);
        if an || bn {
            return Ok(an && bn);
        }
        let a = match a {
            X::Bool(x) => X::Int(*x as i64),
            _ => a.clone(),
        };
        let b = match b {
            X::Bool(x) => X::Int(*x as i64),
            _ => b.clone(),
        };
        if is_num(&a) && matches!(b, X::Str(_)) || matches!(a, X::Str(_)) && is_num(&b) {
            let x = self.to_number(&a)?;
            let y = self.to_number(&b)?;
            return Ok(num_eq(&x, &y));
        }
        let ld = |x: &X| matches!(x, X::Arr(_) | X::Dict(_));
        if ld(&a) && !ld(&b) {
            let s = self.to_string(&a)?;
            return self.loose_eq(&X::Str(s), &b);
        }
        if ld(&b) && !ld(&a) {
            let s = self.to_string(&b)?;
            return self.loose_eq(&a, &X::Str(s));
        }
        self.strict_eq(&a, &b)
    }

    fn prop_key(&mut self, k: &X) -> R<PK> {
        Ok(match k {
            X::Str(s) => PK::S(s.clone()),
            X::Int(i) => PK::I(*i),
            X::Float(f) => PK::S(js(&num_str_f(*f))),
            X::Bool(_) | X::Null | X::Undef => PK::S(self.to_string(k)?),
            _ => return bail(),
        })
    }

    fn member_key(&mut self, n: &P, env: &Rc<Env>) -> R<PK> {
        let N::Member(_, _, k, computed) = &**n else { return bail() };
        if !*computed || matches!(&**k, N::Str(..)) {
            return match &**k {
                N::Str(_, s, _) | N::Name(_, s, _) => Ok(PK::S(s.clone())),
                _ => ex(K::Type),
            };
        }
        let v = self.ev(k, env)?;
        self.prop_key(&v)
    }

    fn get(&mut self, obj: &X, key: &PK) -> R<X> {
        let _f = fr()?;
        if matches!(obj, X::Null | X::Undef) {
            let s = self.to_string(obj)?;
            return Err(E::XThrow(X::Str(js("TypeError: cannot read properties of ").add(&s))));
        }
        if key.in_list(BAD_GET) {
            return bail();
        }
        let key = match (key, obj) {
            (PK::S(s), X::Arr(_) | X::Str(_) | X::Bytes(_)) => match list_key(s, true)? {
                Some(i) => PK::I(i),
                None => key.clone(),
            },
            _ => key.clone(),
        };
        Ok(match obj {
            X::Str(s) => match &key {
                PK::S(k) if k.eq_str("length") => X::Int(s.len() as i64),
                PK::I(i) => {
                    if *i >= 0 && (*i as usize) < s.len() {
                        X::Str(JStr::ch(s.at(*i as usize)))
                    } else {
                        X::Undef
                    }
                }
                PK::S(k) => match k.as_ascii() {
                    Some(m) if STR_METHODS.contains(&m) => builtin(&format!("str.{m}")),
                    _ => X::Undef,
                },
            },
            X::Arr(a) => match &key {
                PK::S(k) if k.eq_str("length") => X::Int(a.items.borrow().len() as i64),
                PK::I(i) => {
                    let items = a.items.borrow();
                    if *i >= 0 && (*i as usize) < items.len() {
                        items[*i as usize].clone()
                    } else {
                        X::Undef
                    }
                }
                PK::S(k) => {
                    if let Some(p) = a.props.borrow().as_ref() {
                        if let Some(x) = p.get(k) {
                            return Ok(x.clone());
                        }
                    }
                    match k.as_ascii() {
                        Some(m) if ARR_METHODS.contains(&m) => builtin(&format!("arr.{m}")),
                        _ => X::Undef,
                    }
                }
            },
            X::Dict(d) => {
                let k = key.text();
                if let Some(x) = d.borrow().get(&k) {
                    return Ok(x.clone());
                }
                if k.eq_str("hasOwnProperty") {
                    builtin("obj.hasOwnProperty")
                } else if k.in_list(BAD_OBJ) {
                    return bail();
                } else {
                    X::Undef
                }
            }
            X::LDict(l) => {
                let k = key.text();
                if let Some(x) = l.writes.borrow().get(&k) {
                    return Ok(x.clone());
                }
                let v = match &l.val.c {
                    C::Dict(d) => d.borrow().get(&k).cloned(),
                    _ => None,
                };
                if let Some(v) = v {
                    return self.to_x(&v, 0);
                }
                if k.eq_str("hasOwnProperty") {
                    builtin("obj.hasOwnProperty")
                } else if k.in_list(BAD_OBJ) {
                    return bail();
                } else {
                    X::Undef
                }
            }
            X::Int(_) | X::Float(_) | X::Bool(_) => match &key {
                PK::S(k) if k.in_list(&["toString", "toFixed", "valueOf"]) => builtin(&format!("num.{}", k.to_string_lossy())),
                _ => X::Undef,
            },
            X::Fn(f) => {
                if let Some((_, x)) = f.props.borrow().iter().find(|(k, _)| *k == key) {
                    return Ok(x.clone());
                }
                if key.in_list(&["call", "apply"]) {
                    builtin(&format!("fn.{}", key.text().to_string_lossy()))
                } else if key.in_list(&["name", "length", "bind", "toString"]) {
                    return bail();
                } else {
                    X::Undef
                }
            }
            X::Builtin(n) => {
                let full = format!("{}.{}", n, key.text().to_string_lossy());
                if BUILTINS.contains(&full.as_str()) {
                    builtin(&full)
                } else {
                    return bail();
                }
            }
            X::Bytes(b) => match &key {
                PK::S(k) if k.eq_str("length") => X::Int(b.len() as i64),
                PK::I(i) => {
                    if *i >= 0 && (*i as usize) < b.len() {
                        X::Int(b[*i as usize] as i64)
                    } else {
                        X::Undef
                    }
                }
                PK::S(k) => X::Builtin(Rc::from(format!("buf.{}", k.to_string_lossy()).as_str())),
            },
            _ => return bail(),
        })
    }

    fn put(&mut self, obj: &X, key: &PK, v: X) -> R<()> {
        let _f = fr()?;
        if matches!(obj, X::Null | X::Undef) {
            let s = self.to_string(obj)?;
            return Err(E::XThrow(X::Str(js("TypeError: cannot set properties of ").add(&s))));
        }
        if key.in_list(&["constructor", "__proto__", "prototype"]) {
            return bail();
        }
        match obj {
            X::Arr(a) => {
                let key = match key {
                    PK::S(s) => match list_key(s, false)? {
                        Some(i) => PK::I(i),
                        None => key.clone(),
                    },
                    _ => key.clone(),
                };
                match &key {
                    PK::I(i) => {
                        if *i < 0 || *i > MAX_LEN {
                            return bail();
                        }
                        let i = *i as usize;
                        let mut items = a.items.borrow_mut();
                        if i >= items.len() {
                            items.resize(i + 1, X::Undef);
                        }
                        items[i] = v;
                    }
                    PK::S(k) if k.eq_str("length") => {
                        let n = match v {
                            X::Int(n) => n,
                            X::Bool(b) => b as i64,
                            _ => return bail(),
                        };
                        if !(0..=MAX_LEN).contains(&n) {
                            return bail();
                        }
                        a.items.borrow_mut().resize(n as usize, X::Undef);
                    }
                    PK::S(k) => {
                        let mut p = a.props.borrow_mut();
                        p.get_or_insert_with(FxMap::default).insert(k.clone(), v);
                        return Ok(());
                    }
                }
                self.mutate(ptr(a));
            }
            X::Dict(d) => {
                if d.borrow().len() as i64 > MAX_LEN {
                    return bail();
                }
                d.borrow_mut().insert(key.text(), v);
                self.mutate(ptr(d));
            }
            X::LDict(l) => {
                l.writes.borrow_mut().insert(key.text(), v);
                self.lazy_written.push(l.clone());
            }
            X::Fn(f) => {
                let mut p = f.props.borrow_mut();
                match p.iter_mut().find(|(k, _)| k == key) {
                    Some(e) => e.1 = v,
                    None => p.push((key.clone(), v)),
                }
            }
            X::Str(_) | X::Bool(_) | X::Int(_) | X::Float(_) => {}
            _ => return bail(),
        }
        Ok(())
    }

    // ------------------------------------------------------------------------- expressions
    fn ev(&mut self, n: &P, env: &Rc<Env>) -> R<X> {
        let _f = fr()?;
        self.tick(1)?;
        match &**n {
            N::Lit(_, l) => self.lit(l),
            N::Str(_, s, _) => Ok(X::Str(s.clone())),
            N::Name(_, s, _) => self.lookup(s, env),
            N::Paren(_, e) => self.ev(e, env),
            N::Seq(_, es) => {
                let mut v = X::Undef;
                for x in es {
                    v = self.ev(x, env)?;
                }
                Ok(v)
            }
            N::Member(_, o, _, _) => {
                let obj = self.ev(o, env)?;
                let k = self.member_key(n, env)?;
                self.get(&obj, &k)
            }
            N::Call(..) => self.e_call(n, env),
            N::Bin(_, op, a, b) => {
                let x = self.ev(a, env)?;
                let y = self.ev(b, env)?;
                self.binop(op, x, y)
            }
            N::Logic(_, op, a, b) => {
                let x = self.ev(a, env)?;
                match *op {
                    "&&" => {
                        if truthy_x(&x) {
                            self.ev(b, env)
                        } else {
                            Ok(x)
                        }
                    }
                    "||" => {
                        if truthy_x(&x) {
                            Ok(x)
                        } else {
                            self.ev(b, env)
                        }
                    }
                    _ => {
                        if !matches!(x, X::Null | X::Undef) {
                            Ok(x)
                        } else {
                            self.ev(b, env)
                        }
                    }
                }
            }
            N::Cond(_, t, a, b) => {
                let v = self.ev(t, env)?;
                if truthy_x(&v) {
                    self.ev(a, env)
                } else {
                    self.ev(b, env)
                }
            }
            N::Unary(..) => self.unary(n, env),
            N::Update(_, t, op) => {
                let v = self.ev(t, env)?;
                let old = self.to_number(&v)?;
                let new = step_num(&old, *op == "++");
                self.set_target(t, new, env)?;
                Ok(old)
            }
            N::Assign(..) => self.e_assign(n, env),
            N::Tmpl(_, strs, nodes) => {
                let mut sb = SB::new();
                for (i, s) in strs.iter().enumerate() {
                    sb.push_str(s);
                    if i < nodes.len() {
                        let v = self.ev(&nodes[i], env)?;
                        let t = self.to_string(&v)?;
                        sb.push_str(&t);
                    }
                }
                let out = sb.done();
                self.check_len(&out)?;
                Ok(X::Str(out))
            }
            N::Arr(_, es) => {
                let mut out = vec![];
                for e in es {
                    if let N::Spread(_, inner) = &**e {
                        match self.ev(inner, env)? {
                            X::Arr(a) => out.extend(a.items.borrow().iter().cloned()),
                            X::Str(s) => out.extend(chars(&s)),
                            _ => return bail(),
                        }
                    } else {
                        let v = self.ev(e, env)?;
                        out.push(v);
                    }
                    if out.len() as i64 > MAX_LEN {
                        return bail();
                    }
                }
                Ok(X::Arr(jarr(out)))
            }
            N::Obj(_, props) => {
                let out = xdict(OMap::new());
                for (spread, key, value) in props {
                    if *spread {
                        match self.ev(key, env)? {
                            X::Dict(d) => {
                                let src = d.borrow().clone();
                                out.borrow_mut().update(&src);
                            }
                            X::Null | X::Undef => {}
                            _ => return bail(),
                        }
                        continue;
                    }
                    let name = match &**key {
                        N::Str(_, s, _) => PK::S(s.clone()),
                        _ => {
                            let k = self.ev(key, env)?;
                            self.prop_key(&k)?
                        }
                    };
                    let Some(value) = value else { return ex(K::Type) };
                    let v = self.ev(value, env)?;
                    out.borrow_mut().insert(name.text(), v);
                }
                Ok(X::Dict(out))
            }
            N::Func(_) => Ok(self.make_fn(n, env)),
            N::Regex(_, b, f) => Ok(X::Regex(Rc::new((b.clone(), f.clone())))),
            N::New(_, c, a) => {
                let callee = self.ev(c, env)?;
                let args = self.args(a, env)?;
                if let X::Builtin(name) = &callee {
                    if &**name == "Object" && args.is_empty() {
                        return Ok(X::Dict(xdict(OMap::new())));
                    }
                    if &**name == "Array" {
                        return self.builtin("Array", args);
                    }
                }
                bail()
            }
            N::This(_) => {
                let mut e = Some(env.clone());
                let this = js("this");
                while let Some(en) = e {
                    if let Some(x) = en.vars.borrow().get(&this) {
                        return Ok(x.clone());
                    }
                    e = en.parent.clone();
                }
                bail()
            }
            _ => bail(),
        }
    }

    fn lit(&mut self, l: &Lit) -> R<X> {
        Ok(match l {
            Lit::Undef => X::Undef,
            Lit::Null => X::Null,
            Lit::Bool(b) => X::Bool(*b),
            Lit::Int(i) => xnum_i(*i as i128),
            Lit::Float(f) => xnum_f(*f),
            Lit::Obj(o) => X::Float(o.bind(self.py).extract::<f64>().r(self.py)?),
            Lit::Str(s) => X::Str(s.clone()),
        })
    }

    fn make_fn(&mut self, node: &P, env: &Rc<Env>) -> X {
        if self.created_ix.insert(ptr(node)) {
            self.created.push((node.clone(), env.clone()));
        }
        crate::jsarena::reg_env_chain(env);
        X::Fn(new_fn(node.clone(), Some(env.clone()), None, None, vec![]))
    }

    fn check_len(&self, s: &JStr) -> R<()> {
        if s.len() as i64 > self.max_string {
            return bail();
        }
        Ok(())
    }

    fn args(&mut self, nodes: &[P], env: &Rc<Env>) -> R<Vec<X>> {
        let _f = fr()?;
        let mut out = Vec::with_capacity(nodes.len());
        for a in nodes {
            if let N::Spread(_, inner) = &**a {
                match self.ev(inner, env)? {
                    X::Arr(l) => out.extend(l.items.borrow().iter().cloned()),
                    X::Str(s) => out.extend(chars(&s)),
                    _ => return bail(),
                }
            } else {
                out.push(self.ev(a, env)?);
            }
        }
        Ok(out)
    }

    fn unary(&mut self, n: &P, env: &Rc<Env>) -> R<X> {
        let _f = fr()?;
        let N::Unary(_, op, a) = &**n else { return bail() };
        match *op {
            "typeof" => {
                let v = if let N::Name(_, name, _) = &**a { self.lookup(name, env)? } else { self.ev(a, env)? };
                return Ok(X::Str(js(typeof_x(&v))));
            }
            "delete" => {
                if let N::Member(_, o, _, _) = &**a {
                    let obj = self.ev(o, env)?;
                    let key = self.member_key(a, env)?;
                    if let X::Dict(d) = &obj {
                        d.borrow_mut().remove(&key.text());
                        self.mutate(ptr(d));
                        return Ok(X::Bool(true));
                    }
                }
                return bail();
            }
            "++" | "--" => {
                let v = self.ev(a, env)?;
                let old = self.to_number(&v)?;
                let new = step_num(&old, *op == "++");
                self.set_target(a, new.clone(), env)?;
                return Ok(new);
            }
            "await" => return bail(),
            _ => {}
        }
        let v = self.ev(a, env)?;
        match *op {
            "!" => return Ok(X::Bool(!truthy_x(&v))),
            "void" => return Ok(X::Undef),
            _ => {}
        }
        let x = self.to_number(&v)?;
        match *op {
            "-" => Ok(match x {
                X::Int(i) => xnum_i(-(i as i128)),
                _ => xnum_f(-xf(&x)),
            }),
            "+" => Ok(x),
            "~" => Ok(X::Int(!int32(self.py, &xc(&x))?)),
            _ => bail(),
        }
    }

    fn binop(&mut self, op: &str, a: X, b: X) -> R<X> {
        let _f = fr()?;
        let py = self.py;
        match op {
            "+" => {
                let a = if matches!(a, X::Arr(_) | X::Dict(_)) { X::Str(self.to_string(&a)?) } else { a };
                let b = if matches!(b, X::Arr(_) | X::Dict(_)) { X::Str(self.to_string(&b)?) } else { b };
                if matches!(a, X::Str(_)) || matches!(b, X::Str(_)) {
                    let x = self.to_string(&a)?;
                    let y = self.to_string(&b)?;
                    let out = x.add(&y);
                    self.check_len(&out)?;
                    return Ok(X::Str(out));
                }
                let x = self.to_number(&a)?;
                let y = self.to_number(&b)?;
                return Ok(arith(&x, &y, '+'));
            }
            "===" => return Ok(X::Bool(self.strict_eq(&a, &b)?)),
            "!==" => return Ok(X::Bool(!self.strict_eq(&a, &b)?)),
            "==" => return Ok(X::Bool(self.loose_eq(&a, &b)?)),
            "!=" => return Ok(X::Bool(!self.loose_eq(&a, &b)?)),
            "<" | ">" | "<=" | ">=" => {
                use std::cmp::Ordering::*;
                let o = if let (X::Str(x), X::Str(y)) = (&a, &b) {
                    Some(x.cmp(y))
                } else {
                    let x = self.to_number(&a)?;
                    let y = self.to_number(&b)?;
                    if is_nan(&x) || is_nan(&y) {
                        return Ok(X::Bool(false));
                    }
                    num_cmp(&x, &y)
                };
                let Some(o) = o else { return Ok(X::Bool(false)) };
                return Ok(X::Bool(match op {
                    "<" => o == Less,
                    ">" => o == Greater,
                    "<=" => o != Greater,
                    _ => o != Less,
                }));
            }
            "in" => {
                return match &b {
                    X::LDict(l) => {
                        let k = self.prop_key(&a)?.text();
                        let has = l.writes.borrow().has(&k)
                            || matches!(&l.val.c, C::Dict(d) if d.borrow().has(&k));
                        Ok(X::Bool(has))
                    }
                    X::Dict(d) => {
                        let k = self.prop_key(&a)?.text();
                        Ok(X::Bool(d.borrow().has(&k)))
                    }
                    X::Arr(l) => {
                        let k = self.to_number(&a)?;
                        let n = l.items.borrow().len() as i64;
                        Ok(X::Bool(matches!(&a, X::Str(s) if s.eq_str("length")) || matches!(k, X::Int(i) if 0 <= i && i < n)))
                    }
                    _ => bail(),
                };
            }
            "instanceof" => return bail(),
            _ => {}
        }
        let x = self.to_number(&a)?;
        let y = self.to_number(&b)?;
        let r: R<X> = (|| -> R<X> {
            match op {
                "-" => Ok(arith(&x, &y, '-')),
                "*" => Ok(arith(&x, &y, '*')),
                "/" => {
                    let (fx, fy) = (xf(&x), xf(&y));
                    if fy == 0.0 {
                        if fx == 0.0 || fx.is_nan() {
                            return Ok(X::Float(f64::NAN));
                        }
                        let pos = (fx > 0.0) == (1f64.copysign(fy) > 0.0);
                        return Ok(X::Float(if pos { f64::INFINITY } else { f64::NEG_INFINITY }));
                    }
                    if let (X::Int(i), X::Int(j)) = (&x, &y) {
                        if i.abs() > SAFE || j.abs() > SAFE {
                            let c = py_op(py, "/", &C::Int(*i), &C::Int(*j))?;
                            return Ok(match c {
                                C::Float(f) => xnum_f(f),
                                _ => return bail(),
                            });
                        }
                    }
                    Ok(xnum_f(fx / fy))
                }
                "%" => {
                    let (fx, fy) = (xf(&x), xf(&y));
                    if fy == 0.0 || fx.is_nan() || fy.is_nan() || fx.is_infinite() {
                        return Ok(X::Float(f64::NAN));
                    }
                    let r = fx % fy;
                    Ok(match (&x, &y) {
                        (X::Int(_), X::Int(_)) => X::Int(r as i64),
                        _ => xnum_f(r),
                    })
                }
                "**" => {
                    if xf(&y).abs() > 1024.0 || xf(&x).abs() > 1e15 {
                        return bail();
                    }
                    let (x, y) = (x.clone(), y.clone());
                    self.py_pow(&x, &y)
                }
                _ => {
                    let xi = int32(py, &xc(&x))?;
                    let yi = int32(py, &xc(&y))?;
                    let i32_ = |v: i64| int32(py, &C::Int(v));
                    Ok(X::Int(match op {
                        "&" => i32_(xi & yi)?,
                        "|" => i32_(xi | yi)?,
                        "^" => i32_(xi ^ yi)?,
                        "<<" => i32_(xi << (yi & 31))?,
                        ">>" => xi >> (yi & 31),
                        ">>>" => (xi & 0xFFFF_FFFF) >> (yi & 31),
                        _ => return bail(),
                    }))
                }
            }
        })();
        match r {
            Err(E::Ex(K::Overflow | K::Value | K::ZeroDiv | K::Type)) => bail(),
            r => r,
        }
    }

    fn e_assign(&mut self, n: &P, env: &Rc<Env>) -> R<X> {
        let _f = fr()?;
        let N::Assign(_, op, target, value) = &**n else { return bail() };
        let v = if *op == "=" {
            self.ev(value, env)?
        } else {
            let cur = self.ev(target, env)?;
            if matches!(*op, "||=" | "&&=" | "??=") {
                let keep = match *op {
                    "||=" => truthy_x(&cur),
                    "&&=" => !truthy_x(&cur),
                    _ => !matches!(cur, X::Null | X::Undef),
                };
                if keep {
                    return Ok(cur);
                }
                self.ev(value, env)?
            } else {
                let rhs = self.ev(value, env)?;
                let o: &str = op;
                self.binop(&o[..o.len() - 1], cur, rhs)?
            }
        };
        self.set_target(target, v.clone(), env)?;
        Ok(v)
    }

    fn e_call(&mut self, n: &P, env: &Rc<Env>) -> R<X> {
        let _f = fr()?;
        let N::Call(_, callee, args) = &**n else { return bail() };
        if let N::Member(_, o, _, _) = &**callee {
            let recv = self.ev(o, env)?;
            let key = self.member_key(callee, env)?;
            let f = self.get(&recv, &key)?;
            let a = self.args(args, env)?;
            if let X::Builtin(name) = &f {
                if let Some((kind, rest)) = name.split_once('.') {
                    if METHOD_KINDS.contains(&kind) {
                        let rest = rest.to_string();
                        return self.method(&recv, &rest, a);
                    }
                }
            }
            return self.call(&f, a, recv);
        }
        let f = self.ev(callee, env)?;
        let a = self.args(args, env)?;
        self.call(&f, a, X::Undef)
    }

    // ------------------------------------------------------------------------- methods
    fn method(&mut self, recv: &X, name: &str, args: Vec<X>) -> R<X> {
        let _f = fr()?;
        let py = self.py;
        let a0 = args.first().cloned().unwrap_or(X::Undef);
        let a1 = args.get(1).cloned().unwrap_or(X::Undef);
        match recv {
            X::Fn(_) => match name {
                "call" => {
                    let rest = args.get(1..).map(|s| s.to_vec()).unwrap_or_default();
                    self.call(recv, rest, a0)
                }
                "apply" => {
                    let rest = match &a1 {
                        X::Arr(a) => a.items.borrow().clone(),
                        _ => vec![],
                    };
                    self.call(recv, rest, a0)
                }
                _ => bail(),
            },
            X::Str(s) => {
                let s = s.clone();
                self.str_method(&s, name, &args)
            }
            X::Arr(a) => {
                let a = a.clone();
                self.arr_method(&a, name, &args)
            }
            X::Dict(d) if name == "hasOwnProperty" => {
                let k = self.prop_key(&a0)?;
                Ok(X::Bool(match k {
                    PK::S(k) => d.borrow().has(&k),
                    PK::I(_) => false,
                }))
            }
            X::LDict(l) if name == "hasOwnProperty" => {
                let k = self.prop_key(&a0)?.text();
                let has = l.writes.borrow().has(&k) || matches!(&l.val.c, C::Dict(d) if d.borrow().has(&k));
                Ok(X::Bool(has))
            }
            X::Int(_) | X::Float(_) | X::Bool(_) => match name {
                "toString" => {
                    let radix = if matches!(a0, X::Undef) { X::Int(10) } else { self.to_number(&a0)? };
                    if num_eq(&radix, &X::Int(10)) {
                        return Ok(X::Str(self.to_string(recv)?));
                    }
                    let n = match recv {
                        X::Int(i) => Some(*i),
                        X::Bool(b) => Some(*b as i64),
                        _ => None,
                    };
                    match (n, &radix) {
                        (Some(n), X::Int(r)) if (2..=36).contains(r) => {
                            Ok(X::Str(crate::jsbuiltin::radix_str(py, &C::Int(n), *r)?))
                        }
                        _ => bail(),
                    }
                }
                "toFixed" if is_num(recv) => {
                    let d = if matches!(a0, X::Undef) { X::Int(0) } else { self.to_number(&a0)? };
                    let f = xf(recv);
                    let X::Int(d) = d else { return bail() };
                    if !(0..=20).contains(&d) || f.is_nan() || f.abs() >= 1e21 {
                        return bail();
                    }
                    let o = c_to_py(py, &xc(recv))?;
                    let s = o.call_method1("__format__", (format!(".{d}f"),)).r(py)?;
                    let s = s.downcast::<pyo3::types::PyString>().map_err(|_| E::Ex(K::Type))?;
                    Ok(X::Str(JStr::from_py(s).r(py)?))
                }
                "valueOf" => Ok(recv.clone()),
                _ => bail(),
            },
            X::Bytes(b) => {
                let vals: Vec<V> = args
                    .iter()
                    .map(|a| match a {
                        X::Str(_) | X::Int(_) | X::Float(_) | X::Bool(_) => val(xc(a)),
                        _ => undef(),
                    })
                    .collect();
                let rv = metav(C::Bytes(b.clone()), 0, Meta { buf: true, ..Default::default() });
                let r = self.an.bytes_method(&rv, &js(name), &vals)?;
                if !r.known() {
                    return bail();
                }
                Ok(match &r.c {
                    C::Str(s) => X::Str(s.clone()),
                    C::Bytes(b) => X::Bytes(b.clone()),
                    C::Int(i) => X::Int(*i),
                    C::Float(f) => X::Float(*f),
                    C::Bool(b) => X::Bool(*b),
                    _ => return bail(),
                })
            }
            _ => bail(),
        }
    }

    /// idx(x, default) of str_method / arr_method
    fn idx(&mut self, x: &X, default: i64, n: i64) -> R<i64> {
        if matches!(x, X::Undef) {
            return Ok(default);
        }
        let v = self.to_number(x)?;
        Ok(match v {
            X::Int(i) => i,
            X::Float(f) if f.is_nan() => 0,
            X::Float(f) if f.is_infinite() => {
                if f > 0.0 {
                    n
                } else {
                    -n - 1
                }
            }
            X::Float(f) => f.trunc() as i64,
            _ => 0,
        })
    }

    fn str_method(&mut self, s: &JStr, name: &str, args: &[X]) -> R<X> {
        let _f = fr()?;
        let py = self.py;
        let u = X::Undef;
        let a0 = args.first().unwrap_or(&u).clone();
        let a1 = args.get(1).unwrap_or(&u).clone();
        let n = s.len() as i64;
        let ch = |i: i64| X::Str(JStr::ch(s.at(i as usize)));
        let norm = |x: i64| if x < 0 { (x.saturating_add(n)).max(0) } else { x.min(n) };
        match name {
            "charAt" => {
                let i = self.idx(&a0, 0, n)?;
                Ok(if 0 <= i && i < n { ch(i) } else { X::Str(JStr::empty()) })
            }
            "charCodeAt" => {
                let i = self.idx(&a0, 0, n)?;
                Ok(if 0 <= i && i < n { X::Int(s.at(i as usize) as i64) } else { X::Float(f64::NAN) })
            }
            "codePointAt" => {
                let i = self.idx(&a0, 0, n)?;
                Ok(if 0 <= i && i < n { X::Int(s.at(i as usize) as i64) } else { X::Undef })
            }
            "at" => {
                let mut i = self.idx(&a0, 0, n)?;
                if i < 0 {
                    i = i.saturating_add(n);
                }
                Ok(if 0 <= i && i < n { ch(i) } else { X::Undef })
            }
            "indexOf" | "lastIndexOf" | "includes" | "startsWith" | "endsWith" => {
                let sub = self.to_string(&a0)?;
                let m = sub.len() as i64;
                match name {
                    "indexOf" => {
                        let st = self.idx(&a1, 0, n)?.min(n).max(0);
                        Ok(X::Int(s.find_in(&sub, st as usize, s.len())))
                    }
                    "lastIndexOf" => {
                        let end = if matches!(a1, X::Undef) { n } else { self.idx(&a1, n, n)? };
                        let e = end.max(0).saturating_add(m);
                        let (a, b) = py_range(s.len(), 0, e);
                        Ok(X::Int(if a > b { -1 } else { s.rfind_in(&sub, a, b) }))
                    }
                    "includes" => {
                        let st = self.idx(&a1, 0, n)?.max(0);
                        let (a, b) = py_range(s.len(), st, n);
                        Ok(X::Bool(if a >= b { m == 0 } else { s.slice(a, b).contains(&sub) }))
                    }
                    "startsWith" => {
                        let st = self.idx(&a1, 0, n)?.max(0);
                        Ok(X::Bool(st <= n && {
                            let st = st as usize;
                            st + sub.len() <= s.len() && (0..sub.len()).all(|k| s.at(st + k) == sub.at(k))
                        }))
                    }
                    _ => {
                        let e = if matches!(a1, X::Undef) { n } else { self.idx(&a1, n, n)? };
                        Ok(X::Bool(s.pyslice(0, e).ends_with(&sub)))
                    }
                }
            }
            "slice" => {
                let st = norm(self.idx(&a0, 0, n)?);
                let en = norm(self.idx(&a1, n, n)?);
                Ok(X::Str(if st < en { s.slice(st as usize, en as usize) } else { JStr::empty() }))
            }
            "substring" => {
                let st = self.idx(&a0, 0, n)?.min(n).max(0);
                let en = self.idx(&a1, n, n)?.min(n).max(0);
                let (a, b) = (st.min(en), st.max(en));
                Ok(X::Str(s.slice(a as usize, b as usize)))
            }
            "substr" => {
                let st = norm(self.idx(&a0, 0, n)?);
                let ln = self.idx(&a1, n - st, n)?;
                Ok(X::Str(s.pyslice(st, st.saturating_add(ln.max(0)))))
            }
            "split" => {
                if matches!(a0, X::Undef) {
                    return Ok(X::Arr(jarr(vec![X::Str(s.clone())])));
                }
                let lim = if matches!(a1, X::Undef) { None } else { Some(self.idx(&a1, MAX_LEN, n)?) };
                if matches!(a0, X::Regex(_)) {
                    let r = self.via_str(s, name, args)?;
                    return Ok(X::Arr(jarr(r)));
                }
                let sep = self.to_string(&a0)?;
                let parts: Vec<X> = if sep.is_empty() {
                    chars(s)
                } else {
                    s.split(&sep).into_iter().map(X::Str).collect()
                };
                if parts.len() as i64 > MAX_LEN {
                    return bail();
                }
                self.tick(parts.len() as i64 / 8)?;
                Ok(X::Arr(jarr(match lim {
                    None => parts,
                    Some(l) => {
                        let k = (l.max(0) as usize).min(parts.len());
                        parts[..k].to_vec()
                    }
                })))
            }
            "toUpperCase" | "toLocaleUpperCase" => Ok(X::Str(crate::jsbuiltin::upper(py, s)?)),
            "toLowerCase" | "toLocaleLowerCase" => Ok(X::Str(crate::jsbuiltin::lower(py, s)?)),
            "trim" => Ok(X::Str(s.strip(true, true))),
            "trimStart" | "trimLeft" => Ok(X::Str(s.strip(true, false))),
            "trimEnd" | "trimRight" => Ok(X::Str(s.strip(false, true))),
            "toString" | "valueOf" => Ok(X::Str(s.clone())),
            "concat" => {
                let mut sb = SB::new();
                sb.push_str(s);
                for a in args {
                    let t = self.to_string(a)?;
                    sb.push_str(&t);
                }
                let out = sb.done();
                self.check_len(&out)?;
                Ok(X::Str(out))
            }
            "repeat" => {
                let k = self.idx(&a0, 0, n)?;
                if k < 0 || (n as i128) * (k as i128) > self.max_string as i128 {
                    return bail();
                }
                Ok(X::Str(s.repeat(k as usize)))
            }
            "padStart" | "padEnd" => {
                let w = self.idx(&a0, 0, n)?;
                let fill = if matches!(a1, X::Undef) { js(" ") } else { self.to_string(&a1)? };
                if w > self.max_string {
                    return bail();
                }
                if w <= n || fill.is_empty() {
                    return Ok(X::Str(s.clone()));
                }
                let reps = (w / fill.len() as i64 + 1) as usize;
                let pad = fill.repeat(reps).slice(0, (w - n) as usize);
                Ok(X::Str(if name == "padStart" { pad.add(s) } else { s.add(&pad) }))
            }
            "replace" | "replaceAll" => {
                if matches!(a1, X::Fn(_) | X::Builtin(_)) {
                    return bail();
                }
                let rep = self.to_string(&a1)?;
                if matches!(a0, X::Regex(_)) {
                    return match self.via_str_raw(s, name, args)? {
                        Ok(x) => Ok(x),
                        Err(l) => Ok(X::Arr(jarr(l))),
                    };
                }
                if rep.contains_cp('$' as u32) {
                    return bail();
                }
                let pat = self.to_string(&a0)?;
                let out = if name == "replace" {
                    s.replace(&pat, &rep, 1)
                } else {
                    if pat.is_empty()
                        || (s.count(&pat) as i128) * (rep.len() as i128 + 1) + n as i128 > self.max_string as i128
                    {
                        return bail();
                    }
                    s.replace(&pat, &rep, -1)
                };
                self.check_len(&out)?;
                Ok(X::Str(out))
            }
            _ => bail(),
        }
    }

    /// JArr(via_str(...)) for split (a str result is taken char by char, as list() would)
    fn via_str(&mut self, s: &JStr, name: &str, args: &[X]) -> R<Vec<X>> {
        match self.via_str_raw(s, name, args)? {
            Err(l) => Ok(l),
            Ok(X::Str(t)) => Ok(chars(&t)),
            Ok(_) => bail(),
        }
    }

    /// the abstract str_method on plain values: Ok(str) or Err(list of str)
    fn via_str_raw(&mut self, s: &JStr, name: &str, args: &[X]) -> R<Result<X, Vec<X>>> {
        let _f = fr()?;
        let mut vals = Vec::with_capacity(args.len());
        for a in args {
            vals.push(match a {
                X::Regex(r) => metav(C::NoVal, 0, Meta { regex: Some((r.0.clone(), r.1.clone())), ..Default::default() }),
                X::Str(_) | X::Int(_) | X::Float(_) | X::Bool(_) => val(xc(a)),
                _ => return bail(),
            });
        }
        let r = self.an.str_method(&sv(s.clone()), &js(name), &vals)?;
        let Some(r) = r else { return bail() };
        if !r.known() {
            return bail();
        }
        match &r.c {
            C::List(l) => {
                let l = l.borrow().clone();
                let mut out = Vec::with_capacity(l.len());
                for x in &l {
                    match &x.c {
                        C::Str(t) => out.push(X::Str(t.clone())),
                        _ => return bail(),
                    }
                }
                Ok(Err(out))
            }
            C::Str(t) => Ok(Ok(X::Str(t.clone()))),
            _ => bail(),
        }
    }

    fn arr_method(&mut self, a: &Rc<JArr>, name: &str, args: &[X]) -> R<X> {
        let _f = fr()?;
        let u = X::Undef;
        let a0 = args.first().unwrap_or(&u).clone();
        let a1 = args.get(1).unwrap_or(&u).clone();
        let n = a.items.borrow().len() as i64;
        let norm = |x: i64| if x < 0 { (x.saturating_add(n)).max(0) } else { x.min(n) };
        let id = ptr(a);
        match name {
            "push" => {
                if n + args.len() as i64 > MAX_LEN {
                    return bail();
                }
                a.items.borrow_mut().extend(args.iter().cloned());
                self.mutate(id);
                Ok(X::Int(a.items.borrow().len() as i64))
            }
            "pop" => {
                self.mutate(id);
                Ok(a.items.borrow_mut().pop().unwrap_or(X::Undef))
            }
            "shift" => {
                self.mutate(id);
                self.tick(n / 64)?;
                let mut items = a.items.borrow_mut();
                Ok(if items.is_empty() { X::Undef } else { items.remove(0) })
            }
            "unshift" => {
                if n + args.len() as i64 > MAX_LEN {
                    return bail();
                }
                a.items.borrow_mut().splice(0..0, args.iter().cloned());
                self.mutate(id);
                self.tick(n / 64)?;
                Ok(X::Int(a.items.borrow().len() as i64))
            }
            "reverse" => {
                a.items.borrow_mut().reverse();
                self.mutate(id);
                Ok(X::Arr(a.clone()))
            }
            "slice" => {
                let st = norm(self.idx(&a0, 0, n)?);
                let en = norm(self.idx(&a1, n, n)?);
                self.tick((en - st).max(0) / 64)?;
                let part = if st < en { a.items.borrow()[st as usize..en as usize].to_vec() } else { vec![] };
                Ok(X::Arr(jarr(part)))
            }
            "splice" => {
                let st = norm(self.idx(&a0, 0, n)?);
                let cnt = if matches!(a1, X::Undef) { n - st } else { self.idx(&a1, 0, n)?.min(n - st).max(0) };
                let (s0, s1) = (st as usize, (st + cnt) as usize);
                let ins: Vec<X> = args.get(2..).map(|s| s.to_vec()).unwrap_or_default();
                let removed: Vec<X> = a.items.borrow_mut().splice(s0..s1, ins).collect();
                self.mutate(id);
                Ok(X::Arr(jarr(removed)))
            }
            "concat" => {
                let mut out = a.items.borrow().clone();
                for x in args {
                    match x {
                        X::Arr(b) => out.extend(b.items.borrow().iter().cloned()),
                        _ => out.push(x.clone()),
                    }
                }
                if out.len() as i64 > MAX_LEN {
                    return bail();
                }
                Ok(X::Arr(jarr(out)))
            }
            "join" | "toString" => {
                let sep = if matches!(a0, X::Undef) || name == "toString" { js(",") } else { self.to_string(&a0)? };
                self.tick(n / 8)?;
                let items = a.items.borrow().clone();
                let mut sb = SB::new();
                for (i, x) in items.iter().enumerate() {
                    if i > 0 {
                        sb.push_str(&sep);
                    }
                    if !matches!(x, X::Null | X::Undef) {
                        let t = self.to_string(x)?;
                        sb.push_str(&t);
                    }
                }
                let out = sb.done();
                self.check_len(&out)?;
                Ok(X::Str(out))
            }
            "indexOf" | "includes" | "lastIndexOf" => {
                let items = a.items.borrow().clone();
                if name == "lastIndexOf" {
                    for i in (0..items.len()).rev() {
                        if self.strict_eq(&items[i], &a0)? {
                            return Ok(X::Int(i as i64));
                        }
                    }
                    return Ok(X::Int(-1));
                }
                let st = self.idx(&a1, 0, n)?.max(0);
                let nan0 = is_nan(&a0);
                for i in (st.min(n) as usize)..items.len() {
                    if self.strict_eq(&items[i], &a0)? || (name == "includes" && nan0 && is_nan(&items[i])) {
                        return Ok(if name == "includes" { X::Bool(true) } else { X::Int(i as i64) });
                    }
                }
                self.tick(n / 8)?;
                Ok(if name == "includes" { X::Bool(false) } else { X::Int(-1) })
            }
            "map" | "forEach" | "filter" | "some" | "every" | "find" | "findIndex" | "reduce" => {
                if !matches!(a0, X::Fn(_) | X::Builtin(_)) {
                    return throw("TypeError: not a function");
                }
                let me = X::Arr(a.clone());
                let items = a.items.borrow().clone();
                if name == "reduce" {
                    let mut it = items.into_iter().enumerate().peekable();
                    let mut acc = if matches!(a1, X::Undef) && args.len() < 2 {
                        match it.next() {
                            None => return throw("TypeError: reduce of empty array"),
                            Some((_, x)) => x,
                        }
                    } else {
                        a1.clone()
                    };
                    for (i, x) in it {
                        acc = self.call(&a0, vec![acc, x, X::Int(i as i64), me.clone()], X::Undef)?;
                    }
                    return Ok(acc);
                }
                let mut out = vec![];
                for (i, x) in items.into_iter().enumerate() {
                    let r = self.call(&a0, vec![x.clone(), X::Int(i as i64), me.clone()], X::Undef)?;
                    match name {
                        "map" => out.push(r),
                        "filter" if truthy_x(&r) => out.push(x),
                        "some" if truthy_x(&r) => return Ok(X::Bool(true)),
                        "every" if !truthy_x(&r) => return Ok(X::Bool(false)),
                        "find" if truthy_x(&r) => return Ok(x),
                        "findIndex" if truthy_x(&r) => return Ok(X::Int(i as i64)),
                        _ => {}
                    }
                }
                Ok(match name {
                    "map" | "filter" => X::Arr(jarr(out)),
                    "forEach" | "find" => X::Undef,
                    "some" => X::Bool(false),
                    "every" => X::Bool(true),
                    _ => X::Int(-1),
                })
            }
            "fill" => {
                let a2 = args.get(2).cloned().unwrap_or(X::Undef);
                let st = norm(self.idx(&a1, 0, n)?);
                let en = norm(self.idx(&a2, n, n)?);
                {
                    let mut items = a.items.borrow_mut();
                    for i in st..en {
                        items[i as usize] = a0.clone();
                    }
                }
                self.mutate(id);
                Ok(X::Arr(a.clone()))
            }
            _ => bail(),
        }
    }
}

fn alias_of(r: &JStr) -> JStr {
    match r.as_ascii() {
        Some("process.mainModule.require") | Some("module.require") | Some("process.mainModule.constructor._load")
        | Some("module.constructor._load") => js("require"),
        Some("Function.prototype.constructor") => js("Function"),
        _ => r.clone(),
    }
}

fn truthy_x(x: &X) -> bool {
    match x {
        X::Null | X::Undef | X::Bool(false) => false,
        X::Int(i) => *i != 0,
        X::Float(f) => !(*f == 0.0 || f.is_nan()),
        X::Str(s) => !s.is_empty(),
        _ => true,
    }
}

fn typeof_x(v: &X) -> &'static str {
    match v {
        X::Undef => "undefined",
        X::Null => "object",
        X::Bool(_) => "boolean",
        X::Int(_) | X::Float(_) => "number",
        X::Str(_) => "string",
        X::Fn(_) => "function",
        X::Builtin(n) => {
            if &**n == "Math" {
                "object"
            } else {
                "function"
            }
        }
        _ => "object",
    }
}

/// _num(old + 1) / _num(old - 1)
fn step_num(old: &X, up: bool) -> X {
    let d: i128 = if up { 1 } else { -1 };
    match old {
        X::Int(i) => xnum_i(*i as i128 + d),
        _ => xnum_f(xf(old) + d as f64),
    }
}

/// _num(x op y) for + - * on numbers
fn arith(x: &X, y: &X, op: char) -> X {
    if let (X::Int(a), X::Int(b)) = (x, y) {
        let (a, b) = (*a as i128, *b as i128);
        return xnum_i(match op {
            '+' => a + b,
            '-' => a - b,
            _ => a * b,
        });
    }
    let (a, b) = (xf(x), xf(y));
    xnum_f(match op {
        '+' => a + b,
        '-' => a - b,
        _ => a * b,
    })
}

/// _num of a number as js_exact returns it from max / min
fn renum(x: &X) -> X {
    match x {
        X::Int(i) => xnum_i(*i as i128),
        X::Float(f) => xnum_f(*f),
        _ => x.clone(),
    }
}

/// js_exact's to_number of plain ASCII text; None when Python must decide (long digit runs)
fn ascii_num(t: &str) -> Option<X> {
    let b = t.as_bytes();
    // [+-]?(\d+\.?\d*(e[+-]?\d+)?|\.\d+(e[+-]?\d+)?)
    let dec = {
        let mut i = 0;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let digits = |i: &mut usize| {
            let s = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            *i - s
        };
        let ok_mant = if i < b.len() && b[i] == b'.' {
            i += 1;
            digits(&mut i) > 0
        } else {
            let k = digits(&mut i);
            if k > 0 && i < b.len() && b[i] == b'.' {
                i += 1;
                digits(&mut i);
            }
            k > 0
        };
        let mut ok = ok_mant;
        if ok && i < b.len() && (b[i] | 0x20) == b'e' {
            i += 1;
            if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                i += 1;
            }
            ok = digits(&mut i) > 0;
        }
        ok && i == b.len()
    };
    if dec {
        if t.contains(['.', 'e', 'E']) {
            let f: f64 = t.parse().ok()?;
            return Some(xnum_f(f));
        }
        let digs = t.trim_start_matches(['+', '-']);
        if digs.len() <= 18 {
            let i: i64 = t.parse().ok()?;
            return Some(xnum_i(i as i128));
        }
        let f: f64 = t.parse().ok()?;
        return Some(if f.is_infinite() { X::Float(f64::NAN) } else { X::Float(f) });
    }
    if b.len() > 2 && b[0] == b'0' {
        let (radix, max) = match b[1] {
            b'x' | b'X' => (16, 13),
            b'o' | b'O' => (8, 17),
            b'b' | b'B' => (2, 53),
            _ => (0, 0),
        };
        if radix != 0 {
            let d = &t[2..];
            if d.chars().all(|c| c.is_digit(radix)) {
                if d.len() > max {
                    return None;
                }
                return Some(xnum_i(i64::from_str_radix(d, radix).ok()? as i128));
            }
            return Some(X::Float(f64::NAN));
        }
    }
    match t {
        "Infinity" | "+Infinity" => Some(X::Float(f64::INFINITY)),
        "-Infinity" => Some(X::Float(f64::NEG_INFINITY)),
        _ => Some(X::Float(f64::NAN)),
    }
}

fn pat_names(pat: &P, out: &mut Vec<JStr>) -> R<()> {
    let _f = fr()?;
    match &**pat {
        N::PName(n) => out.push(n.clone()),
        N::PDef(p, _) | N::PRest(p) => pat_names(p, out)?,
        N::PArr(items) => {
            for sub in items.iter().flatten() {
                pat_names(sub, out)?;
            }
        }
        N::PObj(props, rest) => {
            for (_, sub) in props {
                pat_names(sub, out)?;
            }
            if let Some(r) = rest {
                pat_names(r, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}
