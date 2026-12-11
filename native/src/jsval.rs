//! behavior/js.py's value model as Rust data: Val (known content, taint tags, a dotted reference, metadata), Scope,
//! Func, the ordered objects and the number / text rules of js.py's helpers (_to_num, _to_str, _num_str, _truthy,
//! _int32, _js_eq), with Python's own results. A number Rust does not model exactly (an int past i64, a complex from
//! `**`) stays a Python object and every operation on it goes through Python.
use crate::jsast::{Body, P};
use crate::jstr::{JStr, SB};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyFloat, PyInt, PyString};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::Rc;

// ------------------------------------------------------------------------------------------------ hashing
#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for c in b.chunks(8) {
            let mut x = [0u8; 8];
            x[..c.len()].copy_from_slice(c);
            self.write_u64(u64::from_le_bytes(x));
        }
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = (self.0.rotate_left(5) ^ x).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u32(&mut self, x: u32) {
        self.write_u64(x as u64)
    }
    fn write_usize(&mut self, x: usize) {
        self.write_u64(x as u64)
    }
}

pub type FxB = BuildHasherDefault<Fx>;
pub type FxMap<K, X> = HashMap<K, X, FxB>;

// ------------------------------------------------------------------------------------------------ errors
/// the Python exception js.py would have raised (the kinds its `except` clauses tell apart)
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum K {
    Type,
    Value,
    Overflow,
    ZeroDiv,
    Index,
    Key,
    Attr,
    Recursion,
    Re,
    Other,
}

pub enum E {
    Limit(PyErr),      // LimitExceeded: never caught on the way
    Bail,              // NativeBail: the file goes back to js.py
    Fatal(PyErr),      // not an Exception (KeyboardInterrupt, ...): never caught
    Ex(K),             // an Exception js.py catches where its except clause names the kind
    // js_exact control flow
    XBail,
    XThrow(crate::jsexact::X),
    XBreak,
    XContinue,
    XReturn(crate::jsexact::X),
}

pub type R<T> = Result<T, E>;

pub fn ex<T>(k: K) -> R<T> {
    Err(E::Ex(k))
}

thread_local! {
    pub static EXC: RefCell<Option<Excs>> = const { RefCell::new(None) };
}

/// the Python exception classes errors are sorted by
pub struct Excs {
    pub limit: Py<PyAny>,
    pub bail: Py<PyAny>,
    pub re_error: Py<PyAny>,
}

/// a Python exception, as js.py's except clauses see it
pub fn from_py(py: Python<'_>, e: PyErr) -> E {
    use pyo3::exceptions::*;
    let v = e.value(py);
    let (lim, bail, rerr) = EXC.with(|x| {
        let x = x.borrow();
        let x = x.as_ref().expect("exception classes");
        (x.limit.clone_ref(py), x.bail.clone_ref(py), x.re_error.clone_ref(py))
    });
    if v.is_instance(lim.bind(py)).unwrap_or(false) {
        return E::Limit(e);
    }
    if v.is_instance(bail.bind(py)).unwrap_or(false) {
        return E::Bail;
    }
    if !e.is_instance_of::<PyException>(py) {
        return E::Fatal(e);
    }
    let k = if e.is_instance_of::<PyZeroDivisionError>(py) {
        K::ZeroDiv
    } else if e.is_instance_of::<PyOverflowError>(py) {
        K::Overflow
    } else if e.is_instance_of::<PyValueError>(py) {
        K::Value
    } else if e.is_instance_of::<PyTypeError>(py) {
        K::Type
    } else if e.is_instance_of::<PyIndexError>(py) {
        K::Index
    } else if e.is_instance_of::<PyKeyError>(py) {
        K::Key
    } else if e.is_instance_of::<PyAttributeError>(py) {
        K::Attr
    } else if e.is_instance_of::<PyRecursionError>(py) {
        K::Recursion
    } else if v.is_instance(rerr.bind(py)).unwrap_or(false) {
        K::Re
    } else {
        K::Other
    };
    E::Ex(k)
}

pub trait PyR<T> {
    fn r(self, py: Python<'_>) -> R<T>;
}

impl<T> PyR<T> for PyResult<T> {
    fn r(self, py: Python<'_>) -> R<T> {
        self.map_err(|e| from_py(py, e))
    }
}

impl<T> PyR<T> for Result<T, std::convert::Infallible> {
    fn r(self, _py: Python<'_>) -> R<T> {
        match self {
            Ok(v) => Ok(v),
            Err(e) => match e {},
        }
    }
}

// ------------------------------------------------------------------------------------------------ tags
pub type T = u16;
pub const NET: T = 1;
pub const SECRET: T = 2;
pub const SECRET_ENV: T = 4;
pub const SYSINFO: T = 8;
pub const DECODED: T = 16;
pub const LOCAL: T = 32;
pub const CRED_PATH: T = 64;
pub const AUTOSTART_PATH: T = 128;
pub const SOCK: T = 256;
pub const OPAQUE: T = 512;
pub const ENV: T = 1024;
pub const OVER: T = 2048;

// ------------------------------------------------------------------------------------------------ ordered objects
/// a Python dict with text keys: insertion order, an update keeps a key's place, a delete closes the gap
#[derive(Clone)]
pub struct OMap<X> {
    pub keys: Vec<JStr>,
    pub vals: Vec<X>,
    idx: Option<FxMap<JStr, usize>>,
}

impl<X: Clone> Default for OMap<X> {
    fn default() -> Self {
        OMap { keys: vec![], vals: vec![], idx: None }
    }
}

impl<X: Clone> OMap<X> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn pos(&self, k: &JStr) -> Option<usize> {
        if let Some(ix) = &self.idx {
            return ix.get(k).copied();
        }
        self.keys.iter().position(|x| x == k)
    }
    pub fn pos_str(&self, k: &str) -> Option<usize> {
        if self.idx.is_some() {
            return self.pos(&JStr::from_str(k));
        }
        self.keys.iter().position(|x| x.eq_str(k))
    }
    pub fn get(&self, k: &JStr) -> Option<&X> {
        self.pos(k).map(|i| &self.vals[i])
    }
    pub fn get_str(&self, k: &str) -> Option<&X> {
        self.pos_str(k).map(|i| &self.vals[i])
    }
    pub fn has(&self, k: &JStr) -> bool {
        self.pos(k).is_some()
    }
    pub fn insert(&mut self, k: JStr, v: X) {
        if let Some(i) = self.pos(&k) {
            self.vals[i] = v;
            return;
        }
        if let Some(ix) = &mut self.idx {
            ix.insert(k.clone(), self.keys.len());
        }
        self.keys.push(k);
        self.vals.push(v);
        if self.idx.is_none() && self.keys.len() > 12 {
            let mut ix = FxMap::default();
            for (i, k) in self.keys.iter().enumerate() {
                ix.insert(k.clone(), i);
            }
            self.idx = Some(ix);
        }
    }
    pub fn remove(&mut self, k: &JStr) -> Option<X> {
        let i = self.pos(k)?;
        self.keys.remove(i);
        let v = self.vals.remove(i);
        if self.idx.is_some() {
            let mut ix = FxMap::default();
            for (i, k) in self.keys.iter().enumerate() {
                ix.insert(k.clone(), i);
            }
            self.idx = Some(ix);
        }
        Some(v)
    }
    pub fn update(&mut self, o: &OMap<X>) {
        for (k, v) in o.keys.iter().zip(o.vals.iter()) {
            self.insert(k.clone(), v.clone());
        }
    }
    pub fn clear(&mut self) {
        self.keys.clear();
        self.vals.clear();
        self.idx = None;
    }
}

// ------------------------------------------------------------------------------------------------ values
pub type V = Rc<Val>;
pub type L = Rc<RefCell<Vec<V>>>;
pub type D = Rc<RefCell<OMap<V>>>;

/// a Python object js.py's values can hold that Rust does not model: an int past i64 (int: true) or a complex
#[derive(Clone)]
pub struct PyNum(pub Rc<Py<PyAny>>, pub bool);

#[derive(Clone)]
pub enum C {
    NoVal,
    Undef,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Py(PyNum),
    Str(JStr),
    Bytes(Rc<[u8]>),
    List(L),
    Dict(D),
}

impl C {
    pub fn known(&self) -> bool {
        !matches!(self, C::NoVal)
    }
    /// isinstance(c, (int, float)) and not bool
    pub fn is_num(&self) -> bool {
        matches!(self, C::Int(_) | C::Float(_) | C::Py(PyNum(_, true)))
    }
    pub fn is_list(&self) -> bool {
        matches!(self, C::List(_))
    }
    pub fn is_dict(&self) -> bool {
        matches!(self, C::Dict(_))
    }
    pub fn is_ld(&self) -> bool {
        matches!(self, C::List(_) | C::Dict(_))
    }
    pub fn str(&self) -> Option<&JStr> {
        if let C::Str(s) = self { Some(s) } else { None }
    }
}

/// the metadata dict of a Val (js.py's meta), one field per key js.py uses
#[derive(Clone, Default)]
pub struct Meta {
    pub fn_: Option<Rc<Func>>,
    pub hidden: bool,
    pub regex: Option<(JStr, JStr)>,
    pub alts: Option<Rc<Vec<V>>>,
    pub partial: Option<JStr>,
    pub cls: Option<V>,
    pub methods: Option<Rc<OMap<V>>>,
    pub sup: Option<V>,
    pub bound: Option<(V, &'static str)>,
    pub recv: Option<V>,
    pub name: Option<Key>,
    pub obj: Option<&'static str>,
    pub promise: Option<V>,
    pub local: Option<JStr>,
    pub buf: bool,
    pub indirect: bool,
    pub child: Option<V>,
    pub io: Option<&'static str>,
    pub shell: bool,
    pub url: Option<Url>,
    pub pay: Option<Rc<Vec<V>>>,
    pub sent: bool,
    pub host: Option<Rc<RefCell<Option<V>>>>,
    pub path: Option<V>,
}

#[derive(Clone)]
pub enum Url {
    V(Option<V>),                          // a request's address (None: js.py's None)
    Box(Rc<RefCell<Option<V>>>),           // XMLHttpRequest: set by open()
}

/// a member key as js.py has it: text, an int, a float, an int past i64
#[derive(Clone)]
pub enum Key {
    S(JStr),
    I(i64),
    F(f64),
    Big(PyNum),
}

impl Key {
    pub fn s(&self) -> Option<&JStr> {
        if let Key::S(s) = self { Some(s) } else { None }
    }
    pub fn is(&self, t: &str) -> bool {
        matches!(self, Key::S(s) if s.eq_str(t))
    }
    pub fn in_list(&self, l: &[&str]) -> bool {
        matches!(self, Key::S(s) if s.in_list(l))
    }
}

pub struct Val {
    pub c: C,
    pub tags: T,
    pub r: Option<JStr>,
    pub m: Option<Rc<Meta>>,
}

impl Val {
    pub fn known(&self) -> bool {
        self.c.known()
    }
    pub fn meta(&self) -> Option<&Meta> {
        self.m.as_deref()
    }
    pub fn fn_(&self) -> Option<&Rc<Func>> {
        self.m.as_ref().and_then(|m| m.fn_.as_ref())
    }
    pub fn hidden(&self) -> bool {
        self.m.as_ref().map(|m| m.hidden).unwrap_or(false)
    }
    pub fn obj(&self) -> Option<&'static str> {
        self.m.as_ref().and_then(|m| m.obj)
    }
    pub fn partial(&self) -> Option<&JStr> {
        self.m.as_ref().and_then(|m| m.partial.as_ref())
    }
    pub fn alts(&self) -> Option<&Rc<Vec<V>>> {
        self.m.as_ref().and_then(|m| m.alts.as_ref()).filter(|a| !a.is_empty())
    }
    pub fn regex(&self) -> Option<&(JStr, JStr)> {
        self.m.as_ref().and_then(|m| m.regex.as_ref())
    }
    pub fn rf(&self, s: &str) -> bool {
        matches!(&self.r, Some(r) if r.eq_str(s))
    }
    /// Val.s(): the text (bytes decoded leniently), else None
    pub fn s(&self, py: Python<'_>) -> R<Option<JStr>> {
        match &self.c {
            C::Str(s) => Ok(Some(s.clone())),
            C::Bytes(b) => Ok(Some(utf8_replace(py, b)?)),
            _ => Ok(None),
        }
    }
}

pub fn val(c: C) -> V {
    Rc::new(Val { c, tags: 0, r: None, m: None })
}

pub fn valt(c: C, tags: T) -> V {
    Rc::new(Val { c, tags, r: None, m: None })
}

pub fn unk(tags: T) -> V {
    valt(C::NoVal, tags)
}

pub fn refv(r: JStr, tags: T, m: Option<Meta>) -> V {
    Rc::new(Val { c: C::NoVal, tags, r: Some(r), m: m.map(Rc::new) })
}

pub fn metav(c: C, tags: T, m: Meta) -> V {
    Rc::new(Val { c, tags, r: None, m: Some(Rc::new(m)) })
}

pub fn undef() -> V {
    val(C::Undef)
}

pub fn sv(s: JStr) -> V {
    val(C::Str(s))
}

pub fn svt(s: JStr, t: T) -> V {
    valt(C::Str(s), t)
}

pub fn hidden_meta(h: bool) -> Option<Meta> {
    if h { Some(Meta { hidden: true, ..Default::default() }) } else { None }
}

/// _with_meta(v, ...): a new Val with the same content and a copy of its meta, changed by f
pub fn with_meta(v: &V, f: impl FnOnce(&mut Meta)) -> V {
    let mut m = v.m.as_deref().cloned().unwrap_or_default();
    f(&mut m);
    Rc::new(Val { c: v.c.clone(), tags: v.tags, r: v.r.clone(), m: Some(Rc::new(m)) })
}

/// _tags(*vals): tags of the values and of what they hold (three levels, 200 items a level)
pub fn tags_of(vals: &[&V]) -> T {
    let mut out = 0;
    for v in vals {
        out |= tags1(v, 0);
    }
    out
}

pub fn tags1(v: &V, depth: u32) -> T {
    let mut out = v.tags;
    if depth < 3 {
        match &v.c {
            C::List(l) => {
                for x in l.borrow().iter().take(200) {
                    out |= tags1(x, depth + 1);
                }
            }
            C::Dict(d) => {
                for x in d.borrow().vals.iter().take(200) {
                    out |= tags1(x, depth + 1);
                }
            }
            _ => {}
        }
    }
    out
}

pub fn tags_vec(vals: &[V]) -> T {
    let mut out = 0;
    for v in vals {
        out |= tags1(v, 0);
    }
    out
}

// ------------------------------------------------------------------------------------------------ scopes, functions
pub struct Scope {
    pub vars: RefCell<FxMap<JStr, V>>,
    pub parent: Option<Rc<Scope>>,
}

impl Scope {
    pub fn new(parent: Option<Rc<Scope>>) -> Rc<Scope> {
        Rc::new(Scope { vars: RefCell::new(FxMap::default()), parent })
    }
    pub fn lookup(self: &Rc<Self>, name: &JStr) -> Option<V> {
        let mut s: &Scope = self;
        loop {
            if let Some(v) = s.vars.borrow().get(name) {
                return Some(v.clone());
            }
            match &s.parent {
                Some(p) => s = p,
                None => return None,
            }
        }
    }
    pub fn assign(self: &Rc<Self>, name: &JStr, v: V) {
        let mut s: &Scope = self;
        loop {
            if s.vars.borrow().contains_key(name) || s.parent.is_none() {
                s.vars.borrow_mut().insert(name.clone(), v);
                return;
            }
            s = s.parent.as_ref().unwrap();
        }
    }
    pub fn set(&self, name: JStr, v: V) {
        self.vars.borrow_mut().insert(name, v);
    }
    pub fn has(&self, name: &JStr) -> bool {
        self.vars.borrow().contains_key(name)
    }
}

pub struct Func {
    pub node: P,                       // an N::Func
    pub scope: Rc<Scope>,
    pub name: Option<JStr>,
    pub calls: Cell<u32>,
}

impl Func {
    pub fn new(node: P, scope: Rc<Scope>) -> Rc<Func> {
        let name = node.func().and_then(|f| f.name.clone());
        Rc::new(Func { node, scope, name, calls: Cell::new(0) })
    }
    pub fn f(&self) -> &crate::jsast::Func {
        self.node.func().expect("func node")
    }
    pub fn body(&self) -> Option<&Body> {
        self.f().body.as_ref()
    }
}

pub fn func_val(f: &Rc<Func>) -> V {
    metav(C::NoVal, 0, Meta { fn_: Some(f.clone()), ..Default::default() })
}

// ------------------------------------------------------------------------------------------------ text helpers
pub fn utf8_replace(py: Python<'_>, b: &[u8]) -> R<JStr> {
    match std::str::from_utf8(b) {
        Ok(s) => Ok(JStr::from_str(s)),
        Err(_) => Ok(JStr::from_str(&String::from_utf8_lossy(b))).and_then(|s| {
            // Python's "replace" and Rust's lossy decoding replace the same bad sequences only in most cases: ask Python
            let _ = s;
            let o = PyBytes::new(py, b).call_method1("decode", ("utf-8", "replace")).r(py)?;
            JStr::from_py(o.downcast::<PyString>().map_err(|_| E::Ex(K::Type))?).r(py)
        }),
    }
}

// ------------------------------------------------------------------------------------------------ Python objects
pub struct Pyx {
    pub undef: Py<PyAny>,
}

thread_local! {
    pub static PYX: RefCell<Option<Pyx>> = const { RefCell::new(None) };
}

pub fn undef_py(py: Python<'_>) -> Bound<'_, PyAny> {
    PYX.with(|x| x.borrow().as_ref().expect("pyx").undef.clone_ref(py).into_bound(py))
}

/// a number (or text / None / undefined / bytes) as the Python object js.py would have
pub fn c_to_py<'py>(py: Python<'py>, c: &C) -> R<Bound<'py, PyAny>> {
    Ok(match c {
        C::Undef => undef_py(py),
        C::Null => py.None().into_bound(py),
        C::Bool(b) => PyBool::new(py, *b).to_owned().into_any(),
        C::Int(i) => i.into_pyobject(py).r(py)?.into_any(),
        C::Float(f) => PyFloat::new(py, *f).into_any(),
        C::Py(p) => p.0.bind(py).clone(),
        C::Str(s) => s.to_py(py).r(py)?.into_any(),
        C::Bytes(b) => PyBytes::new(py, b).into_any(),
        _ => return ex(K::Type),
    })
}

/// a Python number / text / None / bool back as content
pub fn c_from_py(py: Python<'_>, o: &Bound<'_, PyAny>) -> R<C> {
    if o.is_none() {
        return Ok(C::Null);
    }
    if o.is(&undef_py(py)) {
        return Ok(C::Undef);
    }
    if let Ok(b) = o.downcast::<PyBool>() {
        return Ok(C::Bool(b.is_true()));
    }
    if let Ok(f) = o.downcast::<PyFloat>() {
        return Ok(C::Float(f.value()));
    }
    if o.is_instance_of::<PyInt>() {
        return Ok(match o.extract::<i64>() {
            Ok(i) => C::Int(i),
            Err(_) => C::Py(PyNum(Rc::new(o.clone().unbind()), true)),
        });
    }
    if let Ok(s) = o.downcast::<PyString>() {
        return Ok(C::Str(JStr::from_py(s).r(py)?));
    }
    if let Ok(b) = o.downcast::<PyBytes>() {
        return Ok(C::Bytes(Rc::from(b.as_bytes())));
    }
    if o.is_instance_of::<pyo3::types::PyComplex>() {
        return Ok(C::Py(PyNum(Rc::new(o.clone().unbind()), false)));
    }
    ex(K::Type)
}

/// a Python operator (operator.add, ...) on two contents, the result back as content
pub fn py_op(py: Python<'_>, op: &str, a: &C, b: &C) -> R<C> {
    let x = c_to_py(py, a)?;
    let y = c_to_py(py, b)?;
    let r = match op {
        "+" => x.add(&y),
        "-" => x.sub(&y),
        "*" => x.mul(&y),
        "/" => x.div(&y),
        "**" => x.pow(&y, py.None()),
        "&" => x.bitand(&y),
        "|" => x.bitor(&y),
        "^" => x.bitxor(&y),
        "<<" => x.lshift(&y),
        ">>" => x.rshift(&y),
        "%" => x.rem(&y),
        "//" => x.floor_div(&y),
        _ => return ex(K::Type),
    }
    .r(py)?;
    c_from_py(py, &r)
}

pub fn py_cmp(py: Python<'_>, op: &str, a: &C, b: &C) -> R<bool> {
    use pyo3::basic::CompareOp;
    let x = c_to_py(py, a)?;
    let y = c_to_py(py, b)?;
    let o = match op {
        "<" => CompareOp::Lt,
        ">" => CompareOp::Gt,
        "<=" => CompareOp::Le,
        ">=" => CompareOp::Ge,
        "==" => CompareOp::Eq,
        _ => CompareOp::Ne,
    };
    x.rich_compare(&y, o).r(py)?.is_truthy().r(py)
}

// ------------------------------------------------------------------------------------------------ numbers
/// Python repr(f) of a float
pub(crate) fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let e = format!("{:e}", f); // shortest round-trip digits: "-1.2345e-7"
    let (neg, e) = match e.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, e.as_str()),
    };
    let (mant, exp) = e.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let nd = digits.len() as i32;
    let decpt = exp + 1;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        out.push_str(&digits[..1]);
        if nd > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let x = decpt - 1;
        out.push('e');
        out.push(if x < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", x.abs()));
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if decpt >= nd {
        out.push_str(&digits);
        for _ in 0..(decpt - nd) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    }
    out
}

/// js._num_str of a float
pub(crate) fn num_str_f(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if f.trunc() == f && f.abs() < 1e21 {
        if f.abs() < 9.2e18 {
            return (f as i64).to_string();
        }
        return format!("{:.0}", f);
    }
    py_float_repr(f)
}

/// js._num_str(n) of a number content (bool, int, float, an int past i64; str(x) of anything else Python holds)
pub fn num_str(py: Python<'_>, c: &C) -> R<JStr> {
    Ok(match c {
        C::Bool(b) => JStr::from_str(if *b { "true" } else { "false" }),
        C::Int(i) => JStr::from_str(&i.to_string()),
        C::Float(f) => JStr::from_str(&num_str_f(*f)),
        C::Py(p) => {
            let s = p.0.bind(py).str().r(py)?;
            JStr::from_py(&s).r(py)?
        }
        _ => return ex(K::Type),
    })
}

/// js._truthy
pub fn truthy(c: &C) -> bool {
    match c {
        C::Undef | C::Null | C::NoVal | C::Bool(false) => false,
        C::Float(f) => !(f.is_nan() || *f == 0.0),
        C::Int(i) => *i != 0,
        C::Str(s) => !s.is_empty(),
        _ => true,
    }
}

/// Python's truth of a number (`x or 0`): nan is true
pub fn py_truthy_num(c: &C) -> bool {
    match c {
        C::Int(i) => *i != 0,
        C::Float(f) => *f != 0.0,
        C::Bool(b) => *b,
        C::Null | C::Undef | C::NoVal => false,
        C::Str(s) => !s.is_empty(),
        _ => true,
    }
}

/// js._is_strish
pub fn is_strish(c: &C) -> bool {
    matches!(c, C::Str(_) | C::List(_) | C::Dict(_))
}

fn simple_float_text(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
}

/// js._to_num: Ok(None) for js.py's None
pub fn to_num(py: Python<'_>, c: &C) -> R<Option<C>> {
    Ok(Some(match c {
        C::Bool(b) => C::Int(*b as i64),
        C::Int(_) | C::Float(_) => c.clone(),
        C::Py(p) if p.1 => c.clone(),
        C::Null => C::Int(0),
        C::Undef => C::Float(f64::NAN),
        C::Str(s) => return str_to_num(py, s).map(Some),
        _ => return Ok(None),
    }))
}

pub fn str_to_num(py: Python<'_>, s: &JStr) -> R<C> {
    let t = s.strip(true, true);
    if t.is_empty() {
        return Ok(C::Int(0));
    }
    if let Some(a) = t.as_ascii() {
        let b = a.as_bytes();
        if b.len() >= 2 && b[0] == b'0' && (b[1] | 0x20) == b'x' {
            let h = &a[2..];
            if !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(i) = i64::from_str_radix(h, 16) {
                    return Ok(C::Int(i));
                }
            }
        } else if simple_float_text(a) {
            let f: f64 = match a.parse() {
                Ok(f) => f,
                Err(_) => return Ok(C::Float(f64::NAN)),
            };
            if f.is_finite() && f.trunc() == f && !a.contains(['.', 'e', 'E']) {
                if f.abs() < 9.0e18 {
                    return Ok(C::Int(f as i64));
                }
            } else {
                return Ok(C::Float(f));
            }
        }
    }
    // anything else (underscores, other digits, 'inf', ints past i64): js._to_num itself
    let r = PYX_FN.with(|x| x.borrow().as_ref().map(|f| f.to_num.clone_ref(py))).expect("to_num");
    let o = r.bind(py).call1((s.to_py(py).r(py)?,)).r(py)?;
    c_from_py(py, &o)
}

pub struct PyFns {
    pub to_num: Py<PyAny>,
    pub radix: Py<PyAny>,
}

thread_local! {
    pub static PYX_FN: RefCell<Option<PyFns>> = const { RefCell::new(None) };
}

/// js._to_str: Ok(None) for js.py's None
pub fn to_str(py: Python<'_>, c: &C) -> R<Option<JStr>> {
    Ok(Some(match c {
        C::Str(s) => s.clone(),
        C::Bool(b) => JStr::from_str(if *b { "true" } else { "false" }),
        C::Int(_) | C::Float(_) => num_str(py, c)?,
        C::Py(p) if p.1 => num_str(py, c)?,
        C::Null => JStr::from_str("null"),
        C::Undef => JStr::from_str("undefined"),
        C::Bytes(b) => utf8_replace(py, b)?,
        C::List(l) => {
            let l = l.borrow().clone();
            let mut sb = SB::new();
            for (i, x) in l.iter().take(10000).enumerate() {
                if i > 0 {
                    sb.push(',' as u32);
                }
                if !x.known() {
                    return Ok(None);
                }
                if matches!(x.c, C::Null | C::Undef) {
                    continue;
                }
                match to_str(py, &x.c)? {
                    Some(s) => sb.push_str(&s),
                    None => return Ok(None),
                }
            }
            sb.done()
        }
        C::Dict(_) => JStr::from_str("[object Object]"),
        _ => return Ok(None),
    }))
}

/// js._int32 of a number from _to_num
pub fn int32(py: Python<'_>, x: &C) -> R<i64> {
    let m = |i: i64| -> i64 {
        let x = (i as u64) & 0xFFFF_FFFF;
        if x & 0x8000_0000 != 0 { x as i64 - (1i64 << 32) } else { x as i64 }
    };
    match x {
        C::Int(i) => Ok(m(*i)),
        C::Bool(b) => Ok(*b as i64),
        C::Float(f) => {
            if !f.is_finite() {
                return Ok(0);
            }
            let t = f.trunc();
            let r = t.rem_euclid(4294967296.0);
            Ok(m(r as i64))
        }
        C::Py(p) if p.1 => {
            let o = p.0.bind(py);
            let v = o.bitand(0xFFFF_FFFFu64).r(py)?;
            let v: i64 = v.extract().r(py)?;
            Ok(m(v))
        }
        _ => ex(K::Type),
    }
}

/// x == y in Python, for the contents js._js_eq compares
pub fn py_eq(py: Python<'_>, x: &C, y: &C) -> R<bool> {
    Ok(match (x, y) {
        (C::NoVal, C::NoVal) => true,
        (C::Undef, C::Undef) | (C::Null, C::Null) => true,
        (C::Str(a), C::Str(b)) => a == b,
        (C::Bytes(a), C::Bytes(b)) => a == b,
        (C::List(a), C::List(b)) => Rc::ptr_eq(a, b) || list_eq(py, &a.borrow(), &b.borrow())?,
        (C::Dict(a), C::Dict(b)) => Rc::ptr_eq(a, b) || dict_eq(py, &a.borrow(), &b.borrow())?,
        (C::Py(_), _) | (_, C::Py(_)) => {
            if (x.is_num() || matches!(x, C::Bool(_) | C::Py(_))) && (y.is_num() || matches!(y, C::Bool(_) | C::Py(_))) {
                py_cmp(py, "==", x, y)?
            } else {
                false
            }
        }
        _ => match (num_f(x), num_f(y)) {
            (Some(a), Some(b)) => num_eq(x, y, a, b),
            _ => false,
        },
    })
}

fn list_eq(py: Python<'_>, a: &[V], b: &[V]) -> R<bool> {
    if a.len() != b.len() {
        return Ok(false);
    }
    for (x, y) in a.iter().zip(b.iter()) {
        // Val has no __eq__: identity
        if !Rc::ptr_eq(x, y) {
            return Ok(false);
        }
    }
    let _ = py;
    Ok(true)
}

fn dict_eq(py: Python<'_>, a: &OMap<V>, b: &OMap<V>) -> R<bool> {
    if a.len() != b.len() {
        return Ok(false);
    }
    for (k, v) in a.keys.iter().zip(a.vals.iter()) {
        match b.get(k) {
            Some(w) if Rc::ptr_eq(v, w) => {}
            _ => return Ok(false),
        }
    }
    let _ = py;
    Ok(true)
}

/// a bool / int / float as f64 (for comparisons; exactness checked by the caller)
pub fn num_f(c: &C) -> Option<f64> {
    match c {
        C::Bool(b) => Some(*b as i64 as f64),
        C::Int(i) => Some(*i as f64),
        C::Float(f) => Some(*f),
        _ => None,
    }
}

fn num_eq(x: &C, y: &C, a: f64, b: f64) -> bool {
    match (x, y) {
        (C::Int(i), C::Int(j)) => i == j,
        (C::Bool(i), C::Int(j)) | (C::Int(j), C::Bool(i)) => *i as i64 == *j,
        (C::Bool(i), C::Bool(j)) => i == j,
        (C::Int(i), C::Float(f)) | (C::Float(f), C::Int(i)) => int_float_cmp(*i, *f) == Some(std::cmp::Ordering::Equal),
        _ => a == b,
    }
}

/// Python's exact comparison of an int with a float
pub fn int_float_cmp(i: i64, f: f64) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering::*;
    if f.is_nan() {
        return None;
    }
    if f.is_infinite() {
        return Some(if f > 0.0 { Less } else { Greater });
    }
    if i.unsigned_abs() < (1u64 << 53) {
        return (i as f64).partial_cmp(&f);
    }
    // |i| >= 2^53: compare against the float's integer part exactly
    let t = f.trunc();
    if t >= 9.3e18 {
        return Some(Less);
    }
    if t <= -9.3e18 {
        return Some(Greater);
    }
    let ti = t as i128;
    let ii = i as i128;
    if ii != ti {
        return Some(ii.cmp(&ti));
    }
    // same integer part: the fraction decides
    let fr = f - t;
    Some(if fr > 0.0 { Less } else if fr < 0.0 { Greater } else { Equal })
}

/// js._js_eq
pub fn js_eq(py: Python<'_>, x: &C, y: &C) -> R<bool> {
    if x.is_ld() || y.is_ld() {
        return Ok(match (x, y) {
            (C::List(a), C::List(b)) => Rc::ptr_eq(a, b),
            (C::Dict(a), C::Dict(b)) => Rc::ptr_eq(a, b),
            _ => false,
        });
    }
    if let (C::Bool(a), C::Bool(b)) = (x, y) {
        return Ok(a == b);
    }
    py_eq(py, x, y)
}

/// a number's value as Python int(x) (for x an int or float: TypeError / ValueError / OverflowError as Python)
pub fn py_int(py: Python<'_>, x: &C) -> R<C> {
    match x {
        C::Int(_) => Ok(x.clone()),
        C::Bool(b) => Ok(C::Int(*b as i64)),
        C::Float(f) => {
            if f.is_nan() {
                return ex(K::Value);
            }
            if f.is_infinite() {
                return ex(K::Overflow);
            }
            let t = f.trunc();
            if t.abs() < 9.2e18 {
                Ok(C::Int(t as i64))
            } else {
                let o = PyFloat::new(py, *f).call_method0("__int__").r(py)?;
                c_from_py(py, &o)
            }
        }
        C::Py(p) if p.1 => Ok(x.clone()),
        C::Py(p) => {
            let o = p.0.bind(py);
            let r = py.get_type::<PyInt>().call1((o,)).r(py)?;
            c_from_py(py, &r)
        }
        C::Str(_) | C::Null | C::Undef | C::NoVal | C::Bytes(_) | C::List(_) | C::Dict(_) => ex(K::Type),
    }
}

/// int(x) as i64 for an index / count; an int past i64 gives its sign's far end (Python would hold the big int, and
/// every use here clamps it the same way)
pub fn int_i64(py: Python<'_>, x: &C) -> R<i64> {
    match py_int(py, x)? {
        C::Int(i) => Ok(i),
        C::Py(p) => {
            let neg = p.0.bind(py).lt(0).r(py)?;
            Ok(if neg { i64::MIN / 2 } else { i64::MAX / 2 })
        }
        _ => ex(K::Type),
    }
}
