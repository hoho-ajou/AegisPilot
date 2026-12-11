//! A Python str as Rust data: a sequence of code points (lone surrogates included), stored like CPython does in the
//! narrowest of three widths (1, 2 or 4 bytes a code point). The width is always the narrowest that fits, so two equal
//! strings have the same width and compare and hash as plain arrays. Indexing, length and slicing count code points,
//! as Python's do.
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

#[derive(Clone)]
pub enum JStr {
    L(Rc<[u8]>),
    W(Rc<[u16]>),
    U(Rc<[u32]>),
}

impl PartialEq for JStr {
    fn eq(&self, o: &Self) -> bool {
        match (self, o) {
            (JStr::L(a), JStr::L(b)) => Rc::ptr_eq(a, b) || a[..] == b[..],
            (JStr::W(a), JStr::W(b)) => Rc::ptr_eq(a, b) || a[..] == b[..],
            (JStr::U(a), JStr::U(b)) => Rc::ptr_eq(a, b) || a[..] == b[..],
            _ => false,
        }
    }
}
impl Eq for JStr {}

impl Hash for JStr {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match self {
            JStr::L(a) => h.write(a),
            JStr::W(a) => {
                for &c in a.iter() {
                    h.write_u32(c as u32);
                }
            }
            JStr::U(a) => {
                for &c in a.iter() {
                    h.write_u32(c);
                }
            }
        }
    }
}

impl std::fmt::Debug for JStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.to_string_lossy())
    }
}

thread_local! {
    static EMPTY: JStr = JStr::L(Rc::from(&b""[..]));
}

/// A builder that widens as code points come in.
pub struct SB {
    l: Vec<u8>,
    w: Vec<u16>,
    u: Vec<u32>,
    k: u8,
}

impl SB {
    pub fn new() -> Self {
        SB { l: Vec::new(), w: Vec::new(), u: Vec::new(), k: 0 }
    }
    pub fn with_capacity(n: usize) -> Self {
        SB { l: Vec::with_capacity(n), w: Vec::new(), u: Vec::new(), k: 0 }
    }
    #[inline]
    pub fn push(&mut self, c: u32) {
        match self.k {
            0 => {
                if c < 256 {
                    self.l.push(c as u8);
                } else if c < 65536 {
                    self.w = self.l.iter().map(|&x| x as u16).collect();
                    self.l = Vec::new();
                    self.w.push(c as u16);
                    self.k = 1;
                } else {
                    self.u = self.l.iter().map(|&x| x as u32).collect();
                    self.l = Vec::new();
                    self.u.push(c);
                    self.k = 2;
                }
            }
            1 => {
                if c < 65536 {
                    self.w.push(c as u16);
                } else {
                    self.u = self.w.iter().map(|&x| x as u32).collect();
                    self.w = Vec::new();
                    self.u.push(c);
                    self.k = 2;
                }
            }
            _ => self.u.push(c),
        }
    }
    pub fn push_str(&mut self, s: &JStr) {
        match s {
            JStr::L(a) => {
                if self.k == 0 {
                    self.l.extend_from_slice(a);
                } else {
                    for &c in a.iter() {
                        self.push(c as u32);
                    }
                }
            }
            JStr::W(a) => {
                if self.k == 1 {
                    self.w.extend_from_slice(a);
                } else {
                    for &c in a.iter() {
                        self.push(c as u32);
                    }
                }
            }
            JStr::U(a) => {
                for &c in a.iter() {
                    self.push(c);
                }
            }
        }
    }
    pub fn push_rs(&mut self, s: &str) {
        if self.k == 0 && s.is_ascii() {
            self.l.extend_from_slice(s.as_bytes());
            return;
        }
        for c in s.chars() {
            self.push(c as u32);
        }
    }
    pub fn len(&self) -> usize {
        match self.k {
            0 => self.l.len(),
            1 => self.w.len(),
            _ => self.u.len(),
        }
    }
    /// the string, in its narrowest width
    pub fn done(self) -> JStr {
        match self.k {
            0 => JStr::L(Rc::from(self.l)),
            1 => {
                if self.w.iter().all(|&c| c < 256) {
                    JStr::L(self.w.iter().map(|&c| c as u8).collect::<Vec<u8>>().into())
                } else {
                    JStr::W(Rc::from(self.w))
                }
            }
            _ => {
                let m = self.u.iter().copied().max().unwrap_or(0);
                if m < 256 {
                    JStr::L(self.u.iter().map(|&c| c as u8).collect::<Vec<u8>>().into())
                } else if m < 65536 {
                    JStr::W(self.u.iter().map(|&c| c as u16).collect::<Vec<u16>>().into())
                } else {
                    JStr::U(Rc::from(self.u))
                }
            }
        }
    }
}

impl JStr {
    pub fn empty() -> JStr {
        EMPTY.with(|e| e.clone())
    }
    pub fn from_str(s: &str) -> JStr {
        if s.is_ascii() {
            return JStr::L(Rc::from(s.as_bytes()));
        }
        let mut b = SB::with_capacity(s.len());
        b.push_rs(s);
        b.done()
    }
    pub fn from_cps(v: &[u32]) -> JStr {
        let mut b = SB::with_capacity(v.len());
        for &c in v {
            b.push(c);
        }
        b.done()
    }
    pub fn from_latin1(v: &[u8]) -> JStr {
        JStr::L(Rc::from(v))
    }
    pub fn ch(c: u32) -> JStr {
        let mut b = SB::new();
        b.push(c);
        b.done()
    }
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            JStr::L(a) => a.len(),
            JStr::W(a) => a.len(),
            JStr::U(a) => a.len(),
        }
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[inline]
    pub fn at(&self, i: usize) -> u32 {
        match self {
            JStr::L(a) => a[i] as u32,
            JStr::W(a) => a[i] as u32,
            JStr::U(a) => a[i],
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        let n = self.len();
        (0..n).map(move |i| self.at(i))
    }
    pub fn cps(&self) -> Vec<u32> {
        self.iter().collect()
    }
    pub fn max_cp(&self) -> u32 {
        match self {
            JStr::L(a) => a.iter().copied().max().unwrap_or(0) as u32,
            JStr::W(a) => a.iter().copied().max().unwrap_or(0) as u32,
            JStr::U(a) => a.iter().copied().max().unwrap_or(0),
        }
    }
    /// self[a:b] (clamped, a > b gives "")
    pub fn slice(&self, a: usize, b: usize) -> JStr {
        let n = self.len();
        let b = b.min(n);
        let a = a.min(b);
        if a == 0 && b == n {
            return self.clone();
        }
        match self {
            JStr::L(x) => JStr::L(Rc::from(&x[a..b])),
            JStr::W(x) => {
                let s = &x[a..b];
                if s.iter().all(|&c| c < 256) {
                    JStr::L(s.iter().map(|&c| c as u8).collect::<Vec<u8>>().into())
                } else {
                    JStr::W(Rc::from(s))
                }
            }
            JStr::U(x) => {
                let mut sb = SB::with_capacity(b - a);
                for &c in &x[a..b] {
                    sb.push(c);
                }
                sb.done()
            }
        }
    }
    /// Python slice s[a:b] with Python's index rules (negative from the end, clamped)
    pub fn pyslice(&self, a: i64, b: i64) -> JStr {
        let (a, b) = py_range(self.len(), a, b);
        if a >= b {
            return JStr::empty();
        }
        self.slice(a, b)
    }
    pub fn concat(parts: &[&JStr]) -> JStr {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut b = SB::with_capacity(total);
        for p in parts {
            b.push_str(p);
        }
        b.done()
    }
    pub fn add(&self, o: &JStr) -> JStr {
        JStr::concat(&[self, o])
    }
    /// all code points below 128: the text as a Rust str
    pub fn as_ascii(&self) -> Option<&str> {
        match self {
            JStr::L(a) if a.is_ascii() => Some(unsafe { std::str::from_utf8_unchecked(a) }),
            _ => None,
        }
    }
    pub fn is_ascii(&self) -> bool {
        matches!(self, JStr::L(a) if a.is_ascii())
    }
    /// equal to this Rust text
    pub fn eq_str(&self, s: &str) -> bool {
        match self {
            JStr::L(a) => {
                if s.is_ascii() {
                    return a[..] == *s.as_bytes();
                }
                let mut i = 0;
                for c in s.chars() {
                    if i >= a.len() || a[i] as u32 != c as u32 {
                        return false;
                    }
                    i += 1;
                }
                i == a.len()
            }
            _ => {
                let mut i = 0;
                let n = self.len();
                for c in s.chars() {
                    if i >= n || self.at(i) != c as u32 {
                        return false;
                    }
                    i += 1;
                }
                i == n
            }
        }
    }
    pub fn in_list(&self, l: &[&str]) -> bool {
        l.iter().any(|s| self.eq_str(s))
    }
    /// the text (a lone surrogate becomes U+FFFD): for messages, never for values
    pub fn to_string_lossy(&self) -> String {
        self.iter().map(|c| char::from_u32(c).unwrap_or('\u{fffd}')).collect()
    }
    /// the text when it has no lone surrogate
    pub fn to_rust(&self) -> Option<String> {
        if let Some(a) = self.as_ascii() {
            return Some(a.to_string());
        }
        let mut s = String::with_capacity(self.len());
        for c in self.iter() {
            s.push(char::from_u32(c)?);
        }
        Some(s)
    }
    pub fn starts_with(&self, p: &JStr) -> bool {
        p.len() <= self.len() && (0..p.len()).all(|i| self.at(i) == p.at(i))
    }
    pub fn starts_with_str(&self, p: &str) -> bool {
        let mut i = 0;
        for c in p.chars() {
            if i >= self.len() || self.at(i) != c as u32 {
                return false;
            }
            i += 1;
        }
        true
    }
    pub fn ends_with(&self, p: &JStr) -> bool {
        let (n, m) = (self.len(), p.len());
        m <= n && (0..m).all(|i| self.at(n - m + i) == p.at(i))
    }
    pub fn ends_with_str(&self, p: &str) -> bool {
        self.ends_with(&JStr::from_str(p))
    }
    /// Python s.find(sub, start, end): -1 when missing
    pub fn find_in(&self, sub: &JStr, start: usize, end: usize) -> i64 {
        let end = end.min(self.len());
        let m = sub.len();
        if start > end || end - start < m {
            return -1;
        }
        if m == 0 {
            return start as i64;
        }
        if let (JStr::L(a), JStr::L(b)) = (self, sub) {
            return match memchr::memmem::find(&a[start..end], b) {
                Some(i) => (start + i) as i64,
                None => -1,
            };
        }
        let first = sub.at(0);
        let mut i = start;
        while i + m <= end {
            if self.at(i) == first && (1..m).all(|k| self.at(i + k) == sub.at(k)) {
                return i as i64;
            }
            i += 1;
        }
        -1
    }
    pub fn find(&self, sub: &JStr) -> i64 {
        self.find_in(sub, 0, self.len())
    }
    /// Python s.rfind(sub, start, end)
    pub fn rfind_in(&self, sub: &JStr, start: usize, end: usize) -> i64 {
        let end = end.min(self.len());
        let m = sub.len();
        if start > end || end - start < m {
            return -1;
        }
        let mut i = end - m;
        loop {
            if (0..m).all(|k| self.at(i + k) == sub.at(k)) {
                return i as i64;
            }
            if i == start {
                return -1;
            }
            i -= 1;
        }
    }
    pub fn contains(&self, sub: &JStr) -> bool {
        self.find(sub) >= 0
    }
    pub fn contains_cp(&self, c: u32) -> bool {
        self.iter().any(|x| x == c)
    }
    /// Python s.count(sub) (non-overlapping; "" counts len + 1)
    pub fn count(&self, sub: &JStr) -> usize {
        let m = sub.len();
        if m == 0 {
            return self.len() + 1;
        }
        let mut n = 0;
        let mut i = 0usize;
        loop {
            let f = self.find_in(sub, i, self.len());
            if f < 0 {
                return n;
            }
            n += 1;
            i = f as usize + m;
        }
    }
    /// Python s.split(sep) with a non-empty sep
    pub fn split(&self, sep: &JStr) -> Vec<JStr> {
        let m = sep.len();
        let mut out = vec![];
        let mut i = 0usize;
        loop {
            let f = self.find_in(sep, i, self.len());
            if f < 0 {
                out.push(self.slice(i, self.len()));
                return out;
            }
            out.push(self.slice(i, f as usize));
            i = f as usize + m;
        }
    }
    /// Python s.replace(old, new, count) (count < 0: all); old non-empty
    pub fn replace(&self, old: &JStr, new: &JStr, count: i64) -> JStr {
        let m = old.len();
        let mut b = SB::with_capacity(self.len());
        let mut i = 0usize;
        let mut done = 0i64;
        if m == 0 {
            // Python: "" is found before every character and at the end
            let n = self.len();
            for k in 0..=n {
                if count < 0 || done < count {
                    b.push_str(new);
                    done += 1;
                }
                if k < n {
                    b.push(self.at(k));
                }
            }
            return b.done();
        }
        while count < 0 || done < count {
            let f = self.find_in(old, i, self.len());
            if f < 0 {
                break;
            }
            for k in i..f as usize {
                b.push(self.at(k));
            }
            b.push_str(new);
            i = f as usize + m;
            done += 1;
        }
        for k in i..self.len() {
            b.push(self.at(k));
        }
        b.done()
    }
    pub fn repeat(&self, k: usize) -> JStr {
        let mut b = SB::with_capacity(self.len() * k);
        for _ in 0..k {
            b.push_str(self);
        }
        b.done()
    }
    pub fn reversed(&self) -> JStr {
        let mut b = SB::with_capacity(self.len());
        for i in (0..self.len()).rev() {
            b.push(self.at(i));
        }
        b.done()
    }
    /// Python's own ordering of two str (code point by code point)
    pub fn cmp(&self, o: &JStr) -> std::cmp::Ordering {
        let n = self.len().min(o.len());
        for i in 0..n {
            let (a, b) = (self.at(i), o.at(i));
            if a != b {
                return a.cmp(&b);
            }
        }
        self.len().cmp(&o.len())
    }
    pub fn lower_ascii(&self) -> Option<JStr> {
        let a = self.as_ascii()?;
        Some(JStr::L(Rc::from(a.to_ascii_lowercase().as_bytes())))
    }
    pub fn upper_ascii(&self) -> Option<JStr> {
        let a = self.as_ascii()?;
        Some(JStr::L(Rc::from(a.to_ascii_uppercase().as_bytes())))
    }

    // ------------------------------------------------------------------------------------------- Python
    pub fn to_py<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyString>> {
        if let Some(a) = self.as_ascii() {
            return Ok(PyString::new(py, a));
        }
        if let Some(s) = self.to_rust() {
            return Ok(PyString::new(py, &s));
        }
        // a lone surrogate: through UTF-32 with surrogatepass
        let mut bytes = Vec::with_capacity(self.len() * 4);
        for c in self.iter() {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let b = PyBytes::new(py, &bytes);
        Ok(b.call_method1("decode", ("utf-32-le", "surrogatepass"))?.downcast_into::<PyString>()?)
    }
    pub fn from_py(s: &Bound<'_, PyString>) -> PyResult<JStr> {
        if let Ok(t) = s.to_str() {
            return Ok(JStr::from_str(t));
        }
        let b = s.call_method1("encode", ("utf-32-le", "surrogatepass"))?;
        let b = b.downcast::<PyBytes>()?.as_bytes();
        let v: Vec<u32> = b.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        Ok(JStr::from_cps(&v))
    }
}

/// Python's clamping of a[x:y] for a sequence of length n
pub fn py_range(n: usize, a: i64, b: i64) -> (usize, usize) {
    let n = n as i64;
    let f = |x: i64| -> i64 {
        if x < 0 {
            (x + n).max(0)
        } else {
            x.min(n)
        }
    };
    (f(a) as usize, f(b) as usize)
}

/// Python str.isspace() of one code point
pub fn py_isspace(c: u32) -> bool {
    if c < 128 {
        return matches!(c, 0x09..=0x0d | 0x1c..=0x20);
    }
    let r = crate::tables::PYSPACE;
    let (mut lo, mut hi) = (0usize, r.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if r[mid].1 < c {
            lo = mid + 1;
        } else if r[mid].0 > c {
            hi = mid;
        } else {
            return true;
        }
    }
    false
}

impl JStr {
    /// Python s.strip() / lstrip() / rstrip() (whitespace as str.isspace)
    pub fn strip(&self, left: bool, right: bool) -> JStr {
        let n = self.len();
        let mut a = 0;
        let mut b = n;
        if left {
            while a < b && py_isspace(self.at(a)) {
                a += 1;
            }
        }
        if right {
            while b > a && py_isspace(self.at(b - 1)) {
                b -= 1;
            }
        }
        self.slice(a, b)
    }
}
