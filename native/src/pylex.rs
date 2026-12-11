//! Python's tokenizer in Rust: the tokens CPython's tokenizer gives the parser (NAME, NUMBER, STRING, OP, NEWLINE,
//! INDENT, DEDENT, ENDMARKER), with its line joining, indentation and tab rules. An f-string is one STRING token whose
//! parts `fscan` finds (Python 3.12: the replacement fields may hold any quote). Identifiers are NFKC-normalized, as
//! CPython does; the normalization is per character (from tables.rs), which covers fullwidth and styled letters.
use crate::tables::{ID_CONT, ID_START, NFKC};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum K { Name, Num, Str, Op, Newline, Indent, Dedent, End }

#[derive(Clone, Copy, Debug)]
pub struct Tok {
    pub k: K,
    pub s: u32,
    pub e: u32,
    /// Op: the operator; Name: "" or, when the name was normalized, "N" (`norm` holds it at index `n`)
    pub op: &'static str,
    pub n: u32,
}

#[derive(Debug)]
pub struct LexErr {
    pub pos: u32,
    pub msg: &'static str,
}

type R<T> = Result<T, LexErr>;

fn err<T>(pos: usize, msg: &'static str) -> R<T> { Err(LexErr { pos: pos as u32, msg }) }

const OPS3: &[&str] = &["**=", "//=", ">>=", "<<=", "..."];
const OPS2: &[&str] = &["->", ":=", "**", "//", "<<", ">>", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=", "%=", "&=",
    "|=", "^=", "@="];
const OPS1: &[&str] = &["+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(", ")", "[", "]", "{", "}", ",",
    ":", ".", ";", "=", "!"];

fn in_ranges(t: &[(u32, u32)], c: u32) -> bool {
    t.binary_search_by(|&(a, b)| if b < c { std::cmp::Ordering::Less } else if a > c { std::cmp::Ordering::Greater }
                                  else { std::cmp::Ordering::Equal }).is_ok()
}

/// NFKC of an identifier, a character at a time; None when it is not an identifier after it
pub fn normalize_ident(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = ch as u32;
        if c < 0x80 { out.push(ch); continue; }
        match NFKC.binary_search_by_key(&c, |&(k, _)| k) {
            Ok(i) => out.push_str(NFKC[i].1),
            Err(_) => out.push(ch),
        }
    }
    let mut it = out.chars();
    let first = it.next()? as u32;
    let start_ok = |c: u32| c == '_' as u32 || (c < 0x80 && (c as u8).is_ascii_alphabetic()) || (c >= 0x80 && in_ranges(ID_START, c));
    let cont_ok = |c: u32| c == '_' as u32 || (c < 0x80 && (c as u8).is_ascii_alphanumeric()) || (c >= 0x80 && in_ranges(ID_CONT, c));
    if !start_ok(first) || !it.all(|c| cont_ok(c as u32)) { return None; }
    Some(out)
}

pub fn is_prefix(p: &[u8]) -> bool {
    let mut l = [0u8; 3];
    if p.len() > 2 { return false; }
    for (i, c) in p.iter().enumerate() { l[i] = c.to_ascii_lowercase(); }
    matches!(&l[..p.len()], b"r" | b"u" | b"b" | b"f" | b"br" | b"rb" | b"fr" | b"rf")
}

/// One part of an f-string: literal text (source bytes, escapes not yet decoded) or a replacement field.
#[derive(Debug)]
pub enum FPart {
    /// text src[a..z] (escapes not decoded), and where it ends in the source (a doubled brace is one character of text)
    Lit(u32, u32, u32),
    Field {
        /// the expression's source (s..xe); with `=`, the debug text runs to `de`
        s: u32,
        xe: u32,
        de: Option<u32>,
        conv: i32,
        spec: Option<(u32, Vec<FPart>)>,
        e: u32,
    },
}

/// Scan an f-string's body from `i` (after the opening quote): the index after its closing quote, and its parts.
pub fn fscan(b: &[u8], mut i: usize, q: u8, triple: bool, raw: bool, parts: &mut Vec<FPart>) -> R<usize> {
    let mut lit = i;
    loop {
        if i >= b.len() { return err(i, "unterminated f-string"); }
        let c = b[i];
        if c == q && (!triple || (i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q)) {
            if i > lit { parts.push(FPart::Lit(lit as u32, i as u32, i as u32)); }
            return Ok(i + if triple { 3 } else { 1 });
        }
        match c {
            b'\\' => {
                if !raw && i + 2 < b.len() && b[i + 1] == b'N' && b[i + 2] == b'{' {
                    while i < b.len() && b[i] != b'}' && b[i] != q { i += 1; }
                    i += 1;
                } else if i + 1 < b.len() && (b[i + 1] == b'{' || b[i + 1] == b'}') {
                    i += 1;
                } else {
                    i += 2;
                }
            }
            b'\n' | b'\r' if !triple => return err(i, "unterminated f-string"),
            b'{' if i + 1 < b.len() && b[i + 1] == b'{' => {
                parts.push(FPart::Lit(lit as u32, i as u32 + 1, i as u32 + 2));
                i += 2;
                lit = i;
            }
            b'{' => {
                if i > lit { parts.push(FPart::Lit(lit as u32, i as u32, i as u32)); }
                let (e, f) = field(b, i + 1, q, triple)?;
                parts.push(f);
                i = e;
                lit = i;
            }
            b'}' if i + 1 < b.len() && b[i + 1] == b'}' => {
                parts.push(FPart::Lit(lit as u32, i as u32 + 1, i as u32 + 2));
                i += 2;
                lit = i;
            }
            b'}' => return err(i, "f-string: single '}' is not allowed"),
            _ => i += 1,
        }
    }
}

/// a plain string body from `i`: the index after its closing quote
fn sscan(b: &[u8], mut i: usize, q: u8, triple: bool) -> R<usize> {
    loop {
        if i >= b.len() { return err(i, "unterminated string literal"); }
        let c = b[i];
        if c == q && (!triple || (i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q)) {
            return Ok(i + if triple { 3 } else { 1 });
        }
        match c {
            b'\\' => i += 2,
            b'\n' | b'\r' if !triple => return err(i, "unterminated string literal"),
            _ => i += 1,
        }
    }
}

/// a string starting at its quote `i`, with prefix p: (end, triple)
fn string_at(b: &[u8], i: usize, p: &[u8], parts: &mut Vec<FPart>) -> R<usize> {
    let q = b[i];
    let triple = i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q;
    let body = i + if triple { 3 } else { 1 };
    let f = p.iter().any(|c| *c == b'f' || *c == b'F');
    let raw = p.iter().any(|c| *c == b'r' || *c == b'R');
    if f { fscan(b, body, q, triple, raw, parts) } else { sscan(b, body, q, triple) }
}

fn field(b: &[u8], start: usize, q: u8, triple: bool) -> R<(usize, FPart)> {
    let mut i = start;
    let mut depth = 0i32;
    loop {
        if i >= b.len() { return err(i, "f-string: expecting '}'"); }
        let c = b[i];
        match c {
            // any quote starts a string inside the expression (Python 3.12 lets it be the f-string's own)
            b'\'' | b'"' => {
                let mut p = i;
                while p > start && b[p - 1].is_ascii_alphabetic() { p -= 1; }
                let pre = &b[p..i];
                let pre = if is_prefix(pre) && (p == start || !(b[p - 1].is_ascii_alphanumeric() || b[p - 1] == b'_')) { pre } else { &b[i..i] };
                let mut sub = Vec::new();
                i = string_at(b, i, pre, &mut sub)?;
            }
            b'#' => {
                while i < b.len() && b[i] != b'\n' { i += 1; }
            }
            b'(' | b'[' | b'{' => { depth += 1; i += 1; }
            b')' | b']' => { depth -= 1; i += 1; }
            b'}' if depth > 0 => { depth -= 1; i += 1; }
            b'}' | b'!' | b':' if depth == 0 && !(c == b'!' && i + 1 < b.len() && b[i + 1] == b'=') => {
                // the expression ends here; a trailing `=` (not `==`, `!=`, `<=`, `>=`) asks for its text
                let mut xe = i;
                while xe > start && matches!(b[xe - 1], b' ' | b'\t' | b'\n' | b'\r' | b'\x0c') { xe -= 1; }
                let mut de = None;
                if xe > start && b[xe - 1] == b'=' && !(xe >= start + 2 && matches!(b[xe - 2], b'=' | b'!' | b'<' | b'>')) {
                    de = Some(i as u32);
                    xe -= 1;
                } else {
                    xe = i;
                }
                let mut conv = -1;
                if c == b'!' {
                    i += 1;
                    let cs = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                    conv = match &b[cs..i] { b"s" => b's' as i32, b"r" => b'r' as i32, b"a" => b'a' as i32,
                                             _ => return err(cs, "f-string: invalid conversion character") };
                    if i >= b.len() || (b[i] != b':' && b[i] != b'}') { return err(i, "f-string: expecting '}'"); }
                }
                let mut spec = None;
                if i < b.len() && b[i] == b':' {
                    let ss = i + 1;
                    let mut sp = Vec::new();
                    let mut j = ss;
                    let mut lit = j;
                    loop {
                        if j >= b.len() { return err(j, "f-string: expecting '}'"); }
                        match b[j] {
                            x if x == q && (!triple || (j + 2 < b.len() && b[j + 1] == q && b[j + 2] == q)) =>
                                return err(j, "f-string: expecting '}'"),
                            b'{' => {
                                if j > lit { sp.push(FPart::Lit(lit as u32, j as u32, j as u32)); }
                                let (e, f) = field(b, j + 1, q, triple)?;
                                sp.push(f);
                                j = e;
                                lit = j;
                            }
                            b'}' => break,
                            b'\\' => j += 2,
                            b'\n' | b'\r' if !triple => return err(j, "f-string: expecting '}'"),
                            _ => j += 1,
                        }
                    }
                    if j > lit { sp.push(FPart::Lit(lit as u32, j as u32, j as u32)); }
                    spec = Some((ss as u32, sp));
                    i = j;
                }
                if i >= b.len() || b[i] != b'}' { return err(i, "f-string: expecting '}'"); }
                return Ok((i + 1, FPart::Field { s: start as u32, xe: xe as u32, de, conv, spec, e: i as u32 + 1 }));
            }
            _ => i += 1,
        }
    }
}

pub struct Lexed {
    pub toks: Vec<Tok>,
    pub norm: Vec<String>,
}

fn ident_byte(c: u8) -> bool { c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80 }

/// Tokens of src[start..end]; `inner`: inside brackets already (an f-string's expression: no NEWLINE / INDENT).
pub fn lex(src: &str, start: usize, end: usize, inner: bool) -> R<Lexed> {
    let b = &src.as_bytes()[..end];
    let mut toks: Vec<Tok> = Vec::with_capacity((end - start) / 4 + 8);
    let mut norm = Vec::new();
    let mut i = start;
    let mut parens: Vec<u8> = Vec::new();
    let mut indents: Vec<(u32, u32)> = vec![(0, 0)];
    let mut line_start = !inner;
    let mut line_has_tok = false;
    let push = |toks: &mut Vec<Tok>, k: K, s: usize, e: usize, op: &'static str| toks.push(Tok { k, s: s as u32, e: e as u32, op, n: 0 });
    loop {
        if line_start {
            line_start = false;
            let (mut col, mut alt) = (0u32, 0u32);
            let ls = i;
            while i < b.len() {
                match b[i] {
                    b' ' => { col += 1; alt += 1; }
                    b'\t' => { col = (col / 8 + 1) * 8; alt += 1; }
                    b'\x0c' => { col = 0; alt = 0; }
                    _ => break,
                }
                i += 1;
            }
            let blank = i >= b.len() || matches!(b[i], b'#' | b'\n' | b'\r');
            if !blank {
                let &(top, atop) = indents.last().unwrap();
                if col > top {
                    if alt <= atop { return err(ls, "inconsistent use of tabs and spaces in indentation"); }
                    indents.push((col, alt));
                    push(&mut toks, K::Indent, i, i, "");
                } else if col < top {
                    while indents.last().unwrap().0 > col {
                        indents.pop();
                        push(&mut toks, K::Dedent, i, i, "");
                    }
                    let &(t2, a2) = indents.last().unwrap();
                    if t2 != col { return err(i, "unindent does not match any outer indentation level"); }
                    if a2 != alt { return err(ls, "inconsistent use of tabs and spaces in indentation"); }
                } else if alt != atop {
                    return err(ls, "inconsistent use of tabs and spaces in indentation");
                }
            }
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\x0c') { i += 1; }
        if i >= b.len() { break; }
        let c = b[i];
        match c {
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' { i += 1; }
            }
            b'\n' | b'\r' => {
                let s = i;
                i += if c == b'\r' && i + 1 < b.len() && b[i + 1] == b'\n' { 2 } else { 1 };
                if parens.is_empty() && !inner {
                    if line_has_tok {
                        push(&mut toks, K::Newline, s, i, "");
                        line_has_tok = false;
                    }
                    line_start = true;
                }
            }
            b'\\' => {
                if i + 1 < b.len() && (b[i + 1] == b'\n' || b[i + 1] == b'\r') {
                    i += if b[i + 1] == b'\r' && i + 2 < b.len() && b[i + 2] == b'\n' { 3 } else { 2 };
                    if i >= b.len() { return err(i, "unexpected EOF while parsing"); }
                } else {
                    return err(i, "unexpected character after line continuation character");
                }
            }
            b'0'..=b'9' => {
                let s = i;
                i = number(b, i)?;
                push(&mut toks, K::Num, s, i, "");
                line_has_tok = true;
            }
            b'.' if i + 1 < b.len() && b[i + 1].is_ascii_digit() => {
                let s = i;
                i = number(b, i)?;
                push(&mut toks, K::Num, s, i, "");
                line_has_tok = true;
            }
            b'\'' | b'"' => {
                let s = i;
                let mut parts = Vec::new();
                i = string_at(b, i, b"", &mut parts)?;
                push(&mut toks, K::Str, s, i, "");
                line_has_tok = true;
            }
            c if ident_byte(c) => {
                let s = i;
                while i < b.len() && ident_byte(b[i]) { i += 1; }
                // the identifier may stop inside a UTF-8 sequence only at a char boundary: bytes >= 0x80 run together
                if i < b.len() && (b[i] == b'\'' || b[i] == b'"') && is_prefix(&b[s..i]) {
                    let mut parts = Vec::new();
                    i = string_at(b, i, &b[s..i], &mut parts)?;
                    push(&mut toks, K::Str, s, i, "");
                } else if b[s..i].is_ascii() {
                    push(&mut toks, K::Name, s, i, "");
                } else {
                    let n = match normalize_ident(&src[s..i]) { Some(n) => n, None => return err(s, "invalid character in identifier") };
                    toks.push(Tok { k: K::Name, s: s as u32, e: i as u32, op: "N", n: norm.len() as u32 });
                    norm.push(n);
                }
                line_has_tok = true;
            }
            _ => {
                let rest = &b[i..];
                let op = OPS3.iter().chain(OPS2.iter()).chain(OPS1.iter())
                    .find(|o| rest.starts_with(o.as_bytes())).copied();
                let op = match op { Some(o) => o, None => return err(i, "invalid character") };
                if op == "!" && !inner { return err(i, "invalid syntax"); }
                match op {
                    "(" | "[" | "{" => parens.push(op.as_bytes()[0]),
                    ")" | "]" | "}" => {
                        let want = match op { ")" => b'(', "]" => b'[', _ => b'{' };
                        match parens.pop() {
                            Some(p) if p == want => {}
                            None if inner => {}
                            _ => return err(i, "unmatched or mismatched closing bracket"),
                        }
                    }
                    _ => {}
                }
                push(&mut toks, K::Op, i, i + op.len(), op);
                i += op.len();
                line_has_tok = true;
            }
        }
    }
    if !parens.is_empty() && !inner { return err(b.len(), "unexpected EOF: a bracket is not closed"); }
    if !inner {
        if line_has_tok { push(&mut toks, K::Newline, b.len(), b.len(), ""); }
        while indents.len() > 1 {
            indents.pop();
            push(&mut toks, K::Dedent, b.len(), b.len(), "");
        }
    }
    push(&mut toks, K::End, b.len(), b.len(), "");
    Ok(Lexed { toks, norm })
}

fn digits(b: &[u8], mut i: usize, ok: fn(u8) -> bool) -> R<usize> {
    // digits with single underscores between them
    if i >= b.len() || !ok(b[i]) { return err(i, "invalid number literal"); }
    loop {
        while i < b.len() && ok(b[i]) { i += 1; }
        if i < b.len() && b[i] == b'_' {
            if i + 1 < b.len() && ok(b[i + 1]) { i += 1; continue; }
            return err(i, "invalid decimal literal");
        }
        return Ok(i);
    }
}

fn number(b: &[u8], s: usize) -> R<usize> {
    let mut i = s;
    if b[i] == b'0' && i + 1 < b.len() && matches!(b[i + 1], b'x' | b'X' | b'o' | b'O' | b'b' | b'B') {
        let ok: fn(u8) -> bool = match b[i + 1] {
            b'x' | b'X' => |c| c.is_ascii_hexdigit(),
            b'o' | b'O' => |c| (b'0'..=b'7').contains(&c),
            _ => |c| c == b'0' || c == b'1',
        };
        i += 2;
        if i < b.len() && b[i] == b'_' { i += 1; }
        i = digits(b, i, ok)?;
        if i < b.len() && ident_byte(b[i]) && !keyword_start(b, i) {
            return err(i, "invalid number literal");
        }
        return Ok(i);
    }
    let dec: fn(u8) -> bool = |c| c.is_ascii_digit();
    if b[i] != b'.' {
        let st = i;
        i = digits(b, i, dec)?;
        // a decimal integer may not start with 0 unless it is all zeros
        let whole = &b[st..i];
        let is_float = i < b.len() && matches!(b[i], b'.' | b'e' | b'E' | b'j' | b'J');
        if !is_float && whole[0] == b'0' && whole.iter().any(|c| *c != b'0' && *c != b'_') {
            return err(st, "leading zeros in decimal integer literals are not permitted");
        }
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i < b.len() && b[i].is_ascii_digit() { i = digits(b, i, dec)?; }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') { j += 1; }
        if j < b.len() && b[j].is_ascii_digit() {
            i = digits(b, j, dec)?;
        } else if !keyword_start(b, i) {
            return err(i, "invalid decimal literal");
        }
    }
    if i < b.len() && (b[i] == b'j' || b[i] == b'J') { i += 1; }
    if i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80) && !keyword_start(b, i) {
        return err(i, "invalid decimal literal");
    }
    Ok(i)
}

/// `1if x else y`, `0x1for`: CPython lets a keyword follow a number without a space
fn keyword_start(b: &[u8], i: usize) -> bool {
    const KW: &[&[u8]] = &[b"and", b"else", b"for", b"if", b"in", b"is", b"not", b"or"];
    KW.iter().any(|k| b[i..].starts_with(k))
}
