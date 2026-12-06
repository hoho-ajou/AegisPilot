//! The syntax tree of a Python file, as Rust values (no Python objects): the node kinds and fields of Python's `ast`
//! module, so the analysis reads what `ast.parse` would give. Positions are byte offsets into the source (s..e);
//! `Src::line_col` turns one into the line and UTF-8 column `ast` reports.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ctx { Load, Store, Del }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op { Add, Sub, Mult, MatMult, Div, Mod, Pow, LShift, RShift, BitOr, BitXor, BitAnd, FloorDiv }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UOp { Invert, Not, UAdd, USub }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp { Eq, NotEq, Lt, LtE, Gt, GtE, Is, IsNot, In, NotIn }

#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    None,
    True,
    False,
    Ellipsis,
    /// an integer that fits; a larger one keeps its literal (digits, base prefix, no underscores)
    Int(i64),
    BigInt(String),
    Float(f64),
    Complex(f64),
    /// a lone surrogate (\ud800) cannot be in a Rust string: it is U+FFFD here
    Str(String),
    /// a string written with the u prefix (ast records kind='u')
    UStr(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub k: E,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub struct Comp {
    pub target: Expr,
    pub iter: Expr,
    pub ifs: Vec<Expr>,
    pub is_async: bool,
}

#[derive(Clone, Debug)]
pub struct Keyword {
    pub arg: Option<String>,
    pub value: Expr,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub enum E {
    BoolOp(bool, Vec<Expr>), // true = and
    NamedExpr(Box<Expr>, Box<Expr>),
    BinOp(Box<Expr>, Op, Box<Expr>),
    UnaryOp(UOp, Box<Expr>),
    Lambda(Box<Args>, Box<Expr>),
    IfExp(Box<Expr>, Box<Expr>, Box<Expr>), // test, body, orelse
    Dict(Vec<Option<Expr>>, Vec<Expr>),
    Set(Vec<Expr>),
    ListComp(Box<Expr>, Vec<Comp>),
    SetComp(Box<Expr>, Vec<Comp>),
    DictComp(Box<Expr>, Box<Expr>, Vec<Comp>),
    GeneratorExp(Box<Expr>, Vec<Comp>),
    Await(Box<Expr>),
    Yield(Option<Box<Expr>>),
    YieldFrom(Box<Expr>),
    Compare(Box<Expr>, Vec<Cmp>, Vec<Expr>),
    Call(Box<Expr>, Vec<Expr>, Vec<Keyword>),
    /// value, conversion (-1 none, 's' 'r' 'a' as their code), format spec (a JoinedStr)
    FormattedValue(Box<Expr>, i32, Option<Box<Expr>>),
    JoinedStr(Vec<Expr>),
    Constant(Const),
    Attribute(Box<Expr>, String, Ctx),
    Subscript(Box<Expr>, Box<Expr>, Ctx),
    Starred(Box<Expr>, Ctx),
    Name(String, Ctx),
    List(Vec<Expr>, Ctx),
    Tuple(Vec<Expr>, Ctx),
    Slice(Option<Box<Expr>>, Option<Box<Expr>>, Option<Box<Expr>>),
}

#[derive(Clone, Debug)]
pub struct Arg {
    pub name: String,
    pub annotation: Option<Expr>,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Args {
    pub posonly: Vec<Arg>,
    pub args: Vec<Arg>,
    pub vararg: Option<Arg>,
    pub kwonly: Vec<Arg>,
    pub kw_defaults: Vec<Option<Expr>>,
    pub kwarg: Option<Arg>,
    pub defaults: Vec<Expr>,
}

#[derive(Clone, Debug)]
pub struct Alias {
    pub name: String,
    pub asname: Option<String>,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub struct Handler {
    pub typ: Option<Expr>,
    pub name: Option<String>,
    pub body: Vec<Stmt>,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub struct WithItem {
    pub ctx: Expr,
    pub vars: Option<Expr>,
}

#[derive(Clone, Debug)]
pub enum TPK { TypeVar(Option<Box<Expr>>), ParamSpec, TypeVarTuple }

#[derive(Clone, Debug)]
pub struct TypeParam {
    pub k: TPK,
    pub name: String,
    pub default: Option<Expr>,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub struct Pattern {
    pub k: P,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub enum P {
    Value(Expr),
    Singleton(Const),
    Sequence(Vec<Pattern>),
    Mapping(Vec<Expr>, Vec<Pattern>, Option<String>),
    Class(Expr, Vec<Pattern>, Vec<String>, Vec<Pattern>),
    Star(Option<String>),
    As(Option<Box<Pattern>>, Option<String>),
    Or(Vec<Pattern>),
}

#[derive(Clone, Debug)]
pub struct Case {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct FuncDef {
    pub name: String,
    pub args: Args,
    pub body: Vec<Stmt>,
    pub decorators: Vec<Expr>,
    pub returns: Option<Expr>,
    pub type_params: Vec<TypeParam>,
    pub is_async: bool,
}

#[derive(Clone, Debug)]
pub struct ClassDef {
    pub name: String,
    pub bases: Vec<Expr>,
    pub keywords: Vec<Keyword>,
    pub body: Vec<Stmt>,
    pub decorators: Vec<Expr>,
    pub type_params: Vec<TypeParam>,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    pub k: S,
    pub s: u32,
    pub e: u32,
}

#[derive(Clone, Debug)]
pub enum S {
    FunctionDef(Box<FuncDef>),
    ClassDef(Box<ClassDef>),
    Return(Option<Expr>),
    Delete(Vec<Expr>),
    Assign(Vec<Expr>, Expr),
    TypeAlias(Expr, Vec<TypeParam>, Expr),
    AugAssign(Expr, Op, Expr),
    AnnAssign(Expr, Expr, Option<Expr>, bool),
    For { is_async: bool, target: Expr, iter: Expr, body: Vec<Stmt>, orelse: Vec<Stmt> },
    While(Expr, Vec<Stmt>, Vec<Stmt>),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    With { is_async: bool, items: Vec<WithItem>, body: Vec<Stmt> },
    Match(Expr, Vec<Case>),
    Raise(Option<Expr>, Option<Expr>),
    Try { body: Vec<Stmt>, handlers: Vec<Handler>, orelse: Vec<Stmt>, finalbody: Vec<Stmt>, star: bool },
    Assert(Expr, Option<Expr>),
    Import(Vec<Alias>),
    ImportFrom(Option<String>, Vec<Alias>, u32),
    Global(Vec<String>),
    Nonlocal(Vec<String>),
    Expr(Expr),
    Pass,
    Break,
    Continue,
}

/// the source and where its lines start, for positions
pub struct Src {
    pub lines: Vec<u32>,
}

impl Src {
    pub fn new(text: &str) -> Self {
        let b = text.as_bytes();
        let mut lines = vec![0u32];
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\n' => lines.push(i as u32 + 1),
                b'\r' => {
                    if i + 1 < b.len() && b[i + 1] == b'\n' { i += 1; }
                    lines.push(i as u32 + 1);
                }
                _ => {}
            }
            i += 1;
        }
        Src { lines }
    }

    /// (line from 1, column in UTF-8 bytes) of a byte offset
    pub fn line_col(&self, off: u32) -> (u32, u32) {
        let i = match self.lines.binary_search(&off) { Ok(i) => i, Err(i) => i - 1 };
        (i as u32 + 1, off - self.lines[i])
    }
}
