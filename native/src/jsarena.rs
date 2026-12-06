//! Reference cycles of one js_run. Scopes hold the functions made in them and functions hold their scope; lists and
//! objects can hold themselves; js_exact's closures hold their Env. Python's garbage collector frees such cycles; here
//! the containers that can be part of one are noted (weakly) when made, and emptied when the outermost js_run ends,
//! after which plain reference counting frees them. Dead entries are dropped as the lists grow, so a long run does not
//! keep the memory of containers already freed.
use crate::jsexact::{Env, JArr, XFn, X, XD};
use crate::jsval::{OMap, Scope, D, L, V};
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

struct Reg<T> {
    v: Vec<Weak<T>>,
    mark: usize,
}

impl<T> Default for Reg<T> {
    fn default() -> Self {
        Reg { v: vec![], mark: 4096 }
    }
}

impl<T> Reg<T> {
    fn add(&mut self, w: Weak<T>) {
        self.v.push(w);
        if self.v.len() >= self.mark {
            self.v.retain(|w| w.strong_count() > 0);
            self.mark = (self.v.len() * 2).max(4096);
        }
    }
    fn live(&mut self) -> Vec<Rc<T>> {
        std::mem::take(&mut self.v).into_iter().filter_map(|w| w.upgrade()).collect()
    }
}

#[derive(Default)]
struct Arena {
    scopes: Reg<Scope>,
    lists: Reg<RefCell<Vec<V>>>,
    dicts: Reg<RefCell<OMap<V>>>,
    xarr: Reg<JArr>,
    xdict: Reg<RefCell<OMap<X>>>,
    xfn: Reg<XFn>,
    envs: Reg<Env>,
}

thread_local! {
    static ARENA: RefCell<Arena> = RefCell::new(Arena::default());
    static RUNS: Cell<u32> = const { Cell::new(0) };
}

pub fn scope(parent: Option<Rc<Scope>>) -> Rc<Scope> {
    let s = Scope::new(parent);
    ARENA.with(|a| a.borrow_mut().scopes.add(Rc::downgrade(&s)));
    s
}

pub fn list(v: Vec<V>) -> L {
    let l = Rc::new(RefCell::new(v));
    ARENA.with(|a| a.borrow_mut().lists.add(Rc::downgrade(&l)));
    l
}

pub fn dict(m: OMap<V>) -> D {
    let d = Rc::new(RefCell::new(m));
    ARENA.with(|a| a.borrow_mut().dicts.add(Rc::downgrade(&d)));
    d
}

pub fn reg_xarr(a: &Rc<JArr>) {
    ARENA.with(|x| x.borrow_mut().xarr.add(Rc::downgrade(a)));
}

pub fn reg_xdict(d: &XD) {
    ARENA.with(|x| x.borrow_mut().xdict.add(Rc::downgrade(d)));
}

pub fn reg_xfn(f: &Rc<XFn>) {
    ARENA.with(|x| x.borrow_mut().xfn.add(Rc::downgrade(f)));
}

/// an Env a closure holds, and the Envs around it
pub fn reg_env_chain(e: &Rc<Env>) {
    let mut cur = Some(e.clone());
    while let Some(en) = cur {
        if en.reg.get() {
            return;
        }
        en.reg.set(true);
        ARENA.with(|x| x.borrow_mut().envs.add(Rc::downgrade(&en)));
        cur = en.parent.clone();
    }
}

/// a js_run starts
pub fn enter() {
    RUNS.with(|r| r.set(r.get() + 1));
}

/// a js_run ends: the outermost one empties every container still alive
pub fn leave() {
    let n = RUNS.with(|r| {
        let n = r.get().saturating_sub(1);
        r.set(n);
        n
    });
    if n > 0 {
        return;
    }
    let mut a = ARENA.with(|a| std::mem::take(&mut *a.borrow_mut()));
    // everything emptied first, the contents dropped after: no deep chains of drops, no borrow held while dropping
    let mut junk_v: Vec<Vec<V>> = vec![];
    let mut junk_m: Vec<OMap<V>> = vec![];
    let mut junk_x: Vec<Vec<X>> = vec![];
    let mut junk_xm: Vec<OMap<X>> = vec![];
    let mut junk_s = vec![];
    let mut junk_e = vec![];
    for s in a.scopes.live() {
        junk_s.push(std::mem::take(&mut *s.vars.borrow_mut()));
    }
    for l in a.lists.live() {
        junk_v.push(std::mem::take(&mut *l.borrow_mut()));
    }
    for d in a.dicts.live() {
        junk_m.push(std::mem::take(&mut *d.borrow_mut()));
    }
    for x in a.xarr.live() {
        junk_x.push(std::mem::take(&mut *x.items.borrow_mut()));
        if let Some(p) = x.props.borrow_mut().take() {
            junk_x.push(p.into_values().collect());
        }
    }
    for d in a.xdict.live() {
        junk_xm.push(std::mem::take(&mut *d.borrow_mut()));
    }
    for f in a.xfn.live() {
        junk_x.push(std::mem::take(&mut *f.props.borrow_mut()).into_iter().map(|p| p.1).collect());
        f.val.borrow_mut().take();
    }
    for e in a.envs.live() {
        junk_e.push(std::mem::take(&mut *e.vars.borrow_mut()));
    }
    drop((junk_v, junk_m, junk_x, junk_xm, junk_s, junk_e));
}
