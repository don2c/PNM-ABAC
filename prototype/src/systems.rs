//! Systems under test.
//!   A   CPU-resident PDP (inputs copied to host, source interpreter, host transfer)
//!   B   transactional PIM model (store-level versions, global commit, host transfer)
//!   B+  B with per-key versions and striped locks
//!   C   PNM-ABAC v1 (store-level versions, no clock version, versioned capability,
//!       no terminal records, global commit lock, variable-work evaluation)
//!   C+  PNM-ABAC v2 (Algorithms 2-4)

use crate::policy::*;
use crate::sha256::{ct_eq, hmac_sha256};
use crate::state::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, Mutex, OnceLock, RwLockReadGuard};

/// External policy decision point used in place of the source interpreter by
/// configuration A when `Cfg::ext` is set. The prototype itself has no external
/// dependencies; an engine (e.g. Cedar) registers itself from a separate crate.
pub trait Pdp: Send + Sync {
    /// Engine name shown in result files.
    fn name(&self) -> String;
    /// Decision for compiled policy `c` on attributes `a`.
    fn decide(&self, c: &Compiled, a: &Attrs) -> bool;
    /// Bytes of policy text the host holds for `c` in the engine's own language.
    fn policy_bytes(&self, c: &Compiled) -> u64;
}

static PDP: OnceLock<Box<dyn Pdp>> = OnceLock::new();

pub fn register_pdp(p: Box<dyn Pdp>) {
    if PDP.set(p).is_err() {
        panic!("external PDP already registered");
    }
}
pub fn pdp() -> Option<&'static dyn Pdp> {
    PDP.get().map(|b| b.as_ref())
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    A,
    B,
    BPlus,
    C,
    CPlus,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Point {
    AfterEval,
    InCommit,
    AfterRevalidate,
    BeforeDeliver,
    AfterDeliver,
    AfterCommit,
    HostGap,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Act {
    Go,
    Crash,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Outcome {
    Released,
    Denied,
    Aborted,
    Rejected,
    Crashed,
}

#[derive(Clone, Debug)]
pub struct Cfg {
    pub kind: Kind,
    pub ct: bool,
    pub store_level: bool,
    pub rdm: bool,
    pub vclk: bool,
    pub stripes: usize,
    pub with_pi: bool,
    pub check_seq: bool,
    pub global_lock: bool,
    pub ext: bool,
    pub name: String,
}

impl Cfg {
    pub fn a() -> Cfg {
        Cfg { kind: Kind::A, ct: false, store_level: false, rdm: false, vclk: false, stripes: 1, with_pi: true, check_seq: false, global_lock: false, ext: false, name: "A (CPU-resident)".into() }
    }
    pub fn b() -> Cfg {
        Cfg { kind: Kind::B, ct: false, store_level: true, rdm: false, vclk: false, stripes: 1, with_pi: true, check_seq: false, global_lock: true, ext: false, name: "B (TxPIM)".into() }
    }
    pub fn bplus() -> Cfg {
        Cfg { kind: Kind::BPlus, ct: false, store_level: false, rdm: false, vclk: false, stripes: 64, with_pi: true, check_seq: false, global_lock: false, ext: false, name: "B+ (TxPIM, per-key)".into() }
    }
    pub fn c(with_pi: bool) -> Cfg {
        Cfg { kind: Kind::C, ct: false, store_level: true, rdm: true, vclk: false, stripes: 1, with_pi, check_seq: false, global_lock: true, ext: false,
              name: if with_pi { "C v1, Pi in Delta".into() } else { "C v1, Pi notin Delta".into() } }
    }
    pub fn cplus() -> Cfg {
        Cfg { kind: Kind::CPlus, ct: true, store_level: false, rdm: true, vclk: true, stripes: 64, with_pi: true, check_seq: true, global_lock: false, ext: false, name: "C+ (PNM v2)".into() }
    }
    /// A with the registered external PDP as its decision engine.
    pub fn a_ext() -> Cfg {
        let n = pdp().map(|p| p.name()).unwrap_or_else(|| "external".into());
        Cfg { ext: true, name: format!("A ({})", n), ..Cfg::a() }
    }
}

pub struct Ctx<'a> {
    pub hook: Option<&'a mut dyn FnMut(Point) -> Act>,
    pub buf: Vec<u8>,
    pub check_oracle: bool,
    pub stale: u64,
    pub count_bytes: bool,
    pub host_bytes: u64,
    pub near_bytes: u64,
    pub last_kappa: Option<[u8; 16]>,
}

impl<'a> Ctx<'a> {
    pub fn new() -> Ctx<'a> {
        Ctx { hook: None, buf: vec![0u8; OBJ_BYTES], check_oracle: false, stale: 0, count_bytes: false, host_bytes: 0, near_bytes: 0, last_kappa: None }
    }
    fn at(&mut self, p: Point) -> Act {
        match self.hook.as_mut() {
            Some(h) => h(p),
            None => Act::Go,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Handle {
    pub rid: u64,
    pub obj: u32,
    pub sess: u64,
    pub kappa: [u8; 16],
    pub versions: Vec<u64>, // v1 exposes S_read; v2 withholds it (empty)
}

#[derive(PartialEq, Clone, Copy)]
enum SlotState {
    Pending,
    Redeeming,
    Consumed,
    Aborted,
}

struct Slot {
    req: Request,
    keys: Vec<u32>,
    sread: Vec<u64>,
    flag: Arc<AtomicBool>,
    state: SlotState,
}

pub struct Sys {
    pub cfg: Cfg,
    pub st: Arc<State>,
    pub audit: Arc<AuditLog>,
    stripes: Stripes,
    global: Mutex<()>,
    pub rdm: Rdm,
    ver: UpdVerifier,
    issued: Vec<Mutex<HashSet<[u8; 16]>>>,
    slots: Mutex<HashMap<[u8; 16], Slot>>,
    pub n_aborts: AtomicU64,
}

macro_rules! hook {
    ($ctx:expr, $p:expr) => {
        if $ctx.at($p) == Act::Crash {
            return Outcome::Crashed;
        }
    };
}

pub fn kappa(rid: u64, obj: u32, sess: u64, sread: &[u64]) -> [u8; 16] {
    let mut m = Vec::with_capacity(20 + 8 * sread.len());
    m.extend_from_slice(&rid.to_le_bytes());
    m.extend_from_slice(&obj.to_le_bytes());
    m.extend_from_slice(&sess.to_le_bytes());
    for v in sread {
        m.extend_from_slice(&v.to_le_bytes());
    }
    let t = hmac_sha256(KEY_RCU, &m);
    let mut k = [0u8; 16];
    k.copy_from_slice(&t[..16]);
    k
}

impl Sys {
    pub fn new(cfg: Cfg, st: Arc<State>, audit: Arc<AuditLog>) -> Sys {
        let check_seq = cfg.check_seq;
        let stripes = Stripes::new(cfg.stripes);
        Sys {
            cfg,
            st,
            audit,
            stripes,
            global: Mutex::new(()),
            rdm: Rdm::new(),
            ver: UpdVerifier::new(check_seq),
            issued: (0..64).map(|_| Mutex::new(HashSet::new())).collect(),
            slots: Mutex::new(HashMap::new()),
            n_aborts: AtomicU64::new(0),
        }
    }

    fn map_key(&self, k: u32) -> u32 {
        if self.cfg.store_level {
            key(kind_of(k), 0)
        } else {
            k
        }
    }
    fn keys_for(&self, req: &Request, label: u64, delta: u8) -> Vec<u32> {
        let mut k: Vec<u32> = self.st.keys(req, label, delta, self.cfg.vclk).into_iter().map(|k| self.map_key(k)).collect();
        k.sort_unstable();
        k.dedup();
        k
    }
    fn versions(&self, keys: &[u32]) -> Vec<u64> {
        keys.iter().map(|&k| self.st.version(k, self.cfg.store_level)).collect()
    }
    fn first_issue(&self, k: &[u8; 16]) -> bool {
        self.issued[k[0] as usize % 64].lock().unwrap().insert(*k)
    }
    fn lock_shared(&self, keys: &[u32]) -> Vec<RwLockReadGuard<'_, ()>> {
        self.stripes.sorted(keys).into_iter().map(|s| self.stripes.locks[s].read().unwrap()).collect()
    }

    fn expose(&self, ctx: &mut Ctx, req: &Request) {
        if ctx.check_oracle && !self.st.oracle(req) {
            ctx.stale += 1;
        }
        let o = req.obj as usize % N_OBJ;
        let src = self.st.prd.mc_read(Requester::Rcu, PRD_BASE + (o * OBJ_BYTES) as u64, OBJ_BYTES).expect("osea");
        ctx.buf.copy_from_slice(src);
    }

    /// Update channel U followed by RDM.OnUpdate (Algorithm 4).
    /// Returns None if rejected, else number of pending entries flagged.
    pub fn update(&self, u: &Update) -> Option<usize> {
        if !self.ver.verify(u) {
            return None;
        }
        let k = self.map_key(State::key_of_update(u));
        let notify = |s: &Sys| if s.cfg.rdm { s.rdm.on_update(k) } else { 0 };
        let n = match self.cfg.kind {
            Kind::A => {
                self.st.apply(u);
                0
            }
            _ if self.cfg.global_lock => {
                let _g = self.global.lock().unwrap();
                self.st.apply(u);
                notify(self)
            }
            _ => {
                let s = self.stripes.of(k);
                let _w = self.stripes.locks[s].write().unwrap();
                self.st.apply(u);
                notify(self)
            }
        };
        Some(n)
    }

    /// Consistent read: certificate, keys, S_read, then attributes.
    fn evaluate(&self, req: &Request, ctx: &mut Ctx) -> Result<(bool, Vec<u32>, Vec<u64>), ()> {
        let st = &self.st;
        let l0 = st.label[req.obj as usize % N_OBJ].load(Acquire);
        let slot0 = st.policy_slot(label_type(l0) as usize);
        let comp = if self.cfg.with_pi { slot0.c.clone() } else { slot0.c_nopi.clone() };
        let keys = self.keys_for(req, l0, comp.delta);
        let sread = self.versions(&keys);
        let (a, l1) = st.attrs(req);
        let slot1 = st.policy_slot(label_type(l1) as usize);
        if l1 != l0 || !Arc::ptr_eq(&slot0, &slot1) {
            return Err(());
        }
        let d = if self.cfg.ct { eval_ct(&comp.padded, &a) } else { eval_fast(&comp.code, &a) };
        if ctx.count_bytes {
            let rec = |b: u8, sz: u64| if comp.delta & b != 0 { sz } else { 0 };
            ctx.host_bytes += 24 + 1; // request descriptor + status
            ctx.near_bytes += if self.cfg.ct {
                16 + 8 + 16 + 16 + 8 + 8 * keys.len() as u64 // full fetch of every class
            } else {
                rec(D_CR, 16) + rec(D_RV, 8) + rec(D_CN, 16) + 16 + rec(D_CLK, 8) + 8 * keys.len() as u64
            };
        }
        Ok((d, keys, sread))
    }

    pub fn execute(&self, req: &Request, ctx: &mut Ctx) -> Outcome {
        if req.obj as usize >= N_OBJ || req.cred as usize >= N_CRED {
            return Outcome::Rejected; // malformed
        }
        match self.cfg.kind {
            Kind::A => self.exec_a(req, ctx),
            Kind::B | Kind::BPlus => self.exec_b(req, ctx),
            Kind::C | Kind::CPlus => self.exec_c(req, ctx),
        }
    }

    fn exec_a(&self, req: &Request, ctx: &mut Ctx) -> Outcome {
        let (a, _) = self.st.attrs(req);
        let slot = self.st.policy_slot(a[F_OTYPE] as usize);
        let (d, pol_bytes) = if self.cfg.ext {
            let p = pdp().expect("no external PDP registered");
            (p.decide(&slot.c, &a), if ctx.count_bytes { p.policy_bytes(&slot.c) } else { 0 })
        } else {
            (interp(&slot.c.ast, &a), slot.c.source.len() as u64)
        };
        if ctx.count_bytes {
            ctx.host_bytes += 24 + 1 + 16 + 8 + 16 + 16 + 8 + pol_bytes;
        }
        hook!(ctx, Point::AfterEval);
        let k = kappa(req.rid, req.obj, req.sess, &[]);
        if !d {
            let _ = self.audit.append(&record(R_DENY, &k, req.rid), false);
            return Outcome::Denied;
        }
        if self.audit.append(&record(R_RELEASE, &k, req.rid), true).is_err() {
            return Outcome::Aborted;
        }
        hook!(ctx, Point::HostGap);
        self.expose(ctx, req);
        Outcome::Released
    }

    fn exec_b(&self, req: &Request, ctx: &mut Ctx) -> Outcome {
        let (d, keys, sread) = match self.evaluate(req, ctx) {
            Ok(x) => x,
            Err(_) => {
                self.n_aborts.fetch_add(1, Relaxed);
                return Outcome::Aborted;
            }
        };
        hook!(ctx, Point::AfterEval);
        let k = kappa(req.rid, req.obj, req.sess, &sread);
        if !d {
            let _ = self.audit.append(&record(R_DENY, &k, req.rid), false);
            return Outcome::Denied;
        }
        {
            let _g = if self.cfg.global_lock { Some(self.global.lock().unwrap()) } else { None };
            let _s = if self.cfg.global_lock { Vec::new() } else { self.lock_shared(&keys) };
            if self.versions(&keys) != sread {
                self.n_aborts.fetch_add(1, Relaxed);
                return Outcome::Aborted;
            }
            if self.audit.append(&record(R_RELEASE, &k, req.rid), true).is_err() {
                return Outcome::Aborted;
            }
        }
        hook!(ctx, Point::HostGap);
        self.expose(ctx, req);
        Outcome::Released
    }

    /// Algorithm 2 (C+) and its v1 counterpart (C).
    fn exec_c(&self, req: &Request, ctx: &mut Ctx) -> Outcome {
        let v2 = self.cfg.kind == Kind::CPlus;
        let (d, keys, sread) = match self.evaluate(req, ctx) {
            Ok(x) => x,
            Err(_) => {
                self.n_aborts.fetch_add(1, Relaxed);
                return Outcome::Aborted;
            }
        };
        hook!(ctx, Point::AfterEval);
        if !d {
            let k = kappa(req.rid, req.obj, req.sess, &sread);
            let _ = self.audit.append(&record(R_DENY, &k, req.rid), false);
            return Outcome::Denied;
        }
        let flag = Arc::new(AtomicBool::new(false));
        if self.cfg.rdm {
            self.rdm.register(&keys, &flag);
        }
        let out = (|| {
            let _g = if self.cfg.global_lock { Some(self.global.lock().unwrap()) } else { None };
            let _s = if self.cfg.global_lock { Vec::new() } else { self.lock_shared(&keys) };
            hook!(ctx, Point::InCommit);
            if self.versions(&keys) != sread || flag.load(Acquire) {
                self.n_aborts.fetch_add(1, Relaxed);
                return Outcome::Aborted;
            }
            hook!(ctx, Point::AfterRevalidate);
            let k = kappa(req.rid, req.obj, req.sess, &sread);
            if !self.first_issue(&k) {
                return Outcome::Rejected;
            }
            if self.audit.append(&record(R_RELEASE, &k, req.rid), true).is_err() {
                if v2 {
                    let _ = self.audit.append(&record(R_ABORT, &k, req.rid), true);
                }
                return Outcome::Aborted;
            }
            hook!(ctx, Point::BeforeDeliver);
            self.expose(ctx, req);
            ctx.last_kappa = Some(k);
            if ctx.count_bytes && !v2 {
                ctx.host_bytes += 16 + 8 * sread.len() as u64; // v1 returns capability and versions
            }
            hook!(ctx, Point::AfterDeliver);
            Outcome::Released
        })();
        if self.cfg.rdm {
            self.rdm.unregister(&keys, &flag);
        }
        if out == Outcome::Crashed {
            return out;
        }
        if ctx.at(Point::AfterCommit) == Act::Crash {
            return Outcome::Crashed;
        }
        out
    }

    /// Algorithm 3, Issue (deferred path). v1: release record at issue, versions exposed.
    pub fn issue(&self, req: &Request, ctx: &mut Ctx) -> Result<Handle, Outcome> {
        assert!(matches!(self.cfg.kind, Kind::C | Kind::CPlus));
        let v2 = self.cfg.kind == Kind::CPlus;
        let (d, keys, sread) = match self.evaluate(req, ctx) {
            Ok(x) => x,
            Err(_) => return Err(Outcome::Aborted),
        };
        if ctx.at(Point::AfterEval) == Act::Crash {
            return Err(Outcome::Crashed);
        }
        if !d {
            return Err(Outcome::Denied);
        }
        let flag = Arc::new(AtomicBool::new(false));
        if self.cfg.rdm {
            self.rdm.register(&keys, &flag);
        }
        let res = (|| {
            let _g = if self.cfg.global_lock { Some(self.global.lock().unwrap()) } else { None };
            let _s = if self.cfg.global_lock { Vec::new() } else { self.lock_shared(&keys) };
            if ctx.at(Point::InCommit) == Act::Crash {
                return Err(Outcome::Crashed);
            }
            if self.versions(&keys) != sread || flag.load(Acquire) {
                return Err(Outcome::Aborted);
            }
            if ctx.at(Point::AfterRevalidate) == Act::Crash {
                return Err(Outcome::Crashed);
            }
            let k = kappa(req.rid, req.obj, req.sess, &sread);
            if !self.first_issue(&k) {
                return Err(Outcome::Rejected);
            }
            let rt = if v2 { R_COMMIT } else { R_RELEASE };
            if self.audit.append(&record(rt, &k, req.rid), true).is_err() {
                if v2 {
                    let _ = self.audit.append(&record(R_ABORT, &k, req.rid), true);
                }
                return Err(Outcome::Aborted);
            }
            self.slots.lock().unwrap().insert(
                k,
                Slot { req: *req, keys: keys.clone(), sread: sread.clone(), flag: flag.clone(), state: SlotState::Pending },
            );
            Ok(Handle { rid: req.rid, obj: req.obj, sess: req.sess, kappa: k, versions: if v2 { Vec::new() } else { sread.clone() } })
        })();
        if res.is_err() && self.cfg.rdm {
            self.rdm.unregister(&keys, &flag);
        }
        if res.is_ok() && ctx.at(Point::AfterCommit) == Act::Crash {
            return Err(Outcome::Crashed);
        }
        res
    }

    /// Algorithm 3, Redeem.
    pub fn redeem(&self, h: &Handle, sess: u64, ctx: &mut Ctx) -> Outcome {
        let v2 = self.cfg.kind == Kind::CPlus;
        if v2 && !h.versions.is_empty() {
            return Outcome::Rejected; // v2 capabilities carry no version field
        }
        // claim the slot (one consumption per kappa)
        let (req, keys, sread, flag) = {
            let mut slots = self.slots.lock().unwrap();
            let s = match slots.get_mut(&h.kappa) {
                Some(s) => s,
                None => return Outcome::Rejected,
            };
            let vers: &[u64] = if v2 { &s.sread } else { &h.versions };
            let expect = kappa(h.rid, h.obj, h.sess, vers);
            if !ct_eq(&expect, &h.kappa) || sess != h.sess || s.req.rid != h.rid || s.req.obj != h.obj {
                return Outcome::Rejected;
            }
            if s.state != SlotState::Pending {
                return Outcome::Rejected;
            }
            s.state = SlotState::Redeeming;
            (s.req, s.keys.clone(), s.sread.clone(), s.flag.clone())
        };
        let finish = |st: SlotState| {
            if let Some(s) = self.slots.lock().unwrap().get_mut(&h.kappa) {
                s.state = st;
            }
        };
        let out = (|| {
            let _g = if self.cfg.global_lock { Some(self.global.lock().unwrap()) } else { None };
            let _s = if self.cfg.global_lock { Vec::new() } else { self.lock_shared(&keys) };
            if v2 {
                if flag.load(Acquire) || self.versions(&keys) != sread {
                    let _ = self.audit.append(&record(R_ABORT, &h.kappa, h.rid), true);
                    finish(SlotState::Aborted);
                    self.n_aborts.fetch_add(1, Relaxed);
                    return Outcome::Aborted;
                }
                if self.audit.append(&record(R_REDEEM, &h.kappa, h.rid), true).is_err() {
                    let _ = self.audit.append(&record(R_ABORT, &h.kappa, h.rid), true);
                    finish(SlotState::Aborted);
                    return Outcome::Aborted;
                }
            }
            if ctx.at(Point::BeforeDeliver) == Act::Crash {
                return Outcome::Crashed;
            }
            self.expose(ctx, &req);
            ctx.last_kappa = Some(h.kappa);
            finish(SlotState::Consumed);
            if ctx.at(Point::AfterDeliver) == Act::Crash {
                return Outcome::Crashed;
            }
            Outcome::Released
        })();
        if self.cfg.rdm && out != Outcome::Crashed {
            self.rdm.unregister(&keys, &flag);
        }
        out
    }

    /// Number of staged capabilities currently flagged by the RDM.
    pub fn pending_flagged(&self) -> Vec<(Request, bool)> {
        let s = self.slots.lock().unwrap();
        s.values().filter(|x| x.state == SlotState::Pending).map(|x| (x.req, x.flag.load(Acquire))).collect()
    }
    pub fn pending_handles(&self) -> Vec<Handle> {
        let s = self.slots.lock().unwrap();
        s.iter()
            .filter(|(_, x)| x.state == SlotState::Pending)
            .map(|(k, x)| Handle { rid: x.req.rid, obj: x.req.obj, sess: x.req.sess, kappa: *k, versions: if self.cfg.kind == Kind::CPlus { Vec::new() } else { x.sread.clone() } })
            .collect()
    }
    pub fn slot_keys(&self, k: &[u8; 16]) -> Option<Vec<u32>> {
        self.slots.lock().unwrap().get(k).map(|s| s.keys.clone())
    }
}

/// Grant-eligible request generator under the initial state.
pub fn grant_request(st: &State, r: &mut Rng, rid: u64) -> Request {
    // Prefer requests the oracle grants now; after 200 tries (e.g. clock outside
    // the shift window) accept a request that is eligible on role, dept and sensitivity.
    let mut tries = 0u32;
    loop {
        tries += 1;
        let c = r.below(N_CRED as u64) as usize;
        let cr = st.cred[c].load(Relaxed);
        if !(1..=3).contains(&(cr & 0xff)) || (st.revoked[c].load(Relaxed) == 1 && tries < 100_000) {
            continue;
        }
        let dept = (cr >> 8) & 0xff;
        // objects with matching dept and sens <= 3
        let o = r.below(N_OBJ as u64) as usize;
        let l = st.label[o].load(Relaxed);
        if label_dept(l) != dept || label_sens(l) > 3 {
            continue;
        }
        let req = Request { rid, cred: c as u32, obj: o as u32, purpose: 1 + r.below(2) as u8, sess: 7 };
        if tries > 200 || st.oracle(&req) {
            return req;
        }
    }
}

pub fn any_request(st: &State, r: &mut Rng, rid: u64) -> Request {
    if r.below(10) < 7 {
        return grant_request(st, r, rid);
    }
    Request { rid, cred: r.below(N_CRED as u64) as u32, obj: r.below(N_OBJ as u64) as u32, purpose: r.below(8) as u8, sess: 7 }
}
