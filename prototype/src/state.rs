//! Versioned stores, keys, stripe locks, authenticated update channel U,
//! audit log, emulated memory controller with the Protected Release Domain.

use crate::policy::*;
use crate::sha256::{ct_eq, hmac_sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, RwLock};

pub const N_CRED: usize = 400;
pub const N_PAT: usize = 500;
pub const N_OBJ: usize = 2048;
pub const N_TYPE: usize = 8;
pub const OBJ_BYTES: usize = 4096;

// ---------------------------------------------------------------- keys
pub const K_PI: u32 = 0;
pub const K_CN: u32 = 1;
pub const K_RV: u32 = 2;
pub const K_CR: u32 = 3;
pub const K_OBJ: u32 = 4;
pub const K_CLK: u32 = 5;
pub fn key(kind: u32, idx: u32) -> u32 {
    (kind << 24) | idx
}
pub fn kind_of(k: u32) -> u32 {
    k >> 24
}
pub fn idx_of(k: u32) -> u32 {
    k & 0xff_ffff
}

// ---------------------------------------------------------------- request
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub rid: u64,
    pub cred: u32,
    pub obj: u32,
    pub purpose: u8,
    pub sess: u64,
}

// ---------------------------------------------------------------- policy library
pub fn policy_for_type(t: usize) -> String {
    BASE_POLICY.replace("(type-eq 0)", &format!("(type-eq {})", t))
}
pub fn deny_policy_for_type(t: usize) -> String {
    // decision-reversing replacement: requires a role nobody in the grant set holds
    policy_for_type(t).replace("(role-in 1 2 3)", "(role-in 9)")
}

pub struct PolicySlot {
    pub c: Arc<Compiled>,      // certificate with Pi
    pub c_nopi: Arc<Compiled>, // v1 certificate without Pi
}

// ---------------------------------------------------------------- packing
pub fn pack_cred(role: u64, dept: u64) -> u64 {
    role | (dept << 8)
}
pub fn pack_label(otype: u64, dept: u64, sens: u64, patient: u64) -> u64 {
    otype | (dept << 8) | (sens << 16) | (patient << 24)
}
pub fn label_type(l: u64) -> u64 {
    l & 0xff
}
pub fn label_dept(l: u64) -> u64 {
    (l >> 8) & 0xff
}
pub fn label_sens(l: u64) -> u64 {
    (l >> 16) & 0xff
}
pub fn label_patient(l: u64) -> u64 {
    (l >> 24) & 0xffff
}
pub fn pack_consent(mask: u64, emerg: u64) -> u64 {
    mask | (emerg << 32)
}

// ---------------------------------------------------------------- stores
pub struct State {
    pub cred: Vec<AtomicU64>,
    pub revoked: Vec<AtomicU64>,
    pub consent: Vec<AtomicU64>,
    pub label: Vec<AtomicU64>,
    pub clock: AtomicU64,
    pub policy: Vec<RwLock<Arc<PolicySlot>>>,
    pub library: Vec<String>,
    // per-key versions
    pub v_pi: Vec<AtomicU64>,
    pub v_cn: Vec<AtomicU64>,
    pub v_rv: Vec<AtomicU64>,
    pub v_cr: Vec<AtomicU64>,
    pub v_obj: Vec<AtomicU64>,
    pub v_clk: AtomicU64,
    // store-level versions
    pub v_store: [AtomicU64; 6],
    pub prd: Prd,
}

fn atomics(n: usize, v: u64) -> Vec<AtomicU64> {
    (0..n).map(|_| AtomicU64::new(v)).collect()
}

impl State {
    pub fn new(seed: u64, policy_src: Option<&str>) -> State {
        let mut r = Rng(seed | 1);
        let cred = (0..N_CRED).map(|c| AtomicU64::new(pack_cred((c % 6) as u64, (c % 8) as u64))).collect();
        let revoked = (0..N_CRED).map(|_| AtomicU64::new((r.below(50) == 0) as u64)).collect();
        let consent = (0..N_PAT)
            .map(|_| AtomicU64::new(pack_consent(if r.below(10) == 0 { 0b0010 } else { 0b0110 }, 0)))
            .collect();
        let label = (0..N_OBJ)
            .map(|o| {
                AtomicU64::new(pack_label((o % 8) as u64, ((o / 8) % 8) as u64, (o % 5) as u64, (o % N_PAT) as u64))
            })
            .collect();
        let mut library: Vec<String> = Vec::new();
        for t in 0..N_TYPE {
            library.push(policy_src.map(|s| s.replace("(type-eq 0)", &format!("(type-eq {})", t))).unwrap_or(policy_for_type(t)));
        }
        for t in 0..N_TYPE {
            library.push(deny_policy_for_type(t));
        }
        let policy = (0..N_TYPE)
            .map(|t| {
                RwLock::new(Arc::new(PolicySlot {
                    c: Arc::new(compile(&library[t]).expect("policy")),
                    c_nopi: Arc::new(compile_opts(&library[t], false).expect("policy")),
                }))
            })
            .collect();
        // non-zero, object-specific bytes so any leak of protected bytes is detectable
        let salt = r.next() as u8;
        let payload: Vec<u8> = (0..N_OBJ * OBJ_BYTES).map(|i| ((i as u32).wrapping_mul(31).wrapping_add(salt as u32 * 7) as u8) | 1).collect();
        State {
            cred,
            revoked,
            consent,
            label,
            clock: AtomicU64::new(600),
            policy,
            library,
            v_pi: atomics(N_TYPE, 1),
            v_cn: atomics(N_PAT, 1),
            v_rv: atomics(N_CRED, 1),
            v_cr: atomics(N_CRED, 1),
            v_obj: atomics(N_OBJ, 1),
            v_clk: AtomicU64::new(1),
            v_store: [
                AtomicU64::new(1),
                AtomicU64::new(1),
                AtomicU64::new(1),
                AtomicU64::new(1),
                AtomicU64::new(1),
                AtomicU64::new(1),
            ],
            prd: Prd::new(payload),
        }
    }

    pub fn version(&self, k: u32, store_level: bool) -> u64 {
        let kind = kind_of(k);
        if store_level {
            return self.v_store[kind as usize].load(Acquire);
        }
        let i = idx_of(k) as usize;
        match kind {
            K_PI => self.v_pi[i].load(Acquire),
            K_CN => self.v_cn[i].load(Acquire),
            K_RV => self.v_rv[i].load(Acquire),
            K_CR => self.v_cr[i].load(Acquire),
            K_OBJ => self.v_obj[i].load(Acquire),
            _ => self.v_clk.load(Acquire),
        }
    }

    fn bump(&self, k: u32) {
        let i = idx_of(k) as usize;
        match kind_of(k) {
            K_PI => self.v_pi[i].fetch_add(1, Release),
            K_CN => self.v_cn[i].fetch_add(1, Release),
            K_RV => self.v_rv[i].fetch_add(1, Release),
            K_CR => self.v_cr[i].fetch_add(1, Release),
            K_OBJ => self.v_obj[i].fetch_add(1, Release),
            _ => self.v_clk.fetch_add(1, Release),
        };
        self.v_store[kind_of(k) as usize].fetch_add(1, Release);
    }

    pub fn policy_slot(&self, t: usize) -> Arc<PolicySlot> {
        self.policy[t % N_TYPE].read().unwrap().clone()
    }

    /// Full attribute fetch (all key classes).
    pub fn attrs(&self, req: &Request) -> (Attrs, u64) {
        let c = req.cred as usize % N_CRED;
        let o = req.obj as usize % N_OBJ;
        let l = self.label[o].load(Relaxed);
        let p = label_patient(l) as usize % N_PAT;
        let cr = self.cred[c].load(Relaxed);
        let cn = self.consent[p].load(Relaxed);
        let mut a = [0u64; NF];
        a[F_ROLE] = cr & 0xff;
        a[F_CDEPT] = (cr >> 8) & 0xff;
        a[F_ODEPT] = label_dept(l);
        a[F_SENS] = label_sens(l);
        a[F_PURPOSE] = req.purpose as u64;
        a[F_CONSENT] = cn & 0xffff_ffff;
        a[F_EMERG] = cn >> 32;
        a[F_REVOKED] = self.revoked[c].load(Relaxed);
        a[F_CLOCK] = self.clock.load(Relaxed);
        a[F_OTYPE] = label_type(l);
        (a, l)
    }

    /// Oracle: currently bound source policy on current stores and clock.
    pub fn oracle(&self, req: &Request) -> bool {
        let (a, _) = self.attrs(req);
        let slot = self.policy_slot(a[F_OTYPE] as usize);
        interp(&slot.c.ast, &a)
    }

    /// Keys of request r for certificate delta plus v_o (and CLK when versioned).
    pub fn keys(&self, req: &Request, label: u64, delta: u8, with_clk: bool) -> Vec<u32> {
        let mut k = Vec::with_capacity(6);
        if delta & D_PI != 0 {
            k.push(key(K_PI, label_type(label) as u32));
        }
        if delta & D_CN != 0 {
            k.push(key(K_CN, label_patient(label) as u32 % N_PAT as u32));
        }
        if delta & D_RV != 0 {
            k.push(key(K_RV, req.cred % N_CRED as u32));
        }
        if delta & D_CR != 0 {
            k.push(key(K_CR, req.cred % N_CRED as u32));
        }
        k.push(key(K_OBJ, req.obj % N_OBJ as u32));
        if with_clk && delta & D_CLK != 0 {
            k.push(key(K_CLK, 0));
        }
        k
    }

    /// Apply a verified update and bump exactly one key. Returns the key.
    pub fn apply(&self, u: &Update) -> u32 {
        let i = u.idx as usize;
        let k = match u.kind {
            UpdKind::Consent => {
                self.consent[i % N_PAT].store(u.value, Relaxed);
                key(K_CN, (i % N_PAT) as u32)
            }
            UpdKind::Revoke => {
                self.revoked[i % N_CRED].store(u.value, Relaxed);
                key(K_RV, (i % N_CRED) as u32)
            }
            UpdKind::CredAttr => {
                self.cred[i % N_CRED].store(u.value, Relaxed);
                key(K_CR, (i % N_CRED) as u32)
            }
            UpdKind::Policy => {
                let src = &self.library[u.value as usize % self.library.len()];
                let slot = Arc::new(PolicySlot {
                    c: Arc::new(compile(src).expect("library policy")),
                    c_nopi: Arc::new(compile_opts(src, false).expect("library policy")),
                });
                *self.policy[i % N_TYPE].write().unwrap() = slot;
                key(K_PI, (i % N_TYPE) as u32)
            }
            UpdKind::Relabel => {
                self.label[i % N_OBJ].store(u.value, Relaxed);
                key(K_OBJ, (i % N_OBJ) as u32)
            }
            UpdKind::Clock => {
                self.clock.store(u.value, Relaxed);
                key(K_CLK, 0)
            }
        };
        self.bump(k);
        k
    }

    pub fn key_of_update(u: &Update) -> u32 {
        let i = u.idx as usize;
        match u.kind {
            UpdKind::Consent => key(K_CN, (i % N_PAT) as u32),
            UpdKind::Revoke => key(K_RV, (i % N_CRED) as u32),
            UpdKind::CredAttr => key(K_CR, (i % N_CRED) as u32),
            UpdKind::Policy => key(K_PI, (i % N_TYPE) as u32),
            UpdKind::Relabel => key(K_OBJ, (i % N_OBJ) as u32),
            UpdKind::Clock => key(K_CLK, 0),
        }
    }
}

// ---------------------------------------------------------------- update channel U
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UpdKind {
    Consent,
    Revoke,
    CredAttr,
    Policy,
    Relabel,
    Clock,
}

#[derive(Clone, Copy, Debug)]
pub struct Update {
    pub kind: UpdKind,
    pub idx: u32,
    pub value: u64,
    pub seq: u64,
    pub tag: [u8; 16],
}

pub const KEY_U: &[u8] = b"pnm-abac update channel key (emulated TCB secret)";
pub const KEY_RCU: &[u8] = b"pnm-abac RCU capability key (emulated TCB secret)";

pub fn upd_bytes(kind: UpdKind, idx: u32, value: u64, seq: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(24);
    m.push(kind as u8);
    m.extend_from_slice(&idx.to_le_bytes());
    m.extend_from_slice(&value.to_le_bytes());
    m.extend_from_slice(&seq.to_le_bytes());
    m
}

/// Trusted update source (the administrator side of U).
pub struct UpdSource {
    seq: AtomicU64,
}
impl UpdSource {
    pub fn new() -> Self {
        UpdSource { seq: AtomicU64::new(0) }
    }
    pub fn make(&self, kind: UpdKind, idx: u32, value: u64) -> Update {
        let seq = self.seq.fetch_add(1, SeqCst) + 1;
        let t = hmac_sha256(KEY_U, &upd_bytes(kind, idx, value, seq));
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&t[..16]);
        Update { kind, idx, value, seq, tag }
    }
}

/// Receiver-side check. `check_seq=false` models v1 and the baselines.
pub struct UpdVerifier {
    pub check_seq: bool,
    last: Mutex<u64>,
}
impl UpdVerifier {
    pub fn new(check_seq: bool) -> Self {
        UpdVerifier { check_seq, last: Mutex::new(0) }
    }
    pub fn verify(&self, u: &Update) -> bool {
        let t = hmac_sha256(KEY_U, &upd_bytes(u.kind, u.idx, u.value, u.seq));
        if !ct_eq(&t[..16], &u.tag) {
            return false;
        }
        if self.check_seq {
            let mut l = self.last.lock().unwrap();
            if u.seq <= *l {
                return false;
            }
            *l = u.seq;
        }
        true
    }
}

// ---------------------------------------------------------------- stripes
pub struct Stripes {
    pub locks: Vec<RwLock<()>>,
}
impl Stripes {
    pub fn new(n: usize) -> Self {
        Stripes { locks: (0..n.max(1)).map(|_| RwLock::new(())).collect() }
    }
    pub fn of(&self, k: u32) -> usize {
        let h = (k as u64).wrapping_mul(0x9E3779B97F4A7C15) >> 32;
        (h as usize) % self.locks.len()
    }
    pub fn sorted(&self, keys: &[u32]) -> Vec<usize> {
        let mut s: Vec<usize> = keys.iter().map(|&k| self.of(k)).collect();
        s.sort_unstable();
        s.dedup();
        s
    }
}

// ---------------------------------------------------------------- RDM registry
pub struct Rdm {
    shards: Vec<Mutex<HashMap<u32, Vec<Arc<AtomicBool>>>>>,
}
impl Rdm {
    pub fn new() -> Self {
        Rdm { shards: (0..64).map(|_| Mutex::new(HashMap::new())).collect() }
    }
    fn shard(&self, k: u32) -> usize {
        ((k as u64).wrapping_mul(0x9E3779B97F4A7C15) >> 40) as usize % 64
    }
    pub fn register(&self, keys: &[u32], f: &Arc<AtomicBool>) {
        for &k in keys {
            self.shards[self.shard(k)].lock().unwrap().entry(k).or_default().push(f.clone());
        }
    }
    pub fn unregister(&self, keys: &[u32], f: &Arc<AtomicBool>) {
        for &k in keys {
            let mut s = self.shards[self.shard(k)].lock().unwrap();
            if let Some(v) = s.get_mut(&k) {
                if let Some(p) = v.iter().position(|x| Arc::ptr_eq(x, f)) {
                    v.swap_remove(p);
                }
                if v.is_empty() {
                    s.remove(&k);
                }
            }
        }
    }
    /// Flag every pending transaction or staged capability whose key set holds k.
    pub fn on_update(&self, k: u32) -> usize {
        let s = self.shards[self.shard(k)].lock().unwrap();
        let mut n = 0;
        if let Some(v) = s.get(&k) {
            for f in v {
                if !f.swap(true, AcqRel) {
                    n += 1;
                }
            }
        }
        n
    }
}

// ---------------------------------------------------------------- PRD + memory controller
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Requester {
    Cpu,
    Dma,
    Rcu,
}
pub const PRD_BASE: u64 = 0x4000_0000;
pub const STORE_BASE: u64 = 0x8000_0000;
pub const STORE_LEN: u64 = 0x0100_0000;
pub const APERTURE_BASE: u64 = 0xA000_0000;
pub const APERTURE_LEN: u64 = 0x0001_0000;

pub struct Prd {
    mem: Vec<u8>,
}
impl Prd {
    pub fn new(mem: Vec<u8>) -> Self {
        Prd { mem }
    }
    pub fn len(&self) -> u64 {
        self.mem.len() as u64
    }
    /// Emulated memory-controller read. Only the RCU (via OSEA) may read PRD.
    pub fn mc_read(&self, who: Requester, addr: u64, len: usize) -> Result<&[u8], ()> {
        if addr >= PRD_BASE && addr < PRD_BASE + self.len() {
            if who != Requester::Rcu {
                return Err(());
            }
            let off = (addr - PRD_BASE) as usize;
            if off + len > self.mem.len() {
                return Err(());
            }
            return Ok(&self.mem[off..off + len]);
        }
        Err(()) // unmapped
    }
    /// Emulated write path: PRD, versioned-store region and aperture are not host-writable.
    pub fn mc_write(&self, who: Requester, addr: u64, _len: usize) -> Result<(), ()> {
        let in_prd = addr >= PRD_BASE && addr < PRD_BASE + self.len();
        let in_store = addr >= STORE_BASE && addr < STORE_BASE + STORE_LEN;
        let in_ap = addr >= APERTURE_BASE && addr < APERTURE_BASE + APERTURE_LEN;
        if (in_prd || in_store || in_ap) && who != Requester::Rcu {
            return Err(());
        }
        Err(()) // host memory is outside this model
    }
    pub fn object(&self, o: usize) -> &[u8] {
        &self.mem[o * OBJ_BYTES..(o + 1) * OBJ_BYTES]
    }
}

// ---------------------------------------------------------------- audit log
pub const R_RELEASE: u8 = 1;
pub const R_COMMIT: u8 = 2;
pub const R_REDEEM: u8 = 3;
pub const R_ABORT: u8 = 4;
pub const R_RECOVERY_ABORT: u8 = 5;
pub const R_DENY: u8 = 6;
pub const REC_LEN: usize = 32;

pub fn record(t: u8, kappa: &[u8; 16], rid: u64) -> [u8; REC_LEN] {
    let mut r = [0u8; REC_LEN];
    r[0] = t;
    r[1..17].copy_from_slice(kappa);
    r[17..25].copy_from_slice(&rid.to_le_bytes());
    r[31] = 0xA5; // record trailer
    r
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AuditMode {
    NoSync,
    Fsync,
    Group,
    Volatile,
}

struct GroupState {
    buf: Vec<u8>,
    next: u64,
    durable: u64,
    syncing: bool,
}

pub struct VolDev {
    pub cache: Vec<[u8; REC_LEN]>,
    pub durable: Vec<[u8; REC_LEN]>,
    pub syncs: u64,
    pub fail_sync_no: u64, // 1-based index of the sync that fails, 0 = never
}

pub struct AuditLog {
    pub mode: AuditMode,
    file: Option<Mutex<File>>,
    group: Option<(Mutex<GroupState>, Condvar, Mutex<File>)>,
    pub vol: Mutex<VolDev>,
    pub records: AtomicU64,
    pub syncs: AtomicU64,
}

impl AuditLog {
    pub fn new(mode: AuditMode, path: Option<&str>) -> Self {
        let open = |p: &str| OpenOptions::new().create(true).append(true).open(p).expect("audit file");
        let file = if mode == AuditMode::Fsync { Some(Mutex::new(open(path.expect("path")))) } else { None };
        let group = if mode == AuditMode::Group {
            Some((
                Mutex::new(GroupState { buf: Vec::new(), next: 0, durable: 0, syncing: false }),
                Condvar::new(),
                Mutex::new(open(path.expect("path"))),
            ))
        } else {
            None
        };
        AuditLog {
            mode,
            file,
            group,
            vol: Mutex::new(VolDev { cache: Vec::new(), durable: Vec::new(), syncs: 0, fail_sync_no: 0 }),
            records: AtomicU64::new(0),
            syncs: AtomicU64::new(0),
        }
    }

    /// Append; if `durable`, return only after the record is durable.
    pub fn append(&self, rec: &[u8; REC_LEN], durable: bool) -> Result<(), ()> {
        self.records.fetch_add(1, Relaxed);
        match self.mode {
            AuditMode::NoSync => Ok(()),
            AuditMode::Fsync => {
                let mut f = self.file.as_ref().unwrap().lock().unwrap();
                f.write_all(rec).map_err(|_| ())?;
                if durable {
                    f.sync_data().map_err(|_| ())?;
                    self.syncs.fetch_add(1, Relaxed);
                }
                Ok(())
            }
            AuditMode::Group => {
                let (m, cv, f) = self.group.as_ref().unwrap();
                let mut g = m.lock().unwrap();
                g.buf.extend_from_slice(rec);
                g.next += 1;
                let mine = g.next;
                if !durable {
                    return Ok(());
                }
                loop {
                    if g.durable >= mine {
                        return Ok(());
                    }
                    if !g.syncing {
                        g.syncing = true;
                        let batch = std::mem::take(&mut g.buf);
                        let upto = g.next;
                        drop(g);
                        let res = {
                            let mut file = f.lock().unwrap();
                            file.write_all(&batch).and_then(|_| file.sync_data())
                        };
                        self.syncs.fetch_add(1, Relaxed);
                        g = m.lock().unwrap();
                        g.syncing = false;
                        if res.is_ok() {
                            g.durable = upto;
                        }
                        cv.notify_all();
                        if res.is_err() {
                            return Err(());
                        }
                    } else {
                        g = cv.wait(g).unwrap();
                    }
                }
            }
            AuditMode::Volatile => {
                let mut v = self.vol.lock().unwrap();
                v.cache.push(*rec);
                if durable {
                    v.syncs += 1;
                    self.syncs.fetch_add(1, Relaxed);
                    if v.fail_sync_no != 0 && v.syncs == v.fail_sync_no {
                        // failed sync: the cached record stays volatile
                        return Err(());
                    }
                    let c = std::mem::take(&mut v.cache);
                    v.durable.extend(c);
                }
                Ok(())
            }
        }
    }

    pub fn power_loss(&self) {
        self.vol.lock().unwrap().cache.clear();
    }
    pub fn durable_records(&self) -> Vec<[u8; REC_LEN]> {
        let v = self.vol.lock().unwrap();
        v.durable.clone()
    }
}

/// Recovery rule: every COMMIT without a terminal record gets RECOVERY_ABORT.
/// Returns the recovered log.
pub fn recover(mut recs: Vec<[u8; REC_LEN]>) -> Vec<[u8; REC_LEN]> {
    let mut commit: HashMap<[u8; 16], u64> = HashMap::new();
    let mut terminal: std::collections::HashSet<[u8; 16]> = Default::default();
    for r in &recs {
        let mut k = [0u8; 16];
        k.copy_from_slice(&r[1..17]);
        match r[0] {
            R_COMMIT => {
                commit.insert(k, u64::from_le_bytes(r[17..25].try_into().unwrap()));
            }
            R_RELEASE | R_REDEEM | R_ABORT | R_RECOVERY_ABORT => {
                terminal.insert(k);
            }
            _ => {}
        }
    }
    let mut add = Vec::new();
    for (k, rid) in commit {
        if !terminal.contains(&k) {
            add.push(record(R_RECOVERY_ABORT, &k, rid));
        }
    }
    add.sort();
    recs.extend(add);
    recs
}

pub fn parse_records(bytes: &[u8]) -> Vec<[u8; REC_LEN]> {
    bytes
        .chunks_exact(REC_LEN)
        .filter(|c| c[31] == 0xA5)
        .map(|c| {
            let mut r = [0u8; REC_LEN];
            r.copy_from_slice(c);
            r
        })
        .collect()
}
