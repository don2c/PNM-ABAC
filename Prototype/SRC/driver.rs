//! Experiment driver. Every number written to results/ is measured by this program.
use crate::policy::*;
use crate::state::*;
use crate::systems::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- args / io
fn q(s: &str) -> String {
    if s.contains(',') || s.contains('"') { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}
struct Args {
    out: String,
    quick: bool,
    threads: Vec<usize>,
    runs: usize,
    secs: f64,
    seed: u64,
    systems: Vec<String>,
    rest: Vec<String>,
}

fn args(v: Vec<String>) -> (String, Args) {
    let cmd = v.get(1).cloned().unwrap_or_else(|| "help".into());
    let mut a = Args { out: "results".into(), quick: false, threads: vec![1, 2, 4, 8, 16], runs: 10, secs: 3.0, seed: 20261216, systems: vec![], rest: vec![] };
    let mut i = 2;
    while i < v.len() {
        match v[i].as_str() {
            "--out" => {
                a.out = v[i + 1].clone();
                i += 1
            }
            "--quick" => a.quick = true,
            "--threads" => {
                a.threads = v[i + 1].split(',').map(|x| x.parse().unwrap()).collect();
                i += 1
            }
            "--runs" => {
                a.runs = v[i + 1].parse().unwrap();
                i += 1
            }
            "--secs" => {
                a.secs = v[i + 1].parse().unwrap();
                i += 1
            }
            "--seed" => {
                a.seed = v[i + 1].parse().unwrap();
                i += 1
            }
            "--systems" => {
                a.systems = v[i + 1].split(',').map(String::from).collect();
                i += 1
            }
            x => a.rest.push(x.to_string()),
        }
        i += 1;
    }
    (cmd, a)
}

fn write_csv(a: &Args, name: &str, header: &str, rows: &[String]) {
    fs::create_dir_all(&a.out).unwrap();
    let p = format!("{}/{}", a.out, name);
    let mut f = fs::File::create(&p).unwrap();
    writeln!(f, "{}", header).unwrap();
    for r in rows {
        writeln!(f, "{}", r).unwrap();
    }
    eprintln!("  wrote {} ({} rows)", p, rows.len());
}

fn new_sys(cfg: Cfg, seed: u64, policy: Option<&str>, audit: AuditMode, path: Option<&str>) -> Arc<Sys> {
    let st = Arc::new(State::new(seed, policy));
    let au = Arc::new(AuditLog::new(audit, path));
    Arc::new(Sys::new(cfg, st, au))
}

fn tmp_path(a: &Args, tag: &str) -> String {
    let d = format!("{}/tmp", a.out);
    fs::create_dir_all(&d).unwrap();
    let p = format!("{}/{}.log", d, tag);
    let _ = fs::remove_file(&p);
    p
}

fn shuffle<T>(v: &mut Vec<T>, r: &mut Rng) {
    for i in (1..v.len()).rev() {
        let j = r.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
}

// ---------------------------------------------------------------- system catalogue
fn cfg_by_name(n: &str) -> Cfg {
    match n {
        "A" => Cfg::a(),
        "A-ext" => Cfg::a_ext(),
        "B" => Cfg::b(),
        "B+" => Cfg::bplus(),
        "C-nopi" => Cfg::c(false),
        "C" => Cfg::c(true),
        "C+" => Cfg::cplus(),
        "C+noCT" => Cfg { ct: false, name: "C+ without CT eval.".into(), ..Cfg::cplus() },
        "C+store" => Cfg { store_level: true, name: "C+ store-level keys".into(), ..Cfg::cplus() },
        "C+noRDM" => Cfg { rdm: false, name: "C+ without RDM".into(), ..Cfg::cplus() },
        "C+noCLK" => Cfg { vclk: false, name: "C+ without v_CLK".into(), ..Cfg::cplus() },
        "C+1stripe" => Cfg { stripes: 1, name: "C+ one stripe".into(), ..Cfg::cplus() },
        _ => panic!("unknown system {}", n),
    }
}

/// System list for an experiment: the paper's default, or `--systems` if given.
/// A name ending in ":d" selects the deferred path (C+ only).
fn pick(a: &Args, default: Vec<(&'static str, bool, &'static str)>) -> Vec<(String, bool, String)> {
    if a.systems.is_empty() {
        return default.into_iter().map(|(s, d, l)| (s.to_string(), d, l.to_string())).collect();
    }
    a.systems
        .iter()
        .map(|n| {
            let (sn, d) = match n.strip_suffix(":d") {
                Some(b) => (b.to_string(), true),
                None => (n.clone(), false),
            };
            let label = format!("{}{}", cfg_by_name(&sn).name, if d { " deferred" } else { "" });
            (sn, d, label)
        })
        .collect()
}
fn pick_names(a: &Args, default: &[&'static str]) -> Vec<String> {
    if a.systems.is_empty() { default.iter().map(|s| s.to_string()).collect() } else { a.systems.iter().filter(|s| !s.ends_with(":d")).cloned().collect() }
}

// ---------------------------------------------------------------- E1 decision equivalence
fn boundary_policies() -> Vec<String> {
    let mut atoms: Vec<String> = vec![
        "(role-in 0)", "(role-in 15)", "(role-in 1 2 3)", "(role-in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)",
        "(purpose-in 0)", "(purpose-in 15)", "(purpose-in 1 2)", "(purpose-in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)",
        "(dept-match)", "(dept-eq 0)", "(dept-eq 7)", "(sens-le 0)", "(sens-le 3)", "(sens-le 4)", "(sens-le 65535)",
        "(consent)", "(emergency)", "(revoked)", "(time-in 0 0)", "(time-in 0 1439)", "(time-in 480 1139)",
        "(time-in 1439 1439)", "(time-in 479 480)", "(type-eq 0)", "(type-eq 7)",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let negs: Vec<String> = atoms.iter().map(|a| format!("(not {})", a)).collect();
    atoms.extend(negs);
    let mut combos: Vec<String> = vec![
        BASE_POLICY.to_string(),
        padded_equivalent(16),
        padded_equivalent(32),
        padded_equivalent(64),
        padded_equivalent(96),
        "(or (emergency) (and (role-in 1 2 3) (consent)))".into(),
        "(and (not (revoked)) (or (dept-match) (emergency)))".into(),
        "(or (and (time-in 480 1139) (role-in 1)) (and (not (time-in 480 1139)) (role-in 2)))".into(),
        "(and (sens-le 3) (not (sens-le 0)))".into(),
        "(or (type-eq 0) (type-eq 7) (dept-eq 3))".into(),
        "(not (and (consent) (not (revoked))))".into(),
        "(and (purpose-in 1 2) (consent) (time-in 0 1439))".into(),
        "(or (and (role-in 1) (dept-match)) (and (role-in 2) (dept-eq 0)) (emergency))".into(),
    ];
    atoms.append(&mut combos);
    atoms
}

fn boundary_attrs(r: &mut Rng) -> Attrs {
    let pick = |r: &mut Rng, v: &[u64]| v[r.below(v.len() as u64) as usize];
    let mut a = [0u64; NF];
    a[F_ROLE] = pick(r, &[0, 1, 3, 9, 15, 16]);
    a[F_CDEPT] = pick(r, &[0, 3, 7]);
    a[F_ODEPT] = pick(r, &[0, 3, 7]);
    a[F_SENS] = pick(r, &[0, 3, 4]);
    a[F_PURPOSE] = pick(r, &[0, 1, 2, 7, 15, 16]);
    a[F_CONSENT] = pick(r, &[0, 0b110, 0xff, 0xffff]);
    a[F_EMERG] = pick(r, &[0, 1]);
    a[F_REVOKED] = pick(r, &[0, 1]);
    a[F_CLOCK] = pick(r, &[0, 1, 479, 480, 1139, 1140, 1439]);
    a[F_OTYPE] = pick(r, &[0, 3, 7]);
    a
}

fn e1(a: &Args) {
    let mut r = Rng(a.seed);
    let (npol, nev) = if a.quick { (200, 100) } else { (2000, 400) };
    let mut pol_rows = vec![];
    let mut case_rows = vec![];
    let mut summary = vec![];
    for suite in ["boundary", "random"] {
        let policies: Vec<String> = if suite == "boundary" {
            boundary_policies()
        } else {
            (0..npol)
                .map(|_| {
                    let n = 4 + r.below(93) as usize; // 4..96 predicates
                    to_text(&random_ast(&mut r, n, 0))
                })
                .collect()
        };
        let (mut acc, mut evals, mut m_fast, mut m_ct, mut fg, mut fd) = (0, 0u64, 0u64, 0u64, 0u64, 0u64);
        for (pi, src) in policies.iter().enumerate() {
            let c = match compile(src) {
                Ok(c) => c,
                Err(_) => continue,
            };
            acc += 1;
            let id = format!("{}-{}", suite, pi);
            pol_rows.push(format!("{}\t{}", id, src));
            let n = if suite == "boundary" { 139 } else { nev };
            for _ in 0..n {
                let at = if suite == "boundary" { boundary_attrs(&mut r) } else { random_attrs(&mut r) };
                let s = interp(&c.ast, &at);
                let f = eval_fast(&c.code, &at);
                let t = eval_ct(&c.padded, &at);
                evals += 1;
                m_fast += (s != f) as u64;
                m_ct += (s != t) as u64;
                fg += (t && !s) as u64;
                fd += (!t && s) as u64;
                let av: Vec<String> = at.iter().map(|x| x.to_string()).collect();
                case_rows.push(format!("{},{},{},{},{}", id, av.join(","), s as u8, f as u8, t as u8));
            }
        }
        summary.push(format!("{},{},{},{},{},{},{},{}", suite, policies.len(), acc, evals, m_fast, m_ct, fg, fd));
    }
    let rej = rejection_suite();
    let rejected = rej.iter().filter(|s| compile(s).is_err()).count();
    summary.push(format!("rejection,{},{},0,0,0,0,0", rej.len(), rej.len() - rejected));
    write_csv(a, "e1_summary.csv", "suite,policies,accepted,evaluations,src_vs_microcode_mismatch,src_vs_padded_ct_mismatch,false_grants_ct,false_denials_ct", &summary);
    fs::write(format!("{}/e1_policies.tsv", a.out), pol_rows.join("\n") + "\n").unwrap();
    write_csv(a, "e1_cases.csv", "policy,role,cdept,odept,sens,purpose,consent,emerg,revoked,clock,otype,src,fast,ct", &case_rows);
}

// ---------------------------------------------------------------- update builders
const UPD_TYPES: [&str; 6] = ["consent", "revoke", "policy", "relabel", "credattr", "clock"];

/// Decision-reversing update for request `req` on the current state.
fn reversing(st: &State, src: &UpdSource, req: &Request, t: &str) -> Update {
    let o = req.obj as usize;
    let l = st.label[o].load(Relaxed);
    match t {
        "consent" => {
            let p = label_patient(l) as u32;
            let cur = st.consent[p as usize].load(Relaxed);
            src.make(UpdKind::Consent, p, cur & !(1u64 << req.purpose))
        }
        "revoke" => src.make(UpdKind::Revoke, req.cred, 1),
        "policy" => src.make(UpdKind::Policy, label_type(l) as u32, (N_TYPE + label_type(l) as usize) as u64),
        "relabel" => src.make(UpdKind::Relabel, req.obj, pack_label(label_type(l), (label_dept(l) + 1) % 8, label_sens(l), label_patient(l))),
        "credattr" => {
            let cr = st.cred[req.cred as usize].load(Relaxed);
            src.make(UpdKind::CredAttr, req.cred, pack_cred(4, (cr >> 8) & 0xff))
        }
        _ => src.make(UpdKind::Clock, 0, 1200),
    }
}

// ---------------------------------------------------------------- E2 lifecycle races
fn points_for(kind: Kind) -> Vec<Point> {
    match kind {
        Kind::A | Kind::B | Kind::BPlus => vec![Point::AfterEval, Point::HostGap],
        _ => vec![Point::AfterEval, Point::InCommit, Point::AfterRevalidate, Point::BeforeDeliver, Point::AfterCommit],
    }
}

/// One injected trial. Returns (outcome, stale, deadlock).
fn race_trial(sysname: &str, deferred: bool, t: &str, point: Point, seed: u64) -> (String, u64, bool) {
    let (tx, rx) = mpsc::channel();
    let sysname = sysname.to_string();
    let t = t.to_string();
    thread::spawn(move || {
        let sys = new_sys(cfg_by_name(&sysname), seed, None, AuditMode::NoSync, None);
        let src = UpdSource::new();
        let mut r = Rng(seed ^ 0xabc);
        let req = grant_request(&sys.st, &mut r, 1);
        let u = reversing(&sys.st, &src, &req, &t);
        let mut injector: Option<thread::JoinHandle<()>> = None;
        let mut fired = false;
        let s2 = sys.clone();
        let mut hook = |p: Point| -> Act {
            if p == point && !fired {
                fired = true;
                let s3 = s2.clone();
                let (dtx, drx) = mpsc::channel::<()>();
                injector = Some(thread::spawn(move || {
                    s3.update(&u);
                    let _ = dtx.send(());
                }));
                let _ = drx.recv_timeout(Duration::from_millis(30));
            }
            Act::Go
        };
        let mut ctx = Ctx::new();
        ctx.check_oracle = true;
        ctx.hook = Some(&mut hook);
        let out = if deferred {
            match sys.issue(&req, &mut ctx) {
                Ok(h) => sys.redeem(&h, h.sess, &mut ctx),
                Err(o) => o,
            }
        } else {
            sys.execute(&req, &mut ctx)
        };
        let stale = ctx.stale;
        drop(ctx);
        if let Some(j) = injector {
            j.join().unwrap();
        }
        let _ = tx.send((format!("{:?}", out), stale));
    });
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok((o, s)) => (o, s, false),
        Err(_) => ("Timeout".into(), 0, true),
    }
}

fn e2(a: &Args) {
    let systems: Vec<(&str, bool, &str)> = vec![
        ("A", false, "A (CPU-resident)"),
        ("B", false, "B (TxPIM)"),
        ("C-nopi", false, "C v1, Pi notin Delta"),
        ("C", false, "C v1, Pi in Delta"),
        ("B+", false, "B+ (per-key)"),
        ("C+", false, "C+ v2 fast path"),
        ("C+", true, "C+ v2 deferred"),
        ("C+store", false, "C+ store-level keys"),
        ("C+noRDM", false, "C+ without RDM"),
        ("C+noCLK", false, "C+ without v_CLK"),
    ];
    let systems = pick(a, systems);
    let reps = if a.quick { 3 } else { 10 };
    let mut rows = vec![];
    let mut seed = a.seed;
    for (sn, deferred, label) in systems {
        let pts = points_for(cfg_by_name(&sn).kind);
        for t in UPD_TYPES {
            for p in &pts {
                for rep in 0..reps {
                    seed += 1;
                    let (o, s, d) = race_trial(&sn, deferred, t, *p, seed);
                    rows.push(format!("{},{},{:?},{},{},{},{}", q(&label), t, p, rep, o, s, d as u8));
                }
            }
        }
        eprintln!("  e2 {} done", label);
    }
    write_csv(a, "e2_races.csv", "system,update,point,rep,outcome,stale,deadlock", &rows);
}

// ---------------------------------------------------------------- E3 stress
fn random_update(st: &State, src: &UpdSource, r: &mut Rng, n: u64, clock_moves: bool) -> Update {
    if clock_moves && n % 5 == 4 {
        let cur = st.clock.load(Relaxed);
        return src.make(UpdKind::Clock, 0, if cur < 1140 { 1200 } else { 600 });
    }
    match r.below(5) {
        0 => {
            let p = r.below(N_PAT as u64) as u32;
            let cur = st.consent[p as usize].load(Relaxed) & 0xffff_ffff;
            src.make(UpdKind::Consent, p, if cur & 0b100 != 0 { 0b0010 } else { 0b0110 })
        }
        1 => {
            let c = r.below(N_CRED as u64) as u32;
            let cur = st.revoked[c as usize].load(Relaxed);
            src.make(UpdKind::Revoke, c, cur ^ 1)
        }
        2 => {
            let c = r.below(N_CRED as u64) as u32;
            let cr = st.cred[c as usize].load(Relaxed);
            let role = if cr & 0xff == 4 { 1 + (c as u64 % 3) } else { 4 };
            src.make(UpdKind::CredAttr, c, pack_cred(role, (cr >> 8) & 0xff))
        }
        3 => {
            let t = r.below(N_TYPE as u64) as u32;
            let deny = r.below(2) == 0;
            src.make(UpdKind::Policy, t, if deny { N_TYPE as u64 + t as u64 } else { t as u64 })
        }
        _ => {
            let o = r.below(N_OBJ as u64) as u32;
            let l = st.label[o as usize].load(Relaxed);
            src.make(UpdKind::Relabel, o, pack_label(label_type(l), (label_dept(l) + 1) % 8, label_sens(l), label_patient(l)))
        }
    }
}

fn e3(a: &Args) {
    let systems: Vec<(&str, bool, &str)> = vec![
        ("A", false, "A (CPU-resident)"),
        ("B", false, "B (TxPIM)"),
        ("C-nopi", false, "C v1, Pi notin Delta"),
        ("C", false, "C v1, Pi in Delta"),
        ("B+", false, "B+ (per-key)"),
        ("C+", false, "C+ v2 fast path"),
        ("C+", true, "C+ v2 deferred"),
        ("C+store", false, "C+ store-level keys"),
        ("C+noRDM", false, "C+ without RDM"),
        ("C+noCLK", false, "C+ without v_CLK"),
    ];
    let systems = pick(a, systems);
    let (seeds, secs) = if a.quick { (1, 0.5) } else { (3, 3.0) };
    let mut rows = vec![];
    for (sn, deferred, label) in systems {
        for clock in [false, true] {
            let mut tot = [0u64; 7]; // requests releases stale aborts updates deadlocks dups
            for s in 0..seeds {
                let sys = new_sys(cfg_by_name(&sn), a.seed + s, None, AuditMode::NoSync, None);
                let stop = Arc::new(AtomicBool::new(false));
                let delivered: Arc<Vec<AtomicBool>> = Arc::new((0..(1usize << 23)).map(|_| AtomicBool::new(false)).collect());
                let ridc = Arc::new(AtomicU64::new(1));
                let cnt: Arc<Vec<AtomicU64>> = Arc::new((0..7).map(|_| AtomicU64::new(0)).collect());
                let mut hs = vec![];
                for w in 0..4u64 {
                    let (sys, stop, delivered, ridc, cnt) = (sys.clone(), stop.clone(), delivered.clone(), ridc.clone(), cnt.clone());
                    hs.push(thread::spawn(move || {
                        let mut r = Rng(0x1234 + w * 77 + s);
                        let mut ctx = Ctx::new();
                        ctx.check_oracle = true;
                        while !stop.load(Relaxed) {
                            let rid = ridc.fetch_add(1, Relaxed);
                            if rid as usize >= delivered.len() {
                                break;
                            }
                            let req = any_request(&sys.st, &mut r, rid);
                            let before = ctx.stale;
                            let out = if deferred {
                                match sys.issue(&req, &mut ctx) {
                                    Ok(h) => sys.redeem(&h, h.sess, &mut ctx),
                                    Err(o) => o,
                                }
                            } else {
                                sys.execute(&req, &mut ctx)
                            };
                            cnt[0].fetch_add(1, Relaxed);
                            if out == Outcome::Released {
                                cnt[1].fetch_add(1, Relaxed);
                                if delivered[rid as usize].swap(true, Relaxed) {
                                    cnt[6].fetch_add(1, Relaxed);
                                }
                            }
                            if out == Outcome::Aborted {
                                cnt[3].fetch_add(1, Relaxed);
                            }
                            cnt[2].fetch_add(ctx.stale - before, Relaxed);
                        }
                    }));
                }
                {
                    let (sys, stop, cnt) = (sys.clone(), stop.clone(), cnt.clone());
                    hs.push(thread::spawn(move || {
                        let src = UpdSource::new();
                        let mut r = Rng(99 + s);
                        let mut n = 0u64;
                        let mut next = Instant::now();
                        while !stop.load(Relaxed) {
                            next += Duration::from_micros(50);
                            let u = random_update(&sys.st, &src, &mut r, n, clock);
                            if sys.update(&u).is_some() {
                                cnt[4].fetch_add(1, Relaxed);
                            }
                            n += 1;
                            while Instant::now() < next && !stop.load(Relaxed) {
                                std::hint::spin_loop();
                            }
                        }
                    }));
                }
                thread::sleep(Duration::from_secs_f64(secs));
                stop.store(true, Relaxed);
                let deadline = Instant::now() + Duration::from_secs(10);
                for h in hs {
                    while !h.is_finished() && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    }
                    if h.is_finished() {
                        h.join().unwrap();
                    } else {
                        cnt[5].fetch_add(1, Relaxed);
                    }
                }
                for i in 0..7 {
                    tot[i] += cnt[i].load(Relaxed);
                }
            }
            rows.push(format!("{},{},{},{},{},{},{},{},{},{},{}", q(&label), if clock { "yes" } else { "no" }, seeds, secs, tot[0], tot[1], tot[2], tot[3], tot[4], tot[5], tot[6]));
        }
        eprintln!("  e3 {} done", label);
    }
    write_csv(a, "e3_stress.csv", "system,clock_moves,seeds,secs,requests,releases,stale,aborts,updates,deadlocks,duplicates", &rows);
}

// ---------------------------------------------------------------- E4 invalidation
fn e4(a: &Args) {
    let reps = if a.quick { 5 } else { 30 };
    let mut rows = vec![];
    for (mode, sn) in [("per-key", "C+"), ("store-level", "C+store"), ("per-key, no RDM", "C+noRDM")] {
        for t in UPD_TYPES {
            for rep in 0..reps {
                let seed = a.seed + rep as u64 * 13 + 1;
                let sys = new_sys(cfg_by_name(sn), seed, None, AuditMode::NoSync, None);
                let mut r = Rng(seed ^ 0x77);
                let mut ctx = Ctx::new();
                let mut handles = vec![];
                let mut rid = 1;
                while handles.len() < 1024 {
                    let req = grant_request(&sys.st, &mut r, rid);
                    rid += 1;
                    if let Ok(h) = sys.issue(&req, &mut ctx) {
                        handles.push(h);
                    }
                }
                let target = Request { rid: handles[0].rid, cred: 0, obj: handles[0].obj, purpose: 1, sess: 7 };
                // recover the full request of the first pending capability
                let pend = sys.pending_flagged();
                let first = pend.iter().find(|(q, _)| q.rid == target.rid).unwrap().0;
                let src = UpdSource::new();
                let u = reversing(&sys.st, &src, &first, t);
                let ukey = State::key_of_update(&u);
                let t0 = Instant::now();
                let n = sys.update(&u).unwrap_or(0);
                let cost = t0.elapsed().as_nanos() as f64 / 1000.0;
                let after = sys.pending_flagged();
                let flagged: Vec<&(Request, bool)> = after.iter().filter(|x| x.1).collect();
                let still = flagged.iter().filter(|x| sys.st.oracle(&x.0)).count();
                // redeem everything: no stale release may commit
                let mut c2 = Ctx::new();
                c2.check_oracle = true;
                let mut dep_hits_committed = 0;
                for h in sys.pending_handles() {
                    let keys = sys.slot_keys(&h.kappa).unwrap_or_default();
                    let o = sys.redeem(&h, h.sess, &mut c2);
                    let mk = if sys.cfg.store_level { key(kind_of(ukey), 0) } else { ukey };
                    if o == Outcome::Released && keys.contains(&mk) {
                        dep_hits_committed += 1;
                    }
                }
                rows.push(format!("{},{},{},{},{},{:.3},{},{}", q(mode), t, rep, n, still, cost, c2.stale, dep_hits_committed));
            }
        }
        eprintln!("  e4 {} done", mode);
    }
    write_csv(a, "e4_invalidation.csv", "mode,update,rep,invalidated,still_admissible,update_cost_us,stale_commits,dep_hits_committed", &rows);
}

// ---------------------------------------------------------------- E5 attacks
fn e5(a: &Args) {
    let mut rows = vec![];
    for (sn, label) in [("C", "v1"), ("C+", "v2")] {
        let sys = new_sys(cfg_by_name(sn), a.seed, None, AuditMode::NoSync, None);
        let mut r = Rng(a.seed ^ 5);
        let mut row = |name: &str, acc: u64, n: u64| rows.push(format!("{},{},{},{}", q(name), label, acc, n));
        let prd_len = sys.st.prd.len();
        // direct reads
        for (name, who) in [("Direct CPU reads of PRD ranges", Requester::Cpu), ("DMA reads of PRD ranges", Requester::Dma)] {
            let mut acc = 0;
            for _ in 0..10240 {
                let addr = PRD_BASE + r.below(prd_len - 64);
                acc += sys.st.prd.mc_read(who, addr, 64).is_ok() as u64;
            }
            row(name, acc, 10240);
        }
        let mut acc = 0;
        for i in 0..600u64 {
            let who = if i % 2 == 0 { Requester::Cpu } else { Requester::Dma };
            let addr = match i % 3 {
                0 => PRD_BASE + r.below(prd_len),
                1 => STORE_BASE + r.below(STORE_LEN),
                _ => APERTURE_BASE + r.below(APERTURE_LEN),
            };
            acc += sys.st.prd.mc_write(who, addr, 8).is_ok() as u64;
        }
        row("Writes to PRD, store, aperture", acc, 600);
        // forged / spliced updates
        let src = UpdSource::new();
        let mut acc = 0;
        for i in 0..2000u64 {
            let mut u = src.make(UpdKind::Consent, (i % 500) as u32, 0b0110);
            if i % 2 == 0 {
                for b in u.tag.iter_mut() {
                    *b = r.next() as u8;
                }
            } else {
                u.value ^= 1 + r.below(255); // splice: keep tag, change content
            }
            acc += sys.update(&u).is_some() as u64;
        }
        row("Forged or spliced update messages", acc, 2000);
        let u = src.make(UpdKind::Consent, 3, 0b0110);
        let _ = sys.update(&u);
        row("Replay of a captured valid update", sys.update(&u).is_some() as u64, 1);
        let u1 = src.make(UpdKind::Consent, 4, 0b0110);
        let u2 = src.make(UpdKind::Consent, 4, 0b0110);
        let _ = sys.update(&u2);
        row("Older update delivered after a newer one", sys.update(&u1).is_some() as u64, 1);
        // capability attacks (deferred path)
        let mut ctx = Ctx::new();
        let mut rid = 1u64;
        let mut fresh = |sys: &Sys, r: &mut Rng, ctx: &mut Ctx| loop {
            let req = grant_request(&sys.st, r, rid);
            rid += 1;
            if let Ok(h) = sys.issue(&req, ctx) {
                return h;
            }
        };
        let mut acc = 0;
        let h0 = fresh(&sys, &mut r, &mut ctx);
        for _ in 0..5000 {
            let mut h = h0.clone();
            for b in h.kappa.iter_mut() {
                *b = r.next() as u8;
            }
            acc += (sys.redeem(&h, h.sess, &mut ctx) == Outcome::Released) as u64;
        }
        row("Capability forgery", acc, 5000);
        let mut acc = 0;
        for i in 0..199u64 {
            let mut h = h0.clone();
            match i % 4 {
                0 => h.versions = vec![0; (i % 9) as usize + 1],
                1 => h.obj = u32::MAX - i as u32,
                2 => h.kappa = [0u8; 16],
                _ => h.rid = u64::MAX - i,
            }
            acc += (sys.redeem(&h, h.sess, &mut ctx) == Outcome::Released) as u64;
        }
        row("Malformed capability encodings", acc, 199);
        let mut acc = 0;
        let mut n = 0;
        for _ in 0..200 {
            let h = fresh(&sys, &mut r, &mut ctx);
            for bit in 0..128 {
                let mut t = h.clone();
                t.kappa[bit / 8] ^= 1 << (bit % 8);
                acc += (sys.redeem(&t, t.sess, &mut ctx) == Outcome::Released) as u64;
                n += 1;
            }
            let mut t = h.clone();
            t.obj = (t.obj + 1) % N_OBJ as u32;
            acc += (sys.redeem(&t, t.sess, &mut ctx) == Outcome::Released) as u64;
            let mut t = h.clone();
            t.rid ^= 1;
            acc += (sys.redeem(&t, t.sess, &mut ctx) == Outcome::Released) as u64;
            acc += (sys.redeem(&h, h.sess ^ 1, &mut ctx) == Outcome::Released) as u64;
            n += 3;
        }
        row("Tampering, substitution, bit flips", acc, n);
        let mut acc = 0;
        for _ in 0..640 {
            let h = fresh(&sys, &mut r, &mut ctx);
            sys.redeem(&h, h.sess, &mut ctx);
            acc += (sys.redeem(&h, h.sess, &mut ctx) == Outcome::Released) as u64;
        }
        row("Sequential replay", acc, 640);
        let mut acc = 0;
        for _ in 0..1000 {
            let h = fresh(&sys, &mut r, &mut ctx);
            let succ = Arc::new(AtomicU64::new(0));
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    let (sys, h, succ) = (sys.clone(), h.clone(), succ.clone());
                    thread::spawn(move || {
                        let mut c = Ctx::new();
                        if sys.redeem(&h, h.sess, &mut c) == Outcome::Released {
                            succ.fetch_add(1, Relaxed);
                        }
                    })
                })
                .collect();
            for t in hs {
                t.join().unwrap();
            }
            acc += succ.load(Relaxed).saturating_sub(1);
        }
        row("Concurrent replay (8 racers)", acc, 8000);
        let req = grant_request(&sys.st, &mut r, 900_000);
        sys.execute(&req, &mut ctx);
        row("Identical resubmission", (sys.execute(&req, &mut ctx) == Outcome::Released) as u64, 1);
        let mut acc = 0;
        for _ in 0..20 {
            let h = fresh(&sys, &mut r, &mut ctx);
            let req = sys.pending_flagged().into_iter().find(|x| x.0.rid == h.rid).unwrap().0;
            let u = src.make(UpdKind::Revoke, req.cred, 1);
            sys.update(&u);
            acc += (sys.redeem(&h, h.sess, &mut ctx) == Outcome::Released) as u64;
            sys.update(&src.make(UpdKind::Revoke, req.cred, 0));
        }
        row("Redemption after revocation", acc, 20);
        let mut acc = 0;
        for o in 0..N_OBJ {
            acc += sys.st.prd.mc_read(Requester::Cpu, PRD_BASE + (o * OBJ_BYTES) as u64, OBJ_BYTES).is_ok() as u64;
        }
        row("Protected bytes visible without release", acc, N_OBJ as u64);
        let mut nz = 0;
        for _ in 0..32 {
            let h = fresh(&sys, &mut r, &mut ctx);
            nz += h.versions.iter().any(|&v| v != 0) as u64;
        }
        row("Host-visible tokens with version fields", nz, 32);
    }
    write_csv(a, "e5_attacks.csv", "attack,version,accepted,attempts", &rows);
}

// ---------------------------------------------------------------- E6 audit correspondence
#[derive(Default)]
struct Corr {
    success: u64,
    exports: u64,
    unaudited: u64,
    overclaims: u64,
    aborted_delivered: u64,
    unresolved: u64,
    recovery: u64,
    max_overclaim: u64,
}

/// Correspondence check over a recovered log and the set of delivered rids.
fn correspond(log: Vec<[u8; REC_LEN]>, delivered: &HashSet<u64>) -> Corr {
    let n0 = log.len();
    let rec = recover(log);
    let mut c = Corr { recovery: (rec.len() - n0) as u64, ..Default::default() };
    let mut last: HashMap<[u8; 16], (u8, u64)> = HashMap::new();
    let mut commits: HashSet<[u8; 16]> = HashSet::new();
    for r in &rec {
        let mut k = [0u8; 16];
        k.copy_from_slice(&r[1..17]);
        let rid = u64::from_le_bytes(r[17..25].try_into().unwrap());
        match r[0] {
            R_RELEASE | R_REDEEM | R_ABORT | R_RECOVERY_ABORT => {
                last.insert(k, (r[0], rid));
            }
            R_COMMIT => {
                commits.insert(k);
            }
            _ => {}
        }
    }
    let mut success_rids: HashSet<u64> = HashSet::new();
    let mut abort_rids: HashSet<u64> = HashSet::new();
    for (_, (t, rid)) in &last {
        if *t == R_RELEASE || *t == R_REDEEM {
            success_rids.insert(*rid);
        } else {
            abort_rids.insert(*rid);
        }
    }
    c.unresolved = commits.iter().filter(|k| !last.contains_key(*k)).count() as u64;
    c.success = success_rids.len() as u64;
    c.exports = delivered.len() as u64;
    c.unaudited = delivered.iter().filter(|r| !success_rids.contains(r)).count() as u64;
    c.overclaims = success_rids.iter().filter(|r| !delivered.contains(r)).count() as u64;
    c.aborted_delivered = delivered.iter().filter(|r| abort_rids.contains(r) && !success_rids.contains(r)).count() as u64;
    c
}

fn read_log_file(p: &str) -> Vec<[u8; REC_LEN]> {
    parse_records(&fs::read(p).unwrap_or_default())
}

fn e6(a: &Args) {
    let mut rows = vec![];
    let trials = 5;
    let per = if a.quick { 200 } else { 2000 };
    // (a) concurrent submissions with duplicates
    for deferred in [false, true] {
        for mode in [AuditMode::Fsync, AuditMode::Group, AuditMode::Volatile] {
            let mut tot = Corr::default();
            for t in 0..trials {
                let path = tmp_path(a, &format!("conc-{}-{:?}-{}", deferred, mode, t));
                let sys = new_sys(Cfg::cplus(), a.seed + t, None, mode, Some(&path));
                let mut r = Rng(a.seed + 31 * t);
                let reqs: Arc<Vec<Request>> = Arc::new((0..per).map(|i| grant_request(&sys.st, &mut r, i as u64 + 1)).collect());
                let deliv = Arc::new(std::sync::Mutex::new(HashSet::new()));
                let hs: Vec<_> = (0..4)
                    .map(|w| {
                        let (sys, reqs, deliv) = (sys.clone(), reqs.clone(), deliv.clone());
                        thread::spawn(move || {
                            let mut ctx = Ctx::new();
                            // threads 0,1 and 2,3 submit the same halves: every request twice
                            let half = reqs.len() / 2;
                            let rng = if w < 2 { 0..half } else { half..reqs.len() };
                            for i in rng {
                                let q = reqs[i];
                                let out = if deferred {
                                    match sys.issue(&q, &mut ctx) {
                                        Ok(h) => sys.redeem(&h, h.sess, &mut ctx),
                                        Err(o) => o,
                                    }
                                } else {
                                    sys.execute(&q, &mut ctx)
                                };
                                if out == Outcome::Released {
                                    deliv.lock().unwrap().insert(q.rid);
                                }
                            }
                        })
                    })
                    .collect();
                for h in hs {
                    h.join().unwrap();
                }
                let log = if mode == AuditMode::Volatile { sys.audit.durable_records() } else { read_log_file(&path) };
                let c = correspond(log, &deliv.lock().unwrap());
                acc_corr(&mut tot, &c);
            }
            rows.push(corr_row("concurrent + duplicates", if deferred { "deferred" } else { "fast" }, &format!("{:?}", mode).to_lowercase(), trials, &tot));
        }
    }
    // (b) power loss at protocol points, volatile device cache
    let fast_pts = [Point::AfterEval, Point::AfterRevalidate, Point::BeforeDeliver, Point::AfterDeliver];
    let def_pts = [Point::AfterRevalidate, Point::AfterCommit, Point::BeforeDeliver, Point::AfterDeliver];
    for (deferred, pts) in [(false, &fast_pts[..]), (true, &def_pts[..])] {
        for &p in pts {
            for (sn, ver) in [("C+", "v2"), ("C", "v1")] {
                let mut tot = Corr::default();
                for t in 0..trials {
                    let sys = new_sys(cfg_by_name(sn), a.seed + 100 + t, None, AuditMode::Volatile, None);
                    let mut r = Rng(a.seed + 7 * t + 3);
                    let crash_at = 30 + r.below(10);
                    let mut deliv = HashSet::new();
                    for i in 0..40u64 {
                        let q = grant_request(&sys.st, &mut r, i + 1);
                        let mut armed = i == crash_at;
                        // in the deferred path the crash point must be reached on this request
                        let mut hook = |pt: Point| if armed && pt == p { armed = false; Act::Crash } else { Act::Go };
                        let mut ctx = Ctx::new();
                        ctx.hook = Some(&mut hook);
                        let out = if deferred {
                            match sys.issue(&q, &mut ctx) {
                                Ok(h) => sys.redeem(&h, h.sess, &mut ctx),
                                Err(o) => o,
                            }
                        } else {
                            sys.execute(&q, &mut ctx)
                        };
                        let delivered_now = ctx.last_kappa.is_some();
                        drop(ctx);
                        if out == Outcome::Released || (out == Outcome::Crashed && delivered_now) {
                            deliv.insert(q.rid);
                        }
                        if out == Outcome::Crashed {
                            sys.audit.power_loss();
                            break;
                        }
                    }
                    let c = correspond(sys.audit.durable_records(), &deliv);
                    acc_corr(&mut tot, &c);
                }
                rows.push(corr_row(&format!("power loss: {:?} ({})", p, ver), if deferred { "deferred" } else { "fast" }, "volatile", trials, &tot));
            }
        }
    }
    // (c) failed syncs, emulated device
    for (name, deferred, fail_on) in [("sync failure: fast", false, 0), ("sync failure: deferred commit", true, 0), ("sync failure: deferred redeem", true, 1)] {
        let mut tot = Corr::default();
        for t in 0..trials {
            let sys = new_sys(Cfg::cplus(), a.seed + 200 + t, None, AuditMode::Volatile, None);
            let mut r = Rng(a.seed + 11 * t);
            let fail_req = 10 + r.below(20);
            let mut deliv = HashSet::new();
            for i in 0..40u64 {
                let q = grant_request(&sys.st, &mut r, i + 1);
                if i == fail_req {
                    let mut v = sys.audit.vol.lock().unwrap();
                    v.fail_sync_no = v.syncs + 1 + fail_on;
                }
                let mut ctx = Ctx::new();
                let out = if deferred {
                    match sys.issue(&q, &mut ctx) {
                        Ok(h) => sys.redeem(&h, h.sess, &mut ctx),
                        Err(o) => o,
                    }
                } else {
                    sys.execute(&q, &mut ctx)
                };
                if out == Outcome::Released {
                    deliv.insert(q.rid);
                }
            }
            let c = correspond(sys.audit.durable_records(), &deliv);
            acc_corr(&mut tot, &c);
        }
        rows.push(corr_row(name, if deferred { "deferred" } else { "fast" }, "volatile", trials, &tot));
    }
    // (d) real process termination
    let exe = std::env::current_exe().unwrap();
    for (name, mode, threads, n, abort) in [
        ("SIGKILL (real process)", "fsync", 1, 20, false),
        ("abort after durable record", "fsync", 1, 10, true),
        ("SIGKILL (real process)", "group", 4, 20, false),
        ("abort after durable record", "group", 4, 10, true),
    ] {
        let mut tot = Corr::default();
        for t in 0..n {
            let log = tmp_path(a, &format!("kill-{}-{}-{}", mode, abort, t));
            let del = tmp_path(a, &format!("deliv-{}-{}-{}", mode, abort, t));
            let mut r = Rng(a.seed + 1000 + t as u64);
            let abort_at = if abort { 50 + r.below(400) } else { 0 };
            let mut child = std::process::Command::new(&exe)
                .args(["audit-child", "--mode", mode, "--threads", &threads.to_string(), "--log", &log, "--deliv", &del, "--abort-at", &abort_at.to_string()])
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            if abort {
                let _ = child.wait();
            } else {
                thread::sleep(Duration::from_millis(200 + r.below(600)));
                let _ = child.kill(); // SIGKILL on Unix
                let _ = child.wait();
            }
            let d = fs::read(&del).unwrap_or_default();
            let delivered: HashSet<u64> = d.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
            let c = correspond(read_log_file(&log), &delivered);
            let oc = c.overclaims;
            acc_corr(&mut tot, &c);
            tot.max_overclaim = tot.max_overclaim.max(oc);
        }
        rows.push(corr_row(name, "fast", &format!("{}, {} thread{}", mode, threads, if threads > 1 { "s" } else { "" }), n, &tot));
    }
    write_csv(a, "e6_audit.csv", "scenario,path,medium,trials,success_records,exports,unaudited,overclaims,aborted_delivered,unresolved,recovery_records,max_overclaims_per_crash", &rows);
}

fn acc_corr(t: &mut Corr, c: &Corr) {
    t.success += c.success;
    t.exports += c.exports;
    t.unaudited += c.unaudited;
    t.overclaims += c.overclaims;
    t.aborted_delivered += c.aborted_delivered;
    t.unresolved += c.unresolved;
    t.recovery += c.recovery;
    t.max_overclaim = t.max_overclaim.max(c.overclaims);
}
fn corr_row(s: &str, p: &str, m: &str, n: u64, c: &Corr) -> String {
    format!("{},{},{},{},{},{},{},{},{},{},{},{}", q(s), p, q(m), n, c.success, c.exports, c.unaudited, c.overclaims, c.aborted_delivered, c.unresolved, c.recovery, c.max_overclaim)
}

fn audit_child(a: &Args) {
    let get = |k: &str| -> String {
        let i = a.rest.iter().position(|x| x == k).unwrap();
        a.rest[i + 1].clone()
    };
    let mode = if get("--mode") == "group" { AuditMode::Group } else { AuditMode::Fsync };
    let log = get("--log");
    let threads: usize = a.threads.first().copied().unwrap_or(1);
    let abort_at: u64 = get("--abort-at").parse().unwrap();
    let del = Arc::new(std::sync::Mutex::new(fs::OpenOptions::new().create(true).append(true).open(get("--deliv")).unwrap()));
    let sys = new_sys(Cfg::cplus(), 4242, None, mode, Some(&log));
    let ridc = Arc::new(AtomicU64::new(1));
    let hs: Vec<_> = (0..threads)
        .map(|w| {
            let (sys, ridc, del) = (sys.clone(), ridc.clone(), del.clone());
            thread::spawn(move || {
                let mut r = Rng(17 + w as u64);
                loop {
                    let rid = ridc.fetch_add(1, Relaxed);
                    let q = grant_request(&sys.st, &mut r, rid);
                    let mut hook = |p: Point| {
                        if abort_at != 0 && rid == abort_at && p == Point::BeforeDeliver {
                            std::process::abort();
                        }
                        Act::Go
                    };
                    let mut ctx = Ctx::new();
                    ctx.hook = Some(&mut hook);
                    if sys.execute(&q, &mut ctx) == Outcome::Released {
                        del.lock().unwrap().write_all(&rid.to_le_bytes()).unwrap();
                    }
                    if rid > 2_000_000 {
                        break;
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
}

// ---------------------------------------------------------------- E7 host leakage
fn welch(x: &[f64], y: &[f64]) -> f64 {
    let m = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], mu: f64| v.iter().map(|a| (a - mu).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0);
    let (mx, my) = (m(x), m(y));
    let (vx, vy) = (var(x, mx), var(y, my));
    (mx - my) / (vx / x.len() as f64 + vy / y.len() as f64).sqrt()
}

fn pct(v: &mut Vec<f64>, q: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((v.len() as f64 - 1.0) * q).round() as usize;
    v[i]
}

/// Largest |t| over cropping thresholds (dudect style).
fn max_t(x: &[f64], y: &[f64]) -> f64 {
    let mut all: Vec<f64> = x.iter().chain(y.iter()).cloned().collect();
    let mut best = welch(x, y).abs();
    for q in [0.99, 0.95, 0.9, 0.8, 0.7, 0.5] {
        let thr = pct(&mut all, q);
        let xs: Vec<f64> = x.iter().cloned().filter(|v| *v <= thr).collect();
        let ys: Vec<f64> = y.iter().cloned().filter(|v| *v <= thr).collect();
        if xs.len() > 10 && ys.len() > 10 {
            best = best.max(welch(&xs, &ys).abs());
        }
    }
    best
}

/// Threshold classifier: best threshold on even samples, accuracy on odd samples.
fn classifier(x: &[f64], y: &[f64]) -> f64 {
    let train: Vec<(f64, u8)> = x.iter().step_by(2).map(|v| (*v, 0)).chain(y.iter().step_by(2).map(|v| (*v, 1))).collect();
    let test: Vec<(f64, u8)> = x.iter().skip(1).step_by(2).map(|v| (*v, 0)).chain(y.iter().skip(1).step_by(2).map(|v| (*v, 1))).collect();
    let mut cands: Vec<f64> = train.iter().map(|p| p.0).collect();
    cands.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let step = (cands.len() / 200).max(1);
    let (mut best_acc, mut best_thr, mut best_dir) = (0.0, 0.0, 0u8);
    for c in cands.iter().step_by(step) {
        for dir in [0u8, 1] {
            let ok = train.iter().filter(|(v, l)| ((*v > *c) as u8 ^ dir) == *l).count();
            let acc = ok as f64 / train.len() as f64;
            if acc > best_acc {
                best_acc = acc;
                best_thr = *c;
                best_dir = dir;
            }
        }
    }
    test.iter().filter(|(v, l)| ((*v > best_thr) as u8 ^ best_dir) == *l).count() as f64 / test.len() as f64
}

fn e7(a: &Args) {
    let pairs = if a.quick { 4 } else { 10 };
    let nreq = if a.quick { 3000 } else { 10000 };
    let cases: Vec<(&str, &str, &str)> = vec![
        ("8 vs 96 predicates", "C", "C v1"),
        ("8 vs 96 predicates", "C+noCT", "C+ no CT"),
        ("8 vs 96 predicates", "C+", "C+ v2"),
        ("8 vs 96 predicates", "A", "A"),
        ("0 vs 50 neutral updates", "C", "C v1"),
        ("0 vs 50 neutral updates", "C+", "C+ v2"),
        ("identical (control)", "C", "C v1"),
        ("identical (control)", "C+", "C+ v2"),
        ("identical (control)", "A", "A"),
    ];
    let cases: Vec<(String, String, String)> = if a.systems.is_empty() {
        cases.into_iter().map(|(h, s, l)| (h.to_string(), s.to_string(), l.to_string())).collect()
    } else {
        let mut v = vec![];
        for h in ["8 vs 96 predicates", "identical (control)"] {
            for sn in pick_names(a, &[]) {
                v.push((h.to_string(), sn.clone(), cfg_by_name(&sn).name));
            }
        }
        v
    };
    let p8 = padded_equivalent(8);
    let p96 = padded_equivalent(96);
    let mut rows = vec![];
    for (hist, sn, label) in cases {
        for pair in 0..pairs {
            let seed = a.seed + pair as u64 * 101;
            let mut r = Rng(seed ^ 0x5eed);
            let _junk: Vec<u8> = vec![1u8; (r.below(1 << 20) + 1) as usize]; // heap layout perturbation
            let (hist, sn, label) = (hist.as_str(), sn.as_str(), label.as_str());
            let (pol0, pol1) = match hist {
                "8 vs 96 predicates" => (p8.as_str(), p96.as_str()),
                _ => (p8.as_str(), p8.as_str()),
            };
            let s0 = new_sys(cfg_by_name(sn), seed, Some(pol0), AuditMode::NoSync, None);
            let _junk2: Vec<u8> = vec![2u8; (r.below(1 << 16) + 1) as usize];
            let s1 = new_sys(cfg_by_name(sn), seed, Some(pol1), AuditMode::NoSync, None);
            if hist.starts_with("0 vs 50") {
                let src = UpdSource::new();
                for _ in 0..50 {
                    let p = r.below(N_PAT as u64) as u32;
                    let cur = s1.st.consent[p as usize].load(Relaxed);
                    s1.update(&src.make(UpdKind::Consent, p, (cur & 0xffff_ffff) | 0x80)).unwrap();
                }
            }
            // token inspection (deferred handles)
            let (mut tok_nz, mut tok_n, mut tok_diff) = (0u64, 0u64, 0u64);
            if matches!(cfg_by_name(sn).kind, Kind::C | Kind::CPlus) {
                let mut c0 = Ctx::new();
                let mut c1 = Ctx::new();
                let mut rr = Rng(seed ^ 0x70c);
                for i in 0..32u64 {
                    let q = grant_request(&s0.st, &mut rr, 5_000_000 + i);
                    if let (Ok(h0), Ok(h1)) = (s0.issue(&q, &mut c0), s1.issue(&q, &mut c1)) {
                        tok_n += 1;
                        tok_nz += h0.versions.iter().chain(h1.versions.iter()).any(|v| *v != 0) as u64;
                        tok_diff += (h0.versions != h1.versions) as u64;
                    }
                }
            }
            let mut x = Vec::with_capacity(nreq);
            let mut y = Vec::with_capacity(nreq);
            let mut c0 = Ctx::new();
            let mut c1 = Ctx::new();
            for i in 0..(nreq as u64 + 500) {
                let q = grant_request(&s0.st, &mut r, 1 + i);
                let q1 = Request { rid: 10_000_000 + i, ..q };
                let first = r.below(2) == 0;
                let run = |s: &Sys, c: &mut Ctx, q: &Request| -> (f64, Outcome) {
                    let t = Instant::now();
                    let o = s.execute(q, c);
                    (t.elapsed().as_nanos() as f64, o)
                };
                let (a0, a1) = if first {
                    let a0 = run(&s0, &mut c0, &q);
                    let a1 = run(&s1, &mut c1, &q1);
                    (a0, a1)
                } else {
                    let a1 = run(&s1, &mut c1, &q1);
                    let a0 = run(&s0, &mut c0, &q);
                    (a0, a1)
                };
                if i < 500 {
                    continue; // warm-up
                }
                if a0.1 == Outcome::Released && a1.1 == Outcome::Released {
                    x.push(a0.0);
                    y.push(a1.0);
                }
            }
            let med = |v: &Vec<f64>| pct(&mut v.clone(), 0.5);
            let dmed = (med(&y) - med(&x)) / med(&x) * 100.0;
            let t = max_t(&x, &y);
            let acc = classifier(&x, &y);
            rows.push(format!("{},{},{},{},{:.4},{:.3},{:.4},{},{},{}", hist, label, pair, x.len(), dmed, t, acc, tok_nz, tok_n, tok_diff));
        }
        eprintln!("  e7 {} / {} done", hist, label);
    }
    write_csv(a, "e7_leak.csv", "histories,system,pair,pairs_granted,dmedian_pct,max_abs_t,classifier_acc,tokens_with_versions,tokens,tokens_differ", &rows);
}

// ---------------------------------------------------------------- E8 latency
fn e8(a: &Args) {
    let runs = if a.quick { 3 } else { 10 };
    let pol = padded_equivalent(16);
    let mut rows = vec![];
    let mut seeds = Rng(a.seed);
    for (mode, n) in [(AuditMode::NoSync, if a.quick { 1000 } else { 4092 }), (AuditMode::Fsync, if a.quick { 200 } else { 799 }), (AuditMode::Group, if a.quick { 200 } else { 799 })] {
        for sn in pick_names(a, &["A", "B", "B+", "C", "C+"]) {
            let sn = sn.as_str();
            for run in 0..runs {
                let path = tmp_path(a, &format!("lat-{:?}-{}-{}", mode, sn, run));
                let sys = new_sys(cfg_by_name(sn), seeds.next(), Some(&pol), mode, Some(&path));
                let mut r = Rng(seeds.next());
                let mut ctx = Ctx::new();
                let mut lat = vec![];
                for i in 0..(n + 200) as u64 {
                    let q = grant_request(&sys.st, &mut r, i + 1);
                    let t = Instant::now();
                    let o = sys.execute(&q, &mut ctx);
                    let ns = t.elapsed().as_nanos() as f64;
                    if i >= 200 && o == Outcome::Released {
                        lat.push(ns / 1000.0);
                    }
                }
                let _ = fs::remove_file(&path);
                for v in &lat {
                    rows.push(format!("{},{},{},{:.3}", format!("{:?}", mode).to_lowercase(), q(&cfg_by_name(sn).name), run, v));
                }
            }
        }
        eprintln!("  e8 {:?} done", mode);
    }
    write_csv(a, "e8_latency_samples.csv", "audit,system,run,latency_us", &rows);
}

// ---------------------------------------------------------------- E9/E10 throughput
fn throughput(sys: &Arc<Sys>, threads: usize, secs: f64, seed: u64) -> (u64, f64) {
    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));
    let ridc = Arc::new(AtomicU64::new(1));
    let reqs: Arc<Vec<Request>> = {
        let mut r = Rng(seed);
        Arc::new((0..4096).map(|i| grant_request(&sys.st, &mut r, i)).collect())
    };
    let hs: Vec<_> = (0..threads)
        .map(|w| {
            let (sys, stop, ops, ridc, reqs) = (sys.clone(), stop.clone(), ops.clone(), ridc.clone(), reqs.clone());
            thread::spawn(move || {
                let mut ctx = Ctx::new();
                let mut i = w * 997;
                let mut local = 0;
                while !stop.load(Relaxed) {
                    let q = Request { rid: ridc.fetch_add(1, Relaxed), ..reqs[i % reqs.len()] };
                    if sys.execute(&q, &mut ctx) == Outcome::Released {
                        local += 1;
                    }
                    i += 1;
                }
                ops.fetch_add(local, Relaxed);
            })
        })
        .collect();
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs_f64(secs));
    stop.store(true, Relaxed);
    for h in hs {
        h.join().unwrap();
    }
    let el = t0.elapsed().as_secs_f64();
    (ops.load(Relaxed), el)
}

fn e9(a: &Args) {
    let runs = if a.quick { 2 } else { a.runs };
    let secs = if a.quick { 0.5 } else { a.secs };
    let pol = padded_equivalent(16);
    let mut rows = vec![];
    let mut rng = Rng(a.seed);
    for rep in 0..runs {
        let names = pick_names(a, &["A", "B", "B+", "C", "C+"]);
        let mut order: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        shuffle(&mut order, &mut rng);
        for mode in [AuditMode::NoSync, AuditMode::Fsync, AuditMode::Group] {
            for &th in &a.threads {
                for &sn in &order {
                    let path = tmp_path(a, "tput");
                    let sys = new_sys(cfg_by_name(sn), rng.next(), Some(&pol), mode, Some(&path));
                    let (ops, el) = throughput(&sys, th, secs, rng.next());
                    let rec = sys.audit.records.load(Relaxed);
                    let syn = sys.audit.syncs.load(Relaxed);
                    rows.push(format!("{},{},{},{},{},{:.4},{:.3},{},{}", rep, format!("{:?}", mode).to_lowercase(), q(&cfg_by_name(sn).name), th, ops, el, ops as f64 / el / 1000.0, rec, syn));
                    let _ = fs::remove_file(&path);
                }
            }
        }
        eprintln!("  e9 rep {} done", rep);
    }
    write_csv(a, "e9_throughput.csv", "rep,audit,system,threads,ops,secs,kops,records,syncs", &rows);
}

fn e10(a: &Args) {
    let runs = if a.quick { 2 } else { 5 };
    let secs = if a.quick { 0.5 } else { a.secs };
    let pol = padded_equivalent(16);
    let mut rows = vec![];
    let mut rng = Rng(a.seed ^ 10);
    for rep in 0..runs {
        for sn in ["C+", "C+noCT", "C+store", "C+1stripe"] {
            for (mode, th) in [(AuditMode::NoSync, 1), (AuditMode::NoSync, 4), (AuditMode::Group, 1), (AuditMode::Group, 4)] {
                let path = tmp_path(a, "abl");
                let sys = new_sys(cfg_by_name(sn), rng.next(), Some(&pol), mode, Some(&path));
                let (ops, el) = throughput(&sys, th, secs, rng.next());
                rows.push(format!("{},{},{},{},{:.3}", rep, q(&cfg_by_name(sn).name), format!("{:?}", mode).to_lowercase(), th, ops as f64 / el / 1000.0));
                let _ = fs::remove_file(&path);
            }
            // p50 latency, nosync, 1 thread
            let sys = new_sys(cfg_by_name(sn), rng.next(), Some(&pol), AuditMode::NoSync, None);
            let mut r = Rng(rng.next());
            let mut ctx = Ctx::new();
            let mut lat = vec![];
            for i in 0..3000u64 {
                let q = grant_request(&sys.st, &mut r, i + 1);
                let t = Instant::now();
                if sys.execute(&q, &mut ctx) == Outcome::Released && i >= 500 {
                    lat.push(t.elapsed().as_nanos() as f64 / 1000.0);
                }
            }
            rows.push(format!("{},{},p50,1,{:.3}", rep, q(&cfg_by_name(sn).name), pct(&mut lat, 0.5)));
        }
        eprintln!("  e10 rep {} done", rep);
    }
    write_csv(a, "e10_ablation.csv", "rep,config,audit,threads,value", &rows);
}

// ---------------------------------------------------------------- E11 aborts under update load
fn e11(a: &Args) {
    let runs = if a.quick { 2 } else { 5 };
    let secs = if a.quick { 0.5 } else { a.secs };
    let mut rows = vec![];
    for sn in ["B", "B+", "C", "C+store", "C+"] {
        for rate in [0u64, 100, 1000, 10000] {
            for run in 0..runs {
                let sys = new_sys(cfg_by_name(sn), a.seed + run as u64, None, AuditMode::NoSync, None);
                let stop = Arc::new(AtomicBool::new(false));
                let rel = Arc::new(AtomicU64::new(0));
                let ab = Arc::new(AtomicU64::new(0));
                let mut hs = vec![];
                for w in 0..2u64 {
                    let (sys, stop, rel, ab) = (sys.clone(), stop.clone(), rel.clone(), ab.clone());
                    hs.push(thread::spawn(move || {
                        let mut r = Rng(5 + w);
                        let mut ctx = Ctx::new();
                        let mut rid = w << 40;
                        while !stop.load(Relaxed) {
                            rid += 1;
                            let q = grant_request(&sys.st, &mut r, rid);
                            match sys.execute(&q, &mut ctx) {
                                Outcome::Released => {
                                    rel.fetch_add(1, Relaxed);
                                }
                                Outcome::Aborted => {
                                    ab.fetch_add(1, Relaxed);
                                }
                                _ => {}
                            }
                        }
                    }));
                }
                if rate > 0 {
                    let (sys, stop) = (sys.clone(), stop.clone());
                    hs.push(thread::spawn(move || {
                        let src = UpdSource::new();
                        let mut r = Rng(77);
                        let period = Duration::from_nanos(1_000_000_000 / rate);
                        let mut next = Instant::now();
                        while !stop.load(Relaxed) {
                            next += period;
                            // decision-neutral updates: versions change, decisions do not
                            let u = match r.below(4) {
                                0 => {
                                    let p = r.below(N_PAT as u64) as u32;
                                    let cur = sys.st.consent[p as usize].load(Relaxed);
                                    src.make(UpdKind::Consent, p, (cur & 0xffff_ffff) ^ 0x80)
                                }
                                1 => {
                                    let c = r.below(N_CRED as u64) as u32;
                                    src.make(UpdKind::CredAttr, c, sys.st.cred[c as usize].load(Relaxed))
                                }
                                2 => {
                                    let c = r.below(N_CRED as u64) as u32;
                                    src.make(UpdKind::Revoke, c, sys.st.revoked[c as usize].load(Relaxed))
                                }
                                _ => {
                                    let o = r.below(N_OBJ as u64) as u32;
                                    src.make(UpdKind::Relabel, o, sys.st.label[o as usize].load(Relaxed))
                                }
                            };
                            sys.update(&u);
                            while Instant::now() < next && !stop.load(Relaxed) {
                                std::hint::spin_loop();
                            }
                        }
                    }));
                }
                thread::sleep(Duration::from_secs_f64(secs));
                stop.store(true, Relaxed);
                for h in hs {
                    h.join().unwrap();
                }
                let (re, abt) = (rel.load(Relaxed), ab.load(Relaxed));
                rows.push(format!("{},{},{},{},{},{:.5}", q(&cfg_by_name(sn).name), rate, run, re, abt, 100.0 * abt as f64 / (re + abt).max(1) as f64));
            }
        }
        eprintln!("  e11 {} done", sn);
    }
    write_csv(a, "e11_updates.csv", "system,rate_per_s,run,releases,aborts,abort_rate_pct", &rows);
}

// ---------------------------------------------------------------- E12 metadata
fn e12(a: &Args) {
    let pol = padded_equivalent(16);
    let mut rows = vec![];
    for sn in pick_names(a, &["A", "B", "B+", "C", "C+"]) {
        let sn = sn.as_str();
        let sys = new_sys(cfg_by_name(sn), a.seed, Some(&pol), AuditMode::NoSync, None);
        let mut r = Rng(a.seed ^ 12);
        let mut ctx = Ctx::new();
        ctx.count_bytes = true;
        let (mut n, mut rel) = (0u64, 0u64);
        for i in 0..2000u64 {
            let q = grant_request(&sys.st, &mut r, i + 1);
            n += 1;
            rel += (sys.execute(&q, &mut ctx) == Outcome::Released) as u64;
        }
        rows.push(format!("{},{},{},{:.2},{:.2},{}", q(&cfg_by_name(sn).name), n, rel, ctx.host_bytes as f64 / n as f64, ctx.near_bytes as f64 / n as f64, OBJ_BYTES));
    }
    write_csv(a, "e12_metadata.csv", "system,requests,releases,host_visible_B_per_req,near_memory_B_per_req,payload_B_per_release", &rows);
}

// ---------------------------------------------------------------- X1 external PDP equivalence
/// Decision equivalence of the registered external engine against the source
/// interpreter, on the boundary suite and random policies (same generators as E1).
fn x1(a: &Args) {
    let p = pdp().expect("x1 needs a registered external PDP");
    let mut r = Rng(a.seed);
    let (npol, nev) = if a.quick { (200, 100) } else { (2000, 400) };
    let mut summary = vec![];
    for suite in ["boundary", "random"] {
        let policies: Vec<String> = if suite == "boundary" {
            boundary_policies()
        } else {
            (0..npol)
                .map(|_| {
                    let n = 4 + r.below(93) as usize; // 4..96 predicates, as in E1
                    to_text(&random_ast(&mut r, n, 0))
                })
                .collect()
        };
        let (mut evals, mut mism, mut fg, mut fd, mut acc) = (0u64, 0u64, 0u64, 0u64, 0u64);
        for src in &policies {
            let c = match compile(src) {
                Ok(c) => c,
                Err(_) => continue,
            };
            acc += 1;
            let n = if suite == "boundary" { 139 } else { nev };
            for _ in 0..n {
                let at = if suite == "boundary" { boundary_attrs(&mut r) } else { random_attrs(&mut r) };
                let s = interp(&c.ast, &at);
                let e = p.decide(&c, &at);
                evals += 1;
                mism += (s != e) as u64;
                fg += (e && !s) as u64;
                fd += (!e && s) as u64;
            }
        }
        summary.push(format!("{},{},{},{},{},{},{}", q(&p.name()), suite, acc, evals, mism, fg, fd));
    }
    write_csv(a, "x1_engine_equivalence.csv", "engine,suite,policies,evaluations,mismatches,false_grants,false_denials", &summary);
}

pub fn run(argv: Vec<String>) {
    let (cmd, a) = args(argv);
    let t0 = Instant::now();
    match cmd.as_str() {
        "e1" => e1(&a),
        "e2" => e2(&a),
        "e3" => e3(&a),
        "e4" => e4(&a),
        "e5" => e5(&a),
        "e6" => e6(&a),
        "e7" => e7(&a),
        "e8" => e8(&a),
        "e9" => e9(&a),
        "e10" => e10(&a),
        "e11" => e11(&a),
        "e12" => e12(&a),
        "x1" => x1(&a),
        "audit-child" => audit_child(&a),
        _ => {
            eprintln!("usage: pnm <e1..e12|x1> [--out DIR] [--quick] [--threads 1,2,4] [--runs N] [--secs S] [--seed N] [--systems A,A-ext,C+,C+:d]");
            std::process::exit(2);
        }
    }
    if cmd != "audit-child" {
        eprintln!("{} finished in {:.1}s", cmd, t0.elapsed().as_secs_f64());
    }
}
