//! Bounded clinical ABAC language L, source interpreter, compiler to padded
//! fixed-width microcode (Algorithm 1) and dependency certificate Delta.

pub const NF: usize = 10;
pub const F_ROLE: usize = 0; // credential store CR
pub const F_CDEPT: usize = 1; // CR
pub const F_ODEPT: usize = 2; // object label (v_o)
pub const F_SENS: usize = 3; // object label
pub const F_PURPOSE: usize = 4; // request
pub const F_CONSENT: usize = 5; // consent store CN (bit mask of purposes)
pub const F_EMERG: usize = 6; // CN
pub const F_REVOKED: usize = 7; // revocation store RV
pub const F_CLOCK: usize = 8; // controller clock CLK
pub const F_OTYPE: usize = 9; // object label

pub const N_MAX: usize = 256;
pub const MAX_STACK: usize = 32;

pub const D_PI: u8 = 1;
pub const D_CN: u8 = 2;
pub const D_RV: u8 = 4;
pub const D_CR: u8 = 8;
pub const D_CLK: u8 = 16;

pub type Attrs = [u64; NF];

#[derive(Clone, Debug, PartialEq)]
pub enum Pred {
    RoleIn(u16),
    DeptMatch,
    DeptEq(u16),
    SensLe(u16),
    PurposeIn(u16),
    Consent,
    Emergency,
    Revoked,
    TimeIn(u16, u16),
    TypeEq(u16),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ast {
    P(Pred),
    And(Vec<Ast>),
    Or(Vec<Ast>),
    Not(Box<Ast>),
}

// ---------------------------------------------------------------- parser
fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '(' | ')' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                out.push(ch.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn num(t: &str, max: u64) -> Result<u16, String> {
    let v: u64 = t.parse().map_err(|_| format!("not a number: {}", t))?;
    if v > max {
        return Err(format!("value out of range: {}", v));
    }
    Ok(v as u16)
}

fn parse_expr(toks: &[String], i: &mut usize, depth: usize) -> Result<Ast, String> {
    if depth > 64 {
        return Err("nesting too deep".into());
    }
    if *i >= toks.len() || toks[*i] != "(" {
        return Err("expected (".into());
    }
    *i += 1;
    let head = toks.get(*i).ok_or("unexpected end")?.clone();
    *i += 1;
    let mut args: Vec<String> = Vec::new();
    let mut subs: Vec<Ast> = Vec::new();
    while *i < toks.len() && toks[*i] != ")" {
        if toks[*i] == "(" {
            subs.push(parse_expr(toks, i, depth + 1)?);
        } else {
            args.push(toks[*i].clone());
            *i += 1;
        }
    }
    if *i >= toks.len() {
        return Err("unbalanced".into());
    }
    *i += 1; // ')'
    let set = |args: &Vec<String>| -> Result<u16, String> {
        if args.is_empty() {
            return Err("empty set".into());
        }
        let mut m = 0u16;
        for a in args {
            m |= 1u16 << num(a, 15)?;
        }
        Ok(m)
    };
    let leaf = |p: Pred, subs: &Vec<Ast>| -> Result<Ast, String> {
        if !subs.is_empty() {
            return Err("predicate takes no sub-expression".into());
        }
        Ok(Ast::P(p))
    };
    match head.as_str() {
        "and" | "or" => {
            if !args.is_empty() || subs.len() < 1 {
                return Err("bad connective".into());
            }
            Ok(if head == "and" { Ast::And(subs) } else { Ast::Or(subs) })
        }
        "not" => {
            if !args.is_empty() || subs.len() != 1 {
                return Err("bad not".into());
            }
            Ok(Ast::Not(Box::new(subs.into_iter().next().unwrap())))
        }
        "role-in" => leaf(Pred::RoleIn(set(&args)?), &subs),
        "purpose-in" => leaf(Pred::PurposeIn(set(&args)?), &subs),
        "dept-match" if args.is_empty() => leaf(Pred::DeptMatch, &subs),
        "consent" if args.is_empty() => leaf(Pred::Consent, &subs),
        "emergency" if args.is_empty() => leaf(Pred::Emergency, &subs),
        "revoked" if args.is_empty() => leaf(Pred::Revoked, &subs),
        "dept-eq" if args.len() == 1 => leaf(Pred::DeptEq(num(&args[0], 65535)?), &subs),
        "sens-le" if args.len() == 1 => leaf(Pred::SensLe(num(&args[0], 65535)?), &subs),
        "type-eq" if args.len() == 1 => leaf(Pred::TypeEq(num(&args[0], 65535)?), &subs),
        "time-in" if args.len() == 2 => {
            let lo = num(&args[0], 1439)?;
            let hi = num(&args[1], 1439)?;
            if lo > hi {
                return Err("empty interval".into());
            }
            leaf(Pred::TimeIn(lo, hi), &subs)
        }
        other => Err(format!("construct outside L: {}", other)),
    }
}

pub fn parse(s: &str) -> Result<Ast, String> {
    let toks = tokenize(s);
    let mut i = 0;
    let a = parse_expr(&toks, &mut i, 0)?;
    if i != toks.len() {
        return Err("trailing tokens".into());
    }
    Ok(a)
}

pub fn to_text(a: &Ast) -> String {
    match a {
        Ast::P(p) => match p {
            Pred::RoleIn(m) => format!("(role-in{})", set_text(*m)),
            Pred::PurposeIn(m) => format!("(purpose-in{})", set_text(*m)),
            Pred::DeptMatch => "(dept-match)".into(),
            Pred::DeptEq(v) => format!("(dept-eq {})", v),
            Pred::SensLe(v) => format!("(sens-le {})", v),
            Pred::Consent => "(consent)".into(),
            Pred::Emergency => "(emergency)".into(),
            Pred::Revoked => "(revoked)".into(),
            Pred::TimeIn(l, h) => format!("(time-in {} {})", l, h),
            Pred::TypeEq(v) => format!("(type-eq {})", v),
        },
        Ast::And(v) => format!("(and {})", v.iter().map(to_text).collect::<Vec<_>>().join(" ")),
        Ast::Or(v) => format!("(or {})", v.iter().map(to_text).collect::<Vec<_>>().join(" ")),
        Ast::Not(x) => format!("(not {})", to_text(x)),
    }
}
fn set_text(m: u16) -> String {
    (0..16).filter(|b| m >> b & 1 == 1).map(|b| format!(" {}", b)).collect()
}

pub fn count_preds(a: &Ast) -> usize {
    match a {
        Ast::P(_) => 1,
        Ast::And(v) | Ast::Or(v) => v.iter().map(count_preds).sum(),
        Ast::Not(x) => count_preds(x),
    }
}

// ---------------------------------------------------------------- source interpreter
pub fn eval_pred(p: &Pred, a: &Attrs) -> bool {
    match p {
        Pred::RoleIn(m) => a[F_ROLE] < 16 && (m >> a[F_ROLE]) & 1 == 1,
        Pred::PurposeIn(m) => a[F_PURPOSE] < 16 && (m >> a[F_PURPOSE]) & 1 == 1,
        Pred::DeptMatch => a[F_CDEPT] == a[F_ODEPT],
        Pred::DeptEq(v) => a[F_ODEPT] == *v as u64,
        Pred::SensLe(v) => a[F_SENS] <= *v as u64,
        Pred::Consent => a[F_PURPOSE] < 16 && (a[F_CONSENT] >> a[F_PURPOSE]) & 1 == 1,
        Pred::Emergency => a[F_EMERG] == 1,
        Pred::Revoked => a[F_REVOKED] == 1,
        Pred::TimeIn(l, h) => a[F_CLOCK] >= *l as u64 && a[F_CLOCK] <= *h as u64,
        Pred::TypeEq(v) => a[F_OTYPE] == *v as u64,
    }
}

pub fn interp(ast: &Ast, a: &Attrs) -> bool {
    match ast {
        Ast::P(p) => eval_pred(p, a),
        Ast::And(v) => v.iter().all(|x| interp(x, a)),
        Ast::Or(v) => v.iter().any(|x| interp(x, a)),
        Ast::Not(x) => !interp(x, a),
    }
}

// ---------------------------------------------------------------- microcode
// layout: op[0..4] f1[4..8] f2[8..12] imm[16..32] hi[32..48]
pub const OP_NOP: u64 = 0;
pub const OP_IN: u64 = 1;
pub const OP_EQF: u64 = 2;
pub const OP_EQ: u64 = 3;
pub const OP_RANGE: u64 = 4;
pub const OP_CONSENT: u64 = 5;
pub const OP_AND: u64 = 6;
pub const OP_OR: u64 = 7;
pub const OP_NOT: u64 = 8;

fn ins(op: u64, f1: usize, f2: usize, imm: u64, hi: u64) -> u64 {
    op | ((f1 as u64) << 4) | ((f2 as u64) << 8) | (imm << 16) | (hi << 32)
}

#[derive(Clone, Debug)]
pub struct Compiled {
    pub source: String,
    pub ast: Ast,
    pub code: Vec<u64>,       // real instructions
    pub padded: Vec<u64>,     // N_MAX instructions
    pub delta: u8,            // dependency certificate
    pub preds: usize,
}

fn lower(a: &Ast, out: &mut Vec<u64>, delta: &mut u8, depth: usize, maxd: &mut usize) {
    if depth > *maxd {
        *maxd = depth;
    }
    match a {
        Ast::P(p) => {
            let i = match p {
                Pred::RoleIn(m) => {
                    *delta |= D_CR;
                    ins(OP_IN, F_ROLE, 0, *m as u64, 0)
                }
                Pred::PurposeIn(m) => ins(OP_IN, F_PURPOSE, 0, *m as u64, 0),
                Pred::DeptMatch => {
                    *delta |= D_CR;
                    ins(OP_EQF, F_CDEPT, F_ODEPT, 0, 0)
                }
                Pred::DeptEq(v) => ins(OP_EQ, F_ODEPT, 0, *v as u64, 0),
                Pred::SensLe(v) => ins(OP_RANGE, F_SENS, 0, 0, *v as u64),
                Pred::Consent => {
                    *delta |= D_CN;
                    ins(OP_CONSENT, F_CONSENT, F_PURPOSE, 0, 0)
                }
                Pred::Emergency => {
                    *delta |= D_CN;
                    ins(OP_EQ, F_EMERG, 0, 1, 0)
                }
                Pred::Revoked => {
                    *delta |= D_RV;
                    ins(OP_EQ, F_REVOKED, 0, 1, 0)
                }
                Pred::TimeIn(l, h) => {
                    *delta |= D_CLK;
                    ins(OP_RANGE, F_CLOCK, 0, *l as u64, *h as u64)
                }
                Pred::TypeEq(v) => ins(OP_EQ, F_OTYPE, 0, *v as u64, 0),
            };
            out.push(i);
        }
        Ast::And(v) | Ast::Or(v) => {
            let op = if matches!(a, Ast::And(_)) { OP_AND } else { OP_OR };
            lower(&v[0], out, delta, depth + 1, maxd);
            for x in &v[1..] {
                lower(x, out, delta, depth + 2, maxd);
                out.push(ins(op, 0, 0, 0, 0));
            }
        }
        Ast::Not(x) => {
            lower(x, out, delta, depth + 1, maxd);
            out.push(ins(OP_NOT, 0, 0, 0, 0));
        }
    }
}

/// Algorithm 1. `with_pi=false` reproduces the v1 certificate that omits Pi.
pub fn compile_opts(src: &str, with_pi: bool) -> Result<Compiled, String> {
    let ast = parse(src)?;
    let mut code = Vec::new();
    let mut delta = if with_pi { D_PI } else { 0 };
    let mut maxd = 0;
    lower(&ast, &mut code, &mut delta, 1, &mut maxd);
    if code.len() > N_MAX {
        return Err(format!("program of {} instructions exceeds N_max", code.len()));
    }
    if maxd + 1 >= MAX_STACK {
        return Err("stack depth exceeds fixed width".into());
    }
    // Pad with identity pairs (push true; AND): the decision is unchanged and every
    // padding step carries the same stack data dependency as a real instruction.
    // An odd remainder gets one NOP.
    let mut padded = code.clone();
    // PNM_PAD=nop selects the no-op padding variant reported in the leakage section.
    let nop_padding = std::env::var("PNM_PAD").map(|v| v == "nop").unwrap_or(false);
    while !nop_padding && padded.len() + 2 <= N_MAX {
        padded.push(ins(OP_RANGE, F_SENS, 0, 0, 0xffff)); // always true
        padded.push(ins(OP_AND, 0, 0, 0, 0));
    }
    padded.resize(N_MAX, ins(OP_NOP, 0, 0, 0, 0));
    let preds = count_preds(&ast);
    Ok(Compiled { source: src.to_string(), ast, code, padded, delta, preds })
}

pub fn compile(src: &str) -> Result<Compiled, String> {
    compile_opts(src, true)
}

/// Variable-work evaluation over the real instructions (v1 and baselines).
pub fn eval_fast(code: &[u64], a: &Attrs) -> bool {
    let mut st = [0u64; 64];
    let mut sp = 0usize;
    for &i in code {
        let op = i & 0xf;
        let f1 = ((i >> 4) & 0xf) as usize;
        let f2 = ((i >> 8) & 0xf) as usize;
        let imm = (i >> 16) & 0xffff;
        let hi = (i >> 32) & 0xffff;
        match op {
            OP_IN => {
                st[sp] = if a[f1] < 16 { (imm >> a[f1]) & 1 } else { 0 };
                sp += 1
            }
            OP_EQF => {
                st[sp] = (a[f1] == a[f2]) as u64;
                sp += 1
            }
            OP_EQ => {
                st[sp] = (a[f1] == imm) as u64;
                sp += 1
            }
            OP_RANGE => {
                st[sp] = (a[f1] >= imm && a[f1] <= hi) as u64;
                sp += 1
            }
            OP_CONSENT => {
                st[sp] = if a[f2] < 16 { (a[f1] >> a[f2]) & 1 } else { 0 };
                sp += 1
            }
            OP_AND => {
                st[sp - 2] &= st[sp - 1];
                sp -= 1
            }
            OP_OR => {
                st[sp - 2] |= st[sp - 1];
                sp -= 1
            }
            OP_NOT => st[sp - 1] ^= 1,
            _ => {}
        }
    }
    st[0] == 1
}

/// Constant-work evaluation: always N_MAX instructions, branch-free selection,
/// NOP writes only the scratch slot 63.
#[inline(never)]
pub fn eval_ct(padded: &[u64], a: &Attrs) -> bool {
    let mut st = [0u64; 64];
    let mut sp: usize = 0;
    let n = padded.len();
    for k in 0..n {
        let i = padded[k];
        let op = (i & 0xf) as usize;
        let f1 = ((i >> 4) & 0xf) as usize % NF;
        let f2 = ((i >> 8) & 0xf) as usize % NF;
        let imm = (i >> 16) & 0xffff;
        let hi = (i >> 32) & 0xffff;
        let x = a[f1];
        let y = a[f2];
        let xs = x & 15;
        let ys = y & 15;
        let lt16x = (x < 16) as u64;
        let lt16y = (y < 16) as u64;
        let top = st[sp.wrapping_sub(1) & 63];
        let sec = st[sp.wrapping_sub(2) & 63];
        let vals: [u64; 9] = [
            0,
            ((imm >> xs) & 1) & lt16x,
            (x == y) as u64,
            (x == imm) as u64,
            ((x >= imm) as u64) & ((x <= hi) as u64),
            ((x >> ys) & 1) & lt16y,
            top & sec,
            top | sec,
            top ^ 1,
        ];
        let widx: [usize; 9] = [63, sp, sp, sp, sp, sp, sp.wrapping_sub(2), sp.wrapping_sub(2), sp.wrapping_sub(1)];
        let dsp: [usize; 9] = [0, 1, 1, 1, 1, 1, usize::MAX, usize::MAX, 0];
        let o = op % 9;
        st[widx[o] & 63] = vals[o];
        sp = sp.wrapping_add(dsp[o]) & 63;
    }
    st[0] == 1
}

// ---------------------------------------------------------------- generators
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn f64(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

pub fn random_pred(r: &mut Rng) -> Pred {
    let mask = |r: &mut Rng| -> u16 {
        let m = (r.next() & 0xffff) as u16 & 0x00ff;
        if m == 0 { 1 } else { m }
    };
    match r.below(10) {
        0 => Pred::RoleIn(mask(r)),
        1 => Pred::DeptMatch,
        2 => Pred::DeptEq(r.below(8) as u16),
        3 => Pred::SensLe(r.below(5) as u16),
        4 => Pred::PurposeIn(mask(r)),
        5 => Pred::Consent,
        6 => Pred::Emergency,
        7 => Pred::Revoked,
        8 => {
            let lo = r.below(1440) as u16;
            let hi = lo + r.below((1440 - lo as u64).max(1)) as u16;
            Pred::TimeIn(lo, hi.min(1439))
        }
        _ => Pred::TypeEq(r.below(8) as u16),
    }
}

/// Random formula with exactly `n` predicates, bounded depth.
pub fn random_ast(r: &mut Rng, n: usize, depth: usize) -> Ast {
    if n == 1 {
        let p = Ast::P(random_pred(r));
        return if r.below(4) == 0 { Ast::Not(Box::new(p)) } else { p };
    }
    if depth > 6 {
        // flat connective to bound stack depth
        let v: Vec<Ast> = (0..n).map(|_| Ast::P(random_pred(r))).collect();
        return if r.below(2) == 0 { Ast::And(v) } else { Ast::Or(v) };
    }
    let k = 2 + r.below(2) as usize;
    let k = k.min(n);
    let mut sizes = vec![1usize; k];
    for _ in 0..(n - k) {
        let j = r.below(k as u64) as usize;
        sizes[j] += 1;
    }
    let v: Vec<Ast> = sizes.iter().map(|&s| random_ast(r, s, depth + 1)).collect();
    let node = if r.below(2) == 0 { Ast::And(v) } else { Ast::Or(v) };
    if r.below(6) == 0 { Ast::Not(Box::new(node)) } else { node }
}

pub fn random_attrs(r: &mut Rng) -> Attrs {
    let mut a = [0u64; NF];
    a[F_ROLE] = r.below(10);
    a[F_CDEPT] = r.below(8);
    a[F_ODEPT] = r.below(8);
    a[F_SENS] = r.below(5);
    a[F_PURPOSE] = r.below(8);
    a[F_CONSENT] = r.next() & 0xff;
    a[F_EMERG] = r.below(2);
    a[F_REVOKED] = r.below(2);
    a[F_CLOCK] = r.below(1440);
    a[F_OTYPE] = r.below(8);
    a
}

/// The policy used by races, stress and benchmarks. Every lifecycle update
/// class can reverse its decision.
pub const BASE_POLICY: &str =
    "(and (role-in 1 2 3) (dept-match) (purpose-in 1 2) (consent) (not (revoked)) (sens-le 3) (time-in 480 1139) (type-eq 0))";

/// Logically equivalent policy with `n` predicates (n >= 8): pads BASE with
/// tautologies over fields the base already reads.
pub fn padded_equivalent(n: usize) -> String {
    let mut s = String::from("(and (role-in 1 2 3) (dept-match) (purpose-in 1 2) (consent) (not (revoked)) (sens-le 3) (time-in 480 1139) (type-eq 0)");
    for k in 0..n.saturating_sub(8) {
        // (or p (not p)) costs 2 predicates; single tautologies cost 1
        match k % 3 {
            0 => s.push_str(" (role-in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)"),
            1 => s.push_str(" (sens-le 65535)"),
            _ => s.push_str(" (time-in 0 1439)"),
        }
    }
    s.push(')');
    s
}

/// The 17 rejection cases outside L or beyond the fixed width.
pub fn rejection_suite() -> Vec<String> {
    let mut v: Vec<String> = vec![
        "(call external-pdp)".into(),
        "(and (role-in 1) (lookup-registry 3))".into(),
        "(let x (role-in 1) x)".into(),
        "(policy-ref 2)".into(),
        "(regex dept \".*\")".into(),
        "(and (role-in 1) (forall p (consent)))".into(),
        "(role-in)".into(),
        "(time-in 900 100)".into(),
        "(time-in 0 5000)".into(),
        "(role-in 99)".into(),
        "(not (role-in 1) (role-in 2))".into(),
        "(and (role-in 1)".into(),
        "(dept-match 3)".into(),
        "(consent (role-in 1))".into(),
        "(and)".into(),
    ];
    // beyond N_max instructions
    let mut big = String::from("(and");
    for _ in 0..200 {
        big.push_str(" (role-in 1)");
    }
    big.push(')');
    v.push(big);
    // beyond fixed stack width
    let mut deep = String::new();
    for _ in 0..40 {
        deep.push_str("(or (role-in 1) ");
    }
    deep.push_str("(role-in 2)");
    for _ in 0..40 {
        deep.push(')');
    }
    v.push(deep);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equivalence_small() {
        let mut r = Rng(7);
        for _ in 0..300 {
            let n = 1 + r.below(40) as usize;
            let ast = random_ast(&mut r, n, 0);
            let src = to_text(&ast);
            let c = compile(&src).unwrap();
            for _ in 0..50 {
                let a = random_attrs(&mut r);
                let s = interp(&c.ast, &a);
                assert_eq!(s, eval_fast(&c.code, &a), "{}", src);
                assert_eq!(s, eval_ct(&c.padded, &a), "{}", src);
            }
        }
    }
    #[test]
    fn rejects() {
        for s in rejection_suite() {
            assert!(compile(&s).is_err(), "accepted {}", s);
        }
    }
    #[test]
    fn padded_eq() {
        let a8 = compile(&padded_equivalent(8)).unwrap();
        let a96 = compile(&padded_equivalent(96)).unwrap();
        assert_eq!(a8.preds, 8);
        assert_eq!(a96.preds, 96);
        let mut r = Rng(3);
        for _ in 0..2000 {
            let a = random_attrs(&mut r);
            assert_eq!(eval_ct(&a8.padded, &a), eval_ct(&a96.padded, &a));
        }
    }
}
