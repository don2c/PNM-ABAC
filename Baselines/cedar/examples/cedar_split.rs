//! Splits one Cedar decision into request construction and authorization time
//! (16-predicate policy, single thread). Used to explain baseline cost; not a table.
use cedar_policy::{Authorizer, Context, Entities, EntityUid, PolicySet, Request, RestrictedExpression};
use pnmabac::policy::*;
use std::str::FromStr;
use std::time::Instant;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200_000);
    println!("preds,decisions,allowed,build_us,authorize_us");
    for preds in [8usize, 16, 96] {
        let c = compile(&padded_equivalent(preds)).unwrap();
        let txt = format!("permit(principal, action, resource) when {{ {} }};", pnm_cedar_to_cedar(&c.ast));
        let set = PolicySet::from_str(&txt).unwrap();
        let auth = Authorizer::new();
        let ent = Entities::empty();
        let (p, a, r) = (EntityUid::from_str(r#"Clinician::"x""#).unwrap(), EntityUid::from_str(r#"Action::"read""#).unwrap(), EntityUid::from_str(r#"Record::"o""#).unwrap());
        let mut rng = Rng(5);
        let attrs: Vec<Attrs> = (0..1024).map(|_| { let mut x = random_attrs(&mut rng); x[F_ROLE]=1; x[F_CDEPT]=x[F_ODEPT]; x[F_PURPOSE]=1; x[F_CONSENT]=0b110; x[F_REVOKED]=0; x[F_SENS]=2; x[F_CLOCK]=600; x[F_OTYPE]=0; x }).collect();
        let (mut tb, mut ta, mut allow) = (0u128, 0u128, 0u64);
        for i in 0..n {
            let x = &attrs[i % attrs.len()];
            let t0 = Instant::now();
            let l = |v: u64| RestrictedExpression::new_long(v as i64);
            let cons: Vec<_> = (0..16u64).filter(|b| (x[F_CONSENT] >> b) & 1 == 1).map(|b| l(b)).collect();
            let ctx = Context::from_pairs([("role".to_string(), l(x[F_ROLE])), ("cdept".to_string(), l(x[F_CDEPT])), ("odept".to_string(), l(x[F_ODEPT])), ("sens".to_string(), l(x[F_SENS])), ("purpose".to_string(), l(x[F_PURPOSE])), ("consent".to_string(), RestrictedExpression::new_set(cons)), ("emerg".to_string(), l(x[F_EMERG])), ("revoked".to_string(), l(x[F_REVOKED])), ("clock".to_string(), l(x[F_CLOCK])), ("otype".to_string(), l(x[F_OTYPE]))]).unwrap();
            let req = Request::new(p.clone(), a.clone(), r.clone(), ctx, None).unwrap();
            let t1 = Instant::now();
            let d = auth.is_authorized(&req, &set, &ent);
            let t2 = Instant::now();
            allow += (d.decision() == cedar_policy::Decision::Allow) as u64;
            tb += (t1 - t0).as_nanos();
            ta += (t2 - t1).as_nanos();
        }
        println!("{},{},{},{:.3},{:.3}", preds, n, allow, tb as f64 / n as f64 / 1000.0, ta as f64 / n as f64 / 1000.0);
    }
}

#[path = "../src/translate.rs"]
mod translate;
use translate::to_cedar as pnm_cedar_to_cedar;
