//! Baseline A with Cedar (cedar-policy 4.16.0) as the policy decision point.
//!
//! Each policy of the bounded language L is translated once into a Cedar policy
//!   permit(principal, action, resource) when { <condition> };
//! and cached. Per request, the host passes every authorization input as the
//! Cedar request context and asks Cedar's Authorizer for the decision. Everything
//! else (stores, workloads, audit log, host transfer, oracle, injection points)
//! is the unchanged harness of the prototype, configuration A.
use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, RestrictedExpression};
use pnmabac::policy::*;
use pnmabac::systems::{register_pdp, Pdp};
use std::cell::RefCell;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, RwLock};

mod translate;
pub use translate::to_cedar;

pub fn policy_text(c: &Compiled) -> String {
    format!("permit(principal, action, resource) when {{ {} }};", to_cedar(&c.ast))
}

struct Entry {
    set: PolicySet,
    bytes: u64,
}

pub struct CedarPdp {
    auth: Authorizer,
    entities: Entities,
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    cache: RwLock<HashMap<String, Arc<Entry>>>,
}

thread_local! {
    static LAST: RefCell<Option<(String, Arc<Entry>)>> = const { RefCell::new(None) };
}

impl CedarPdp {
    pub fn new() -> CedarPdp {
        CedarPdp {
            auth: Authorizer::new(),
            entities: Entities::empty(),
            principal: EntityUid::from_str(r#"Clinician::"requester""#).unwrap(),
            action: EntityUid::from_str(r#"Action::"read""#).unwrap(),
            resource: EntityUid::from_str(r#"Record::"object""#).unwrap(),
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Parsed policy set for `c`, translated and parsed once per distinct policy
    /// (policy installation), then reused.
    fn entry(&self, c: &Compiled) -> Arc<Entry> {
        if let Some(e) = LAST.with(|l| l.borrow().as_ref().filter(|(s, _)| *s == c.source).map(|(_, e)| e.clone())) {
            return e;
        }
        let hit = self.cache.read().unwrap().get(&c.source).cloned();
        let e = match hit {
            Some(e) => e,
            None => {
                let txt = policy_text(c);
                let set = PolicySet::from_str(&txt).unwrap_or_else(|e| panic!("cedar rejected {}: {}", txt, e));
                let e = Arc::new(Entry { set, bytes: txt.len() as u64 });
                self.cache.write().unwrap().insert(c.source.clone(), e.clone());
                e
            }
        };
        LAST.with(|l| *l.borrow_mut() = Some((c.source.clone(), e.clone())));
        e
    }

    fn context(a: &Attrs) -> Context {
        let long = |x: u64| RestrictedExpression::new_long(x as i64);
        // consent is a purpose bit mask in L; Cedar has no bit operations, so the host
        // passes the set of consented purposes (purposes 0..15, as in L).
        let consent: Vec<RestrictedExpression> =
            (0..16u64).filter(|b| (a[F_CONSENT] >> b) & 1 == 1).map(|b| RestrictedExpression::new_long(b as i64)).collect();
        Context::from_pairs([
            ("role".to_string(), long(a[F_ROLE])),
            ("cdept".to_string(), long(a[F_CDEPT])),
            ("odept".to_string(), long(a[F_ODEPT])),
            ("sens".to_string(), long(a[F_SENS])),
            ("purpose".to_string(), long(a[F_PURPOSE])),
            ("consent".to_string(), RestrictedExpression::new_set(consent)),
            ("emerg".to_string(), long(a[F_EMERG])),
            ("revoked".to_string(), long(a[F_REVOKED])),
            ("clock".to_string(), long(a[F_CLOCK])),
            ("otype".to_string(), long(a[F_OTYPE])),
        ])
        .expect("context")
    }
}

impl Pdp for CedarPdp {
    fn name(&self) -> String {
        "Cedar 4.16.0".into()
    }
    fn decide(&self, c: &Compiled, a: &Attrs) -> bool {
        let e = self.entry(c);
        let req = Request::new(self.principal.clone(), self.action.clone(), self.resource.clone(), Self::context(a), None).expect("request");
        self.auth.is_authorized(&req, &e.set, &self.entities).decision() == Decision::Allow
    }
    fn policy_bytes(&self, c: &Compiled) -> u64 {
        self.entry(c).bytes
    }
}

fn main() {
    register_pdp(Box::new(CedarPdp::new()));
    pnmabac::driver::run(std::env::args().collect());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base_policy_translates_and_agrees() {
        let p = CedarPdp::new();
        let c = compile(BASE_POLICY).unwrap();
        let mut r = Rng(11);
        for _ in 0..5000 {
            let a = random_attrs(&mut r);
            assert_eq!(p.decide(&c, &a), interp(&c.ast, &a));
        }
    }
}
