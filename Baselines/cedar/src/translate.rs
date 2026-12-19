//! Translation of the bounded language L into Cedar conditions.
use pnmabac::policy::*;

/// Cedar condition equivalent to one L formula.
pub fn to_cedar(a: &Ast) -> String {
    let set = |m: u16| -> String {
        let v: Vec<String> = (0..16).filter(|b| m >> b & 1 == 1).map(|b| b.to_string()).collect();
        format!("[{}]", v.join(", "))
    };
    match a {
        Ast::P(p) => match p {
            Pred::RoleIn(m) => format!("{}.contains(context.role)", set(*m)),
            Pred::PurposeIn(m) => format!("{}.contains(context.purpose)", set(*m)),
            Pred::DeptMatch => "context.cdept == context.odept".into(),
            Pred::DeptEq(v) => format!("context.odept == {}", v),
            Pred::SensLe(v) => format!("context.sens <= {}", v),
            Pred::Consent => "context.consent.contains(context.purpose)".into(),
            Pred::Emergency => "context.emerg == 1".into(),
            Pred::Revoked => "context.revoked == 1".into(),
            Pred::TimeIn(l, h) => format!("(context.clock >= {} && context.clock <= {})", l, h),
            Pred::TypeEq(v) => format!("context.otype == {}", v),
        },
        Ast::And(v) => format!("({})", v.iter().map(to_cedar).collect::<Vec<_>>().join(" && ")),
        Ast::Or(v) => format!("({})", v.iter().map(to_cedar).collect::<Vec<_>>().join(" || ")),
        Ast::Not(x) => format!("!({})", to_cedar(x)),
    }
}

