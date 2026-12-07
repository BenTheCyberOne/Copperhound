//! What a query needs from the data: the node labels, relationship kinds and
//! node properties without which it cannot return a row. Lets a caller tell
//! "nothing found" from "not collected" (`ch_analysis::coverage`).
//!
//! Only what is certain counts: required (non-`OPTIONAL`) `MATCH` patterns,
//! node-pattern properties, and conditions at the top level of the `MATCH`
//! filter (joined by `AND`, not negated) that are false or null when the
//! property is missing. Anything else is left out, so the result may miss a
//! need but never names one the query can do without.

use crate::ast::{Clause, CmpOp, Expr, LabelPred, Lit, Pattern, Query};

/// One element a match depends on.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Need {
    /// A built-in node kind, by name (`EnterpriseCA`).
    Label(String),
    /// A relationship kind, by name (`HasSession`).
    Edge(String),
    /// A node property key, lower-cased.
    Prop(String),
}

/// Groups of alternatives: the query can only return rows if, for every
/// group, at least one of its needs is present in the data.
pub type Needs = Vec<Vec<Need>>;

/// The needs of each `UNION` part. The query can return rows if any part can.
pub fn needs(q: &Query) -> Vec<Needs> {
    q.parts
        .iter()
        .map(|part| {
            let mut out: Needs = Vec::new();
            let mut node_vars: Vec<&str> = Vec::new();
            for c in &part.clauses {
                let Clause::Match { optional: false, patterns, filter } = c else { continue };
                for p in patterns {
                    pattern(p, &mut out, &mut node_vars);
                }
                if let Some(f) = filter {
                    conjuncts(f, &node_vars, &mut out);
                }
            }
            for g in &mut out {
                g.sort();
                g.dedup();
            }
            out.sort();
            out.dedup();
            out
        })
        .collect()
}

fn pattern<'a>(p: &'a Pattern, out: &mut Needs, node_vars: &mut Vec<&'a str>) {
    for n in &p.nodes {
        if let Some(v) = &n.var {
            node_vars.push(v);
        }
        for group in &n.labels {
            // A catch-all, tag or custom kind in the group satisfies it.
            let kinds: Option<Vec<Need>> =
                group.iter().map(|l| if let LabelPred::Kind(k) = l { Some(Need::Label(k.as_str().to_string())) } else { None }).collect();
            if let Some(k) = kinds.filter(|k| !k.is_empty()) {
                out.push(k);
            }
        }
        for (key, value) in &n.props {
            if !matches!(value, Expr::Lit(Lit::Null)) {
                out.push(vec![Need::Prop(key.to_ascii_lowercase())]);
            }
        }
    }
    for r in &p.rels {
        let zero_hops = matches!(r.var_len, Some((0, _)));
        if !r.kinds.is_empty() && !zero_hops {
            out.push(r.kinds.iter().map(|k| Need::Edge(k.clone())).collect());
        }
    }
}

/// Needs of a filter's top-level `AND` terms.
fn conjuncts(e: &Expr, node_vars: &[&str], out: &mut Needs) {
    let prop = |e: &Expr| match e {
        Expr::Prop(base, key) if matches!(&**base, Expr::Var(v, _) if node_vars.contains(&v.as_str())) => Some(key.to_ascii_lowercase()),
        _ => None,
    };
    match e {
        Expr::And(a, b) => {
            conjuncts(a, node_vars, out);
            conjuncts(b, node_vars, out);
        }
        // Either side may hold: a row needs one of A's groups or one of B's,
        // so each A group joined with each B group is a group of alternatives
        // (a group both sides need stays as it is).
        Expr::Or(a, b) => {
            let (mut na, mut nb) = (Vec::new(), Vec::new());
            conjuncts(a, node_vars, &mut na);
            conjuncts(b, node_vars, &mut nb);
            for ga in &na {
                for gb in &nb {
                    let mut g: Vec<Need> = ga.iter().chain(gb).cloned().collect();
                    g.sort();
                    g.dedup();
                    if !out.contains(&g) {
                        out.push(g);
                    }
                }
            }
        }
        // `n.flag` alone: null is false.
        Expr::Prop(..) => out.extend(prop(e).map(|k| vec![Need::Prop(k)])),
        // `IS NOT NULL`.
        Expr::IsNull(a, false) => out.extend(prop(a).map(|k| vec![Need::Prop(k)])),
        // Comparisons with a null side are null; `<>` is left out (`null <> x`
        // is null too, but it reads as "anything but", so keep it simple).
        Expr::Cmp(a, op, b) if *op != CmpOp::Ne => {
            for side in [a, b] {
                if let Some(k) = prop(side) {
                    out.push(vec![Need::Prop(k)]);
                }
            }
        }
        // A positive pattern predicate: `WHERE (a)-[:MemberOf]->(g)`.
        Expr::Pattern(p) => {
            let mut vars = node_vars.to_vec();
            pattern(p, out, &mut vars);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(q: &str) -> Vec<Needs> {
        needs(&crate::parse_syntax(q).unwrap())
    }
    fn l(s: &str) -> Need {
        Need::Label(s.into())
    }
    fn e(s: &str) -> Need {
        Need::Edge(s.into())
    }
    fn p(s: &str) -> Need {
        Need::Prop(s.into())
    }

    #[test]
    fn patterns_and_filters() {
        assert_eq!(
            n("MATCH (u:User)-[r:HasSession|AdminTo]->(c:Computer {haslaps: false}) WHERE u.enabled AND c.OperatingSystem STARTS WITH 'Win' RETURN r"),
            vec![vec![
                vec![l("Computer")],
                vec![l("User")],
                vec![e("AdminTo"), e("HasSession")],
                vec![p("enabled")],
                vec![p("haslaps")],
                vec![p("operatingsystem")],
            ]]
        );
        // Label alternation is one group; a catch-all label drops its group.
        assert_eq!(n("MATCH (n:User|Computer) RETURN n"), vec![vec![vec![l("Computer"), l("User")]]]);
        assert_eq!(n("MATCH (n:Base) RETURN n"), vec![Vec::<Vec<Need>>::new()]);
        // IN and reversed comparisons, IS NOT NULL.
        assert_eq!(
            n("MATCH (n) WHERE n.keyalgorithm IN ['RSA'] AND 2048 > n.keysize AND n.x IS NOT NULL RETURN n"),
            vec![vec![vec![p("keyalgorithm")], vec![p("keysize")], vec![p("x")]]]
        );
    }

    #[test]
    fn leaves_out_what_is_not_certain() {
        // Negated, <>, IS NULL, null literal, relationship properties; an OR
        // with an uncertain side.
        assert_eq!(
            n("MATCH (n)-[r:MemberOf]->(g) WHERE NOT n.tier0 AND (n.a = 1 OR NOT n.b = 2) AND n.c <> 1 AND n.d IS NULL AND r.lastseen > 0 RETURN n"),
            vec![vec![vec![e("MemberOf")]]]
        );
        assert_eq!(n("MATCH (n {x: null}) RETURN n"), vec![Vec::<Vec<Need>>::new()]);
        // OPTIONAL MATCH and zero-length hops need nothing.
        assert_eq!(n("MATCH (n:User) OPTIONAL MATCH (n)-[:HasSession]->(c) RETURN n, c"), vec![vec![vec![l("User")]]]);
        assert_eq!(n("MATCH (n:User)-[:MemberOf*0..]->(g) RETURN g"), vec![vec![vec![l("User")]]]);
    }

    #[test]
    fn or_needs_one_side() {
        assert_eq!(
            n("MATCH (n:User) WHERE (n.a = 'x' OR n.a = 'y') AND (n.b = 1 OR n.c = 2) AND ((n.d = 1 AND n.e = 1) OR n.d = 2) RETURN n"),
            vec![vec![vec![l("User")], vec![p("a")], vec![p("b"), p("c")], vec![p("d")], vec![p("d"), p("e")]]]
        );
        // Nested: (a AND b) OR (c AND d) needs a or c, a or d, b or c, b or d.
        assert_eq!(
            n("MATCH (n) WHERE (n.a AND n.b) OR (n.c AND n.d) RETURN n"),
            vec![vec![vec![p("a"), p("c")], vec![p("a"), p("d")], vec![p("b"), p("c")], vec![p("b"), p("d")]]]
        );
    }

    #[test]
    fn unions_and_pattern_predicates() {
        assert_eq!(
            n("MATCH (a:User) WHERE (a)-[:HasSession]->() RETURN a UNION MATCH (b:Computer) RETURN b AS a"),
            vec![vec![vec![l("User")], vec![e("HasSession")]], vec![vec![l("Computer")]]]
        );
    }
}
