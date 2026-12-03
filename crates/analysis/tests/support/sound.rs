//! Shared check: a finding reported as not checked (`coverage::gaps`) never
//! has items.

use ch_analysis::findings::evaluate;

pub fn assert_sound(g: &ch_store::Graph) {
    let tier0 = g.nodes_with_flag(ch_model::flags::TIER0);
    let res = evaluate(g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    for gap in ch_analysis::coverage::gaps(g) {
        for def in &gap.findings {
            if let Some(f) = res.iter().find(|f| f.def.id == def.id) {
                assert_eq!(f.items.len(), 0, "{} has items but is reported as needing {}", def.id, gap.source.id);
            }
        }
    }
}
