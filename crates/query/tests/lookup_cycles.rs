//! Lookups by name return every node with that name, and a variable repeated
//! inside one pattern closes a cycle.

use ch_model::{ek, flags, NodeKind};
use ch_query::run;
use ch_store::{Edge, Graph, GraphParts};
use serde_json::{json, Value};

/// 0 alice(User) -AdminTo-> 1 ws1(Computer) -HasSession-> 0
/// 2 USERS@CORP (Container), 3 USERS@CORP (Group): the same name
/// 4 g1(Group) -MemberOf-> 5 g2(Group) -MemberOf-> 4
/// 6 a node named like alice's object identifier
fn graph() -> Graph {
    let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
    let names = ["ALICE@CORP", "WS1.CORP", "USERS@CORP", "USERS@CORP", "G1@CORP", "G2@CORP", "S-1-5-21-1-1000"];
    let kinds = [NodeKind::User, NodeKind::Computer, NodeKind::Container, NodeKind::Group, NodeKind::Group, NodeKind::Group, NodeKind::Group];
    let (g, _) = Graph::build(GraphParts {
        sessions: Vec::new(),
        kinds: kinds.iter().map(|k| *k as u8).collect(),
        flags: vec![flags::ENABLED; 7],
        names: names.iter().map(|n| Some(n.to_string())).collect(),
        oids: (0..7).map(|i| format!("S-1-5-21-1-{}", 1000 + i)).collect(),
        props: (0..7).map(|_| None).collect(),
        edge_chunks: vec![vec![
            Edge::new(0, 1, ek::ADMIN_TO),
            Edge::new(1, 0, ek::HAS_SESSION),
            Edge::new(4, 5, ek::MEMBER_OF),
            Edge::new(5, 4, ek::MEMBER_OF),
        ]],
        edge_kinds,
        traversable,
        node_kinds: Vec::new(),
    })
    .unwrap();
    g
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q, 100).unwrap_or_else(|e| panic!("{q}: {e}")).rows
}

#[test]
fn name_lookup_returns_every_node_with_the_name() {
    let g = graph();
    for q in [
        "MATCH (n {name:'USERS@CORP'}) RETURN count(n)",
        "MATCH (n) WHERE n.name = 'users@corp' RETURN count(n)",
        "MATCH (n) WHERE n.name IN ['USERS@CORP'] RETURN count(n)",
    ] {
        assert_eq!(rows(&g, q), vec![vec![json!(2)]], "{q}");
    }
    // The label picks one of them, whichever the index lists first.
    assert_eq!(rows(&g, "MATCH (n:Group {name:'USERS@CORP'}) RETURN count(n)"), vec![vec![json!(1)]]);
    assert_eq!(rows(&g, "MATCH (n:Container {name:'USERS@CORP'}) RETURN count(n)"), vec![vec![json!(1)]]);
    // A name that is also another node's identifier finds the node so named.
    assert_eq!(rows(&g, "MATCH (n) WHERE n.name = 'S-1-5-21-1-1000' RETURN n.objectid"), vec![vec![json!("S-1-5-21-1-1006")]]);
    assert_eq!(rows(&g, "MATCH (n) WHERE n.objectid = 'S-1-5-21-1-1000' RETURN n.name"), vec![vec![json!("ALICE@CORP")]]);
}

#[test]
fn repeated_variable_closes_a_cycle() {
    let g = graph();
    assert_eq!(
        rows(&g, "MATCH (u)-[:AdminTo]->(c)-[:HasSession]->(u) RETURN u.name, c.name"),
        vec![vec![json!("ALICE@CORP"), json!("WS1.CORP")]]
    );
    let r = rows(&g, "MATCH (a)-[:MemberOf]->(b)-[:MemberOf]->(a) RETURN a.name ORDER BY a.name");
    assert_eq!(r, vec![vec![json!("G1@CORP")], vec![json!("G2@CORP")]]);
    // No cycle through a different end node.
    assert_eq!(rows(&g, "MATCH (u:User)-[:AdminTo]->(c)-[:HasSession]->(x:Group) RETURN count(*)"), vec![vec![json!(0)]]);
    // A variable bound by an earlier clause still restricts the pattern.
    assert_eq!(
        rows(&g, "MATCH (u:User) MATCH (u)-[:AdminTo]->(c)-[:HasSession]->(u) RETURN count(*)"),
        vec![vec![json!(1)]]
    );
}
