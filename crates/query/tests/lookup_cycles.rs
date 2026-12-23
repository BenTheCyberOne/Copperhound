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

/// `WITH … LIMIT n WHERE cond` filters the rows LIMIT leaves; a WHERE before
/// ORDER BY / LIMIT filters first.
#[test]
fn where_after_limit_filters_last() {
    let g = graph();
    let names = |q: &str| rows(&g, q).into_iter().map(|r| r[0].as_str().unwrap().to_string()).collect::<Vec<_>>();
    // By name: ALICE, G1, G2, S-1-5-21-1-1000, USERS (group), USERS (container), WS1.
    assert_eq!(names("MATCH (n) WITH n.name AS x ORDER BY x LIMIT 3 WHERE x STARTS WITH 'G' RETURN x"), ["G1@CORP", "G2@CORP"]);
    assert_eq!(names("MATCH (n) WITH n.name AS x ORDER BY x SKIP 2 LIMIT 2 WHERE x STARTS WITH 'G' RETURN x"), ["G2@CORP"]);
    assert!(names("MATCH (n) WITH n.name AS x ORDER BY x LIMIT 1 WHERE x STARTS WITH 'G' RETURN x").is_empty());
    assert_eq!(names("MATCH (n) WITH n.name AS x WHERE x STARTS WITH 'G' ORDER BY x LIMIT 1 RETURN x"), ["G1@CORP"]);
    // Aggregated and distinct rows.
    assert_eq!(
        rows(&g, "MATCH (n) WITH n.name AS x, count(n) AS c ORDER BY c DESC, x LIMIT 2 WHERE c = 1 RETURN x, c"),
        [[json!("ALICE@CORP"), json!(1)]]
    );
    assert_eq!(names("MATCH (n) WITH DISTINCT n.name AS x ORDER BY x LIMIT 5 WHERE x STARTS WITH 'U' RETURN x"), ["USERS@CORP"]);
    // A huge LIMIT is no overflow.
    assert_eq!(rows(&g, "MATCH (n) WITH n ORDER BY n.name SKIP 1 LIMIT 9223372036854775807 RETURN count(*)"), [[json!(6)]]);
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

/// `a < b < c` compares both pairs, as in Cypher.
#[test]
fn comparison_chains_compare_every_pair() {
    let g = graph();
    for (q, want) in [
        ("1 < 5 < 10", true),
        ("1 < 10 < 5", false),
        ("5 > 3 > 2", true),
        ("1 < 2 <= 2 < 3 <> 4", true),
        ("1 < 2 < 3 < 3", false),
        ("1 = 1 = 1", true),
        ("(1 < 2) = true", true),
        ("(3 < 2) = false", true),
    ] {
        assert_eq!(rows(&g, &format!("RETURN {q}")), [[json!(want)]], "{q}");
    }
    // A missing property matches no range.
    assert_eq!(rows(&g, "MATCH (n) WHERE 1 < n.pwdlastset < 5 RETURN count(n)"), [[json!(0)]]);
    // Chains inside the middle of a chain would double the work per level.
    assert!(run(&g, "RETURN 1 < (1 < 2 < 3) < 2", 10).unwrap_err().message.contains("join them with AND"));
}

/// A shortest path back to its own start is refused; it paired each start
/// with some other node.
#[test]
fn shortest_path_needs_two_ends() {
    let g = graph();
    for f in ["shortestPath", "allShortestPaths", "cheapestPath", "stealthiestPath"] {
        let e = run(&g, &format!("MATCH p = {f}((x)-[:MemberOf*1..]->(x)) RETURN p"), 10).unwrap_err();
        assert!(e.message.contains("two different ends"), "{f}: {}", e.message);
    }
}

/// `shortestPath` with a minimum above 1 used to drop every start whose
/// nearest target was closer; like Cypher it is refused.
#[test]
fn shortest_path_refuses_a_longer_minimum() {
    let g = graph();
    for f in ["shortestPath", "allShortestPaths"] {
        let e = run(&g, &format!("MATCH p = {f}((a)-[*2..]->(b)) RETURN p"), 10).unwrap_err();
        assert!(e.message.contains("minimum length of 0 or 1"), "{f}: {}", e.message);
        run(&g, &format!("MATCH p = {f}((a)-[*0..3]->(b)) RETURN p"), 10).unwrap();
    }
}

/// A variable-length hop whose two ends are the same node finds the cycles
/// through it: the shortest one within the length range.
#[test]
fn variable_length_cycles() {
    // 0 -> 1 -> 2 -> 0, 2 -> 3, 4 -> 4, 5 -> 6 (parallel edges, no way back).
    let e = |a, b| Edge::new(a, b, ek::MEMBER_OF);
    let g = plain(7, vec![e(0, 1), e(1, 2), e(2, 0), e(2, 3), e(4, 4), e(5, 6), Edge::new(5, 6, ek::ADMIN_TO)]);
    let names = |q: &str| -> Vec<String> { rows(&g, q).iter().map(|r| r[0].as_str().unwrap().to_string()).collect() };
    assert_eq!(names("MATCH (g)-[*1..]->(g) RETURN g.name ORDER BY g.name"), ["N0", "N1", "N2", "N4"]);
    assert_eq!(names("MATCH (g)<-[*1..]-(g) RETURN g.name ORDER BY g.name"), ["N0", "N1", "N2", "N4"]);
    assert_eq!(names("MATCH (g)-[*3]->(g) RETURN g.name ORDER BY g.name"), ["N0", "N1", "N2"]);
    assert_eq!(names("MATCH (g)-[*1..2]->(g) RETURN g.name ORDER BY g.name"), ["N4"]);
    // Both ends bound to one node by an earlier clause.
    assert_eq!(names("MATCH (a {name:'N1'}), (b {name:'N1'}) MATCH (a)-[*1..]->(b) RETURN a.name"), ["N1"]);
    let r = run(&g, "MATCH p = (g {name:'N0'})-[*2..]->(g) RETURN p", 10).unwrap();
    assert_eq!(r.paths, [[0, 1, 2, 0]]);
    // An open end does not list its own start, and undirected hops do not
    // turn round to close a "cycle".
    assert_eq!(names("MATCH (g {name:'N0'})-[*1..]->(x) RETURN x.name ORDER BY x.name"), ["N1", "N2", "N3"]);
    assert!(names("MATCH (g {name:'N5'})-[*1..]-(g) RETURN g.name").is_empty());
}

/// `allShortestPaths` has no single value for an end no other pattern binds:
/// using one is an error, not a silent null.
#[test]
fn all_shortest_paths_ends_are_not_null() {
    let e = |a, b| Edge::new(a, b, ek::MEMBER_OF);
    let g = plain(4, vec![e(0, 1), e(1, 2), e(0, 3), e(3, 2)]);
    let p = "MATCH p = allShortestPaths((s {name:'N0'})-[r*1..]->(t {name:'N2'}))";
    for tail in [
        "RETURN s.name",
        "RETURN p, t",
        "RETURN r",
        "RETURN p ORDER BY t.name",
        "WHERE s.name <> t.name RETURN p",
        "MATCH (t)-[:MemberOf]->(x) RETURN p",
        "WHERE (s)-[:MemberOf]->(t) RETURN p",
    ] {
        let e = run(&g, &format!("{p} {tail}"), 10).expect_err(tail);
        assert!(e.message.contains("has no single value"), "{tail}: {}", e.message);
        assert_eq!(e.code, "semantic");
    }
    // `s <> t` always holds; filters on one end and bound ends work.
    for q in [
        format!("{p} RETURN p"),
        format!("{p} WHERE s <> t AND t.name = 'N2' RETURN p"),
        format!("{p} RETURN *"),
        "MATCH (s {name:'N0'}), (t {name:'N2'}) MATCH p = allShortestPaths((s)-[*1..]->(t)) WHERE s <> t RETURN p, s, t".into(),
        "MATCH p = allShortestPaths((s {name:'N0'})-[*1..]->(t {name:'N2'})) WITH p UNWIND nodes(p) AS s RETURN s, p".into(),
    ] {
        let r = run(&g, &q, 10).unwrap_or_else(|e| panic!("{q}: {e}"));
        assert_eq!((r.nodes.len(), r.edges.len()), (4, 4), "{q}");
    }
}

/// UNION parts without a LIMIT share the request's limit; explicit limits are
/// kept.
#[test]
fn union_honours_the_default_limit() {
    let g = plain(10, Vec::new());
    let part = |l: &str| format!("MATCH (n) RETURN n.name AS x{l}");
    let run = |parts: &[String]| run(&g, &parts.join(" UNION ALL "), 6).unwrap();
    let r = run(&[part(""), part(""), part("")]);
    assert_eq!((r.rows.len(), r.truncated), (6, true));
    let r = run(&[part(" LIMIT 5"), part(" LIMIT 4")]);
    assert_eq!(r.rows.len(), 9);
    let r = run(&[part(" LIMIT 2"), part("")]);
    assert_eq!((r.rows.len(), r.truncated), (8, true));
}

fn plain(n: usize, edges: Vec<Edge>) -> Graph {
    let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
    Graph::build(GraphParts {
        sessions: Vec::new(),
        kinds: vec![NodeKind::Group as u8; n],
        flags: vec![0; n],
        names: (0..n).map(|i| Some(format!("N{i}"))).collect(),
        oids: (0..n).map(|i| format!("S-1-5-21-1-{}", 1000 + i)).collect(),
        props: (0..n).map(|_| None).collect(),
        edge_chunks: vec![edges],
        edge_kinds,
        traversable,
        node_kinds: Vec::new(),
    })
    .unwrap()
    .0
}

/// Undirected `*2..` never goes straight back over the relationship it came
/// by, also in the step after the minimum.
#[test]
fn undirected_hops_do_not_turn_round() {
    let m = |a, b| Edge::new(a, b, ek::MEMBER_OF);
    let names = |g: &Graph, q: &str| -> Vec<String> {
        let mut v: Vec<String> = rows(g, q).into_iter().map(|r| r[0].as_str().unwrap().to_string()).collect();
        v.sort();
        v
    };
    // 0 - 1 - 2
    let g = plain(3, vec![m(0, 1), m(1, 2)]);
    assert_eq!(names(&g, "MATCH (a {name:'N0'})-[*2..3]-(b) RETURN b.name"), ["N2"]);
    assert_eq!(names(&g, "MATCH (a {name:'N0'})-[*2..]-(b) RETURN b.name"), ["N2"]);
    // A longer way round to 2 makes 1 reachable: 0-3-4-5-2-1.
    let g = plain(6, vec![m(0, 1), m(1, 2), m(0, 3), m(3, 4), m(4, 5), m(5, 2)]);
    assert_eq!(names(&g, "MATCH (a {name:'N0'})-[*2..]-(b) RETURN b.name"), ["N1", "N2", "N3", "N4", "N5"]);
    let r = run(&g, "MATCH p = (a {name:'N0'})-[*2..]-(b {name:'N1'}) RETURN p", 10).unwrap();
    assert_eq!(r.paths, [vec![0, 3, 4, 5, 2, 1]]);
    // A ring behind 2 leads back to it only over the held relationship's own
    // walk: 1 stays out.
    let g = plain(5, vec![m(0, 1), m(1, 2), m(2, 3), m(3, 4), m(4, 2)]);
    assert_eq!(names(&g, "MATCH (a {name:'N0'})-[*2..]-(b) RETURN b.name"), ["N2", "N3", "N4"]);
}

/// Against every walk without a repeated relationship, on small random graphs.
/// The search keeps two ways into each node, so it can miss a node only a
/// third way leads to, but whatever it returns is right.
#[test]
fn undirected_hops_match_brute_force() {
    let mut seed = 1u32;
    let mut rnd = move |n: u32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % n
    };
    let (mut total, mut missed) = (0, 0);
    for _ in 0..300 {
        let n = 5 + rnd(3);
        let mut es: Vec<(u32, u32)> = (0..n + rnd(3)).map(|_| (rnd(n), rnd(n))).filter(|(a, b)| a != b).collect();
        es.sort();
        es.dedup();
        let g = plain(n as usize, es.iter().map(|&(a, b)| Edge::new(a, b, ek::MEMBER_OF)).collect());
        for (min, max) in [(2usize, 3usize), (2, 9), (3, 9)] {
            let mut want = std::collections::BTreeSet::new();
            let mut stack = vec![(0u32, vec![])];
            while let Some((v, used)) = stack.pop() {
                if used.len() >= min && v != 0 {
                    want.insert(v);
                }
                for (i, &(a, b)) in es.iter().enumerate().filter(|(i, _)| used.len() < max && !used.contains(i)) {
                    if a == v || b == v {
                        let mut u = used.clone();
                        u.push(i);
                        stack.push((if a == v { b } else { a }, u));
                    }
                }
            }
            let r = run(&g, &format!("MATCH p = (a {{name:'N0'}})-[*{min}..{max}]-(b) RETURN p"), 100).unwrap();
            let got: std::collections::BTreeSet<u32> = r.paths.iter().map(|p| *p.last().unwrap()).collect();
            assert!(min > 2 || got.is_subset(&want), "{es:?} *{min}..{max}: {got:?} not in {want:?}");
            total += want.len();
            missed += want.difference(&got).count();
        }
    }
    assert!(missed * 40 <= total, "missed {missed} of {total}");
}

/// The strongest of parallel rights is shown whichever search finds the
/// path: few starts, many starts, a length bound, undirected.
#[test]
fn every_shortest_path_search_shows_the_strongest_edge() {
    let n = 101;
    let edges = (0..n - 1).flat_map(|i| [Edge::new(i, n - 1, ek::ALLOWED_TO_DELEGATE), Edge::new(i, n - 1, ek::GENERIC_ALL)]).collect();
    let g = plain(n as usize, edges);
    let kinds = |q: &str| -> Vec<String> {
        let mut v: Vec<String> = run(&g, q, 1000).unwrap_or_else(|e| panic!("{q}: {e}")).edges.iter().map(|e| g.edge_kind_name(e.2).to_string()).collect();
        v.dedup();
        v
    };
    for q in [
        "MATCH p = shortestPath((a {name:'N0'})-[*1..]->(b {name:'N100'})) RETURN p",
        "MATCH p = shortestPath((a {name:'N0'})-[*1..5]->(b {name:'N100'})) RETURN p",
        "MATCH p = shortestPath((a {name:'N0'})-[*1..5]-(b {name:'N100'})) RETURN p",
        "MATCH p = shortestPath((b {name:'N100'})<-[*1..5]-(a {name:'N0'})) RETURN p",
        "MATCH p = shortestPath((a)-[*1..]->(b {name:'N100'})) RETURN p",
        "MATCH p = shortestPath((a)-[*1..]->(b {name:'N100'})) WHERE a.name <> 'N1' RETURN p",
    ] {
        assert_eq!(kinds(q), ["GenericAll"], "{q}");
    }
}

/// `collect(DISTINCT …)` keeps the order the rows came in, on every run.
#[test]
fn collect_distinct_is_repeatable() {
    let g = plain(5000, vec![]);
    let q = "MATCH (n) RETURN collect(DISTINCT n.name)[0..5000]";
    let first = rows(&g, q);
    assert_eq!(first[0][0].as_array().unwrap().len(), 5000);
    assert_eq!(first[0][0], rows(&g, "MATCH (n) RETURN collect(n.name)")[0][0]);
    for _ in 0..5 {
        assert_eq!(rows(&g, q), first);
    }
}

/// Rows are handed on in portions: a sorted cross join gives the same rows
/// as before, and one that cannot be split is refused.
#[test]
fn big_joins_are_handed_on_in_portions() {
    let g = plain(700, vec![]);
    let r = rows(&g, "MATCH (a),(b) RETURN a.name, b.name ORDER BY b.name DESC, a.name LIMIT 2");
    assert_eq!(r, [[json!("N0"), json!("N99")], [json!("N1"), json!("N99")]]);
    assert_eq!(rows(&g, "MATCH (a),(b) WITH a, b WHERE a.name = b.name RETURN count(*)"), [[json!(700)]]);
    let e = run(&g, "MATCH (a {name:'N1'}),(b),(c),(d) RETURN d.name ORDER BY b.name LIMIT 2", 10).unwrap_err();
    assert_eq!(e.code, "too_large", "{}", e.message);
}
