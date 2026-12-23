//! Resource limits on untrusted queries: anything a viewer can send must fail
//! cleanly instead of overflowing the stack, running past its timeout or
//! exhausting memory.

use ch_query::{parse_syntax, run_with, Cancel};
use std::time::{Duration, Instant};

fn too_deep(q: &str) {
    let e = parse_syntax(q).expect_err("must be rejected");
    assert!(e.message.contains("nested too deeply"), "{}", e.message);
}

/// Binary-operator chains build a left-nested tree as deep as the chain is
/// long; they count against the nesting limit like parentheses do.
#[test]
fn long_operator_chains_are_rejected() {
    // Run on a small stack, like a server worker thread.
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            let n = 20_000; // under the 256 KiB query size limit; 5,000 overflowed before
            too_deep(&format!("RETURN {}", vec!["1"; n].join("+")));
            too_deep(&format!("RETURN {}", vec!["2"; n].join("*")));
            too_deep(&format!("MATCH (n) WHERE {} RETURN n", vec!["n.x = 1"; n].join(" OR ")));
            too_deep(&format!("MATCH (n) WHERE {} RETURN n", vec!["n.x = 1"; n].join(" AND ")));
            too_deep(&format!("RETURN {}", vec!["1"; n].join(" = ")));
            too_deep(&format!("RETURN {}1", "+".repeat(n)));
            too_deep(&format!("RETURN {}1", "-".repeat(n)));
            too_deep(&format!("RETURN [1]{}", "[0]".repeat(n)));
            too_deep(&format!("MATCH (n) RETURN n{}", ".a".repeat(n)));
            // Ordinary sizes still parse.
            parse_syntax(&format!("RETURN {}", vec!["1"; 150].join("+"))).unwrap();
            parse_syntax(&format!("MATCH (n) WHERE {} RETURN n", vec!["n.x = 1"; 60].join(" OR "))).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

fn tiny_graph() -> ch_store::Graph {
    let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
    ch_store::Graph::build(ch_store::GraphParts { sessions: Vec::new(),
        kinds: vec![1],
        flags: vec![0],
        names: vec![Some("A@X".into())],
        oids: vec!["S-1".into()],
        props: vec![None],
        edge_chunks: vec![Vec::new()],
        edge_kinds,
        traversable,
        node_kinds: Vec::new(),
    })
    .unwrap()
    .0
}

/// List comprehensions and quantifiers poll the timeout.
#[test]
fn comprehensions_honour_the_timeout() {
    let g = tiny_graph();
    let q = "RETURN size([x IN range(1,1000000) WHERE any(y IN range(1,20) WHERE y = x + 100)])";
    let t = Instant::now();
    let e = run_with(&g, q, 10, &Cancel::new(Some(Duration::from_millis(50)))).unwrap_err();
    assert_eq!(e.code, "timeout", "{}", e.message);
    assert!(t.elapsed() < Duration::from_secs(2), "stopped after {:?}", t.elapsed());
}

/// Values a query builds itself are budgeted: doubling strings or nesting
/// ranges stops with an error instead of exhausting memory.
#[test]
fn built_values_are_budgeted() {
    let g = tiny_graph();
    let doubling = format!("WITH 'xxxxxxxx' AS s {} RETURN size(s)", vec!["WITH s+s AS s"; 40].join(" "));
    for q in [
        doubling.as_str(),
        "RETURN size([x IN range(1,1000000) | range(1,1000000)])",
    ] {
        let e = run_with(&g, q, 10, &Cancel::never()).unwrap_err();
        assert_eq!(e.code, "too_large", "{q}: {}", e.message);
    }
    // A single list is capped at a million elements: concatenation past it gives null.
    let r = run_with(&g, "WITH range(1,1000000) AS l WITH l+l AS l RETURN size(l)", 10, &Cancel::never()).unwrap();
    assert_eq!(r.rows[0], vec![serde_json::Value::Null]);
    // Ordinary use stays well inside the budget.
    let r = run_with(&g, "RETURN size(range(1,1000000)), size([x IN range(1,1000) | x * 2]), replace('abc','b','xx')", 10, &Cancel::never()).unwrap();
    assert_eq!(r.rows[0], vec![serde_json::json!(1000000), serde_json::json!(1000), serde_json::json!("axxc")]);
}

/// A list cut at its size limit is reported, not returned as if complete.
#[test]
fn cut_lists_are_marked_truncated() {
    let g = tiny_graph();
    for (q, truncated) in [
        ("UNWIND range(1,1000001) AS i RETURN count(i)", true),
        ("RETURN size(range(1,2000000))", true),
        ("WITH range(1,1000000) AS l RETURN size(l+l)", true),
        ("RETURN size(range(1,1000000))", false),
    ] {
        assert_eq!(run_with(&g, q, 10, &Cancel::never()).unwrap().truncated, truncated, "{q}");
    }
}

/// A parenthesis is tried as a pattern and then as an expression, so
/// patterns nested in property maps double the parsing work per level.
/// Each level also adds stack frames. Parsing has no timeout, so the nesting
/// is bounded and the query refused.
#[test]
fn nested_pattern_backtracking_is_bounded() {
    let t = Instant::now();
    let q = format!("RETURN {}1{}", "(a)--(b{k:".repeat(60), "})".repeat(60));
    let e = parse_syntax(&q).expect_err("must be rejected");
    assert!(e.message.contains("nested too deeply"), "{}", e.message);
    assert!(t.elapsed() < Duration::from_secs(5), "took {:?}", t.elapsed());
    let q = format!("RETURN {}1{}", "[(a{k:".repeat(60), "})]".repeat(60));
    let e = parse_syntax(&q).expect_err("must be rejected");
    assert!(e.message.contains("nested too deeply"), "{}", e.message);
    assert!(t.elapsed() < Duration::from_secs(5), "took {:?}", t.elapsed());
    // A few levels still parse.
    let q = format!("MATCH (x) WHERE {}1{} RETURN x", "(a)--(b{k:".repeat(4), "})".repeat(4));
    parse_syntax(&q).unwrap_or_else(|e| panic!("{}", e.message));
}

/// Matching uses stack per relationship, pattern and clause, so each has a
/// limit; the largest accepted query runs on a server thread's stack.
#[test]
fn long_patterns_and_clause_chains_are_rejected() {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let g = tiny_graph();
            let err = |q: String| run_with(&g, &q, 10, &Cancel::never()).expect_err("must be rejected").message;
            let hops = |n: usize| format!("MATCH (){} RETURN 1", "-[*0]-()".repeat(n));
            let pats = |n: usize| format!("MATCH {} RETURN 1", vec!["(:User)"; n].join(","));
            let withs = |n: usize| format!("{}RETURN a", "WITH 1 AS a ".repeat(n));
            let unwinds = |n: usize| format!("{}RETURN 1", (0..n).map(|i| format!("UNWIND [1] AS a{i} ")).collect::<String>());
            let matches = |n: usize| format!("{}RETURN 1", "MATCH (n) ".repeat(n));
            assert!(err(hops(30_000)).contains("pattern is too long"));
            assert!(err(pats(20_000)).contains("MATCH is too long"));
            assert!(err(withs(20_000)).contains("query is too long"));
            assert!(err(format!("MATCH (n) WHERE (n){} RETURN n", "-->()".repeat(30_000))).contains("pattern is too long"));
            for q in [hops(256), pats(256), withs(255), unwinds(255), matches(255)] {
                assert_eq!(run_with(&g, &q, 10, &Cancel::never()).unwrap_or_else(|e| panic!("{}: {e}", &q[..40])).rows.len(), 1);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Rows share the lists they carry, so unwinding a list next to itself needs
/// memory for the list once; what is written out is still budgeted.
#[test]
fn lists_are_shared_between_rows() {
    let g = tiny_graph();
    let t = Instant::now();
    let r = run_with(&g, "WITH range(1,100000) AS l UNWIND l AS x RETURN count(x), sum(x)", 10, &Cancel::never()).unwrap();
    assert_eq!(r.rows[0], vec![serde_json::json!(100000), serde_json::json!(5000050000u64)]);
    assert!(t.elapsed() < Duration::from_secs(20), "took {:?}", t.elapsed());
    for q in [
        "WITH range(1,1000000) AS l UNWIND range(1,1000) AS i RETURN l".to_string(),
        "WITH range(1,1000000) AS l RETURN size([x IN range(1,10000) | l])".to_string(),
        "WITH range(1,1000000) AS l UNWIND range(1,1000) AS i WITH collect(l) AS c RETURN size(c)".to_string(),
        format!("WITH [1] AS l {} RETURN size(l)", "WITH [l,l] AS l ".repeat(60)),
    ] {
        let e = run_with(&g, &q, 100_000, &Cancel::never()).expect_err(&q);
        assert_eq!(e.code, "too_large", "{q}: {}", e.message);
    }
    // The timeout is seen while a list is unwound.
    let q = "UNWIND range(1,1000000) AS a UNWIND range(1,1000000) AS b RETURN count(*)";
    let t = Instant::now();
    assert_eq!(run_with(&g, q, 10, &Cancel::new(Some(Duration::from_millis(100)))).unwrap_err().code, "timeout");
    assert!(t.elapsed() < Duration::from_secs(5), "stopped after {:?}", t.elapsed());
}
