//! Weak-crypto findings on LDAP-collected data: CA keys under 2048 bits,
//! SHA-1-signed subordinate CA certificates, published templates allowing
//! short RSA keys, and accounts limited to RC4/DES Kerberos.

use ch_analysis::findings::{evaluate, Items};
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use std::collections::BTreeMap;
use std::fs;

#[path = "../../ingest/tests/support/crypto_ldif.rs"]
mod crypto_ldif;
use crypto_ldif::{ldif, Certs};

const CERTS: Certs = Certs {
    rsa1024_sha1: include_bytes!("../../ingest/tests/fixtures/certs/rsa1024-sha1.der"),
    rsa2048_2051: include_bytes!("../../ingest/tests/fixtures/certs/rsa2048-sha256-2051.der"),
    sub_sha1: include_bytes!("../../ingest/tests/fixtures/certs/sub-rsa2048-sha1.der"),
};

#[test]
fn weak_crypto_findings() {
    let d = std::env::temp_dir().join(format!("ch-crypto-findings-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("corp6.ldif"), ldif(&CERTS)).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let found: BTreeMap<&str, Vec<String>> = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {})
        .into_iter()
        .map(|f| {
            let mut names = match &f.items {
                Items::Nodes(ns) => ns.iter().map(|&n| g.name(n).to_string()).collect::<Vec<_>>(),
                Items::Edges(_) => vec![],
            };
            names.sort();
            (f.def.id, names)
        })
        .collect();
    let get = |id: &str| found.get(id).cloned().unwrap_or_default();
    // RSA-1024 CA; the RSA-2048 root and subordinate are fine.
    assert_eq!(get("adcs-weak-ca-key"), ["OLD-CA@CORP6.LOCAL"]);
    // SUB-CA was signed by its parent with SHA-1; OLD-CA is SHA-1 too but
    // self-signed (a trust anchor), so it is left out.
    assert_eq!(get("adcs-sha1-ca-cert"), ["SUB-CA@CORP6.LOCAL"]);
    // Published RSA template with 1024; not the unpublished 512 one, nor the ECC ones.
    assert_eq!(get("adcs-weak-template-key"), ["WEAK1024@CORP6.LOCAL"]);
    // RC4 / DES without AES, enabled: not the AES account, "Not defined",
    // unset or disabled ones.
    assert_eq!(get("kerberos-rc4-des-only"), ["DESRC4@CORP6.LOCAL", "RC4ONLY@CORP6.LOCAL", "SRVRC4.CORP6.LOCAL"]);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn pqc_readiness() {
    use ch_analysis::crypto::{ca_inventory, PqStatus};
    use ch_analysis::report::{render_html, render_markdown, render_pdf, ReportInput};
    use ch_analysis::simulate::exposure_with;
    let d = std::env::temp_dir().join(format!("ch-crypto-pqc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("corp6.ldif"), ldif(&CERTS)).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    let inv = ca_inventory(&g).expect("key data present");
    let rows: Vec<(&str, &str, u32, PqStatus)> = inv.iter().map(|c| (c.name.as_str(), c.algorithm.as_str(), c.key_size, c.status)).collect();
    assert_eq!(
        rows,
        [
            ("OLD-CA@CORP6.LOCAL", "RSA", 1024, PqStatus::TooWeak),
            ("LONG-ROOT@CORP6.LOCAL", "RSA", 2048, PqStatus::PastDisallowed),
            ("SUB-CA@CORP6.LOCAL", "RSA", 2048, PqStatus::PastDeprecated),
        ]
    );
    assert_eq!(inv[1].roles, ["RootCA", "AIACA"], "root and AIA copies of one certificate are one entry");
    // The same section in every format.
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &ch_analysis::Removal::default(), 10);
    let findings = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    let input = ReportInput {
        title: "t",
        generated_at: "2026-12-03T00:00:00Z",
        snapshot_id: "s",
        graph: &g,
        tier0: &rep,
        findings: &findings,
        posture: &[],
        plan: None,
        items_per_finding: 5,
        accepted: &[],
        zones: &[],
        cross_zone_plan: None,
        filter: None,
    };
    let html = render_html(&input);
    assert!(html.contains("Post-quantum readiness</h2>") && html.contains("3 CA certificates: 3 quantum-vulnerable, 0 post-quantum."), "html");
    assert!(html.contains("2 stay valid past their NIST IR 8547 deadline (1 after 2035, 1 after 2030)"));
    assert!(html.contains("2052-02-10") && html.contains("Too weak now"));
    assert!(html.contains("1 already falls below 112-bit security."));
    assert!(!html.contains("before its deadline"), "none does");
    let md = render_markdown(&input);
    assert!(md.contains("## Post-quantum readiness") && md.contains("| LONG-ROOT@CORP6.LOCAL _(RootCA, AIACA)_ | RSA 2048 | SHA-256 | 2052-02-10 | Valid after 2035 |"), "{md}");
    let pdf: String = ch_analysis::pdf::extract_text(&render_pdf(&input)).join("\n").chars().filter(|c| !c.is_whitespace()).collect();
    assert!(pdf.contains("Post-quantumreadiness") && pdf.contains("Validafter2030"));
    let _ = fs::remove_dir_all(&d);
}

/// CAs without key data (SharpHound input, or a graph built by 0.5): the
/// section says why instead of showing an empty table.
#[test]
fn cas_without_key_data() {
    use ch_analysis::doc::Block;
    let d = std::env::temp_dir().join(format!("ch-crypto-nokeys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let text: String = ldif(&CERTS).lines().filter(|l| !l.starts_with("cACertificate::")).map(|l| format!("{l}\n")).collect();
    fs::write(d.join("corp6.ldif"), text).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    assert!(ch_analysis::crypto::ca_inventory(&g).is_none());
    let blocks = ch_analysis::crypto::section(&g).expect("CAs exist");
    let Block::Para(p) = &blocks[0] else { panic!("{blocks:?}") };
    let p: String = p.iter().map(|s| s.text.as_str()).collect();
    assert!(p.starts_with("No CA key data in this snapshot.") && p.contains("rebuilding once"), "{p}");
    let _ = fs::remove_dir_all(&d);
}
