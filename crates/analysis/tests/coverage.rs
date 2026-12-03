//! Findings the data cannot support (`coverage::gaps`) on real collections:
//! what each kind of input leaves out, and never a finding that has items.

#[path = "support/sound.rs"]
mod sound;
#[path = "../../ingest/tests/support/crypto_ldif.rs"]
mod crypto_ldif;

use ch_analysis::coverage::gaps;
use ch_ingest::{build_graph, IngestOptions};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const CERTS: crypto_ldif::Certs = crypto_ldif::Certs {
    rsa1024_sha1: include_bytes!("../../ingest/tests/fixtures/certs/rsa1024-sha1.der"),
    rsa2048_2051: include_bytes!("../../ingest/tests/fixtures/certs/rsa2048-sha256-2051.der"),
    sub_sha1: include_bytes!("../../ingest/tests/fixtures/certs/sub-rsa2048-sha1.der"),
};

fn fixture(sub: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/corp").join(sub)
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-coverage-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Source id → finding ids, as reported.
fn report(g: &ch_store::Graph) -> BTreeMap<&'static str, Vec<&'static str>> {
    gaps(g).into_iter().map(|gap| (gap.source.id, gap.findings.iter().map(|f| f.id).collect())).collect()
}

fn sources(r: &BTreeMap<&str, Vec<&str>>) -> Vec<&'static str> {
    let mut v: Vec<&str> = r.keys().copied().collect();
    v.sort_by_key(|s| ch_analysis::coverage::SOURCES.iter().position(|x| x.id == *s));
    v.into_iter().map(|s| ch_analysis::coverage::SOURCES.iter().find(|x| x.id == s).unwrap().id).collect()
}

#[test]
fn sharphound_without_sessions_or_cloud() {
    let g = build_graph(&[fixture("sharphound")], &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    let r = report(&g);
    // AD and AD CS are there; sessions, local groups, cloud and the add-ons are not.
    assert!(!r.contains_key("ad") && !r.contains_key("adcs"), "{r:?}");
    for s in ["sessions", "entra", "conditional_access", "consent", "sccm", "mssql", "ot"] {
        assert!(r.contains_key(s), "{s} missing from {r:?}");
    }
    assert_eq!(r["sessions"], ["privileged-sessions", "tier1-logon-tier2"]);
    assert!(r["conditional_access"].contains(&"entra-users-no-mfa"));
    assert!(r["consent"].contains(&"entra-privileged-consent"));
}

#[test]
fn ldap_dump() {
    let g = build_graph(&[fixture("ldif")], &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    let r = report(&g);
    // LDAP has no sessions, local groups or NTLM registry data.
    for s in ["sessions", "local_groups", "ntlm"] {
        assert!(r.contains_key(s), "{s} missing from {r:?}");
    }
    assert!(!r.contains_key("ad") && !r.contains_key("adcs"), "{r:?}");
    assert!(r["ntlm"].contains(&"smb-signing-off"), "{r:?}");
    assert!(r["local_groups"].contains(&"ot-it-remote-access"), "{r:?}");
}

#[test]
fn crypto_data_and_its_absence() {
    let d = tmp("crypto");
    fs::write(d.join("corp6.ldif"), crypto_ldif::ldif(&CERTS)).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    let r = report(&g);
    for s in ["ca_keys", "template_keys", "kerberos_enc"] {
        assert!(!r.contains_key(s), "{s} reported: {r:?}");
    }

    // The same dump without certificates or encryption types (SharpHound or
    // a graph built by 0.5): those findings are reported, not silently zero.
    let text: String = crypto_ldif::ldif(&CERTS)
        .lines()
        .filter(|l| !l.starts_with("cACertificate::") && !l.starts_with("msDS-SupportedEncryptionTypes:") && !l.starts_with("msPKI-Minimal-Key-Size:"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(d.join("corp6.ldif"), text).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    let r = report(&g);
    assert_eq!(r.get("kerberos_enc").map(Vec::as_slice), Some(&["kerberos-rc4-des-only"][..]), "{r:?}");
    let mut keys = r.get("ca_keys").cloned().unwrap_or_default();
    keys.sort();
    assert_eq!(keys, ["adcs-sha1-ca-cert", "adcs-weak-ca-key"], "{r:?}");
    assert_eq!(r.get("template_keys").map(Vec::as_slice), Some(&["adcs-weak-template-key"][..]), "{r:?}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn synthetic_ad_and_entra() {
    let d = tmp("synth");
    ch_synth::generate(&ch_synth::SynthConfig { users: 2_000, computers: 400, groups: 100, seed: 7 }, &d).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    let r = report(&g);
    // Synth writes AD with sessions and local groups, plus an AzureHound tenant.
    for s in ["ad", "sessions", "local_groups", "entra"] {
        assert!(!r.contains_key(s), "{s} reported for synthetic data: {r:?}");
    }
    assert!(sources(&r).contains(&"conditional_access"), "{r:?}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn each_finding_once_per_source() {
    let g = build_graph(&[fixture("ldif")], &IngestOptions::default()).unwrap().graph;
    for gap in gaps(&g) {
        let mut ids: Vec<&str> = gap.findings.iter().map(|f| f.id).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "{}: {ids:?}", gap.source.id);
    }
}
