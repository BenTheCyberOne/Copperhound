//! Crypto facts read by the LDAP collector: CA certificate keys, signature
//! hashes and validity; template minimum key size and algorithm; Kerberos
//! encryption types in SharpHound's format.

use ch_ingest::{build_graph, IngestOptions};
use serde_json::Value;
use std::fs;

#[path = "support/crypto_ldif.rs"]
mod crypto_ldif;
use crypto_ldif::{ldif, Certs};

const CERTS: Certs = Certs {
    rsa1024_sha1: include_bytes!("fixtures/certs/rsa1024-sha1.der"),
    rsa2048_2051: include_bytes!("fixtures/certs/rsa2048-sha256-2051.der"),
    sub_sha1: include_bytes!("fixtures/certs/sub-rsa2048-sha1.der"),
};

#[test]
fn crypto_properties() {
    let d = std::env::temp_dir().join(format!("ch-crypto-props-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("corp6.ldif"), ldif(&CERTS)).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let g = &b.graph;
    let by_name = |name: &str| -> Value {
        let n = (0..g.node_count() as u32).find(|&n| g.name(n) == name).unwrap_or_else(|| panic!("no node {name}"));
        serde_json::from_str(g.props(n)).unwrap()
    };
    let enc = |n: &str| by_name(n)["supportedencryptiontypes"].clone();
    assert_eq!(enc("RC4ONLY@CORP6.LOCAL"), serde_json::json!(["RC4-HMAC-MD5"]));
    assert_eq!(enc("DESRC4@CORP6.LOCAL"), serde_json::json!(["DES-CBC-CRC", "DES-CBC-MD5", "RC4-HMAC-MD5"]));
    assert_eq!(enc("AES@CORP6.LOCAL"), serde_json::json!(["RC4-HMAC-MD5", "AES128-CTS-HMAC-SHA1-96", "AES256-CTS-HMAC-SHA1-96"]));
    assert_eq!(enc("ZERO@CORP6.LOCAL"), serde_json::json!(["Not defined"]));
    assert_eq!(enc("UNSET@CORP6.LOCAL"), Value::Null);

    let t = by_name("WEAK1024@CORP6.LOCAL");
    assert_eq!((t["minimumkeysize"].as_i64(), t["keyalgorithm"].as_str()), (Some(1024), Some("RSA")));
    let t = by_name("ECDHV3X@CORP6.LOCAL");
    assert_eq!((t["minimumkeysize"].as_i64(), t["keyalgorithm"].as_str()), (Some(256), Some("ECC")));
    assert_eq!(by_name("LEGACYECDSA@CORP6.LOCAL")["keyalgorithm"], "ECC");

    let ca = by_name("OLD-CA@CORP6.LOCAL");
    assert_eq!((ca["keyalgorithm"].as_str(), ca["keysize"].as_i64()), (Some("RSA"), Some(1024)));
    assert_eq!((ca["signaturehash"].as_str(), ca["signaturealgorithm"].as_str()), (Some("SHA-1"), Some("SHA-1 with RSA")));
    assert_eq!((ca["certnotbefore"].as_i64(), ca["certnotafter"].as_i64()), (Some(1_796_316_796), Some(2_111_676_796)));
    assert_eq!(ca["certselfsigned"], true);
    let root = by_name("LONG-ROOT@CORP6.LOCAL");
    assert_eq!((root["keysize"].as_i64(), root["signaturehash"].as_str(), root["certnotafter"].as_i64()), (Some(2048), Some("SHA-256"), Some(2_591_196_809)));
    let _ = fs::remove_dir_all(&d);
}
