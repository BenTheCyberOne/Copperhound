//! Post-quantum TLS: the built-in HTTPS server and every outbound client
//! (reqwest for OIDC / webhooks / Slack / Teams / ticketing / SIEM HTTP,
//! lettre for SMTP, ldap3 for LDAPS, the SIEM syslog client) use rustls with
//! aws-lc-rs and prefer the hybrid X25519MLKEM768 key exchange, falling back
//! to classical groups for peers that do not offer it.

use ch_server::tls::{self_signed, Reloading};
use parking_lot::Mutex;
use rustls::NamedGroup;
use rustls_pki_types::pem::PemObject;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A TLS server on the built-in acceptor that records the key-exchange group
/// of each handshake.
async fn server() -> (u16, String, Arc<Mutex<Vec<NamedGroup>>>, std::path::PathBuf) {
    let d = std::env::temp_dir().join(format!("ch-pqtls-{}-{}", std::process::id(), rand_suffix()));
    let _ = std::fs::remove_dir_all(&d);
    let files = self_signed(&d, &[]).unwrap();
    let pem = std::fs::read_to_string(&files.cert).unwrap();
    let tls = Reloading::new(files).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let groups = Arc::new(Mutex::new(Vec::new()));
    let g2 = groups.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acc = tls.acceptor();
            let g3 = g2.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acc.accept(tcp).await else { return };
                if let Some(k) = s.get_ref().1.negotiated_key_exchange_group() {
                    g3.lock().push(k.name());
                }
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, pem, groups, d)
}

fn rand_suffix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
}

#[tokio::test(flavor = "multi_thread")]
async fn outbound_and_inbound_tls_prefer_ml_kem() {
    let (port, pem, groups, dir) = server().await;
    // reqwest exactly as the server builds it.
    let client = ch_server::tls::http_client()
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let r = client.get(format!("https://localhost:{port}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");
    assert_eq!(*groups.lock(), [NamedGroup::X25519MLKEM768], "hybrid post-quantum key exchange negotiated");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn classical_clients_still_connect() {
    let (port, pem, groups, dir) = server().await;
    // A client that only offers X25519 (no post-quantum support).
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups.retain(|g| g.name() == NamedGroup::X25519);
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    assert!(out.ends_with(b"ok"), "{}", String::from_utf8_lossy(&out));
    assert_eq!(*groups.lock(), [NamedGroup::X25519]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lettre (SMTP) and ldap3 (LDAPS) build their configs from rustls's
/// process default; the SIEM syslog client and the HTTPS server name the
/// aws-lc-rs provider. Both put the hybrid group first.
#[test]
fn every_provider_prefers_ml_kem() {
    let default = rustls::ClientConfig::builder().crypto_provider().clone();
    assert_eq!(default.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert_eq!(rustls::crypto::aws_lc_rs::default_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    // Classical groups remain for fallback.
    let names: Vec<NamedGroup> = default.kx_groups.iter().map(|g| g.name()).collect();
    assert!(names.contains(&NamedGroup::X25519) && names.contains(&NamedGroup::secp256r1), "{names:?}");
}
