//! The agent's HTTPS client (reqwest on rustls's default provider) prefers
//! the hybrid post-quantum key exchange, with classical fallback.

#[test]
fn agent_tls_prefers_ml_kem() {
    #[allow(deprecated)] // the default provider is what this test is about
    let p = rustls::ClientConfig::builder().crypto_provider().clone();
    let names: Vec<rustls::NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(names[0], rustls::NamedGroup::X25519MLKEM768, "{names:?}");
    assert!(names.contains(&rustls::NamedGroup::X25519));
    // reqwest builds on that provider.
    reqwest::blocking::Client::builder().build().expect("client builds");
}
