// Shared by crates/ingest/tests/crypto_props.rs and
// crates/analysis/tests/crypto_findings.rs (via `#[path]`).
#![allow(dead_code)]

fn b64(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in d.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            o.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}


fn sid(rid: u32) -> String {
    // S-1-5-21-6-6-6-<rid>
    let mut v = vec![1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    for x in [6u32, 6, 6, rid] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    b64(&v)
}

/// Fixture certificates (DER), passed in so each test crate can
/// `include_bytes!` them relative to itself.
pub struct Certs {
    pub rsa1024_sha1: &'static [u8],
    pub rsa2048_2051: &'static [u8],
    pub sub_sha1: &'static [u8],
}

/// A small directory (LDIF) with CAs, templates and accounts carrying crypto
/// attributes; see crypto_props.rs (ingest) and crypto_findings.rs (analysis).
pub fn ldif(c: &Certs) -> String {
    let cfg = "CN=Configuration,DC=corp6,DC=local";
    let pks = format!("CN=Public Key Services,CN=Services,{cfg}");
    let user = |cn: &str, rid: u32, extra: &str| {
        format!(
            "dn: CN={cn},DC=corp6,DC=local\nobjectClass: top\nobjectClass: person\nobjectClass: user\ndistinguishedName: CN={cn},DC=corp6,DC=local\nobjectSid:: {}\nsAMAccountName: {cn}\nuserAccountControl: 512\n{extra}\n",
            sid(rid)
        )
    };
    let mut s = String::from("version: 1\n\n");
    s += &format!(
        "dn: DC=corp6,DC=local\nobjectClass: top\nobjectClass: domain\nobjectClass: domainDNS\ndistinguishedName: DC=corp6,DC=local\nobjectSid:: {}\nname: corp6\n\n",
        b64(&[1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 6, 0, 0, 0, 6, 0, 0, 0, 6, 0, 0, 0])
    );
    s += &format!("dn: CN=CORP6,CN=Partitions,{cfg}\nobjectClass: top\nobjectClass: crossRef\ndistinguishedName: CN=CORP6,CN=Partitions,{cfg}\nnCName: DC=corp6,DC=local\nnETBIOSName: CORP6\ndnsRoot: corp6.local\n\n");
    s += &user("rc4only", 1101, "msDS-SupportedEncryptionTypes: 4\n");
    s += &user("desrc4", 1102, "msDS-SupportedEncryptionTypes: 7\n");
    s += &user("aes", 1103, "msDS-SupportedEncryptionTypes: 28\n");
    s += &user("zero", 1104, "msDS-SupportedEncryptionTypes: 0\n");
    s += &user("unset", 1105, "");
    s += &user("disabledrc4", 1106, "msDS-SupportedEncryptionTypes: 4\n").replace("userAccountControl: 512", "userAccountControl: 514");
    s += &format!(
        "dn: CN=SRVRC4,DC=corp6,DC=local\nobjectClass: top\nobjectClass: computer\ndistinguishedName: CN=SRVRC4,DC=corp6,DC=local\nobjectSid:: {}\nsAMAccountName: SRVRC4$\ndNSHostName: srvrc4.corp6.local\nuserAccountControl: 4096\nmsDS-SupportedEncryptionTypes: 4\n\n",
        sid(1107)
    );
    let tmpl = |cn: &str, extra: &str| {
        format!(
            "dn: CN={cn},CN=Certificate Templates,{pks}\nobjectClass: top\nobjectClass: pKICertificateTemplate\ndistinguishedName: CN={cn},CN=Certificate Templates,{pks}\nobjectGUID:: {}\ncn: {cn}\nname: {cn}\nmsPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.9.{}\n{extra}\n",
            b64(&[cn.len() as u8; 16]),
            cn.len()
        )
    };
    s += &tmpl("Weak1024", "msPKI-Template-Schema-Version: 2\nmsPKI-Minimal-Key-Size: 1024\npKIDefaultCSPs: 1,Microsoft Enhanced Cryptographic Provider v1.0\n");
    s += &tmpl("EcdhV3x", "msPKI-Template-Schema-Version: 3\nmsPKI-Minimal-Key-Size: 256\nmsPKI-RA-Application-Policies: msPKI-Asymmetric-Algorithm`PZPWSTR`ECDH_P256`msPKI-Key-Usage`DWORD`16777215`\n");
    s += &tmpl("WeakUnpublished", "msPKI-Template-Schema-Version: 2\nmsPKI-Minimal-Key-Size: 512\n");
    s += &tmpl("LegacyEcdsa", "msPKI-Template-Schema-Version: 2\nmsPKI-Minimal-Key-Size: 384\npKIDefaultCSPs: 1,Microsoft Software Key Storage Provider ECDSA_P384\n");
    s += &format!(
        "dn: CN=OLD-CA,CN=Enrollment Services,{pks}\nobjectClass: top\nobjectClass: pKIEnrollmentService\ndistinguishedName: CN=OLD-CA,CN=Enrollment Services,{pks}\nobjectGUID:: {}\ncn: OLD-CA\nname: OLD-CA\ndNSHostName: ca.corp6.local\ncertificateTemplates: Weak1024\ncACertificate:: {}\n\n",
        b64(&[0x51; 16]),
        b64(c.rsa1024_sha1)
    );
    s += &format!(
        "dn: CN=SUB-CA,CN=Enrollment Services,{pks}\nobjectClass: top\nobjectClass: pKIEnrollmentService\ndistinguishedName: CN=SUB-CA,CN=Enrollment Services,{pks}\nobjectGUID:: {}\ncn: SUB-CA\nname: SUB-CA\ndNSHostName: sub.corp6.local\ncertificateTemplates: EcdhV3x\ncertificateTemplates: LegacyEcdsa\ncACertificate:: {}\n\n",
        b64(&[0x53; 16]),
        b64(c.sub_sha1)
    );
    s += &format!(
        "dn: CN=LONG-ROOT,CN=Certification Authorities,{pks}\nobjectClass: top\nobjectClass: certificationAuthority\ndistinguishedName: CN=LONG-ROOT,CN=Certification Authorities,{pks}\nobjectGUID:: {}\ncn: LONG-ROOT\nname: LONG-ROOT\ncACertificate:: {}\n\n",
        b64(&[0x52; 16]),
        b64(c.rsa2048_2051)
    );
    // The same root certificate published under AIA: one CA, two roles.
    s += &format!(
        "dn: CN=LONG-ROOT,CN=AIA,{pks}\nobjectClass: top\nobjectClass: certificationAuthority\ndistinguishedName: CN=LONG-ROOT,CN=AIA,{pks}\nobjectGUID:: {}\ncn: LONG-ROOT\nname: LONG-ROOT\ncACertificate:: {}\n\n",
        b64(&[0x54; 16]),
        b64(c.rsa2048_2051)
    );
    s
}
