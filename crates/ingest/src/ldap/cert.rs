//! Just enough X.509 for ADCS: SHA-1 thumbprints (what
//! `X509Certificate2.Thumbprint` returns) and the raw issuer / subject names
//! used to rebuild CA chains from the certificates published in AD.

/// SHA-1 (FIPS 180-4). Used only for certificate thumbprints.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, x) in w.iter_mut().enumerate().take(16) {
            *x = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// Uppercase hex SHA-1 of a DER certificate.
pub fn thumbprint(der: &[u8]) -> String {
    use std::fmt::Write;
    sha1(der).iter().fold(String::with_capacity(40), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

/// One DER TLV at `b[0..]`: `(tag, content, total length)`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len << 8 | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let content = b.get(hdr..hdr + len)?;
    Some((tag, content, hdr + len))
}

/// Raw DER `(issuer, subject)` names of a certificate.
pub fn issuer_subject(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut p = 0;
    let mut fields = Vec::with_capacity(6);
    while p < tbs.len() && fields.len() < 6 {
        let (tag, _, n) = tlv(&tbs[p..])?;
        fields.push((tag, &tbs[p..p + n]));
        p += n;
    }
    // [0] version is optional: issuer is field 3 with it, 2 without.
    let base = usize::from(fields.first()?.0 == 0xA0);
    Some((fields.get(base + 2)?.1, fields.get(base + 4)?.1))
}

/// Key and signature facts of a certificate, for crypto inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// `RSA`, `ECDSA`, `EdDSA`, `ML-DSA`, `SLH-DSA`, `DSA` or the OID.
    pub algorithm: String,
    /// RSA modulus / DSA prime bits, curve size, or the ML-DSA parameter set
    /// (44, 65, 87); 0 when unknown.
    pub bits: u32,
    /// `P-256`, `ML-DSA-65`, … when the algorithm has named parameters.
    pub parameters: Option<String>,
    /// Hash of the certificate's own signature: `SHA-1`, `SHA-256`, `MD5`,
    /// `ML-DSA`, … or the signature OID.
    pub signature_hash: String,
    /// Signature algorithm as a readable name or OID.
    pub signature: String,
    /// Validity, Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
}

/// Dotted-decimal form of DER OID content.
fn oid(b: &[u8]) -> String {
    let mut out = String::new();
    let mut v: u64 = 0;
    for (i, &x) in b.iter().enumerate() {
        v = (v << 7) | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            if out.is_empty() {
                let (a, rest) = if v < 40 { (0, v) } else if v < 80 { (1, v - 40) } else { (2, v - 80) };
                out = format!("{a}.{rest}");
            } else {
                out.push('.');
                out.push_str(&v.to_string());
            }
            v = 0;
        } else if i + 1 == b.len() {
            return String::new();
        }
    }
    out
}

/// Elements of a constructed DER value.
fn children(mut b: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (tag, content, n) = tlv(b)?;
        out.push((tag, content));
        b = &b[n..];
    }
    Some(out)
}

/// Significant bits of a DER INTEGER (unsigned magnitude).
fn int_bits(b: &[u8]) -> u32 {
    let b = match b.iter().position(|&x| x != 0) {
        Some(i) => &b[i..],
        None => return 0,
    };
    (b.len() as u32 - 1) * 8 + (8 - b[0].leading_zeros())
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) → Unix seconds.
fn time(tag: u8, b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?.strip_suffix('Z')?;
    let (y, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s.get(..4)?.parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (mo, d, h, mi, se) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se)
}

/// `(hash, readable name)` of a signature algorithm OID.
fn signature_name(o: &str) -> (&'static str, &'static str) {
    match o {
        "1.2.840.113549.1.1.4" => ("MD5", "MD5 with RSA"),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => ("SHA-1", "SHA-1 with RSA"),
        "1.2.840.113549.1.1.11" => ("SHA-256", "SHA-256 with RSA"),
        "1.2.840.113549.1.1.12" => ("SHA-384", "SHA-384 with RSA"),
        "1.2.840.113549.1.1.13" => ("SHA-512", "SHA-512 with RSA"),
        "1.2.840.113549.1.1.14" => ("SHA-224", "SHA-224 with RSA"),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", "RSASSA-PSS"),
        "1.2.840.10045.4.1" => ("SHA-1", "ECDSA with SHA-1"),
        "1.2.840.10045.4.3.2" => ("SHA-256", "ECDSA with SHA-256"),
        "1.2.840.10045.4.3.3" => ("SHA-384", "ECDSA with SHA-384"),
        "1.2.840.10045.4.3.4" => ("SHA-512", "ECDSA with SHA-512"),
        "1.2.840.10040.4.3" => ("SHA-1", "DSA with SHA-1"),
        "1.3.101.112" => ("Ed25519", "Ed25519"),
        "1.3.101.113" => ("Ed448", "Ed448"),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA", "ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA", "ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA", "ML-DSA-87"),
        _ => ("", ""),
    }
}

/// Algorithm, size and parameters of a SubjectPublicKeyInfo.
fn public_key(spki: &[u8]) -> Option<(String, u32, Option<String>)> {
    let f = children(spki)?;
    let alg = children(f.first()?.1)?;
    let o = oid(alg.first()?.1);
    let param = alg.get(1).filter(|p| p.0 == 0x06).map(|p| oid(p.1));
    let key = f.get(1).filter(|k| k.0 == 0x03)?.1.get(1..)?;
    Some(match o.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let rsa = children(tlv(key)?.1)?;
            ("RSA".into(), int_bits(rsa.first()?.1), None)
        }
        "1.2.840.10045.2.1" => {
            let (bits, name) = match param.as_deref() {
                Some("1.2.840.10045.3.1.7") => (256, "P-256"),
                Some("1.3.132.0.34") => (384, "P-384"),
                Some("1.3.132.0.35") => (521, "P-521"),
                Some("1.2.840.10045.3.1.1") => (192, "P-192"),
                Some("1.3.132.0.33") => (224, "P-224"),
                Some("1.3.132.0.10") => (256, "secp256k1"),
                _ => (0, ""),
            };
            ("ECDSA".into(), bits, (!name.is_empty()).then(|| name.to_string()).or(param))
        }
        "1.2.840.10040.4.1" => {
            let p = alg.get(1).and_then(|p| children(p.1)).and_then(|c| c.first().map(|x| int_bits(x.1))).unwrap_or(0);
            ("DSA".into(), p, None)
        }
        "1.3.101.112" => ("EdDSA".into(), 256, Some("Ed25519".into())),
        "1.3.101.113" => ("EdDSA".into(), 456, Some("Ed448".into())),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA".into(), 44, Some("ML-DSA-44".into())),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA".into(), 65, Some("ML-DSA-65".into())),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA".into(), 87, Some("ML-DSA-87".into())),
        o if o.starts_with("2.16.840.1.101.3.4.3.") => ("SLH-DSA".into(), 0, Some(o.to_string())),
        _ => (o, 0, None),
    })
}

/// Key, signature and validity of a DER certificate.
pub fn key_info(der: &[u8]) -> Option<KeyInfo> {
    let (_, cert, _) = tlv(der)?;
    let top = children(cert)?;
    let tbs = children(top.first()?.1)?;
    let base = usize::from(tbs.first()?.0 == 0xA0);
    let validity = children(tbs.get(base + 3)?.1)?;
    let spki = tbs.get(base + 5)?.1;
    let sig_alg = children(top.get(1)?.1)?;
    let sig_oid = oid(sig_alg.first()?.1);
    let (hash, name) = signature_name(&sig_oid);
    let (algorithm, bits, parameters) = public_key(spki)?;
    Some(KeyInfo {
        algorithm,
        bits,
        parameters,
        signature_hash: if hash.is_empty() { sig_oid.clone() } else { hash.to_string() },
        signature: if name.is_empty() { sig_oid } else { name.to_string() },
        not_before: time(validity.first()?.0, validity.first()?.1)?,
        not_after: time(validity.get(1)?.0, validity.get(1)?.1)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_vectors() {
        assert_eq!(thumbprint(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
        assert_eq!(thumbprint(b""), "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
        let long = vec![b'a'; 1000];
        assert_eq!(thumbprint(&long), "291E9A6C66994949B57BA5E650361E98FC36B1BA");
    }

    /// Certificates made with OpenSSL 3.2; expected values from `openssl x509 -text`.
    #[test]
    fn key_info_matches_openssl() {
        let k = |der: &[u8]| key_info(der).expect("parses");
        let rsa1024 = k(include_bytes!("../../tests/fixtures/certs/rsa1024-sha1.der"));
        assert_eq!((rsa1024.algorithm.as_str(), rsa1024.bits, rsa1024.parameters.as_deref()), ("RSA", 1024, None));
        assert_eq!((rsa1024.signature_hash.as_str(), rsa1024.signature.as_str()), ("SHA-1", "SHA-1 with RSA"));
        assert_eq!((rsa1024.not_before, rsa1024.not_after), (1_796_316_796, 2_111_676_796));
        // Valid past 2049: notAfter is a GeneralizedTime.
        let rsa2048 = k(include_bytes!("../../tests/fixtures/certs/rsa2048-sha256-2051.der"));
        assert_eq!((rsa2048.algorithm.as_str(), rsa2048.bits, rsa2048.signature_hash.as_str()), ("RSA", 2048, "SHA-256"));
        assert_eq!((rsa2048.not_before, rsa2048.not_after), (1_796_316_809, 2_591_196_809));
        let ec = k(include_bytes!("../../tests/fixtures/certs/p384-sha384.der"));
        assert_eq!((ec.algorithm.as_str(), ec.bits, ec.parameters.as_deref()), ("ECDSA", 384, Some("P-384")));
        assert_eq!((ec.signature_hash.as_str(), ec.signature.as_str()), ("SHA-384", "ECDSA with SHA-384"));
        assert_eq!(ec.not_after, 1_953_996_809);
        let ed = k(include_bytes!("../../tests/fixtures/certs/ed25519.der"));
        assert_eq!((ed.algorithm.as_str(), ed.parameters.as_deref(), ed.signature_hash.as_str()), ("EdDSA", Some("Ed25519"), "Ed25519"));
        // Truncated input is rejected, not misread.
        let full = include_bytes!("../../tests/fixtures/certs/rsa2048-sha256-2051.der");
        for cut in [10, 100, full.len() / 2, full.len() - 1] {
            assert_eq!(key_info(&full[..cut]), None, "cut at {cut}");
        }
    }

    /// ML-DSA (FIPS 204) certificates: structure only, OpenSSL 3.2 cannot make them.
    #[test]
    fn ml_dsa() {
        let w = |tag: u8, c: &[u8]| fake::wrap(tag, c);
        let alg = w(0x30, &w(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])); // 2.16.840.1.101.3.4.3.18
        let mut spki = alg.clone();
        spki.extend(w(0x03, &[0, 1, 2, 3]));
        let mut validity = w(0x17, b"260101000000Z");
        validity.extend(w(0x18, b"20360101000000Z"));
        let mut tbs = w(0xA0, &w(0x02, &[2]));
        for f in [w(0x02, &[1]), alg.clone(), w(0x30, &[]), w(0x30, &validity), w(0x30, &[]), w(0x30, &spki)] {
            tbs.extend(f);
        }
        let mut cert = w(0x30, &tbs);
        cert.extend(alg);
        cert.extend(w(0x03, &[0, 9]));
        let i = key_info(&w(0x30, &cert)).expect("parses");
        assert_eq!((i.algorithm.as_str(), i.bits, i.parameters.as_deref()), ("ML-DSA", 65, Some("ML-DSA-65")));
        assert_eq!((i.signature_hash.as_str(), i.signature.as_str()), ("ML-DSA", "ML-DSA-65"));
        assert_eq!((i.not_before, i.not_after), (1_767_225_600, 2_082_758_400));
    }

    #[test]
    fn oids_and_times() {
        assert_eq!(oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]), "1.2.840.113549.1.1.11");
        assert_eq!(oid(&[0x2B, 0x65, 0x70]), "1.3.101.112");
        assert_eq!(oid(&[0x2A, 0x86]), "", "truncated");
        assert_eq!(time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(time(0x17, b"500101000000Z"), Some(-631_152_000), "UTCTime 50-99 is 19xx");
        assert_eq!(time(0x18, b"19700101000000Z"), Some(0));
        assert_eq!(time(0x17, b"261301000000Z"), None, "month 13");
        assert_eq!(time(0x17, b"260101000000"), None, "no Z");
        assert_eq!(int_bits(&[0x00, 0x80, 0]), 16);
        assert_eq!(int_bits(&[0x01, 0]), 9);
    }

    #[test]
    fn names() {
        let c = fake_cert(b"ISS", b"SUB");
        let (i, s) = issuer_subject(&c).unwrap();
        assert!(i.ends_with(b"ISS") && s.ends_with(b"SUB"));
    }

    /// Minimal certificate-shaped DER with the given issuer / subject name bytes
    /// (structure only).
    fn fake_cert(issuer: &[u8], subject: &[u8]) -> Vec<u8> {
        use fake::wrap;
        let mut tbs = wrap(0xA0, &wrap(0x02, &[2]));
        tbs.extend(wrap(0x02, &[1]));
        tbs.extend(wrap(0x30, &[]));
        tbs.extend(wrap(0x30, issuer));
        tbs.extend(wrap(0x30, &[]));
        tbs.extend(wrap(0x30, subject));
        let mut cert = wrap(0x30, &tbs);
        cert.extend(wrap(0x30, &[]));
        wrap(0x30, &cert)
    }

    mod fake {
        /// One DER TLV.
        pub fn wrap(tag: u8, c: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            if c.len() < 0x80 {
                v.push(c.len() as u8);
            } else {
                v.push(0x82);
                v.extend_from_slice(&(c.len() as u16).to_be_bytes());
            }
            v.extend_from_slice(c);
            v
        }
    }
}
