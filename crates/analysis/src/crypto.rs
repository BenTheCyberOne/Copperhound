//! Post-quantum readiness of the certification authorities in Active
//! Directory: the key behind each CA certificate, and whether it stays valid
//! past the NIST IR 8547 transition dates for quantum-vulnerable algorithms.
//!
//! NIST IR 8547 (Transition to Post-Quantum Cryptography Standards):
//! RSA, ECDSA, EdDSA and DSA at 112 bits of security (RSA-2048, P-224) are
//! deprecated after 2030; all of them are disallowed after 2035. ML-DSA
//! (FIPS 204) and SLH-DSA (FIPS 205) are the post-quantum replacements.
//!
//! Key data comes from CopperHound's LDAP collector (`keyalgorithm`,
//! `keysize`, `certnotafter`, … on CA nodes); SharpHound does not collect it.

use crate::doc::{Block, Cell, Col, Span, Table};
use ch_store::Graph;
use serde::Serialize;
use serde_json::Value;

/// 2030-12-31T23:59:59Z: end of use for 112-bit quantum-vulnerable keys.
pub const DEPRECATED_AFTER: i64 = 1_924_991_999;
/// 2035-12-31T23:59:59Z: end of use for every quantum-vulnerable key.
pub const DISALLOWED_AFTER: i64 = 2_082_758_399;

/// Where a CA key stands against the transition dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PqStatus {
    /// Below 112 bits of security: already too weak, quantum or not.
    TooWeak,
    /// Valid after 2035, when every quantum-vulnerable algorithm is disallowed.
    PastDisallowed,
    /// 112-bit key valid after 2030, when those are deprecated.
    PastDeprecated,
    /// Quantum-vulnerable, but expires before its deadline.
    Expires,
    /// ML-DSA or SLH-DSA.
    PostQuantum,
    /// Algorithm or size not recognised.
    Unknown,
}

impl PqStatus {
    pub fn label(self) -> &'static str {
        match self {
            PqStatus::TooWeak => "Too weak now",
            PqStatus::PastDisallowed => "Valid after 2035",
            PqStatus::PastDeprecated => "Valid after 2030",
            PqStatus::Expires => "Expires in time",
            PqStatus::PostQuantum => "Post-quantum",
            PqStatus::Unknown => "Unknown",
        }
    }
}

/// One CA certificate (an object found as enterprise, root and AIA CA is
/// listed once).
#[derive(Debug, Clone, Serialize)]
pub struct CaKey {
    pub node: u32,
    pub name: String,
    /// `EnterpriseCA`, `RootCA`, `AIACA` objects holding this certificate.
    pub roles: Vec<String>,
    pub thumbprint: String,
    pub algorithm: String,
    pub key_size: u32,
    pub parameters: Option<String>,
    pub signature_hash: String,
    /// Unix seconds.
    pub not_after: Option<i64>,
    /// Bits of classical security (NIST SP 800-57), 0 when unknown.
    pub security_bits: u32,
    pub status: PqStatus,
}

/// Classical security strength (NIST SP 800-57 part 1, table 2).
fn strength(alg: &str, bits: u32) -> u32 {
    match alg {
        "RSA" | "DSA" => match bits {
            0 => 0,
            b if b >= 15360 => 256,
            b if b >= 7680 => 192,
            b if b >= 3072 => 128,
            b if b >= 2048 => 112,
            b if b >= 1024 => 80,
            _ => 1,
        },
        "ECDSA" | "EdDSA" => bits / 2,
        _ => 0,
    }
}

pub fn status(alg: &str, bits: u32, not_after: Option<i64>) -> PqStatus {
    match alg {
        "ML-DSA" | "SLH-DSA" => PqStatus::PostQuantum,
        "RSA" | "DSA" | "ECDSA" | "EdDSA" => {
            let s = strength(alg, bits);
            match not_after {
                _ if s == 0 => PqStatus::Unknown,
                _ if s < 112 => PqStatus::TooWeak,
                Some(t) if t > DISALLOWED_AFTER => PqStatus::PastDisallowed,
                Some(t) if s < 128 && t > DEPRECATED_AFTER => PqStatus::PastDeprecated,
                Some(_) => PqStatus::Expires,
                None => PqStatus::Unknown,
            }
        }
        _ => PqStatus::Unknown,
    }
}

const ROLES: [&str; 3] = ["EnterpriseCA", "RootCA", "AIACA"];

/// Every CA certificate with key data, worst status first. `None` when the
/// graph has CA objects but none carries key data (SharpHound input).
pub fn ca_inventory(g: &Graph) -> Option<Vec<CaKey>> {
    let mut out: Vec<CaKey> = Vec::new();
    let mut any_ca = false;
    for n in 0..g.node_count() as u32 {
        let kind = g.kind_name(n);
        let Some(rank) = ROLES.iter().position(|r| *r == kind) else { continue };
        any_ca = true;
        let p: Value = serde_json::from_str(g.props(n)).unwrap_or(Value::Null);
        let Some(alg) = p["keyalgorithm"].as_str() else { continue };
        let thumb = p["certthumbprint"].as_str().unwrap_or_default().to_string();
        if let Some(seen) = out.iter_mut().find(|c| !thumb.is_empty() && c.thumbprint == thumb) {
            seen.roles.push(kind.to_string());
            // Prefer the enterprise CA's name.
            if rank == 0 {
                seen.node = n;
                seen.name = g.name(n).to_string();
            }
            continue;
        }
        let bits = p["keysize"].as_u64().unwrap_or(0) as u32;
        let not_after = p["certnotafter"].as_i64();
        out.push(CaKey {
            node: n,
            name: g.name(n).to_string(),
            roles: vec![kind.to_string()],
            thumbprint: thumb,
            algorithm: alg.to_string(),
            key_size: bits,
            parameters: p["keyparameters"].as_str().map(str::to_string),
            signature_hash: p["signaturehash"].as_str().unwrap_or_default().to_string(),
            not_after,
            security_bits: strength(alg, bits),
            status: status(alg, bits, not_after),
        });
    }
    for c in &mut out {
        c.roles.sort_by_key(|r| ROLES.iter().position(|x| x == r));
        c.roles.dedup();
    }
    out.sort_by(|a, b| a.status.cmp(&b.status).then(b.not_after.cmp(&a.not_after)).then(a.name.cmp(&b.name)));
    if out.is_empty() && any_ca {
        return None;
    }
    Some(out)
}

/// `YYYY-MM-DD` of Unix seconds.
pub fn date(t: i64) -> String {
    // Civil from days (Howard Hinnant).
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn key_label(c: &CaKey) -> String {
    match (c.algorithm.as_str(), &c.parameters) {
        ("ECDSA" | "EdDSA" | "ML-DSA" | "SLH-DSA", Some(p)) => format!("{} {p}", c.algorithm),
        (a, _) if c.key_size > 0 => format!("{a} {}", c.key_size),
        (a, _) => a.to_string(),
    }
}

/// The readiness section's content (the caller adds the heading): `None`
/// when the graph has no CA objects at all.
pub fn section(g: &Graph) -> Option<Vec<Block>> {
    let any_ca = (0..g.node_count() as u32).any(|n| ROLES.contains(&g.kind_name(n)));
    if !any_ca {
        return None;
    }
    let mut b = Vec::new();
    let Some(inv) = ca_inventory(g) else {
        b.push(Block::Para(vec![Span::plain(
            "No CA key data in this snapshot. It comes from LDAP data (the built-in collector, LDIF or AD Explorer), not SharpHound. \
             Graphs built by CopperHound 0.5 or earlier need rebuilding once to pick it up.",
        )]));
        return Some(b);
    };
    let count = |s: PqStatus| inv.iter().filter(|c| c.status == s).count();
    let (weak, d35, d30, ok, pq) =
        (count(PqStatus::TooWeak), count(PqStatus::PastDisallowed), count(PqStatus::PastDeprecated), count(PqStatus::Expires), count(PqStatus::PostQuantum));
    let mut s = format!(
        "{} CA certificate{}: {} quantum-vulnerable, {} post-quantum.",
        inv.len(),
        if inv.len() == 1 { "" } else { "s" },
        inv.len() - pq - count(PqStatus::Unknown),
        pq
    );
    if d35 + d30 > 0 {
        let one = d35 + d30 == 1;
        s.push_str(&format!(
            " {} {} valid past {} NIST IR 8547 deadline ({} after 2035, {} after 2030) and {} replacing before then.",
            d35 + d30,
            if one { "stays" } else { "stay" },
            if one { "its" } else { "their" },
            d35,
            d30,
            if one { "needs" } else { "need" }
        ));
    } else if ok > 0 && ok == inv.len() - pq {
        s.push_str(" Every quantum-vulnerable one expires before its deadline.");
    } else if ok > 0 {
        s.push_str(&format!(" {ok} {} before {} deadline.", if ok == 1 { "expires" } else { "expire" }, if ok == 1 { "its" } else { "their" }));
    }
    if weak > 0 {
        s.push_str(&format!(" {weak} already {} below 112-bit security.", if weak == 1 { "falls" } else { "fall" }));
    }
    b.push(Block::Para(vec![Span::plain(s)]));
    b.push(Block::Table(Table {
        cols: vec![Col::text("CA"), Col::text("Key"), Col::text("Signed with"), Col::text("Expires"), Col::text("Status")],
        rows: inv
            .iter()
            .map(|c| {
                vec![
                    Cell::spans(vec![Span::plain(c.name.clone()), Span::muted(format!(" ({})", c.roles.join(", ")))]),
                    Cell::text(key_label(c)),
                    Cell::text(c.signature_hash.clone()),
                    Cell::text(c.not_after.map(date).unwrap_or_else(|| "—".into())),
                    Cell::text(c.status.label()),
                ]
            })
            .collect(),
    }));
    b.push(Block::Para(vec![Span::muted(
        "NIST IR 8547 deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) at 112-bit strength, such as RSA-2048, after 2030 \
         and disallows all of them after 2035. A CA certificate that outlives its deadline needs a new hierarchy: AD CS cannot change \
         a CA's algorithm in place. Windows Server 2025 adds ML-DSA (FIPS 204) CAs; plan the new root and issuing CAs, and their \
         templates, before the old certificates have to go.",
    )]));
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        let y = |year: i64| (year - 1970) * 31_556_952; // close enough for mid-year
        assert_eq!(status("RSA", 1024, Some(y(2028))), PqStatus::TooWeak);
        assert_eq!(status("RSA", 2048, Some(y(2029))), PqStatus::Expires);
        assert_eq!(status("RSA", 2048, Some(y(2032))), PqStatus::PastDeprecated);
        assert_eq!(status("RSA", 2048, Some(y(2040))), PqStatus::PastDisallowed);
        assert_eq!(status("RSA", 4096, Some(y(2034))), PqStatus::Expires, "128-bit keys are fine until 2035");
        assert_eq!(status("ECDSA", 256, Some(y(2034))), PqStatus::Expires);
        assert_eq!(status("ECDSA", 224, Some(y(2032))), PqStatus::PastDeprecated);
        assert_eq!(status("ECDSA", 384, Some(y(2036))), PqStatus::PastDisallowed);
        assert_eq!(status("ML-DSA", 65, Some(y(2050))), PqStatus::PostQuantum);
        assert_eq!(status("RSA", 2048, None), PqStatus::Unknown);
        assert_eq!(status("1.2.3.4", 0, Some(y(2030))), PqStatus::Unknown);
        // Boundaries: the last second of 2030 / 2035 is still allowed.
        assert_eq!(status("RSA", 2048, Some(DEPRECATED_AFTER)), PqStatus::Expires);
        assert_eq!(status("RSA", 2048, Some(DEPRECATED_AFTER + 1)), PqStatus::PastDeprecated);
        assert_eq!(status("RSA", 3072, Some(DISALLOWED_AFTER)), PqStatus::Expires);
        assert_eq!(status("RSA", 3072, Some(DISALLOWED_AFTER + 1)), PqStatus::PastDisallowed);
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(DEPRECATED_AFTER), "2030-12-31");
        assert_eq!(date(DISALLOWED_AFTER + 1), "2036-01-01");
        assert_eq!(date(2_591_196_809), "2052-02-10");
        assert_eq!(date(951_782_400), "2000-02-29");
    }
}
