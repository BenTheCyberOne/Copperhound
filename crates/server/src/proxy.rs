//! The client's address behind a reverse proxy. Sign-in lockouts and the
//! audit log go by address; behind a proxy every request comes from the proxy,
//! so `COPPERHOUND_TRUSTED_PROXIES` (addresses or CIDR ranges, separated by
//! commas) names the proxies whose `X-Forwarded-For` header is believed.
//! Without it the header is ignored: any client can send one.

use anyhow::{bail, Context, Result};
use axum::http::HeaderMap;
use std::net::IpAddr;
use std::sync::OnceLock;

pub const ENV: &str = "COPPERHOUND_TRUSTED_PROXIES";

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Trusted(Vec<(IpAddr, u8)>);

impl Trusted {
    pub fn parse(s: &str) -> Result<Trusted> {
        let mut v = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (ip, len) = match part.split_once('/') {
                Some((ip, len)) => (ip, Some(len)),
                None => (part, None),
            };
            let ip: IpAddr = ip.parse().with_context(|| format!("{ENV}: '{part}' is not an address or CIDR range"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len: u8 = match len {
                Some(l) => l.parse().ok().filter(|l| *l <= max).with_context(|| format!("{ENV}: '{part}' has a bad prefix length"))?,
                None => max,
            };
            if len == 0 {
                bail!("{ENV}: '{part}' would let every client choose its own address");
            }
            v.push((ip, len));
        }
        Ok(Trusted(v))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|&(net, len)| match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (u32::from(n) ^ u32::from(i)) >> (32 - u32::from(len)) == 0,
            (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n) ^ u128::from(i)) >> (128 - u32::from(len)) == 0,
            _ => false,
        })
    }

    /// The client of a request that `peer` sent. Every proxy appends the
    /// address it saw, so the last one that is not a trusted proxy is the
    /// client; anything before it is the client's own claim.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut at = peer.to_canonical();
        let hops: Vec<&str> = headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
        for hop in hops.iter().rev() {
            if !self.contains(at) {
                break;
            }
            let Some(ip) = address(hop.trim()) else { break };
            at = ip;
        }
        at
    }
}

/// `10.0.0.1`, `10.0.0.1:5000`, `2001:db8::1` or `[2001:db8::1]:5000`.
fn address(s: &str) -> Option<IpAddr> {
    let ip = s.parse::<IpAddr>().ok().or_else(|| s.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()));
    ip.or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok()).map(|i| i.to_canonical())
}

/// What counts as one client for limits: an IPv4 address, or an IPv6 /64 (one
/// host can use every address of its network).
pub fn client_group(ip: Option<&str>) -> String {
    match ip.and_then(|i| i.parse::<IpAddr>().ok()) {
        Some(IpAddr::V6(a)) => a.segments()[..4].iter().map(|s| format!("{s:x}:")).collect(),
        Some(a) => a.to_string(),
        None => String::new(),
    }
}

/// The configured proxies; a setting that does not parse trusts none.
pub fn trusted() -> &'static Trusted {
    static T: OnceLock<Trusted> = OnceLock::new();
    T.get_or_init(|| from_env().unwrap_or_default())
}

/// Read the setting; `serve` refuses to start on a bad one.
pub fn from_env() -> Result<Trusted> {
    Trusted::parse(&std::env::var(ENV).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_groups() {
        assert_eq!(client_group(Some("192.0.2.7")), "192.0.2.7");
        assert_eq!(client_group(Some("2001:db8:1:2:aaaa::1")), client_group(Some("2001:db8:1:2::9")));
        assert_ne!(client_group(Some("2001:db8:1:2::1")), client_group(Some("2001:db8:1:3::1")));
        assert_eq!(client_group(None), "");
    }

    #[test]
    fn forwarded_addresses() {
        let t = Trusted::parse("10.0.0.0/8, 192.0.2.7,2001:db8::/32").unwrap();
        let client = |peer: &str, xff: &[&str]| {
            let mut h = HeaderMap::new();
            for x in xff {
                h.append("x-forwarded-for", x.parse().unwrap());
            }
            t.client(peer.parse().unwrap(), &h).to_string()
        };
        assert_eq!(client("10.1.2.3", &["198.51.100.9"]), "198.51.100.9");
        // A client's own header does not count, nor does one from an untrusted peer.
        assert_eq!(client("10.1.2.3", &["1.1.1.1, 198.51.100.9"]), "198.51.100.9");
        assert_eq!(client("198.51.100.1", &["1.1.1.1"]), "198.51.100.1");
        // Through two proxies, in one header or two.
        assert_eq!(client("10.1.2.3", &["198.51.100.9, 192.0.2.7"]), "198.51.100.9");
        assert_eq!(client("10.1.2.3", &["198.51.100.9", "192.0.2.7"]), "198.51.100.9");
        assert_eq!(client("::ffff:10.1.2.3", &["198.51.100.9:4711"]), "198.51.100.9");
        assert_eq!(client("2001:db8::1", &["[2001:db9::5]:80"]), "2001:db9::5");
        assert_eq!(client("10.1.2.3", &["unknown"]), "10.1.2.3");
        assert_eq!(client("10.1.2.3", &[]), "10.1.2.3");
        assert_eq!(Trusted::default().client("10.1.2.3".parse().unwrap(), &HeaderMap::new()).to_string(), "10.1.2.3");
        for bad in ["proxy", "10.0.0.0/33", "0.0.0.0/0", "::/0", "10.0.0.0/x"] {
            assert!(Trusted::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Trusted::parse(" ").unwrap(), Trusted::default());
    }
}
