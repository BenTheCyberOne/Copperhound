//! CopperHound server API used by the agent: `GET /api/v1/agent/targets`
//! and `POST /api/v1/agent/upload`, authenticated with a collector token.

use crate::Target;
use anyhow::{bail, Context, Result};
use ch_ingest::agent::File;
use serde::Deserialize;
use std::time::Duration;

pub struct Server {
    base: String,
    token: String,
    http: reqwest::blocking::Client,
    /// Waits before each new attempt after a temporary failure.
    retry: Vec<Duration>,
}

/// An answer other than success.
#[derive(Debug)]
struct Answer {
    status: reqwest::StatusCode,
    msg: String,
}

impl std::fmt::Display for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server answered {}: {}", self.status, self.msg)
    }
}

impl std::error::Error for Answer {}

/// Worth another attempt: the server could not be reached, or it answered
/// that it is busy or failing.
fn temporary(e: &anyhow::Error) -> bool {
    if let Some(a) = e.chain().find_map(|c| c.downcast_ref::<Answer>()) {
        return a.status.is_server_error() || matches!(a.status.as_u16(), 408 | 429);
    }
    e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>()).is_some_and(|r| r.is_connect() || r.is_timeout() || r.is_request() || r.is_body())
}

/// The server will never take this upload, whenever it is sent.
pub(crate) fn refused(e: &anyhow::Error) -> bool {
    e.chain().find_map(|c| c.downcast_ref::<Answer>()).is_some_and(|a| matches!(a.status.as_u16(), 400 | 413 | 422))
}

/// `http://` sends the token readable to anyone on the way, which only a
/// connection within this computer is safe from.
fn check_url(base: &str, allow_http: bool) -> Result<()> {
    let url = reqwest::Url::parse(base).with_context(|| format!("server URL '{base}'"))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url.host_str().unwrap_or_default();
            let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
            if allow_http || host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback()) {
                return Ok(());
            }
            bail!("{base} would send the token unencrypted; use https://, or allow it with --allow-http")
        }
        _ => bail!("server URL must start with https://"),
    }
}

#[derive(Deserialize)]
struct TargetsResp {
    targets: Vec<Target>,
}

/// Server answer to an upload.
#[derive(Deserialize, Debug)]
pub struct UploadResp {
    pub saved: String,
    #[serde(default)]
    pub ingest: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl Server {
    /// `ca_pem`: extra trusted root (self-signed server certificates).
    /// `allow_http`: accept an `http://` URL of another computer.
    pub fn new(base: &str, token: &str, ca_pem: Option<&[u8]>, insecure: bool, allow_http: bool) -> Result<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        check_url(&base, allow_http)?;
        let token = token.trim().to_string();
        if token.is_empty() {
            bail!("empty token");
        }
        // aws-lc-rs, preferring the post-quantum X25519MLKEM768 key exchange
        // (COPPERHOUND_TLS_PQ=off drops it, for TLS-inspecting middleboxes).
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        if matches!(std::env::var("COPPERHOUND_TLS_PQ").ok().map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("off" | "0" | "false" | "no")) {
            p.kx_groups.retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
        }
        let _ = p.install_default();
        let mut b = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(600))
            .connect_timeout(Duration::from_secs(20))
            .user_agent(concat!("copperhound-agent/", env!("CARGO_PKG_VERSION")));
        if let Some(pem) = ca_pem {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(pem).context("reading the CA certificate")?);
        }
        if insecure {
            b = b.danger_accept_invalid_certs(true);
        }
        Ok(Server { base, token, http: b.build()?, retry: Vec::new() })
    }

    /// Try again after each of these waits when a request fails for a
    /// temporary reason (default: never).
    pub fn with_retry(mut self, waits: &[Duration]) -> Self {
        self.retry = waits.to_vec();
        self
    }

    fn retrying<T>(&self, what: &str, f: impl Fn() -> Result<T>) -> Result<T> {
        for w in &self.retry {
            match f() {
                Err(e) if temporary(&e) => {
                    eprintln!("{what} failed, trying again in {}s: {e:#}", w.as_secs());
                    std::thread::sleep(*w);
                }
                r => return r,
            }
        }
        f()
    }

    fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body = resp.text().unwrap_or_default();
        let msg = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or(body);
        Err(Answer { status, msg }.into())
    }

    pub fn targets(&self) -> Result<Vec<Target>> {
        self.retrying("fetching targets", || {
            let r = self.http.get(format!("{}/api/v1/agent/targets", self.base)).bearer_auth(&self.token).send().context("fetching targets")?;
            Ok(Self::check(r)?.json::<TargetsResp>().context("reading targets")?.targets)
        })
    }

    pub fn upload(&self, file: &File) -> Result<UploadResp> {
        let body = serde_json::to_vec(file)?;
        self.retrying("uploading", || {
            let r = self
                .http
                .post(format!("{}/api/v1/agent/upload", self.base))
                .bearer_auth(&self.token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone())
                .send()
                .context("uploading")?;
            Self::check(r)?.json::<UploadResp>().context("reading the upload answer")
        })
    }
}
