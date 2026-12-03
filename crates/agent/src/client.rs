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
    pub fn new(base: &str, token: &str, ca_pem: Option<&[u8]>, insecure: bool) -> Result<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            bail!("server URL must start with https:// or http://");
        }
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
        Ok(Server { base, token, http: b.build()? })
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
        bail!("server answered {status}: {msg}")
    }

    pub fn targets(&self) -> Result<Vec<Target>> {
        let r = self.http.get(format!("{}/api/v1/agent/targets", self.base)).bearer_auth(&self.token).send().context("fetching targets")?;
        Ok(Self::check(r)?.json::<TargetsResp>().context("reading targets")?.targets)
    }

    pub fn upload(&self, file: &File) -> Result<UploadResp> {
        let body = serde_json::to_vec(file)?;
        let r = self
            .http
            .post(format!("{}/api/v1/agent/upload", self.base))
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .context("uploading")?;
        Self::check(r)?.json::<UploadResp>().context("reading the upload answer")
    }
}
