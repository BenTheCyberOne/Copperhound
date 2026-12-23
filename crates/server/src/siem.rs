//! SIEM export: one event stream of audit entries, change alerts, posture
//! snapshots and finding status, delivered to syslog (RFC 5424 with CEF or
//! JSON, over UDP, TCP or TLS), Splunk HTTP Event Collector, Microsoft
//! Sentinel (Azure Monitor Logs Ingestion API) or any HTTP endpoint, and
//! readable with a cursor from `GET /siem/events`.
//!
//! Events go to `<data>/siem/events.jsonl` with an increasing sequence number
//! (rotating to `events.1.jsonl` past [`ROTATE_BYTES`]). Each destination
//! keeps the last sequence it delivered in `<data>/siem/state.json`, so
//! delivery survives restarts and outages. Delivery is at least once; `id`
//! is stable, for de-duplication. A destination that falls behind past the
//! rotated file skips what was lost and counts it.
//!
//! Configuration (`<data>/siem.json`) is admin-only; the token / client
//! secret is write-only, like notification secrets, and is kept on edit
//! only while the address stays the same.

use crate::api::{ApiError, St};
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

pub const ROTATE_BYTES: u64 = 64 << 20;
const MAX_DESTINATIONS: usize = 20;
/// Events per delivery request (HTTP destinations) or connection (syslog).
const BATCH: usize = 500;
/// Serialized bytes per HTTP request (Sentinel accepts 1 MB).
const BATCH_BYTES: usize = 768 << 10;
/// Batches per destination per round, so one backlog cannot starve the rest.
const ROUND_BATCHES: usize = 20;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TICK: Duration = Duration::from_secs(30);
const MAX_BACKOFF_SECS: u64 = 300;
/// Largest syslog message over UDP; over TCP/TLS see [`TCP_MAX`].
pub const UDP_MAX: usize = 8 << 10;
pub const TCP_MAX: usize = 64 << 10;
const SENTINEL_SCOPE: &str = "https://monitor.azure.com//.default";
const SENTINEL_API: &str = "2023-01-01";

// ---------------------------------------------------------------- events

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    /// CEF severity (0-10).
    pub fn cef(self) -> u8 {
        match self {
            Severity::Info => 1,
            Severity::Low => 3,
            Severity::Medium => 5,
            Severity::High => 8,
            Severity::Critical => 10,
        }
    }
    /// Syslog severity (RFC 5424 section 6.2.1).
    pub fn syslog(self) -> u8 {
        match self {
            Severity::Info => 6,
            Severity::Low => 5,
            Severity::Medium => 4,
            Severity::High => 3,
            Severity::Critical => 2,
        }
    }
    fn from_finding(s: ch_analysis::findings::Severity) -> Severity {
        match serde_json::to_value(s).ok().as_ref().and_then(Value::as_str) {
            Some("critical") => Severity::Critical,
            Some("high") => Severity::High,
            Some("medium") => Severity::Medium,
            Some("low") => Severity::Low,
            _ => Severity::Info,
        }
    }
}

/// One exported event. `seq` is serialized first: the outbox is scanned by
/// that prefix without parsing whole lines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    /// `<instance>-<seq>`, stable across redeliveries.
    pub id: String,
    pub ts: String,
    /// `audit`, `alert`, `posture`, `finding` or `test`.
    pub kind: String,
    pub action: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub data: Value,
}

impl Event {
    /// An event to [`Siem::emit`], which fills in `seq`, `id` and `ts`.
    pub fn new(kind: &str, action: &str, severity: Severity, message: String, data: Value) -> Event {
        Event { seq: 0, id: String::new(), ts: String::new(), kind: kind.into(), action: action.into(), severity, message, user: None, src_ip: None, data }
    }
}

pub const KINDS: &[&str] = &["audit", "alert", "posture", "finding"];

// ----------------------------------------------------------- destinations

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DestType {
    Syslog,
    Splunk,
    Sentinel,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    Tls,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFormat {
    #[default]
    Cef,
    Json,
}

/// TCP/TLS message framing (RFC 6587): length prefix or newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Framing {
    #[default]
    Octet,
    Newline,
}

/// A stored destination. Secret: `token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dest {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: DestType,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Event kinds to send (empty: all).
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub min_severity: Severity,
    // syslog
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub format: SyslogFormat,
    #[serde(default)]
    pub framing: Framing,
    /// Syslog facility (default 16, local0).
    #[serde(default = "local0")]
    pub facility: u8,
    // HTTP destinations
    /// Splunk HEC base or full URL, Sentinel data collection endpoint, or the HTTP URL.
    #[serde(default)]
    pub url: String,
    /// HEC token, Sentinel client secret, or the HTTP credential.
    #[serde(default)]
    pub token: String,
    /// HTTP: header carrying `token` (empty: `Authorization: Bearer`).
    #[serde(default)]
    pub header: String,
    /// Splunk index (empty: the token's default).
    #[serde(default)]
    pub index: String,
    /// Splunk sourcetype (empty: `copperhound`).
    #[serde(default)]
    pub sourcetype: String,
    // Sentinel
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub client_id: String,
    /// Data collection rule immutable id (`dcr-…`).
    #[serde(default)]
    pub dcr_id: String,
    /// Stream (default `Custom-CopperHound_CL`).
    #[serde(default)]
    pub stream: String,
    /// Sign-in host (default `https://login.microsoftonline.com`).
    #[serde(default)]
    pub authority: String,
    /// Extra trusted CA certificates (PEM) for TLS syslog and HTTPS.
    #[serde(default)]
    pub ca_pem: String,
}

fn yes() -> bool {
    true
}
fn local0() -> u8 {
    16
}

#[derive(Debug, Deserialize)]
pub struct DestIn {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(rename = "type")]
    kind: DestType,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    min_severity: Option<Severity>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    transport: Option<Transport>,
    #[serde(default)]
    format: Option<SyslogFormat>,
    #[serde(default)]
    framing: Option<Framing>,
    #[serde(default)]
    facility: Option<u8>,
    #[serde(default)]
    url: Option<String>,
    /// Absent or `null` keeps the stored token, `""` clears it.
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    index: Option<String>,
    #[serde(default)]
    sourcetype: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    dcr_id: Option<String>,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    authority: Option<String>,
    #[serde(default)]
    ca_pem: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub destinations: Vec<Dest>,
}

/// Where the token may go: a changed address drops the stored secret.
fn token_scope(d: &Dest) -> String {
    match d.kind {
        DestType::Syslog => String::new(),
        DestType::Sentinel => format!("{}|{}|{}|{}", origin(&d.url), origin(&d.authority), d.tenant_id.to_ascii_lowercase(), d.client_id.to_ascii_lowercase()),
        _ => origin(&d.url),
    }
}

fn origin(u: &str) -> String {
    match url::Url::parse(u.trim()) {
        Ok(x) => format!("{}://{}:{}", x.scheme(), x.host_str().unwrap_or("").to_ascii_lowercase(), x.port_or_known_default().unwrap_or(0)),
        Err(_) => String::new(),
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_loopback(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// `https` (or `http` on loopback, for local relays and tests).
fn validate_https(u: &str, what: &str) -> Result<(), String> {
    let x = url::Url::parse(u).map_err(|e| format!("{what}: invalid URL: {e}"))?;
    if x.host_str().is_none_or(str::is_empty) {
        return Err(format!("{what}: URL needs a host"));
    }
    if x.scheme() == "https" || (x.scheme() == "http" && is_loopback(&x)) {
        Ok(())
    } else {
        Err(format!("{what}: URL must use https"))
    }
}

pub fn parse_ca(pem: &str) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, String> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("CA certificates: {e}"))?;
    if certs.is_empty() {
        return Err("CA certificates: no PEM certificate found".into());
    }
    Ok(certs)
}

pub fn merge_dest(old: Option<&Dest>, i: DestIn) -> Result<Dest, String> {
    let name = i.name.trim().to_string();
    if name.is_empty() || name.len() > 100 {
        return Err("destination name must be 1-100 characters".into());
    }
    let id = match i.id.filter(|s| !s.is_empty()) {
        Some(id) if valid_id(&id) => id,
        Some(id) => return Err(format!("invalid destination id '{id}'")),
        None => format!("s-{}", crate::auth::random_hex(6)),
    };
    let old = old.filter(|o| o.kind == i.kind);
    let mut kinds: Vec<String> = i.kinds.unwrap_or_default().into_iter().map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty()).collect();
    kinds.sort();
    kinds.dedup();
    if let Some(k) = kinds.iter().find(|k| !KINDS.contains(&k.as_str())) {
        return Err(format!("'{name}': unknown event kind '{k}' (use {})", KINDS.join(", ")));
    }
    let t = |o: Option<String>| o.unwrap_or_default().trim().to_string();
    let mut d = Dest {
        id,
        name: name.clone(),
        kind: i.kind,
        enabled: i.enabled.unwrap_or(true),
        kinds,
        min_severity: i.min_severity.unwrap_or_default(),
        host: t(i.host),
        port: i.port.unwrap_or(0),
        transport: i.transport.unwrap_or_default(),
        format: i.format.unwrap_or_default(),
        framing: i.framing.unwrap_or_default(),
        facility: i.facility.unwrap_or(16),
        url: t(i.url),
        token: String::new(),
        header: t(i.header),
        index: t(i.index),
        sourcetype: t(i.sourcetype),
        tenant_id: t(i.tenant_id),
        client_id: t(i.client_id),
        dcr_id: t(i.dcr_id),
        stream: t(i.stream),
        authority: t(i.authority).trim_end_matches('/').to_string(),
        ca_pem: t(i.ca_pem),
    };
    if !d.ca_pem.is_empty() {
        parse_ca(&d.ca_pem).map_err(|e| format!("'{name}': {e}"))?;
    }
    let err = |m: &str| Err(format!("'{name}': {m}"));
    match d.kind {
        DestType::Syslog => {
            if d.host.is_empty() || d.host.len() > 253 || d.host.contains(|c: char| c.is_whitespace() || c == '/' || c == '@') {
                return err("syslog host is required");
            }
            if d.port == 0 {
                d.port = if d.transport == Transport::Tls { 6514 } else { 514 };
            }
            if d.facility > 23 {
                return err("syslog facility must be 0-23");
            }
            d.url.clear();
            d.header.clear();
            d.index.clear();
            d.sourcetype.clear();
            d.tenant_id.clear();
            d.client_id.clear();
            d.dcr_id.clear();
            d.stream.clear();
            d.authority.clear();
        }
        DestType::Splunk | DestType::Http => {
            crate::notify::validate_http_url(&d.url).map_err(|e| format!("'{name}': {e}"))?;
            if d.kind == DestType::Splunk {
                d.header.clear();
                if d.index.len() > 80 || d.sourcetype.len() > 80 {
                    return err("index and sourcetype are at most 80 characters");
                }
            } else {
                d.index.clear();
                d.sourcetype.clear();
                if !d.header.is_empty() && !d.header.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    return err("header must be a plain HTTP header name");
                }
            }
            d.host.clear();
            d.port = 0;
            d.tenant_id.clear();
            d.client_id.clear();
            d.dcr_id.clear();
            d.stream.clear();
            d.authority.clear();
        }
        DestType::Sentinel => {
            d.url = d.url.trim_end_matches('/').to_string();
            validate_https(&d.url, "data collection endpoint")?;
            if d.authority.is_empty() {
                d.authority = "https://login.microsoftonline.com".into();
            }
            validate_https(&d.authority, "sign-in authority")?;
            if d.stream.is_empty() {
                d.stream = "Custom-CopperHound_CL".into();
            }
            let plain = |s: &str| !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
            if !plain(&d.tenant_id) || !plain(&d.client_id) {
                return err("tenant id and client id are required");
            }
            if !plain(&d.dcr_id) || !d.dcr_id.starts_with("dcr-") {
                return err("data collection rule immutable id (dcr-…) is required");
            }
            if !plain(&d.stream) {
                return err("invalid stream name");
            }
            d.host.clear();
            d.port = 0;
            d.header.clear();
            d.index.clear();
            d.sourcetype.clear();
        }
    }
    let kept = old.filter(|o| token_scope(o) == token_scope(&d)).map(|o| o.token.clone()).unwrap_or_default();
    d.token = i.token.unwrap_or(kept);
    if d.token.len() > 4096 {
        return err("token is too long");
    }
    if matches!(d.kind, DestType::Splunk | DestType::Sentinel) && d.token.is_empty() {
        return err(if d.kind == DestType::Splunk { "HEC token is required" } else { "client secret is required" });
    }
    if d.kind == DestType::Syslog {
        d.token.clear();
    }
    Ok(d)
}

pub fn dest_public(d: &Dest) -> Value {
    let mut v = serde_json::to_value(d).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("token");
        o.insert("token_set".into(), Value::Bool(!d.token.is_empty()));
    }
    v
}

fn wants(d: &Dest, e: &Event) -> bool {
    e.severity >= d.min_severity && (d.kinds.is_empty() || d.kinds.iter().any(|k| k == &e.kind))
}

// ----------------------------------------------------------------- state

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DestStatus {
    /// Last sequence delivered (or skipped).
    pub cursor: u64,
    #[serde(default)]
    pub delivered: u64,
    /// Events not delivered: removed by rotation or retention before their
    /// turn, or refused by the receiver again and again.
    #[serde(default)]
    pub skipped: u64,
    #[serde(default)]
    pub last_ok: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub failures: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    instance: String,
    #[serde(default)]
    destinations: BTreeMap<String, DestStatus>,
}

struct Outbox {
    file: Option<File>,
    next_seq: u64,
}

pub struct Siem {
    dir: PathBuf,
    config_path: PathBuf,
    pub config: Mutex<Config>,
    out: Mutex<Outbox>,
    status: Mutex<BTreeMap<String, DestStatus>>,
    /// Not persisted: when each failing destination may retry.
    retry_at: Mutex<BTreeMap<String, Instant>>,
    instance: String,
    wake: tokio::sync::Notify,
    tokens: Mutex<BTreeMap<String, (String, Instant)>>,
    /// Serializes delivery rounds (the worker and "skip").
    round: tokio::sync::Mutex<()>,
}

/// Sequence at the start of a line written by [`Siem::emit`].
fn line_seq(line: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(b"{\"seq\":")?;
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&rest[..n]).ok()?.parse().ok()
}

/// A write cut short (crash, full disk) leaves a line without its newline;
/// end it so the next event starts on a line of its own.
fn terminate_last_line(p: &std::path::Path) {
    let Ok(mut f) = OpenOptions::new().read(true).append(true).open(p) else { return };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut last = [0u8; 1];
    if len > 0 && f.seek(SeekFrom::Start(len - 1)).is_ok() && f.read_exact(&mut last).is_ok() && last[0] != b'\n' {
        let _ = f.write_all(b"\n");
    }
}

/// Last sequence in a file (reads its tail).
fn last_seq(p: &std::path::Path) -> Option<u64> {
    let mut f = File::open(p).ok()?;
    let len = f.metadata().ok()?.len();
    let mut start = len.saturating_sub(256 << 10);
    loop {
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut buf = Vec::new();
        (&mut f).take(len - start).read_to_end(&mut buf).ok()?;
        // `load` ends a cut-off last line first, so its number counts too
        // (and is never reused). Reading from mid-file, the first piece is
        // the tail of some line, not a line.
        let skip = usize::from(start > 0);
        if let Some(s) = buf.split(|&b| b == b'\n').skip(skip).collect::<Vec<_>>().into_iter().rev().find_map(line_seq) {
            return Some(s);
        }
        if start == 0 {
            return None;
        }
        start = start.saturating_sub(4 << 20);
    }
}

impl Siem {
    pub fn load(data_dir: &std::path::Path) -> Siem {
        let dir = data_dir.join("siem");
        let _ = std::fs::create_dir_all(&dir);
        let config_path = data_dir.join("siem.json");
        let config: Config = load_json(&config_path);
        terminate_last_line(&dir.join("events.jsonl"));
        let mut state: StateFile = load_json(&dir.join("state.json"));
        if !valid_id(&state.instance) {
            state.instance = crate::auth::random_hex(4);
            let _ = store_json(&dir.join("state.json"), &state);
        }
        // Never reuse a sequence: past the files, and past every cursor (the
        // files may have been removed).
        let last = [dir.join("events.jsonl"), dir.join("events.1.jsonl")].iter().filter_map(|p| last_seq(p)).max().unwrap_or(0);
        let cursors = state.destinations.values().map(|s| s.cursor).max().unwrap_or(0);
        Siem {
            dir,
            config_path,
            config: Mutex::new(config),
            out: Mutex::new(Outbox { file: None, next_seq: last.max(cursors) + 1 }),
            status: Mutex::new(state.destinations),
            retry_at: Mutex::new(BTreeMap::new()),
            instance: state.instance,
            wake: tokio::sync::Notify::new(),
            tokens: Mutex::new(BTreeMap::new()),
            round: tokio::sync::Mutex::new(()),
        }
    }

    pub fn events_path(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn save_state(&self) {
        let s = StateFile { instance: self.instance.clone(), destinations: self.status.lock().clone() };
        if let Err(e) = store_json(&self.state_path(), &s) {
            tracing::warn!("saving SIEM state: {e:#}");
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.lock().enabled
    }

    /// Last sequence written.
    pub fn latest(&self) -> u64 {
        self.out.lock().next_seq - 1
    }

    /// Record an event, giving it its sequence, id and time (no-op while
    /// export is off).
    pub fn emit(&self, mut e: Event) {
        if !self.enabled() {
            return;
        }
        let mut out = self.out.lock();
        let seq = out.next_seq;
        e.seq = seq;
        e.id = format!("{}-{seq}", self.instance);
        e.ts = now_rfc3339();
        e.user = e.user.filter(|u| !u.is_empty());
        let Ok(mut line) = serde_json::to_vec(&e) else { return };
        line.push(b'\n');
        let path = self.events_path();
        if out.file.as_ref().and_then(|f| f.metadata().ok()).is_some_and(|m| m.len() > ROTATE_BYTES) {
            out.file = None;
            let _ = std::fs::rename(&path, path.with_extension("1.jsonl"));
        }
        if out.file.is_none() {
            out.file = OpenOptions::new().create(true).append(true).open(&path).ok();
        }
        let written = out.file.as_mut().is_some_and(|f| f.write_all(&line).is_ok());
        if written {
            out.next_seq += 1;
            drop(out);
            self.wake.notify_one();
        } else {
            out.file = None;
            tracing::warn!("writing SIEM event {seq} failed");
        }
    }

    /// Both outbox generations, opened together so a rotation cannot
    /// slip between them.
    fn open_files(&self) -> Vec<File> {
        let _g = self.out.lock();
        let p = self.events_path();
        [p.with_extension("1.jsonl"), p].iter().filter_map(|p| File::open(p).ok()).collect()
    }

    /// Up to `limit` events after `after` (at most `max_bytes` of JSON),
    /// plus the last sequence looked at and how many were lost to rotation.
    pub fn read_after(&self, after: u64, limit: usize, max_bytes: usize) -> (Vec<Event>, u64, u64) {
        let mut out = Vec::new();
        let mut last = after;
        let mut skipped = 0;
        let mut bytes = 0;
        let mut first = true;
        'files: for f in self.open_files() {
            let mut r = BufReader::new(f);
            let mut line = Vec::new();
            loop {
                line.clear();
                match r.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                // A line still being appended is picked up next time.
                if !line.ends_with(b"\n") {
                    break 'files;
                }
                let Some(seq) = line_seq(&line) else { continue };
                if seq <= last {
                    first = false;
                    continue;
                }
                if out.len() >= limit || (bytes + line.len() > max_bytes && !out.is_empty()) {
                    break 'files;
                }
                let Ok(e) = serde_json::from_slice::<Event>(&line) else { continue };
                if first && seq > after + 1 {
                    skipped = seq - after - 1;
                }
                first = false;
                bytes += line.len();
                last = seq;
                out.push(e);
            }
        }
        (out, last, skipped)
    }

    /// Oldest sequence still stored.
    pub fn oldest(&self) -> Option<u64> {
        self.open_files().into_iter().find_map(|f| BufReader::new(f).split(b'\n').map_while(Result::ok).find_map(|l| line_seq(&l)))
    }

    /// Drop events older than `before` (both generations); returns how many.
    pub fn prune(&self, before: std::time::SystemTime, apply: bool) -> std::io::Result<u64> {
        let mut out = self.out.lock();
        out.file = None;
        let mut n = 0;
        for p in crate::retention::rotated(&self.events_path()) {
            n += crate::retention::prune_jsonl(&p, "ts", before, apply)?;
        }
        Ok(n)
    }
}

// ------------------------------------------------------------- emitters

const NOTABLE: &[&str] = &[
    "/users", "/settings", "/sso", "/saml", "/scim", "/siem", "/restore", "/database", "/backup", "/retention", "/collectors", "/collect/", "/notify",
    "/tickets/targets", "/me/tokens",
];

/// Audit entry → event (called by [`crate::audit::Audit::record`]).
pub fn audit_event(s: &Siem, e: &crate::audit::AuditEntry) {
    let severity = match e.action.as_str() {
        "login-locked" => Severity::High,
        "login-failed" | "sso-login-failed" | "denied" => Severity::Medium,
        _ if e.status >= 400 => Severity::Low,
        _ if NOTABLE.iter().any(|p| e.path.trim_start_matches("/api/v1").starts_with(p)) => Severity::Low,
        _ => Severity::Info,
    };
    let who = if e.user.is_empty() { "unknown user" } else { e.user.as_str() };
    let message = match &e.detail {
        Some(d) => format!("{} by {who}: {} ({d})", e.action, e.status),
        None => format!("{} by {who}: {}", e.action, e.status),
    };
    let mut ev = Event::new("audit", &e.action, severity, message, serde_json::to_value(e).unwrap_or(Value::Null));
    ev.user = Some(e.user.clone());
    ev.src_ip = e.ip.clone();
    s.emit(ev);
}

/// A change alert (before its notification deliveries).
pub fn alert_event(s: &Siem, a: &crate::alerts::Alert) {
    let mut data = serde_json::to_value(a).unwrap_or(Value::Null);
    if let Some(o) = data.as_object_mut() {
        o.remove("deliveries");
    }
    let rules: Vec<&str> = a.triggers.iter().map(|t| t.rule.as_str()).collect();
    let message = a.triggers.iter().map(|t| t.message.as_str()).collect::<Vec<_>>().join(" ");
    let severity = if rules.iter().any(|r| matches!(*r, "new_tier0_principals" | "watched_gained_path")) { Severity::High } else { Severity::Medium };
    s.emit(Event::new("alert", "alert", severity, message, data));
}

/// Posture and finding status for a newly recorded snapshot.
pub fn after_snapshot(st: &AppState, snapshot_id: &str, findings: &[ch_analysis::findings::FindingResult], accepted: &std::collections::BTreeMap<String, crate::risk::Acceptance>) {
    let s = &st.siem;
    if !s.enabled() {
        return;
    }
    let history = crate::posture::history(st);
    let Some(pos) = history.iter().position(|h| h.snapshot_id == snapshot_id) else { return };
    let snap = &history[pos];
    let prev_at = history[..pos].iter().rposition(|h| st.snapshot_items_path(&h.snapshot_id).exists());
    let prev = prev_at.map(|i| &history[i]);
    let grade = crate::schedule::snapshot_grade(snap);
    let mut data = serde_json::to_value(snap).unwrap_or(Value::Null);
    if let Some(o) = data.as_object_mut() {
        o.insert("grade".into(), json!(grade.to_string()));
        o.insert("previous_snapshot_id".into(), json!(prev.map(|p| p.snapshot_id.clone())));
    }
    let crit = snap.findings.get("critical").copied().unwrap_or(0);
    let high = snap.findings.get("high").copied().unwrap_or(0);
    let message = format!(
        "Posture grade {grade}: {:.1}% of principals exposed to Tier Zero, {} findings ({crit} critical, {high} high)",
        snap.exposure_percent,
        snap.finding_counts.values().filter(|&&c| c > 0).count()
    );
    s.emit(Event::new("posture", "snapshot", Severity::Info, message, data));

    let to = crate::posture::items(st, &history, pos);
    let from = prev_at.map(|i| crate::posture::items(st, &history, i)).unwrap_or_default();
    let diffs: BTreeMap<String, ch_analysis::posture::FindingDiff> =
        ch_analysis::posture::diff(&from, &to, 10).into_iter().map(|d| (d.id.clone(), d)).collect();
    let labels = |v: &[ch_analysis::posture::ItemLabel]| v.iter().map(|l| l.label.clone()).collect::<Vec<_>>();
    // Findings with items now, then those whose items all went away (they
    // are no longer among `findings`, only in the diff).
    let current: BTreeMap<&str, u64> = findings.iter().map(|f| (f.def.id, f.items.len() as u64)).collect();
    let gone = diffs
        .keys()
        .filter(|id| !current.contains_key(id.as_str()) && !snap.not_evaluated.contains(id))
        .filter_map(|id| ch_analysis::findings::CATALOG.iter().find(|d| d.id == id.as_str()));
    for def in findings.iter().map(|f| f.def).chain(gone) {
        let count = current.get(def.id).copied().unwrap_or(0);
        let d = diffs.get(def.id);
        let (added, removed) = d.map(|d| (d.added, d.removed)).unwrap_or((0, 0));
        let open = count > 0;
        let sev = if open { Severity::from_finding(def.severity) } else { Severity::Info };
        let message = if open {
            format!("{}: {count} item{} (+{added}, -{removed})", def.title, if count == 1 { "" } else { "s" })
        } else {
            format!("{}: resolved ({removed} removed)", def.title)
        };
        let data = json!({
            "snapshot_id": snapshot_id,
            "finding_id": def.id,
            "title": def.title,
            "finding_severity": def.severity,
            "category": def.category,
            "mitre": def.mitre,
            "count": count,
            "added": added,
            "removed": removed,
            "accepted": accepted.contains_key(def.id),
            "added_sample": d.map(|d| labels(&d.added_items)).unwrap_or_default(),
            "removed_sample": d.map(|d| labels(&d.removed_items)).unwrap_or_default(),
        });
        s.emit(Event::new("finding", if open { "open" } else { "resolved" }, sev, message, data));
    }
}

// ------------------------------------------------------------ formatting

fn hostname() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        let h = ::hostname::get().ok().and_then(|h| h.into_string().ok()).unwrap_or_default();
        let h: String = h.chars().filter(|c| c.is_ascii_graphic()).take(255).collect();
        if h.is_empty() {
            "-".into()
        } else {
            h
        }
    })
}

fn cef_header(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '|' => o.push_str("\\|"),
            '\r' | '\n' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn cef_value(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '=' => o.push_str("\\="),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c => o.push(c),
        }
    }
    o
}

fn epoch_ms(ts: &str) -> u128 {
    crate::rfc3339::parse_rfc3339_weak(ts).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis()).unwrap_or(0)
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// ArcSight CEF. `data` goes in `cs1` as compact JSON (when `with_data`).
pub fn cef(e: &Event, with_data: bool) -> String {
    let sig = if e.kind == "finding" { format!("finding:{}", e.data.get("finding_id").and_then(Value::as_str).unwrap_or("")) } else { format!("{}:{}", e.kind, e.action) };
    let mut ext: Vec<(&str, String)> = vec![("rt", epoch_ms(&e.ts).to_string()), ("externalId", e.id.clone()), ("cat", e.kind.clone()), ("act", e.action.clone()), ("msg", cut(&e.message, 1023).to_string())];
    if let Some(u) = &e.user {
        ext.push(("suser", u.clone()));
    }
    if let Some(ip) = e.src_ip.as_deref().filter(|ip| ip.parse::<std::net::IpAddr>().is_ok()) {
        ext.push(("src", ip.to_string()));
    }
    if e.kind == "audit" {
        if let Some(m) = e.data.get("method").and_then(Value::as_str) {
            ext.push(("requestMethod", m.to_string()));
        }
        if let Some(p) = e.data.get("path").and_then(Value::as_str) {
            ext.push(("request", p.to_string()));
        }
        if let Some(st) = e.data.get("status").and_then(Value::as_u64) {
            ext.push(("outcome", if st < 400 { "success".into() } else { "failure".into() }));
        }
    }
    if e.kind == "finding" {
        if let Some(n) = e.data.get("count").and_then(Value::as_u64) {
            ext.push(("cn1Label", "count".into()));
            ext.push(("cn1", n.to_string()));
        }
    }
    if with_data && !e.data.is_null() {
        ext.push(("cs1Label", "data".into()));
        ext.push(("cs1", e.data.to_string()));
    }
    let ext: Vec<String> = ext.iter().map(|(k, v)| format!("{k}={}", cef_value(v))).collect();
    format!(
        "CEF:0|CopperHound|CopperHound|{}|{}|{}|{}|{}",
        env!("CARGO_PKG_VERSION"),
        cef_header(&sig),
        cef_header(cut(&e.message, 512)),
        e.severity.cef(),
        ext.join(" ")
    )
}

/// RFC 5424 message: CEF or the event's JSON as MSG. Over `max` bytes the
/// event's `data` is dropped (marked `truncated`).
pub fn syslog_line(d: &Dest, e: &Event, max: usize) -> String {
    let render = |full: bool| {
        let msg = match d.format {
            SyslogFormat::Cef => cef(e, full),
            SyslogFormat::Json => {
                if full {
                    serde_json::to_string(e).unwrap_or_default()
                } else {
                    let mut t = e.clone();
                    t.data = json!({"truncated": true});
                    serde_json::to_string(&t).unwrap_or_default()
                }
            }
        };
        let pri = u16::from(d.facility) * 8 + u16::from(e.severity.syslog());
        let msgid: String = e.kind.chars().filter(|c| c.is_ascii_graphic()).take(32).collect();
        format!("<{pri}>1 {} {} copperhound - {} - {msg}", e.ts, hostname(), if msgid.is_empty() { "-".into() } else { msgid })
    };
    let full = render(true);
    if full.len() <= max {
        return full;
    }
    let short = render(false);
    cut(&short, max).to_string()
}

fn sentinel_row(e: &Event) -> Value {
    json!({
        "TimeGenerated": e.ts, "EventId": e.id, "Seq": e.seq, "Kind": e.kind, "Action": e.action,
        "Severity": e.severity, "Message": e.message, "User": e.user, "SrcIp": e.src_ip, "Data": e.data,
    })
}

fn hec_event(d: &Dest, e: &Event) -> Value {
    let mut v = Map::new();
    v.insert("time".into(), json!(epoch_ms(&e.ts) as f64 / 1000.0));
    v.insert("host".into(), json!(hostname()));
    v.insert("source".into(), json!("copperhound"));
    v.insert("sourcetype".into(), json!(if d.sourcetype.is_empty() { "copperhound" } else { &d.sourcetype }));
    if !d.index.is_empty() {
        v.insert("index".into(), json!(d.index));
    }
    v.insert("event".into(), serde_json::to_value(e).unwrap_or(Value::Null));
    Value::Object(v)
}

// -------------------------------------------------------------- delivery

#[derive(Debug)]
pub struct SendError {
    pub msg: String,
    /// Seconds the receiver asked to wait.
    pub retry_after: Option<u64>,
    /// The receiver refuses these events (HTTP 400, 413 or 422), rather than
    /// being unreachable, busy or closed to us.
    pub rejected: bool,
}

impl SendError {
    fn new(msg: impl Into<String>) -> SendError {
        SendError { msg: msg.into(), retry_after: None, rejected: false }
    }
}

fn roots(d: &Dest) -> Result<rustls::RootCertStore, String> {
    static BASE: std::sync::OnceLock<rustls::RootCertStore> = std::sync::OnceLock::new();
    let mut store = BASE
        .get_or_init(|| {
            let mut s = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = s.add(c);
            }
            s
        })
        .clone();
    if !d.ca_pem.is_empty() {
        for c in parse_ca(&d.ca_pem)? {
            store.add(c).map_err(|e| format!("CA certificate: {e}"))?;
        }
    }
    Ok(store)
}

fn http_client(d: &Dest) -> Result<reqwest::Client, SendError> {
    let mut b = crate::tls::http_client()
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("CopperHound/", env!("CARGO_PKG_VERSION")));
    if !d.ca_pem.is_empty() {
        for c in parse_ca(&d.ca_pem).map_err(SendError::new)? {
            b = b.add_root_certificate(reqwest::Certificate::from_der(c.as_ref()).map_err(|e| SendError::new(format!("CA certificate: {e}")))?);
        }
    }
    b.build().map_err(|e| SendError::new(e.to_string()))
}

async fn check(r: Result<reqwest::Response, reqwest::Error>) -> Result<reqwest::Response, SendError> {
    let r = r.map_err(|e| SendError::new(crate::notify::request_error(e)))?;
    if r.status().is_success() {
        return Ok(r);
    }
    let status = r.status();
    let retry_after = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok());
    let body: String = r.text().await.unwrap_or_default().chars().take(300).collect();
    Err(SendError { msg: format!("HTTP {status}: {}", body.trim()), retry_after, rejected: matches!(status.as_u16(), 400 | 413 | 422) })
}

async fn send_syslog(d: &Dest, events: &[Event]) -> Result<(), SendError> {
    let addr = format!("{}:{}", d.host, d.port);
    let io = |e: std::io::Error| {
        let hint = if e.to_string().contains("CaUsedAsEndEntity") {
            " (the receiver presents a CA certificate as its own: give it a server certificate issued by that CA)"
        } else {
            ""
        };
        SendError::new(format!("{addr}: {e}{hint}"))
    };
    if d.transport == Transport::Udp {
        let target = tokio::net::lookup_host(&addr).await.map_err(io)?.next().ok_or_else(|| SendError::new(format!("{addr}: no address")))?;
        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = tokio::net::UdpSocket::bind(bind).await.map_err(io)?;
        for e in events {
            sock.send_to(syslog_line(d, e, UDP_MAX).as_bytes(), target).await.map_err(io)?;
        }
        return Ok(());
    }
    let mut buf = Vec::new();
    for e in events {
        let line = syslog_line(d, e, TCP_MAX);
        match d.framing {
            Framing::Octet => buf.extend_from_slice(format!("{} {line}", line.len()).as_bytes()),
            Framing::Newline => {
                buf.extend_from_slice(line.replace('\n', " ").as_bytes());
                buf.push(b'\n');
            }
        }
    }
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(&addr)).await.map_err(|_| SendError::new(format!("{addr}: connect timed out")))?.map_err(io)?;
    let write = async {
        if d.transport == Transport::Tls {
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| SendError::new(e.to_string()))?
                .with_root_certificates(roots(d).map_err(SendError::new)?)
                .with_no_client_auth();
            let name = rustls_pki_types::ServerName::try_from(d.host.clone()).map_err(|e| SendError::new(format!("{}: {e}", d.host)))?;
            let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(io)?;
            s.write_all(&buf).await.map_err(io)?;
            s.flush().await.map_err(io)?;
            s.shutdown().await.map_err(io)?;
        } else {
            let mut s = tcp;
            s.write_all(&buf).await.map_err(io)?;
            s.flush().await.map_err(io)?;
            s.shutdown().await.map_err(io)?;
        }
        Ok::<(), SendError>(())
    };
    tokio::time::timeout(HTTP_TIMEOUT, write).await.map_err(|_| SendError::new(format!("{addr}: write timed out")))?
}

fn hec_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(x) if x.path().trim_matches('/').is_empty() => format!("{}/services/collector/event", u.trim_end_matches('/')),
        _ => u.to_string(),
    }
}

async fn send_splunk(d: &Dest, events: &[Event]) -> Result<(), SendError> {
    let mut body = Vec::new();
    for e in events {
        serde_json::to_writer(&mut body, &hec_event(d, e)).map_err(|e| SendError::new(e.to_string()))?;
        body.push(b'\n');
    }
    let r = http_client(d)?
        .post(hec_url(&d.url))
        .header("authorization", format!("Splunk {}", d.token))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await;
    check(r).await.map(drop)
}

async fn send_http(d: &Dest, events: &[Event]) -> Result<(), SendError> {
    let mut body = Vec::new();
    for e in events {
        serde_json::to_writer(&mut body, e).map_err(|e| SendError::new(e.to_string()))?;
        body.push(b'\n');
    }
    let mut req = http_client(d)?.post(&d.url).header("content-type", "application/x-ndjson").body(body);
    if !d.token.is_empty() {
        req = if d.header.is_empty() { req.header("authorization", format!("Bearer {}", d.token)) } else { req.header(d.header.as_str(), d.token.as_str()) };
    }
    check(req.send().await).await.map(drop)
}

async fn sentinel_token(s: &Siem, d: &Dest, http: &reqwest::Client) -> Result<String, SendError> {
    let key = format!("{}|{}", d.id, token_scope(d));
    if let Some((t, until)) = s.tokens.lock().get(&key) {
        if *until > Instant::now() {
            return Ok(t.clone());
        }
    }
    let url = format!("{}/{}/oauth2/v2.0/token", d.authority, d.tenant_id);
    let r = http
        .post(&url)
        .form(&[("client_id", d.client_id.as_str()), ("client_secret", d.token.as_str()), ("grant_type", "client_credentials"), ("scope", SENTINEL_SCOPE)])
        .send()
        .await;
    let r = check(r).await.map_err(|e| SendError { msg: format!("sign-in failed: {}", e.msg), retry_after: e.retry_after, rejected: false })?;
    let body = r.bytes().await.map_err(|e| SendError::new(format!("sign-in answer: {}", e.without_url())))?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| SendError::new(format!("sign-in answer: {e}")))?;
    let token = v.get("access_token").and_then(Value::as_str).ok_or_else(|| SendError::new("sign-in answer has no access_token"))?.to_string();
    let life = v.get("expires_in").and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(3600);
    s.tokens.lock().insert(key, (token.clone(), Instant::now() + Duration::from_secs(life.saturating_sub(300).max(60))));
    Ok(token)
}

async fn send_sentinel(s: &Siem, d: &Dest, events: &[Event]) -> Result<(), SendError> {
    let http = http_client(d)?;
    let token = sentinel_token(s, d, &http).await?;
    let rows: Vec<Value> = events.iter().map(sentinel_row).collect();
    let url = format!("{}/dataCollectionRules/{}/streams/{}?api-version={SENTINEL_API}", d.url, d.dcr_id, d.stream);
    let body = serde_json::to_vec(&rows).map_err(|e| SendError::new(e.to_string()))?;
    let r = http.post(url).bearer_auth(token).header("content-type", "application/json").body(body).send().await;
    match check(r).await {
        Ok(_) => Ok(()),
        Err(e) => {
            if e.msg.starts_with("HTTP 401") {
                s.tokens.lock().retain(|k, _| !k.starts_with(&format!("{}|", d.id)));
            }
            Err(e)
        }
    }
}

pub async fn send(s: &Siem, d: &Dest, events: &[Event]) -> Result<(), SendError> {
    if events.is_empty() {
        return Ok(());
    }
    match d.kind {
        DestType::Syslog => send_syslog(d, events).await,
        DestType::Splunk => send_splunk(d, events).await,
        DestType::Http => send_http(d, events).await,
        DestType::Sentinel => send_sentinel(s, d, events).await,
    }
}

/// Refused this many times in a row, a batch is sent in smaller pieces.
const ISOLATE_AFTER: u32 = 3;
/// Refused this many times in a row (well over an hour), with nothing accepted
/// in between, events are given up.
const GIVE_UP_AFTER: u32 = 20;
/// Requests per round to find refused events.
const ISOLATE_SENDS: usize = 40;

#[derive(Default)]
struct Isolated {
    /// Events of the batch dealt with, from its start.
    done: usize,
    delivered: u64,
    refused: u64,
    /// Why events were refused, or why it stopped.
    error: Option<SendError>,
}

/// Deliver a batch the receiver refuses piece by piece, in order, to get past
/// the events it does not take. When it takes none at all the fault may be the
/// configuration, so nothing is given up unless `give_up`.
async fn isolate(s: &Siem, d: &Dest, batch: &[Event], give_up: bool) -> Isolated {
    let mut out = Isolated::default();
    let (mut at, mut size, mut refused) = (0, (batch.len() / 2).max(1), 0);
    for _ in 0..ISOLATE_SENDS {
        if at >= batch.len() {
            break;
        }
        let end = (at + size).min(batch.len());
        match send(s, d, &batch[at..end]).await {
            Ok(()) => {
                out.delivered += (end - at) as u64;
                at = end;
                size *= 2;
            }
            Err(e) if e.rejected => {
                if end - at == 1 {
                    refused += 1;
                    at = end;
                } else {
                    size = (end - at) / 2;
                }
                out.error = Some(e);
            }
            Err(e) => {
                out.error = Some(e);
                break;
            }
        }
    }
    if out.delivered > 0 || give_up {
        (out.done, out.refused) = (at, refused);
    }
    out
}

/// Move the cursor to `to`, counting the events up to there that were not
/// among the `read` ones (gone, or damaged) as skipped.
fn advance(d: &Dest, cur: &mut DestStatus, to: u64, read: &[u64]) {
    let lost = to.saturating_sub(cur.cursor).saturating_sub(read.iter().filter(|&&s| s <= to).count() as u64);
    if lost > 0 {
        tracing::warn!("SIEM '{}': {lost} events were removed before delivery", d.name);
        cur.skipped += lost;
    }
    cur.cursor = to;
}

/// Deliver what is pending to one destination; returns whether anything changed.
async fn deliver(s: &Siem, d: &Dest) -> bool {
    if s.retry_at.lock().get(&d.id).is_some_and(|t| *t > Instant::now()) {
        return false;
    }
    let mut cur = s.status.lock().entry(d.id.clone()).or_insert_with(|| DestStatus { cursor: s.latest(), ..Default::default() }).clone();
    let before = (cur.cursor, cur.failures, cur.skipped);
    for _ in 0..ROUND_BATCHES {
        let latest = s.latest();
        let (events, last, _) = s.read_after(cur.cursor, BATCH, BATCH_BYTES);
        let read: Vec<u64> = events.iter().map(|e| e.seq).collect();
        if events.is_empty() {
            // Written before the read, and not there: removed.
            if latest > cur.cursor {
                advance(d, &mut cur, latest, &[]);
            }
            break;
        }
        let batch: Vec<Event> = events.into_iter().filter(|e| wants(d, e)).collect();
        let mut res = send(s, d, &batch).await;
        if res.as_ref().is_err_and(|e| e.rejected) && cur.failures + 1 >= ISOLATE_AFTER {
            let r = isolate(s, d, &batch, cur.failures + 1 >= GIVE_UP_AFTER).await;
            if r.done > 0 {
                let to = if r.done == batch.len() { last } else { batch[r.done - 1].seq };
                advance(d, &mut cur, to, &read);
                cur.delivered += r.delivered;
                cur.skipped += r.refused;
                cur.failures = 0;
                if r.delivered > 0 {
                    cur.last_ok = Some(now_rfc3339());
                }
                if r.refused > 0 {
                    let why = r.error.as_ref().map_or("", |e| e.msg.as_str());
                    tracing::warn!("SIEM '{}': {} events skipped, the receiver refuses them: {why}", d.name, r.refused);
                    cur.last_error = Some(format!("{}: {} events skipped, the receiver refuses them: {why}", now_rfc3339(), r.refused));
                }
                s.retry_at.lock().remove(&d.id);
                continue;
            }
            if let Some(e) = r.error {
                res = Err(e);
            }
        }
        match res {
            Ok(()) => {
                advance(d, &mut cur, last, &read);
                cur.delivered += batch.len() as u64;
                cur.failures = 0;
                cur.last_error = None;
                if !batch.is_empty() {
                    cur.last_ok = Some(now_rfc3339());
                }
                s.retry_at.lock().remove(&d.id);
            }
            Err(e) => {
                cur.failures = cur.failures.saturating_add(1);
                let wait = e.retry_after.unwrap_or(5u64.saturating_mul(1 << cur.failures.min(10))).min(MAX_BACKOFF_SECS);
                tracing::warn!("SIEM '{}' delivery failed (retry in {wait} s): {}", d.name, e.msg);
                cur.last_error = Some(format!("{}: {}", now_rfc3339(), e.msg));
                s.retry_at.lock().insert(d.id.clone(), Instant::now() + Duration::from_secs(wait));
                break;
            }
        }
    }
    let changed = (cur.cursor, cur.failures, cur.skipped) != before;
    s.status.lock().insert(d.id.clone(), cur);
    changed
}

/// One pass over all enabled destinations.
pub async fn round(s: &Siem) {
    let _g = s.round.lock().await;
    let cfg = s.config.lock().clone();
    if !cfg.enabled {
        return;
    }
    let futs: Vec<_> = cfg.destinations.iter().filter(|d| d.enabled).map(|d| deliver(s, d)).collect();
    let changed = futures_util::future::join_all(futs).await.into_iter().any(|c| c);
    if changed {
        s.save_state();
    }
}

/// Background delivery (active server only).
pub fn spawn(st: &Arc<AppState>) {
    let st = st.clone();
    tokio::spawn(async move {
        loop {
            round(&st.siem).await;
            // Earliest retry, or the next event, or the idle tick.
            let next = st.siem.retry_at.lock().values().min().map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(IDLE_TICK).clamp(Duration::from_millis(200), IDLE_TICK);
            let _ = tokio::time::timeout(next, st.siem.wake.notified()).await;
            // Let a burst of events land in one batch.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
}

// ------------------------------------------------------------------- API

fn config_json(st: &AppState) -> Value {
    let s = &st.siem;
    let cfg = s.config.lock().clone();
    let status = s.status.lock().clone();
    let latest = s.latest();
    let dests: Vec<Value> = cfg
        .destinations
        .iter()
        .map(|d| {
            let mut v = dest_public(d);
            let st = status.get(&d.id).cloned().unwrap_or(DestStatus { cursor: latest, ..Default::default() });
            v["status"] = json!({
                "cursor": st.cursor, "pending": latest.saturating_sub(st.cursor), "delivered": st.delivered, "skipped": st.skipped,
                "last_ok": st.last_ok, "last_error": st.last_error, "failures": st.failures,
            });
            v
        })
        .collect();
    json!({ "enabled": cfg.enabled, "destinations": dests, "latest_seq": latest, "oldest_seq": s.oldest(), "kinds": KINDS })
}

/// `GET /siem`
pub async fn get_config(State(st): St) -> Json<Value> {
    Json(config_json(&st))
}

#[derive(Deserialize)]
pub struct ConfigIn {
    enabled: bool,
    #[serde(default)]
    destinations: Vec<DestIn>,
}

/// `PUT /siem` (the full list; absent destinations are removed).
pub async fn put_config(State(st): St, Json(r): Json<ConfigIn>) -> Result<Json<Value>, ApiError> {
    if r.destinations.len() > MAX_DESTINATIONS {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("at most {MAX_DESTINATIONS} destinations")));
    }
    let s = &st.siem;
    let _round = s.round.lock().await;
    let new = {
        let old = s.config.lock().clone();
        let mut out: Vec<Dest> = Vec::new();
        for i in r.destinations {
            let prev = i.id.as_deref().and_then(|id| old.destinations.iter().find(|d| d.id == id));
            let d = merge_dest(prev, i).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
            if out.iter().any(|o| o.id == d.id) {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("duplicate destination id '{}'", d.id)));
            }
            out.push(d);
        }
        Config { enabled: r.enabled, destinations: out }
    };
    store_json(&s.config_path, &new)?;
    {
        let latest = s.latest();
        let mut status = s.status.lock();
        status.retain(|id, _| new.destinations.iter().any(|d| &d.id == id));
        // New destinations start with events from now on.
        for d in &new.destinations {
            status.entry(d.id.clone()).or_insert_with(|| DestStatus { cursor: latest, ..Default::default() });
        }
        s.retry_at.lock().clear();
        s.tokens.lock().clear();
    }
    *s.config.lock() = new;
    s.save_state();
    s.wake.notify_one();
    Ok(Json(config_json(&st)))
}

fn find(st: &AppState, id: &str) -> Result<Dest, ApiError> {
    st.siem.config.lock().destinations.iter().find(|d| d.id == id).cloned().ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such destination"))
}

/// `POST /siem/destinations/{id}/test`: one `test` event, outside the stream.
pub async fn test_dest(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let d = find(&st, &id)?;
    let e = Event {
        seq: 0,
        id: format!("{}-test-{}", st.siem.instance, crate::auth::random_hex(4)),
        ts: now_rfc3339(),
        kind: "test".into(),
        action: "test".into(),
        severity: Severity::Info,
        message: "CopperHound SIEM test event".into(),
        user: None,
        src_ip: None,
        data: json!({ "destination": d.name }),
    };
    Ok(Json(match send(&st.siem, &d, &[e]).await {
        Ok(()) => json!({ "ok": true }),
        Err(e) => json!({ "ok": false, "error": e.msg }),
    }))
}

/// `POST /siem/destinations/{id}/skip`: drop the backlog (start from now).
pub async fn skip_dest(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    find(&st, &id)?;
    let s = &st.siem;
    let round = s.round.lock().await;
    let latest = s.latest();
    {
        let mut status = s.status.lock();
        let e = status.entry(id.clone()).or_default();
        let dropped = latest.saturating_sub(e.cursor);
        e.cursor = latest;
        e.skipped += dropped;
        e.failures = 0;
        e.last_error = None;
    }
    s.retry_at.lock().remove(&id);
    s.save_state();
    drop(round);
    Ok(Json(config_json(&st)))
}

#[derive(Deserialize)]
pub struct EventsQ {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    limit: Option<usize>,
    /// Comma-separated kinds (default: all).
    #[serde(default)]
    kinds: Option<String>,
}

/// `GET /siem/events?after=SEQ&limit=N&kinds=audit,alert`: pull with a cursor.
/// `next` is the cursor for the following call; `skipped` counts events
/// rotated out after `after`.
pub async fn events(State(st): St, Query(q): Query<EventsQ>) -> Json<Value> {
    let limit = q.limit.unwrap_or(1000).clamp(1, 5000);
    let kinds: Vec<String> = q.kinds.as_deref().unwrap_or("").split(',').map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty()).collect();
    let s = st.siem.clone();
    let (events, next, skipped) = tokio::task::spawn_blocking(move || s.read_after(q.after, limit, 16 << 20)).await.unwrap_or_default();
    let events: Vec<Event> = events.into_iter().filter(|e| kinds.is_empty() || kinds.contains(&e.kind)).collect();
    Json(json!({ "events": events, "next": next, "skipped": skipped, "latest": st.siem.latest() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    /// Accepts requests without "poison" in them (`all`: refuses everything).
    async fn receiver() -> (String, Arc<Mutex<Vec<u64>>>, Arc<std::sync::atomic::AtomicBool>) {
        let (got, all): (Arc<Mutex<Vec<u64>>>, Arc<std::sync::atomic::AtomicBool>) = Default::default();
        let (g, a) = (got.clone(), all.clone());
        let app = axum::Router::new().route(
            "/in",
            axum::routing::post(move |body: String| async move {
                if a.load(std::sync::atomic::Ordering::SeqCst) || body.contains("poison") {
                    return (StatusCode::BAD_REQUEST, "no");
                }
                g.lock().extend(body.lines().map(|l| serde_json::from_str::<Event>(l).unwrap().seq));
                (StatusCode::OK, "")
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/in", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, got, all)
    }

    fn siem(name: &str, url: &str) -> (Siem, Dest, PathBuf) {
        let data = std::env::temp_dir().join(format!("ch-siem-lib-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        let s = Siem::load(&data);
        let d = merge_dest(None, serde_json::from_value(json!({"name": "in", "type": "http", "url": url})).unwrap()).unwrap();
        *s.config.lock() = Config { enabled: true, destinations: vec![d.clone()] };
        (s, d, data)
    }

    fn emit(s: &Siem, message: &str) {
        s.emit(Event::new("audit", "x", Severity::Info, message.into(), Value::Null));
    }

    async fn rounds(s: &Siem, d: &Dest, n: usize) -> DestStatus {
        for _ in 0..n {
            s.retry_at.lock().clear();
            round(s).await;
        }
        s.status.lock()[&d.id].clone()
    }

    /// Events the receiver never takes are skipped and counted; the others
    /// arrive once each, in order.
    #[tokio::test]
    async fn refused_events_do_not_block_the_rest() {
        let (url, got, all) = receiver().await;
        let (s, d, data) = siem("refused", &url);
        rounds(&s, &d, 1).await;
        for i in 1..=60 {
            emit(&s, if [7, 8, 41].contains(&i) { "poison" } else { "ok" });
        }
        let st = rounds(&s, &d, 1).await;
        assert_eq!((st.cursor, st.failures, st.skipped), (0, 1, 0), "tried again first");
        let st = rounds(&s, &d, 6).await;
        assert_eq!((st.cursor, st.delivered, st.skipped, st.failures), (60, 57, 3, 0));
        assert!(st.last_error.unwrap().contains("skipped"));
        assert_eq!(*got.lock(), (1..=60).filter(|i| ![7, 8, 41].contains(i)).collect::<Vec<u64>>());

        // Everything refused may be a wrong setting: kept for long, then counted.
        all.store(true, std::sync::atomic::Ordering::SeqCst);
        emit(&s, "ok");
        let st = rounds(&s, &d, GIVE_UP_AFTER as usize - 1).await;
        assert_eq!((st.cursor, st.skipped), (60, 3));
        let st = rounds(&s, &d, 1).await;
        assert_eq!((st.cursor, st.skipped), (61, 4));
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Events removed by retention before delivery are counted, once, also
    /// when none are left; and the state is written only when it changes.
    #[tokio::test]
    async fn removed_events_are_counted() {
        let (url, got, _) = receiver().await;
        let (s, d, data) = siem("removed", &url);
        rounds(&s, &d, 1).await;
        (0..5).for_each(|_| emit(&s, "ok"));
        assert_eq!(s.prune(std::time::SystemTime::now() + Duration::from_secs(60), true).unwrap(), 5);
        let st = rounds(&s, &d, 3).await;
        assert_eq!((st.cursor, st.skipped, st.delivered), (5, 5, 0));
        std::fs::remove_file(s.state_path()).unwrap();
        rounds(&s, &d, 2).await;
        assert!(!s.state_path().exists(), "nothing changed");
        emit(&s, "ok");
        let st = rounds(&s, &d, 1).await;
        assert_eq!((st.cursor, st.skipped, got.lock().clone()), (6, 5, vec![6]));
        let _ = std::fs::remove_dir_all(&data);
    }
}
