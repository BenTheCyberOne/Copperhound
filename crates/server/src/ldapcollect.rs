//! Built-in LDAP collector: the server reads a domain controller directly
//! (no agent or SharpHound run needed) and ingests the result as LDIF.
//!
//! Per target: connect over LDAPS (or StartTLS; plain LDAP only when
//! explicitly allowed), simple-bind with a read-only account, read the
//! RootDSE, then page through the domain naming context and (optionally) the
//! configuration context with the security-descriptor flags control (owner,
//! group and DACL, readable by non-admins), fetch `member` beyond 1,500 values
//! through range retrieval, and read the LAPS schema GUIDs. The entries are
//! written as `uploads/ldap-<target>.ldif.gz` (one file per target, replaced on
//! each run) and an ingest is queued; the LDIF reader does the rest.
//!
//! Data that LDAP does not hold (sessions, local groups, user rights) is not
//! collected; see the data-quality page. With `probe` on, computers are also
//! probed over the network for NTLM relay facts ([`crate::probe`]). Configuration: `<data>/ldap_collect.json`
//! (the bind password is stored there and never returned by the API).

use crate::api::{ApiError, St};
use crate::auth::Principal;
use crate::state::{now_rfc3339, AppState};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::controls::RawControl;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

const SD_FLAGS_OID: &str = "1.2.840.113556.1.4.801";
/// BER `SEQUENCE { INTEGER 7 }`: owner, group and DACL (no SACL).
const SD_FLAGS_VALUE: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x07];
const ATTRS: &[&str] = &["*", "nTSecurityDescriptor", "msDS-GroupMSAMembership", "msDS-AllowedToActOnBehalfOfOtherIdentity"];
const PAGE: i32 = 1000;
/// Longest wait for the directory server's next answer.
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 120 });

/// `f`, unless the server goes quiet.
async fn answered<T, E: Into<anyhow::Error>>(f: impl std::future::Future<Output = Result<T, E>>) -> anyhow::Result<T> {
    match tokio::time::timeout(ANSWER, f).await {
        Ok(r) => r.map_err(Into::into),
        Err(_) => anyhow::bail!("the directory server did not answer for {} s", ANSWER.as_secs()),
    }
}

/// Takes a target off the list of running ones when dropped, however its run ends.
pub(crate) struct RunGuard(pub &'static Mutex<Vec<String>>, pub String);

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.0.lock().retain(|x| x != &self.1);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Target {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// `ldaps://dc01.corp.local` (or `ldap://…` with StartTLS / plain).
    pub url: String,
    pub starttls: bool,
    /// Accept plain `ldap://` without TLS (lab use only).
    pub allow_plain: bool,
    /// Skip certificate verification (self-signed DC certificates in labs).
    pub insecure_skip_verify: bool,
    /// `user@corp.local` or a DN.
    pub bind_dn: String,
    /// Write-only; never returned.
    pub password: String,
    /// Empty: the RootDSE `defaultNamingContext`.
    pub base_dn: String,
    pub include_configuration: bool,
    pub interval_hours: u32,
    /// Probe computers over the network for NTLM relay facts (SMB signing,
    /// DC LDAP signing, AD CS web enrollment over HTTP). Opt-in: active traffic.
    pub probe: bool,
    /// With `probe`: record outgoing NTLM as allowed (the Windows default) on
    /// probed computers, so relay edges can be derived without SharpHound's
    /// registry data. Marked `restrictoutboundntlmassumed` on each computer.
    pub assume_ntlm_allowed: bool,
    // ---- status (written by the collector)
    pub last_run: Option<String>,
    pub last_ok: Option<String>,
    pub last_error: Option<String>,
    pub last_objects: u64,
    pub last_seconds: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Store {
    targets: Vec<Target>,
}

static LOCK: Mutex<()> = Mutex::new(());
static RUNNING: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("ldap_collect.json")
}

fn load(st: &AppState) -> Store {
    crate::state::load_json(&path(st))
}

fn save(st: &AppState, s: &Store) -> anyhow::Result<()> {
    crate::state::store_json(&path(st), s)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path(st), std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn public(t: &Target) -> Value {
    let mut v = serde_json::to_value(t).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("password");
        o.insert("password_set".into(), json!(!t.password.is_empty()));
        o.insert("running".into(), json!(RUNNING.lock().contains(&t.id)));
    }
    v
}

fn update_status(st: &AppState, id: &str, f: impl FnOnce(&mut Target)) {
    let _g = LOCK.lock();
    let mut s = load(st);
    if let Some(t) = s.targets.iter_mut().find(|t| t.id == id) {
        f(t);
        let _ = save(st, &s);
    }
}

fn slug(s: &str) -> String {
    let s: String = s.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-").chars().take(40).collect()
}

// ------------------------------------------------------------------ LDIF

fn safe_string(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with([' ', ':', '<'])
        && !s.ends_with(' ')
        && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// One `attr: value` / `attr:: base64` line (RFC 2849, unwrapped).
pub fn ldif_line(out: &mut Vec<u8>, attr: &str, value: &[u8]) {
    match std::str::from_utf8(value) {
        Ok(s) if safe_string(s) => {
            let _ = writeln!(out, "{attr}: {s}");
        }
        _ => {
            let _ = writeln!(out, "{attr}:: {}", STANDARD.encode(value));
        }
    }
}

/// Write an entry; `ranged` holds the complete values of range-retrieved attributes.
pub fn ldif_entry(out: &mut Vec<u8>, e: &SearchEntry, ranged: &[(String, Vec<Vec<u8>>)]) {
    ldif_line(out, "dn", e.dn.as_bytes());
    let mut keys: Vec<&String> = e.attrs.keys().chain(e.bin_attrs.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        if k.contains(";range=") {
            continue;
        }
        for v in e.attrs.get(k).into_iter().flatten() {
            ldif_line(out, k, v.as_bytes());
        }
        for v in e.bin_attrs.get(k).into_iter().flatten() {
            ldif_line(out, k, v);
        }
    }
    for (k, vals) in ranged {
        for v in vals {
            ldif_line(out, k, v);
        }
    }
    out.push(b'\n');
}

/// `member;range=0-1499` → (`member`, next start) when more values remain.
pub fn range_next(key: &str) -> Option<(String, Option<u64>)> {
    let (attr, r) = key.split_once(";range=")?;
    let (_, end) = r.split_once('-')?;
    Some((attr.to_string(), if end == "*" { None } else { end.parse::<u64>().ok().map(|e| e + 1) }))
}

// ------------------------------------------------------------ collection

async fn connect(t: &Target) -> anyhow::Result<ldap3::Ldap> {
    let url = t.url.trim();
    let tls = url.starts_with("ldaps://") || t.starttls;
    if !tls && !t.allow_plain {
        anyhow::bail!("refusing plain LDAP: use ldaps:// or StartTLS (or allow plain LDAP for a lab)");
    }
    let mut settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(15)).set_starttls(t.starttls && !url.starts_with("ldaps://"));
    if t.insecure_skip_verify {
        settings = settings.set_no_tls_verify(true);
    }
    crate::tls::install_provider();
    let (conn, mut ldap) = answered(LdapConnAsync::with_settings(settings, url)).await?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(60)).simple_bind(t.bind_dn.trim(), &t.password).await?.success().map_err(|e| anyhow::anyhow!("bind failed: {e}"))?;
    Ok(ldap)
}

struct RootDse {
    default_nc: String,
    config_nc: String,
    schema_nc: String,
    dns_host: String,
}

async fn root_dse(ldap: &mut ldap3::Ldap) -> anyhow::Result<RootDse> {
    let (rs, _) = answered(ldap.search("", Scope::Base, "(objectClass=*)", vec!["defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName"]))
        .await?
        .success()?;
    let e = SearchEntry::construct(rs.into_iter().next().ok_or_else(|| anyhow::anyhow!("empty RootDSE"))?);
    let get = |k: &str| e.attrs.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
    Ok(RootDse { default_nc: get("defaultNamingContext"), config_nc: get("configurationNamingContext"), schema_nc: get("schemaNamingContext"), dns_host: get("dnsHostName") })
}

/// All values of a range-retrieved attribute of `dn`, starting at `from`.
async fn rest_of_range(ldap: &mut ldap3::Ldap, dn: &str, attr: &str, mut from: u64) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let want = format!("{attr};range={from}-*");
        let (rs, _) = answered(ldap.search(dn, Scope::Base, "(objectClass=*)", vec![want.as_str()])).await?.success()?;
        let Some(re) = rs.into_iter().next() else { break };
        let e = SearchEntry::construct(re);
        let mut next = None;
        for (k, vals) in e.attrs.iter() {
            if let Some((a, n)) = range_next(k) {
                if a.eq_ignore_ascii_case(attr) {
                    out.extend(vals.iter().map(|v| v.as_bytes().to_vec()));
                    next = n;
                }
            }
        }
        match next {
            Some(n) if n > from => from = n,
            _ => break,
        }
    }
    Ok(out)
}

/// Extra attributes per entry (lowercase DN), appended to the LDIF record.
type Extras = std::collections::HashMap<String, Vec<(String, Vec<Vec<u8>>)>>;

/// Page through `base` (subtree) into `out`, entry by entry; returns the entry
/// count.
async fn dump_nc(ldap: &mut ldap3::Ldap, base: &str, filter: &str, attrs: &[&str], out: &mut (impl Write + Send), extras: &Extras) -> anyhow::Result<u64> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(PAGE))];
    // Not critical: servers without the control (non-AD) just ignore it.
    let sd = RawControl { ctype: SD_FLAGS_OID.to_string(), crit: false, val: Some(SD_FLAGS_VALUE.to_vec()) };
    let mut search = answered(ldap.with_controls(vec![sd]).streaming_search_with(adapters, base, Scope::Subtree, filter, attrs.to_vec())).await?;
    let mut n = 0;
    let mut text = Vec::new();
    while let Some(re) = answered(search.next()).await? {
        let e = &SearchEntry::construct(re);
        let mut ranged = Vec::new();
        for k in e.attrs.keys() {
            if let Some((attr, next)) = range_next(k) {
                let mut vals: Vec<Vec<u8>> = e.attrs[k].iter().map(|v| v.as_bytes().to_vec()).collect();
                if let Some(from) = next {
                    vals.extend(rest_of_range(ldap, &e.dn, &attr, from).await?);
                }
                ranged.push((attr, vals));
            }
        }
        if let Some(x) = extras.get(&e.dn.to_ascii_lowercase()) {
            ranged.extend(x.iter().cloned());
        }
        text.clear();
        ldif_entry(&mut text, e, &ranged);
        out.write_all(&text)?;
        n += 1;
    }
    search.finish().await.success().map_err(|e| anyhow::anyhow!("search {base}: {e}"))?;
    Ok(n)
}

/// Concurrent host probes.
const PROBE_CONCURRENCY: usize = 32;

/// Plain search of `base` returning `(dn, attrs)`.
async fn find(ldap: &mut ldap3::Ldap, base: &str, filter: &str, attrs: &[&str]) -> anyhow::Result<Vec<SearchEntry>> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(PAGE))];
    let mut search = answered(ldap.streaming_search_with(adapters, base, Scope::Subtree, filter, attrs.to_vec())).await?;
    let mut out = Vec::new();
    while let Some(re) = answered(search.next()).await? {
        out.push(SearchEntry::construct(re));
    }
    search.finish().await.success().map_err(|e| anyhow::anyhow!("search {base}: {e}"))?;
    Ok(out)
}

/// Probe enabled computers and enterprise CA hosts (see [`crate::probe`]) and
/// return the facts as `copperhound-*` attributes for their LDIF entries.
async fn probe_extras(ldap: &mut ldap3::Ldap, base: &str, config_nc: &str, assume_ntlm: bool) -> anyhow::Result<Extras> {
    let first = |e: &SearchEntry, k: &str| e.attrs.get(k).and_then(|v| v.first()).cloned();
    let comps = find(ldap, base, "(&(objectCategory=computer)(dNSHostName=*))", &["dNSHostName", "userAccountControl"]).await?;
    let cas = if config_nc.is_empty() {
        Vec::new()
    } else {
        find(ldap, config_nc, "(objectClass=pKIEnrollmentService)", &["dNSHostName"]).await.unwrap_or_default()
    };
    // host → (computer DN, is DC); host → CA DNs
    let mut hosts: std::collections::BTreeMap<String, (Option<String>, bool, Vec<String>)> = Default::default();
    for c in &comps {
        let uac: u32 = first(c, "userAccountControl").and_then(|v| v.parse().ok()).unwrap_or(0);
        let Some(h) = first(c, "dNSHostName") else { continue };
        if uac & 0x2 != 0 {
            continue; // disabled
        }
        let e = hosts.entry(h.to_ascii_lowercase()).or_default();
        e.0 = Some(c.dn.to_ascii_lowercase());
        e.1 = uac & 0x2000 != 0;
    }
    for ca in &cas {
        if let Some(h) = first(ca, "dNSHostName") {
            hosts.entry(h.to_ascii_lowercase()).or_default().2.push(ca.dn.to_ascii_lowercase());
        }
    }
    let jobs: Vec<(String, bool, bool)> = hosts.iter().map(|(h, (_, dc, cas))| (h.clone(), *dc, !cas.is_empty())).collect();
    tracing::info!("LDAP collector: probing {} hosts", jobs.len());
    let facts = crate::probe::probe_all(jobs, PROBE_CONCURRENCY).await;
    let flag = |b: bool| vec![if b { b"TRUE".to_vec() } else { b"FALSE".to_vec() }];
    let mut extras = Extras::new();
    for (h, f) in facts {
        let Some((dn, _, ca_dns)) = hosts.get(&h) else { continue };
        if let Some(dn) = dn {
            let x = extras.entry(dn.clone()).or_default();
            for (attr, v) in [
                ("copperhound-smbSigning", f.smb_signing_required),
                ("copperhound-ldapSigning", f.ldap_signing_required),
                ("copperhound-ldapAvailable", f.ldap_available),
                ("copperhound-ldapsAvailable", f.ldaps_available),
            ] {
                if let Some(v) = v {
                    x.push((attr.to_string(), flag(v)));
                }
            }
            if assume_ntlm {
                x.push(("copperhound-ntlmAssumedAllowed".to_string(), flag(true)));
            }
        }
        if let Some(urls) = &f.http_enrollment {
            for ca in ca_dns {
                let x = extras.entry(ca.clone()).or_default();
                x.push(("copperhound-webEnrollmentProbed".to_string(), flag(true)));
                if !urls.is_empty() {
                    x.push(("copperhound-httpEnrollment".to_string(), urls.iter().map(|u| u.as_bytes().to_vec()).collect()));
                }
            }
        }
    }
    Ok(extras)
}

/// Run one target: returns `(objects, file name)`.
pub async fn collect(st: &AppState, t: &Target) -> anyhow::Result<(u64, String)> {
    let mut ldap = connect(t).await?;
    let dse = root_dse(&mut ldap).await?;
    let base = if t.base_dn.trim().is_empty() { dse.default_nc.clone() } else { t.base_dn.trim().to_string() };
    if base.is_empty() {
        anyhow::bail!("no base DN (RootDSE has no defaultNamingContext)");
    }
    let dir = st.uploads_dir();
    std::fs::create_dir_all(&dir)?;
    let part = crate::state::Part::new(&dir);
    let mut out = flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(&part.0)?), flate2::Compression::default());
    writeln!(out, "# CopperHound LDAP collector · {} · {} · {}", t.name, dse.dns_host, now_rfc3339())?;
    out.write_all(b"\n")?;
    let extras = if t.probe { probe_extras(&mut ldap, &base, &dse.config_nc, t.assume_ntlm_allowed).await? } else { Extras::new() };
    let mut n = dump_nc(&mut ldap, &base, "(objectClass=*)", ATTRS, &mut out, &extras).await?;
    if t.include_configuration && !dse.config_nc.is_empty() {
        n += dump_nc(&mut ldap, &dse.config_nc, "(objectClass=*)", ATTRS, &mut out, &extras).await?;
    }
    if !dse.schema_nc.is_empty() {
        let f = "(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword))";
        n += dump_nc(&mut ldap, &dse.schema_nc, f, &["lDAPDisplayName", "schemaIDGUID", "objectClass"], &mut out, &Extras::new()).await.unwrap_or(0);
    }
    let _ = answered(ldap.unbind()).await;
    let name = file_name(t);
    // Closed before the rename.
    out.finish()?.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    // Under the name the target has now: it may have been renamed meanwhile.
    let name = {
        let _g = LOCK.lock();
        let name = load(st).targets.iter().find(|x| x.id == t.id).map_or(name, file_name);
        std::fs::rename(&part.0, dir.join(&name))?;
        name
    };
    Ok((n, name))
}

/// Run a target now (in the background); `Err` if it is already running.
pub fn start_run(st: &Arc<AppState>, id: &str) -> Result<(), ApiError> {
    let t = load(st).targets.into_iter().find(|t| t.id == id).ok_or_else(|| ApiError::not_found("no such LDAP target"))?;
    {
        let mut r = RUNNING.lock();
        if r.contains(&t.id) {
            return Err(ApiError::new(axum::http::StatusCode::CONFLICT, "this target is already being collected"));
        }
        r.push(t.id.clone());
    }
    let st = st.clone();
    tokio::spawn(async move {
        let _running = RunGuard(&RUNNING, t.id.clone());
        let started = std::time::Instant::now();
        update_status(&st, &t.id, |x| x.last_run = Some(now_rfc3339()));
        let res = collect(&st, &t).await;
        let secs = started.elapsed().as_secs_f64();
        match res {
            Ok((n, file)) => {
                tracing::info!("LDAP collection {}: {n} objects in {secs:.1}s → {file}", t.name);
                update_status(&st, &t.id, |x| {
                    x.last_ok = Some(now_rfc3339());
                    x.last_error = None;
                    x.last_objects = n;
                    x.last_seconds = (secs * 10.0).round() / 10.0;
                });
                crate::collectors::record_upload(&st, &format!("ldap:{}", t.id), std::slice::from_ref(&file));
                crate::api::queue_ingest_or_later(&st, "ldap-collector");
            }
            Err(e) => {
                tracing::warn!("LDAP collection {} failed: {e:#}", t.name);
                update_status(&st, &t.id, |x| x.last_error = Some(format!("{e:#}")));
            }
        }
    });
    Ok(())
}

/// Scheduler: run enabled targets whose interval has elapsed.
pub fn spawn(st: &Arc<AppState>) {
    let st = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let now = std::time::SystemTime::now();
            for t in load(&st).targets.into_iter().filter(|t| t.enabled && t.interval_hours > 0) {
                let due = t
                    .last_run
                    .as_deref()
                    .and_then(|r| crate::rfc3339::parse_rfc3339_weak(r).ok())
                    .is_none_or(|r| now.duration_since(r).unwrap_or_default() >= Duration::from_secs(t.interval_hours as u64 * 3600));
                if due {
                    let _ = start_run(&st, &t.id);
                }
            }
        }
    });
}

// ------------------------------------------------------------------ API

pub async fn list(State(st): St) -> Json<Value> {
    Json(json!(load(&st).targets.iter().map(public).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
pub struct TargetIn {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    enabled: bool,
    url: String,
    #[serde(default)]
    starttls: bool,
    #[serde(default)]
    allow_plain: bool,
    #[serde(default)]
    insecure_skip_verify: bool,
    bind_dn: String,
    /// `null` / absent keeps the stored password.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    base_dn: String,
    #[serde(default = "yes")]
    include_configuration: bool,
    #[serde(default = "day")]
    interval_hours: u32,
    #[serde(default)]
    probe: bool,
    #[serde(default)]
    assume_ntlm_allowed: bool,
}

fn yes() -> bool {
    true
}
fn day() -> u32 {
    24
}

/// The upload this target writes, replaced on each run.
fn file_name(t: &Target) -> String {
    let s = slug(&t.name);
    format!("ldap-{}.ldif.gz", if s.is_empty() { &t.id } else { &s })
}

fn validate(t: &Target) -> Result<(), ApiError> {
    if t.name.trim().is_empty() || t.name.len() > 64 {
        return Err(ApiError::bad("name must be 1-64 characters"));
    }
    let u = t.url.trim();
    if !(u.starts_with("ldaps://") || u.starts_with("ldap://")) || url::Url::parse(u).is_err() {
        return Err(ApiError::bad("url must be ldaps://host[:port] or ldap://host[:port]"));
    }
    if u.starts_with("ldap://") && !t.starttls && !t.allow_plain {
        return Err(ApiError::bad("ldap:// needs StartTLS (or explicitly allow plain LDAP)"));
    }
    if t.bind_dn.trim().is_empty() || t.password.is_empty() {
        return Err(ApiError::bad("bind_dn and password are required"));
    }
    if t.interval_hours > 24 * 31 {
        return Err(ApiError::bad("interval_hours must be 0-744 (0 = manual only)"));
    }
    Ok(())
}

pub async fn upsert(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<TargetIn>) -> Result<Json<Value>, ApiError> {
    let t = {
        let _g = LOCK.lock();
        let mut s = load(&st);
        let existing = r.id.as_ref().and_then(|id| s.targets.iter().position(|t| &t.id == id));
        let base = existing.map(|i| s.targets[i].clone()).unwrap_or_default();
        let t = Target {
            id: if base.id.is_empty() { crate::auth::random_hex(6) } else { base.id.clone() },
            name: r.name.trim().to_string(),
            enabled: r.enabled,
            url: r.url.trim().to_string(),
            starttls: r.starttls,
            allow_plain: r.allow_plain,
            insecure_skip_verify: r.insecure_skip_verify,
            bind_dn: r.bind_dn.trim().to_string(),
            // The stored password is reused only for the same server, and
            // not once TLS protection is weakened (StartTLS off, plain LDAP
            // or certificate checks turned off).
            password: r.password.filter(|p| !p.is_empty()).unwrap_or_else(|| {
                let same_server = crate::notify::same_origin(&base.url, r.url.trim());
                let weakened = (base.starttls && !r.starttls) || (!base.allow_plain && r.allow_plain) || (!base.insecure_skip_verify && r.insecure_skip_verify);
                if same_server && !weakened { base.password.clone() } else { String::new() }
            }),
            base_dn: r.base_dn.trim().to_string(),
            include_configuration: r.include_configuration,
            interval_hours: r.interval_hours,
            probe: r.probe,
            assume_ntlm_allowed: r.probe && r.assume_ntlm_allowed,
            ..base.clone()
        };
        validate(&t)?;
        let others: Vec<String> = s.targets.iter().filter(|o| o.id != t.id).map(file_name).collect();
        crate::collectors::claim_file(&st, existing.map(|_| file_name(&base)), &file_name(&t), &others)?;
        match existing {
            Some(i) => s.targets[i] = t.clone(),
            None => s.targets.push(t.clone()),
        }
        save(&st, &s)?;
        t
    };
    st.audit.record(crate::audit::AuditEntry {
        ts: now_rfc3339(),
        user: who.username,
        role: who.role.as_str().into(),
        action: "ldap-target-saved".into(),
        method: "PUT".into(),
        path: "/api/v1/collect/ldap".into(),
        status: 200,
        ip: None,
        detail: Some(format!("{} ({})", t.name, t.url)),
    });
    Ok(Json(public(&t)))
}

pub async fn remove(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let _g = LOCK.lock();
    let mut s = load(&st);
    let before = s.targets.len();
    s.targets.retain(|t| t.id != id);
    if s.targets.len() == before {
        return Err(ApiError::not_found("no such LDAP target"));
    }
    save(&st, &s)?;
    Ok(Json(json!({"deleted": id})))
}

pub async fn run_now(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    start_run(&st, &id)?;
    Ok(Json(json!({"started": id})))
}

/// Connect, bind and read the RootDSE without collecting.
pub async fn test(State(st): St, Path(id): Path<String>) -> Json<Value> {
    let Some(t) = load(&st).targets.into_iter().find(|t| t.id == id) else {
        return Json(json!({"ok": false, "error": "no such LDAP target"}));
    };
    let res = async {
        let mut l = connect(&t).await?;
        let d = root_dse(&mut l).await?;
        let _ = l.unbind().await;
        anyhow::Ok(d)
    };
    match tokio::time::timeout(Duration::from_secs(30), res).await {
        Ok(Ok(d)) => Json(json!({"ok": true, "default_naming_context": d.default_nc, "configuration_naming_context": d.config_nc, "dns_host_name": d.dns_host})),
        Ok(Err(e)) => Json(json!({"ok": false, "error": format!("{e:#}")})),
        Err(_) => Json(json!({"ok": false, "error": "timed out"})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn ldif_encoding_and_ranges() {
        let mut out = Vec::new();
        ldif_line(&mut out, "cn", b"alice");
        ldif_line(&mut out, "description", b" leading space");
        ldif_line(&mut out, "objectSid", &[1, 5, 0, 0]);
        ldif_line(&mut out, "name", "Jürgen".as_bytes());
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "cn: alice\ndescription:: IGxlYWRpbmcgc3BhY2U=\nobjectSid:: AQUAAA==\nname:: SsO8cmdlbg==\n");
        assert_eq!(range_next("member;range=0-1499"), Some(("member".into(), Some(1500))));
        assert_eq!(range_next("member;range=1500-*"), Some(("member".into(), None)));
        assert_eq!(range_next("member"), None);

        let e = SearchEntry {
            dn: "CN=G,DC=corp,DC=local".into(),
            attrs: HashMap::from([("cn".into(), vec!["G".into()]), ("member;range=0-1".into(), vec!["CN=a".into(), "CN=b".into()])]),
            bin_attrs: HashMap::from([("objectSid".into(), vec![vec![1, 2]])]),
        };
        let mut out = Vec::new();
        ldif_entry(&mut out, &e, &[("member".into(), vec![b"CN=a".to_vec(), b"CN=b".to_vec(), b"CN=c".to_vec()])]);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "dn: CN=G,DC=corp,DC=local\ncn: G\nobjectSid:: AQI=\nmember: CN=a\nmember: CN=b\nmember: CN=c\n\n");
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// `cargo test -p ch-server --lib ldapcollect::live -- --ignored --nocapture`
    /// (needs internet: the public forumsys OpenLDAP test server).
    #[tokio::test]
    #[ignore]
    async fn public_test_server() {
        let t = Target {
            name: "forumsys".into(),
            url: "ldap://ldap.forumsys.com:389".into(),
            allow_plain: true,
            bind_dn: "cn=read-only-admin,dc=example,dc=com".into(),
            password: "password".into(),
            base_dn: "dc=example,dc=com".into(),
            ..Default::default()
        };
        let mut l = connect(&t).await.expect("bind");
        let dse = root_dse(&mut l).await.expect("rootdse");
        eprintln!("rootdse default nc: {:?}", dse.default_nc);
        let mut out = Vec::new();
        let n = dump_nc(&mut l, "dc=example,dc=com", "(objectClass=*)", ATTRS, &mut out, &Extras::new()).await.expect("search");
        eprintln!("{n} entries, {} bytes LDIF\n{}", out.len(), String::from_utf8_lossy(&out[..out.len().min(400)]));
        assert!(n > 5);
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    fn answer(id: u8, op: Vec<u8>) -> Vec<u8> {
        ber(0x30, &[vec![2, 1, id], op].concat())
    }

    fn entry(id: u8, dn: &str, attrs: &[(&str, &str)]) -> Vec<u8> {
        let list: Vec<u8> = attrs.iter().flat_map(|(k, v)| ber(0x30, &[ber(4, k.as_bytes()), ber(0x31, &ber(4, v.as_bytes()))].concat())).collect();
        answer(id, ber(0x64, &[ber(4, dn.as_bytes()), ber(0x30, &list)].concat()))
    }

    /// A directory with two objects; `stall`: it goes quiet after the first.
    async fn directory(stall: bool) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ldap://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let done = [10, 1, 0, 4, 0, 4, 0];
            let mut buf = vec![0u8; 65536];
            let mut searches = 0;
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    return;
                }
                // SEQUENCE (length in 1 to 5 bytes), INTEGER id, operation.
                let at = 2 + if buf[1] & 0x80 != 0 { (buf[1] & 0x7f) as usize } else { 0 };
                let (id, op) = (buf[at + 2], buf[at + 3]);
                let out = match op {
                    0x60 => answer(id, ber(0x61, &done)),
                    0x63 if searches == 0 => [entry(id, "", &[("defaultNamingContext", "DC=t")]), answer(id, ber(0x65, &done))].concat(),
                    0x63 if stall => entry(id, "CN=a,DC=t", &[("cn", "a")]),
                    0x63 => [entry(id, "CN=a,DC=t", &[("cn", "a")]), entry(id, "CN=b,DC=t", &[("cn", "b")]), answer(id, ber(0x65, &done))].concat(),
                    _ => return,
                };
                searches += usize::from(op == 0x63);
                s.write_all(&out).await.unwrap();
            }
        });
        url
    }

    async fn run(name: &str, stall: bool) -> (Arc<AppState>, std::path::PathBuf, Target) {
        let data = std::env::temp_dir().join(format!("ch-ldap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        let t = Target { id: format!("t-{name}"), name: name.into(), url: directory(stall).await, allow_plain: true, bind_dn: "CN=r".into(), password: "p".into(), ..Default::default() };
        save(&st, &Store { targets: vec![t.clone()] }).unwrap();
        start_run(&st, &t.id).map_err(|_| "start").unwrap();
        assert!(start_run(&st, &t.id).is_err(), "already running");
        let started = std::time::Instant::now();
        while RUNNING.lock().contains(&t.id) {
            assert!(started.elapsed().as_secs() < 20, "still running");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let t = load(&st).targets.remove(0);
        (st, data, t)
    }

    #[tokio::test]
    async fn entries_are_written_as_they_arrive() {
        let (st, data, t) = run("ok", false).await;
        assert_eq!((t.last_error.as_deref(), t.last_objects), (None, 2));
        let mut text = String::new();
        let f = std::fs::File::open(st.uploads_dir().join(file_name(&t))).unwrap();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(f), &mut text).unwrap();
        assert!(text.contains("dn: CN=a,DC=t\ncn: a\n\ndn: CN=b,DC=t\ncn: b\n\n"), "{text}");
        let _ = std::fs::remove_dir_all(&data);
    }

    /// A server that stops answering fails the run; the target can be
    /// collected again and nothing half-written is left.
    #[tokio::test]
    async fn a_silent_server_does_not_hold_the_target() {
        let (st, data, t) = run("silent", true).await;
        assert!(t.last_error.as_deref().is_some_and(|e| e.contains("did not answer")), "{:?}", t.last_error);
        assert_eq!(std::fs::read_dir(st.uploads_dir()).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&data);
    }
}
