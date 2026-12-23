//! `copperhound-agent` endpoints:
//!
//! * `GET /agent/targets[?stale_days=N]`: enabled computers to poll (SID,
//!   DNS name, domain), skipping ones whose last logon is older than
//!   `stale_days` (default: the `agent.stale_days` setting; 0 = keep all).
//! * `POST /agent/upload`: one agent result (`copperhound-agent` JSON). Stored
//!   as `uploads/agent-<account>-<UTC stamp>.json`; earlier days' results of
//!   the same account are compacted into one `agent-<account>-day-<date>.json`
//!   per day ([`ch_ingest::agent::compact`]), days older than
//!   `agent.retention_days` are deleted, and an ingest is queued (or, while
//!   one runs, queued again when it finishes).
//!
//! Collector (upload-only) accounts may call both.

use crate::api::{ApiError, St};
use crate::auth::Principal;
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use ch_ingest::agent::{compact, File, META_TYPE};
use ch_store::Graph;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentSettings {
    /// Days of agent results kept in the uploads (sessions older than this
    /// disappear with them). 1-3650.
    pub retention_days: u32,
    /// Default for `/agent/targets`: skip computers whose last logon is older
    /// than this many days (0 = all enabled computers).
    pub stale_days: u32,
}

impl Default for AgentSettings {
    fn default() -> Self {
        AgentSettings { retention_days: 30, stale_days: 90 }
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Enabled computers to poll, sorted by name.
pub fn targets_of(g: &Graph, stale_days: u32, now: i64) -> Vec<Value> {
    let cutoff = (stale_days > 0).then(|| now - stale_days as i64 * 86_400);
    let hosts_ca = g.edge_kind_id("HostsCAService");
    let mut out: Vec<(String, Value)> = Vec::new();
    for i in 0..g.node_count() as u32 {
        if g.kind(i) != ch_model::NodeKind::Computer || !g.has_flag(i, ch_model::flags::ENABLED) {
            continue;
        }
        let props: serde_json::Map<String, Value> = serde_json::from_str(g.props(i)).unwrap_or_default();
        let get_s = |k: &str| props.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let name = get_s("dnshostname").map(str::to_string).unwrap_or_else(|| g.name(i).to_string());
        if name.is_empty() {
            continue;
        }
        if let Some(cut) = cutoff {
            let seen = ["lastlogontimestamp", "lastlogon"].iter().filter_map(|k| props.get(*k).and_then(Value::as_i64)).max().unwrap_or(0);
            // Unknown (0 or -1) last logon: keep, the agent finds out.
            if seen > 0 && seen < cut {
                continue;
            }
        }
        let oid = g.oid(i);
        let sid = oid.to_ascii_uppercase().starts_with("S-1-5-21-").then(|| oid.to_ascii_uppercase());
        let mut t = json!({"sid": sid, "name": name.to_ascii_lowercase(), "domain": get_s("domain")});
        if hosts_ca.is_some_and(|k| g.out_edges(i).1.contains(&k)) {
            t["ca"] = json!(true);
        }
        out.push((name.to_ascii_uppercase(), t));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.into_iter().map(|(_, v)| v).collect()
}

#[derive(Deserialize)]
pub struct TargetsQ {
    stale_days: Option<u32>,
}

pub async fn targets(State(st): St, Query(q): Query<TargetsQ>) -> Json<Value> {
    let stale = q.stale_days.unwrap_or_else(|| st.settings.lock().agent.stale_days);
    let g = st.graph.read_recursive();
    let list = g.as_ref().map(|l| targets_of(&l.graph, stale, now_unix())).unwrap_or_default();
    Json(json!({"targets": list, "stale_days": stale}))
}

/// `agent-<slug>-` file name prefix of an account. A name that is not its own
/// slug (`a.b`, `a_b`) gets a hash behind a `_`, which no slug contains, so no
/// two accounts share files.
fn prefix(username: &str) -> String {
    let name = username.to_ascii_lowercase();
    let slug = slug_prefix(&name);
    if slug == format!("agent-{name}-") {
        return slug;
    }
    format!("{}_{}-", slug.trim_end_matches('-'), &crate::auth::sha256_hex(&name)[..12])
}

/// The prefix without the hash, as every account had it up to 1.0.2.
fn slug_prefix(username: &str) -> String {
    let s: String = username
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    format!("agent-{}-", if s.is_empty() { "user" } else { &s[..s.len().min(40)] })
}

/// `YYYYMMDDTHHMMSS` (UTC).
fn stamp(t: i64) -> String {
    let r = ch_ingest::merge::rfc3339(t);
    r[..19].replace(['-', ':'], "")
}

enum Kind {
    /// One result; its `YYYYMMDD` day.
    Single(String),
    /// A compacted day.
    Day(String),
}

fn classify(name: &str, pre: &str) -> Option<Kind> {
    let rest = name.strip_prefix(pre)?.strip_suffix(".json")?;
    if let Some(d) = rest.strip_prefix("day-") {
        return (d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit())).then(|| Kind::Day(d.into()));
    }
    // YYYYMMDDTHHMMSS, optionally -N for a same-second duplicate.
    let base = rest.split('-').next()?;
    (base.len() == 15 && base.as_bytes()[8] == b'T').then(|| Kind::Single(base[..8].into()))
}

fn read_file(p: &Path) -> anyhow::Result<File> {
    Ok(serde_json::from_slice(&std::fs::read(p)?)?)
}

fn write_atomic(p: &Path, file: &File) -> anyhow::Result<()> {
    use std::io::Write;
    let tmp = p.with_file_name(format!(".{}.part", p.file_name().unwrap_or_default().to_string_lossy()));
    let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
    serde_json::to_writer(&mut w, file)?;
    w.flush()?;
    drop(w);
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// What [`store`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub saved: String,
    /// Days compacted (`YYYYMMDD`).
    pub compacted: Vec<String>,
    /// Files deleted by retention.
    pub expired: Vec<String>,
}

/// Save `file` for `username`, compact earlier days, apply retention. One call
/// at a time ([`STORE`]).
pub fn store(uploads: &Path, username: &str, file: &File, now: i64, retention_days: u32) -> anyhow::Result<Stored> {
    std::fs::create_dir_all(uploads)?;
    let pre = prefix(username);
    // Files from before the prefix had a hash. They may be another account's,
    // so they only expire, by the same setting for all.
    let old_pre = Some(slug_prefix(&username.to_ascii_lowercase())).filter(|p| *p != pre);
    let today = stamp(now)[..8].to_string();
    let mut name = format!("{pre}{}.json", stamp(now));
    let mut n = 1;
    while uploads.join(&name).exists() {
        n += 1;
        name = format!("{pre}{}-{n}.json", stamp(now));
    }
    write_atomic(&uploads.join(&name), file)?;

    let oldest_kept = stamp(now - retention_days.max(1) as i64 * 86_400)[..8].to_string();
    let mut out = Stored { saved: name, ..Default::default() };
    // Group this account's earlier single results (and existing day files) by day.
    let mut days: std::collections::BTreeMap<String, (Option<PathBuf>, Vec<PathBuf>)> = Default::default();
    for e in std::fs::read_dir(uploads)?.flatten() {
        let f = e.file_name().to_string_lossy().into_owned();
        match classify(&f, &pre) {
            Some(Kind::Single(d)) if d < today => days.entry(d).or_default().1.push(e.path()),
            Some(Kind::Day(d)) => days.entry(d).or_default().0 = Some(e.path()),
            Some(_) => {}
            None => {
                if let Some(Kind::Single(d) | Kind::Day(d)) = old_pre.as_deref().and_then(|p| classify(&f, p)) {
                    // Gone or locked: left to the next upload.
                    if d < oldest_kept && std::fs::remove_file(e.path()).is_ok() {
                        out.expired.push(f);
                    }
                }
            }
        }
    }
    for (day, (dayfile, mut singles)) in days {
        if day < oldest_kept {
            for p in dayfile.iter().chain(&singles) {
                std::fs::remove_file(p)?;
                out.expired.push(p.file_name().unwrap_or_default().to_string_lossy().into_owned());
            }
            continue;
        }
        if singles.is_empty() {
            continue;
        }
        singles.sort();
        let mut files = Vec::new();
        if let Some(p) = &dayfile {
            files.push(read_file(p)?);
        }
        let mut used = Vec::new();
        for p in singles {
            match read_file(&p) {
                Ok(f) => {
                    files.push(f);
                    used.push(p);
                }
                // Left in place (and ingested as is) rather than lost.
                Err(e) => tracing::warn!("agent compaction: skipping {}: {e:#}", p.display()),
            }
        }
        let target = uploads.join(format!("{pre}day-{day}.json"));
        write_atomic(&target, &compact(&files))?;
        for p in used {
            std::fs::remove_file(p)?;
        }
        out.compacted.push(day);
    }
    Ok(out)
}

/// Largest result accepted.
const MAX_UPLOAD: u64 = 1 << 30;

/// Held while a result is parsed and stored: names are picked and days
/// compacted by one upload at a time, and only one is in memory.
static STORE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Write the request body to a new file at `path`; returns it, rewound.
async fn spool(req: Request, path: &Path) -> Result<std::fs::File, ApiError> {
    use futures_util::StreamExt;
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
    let io = |e: std::io::Error| ApiError::from(anyhow::anyhow!("storing the upload: {e}"));
    let mut f = tokio::fs::OpenOptions::new().read(true).write(true).create_new(true).open(path).await.map_err(io)?;
    let mut stream = req.into_body().into_data_stream();
    let mut size = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ApiError::bad(e.to_string()))?;
        size += chunk.len() as u64;
        if size > MAX_UPLOAD {
            return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, format!("agent results are limited to {} MiB", MAX_UPLOAD >> 20)));
        }
        f.write_all(&chunk).await.map_err(io)?;
    }
    f.flush().await.map_err(io)?;
    f.seek(std::io::SeekFrom::Start(0)).await.map_err(io)?;
    Ok(f.into_std().await)
}

fn parse(f: std::fs::File) -> Result<File, ApiError> {
    let file: File =
        serde_json::from_reader(std::io::BufReader::with_capacity(1 << 20, f)).map_err(|e| ApiError::bad(format!("not a copperhound-agent result: {e}")))?;
    if !file.meta.ty.eq_ignore_ascii_case(META_TYPE) {
        return Err(ApiError::bad(format!("meta.type must be '{META_TYPE}'")));
    }
    if file.meta.version != ch_ingest::agent::VERSION {
        return Err(ApiError::bad(format!("unsupported agent format version {} (this server reads {})", file.meta.version, ch_ingest::agent::VERSION)));
    }
    if ch_ingest::merge::parse_rfc3339(&file.meta.collected).is_none() {
        return Err(ApiError::bad("meta.collected must be an RFC 3339 time"));
    }
    Ok(file)
}

pub async fn upload(State(st): St, Extension(who): Extension<Principal>, req: Request) -> Result<Json<Value>, ApiError> {
    let tmp = crate::state::Part(st.data_dir.join(format!(".agent-{}.part", crate::auth::random_hex(8))));
    let body = spool(req, &tmp.0).await?;
    let retention = st.settings.lock().agent.retention_days;
    let uploads = st.uploads_dir();
    let user = who.username.clone();
    let one = STORE.lock().await;
    let (stored, stats) = tokio::task::spawn_blocking(move || {
        let _one = one;
        // Moved here to be deleted after the file is closed, even if the client is gone.
        let _tmp = tmp;
        let file = parse(body)?;
        Ok::<_, ApiError>((store(&uploads, &user, &file, now_unix(), retention)?, file.meta.stats))
    })
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    crate::collectors::record_upload(&st, &who.username, std::slice::from_ref(&stored.saved));
    if let Some(s) = stats {
        crate::collectors::record_agent_stats(&st, &who.username, s);
    }
    let ingest = crate::api::queue_ingest_or_later(&st, "agent");
    let note = ingest.is_none().then_some("an ingest is running; another starts when it finishes");
    Ok(Json(json!({
        "saved": stored.saved,
        "compacted": stored.compacted,
        "expired": stored.expired,
        "ingest": ingest,
        "note": note,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ch_ingest::agent::{Block, Meta, Record, SessionRow};

    fn f(t: &str, user: &str) -> File {
        File {
            meta: Meta { collected: t.into(), ..Meta::default() },
            data: vec![Record {
                computersid: Some("S-1-5-21-1-1-1-1000".into()),
                time: Some(t.into()),
                sessions: Some(Block { collected: true, results: vec![SessionRow { user: Some(user.into()), ..Default::default() }] }),
                ..Default::default()
            }],
        }
    }

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    fn t(s: &str) -> i64 {
        ch_ingest::merge::parse_rfc3339(s).unwrap()
    }

    #[test]
    fn stores_compacts_and_expires() {
        let d = std::env::temp_dir().join(format!("ch-agent-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("agent-collector-x-garbage.json"), "x").unwrap();
        std::fs::write(d.join("20261101_users.json"), "{}").unwrap();
        let u = "collector-ws";
        let s = store(&d, u, &f("2026-11-01T10:00:00Z", "S-1-5-21-1-1-1-1"), t("2026-11-01T10:00:05Z"), 30).unwrap();
        assert_eq!(s.saved, "agent-collector-ws-20261101T100005.json");
        // Same second: no overwrite.
        let s = store(&d, u, &f("2026-11-01T10:00:00Z", "S-1-5-21-1-1-1-2"), t("2026-11-01T10:00:05Z"), 30).unwrap();
        assert_eq!(s.saved, "agent-collector-ws-20261101T100005-2.json");
        store(&d, u, &f("2026-11-01T11:00:00Z", "S-1-5-21-1-1-1-3"), t("2026-11-01T11:00:00Z"), 30).unwrap();
        assert!(s.compacted.is_empty());
        // Next day: Nov 1 is compacted into one file.
        let s = store(&d, u, &f("2026-11-02T00:30:00Z", "S-1-5-21-1-1-1-4"), t("2026-11-02T00:30:00Z"), 30).unwrap();
        assert_eq!(s.compacted, ["20261101"]);
        assert_eq!(
            names(&d),
            ["20261101_users.json", "agent-collector-ws-20261102T003000.json", "agent-collector-ws-day-20261101.json", "agent-collector-x-garbage.json"]
        );
        let day = read_file(&d.join("agent-collector-ws-day-20261101.json")).unwrap();
        assert_eq!(day.data[0].sessions.as_ref().unwrap().results.len(), 3);
        assert_eq!(day.meta.collected, "2026-11-01T11:00:00Z");
        // A late Nov 1 result is merged into the existing day file.
        let late = store(&d, u, &f("2026-11-01T23:59:00Z", "S-1-5-21-1-1-1-5"), t("2026-11-01T23:59:59Z"), 30);
        assert!(late.is_ok());
        // ...on the next upload (its own stamp is from Nov 1, so "earlier than today").
        store(&d, u, &f("2026-11-03T00:00:00Z", "S-1-5-21-1-1-1-6"), t("2026-11-03T00:00:00Z"), 30).unwrap();
        let day = read_file(&d.join("agent-collector-ws-day-20261101.json")).unwrap();
        assert_eq!(day.data[0].sessions.as_ref().unwrap().results.len(), 4);
        assert_eq!(day.meta.collected, "2026-11-01T23:59:00Z");
        // Another account's files are never touched; retention drops old days.
        store(&d, "collector-other", &f("2026-11-01T00:00:00Z", "S-1-5-21-1-1-1-7"), t("2026-11-01T00:00:00Z"), 30).unwrap();
        let s = store(&d, u, &f("2026-12-15T00:00:00Z", "S-1-5-21-1-1-1-8"), t("2026-12-15T00:00:00Z"), 30).unwrap();
        // Cut-off Dec 15 - 30 days = Nov 15: Nov 1-3 go, the Nov 3 result uncompacted.
        assert_eq!(
            s.expired,
            ["agent-collector-ws-day-20261101.json", "agent-collector-ws-day-20261102.json", "agent-collector-ws-20261103T000000.json"]
        );
        assert!(d.join("agent-collector-other-20261101T000000.json").exists());
        assert_eq!(names(&d).iter().filter(|n| n.starts_with("agent-collector-ws-")).count(), 1);
        // The cut-off day itself is kept: Jan 14 - 30 days = Dec 15.
        let s = store(&d, u, &f("2027-01-14T00:00:00Z", "S-1-5-21-1-1-1-9"), t("2027-01-14T00:00:00Z"), 30).unwrap();
        assert_eq!(s.compacted, ["20261215"]);
        assert!(s.expired.is_empty(), "{:?}", s.expired);
        assert!(d.join("agent-collector-ws-day-20261215.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Results stored up to 1.0.2, when `a.b` and `a-b` shared a prefix, still expire.
    #[test]
    fn files_with_the_old_prefix_expire() {
        let d = std::env::temp_dir().join(format!("ch-agent-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in ["agent-a-b-20261001T000000.json", "agent-a-b-day-20261002.json", "agent-a-b-20261130T000000.json"] {
            std::fs::write(d.join(n), "{}").unwrap();
        }
        let s = store(&d, "a.b", &f("2026-12-01T00:00:00Z", "S-1-5-21-1-1-1-1"), t("2026-12-01T00:00:00Z"), 30).unwrap();
        assert_eq!(s.expired.len(), 2);
        assert!(s.compacted.is_empty() && d.join("agent-a-b-20261130T000000.json").exists() && d.join(&s.saved).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prefixes() {
        assert_eq!(prefix("collector-ws"), "agent-collector-ws-");
        assert!(prefix("CORP\\Some User").starts_with("agent-corp-some-user_"));
        assert!(prefix("...").starts_with("agent-user_"));
        // Every account has its own, also when only punctuation or the end of a long name differs.
        let long = "x".repeat(45);
        let names = ["a-b", "a.b", "a_b", "a--b", "a-b-", "user", "...", "a@b", &format!("{long}1"), &format!("{long}2")];
        let all: std::collections::BTreeSet<String> = names.iter().map(|n| prefix(n)).collect();
        assert_eq!(all.len(), names.len(), "{all:?}");
        assert_eq!(prefix("A.B"), prefix("a.b"), "user names ignore case");
        for n in names {
            let f = format!("{}20261101T000000.json", prefix(n));
            assert_eq!(crate::api::sanitize_upload_name(&f).as_deref(), Some(f.as_str()));
            assert_eq!(all.iter().filter(|p| classify(&f, p).is_some()).count(), 1, "{f}");
        }
        assert!(classify("agent-a-day-20261101.json", "agent-a-").is_some());
        assert!(classify("agent-a-b-20261101T000000.json", "agent-a-").is_none(), "another account's prefix");
        assert!(classify("agent-a-20261101T000000-3.json", "agent-a-").is_some());
    }
}
