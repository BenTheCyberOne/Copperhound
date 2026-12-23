//! Backup and restore of the server's state (admin).
//!
//! `GET /backup[?uploads=1&tls=1]` streams a zip with a `manifest.json` and
//! the configuration and history files: accounts, SSO / SAML, settings,
//! notifications and schedules, zones, saved queries, marks, accepted risks,
//! collectors, posture history and its snapshots, alert state and the audit
//! log; optionally the uploaded collector files and the TLS certificate and
//! key. Graphs are not included: they are rebuilt from the uploads.
//!
//! `POST /restore` (multipart field `backup`) checks the archive (manifest,
//! allow-listed names only, bounded sizes) and stages it in
//! `<data>/restore-pending/`. It is applied at the next start, before any
//! state is loaded; uploads in the backup replace the current uploads and a
//! rebuild is queued. The running server is not changed until then.
//!
//! A restore replaces: of the files a backup covers, those it does not have are
//! removed (uploads and TLS files only when the backup has any). See
//! [`apply_pending`] for how an interrupted or failing restore ends.

use crate::api::{sanitize_upload_name, ApiError, St};
use crate::auth::Principal;
use crate::state::now_rfc3339;
use axum::body::Body;
use axum::extract::{Multipart, Query, State};
use axum::http::header;
use axum::response::Response;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const FORMAT: &str = "copperhound-backup";
const PENDING: &str = "restore-pending";
const INGEST_MARKER: &str = "restore-ingest";
/// Files restored to the data directory root.
const ROOT_FILES: &[&str] = &[
    "users.json",
    "sso.json",
    "saml.json",
    "settings.json",
    "path_costs.json",
    "notify.json",
    "alert_rules.json",
    "schedules.json",
    "zones.json",
    "zone_weights.json",
    "saved_queries.json",
    "marks.json",
    "accepted_risks.json",
    "accepted_items.json",
    "detections.json",
    "collectors.json",
    "posture.json",
    "alert_state.json",
    "kind_styles.json",
    "extensions.json",
    "siem.json",
    "ldap_collect.json",
    "entra_collect.json",
    "scim.json",
    "zone_reviews.json",
    "ticket_targets.json",
    "tickets.json",
    "conduits.json",
    "audit.jsonl",
    "alerts.jsonl",
];
const TLS_FILES: &[&str] = &["tls/cert.pem", "tls/key.pem"];
/// Largest single non-upload file accepted in a backup.
const MAX_FILE: u64 = 512 << 20;

/// Is `name` a path a backup may contain?
pub fn allowed(name: &str) -> bool {
    if ROOT_FILES.contains(&name) || TLS_FILES.contains(&name) || name == "manifest.json" {
        return true;
    }
    if let Some(s) = name.strip_prefix("snapshots/") {
        return !s.contains('/') && s.ends_with(".json") && s.len() <= 200 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && !s.starts_with('.');
    }
    if let Some(u) = name.strip_prefix("uploads/") {
        return sanitize_upload_name(u).is_some_and(|c| c == u);
    }
    // Fix lists: `<hex of the user name>.json` (see `fixlist.rs`).
    if let Some(f) = name.strip_prefix("fixlists/") {
        return f.strip_suffix(".json").is_some_and(|h| !h.is_empty() && h.len() <= 1024 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
    false
}

#[derive(Deserialize, Default)]
pub struct BackupQ {
    #[serde(default)]
    uploads: Option<u8>,
    #[serde(default)]
    tls: Option<u8>,
}

fn add_file(zip: &mut zip::ZipWriter<std::fs::File>, name: &str, path: &Path) -> anyhow::Result<bool> {
    let Ok(mut f) = std::fs::File::open(path) else { return Ok(false) };
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).large_file(true);
    zip.start_file(name, opts)?;
    std::io::copy(&mut f, zip)?;
    Ok(true)
}

/// Write a backup of `data` to `out`; returns the archived names.
pub fn write_backup(data: &Path, out: &Path, uploads: bool, tls: bool) -> anyhow::Result<Vec<String>> {
    let mut zip = zip::ZipWriter::new(std::fs::File::create(out)?);
    let mut names = Vec::new();
    for f in ROOT_FILES {
        if add_file(&mut zip, f, &data.join(f))? {
            names.push(f.to_string());
        }
    }
    let mut add_dir = |dir: &str, pred: &dyn Fn(&str) -> bool| -> anyhow::Result<()> {
        if let Ok(rd) = std::fs::read_dir(data.join(dir)) {
            let mut files: Vec<String> = rd.flatten().filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            files.sort();
            for f in files {
                let name = format!("{dir}/{f}");
                if pred(&name) && add_file(&mut zip, &name, &data.join(dir).join(&f))? {
                    names.push(name);
                }
            }
        }
        Ok(())
    };
    add_dir("snapshots", &allowed)?;
    add_dir("fixlists", &allowed)?;
    if uploads {
        add_dir("uploads", &allowed)?;
    }
    if tls {
        for f in TLS_FILES {
            if add_file(&mut zip, f, &data.join(f))? {
                names.push(f.to_string());
            }
        }
    }
    let manifest = json!({
        "format": FORMAT, "version": 1, "created_at": now_rfc3339(),
        "server_version": env!("CARGO_PKG_VERSION"), "files": names,
    });
    zip.start_file("manifest.json", zip::write::SimpleFileOptions::default())?;
    zip.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;
    zip.finish()?;
    Ok(names)
}

pub async fn backup(State(st): St, Query(q): Query<BackupQ>) -> Result<Response, ApiError> {
    let data = st.data_dir.clone();
    let tmp = data.join(format!(".backup-{}.zip", crate::auth::random_hex(8)));
    let (uploads, tls) = (q.uploads == Some(1), q.tls == Some(1));
    let tmp2 = tmp.clone();
    tokio::task::spawn_blocking(move || write_backup(&data, &tmp2, uploads, tls))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    let file = tokio::fs::File::open(&tmp).await.map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    // Unlinking an open file works on Unix; on Windows it is removed at the next backup.
    let _ = std::fs::remove_file(&tmp);
    let stamp = now_rfc3339().replace([':', '-'], "");
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_LENGTH, len)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"copperhound-backup-{}.zip\"", &stamp[..15.min(stamp.len())]))
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(file)))
        .unwrap_or_else(|_| Response::new(Body::empty())))
}

/// Check `zip_path` and extract it into `dest` (emptied first).
pub fn stage(zip_path: &Path, dest: &Path) -> anyhow::Result<(Value, usize, bool)> {
    let mut z = zip::ZipArchive::new(std::fs::File::open(zip_path)?).map_err(|e| anyhow::anyhow!("not a zip file: {e}"))?;
    let manifest: Value = {
        let mut m = z.by_name("manifest.json").map_err(|_| anyhow::anyhow!("not a CopperHound backup (no manifest.json)"))?;
        let mut s = String::new();
        m.by_ref().take(1 << 20).read_to_string(&mut s)?;
        serde_json::from_str(&s)?
    };
    if manifest.get("format").and_then(Value::as_str) != Some(FORMAT) {
        anyhow::bail!("not a CopperHound backup");
    }
    for i in 0..z.len() {
        let f = z.by_index(i)?;
        let name = f.name()?.into_owned();
        if f.is_dir() {
            continue;
        }
        if !allowed(&name) {
            anyhow::bail!("unexpected file in backup: {name:?}");
        }
        if !name.starts_with("uploads/") && f.size() > MAX_FILE {
            anyhow::bail!("{name} is too large");
        }
    }
    let has = |n: &str| z.index_for_name(n).is_some();
    if let Some(f) = manifest.get("files").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).find(|n| !has(n)) {
        anyhow::bail!("incomplete backup: {f} is missing");
    }
    // Under another name until complete: only a whole one is ever applied.
    let (dest, ready) = (&dest.with_extension("tmp"), dest);
    let _ = std::fs::remove_dir_all(dest);
    std::fs::create_dir_all(dest)?;
    let mut files = 0;
    let mut has_uploads = false;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        if f.is_dir() {
            continue;
        }
        let name = f.name()?.into_owned();
        let out = dest.join(&name);
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut w = std::fs::File::create(&out)?;
        std::io::copy(&mut f, &mut w)?;
        w.sync_all()?;
        files += 1;
        has_uploads |= name.starts_with("uploads/");
    }
    if ready.exists() {
        std::fs::remove_dir_all(ready)?;
    }
    std::fs::rename(dest, ready)?;
    Ok((manifest, files, has_uploads))
}

pub async fn restore(State(st): St, Extension(who): Extension<Principal>, mut mp: Multipart) -> Result<Json<Value>, ApiError> {
    use tokio::io::AsyncWriteExt;
    let tmp = st.data_dir.join(format!(".restore-{}.zip", crate::auth::random_hex(8)));
    let mut got = false;
    while let Some(mut field) = mp.next_field().await.map_err(|e| ApiError::bad(e.to_string()))? {
        if field.name() != Some("backup") {
            continue;
        }
        let mut f = tokio::fs::File::create(&tmp).await.map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
        while let Some(chunk) = field.chunk().await.map_err(|e| ApiError::bad(e.to_string()))? {
            f.write_all(&chunk).await.map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
        }
        f.flush().await.map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
        got = true;
        break;
    }
    if !got {
        return Err(ApiError::bad("no backup file (multipart field 'backup')"));
    }
    let (data, tmp2) = (st.data_dir.clone(), tmp.clone());
    let res = tokio::task::spawn_blocking(move || stage(&tmp2, &data.join(PENDING))).await;
    let _ = std::fs::remove_file(&tmp);
    let (manifest, files, uploads) = res.map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))?.map_err(|e| ApiError::bad(format!("{e:#}")))?;
    st.audit.record(crate::audit::AuditEntry {
        ts: now_rfc3339(),
        user: who.username,
        role: who.role.as_str().into(),
        action: "restore-staged".into(),
        method: "POST".into(),
        path: "/api/v1/restore".into(),
        status: 200,
        ip: None,
        detail: Some(format!("{files} files from a backup of {}", manifest.get("created_at").and_then(Value::as_str).unwrap_or("?"))),
    });
    Ok(Json(json!({
        "staged_files": files,
        "includes_uploads": uploads,
        "backup_created_at": manifest.get("created_at"),
        "restart_required": true,
        "note": "restart CopperHound to apply the restore",
    })))
}

/// The directories a backup covers; "" is the data directory itself.
const DIRS: &[&str] = &["", "snapshots", "fixlists", "uploads", "tls"];
/// In the staging directory: the files being replaced, and the mark that all
/// of them are there.
const OLD: &str = "old-files";
const MOVED: &str = "old-files-moved";
/// A finished restore, being deleted.
const DONE: &str = "restore-done";

/// Files in `root` that a backup covers, relative to it. Of the uploads that is
/// every file, whatever its name: all of them would be ingested.
fn covered(root: &Path, dirs: &[&str]) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for d in dirs {
        let dir = if d.is_empty() { root.to_path_buf() } else { root.join(d) };
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(anyhow::anyhow!("{}: {e}", dir.display())),
        };
        for e in rd {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = if d.is_empty() { name } else { format!("{d}/{name}") };
            if e.path().is_file() && rel != "manifest.json" && (*d == "uploads" || allowed(&rel)) {
                out.push(Path::new(d).join(e.file_name()));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Move every covered file from one root to another; returns how many.
fn move_covered(from: &Path, to: &Path, dirs: &[&str]) -> anyhow::Result<usize> {
    let files = covered(from, dirs)?;
    for f in &files {
        let (a, b) = (from.join(f), to.join(f));
        if let Some(p) = b.parent() {
            std::fs::create_dir_all(p)?;
        }
        // Another file system (a mounted uploads folder): copied, then deleted.
        if std::fs::rename(&a, &b).is_err() {
            std::fs::copy(&a, &b).and_then(|_| std::fs::remove_file(&a)).map_err(|e| anyhow::anyhow!("{}: {e}", f.display()))?;
        }
    }
    Ok(files.len())
}

/// Apply a staged restore (called at start-up, before state is loaded).
/// Returns whether a graph rebuild should be queued.
///
/// The current files are first moved into the staging directory, then the new
/// ones out of it; renaming the staging directory completes it. Interrupted at
/// any point, the next start carries on: until the old files have all been
/// moved, what is in the data directory is old, afterwards it is new. When a
/// step fails, everything is put back and the server starts with its old data;
/// the restore is tried again at the next start. Only when that fails too is
/// it an error, rather than running on a mix.
pub fn apply_pending(data: &Path) -> anyhow::Result<bool> {
    let _ = std::fs::remove_dir_all(data.join(DONE));
    let pending = data.join(PENDING);
    if !pending.join("manifest.json").exists() {
        return Ok(false);
    }
    // Uploads and TLS files are optional in a backup: without them the current ones stay.
    let dirs: Vec<&str> = DIRS.iter().copied().filter(|d| !matches!(*d, "uploads" | "tls") || pending.join(d).is_dir()).collect();
    let has_uploads = dirs.contains(&"uploads");
    let (old, mark) = (pending.join(OLD), pending.join(MOVED));
    let apply = || -> anyhow::Result<usize> {
        if !mark.exists() {
            move_covered(data, &old, &dirs)?;
            std::fs::File::create(&mark)?.sync_all()?;
        }
        let moved = move_covered(&pending, data, &dirs)?;
        if has_uploads {
            std::fs::write(data.join(INGEST_MARKER), b"1")?;
        }
        std::fs::rename(&pending, data.join(DONE))?;
        Ok(moved)
    };
    match apply() {
        Ok(moved) => {
            let _ = std::fs::remove_dir_all(data.join(DONE));
            tracing::info!("restored {moved} files from a backup");
            Ok(has_uploads)
        }
        Err(e) => {
            let undo = || -> anyhow::Result<()> {
                if mark.exists() {
                    move_covered(data, &pending, &dirs)?;
                    std::fs::remove_file(&mark)?;
                }
                move_covered(&old, data, &dirs)?;
                let _ = std::fs::remove_file(data.join(INGEST_MARKER));
                Ok(())
            };
            undo().map_err(|u| anyhow::anyhow!("{e:#}; putting the current files back failed too ({u:#}): they are in {}, and the next start tries again", old.display()))?;
            tracing::error!("the staged restore was not applied and the current data kept: {e:#}. It is tried again at the next start; delete {} to give it up", pending.display());
            Ok(false)
        }
    }
}

/// Consume the rebuild marker left by [`apply_pending`].
pub fn take_ingest_marker(data: &Path) -> bool {
    std::fs::remove_file(data.join(INGEST_MARKER)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["users.json", "accepted_items.json", "snapshots/g-1.json", "fixlists/616c696365.json", "uploads/a.zip", "tls/key.pem", "manifest.json"] {
            assert!(allowed(ok), "{ok}");
        }
        for bad in ["../users.json", "graphs/g/meta.json", "uploads/../x.zip", "snapshots/a/b.json", "admin_password", "uploads/x.exe", "/etc/passwd", "fixlists/../users.json", "fixlists/ZZ.json", "fixlists/.json", "fixlists/61.json.tmp"] {
            assert!(!allowed(bad), "{bad}");
        }
    }

    fn tree(root: &Path) -> Vec<(String, String)> {
        covered(root, DIRS).unwrap().into_iter().map(|f| (f.to_string_lossy().replace('\\', "/"), std::fs::read_to_string(root.join(&f)).unwrap())).collect()
    }

    fn put(root: &Path, files: &[(&str, &str)]) {
        for (f, text) in files {
            std::fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
            std::fs::write(root.join(f), text).unwrap();
        }
    }

    const NEW: &[(&str, &str)] = &[("snapshots/g-9.json", "new"), ("sso.json", "new"), ("uploads/new.json", "new"), ("users.json", "new"), ("zones.json", "new")];
    const OLD_BACKUP: &[(&str, &str)] = &[("snapshots/g-1.json", "old"), ("users.json", "old"), ("zones.json", "old")];

    fn with_staged(name: &str, uploads: bool) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("ch-restore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (src, data) = (base.join("src"), base.join("data"));
        put(&src, OLD_BACKUP);
        put(&src, &[("uploads/old.json", "old")]);
        put(&data, NEW);
        put(&data, &[("admin_password", "x"), ("tls/key.pem", "key")]);
        write_backup(&src, &base.join("b.zip"), uploads, false).unwrap();
        stage(&base.join("b.zip"), &data.join(PENDING)).unwrap();
        base
    }

    fn want(files: &[&[(&str, &str)]]) -> Vec<(String, String)> {
        let mut v: Vec<_> = files.concat().iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        v.sort();
        v
    }

    /// What the backup does not have is removed; uploads and TLS files only
    /// when it has any.
    #[test]
    fn a_restore_replaces() {
        let base = with_staged("replace", false);
        let data = base.join("data");
        assert!(!apply_pending(&data).unwrap());
        assert_eq!(tree(&data), want(&[OLD_BACKUP, &[("uploads/new.json", "new"), ("tls/key.pem", "key")]]));
        assert!(data.join("admin_password").exists() && !data.join(PENDING).exists() && !data.join(DONE).exists());
        let base2 = with_staged("replace-up", true);
        let data = base2.join("data");
        std::fs::write(data.join("uploads/put here by hand.json"), "x").unwrap();
        assert!(apply_pending(&data).unwrap());
        assert_eq!(tree(&data), want(&[OLD_BACKUP, &[("uploads/old.json", "old"), ("tls/key.pem", "key")]]));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&base2);
    }

    /// Stopped at any point, the next start completes it.
    #[test]
    fn an_interrupted_restore_is_completed() {
        let done = want(&[OLD_BACKUP, &[("uploads/old.json", "old"), ("tls/key.pem", "key")]]);
        for (i, moved) in ["users.json", "uploads/new.json", "zones.json"].into_iter().enumerate() {
            // While the current files were being moved aside.
            let base = with_staged(&format!("stop-a{i}"), true);
            let data = base.join("data");
            let old = data.join(PENDING).join(OLD);
            std::fs::create_dir_all(old.join("uploads")).unwrap();
            std::fs::rename(data.join(moved), old.join(moved)).unwrap();
            assert!(apply_pending(&data).unwrap());
            assert_eq!(tree(&data), done, "{moved}");
            let _ = std::fs::remove_dir_all(&base);
        }
        for (i, moved) in ["users.json", "uploads/old.json", "zones.json"].into_iter().enumerate() {
            // While the new ones were being moved in.
            let base = with_staged(&format!("stop-b{i}"), true);
            let data = base.join("data");
            let pending = data.join(PENDING);
            move_covered(&data, &pending.join(OLD), &["", "snapshots", "fixlists", "uploads"]).unwrap();
            std::fs::write(pending.join(MOVED), "").unwrap();
            std::fs::create_dir_all(data.join("uploads")).unwrap();
            std::fs::rename(pending.join(moved), data.join(moved)).unwrap();
            assert!(apply_pending(&data).unwrap());
            assert_eq!(tree(&data), done, "{moved}");
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// A step that fails leaves the current data as it was, and the restore
    /// for the next start.
    #[test]
    fn a_failed_restore_changes_nothing() {
        let base = with_staged("fail", true);
        let data = base.join("data");
        let before = tree(&data);
        // A folder where a new file has to go.
        std::fs::create_dir_all(data.join("snapshots/g-1.json/x")).unwrap();
        assert!(!apply_pending(&data).unwrap());
        assert_eq!(tree(&data), before);
        assert!(!take_ingest_marker(&data));
        std::fs::remove_dir_all(data.join("snapshots/g-1.json")).unwrap();
        assert!(apply_pending(&data).unwrap());
        assert_eq!(tree(&data), want(&[OLD_BACKUP, &[("uploads/old.json", "old"), ("tls/key.pem", "key")]]));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn round_trip() {
        let base = std::env::temp_dir().join(format!("ch-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        for d in [&a, &b] {
            std::fs::create_dir_all(d.join("uploads")).unwrap();
            std::fs::create_dir_all(d.join("snapshots")).unwrap();
        }
        std::fs::write(a.join("users.json"), "[1]").unwrap();
        std::fs::write(a.join("zones.json"), "[2]").unwrap();
        std::fs::write(a.join("admin_password"), "secret").unwrap();
        std::fs::write(a.join("snapshots/g-1.json"), "{}").unwrap();
        std::fs::write(a.join("accepted_items.json"), "{\"f\":{}}").unwrap();
        std::fs::create_dir_all(a.join("fixlists")).unwrap();
        std::fs::write(a.join("fixlists/616c696365.json"), "{\"edges\":[]}").unwrap();
        std::fs::write(a.join("fixlists/616c696365.json.tmp"), "partial").unwrap();
        std::fs::write(a.join("uploads/x.zip"), "zip").unwrap();
        std::fs::write(b.join("uploads/old.json"), "old").unwrap();
        std::fs::write(b.join("users.json"), "[old]").unwrap();
        let z = base.join("b.zip");
        let names = write_backup(&a, &z, true, false).unwrap();
        assert!(names.contains(&"uploads/x.zip".to_string()) && !names.iter().any(|n| n.contains("admin_password")));
        let (_, files, uploads) = stage(&z, &b.join(PENDING)).unwrap();
        assert!(uploads && files >= 4);
        assert_eq!(std::fs::read_to_string(b.join("users.json")).unwrap(), "[old]", "nothing applied before restart");
        assert!(apply_pending(&b).unwrap());
        assert_eq!(std::fs::read_to_string(b.join("users.json")).unwrap(), "[1]");
        assert_eq!(std::fs::read_to_string(b.join("snapshots/g-1.json")).unwrap(), "{}");
        assert_eq!(std::fs::read_to_string(b.join("accepted_items.json")).unwrap(), "{\"f\":{}}", "item acceptances restored");
        assert_eq!(std::fs::read_to_string(b.join("fixlists/616c696365.json")).unwrap(), "{\"edges\":[]}", "fix lists restored");
        assert!(!b.join("fixlists/616c696365.json.tmp").exists(), "half-written lists are left out");
        assert!(b.join("uploads/x.zip").exists() && !b.join("uploads/old.json").exists(), "uploads replaced");
        assert!(take_ingest_marker(&b) && !take_ingest_marker(&b));
        assert!(!b.join(PENDING).exists());
        // A zip with a foreign file is refused.
        let evil = base.join("evil.zip");
        let mut w = zip::ZipWriter::new(std::fs::File::create(&evil).unwrap());
        w.start_file("manifest.json", zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(json!({"format": FORMAT}).to_string().as_bytes()).unwrap();
        w.start_file("../escape.json", zip::write::SimpleFileOptions::default()).unwrap();
        w.finish().unwrap();
        assert!(stage(&evil, &b.join(PENDING)).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
