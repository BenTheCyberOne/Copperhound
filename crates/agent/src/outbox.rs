//! Results kept in the `--out` folder. A result the server does not have yet
//! is named `agent-<time>.unsent.json`; once uploaded it becomes
//! `agent-<time>.json`. Later runs send what is still waiting, oldest first.

use crate::client::{self, Server, UploadResp};
use anyhow::{Context, Result};
use ch_ingest::agent::File;
use std::path::{Path, PathBuf};

/// Results kept in the folder.
pub const KEEP: usize = 24;
const UNSENT: &str = ".unsent.json";

/// Write `file` to `dir`; `unsent` when it still has to be uploaded.
pub fn save(dir: &Path, file: &File, time: &str, unsent: bool) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let p = dir.join(format!("agent-{}{}", time.replace([':', '-'], ""), if unsent { UNSENT } else { ".json" }));
    // Renamed into place, so a run that is cut off leaves no half a result to send.
    let tmp = p.with_extension("part");
    std::fs::write(&tmp, serde_json::to_vec(file)?).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &p).with_context(|| format!("writing {}", p.display()))?;
    keep_last(dir, KEEP);
    Ok(p)
}

/// The folder's results, oldest first (their names start with the time).
fn results(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|f| f.to_str()).is_some_and(|f| f.starts_with("agent-") && f.ends_with(".json")))
        .collect();
    files.sort();
    files
}

fn is_unsent(p: &Path) -> bool {
    p.to_str().is_some_and(|s| s.ends_with(UNSENT))
}

fn keep_last(dir: &Path, n: usize) {
    let files = results(dir);
    for p in &files[..files.len().saturating_sub(n)] {
        if is_unsent(p) {
            eprintln!("dropping {}: never uploaded, and only the last {n} results are kept", p.display());
        }
        let _ = std::fs::remove_file(p);
    }
}

fn mark_done(p: &Path) -> Result<()> {
    let name = p.file_name().and_then(|f| f.to_str()).unwrap_or_default();
    let to = p.with_file_name(format!("{}.json", name.trim_end_matches(UNSENT)));
    std::fs::rename(p, &to).with_context(|| format!("renaming {}", p.display()))
}

/// Upload every waiting result of `dir`, oldest first, calling `sent` for each.
/// Stops at the first one that fails, which stays for the next run. One the
/// server refuses for its content would be refused every time: it is kept
/// but not sent again.
pub fn send_pending(srv: &Server, dir: &Path, mut sent: impl FnMut(&UploadResp)) -> Result<()> {
    let pending: Vec<PathBuf> = results(dir).into_iter().filter(|p| is_unsent(p)).collect();
    for (i, p) in pending.iter().enumerate() {
        let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        let file: File = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("not sending {}: {e}", p.display());
                mark_done(p)?;
                continue;
            }
        };
        match srv.upload(&file) {
            Ok(r) => {
                mark_done(p)?;
                sent(&r);
            }
            Err(e) if client::refused(&e) => {
                eprintln!("the server refused {}: {e:#}", p.display());
                mark_done(p)?;
            }
            Err(e) => return Err(e.context(format!("{} result(s) wait in {} for the next run", pending.len() - i, dir.display()))),
        }
    }
    Ok(())
}
