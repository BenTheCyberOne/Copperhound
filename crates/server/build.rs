//! Embeds the built web UI (`web/dist`, or `COPPERHOUND_WEB_DIST`) into the
//! server, so a release binary serves the UI on its own. Without a built UI
//! the table is empty and the server falls back to `--web-dir` or the API
//! only; `COPPERHOUND_REQUIRE_WEB=1` (release builds) makes that an error.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=COPPERHOUND_WEB_DIST");
    println!("cargo:rerun-if-env-changed=COPPERHOUND_REQUIRE_WEB");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist = std::env::var_os("COPPERHOUND_WEB_DIST").map(PathBuf::from).unwrap_or_else(|| manifest.join("../../web/dist"));

    let mut files = Vec::new();
    if dist.join("index.html").is_file() {
        println!("cargo:rerun-if-changed={}", dist.display());
        collect(&dist, &dist, &mut files);
    } else {
        // Watch the parent so building the UI later re-runs this script.
        if let Some(parent) = dist.parent().filter(|p| p.is_dir()) {
            println!("cargo:rerun-if-changed={}", parent.display());
        }
        if std::env::var_os("COPPERHOUND_REQUIRE_WEB").is_some_and(|v| !v.is_empty() && v != "0") {
            panic!(
                "COPPERHOUND_REQUIRE_WEB is set but {} has no index.html: build the web UI first (cd web && npm ci && npm run build)",
                dist.display()
            );
        }
    }
    files.sort();

    let mut out = String::from("/// (path, contents, ETag), sorted by path.\npub static FILES: &[(&str, &[u8], &str)] = &[\n");
    for (rel, abs) in &files {
        let bytes = std::fs::read(abs).unwrap();
        let etag = format!("\"{:016x}\"", fnv1a(&bytes));
        writeln!(out, "    ({rel:?}, include_bytes!({:?}), {etag:?}),", abs.display().to_string()).unwrap();
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("web_assets.rs");
    std::fs::write(dest, out).unwrap();
}

/// Files under `dir` as ("/relative/path", absolute path).
fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            collect(root, &p, out);
        } else {
            let rel = p.strip_prefix(root).unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>();
            out.push((format!("/{}", rel.join("/")), p.canonicalize().unwrap()));
        }
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100000001b3))
}
