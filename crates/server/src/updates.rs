//! Optional check for newer releases.
//!
//! Off by default: an air-gapped or locked-down server makes no outbound
//! request unless an admin turns it on. When on, the server asks the
//! releases API of a repository (GitHub by default; any GitHub-compatible
//! API such as Gitea or Forgejo works, so a fork can point at its own
//! releases) once a day and on demand. The request carries no data about the
//! server beyond its address: a fixed User-Agent and no version, token or
//! instance id.

use crate::api::{ApiError, St};
use crate::state::{now_rfc3339, AppState};
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_REPO: &str = "BenTheCyberOne/Copperhound";
pub const DEFAULT_API: &str = "https://api.github.com";
const EVERY: Duration = Duration::from_secs(86_400);
const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateSettings {
    pub enabled: bool,
    /// `owner/name` of the repository whose releases are checked.
    pub repo: String,
    /// Base URL of a GitHub-compatible API (`https://api.github.com`, or
    /// `https://git.example.org/api/v1` for Gitea / Forgejo).
    pub api_url: String,
    /// Also offer pre-releases (release candidates).
    pub prereleases: bool,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        UpdateSettings { enabled: false, repo: DEFAULT_REPO.into(), api_url: DEFAULT_API.into(), prereleases: false }
    }
}

impl UpdateSettings {
    pub fn validate(&self) -> Result<(), String> {
        let ok_part = |s: &str| !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && s != "." && s != "..";
        match self.repo.split_once('/') {
            Some((o, n)) if ok_part(o) && ok_part(n) => {}
            _ => return Err("updates.repo must look like owner/name".into()),
        }
        let url = reqwest::Url::parse(&self.api_url).map_err(|_| "updates.api_url must be a URL".to_string())?;
        if !matches!(url.scheme(), "https" | "http") || url.host().is_none() || self.api_url.len() > 300 {
            return Err("updates.api_url must be an http(s) URL".into());
        }
        if !url.username().is_empty() || url.password().is_some() || url.query().is_some() {
            return Err("updates.api_url must not contain credentials or a query".into());
        }
        Ok(())
    }

    /// What the status was computed for: a changed repo or API makes the old result moot.
    fn source(&self) -> String {
        format!("{}/repos/{}", self.api_url.trim_end_matches('/'), self.repo)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateStatus {
    pub source: Option<String>,
    pub checked_at: Option<String>,
    pub latest: Option<String>,
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub error: Option<String>,
    /// Held while a check runs: checks never overlap, and "check now" waits
    /// for one already running instead of returning a stale answer.
    #[serde(skip)]
    lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
}

/// A version from a tag: `v1.2.3`, `1.2`, `v1.0.0-rc.1` (build metadata ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub fn parse(tag: &str) -> Option<Version> {
        let s = tag.trim().trim_start_matches(['v', 'V']);
        let s = s.split('+').next()?;
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, p.split('.').map(str::to_string).collect::<Vec<_>>()),
            None => (s, Vec::new()),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 || pre.iter().any(String::is_empty) {
            return None;
        }
        let mut c = [0u64; 3];
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            c[i] = p.parse().ok()?;
        }
        Some(Version { core: c, pre })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        self.core.cmp(&o.core).then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&o.pre) {
                    let c = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => a.cmp(b),
                    };
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                self.pre.len().cmp(&o.pre.len())
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The newest offered release in an API answer.
fn pick(releases: Vec<Release>, prereleases: bool) -> Option<(Version, Release)> {
    releases
        .into_iter()
        .filter(|r| !r.draft)
        .filter_map(|r| Version::parse(&r.tag_name).map(|v| (v, r)))
        .filter(|(v, r)| prereleases || !(r.prerelease || v.is_prerelease()))
        .max_by(|a, b| a.0.cmp(&b.0))
}

async fn fetch(s: &UpdateSettings) -> Result<Vec<Release>, String> {
    let http = crate::tls::http_client()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("CopperHound-update-check")
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let url = format!("{}/releases?per_page=30", s.source());
    let mut resp = http
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("cannot reach {}: {}", s.api_url, e.without_url()))?;
    if !resp.status().is_success() {
        return Err(match resp.status().as_u16() {
            404 => format!("no repository {} at {}", s.repo, s.api_url),
            403 | 429 => "the releases API refused the request (rate limit?); the next check is in a day".into(),
            c => format!("the releases API answered HTTP {c}"),
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("reading the answer: {}", e.without_url()))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY {
            return Err("the releases answer is too large".into());
        }
    }
    serde_json::from_slice(&body).map_err(|_| "the answer is not a list of releases (is api_url a GitHub-compatible API?)".into())
}

/// Ask the releases API now (no-op while disabled).
pub async fn check(st: Arc<AppState>) {
    let lock = st.update_status.lock().lock.clone();
    let _running = lock.lock().await;
    // Read the settings once the lock is held: a change made meanwhile counts.
    let s = st.settings.lock().updates.clone();
    if !s.enabled {
        return;
    }
    let result = fetch(&s).await;
    let mut u = st.update_status.lock();
    let source = s.source();
    if u.source.as_deref() != Some(&source) {
        *u = UpdateStatus { lock: u.lock.clone(), ..Default::default() };
    }
    u.source = Some(source);
    u.checked_at = Some(now_rfc3339());
    match result {
        Ok(list) => {
            u.error = None;
            match pick(list, s.prereleases) {
                Some((_, r)) => {
                    u.latest = Some(r.tag_name.trim().to_string());
                    u.url = r.html_url.filter(|h| h.starts_with("https://") || h.starts_with("http://"));
                    u.published_at = r.published_at;
                }
                None => {
                    u.latest = None;
                    u.url = None;
                    u.published_at = None;
                }
            }
        }
        Err(e) => {
            tracing::info!("update check: {e}");
            u.error = Some(e);
        }
    }
}

pub fn spawn(st: &Arc<AppState>) {
    let st = st.clone();
    tokio::spawn(async move {
        // Let start-up finish first.
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            check(st.clone()).await;
            tokio::time::sleep(EVERY).await;
        }
    });
}

/// Called after the settings change: check at once when newly on or pointed elsewhere.
pub fn settings_changed(st: &Arc<AppState>, old: &UpdateSettings, new: &UpdateSettings) {
    if new.enabled && (!old.enabled || old.source() != new.source() || old.prereleases != new.prereleases) {
        tokio::spawn(check(st.clone()));
    }
}

fn status_json(st: &AppState) -> Value {
    let s = st.settings.lock().updates.clone();
    if !s.enabled {
        return json!({"enabled": false, "current": current()});
    }
    let u = st.update_status.lock().clone();
    let fresh = u.source.as_deref() == Some(&s.source());
    let latest = u.latest.clone().filter(|_| fresh);
    let newer = match (latest.as_deref().and_then(Version::parse), Version::parse(current())) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    };
    json!({
        "enabled": true,
        "current": current(),
        "repo": s.repo,
        "checking": u.lock.try_lock().is_err(),
        "checked_at": u.checked_at.filter(|_| fresh),
        "latest": latest,
        "newer": newer,
        "url": u.url.filter(|_| fresh),
        "published_at": u.published_at.filter(|_| fresh),
        "error": u.error.filter(|_| fresh),
    })
}

/// `GET /updates`: the result of the last check (nothing is fetched).
pub async fn status(State(st): St) -> Json<Value> {
    Json(status_json(&st))
}

/// `POST /updates/check` (admin): check now and return the result.
pub async fn check_now(State(st): St) -> Result<Json<Value>, ApiError> {
    if !st.settings.lock().updates.enabled {
        return Err(ApiError::bad("the update check is off (Admin → Settings → System)"));
    }
    check(st.clone()).await;
    Ok(Json(status_json(&st)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn versions_order_like_semver() {
        assert!(v("v1.0.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("1.0.0-rc.2"));
        assert!(v("1.0.0-rc.10") > v("1.0.0-rc.2"));
        assert!(v("1.0.0-rc.1") > v("1.0.0-beta"));
        assert!(v("1.0.0-alpha.1") > v("1.0.0-alpha"));
        assert_eq!(v("v1.2"), v("1.2.0"));
        assert_eq!(v("1.2.3+build.5"), v("1.2.3"));
        for bad in ["", "v", "latest", "1.x", "1.2.3.4", "1..2", "1.0.0-"] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    fn rel(tag: &str, pre: bool, draft: bool) -> Release {
        Release { tag_name: tag.into(), html_url: Some(format!("https://example.invalid/{tag}")), draft, prerelease: pre, published_at: None }
    }

    #[test]
    fn picks_newest_offered_release() {
        let list = || vec![rel("v0.9.0", false, false), rel("v1.1.0", false, true), rel("v1.0.0-rc.1", true, false), rel("nightly", false, false), rel("v0.10.0", false, false)];
        assert_eq!(pick(list(), false).unwrap().1.tag_name, "v0.10.0");
        assert_eq!(pick(list(), true).unwrap().1.tag_name, "v1.0.0-rc.1");
        assert!(pick(vec![], false).is_none());
    }

    #[test]
    fn settings_are_validated() {
        let ok = UpdateSettings::default();
        assert!(ok.validate().is_ok());
        let gitea = UpdateSettings { repo: "me/copperhound-fork".into(), api_url: "https://git.example.org/api/v1/".into(), ..ok.clone() };
        assert!(gitea.validate().is_ok());
        assert_eq!(gitea.source(), "https://git.example.org/api/v1/repos/me/copperhound-fork");
        for (repo, api) in [
            ("noslash", DEFAULT_API),
            ("a/b/c", DEFAULT_API),
            ("../x", DEFAULT_API),
            ("a/b", "file:///etc/passwd"),
            ("a/b", "https://user:pw@api.github.com"),
            ("a/b", "https://api.github.com?x=1"),
            ("a/b", "not a url"),
        ] {
            let s = UpdateSettings { repo: repo.into(), api_url: api.into(), ..ok.clone() };
            assert!(s.validate().is_err(), "{repo} {api}");
        }
    }
}
