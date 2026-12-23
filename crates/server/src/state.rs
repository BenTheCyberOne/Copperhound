//! Server state: the loaded graph (hot-swappable), operator marks, ingest jobs.

use crate::auth::Auth;
use ahash::AHashMap;
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use ch_model::flags;
use ch_store::Graph;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

pub struct Loaded {
    pub graph: Graph,
    pub dir: PathBuf,
    /// Increments on every install; node ids are only valid within one generation.
    pub generation: u64,
    pub loaded_at: SystemTime,
    pub node_kinds: Vec<(String, u64)>,
    pub edge_kinds: Vec<(String, u64)>,
    pub tier0_cache: Option<crate::api::Tier0Cached>,
    /// Counts changes to Tier Zero marks on this graph: a report computed
    /// before a change is not cached after it.
    pub tier0_epoch: u64,
    /// 0 for the loaded graph; an environment view's id otherwise
    /// ([`crate::view`]). Node ids differ between them.
    pub scope: u32,
}

impl Loaded {
    /// Stable id of this snapshot (the graph directory name).
    /// Cache key for data tied to node ids: the generation and the scope.
    pub fn cache_key(&self) -> u64 {
        cache_key(self.generation, self.scope)
    }

    pub fn snapshot_id(&self) -> String {
        self.dir.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()
    }

    pub fn new(graph: Graph, dir: PathBuf, generation: u64) -> Loaded {
        // Raw kinds: built-ins below CUSTOM_KIND_BASE, custom (OpenGraph) above.
        let mut nk = vec![0u64; 256];
        for &k in graph.kinds() {
            nk[k as usize] += 1;
        }
        let mut ek = vec![0u64; graph.edge_kind_count()];
        for &k in graph.all_edge_kinds() {
            ek[k as usize] += 1;
        }
        let node_kinds = nk
            .iter()
            .enumerate()
            .filter(|(_, c)| **c > 0)
            .map(|(raw, &c)| (graph.raw_kind_name(raw as u8).to_string(), c))
            .collect();
        let mut edge_kinds: Vec<(String, u64)> = ek
            .into_iter()
            .enumerate()
            .filter(|(_, c)| *c > 0)
            .map(|(k, c)| (graph.edge_kind_name(k as u16).to_string(), c))
            .collect();
        edge_kinds.sort_by_key(|e| std::cmp::Reverse(e.1));
        Loaded { graph, dir, generation, loaded_at: SystemTime::now(), node_kinds, edge_kinds, tier0_cache: None, tier0_epoch: 0, scope: 0 }
    }
}

const GEN_BITS: u32 = 40;

/// See [`Loaded::cache_key`].
pub fn cache_key(generation: u64, scope: u32) -> u64 {
    (generation & ((1 << GEN_BITS) - 1)) | ((scope as u64) << GEN_BITS)
}

/// The generation part of a [`cache_key`].
pub fn key_generation(key: u64) -> u64 {
    key & ((1 << GEN_BITS) - 1)
}

/// Operator marks, keyed by object id so they survive re-ingest.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Marks {
    #[serde(default)]
    pub owned: Vec<String>,
    #[serde(default)]
    pub tier0_add: Vec<String>,
    #[serde(default)]
    pub tier0_remove: Vec<String>,
}

impl Marks {
    pub fn load(path: &Path) -> Marks {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
    pub fn apply(&self, g: &mut Graph) {
        for oid in &self.owned {
            if let Some(id) = g.lookup(oid) {
                g.set_flag(id, flags::OWNED, true);
            }
        }
        for oid in &self.tier0_add {
            if let Some(id) = g.lookup(oid) {
                g.set_flag(id, flags::TIER0, true);
            }
        }
        for oid in &self.tier0_remove {
            if let Some(id) = g.lookup(oid) {
                g.set_flag(id, flags::TIER0, false);
            }
        }
    }
    /// Put `oid` in `list` (once) or take it out.
    pub fn set(list: &mut Vec<String>, oid: &str, on: bool) {
        list.retain(|x| x != oid);
        if on {
            list.push(oid.to_string());
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Job {
    pub id: String,
    pub state: &'static str,
    pub phase: &'static str,
    pub percent: u8,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub message: String,
    pub report: Option<serde_json::Value>,
    /// What started the job: `manual`, `watch` or `api`.
    pub trigger: String,
}

pub struct AppState {
    pub data_dir: PathBuf,
    /// Where the web UI comes from; `None` serves the API only.
    pub web: Option<crate::web::WebUi>,
    pub auth: Auth,
    pub audit: crate::audit::Audit,
    /// OpenID Connect single sign-on (`<data>/sso.json` + env).
    pub sso: crate::sso::Sso,
    pub settings: Mutex<crate::watch::Settings>,
    pub watch_status: Mutex<crate::watch::WatchStatus>,
    /// Result of the optional release check (`crate::updates`).
    pub update_status: Mutex<crate::updates::UpdateStatus>,
    pub graph: RwLock<Option<Loaded>>,
    pub marks: Mutex<Marks>,
    /// Nodes of the active graph that ingest made Tier Zero by a rule of
    /// their own (not derived from other Tier Zero objects), before operator
    /// marks; one bit per node id. Marking one of them stores no mark. Read
    /// before marks apply: the current flags also carry Tier Zero derived
    /// from marks.
    pub ingest_tier0_roots: RwLock<Vec<u64>>,
    /// The active graph was built before Tier Zero derivation was recorded
    /// (0.5 and earlier): a rebuild applies the 1.0 Tier Zero rules fully.
    pub legacy_tier0: AtomicBool,
    pub jobs: Mutex<Vec<Job>>,
    pub job_seq: Mutex<u64>,
    pub generation: AtomicU64,
    /// Held by whoever changes the uploads or graphs as a whole: no ingest
    /// starts meanwhile. Read and set under the `jobs` lock
    /// ([`crate::api::hold_ingest`]).
    pub ingest_hold: AtomicBool,
    /// Running queries by user and client-supplied id, for cancellation.
    pub running: Mutex<crate::api::Running>,
    pub saved: Mutex<Vec<SavedQuery>>,
    /// Background analysis (findings, posture) for the current generation.
    pub analysis: RwLock<Analysis>,
    /// Number of the newest analysis run: an older run still computing (with
    /// the marks as they were when it started) gives way to it.
    pub analysis_run: AtomicU64,
    /// A posture snapshot is owed for the current graph (set after an ingest,
    /// cleared by the run that records it).
    pub posture_pending: AtomicBool,
    pub zones: Mutex<Vec<ZoneDef>>,
    /// Zone weights for cross-zone remediation plans, by zone id (Tier Zero
    /// included); zones not listed weigh 1.
    pub zone_weights: Mutex<std::collections::BTreeMap<String, u32>>,
    /// Zone members per (generation, zone id).
    pub zone_cache: Mutex<ZoneCache>,
    /// Notification channels, report schedules and alert rules.
    pub notify: crate::notify::NotifyState,
    /// SIEM export (siem.rs).
    pub siem: Arc<crate::siem::Siem>,
    /// An agent upload arrived while an ingest ran: ingest again afterwards.
    pub ingest_rerun: std::sync::atomic::AtomicBool,
    /// Serialises changes to `extensions.json` (and the kind styles they set).
    pub extensions_lock: Mutex<()>,
    /// Environment views by environment set ([`crate::view`]).
    pub views: crate::view::Views,
    /// Opened past graphs ([`crate::history`]).
    pub past: crate::history::PastCache,
    /// Bumped when the loaded graph's flags change, retiring every view.
    pub view_epoch: AtomicU64,
    pub view_seq: std::sync::atomic::AtomicU32,
    /// Identity risk scores ([`crate::identity`]).
    pub identity_cache: crate::identity::Cache,
    /// Held from writing a new graph directory until it is installed, so a
    /// retention run doesn't take it for a past graph.
    pub graph_write: Mutex<()>,
    /// Serialises changes to `posture.json` ([`crate::posture::change`]).
    pub posture_lock: Mutex<()>,
    /// What tests run at a [`at`] point.
    #[cfg(test)]
    pub hooks: Mutex<AHashMap<&'static str, Hook>>,
    /// Signatures of signed requests already used ([`crate::hmac_auth`]).
    pub replay: Mutex<crate::hmac_auth::Replay>,
}

#[cfg(test)]
type Hook = Box<dyn FnOnce() + Send>;

/// Zone members keyed by (graph generation, zone id), or why and when the
/// zone's selector failed (tried again after a while).
pub type ZoneCache = AHashMap<(u64, String), Result<Arc<Vec<u32>>, (String, std::time::Instant)>>;

pub enum Analysis {
    Idle,
    Computing { generation: u64, progress: u8 },
    Ready(Arc<AnalysisResult>),
    /// It stopped with an internal error.
    Failed { generation: u64, error: String },
}

/// A named point where a test can step in, once (does nothing otherwise).
#[inline]
pub(crate) fn at(st: &AppState, point: &'static str) {
    #[cfg(test)]
    {
        let hook = st.hooks.lock().remove(point);
        if let Some(h) = hook {
            h();
        }
    }
    let _ = (st, point);
}

/// Run `f`, turning a panic into its message.
pub(crate) fn no_panic<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(panic_text)
}

pub(crate) fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    let m = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned());
    format!("internal error: {}", m.unwrap_or_else(|| "unknown".into()))
}

/// A file being written, under a name of its own: ignored by ingest (hidden)
/// and deleted when dropped, unless it was renamed to its final name.
pub(crate) struct Part(pub PathBuf);

impl Part {
    pub fn new(dir: &Path) -> Part {
        Part(dir.join(format!(".{}.part", crate::auth::random_hex(8))))
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub struct AnalysisResult {
    pub generation: u64,
    pub snapshot_id: String,
    pub computed_ms: f64,
    pub findings: Vec<ch_analysis::findings::FindingResult>,
    /// Findings whose query failed: unknown, not absent.
    pub not_evaluated: Vec<ch_analysis::findings::NotEvaluated>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneDef {
    pub id: String,
    pub name: String,
    pub description: String,
    /// CHQL selector; may be empty when members are added by hand.
    pub selector: String,
    pub color: String,
    /// Object ids added by hand (upper case), members whatever the selector says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<String>,
}

pub fn load_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn store_json<T: Serialize + ?Sized>(path: &Path, v: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(v)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Replace `path` with `bytes`, readable by the owner only (on Unix; elsewhere
/// the data directory's permissions apply). The content reaches the disk
/// before the old file is replaced. Callers make sure that only one of them
/// writes a given file at a time.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    // Left over from a crash, possibly with other permissions.
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedQuery {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub query: String,
    pub created_at: String,
    pub updated_at: String,
}

pub fn load_saved(path: &Path) -> Vec<SavedQuery> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn store_saved(path: &Path, items: &[SavedQuery]) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(items)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn now_rfc3339() -> String {
    crate::rfc3339::format_rfc3339_seconds(SystemTime::now()).to_string()
}

impl AppState {
    pub fn uploads_dir(&self) -> PathBuf {
        self.data_dir.join("uploads")
    }
    pub fn graphs_dir(&self) -> PathBuf {
        self.data_dir.join("graphs")
    }
    pub fn marks_path(&self) -> PathBuf {
        self.data_dir.join("marks.json")
    }
    pub fn saved_path(&self) -> PathBuf {
        self.data_dir.join("saved_queries.json")
    }
    pub fn zones_path(&self) -> PathBuf {
        self.data_dir.join("zones.json")
    }
    pub fn zone_weights_path(&self) -> PathBuf {
        self.data_dir.join("zone_weights.json")
    }
    pub fn posture_path(&self) -> PathBuf {
        self.data_dir.join("posture.json")
    }
    pub fn snapshot_items_path(&self, snapshot_id: &str) -> PathBuf {
        self.data_dir.join("snapshots").join(format!("{snapshot_id}.json"))
    }

    pub fn new(data_dir: PathBuf, web: Option<crate::web::WebUi>) -> Result<(Arc<AppState>, Option<String>)> {
        crate::tls::install_provider();
        for d in [data_dir.clone(), data_dir.join("uploads"), data_dir.join("graphs")] {
            std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
        }
        // A restore staged by POST /restore applies before anything is loaded.
        crate::backup::apply_pending(&data_dir).context("applying the staged restore")?;
        crate::compat::remove_stale_spools(&data_dir);
        if let Ok(rd) = std::fs::read_dir(&data_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if (n.starts_with(".backup-") || n.starts_with(".restore-")) && n.ends_with(".zip") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let (auth, generated) = Auth::init(&data_dir)?;
        let marks = Marks::load(&data_dir.join("marks.json"));
        let saved = load_saved(&data_dir.join("saved_queries.json"));
        let data_dir_zones = data_dir.join("zones.json");
        let audit = crate::audit::Audit::new(data_dir.join("audit.jsonl"));
        let siem = Arc::new(crate::siem::Siem::load(&data_dir));
        audit.attach_siem(siem.clone());
        let settings = crate::watch::load_settings(&data_dir);
        let data_dir_notify = data_dir.clone();
        let replay = crate::hmac_auth::Replay::load(&data_dir);
        let sso = crate::sso::Sso::init(&data_dir)?;
        let st = Arc::new(AppState {
            data_dir,
            web,
            auth,
            audit,
            sso,
            settings: Mutex::new(settings),
            watch_status: Mutex::new(Default::default()),
            update_status: Mutex::new(Default::default()),
            graph: RwLock::new(None),
            marks: Mutex::new(marks),
            ingest_tier0_roots: RwLock::new(Vec::new()),
            legacy_tier0: AtomicBool::new(false),
            jobs: Mutex::new(Vec::new()),
            job_seq: Mutex::new(0),
            generation: AtomicU64::new(0),
            ingest_hold: AtomicBool::new(false),
            running: Mutex::new(AHashMap::new()),
            saved: Mutex::new(saved),
            analysis: RwLock::new(Analysis::Idle),
            analysis_run: AtomicU64::new(0),
            posture_pending: AtomicBool::new(false),
            zones: Mutex::new(load_json(&data_dir_zones)),
            zone_weights: Mutex::new(load_json(&data_dir_zones.with_file_name("zone_weights.json"))),
            zone_cache: Mutex::new(AHashMap::new()),
            notify: crate::notify::NotifyState::load(&data_dir_notify),
            siem,
            ingest_rerun: std::sync::atomic::AtomicBool::new(false),
            extensions_lock: Mutex::new(()),
            views: Default::default(),
            past: Default::default(),
            view_epoch: AtomicU64::new(0),
            view_seq: std::sync::atomic::AtomicU32::new(0),
            identity_cache: Default::default(),
            graph_write: Mutex::new(()),
            posture_lock: Mutex::new(()),
            #[cfg(test)]
            hooks: Default::default(),
            replay: Mutex::new(replay),
        });
        crate::history::sweep(&st);
        // The newest graph that opens: a crash can leave a damaged one.
        for dir in graph_dirs(&st.graphs_dir()) {
            match Graph::open(&dir) {
                Ok(g) => {
                    st.install(g, dir);
                    warm_columns(&st);
                    crate::analysis::start_analysis(&st, true);
                    break;
                }
                Err(e) => tracing::warn!("could not open {}: {e:#}", dir.display()),
            }
        }
        Ok((st, generated))
    }

    /// Apply marks and make `g` the active graph. The previous graph is kept
    /// for past-snapshot queries up to `retention.keep_graphs`
    /// ([`crate::history::prune`]).
    pub fn install(&self, mut g: Graph, dir: PathBuf) {
        // Remember which nodes ingest made Tier Zero by their own rule, before any mark.
        let mut marks = self.marks.lock().clone();
        let ingested: Vec<u32> = g.flags_column().to_vec();
        let mut base = vec![0u64; g.node_count().div_ceil(64)];
        for (i, &f) in g.flags_column().iter().enumerate() {
            if f & flags::TIER0 != 0 && f & flags::TIER0_DERIVED == 0 {
                base[i / 64] |= 1 << (i % 64);
            }
        }
        let mut legacy = apply_marks(&mut g, &marks);
        if legacy {
            tracing::warn!(
                "{}: graph built before 1.0; rebuild it (Data → Rebuild graph) to apply the 1.0 Tier Zero rules",
                dir.display()
            );
        }
        crate::extensions::apply(self, &mut g);
        // Marks are changed under the graph's write lock: from here on they go
        // to the new graph. Those made since the copy above are applied now.
        let mut active = self.graph.write();
        let now = self.marks.lock().clone();
        if now != marks {
            marks = now;
            for (i, &f) in ingested.iter().enumerate() {
                if g.flags_column()[i] != f {
                    g.set_flag(i as u32, !f, false);
                    g.set_flag(i as u32, f, true);
                }
            }
            legacy = apply_marks(&mut g, &marks);
        }
        *self.ingest_tier0_roots.write() = base;
        self.legacy_tier0.store(legacy, Ordering::SeqCst);
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let old = active.replace(Loaded::new(g, dir.clone(), generation));
        drop(active);
        drop(old); // unmap before pruning
        crate::history::prune(self);
        tracing::info!("graph loaded from {}", dir.display());
    }
}

/// Apply the operator's `marks` to `g` (the active graph or a past one) and
/// derive Tier Zero again where they change it. Graphs from before 1.0 lack
/// the derived flag: Tier Zero is derived again for them too (containers and
/// GPOs above Tier Zero) until a rebuild redoes it all. Returns whether `g`
/// is such a graph.
pub(crate) fn apply_marks(g: &mut Graph, marks: &Marks) -> bool {
    let col = g.flags_column();
    let any_tier0 = col.iter().any(|f| f & flags::TIER0 != 0);
    let any_derived = col.iter().any(|f| f & flags::TIER0_DERIVED != 0);
    let legacy = any_tier0 && !any_derived && built_before_1_0(&g.meta().created_by);
    marks.apply(g);
    if legacy || !marks.tier0_add.is_empty() || !marks.tier0_remove.is_empty() {
        crate::api::reapply_tier0_marks(g, marks);
    }
    legacy
}

/// `created_by` of a graph ("copperhound 0.5.0") names a version before 1.0.
fn built_before_1_0(created_by: &str) -> bool {
    let version = created_by.rsplit(' ').next().unwrap_or("");
    version.split('.').next().and_then(|m| m.parse::<u32>().ok()).is_some_and(|major| major < 1)
}

/// Load (or, for graphs written before property columns existed, build and
/// persist) the active graph's property columns in the background, so the
/// first search or filter does not pay for it.
pub fn warm_columns(st: &Arc<AppState>) {
    let st = st.clone();
    std::thread::spawn(move || {
        let guard = st.graph.read_recursive();
        let Some(l) = guard.as_ref() else { return };
        let t = std::time::Instant::now();
        let c = l.graph.columns();
        let o = &c.origin;
        tracing::info!(
            "property columns {} in {:.2}s ({} columns, {:.1} MB)",
            if o.loaded { "loaded" } else { "built" },
            t.elapsed().as_secs_f64(),
            c.info().len(),
            o.bytes as f64 / 1048576.0
        );
        if let Some(e) = &o.persist_error {
            tracing::warn!("property columns kept in memory only: {e}");
        }
    });
}

/// Stored graphs, newest first.
fn graph_dirs(graphs: &Path) -> Vec<PathBuf> {
    // Graph directories only (`g-<ms>`), not ones being deleted.
    let mut dirs: Vec<(u64, PathBuf)> = std::fs::read_dir(graphs)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("meta.json").exists())
        .filter_map(|p| {
            let n = p.file_name()?.to_str()?.to_string();
            crate::history::valid_id(&n).then(|| n[2..].parse::<u64>().ok()).flatten().map(|t| (t, p))
        })
        .collect();
    dirs.sort();
    dirs.into_iter().rev().map(|d| d.1).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn graphs_built_before_1_0() {
        for (by, old) in [
            ("copperhound 0.5.0", true),
            ("copperhound 0.1.0", true),
            ("copperhound 1.0.0", false),
            ("copperhound 1.2.3", false),
            ("copperhound 10.0.0", false),
            ("", false),
            ("something else", false),
        ] {
            assert_eq!(super::built_before_1_0(by), old, "{by}");
        }
    }
}
