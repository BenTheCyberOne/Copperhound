//! OpenGraph extension schemas: what a collector for another system (SCCM,
//! SQL Server, GitHub, …) emits, in the format collectors publish for
//! BloodHound's `PUT /api/v2/extensions` (`schema`, `node_kinds`,
//! `relationship_kinds`).
//!
//! An installed schema
//! * sets which of its relationship kinds are attack paths: custom kinds and
//!   the SCCM / MSSQL kinds only, never AD or Entra ones (their
//!   traversability is fixed by CopperHound);
//! * gives its node kinds a colour (kind styles), unless one is already set;
//! * describes its kinds (`/edge-kinds` help for custom relationship kinds).
//!
//! Installed with `PUT /extensions` (or BloodHound's `PUT /api/v2/extensions`,
//! so collectors' own upload instructions work) or by uploading the schema
//! file with the data. Stored in `<data>/extensions.json`, keyed by schema
//! name; installing a schema of the same name replaces it.

use crate::api::{ApiError, St};
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, State};
use axum::Json;
use ch_ingest::opengraph::ExtensionSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installed {
    #[serde(flatten)]
    pub schema: ExtensionSchema,
    pub installed_at: String,
    /// `api` or `upload`.
    pub source: String,
}

pub type Extensions = BTreeMap<String, Installed>;

const MAX_EXTENSIONS: usize = 100;
const MAX_KINDS: usize = 2000;

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("extensions.json")
}

pub fn load(st: &AppState) -> Extensions {
    load_json(&path(st))
}

/// Edge kinds a schema may make traversable or not.
fn may_set(kind: &str) -> bool {
    matches!(ch_model::edge_category(kind), "Custom" | "SCCM" | "MSSQL")
}

/// Traversability set by the installed schemas, by kind name. Schemas are
/// applied in name order, so a later name wins a conflict.
pub fn overrides(ext: &Extensions) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for x in ext.values() {
        for r in &x.schema.relationship_kinds {
            if let Some(t) = r.is_traversable.filter(|_| may_set(&r.name)) {
                out.insert(r.name.clone(), t);
            }
        }
    }
    out
}

/// Apply the installed schemas' traversability to a graph being installed.
pub fn apply(st: &AppState, g: &mut ch_store::Graph) {
    for (name, t) in overrides(&load(st)) {
        if let Some(k) = g.edge_kind_id(&name) {
            g.set_traversable(k, t);
        }
    }
}

/// Description of a kind from an installed schema (node or relationship).
pub fn descriptions(ext: &Extensions) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for x in ext.values() {
        let nodes = x.schema.node_kinds.iter().map(|k| (&k.name, &k.description));
        let rels = x.schema.relationship_kinds.iter().map(|k| (&k.name, &k.description));
        for (n, d) in nodes.chain(rels) {
            if !d.trim().is_empty() {
                out.insert(n.clone(), d.trim().to_string());
            }
        }
    }
    out
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ' | '(' | ')'))
}

fn validate(x: &ExtensionSchema) -> Result<(), ApiError> {
    let name = x.schema.name.trim();
    if !valid_name(name) {
        return Err(ApiError::bad("schema.name is required: 1-100 letters, digits, spaces or _ - . ( )"));
    }
    if x.node_kinds.len() > MAX_KINDS || x.relationship_kinds.len() > MAX_KINDS {
        return Err(ApiError::bad(format!("at most {MAX_KINDS} node kinds and {MAX_KINDS} relationship kinds")));
    }
    let kinds = x.node_kinds.iter().map(|k| k.name.as_str()).chain(x.relationship_kinds.iter().map(|k| k.name.as_str()));
    if let Some(k) = kinds.clone().find(|k| k.is_empty() || k.len() > 100 || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        return Err(ApiError::bad(format!("invalid kind name {k:?}: 1-100 letters, digits, _ or -")));
    }
    let texts = x.node_kinds.iter().flat_map(|k| [&k.display_name, &k.description, &k.icon, &k.color]).chain(x.relationship_kinds.iter().map(|k| &k.description));
    if texts.into_iter().any(|t| t.len() > 4000) {
        return Err(ApiError::bad("descriptions are limited to 4000 characters"));
    }
    if [&x.schema.display_name, &x.schema.version, &x.schema.namespace].iter().any(|t| t.len() > 200) {
        return Err(ApiError::bad("schema display_name, version and namespace are limited to 200 characters"));
    }
    Ok(())
}

fn summary(name: &str, x: &Installed, ignored: &[String]) -> Value {
    let rels = &x.schema.relationship_kinds;
    json!({
        "name": name,
        "display_name": x.schema.schema.display_name,
        "version": x.schema.schema.version,
        "installed_at": x.installed_at,
        "source": x.source,
        "node_kinds": x.schema.node_kinds.len(),
        "relationship_kinds": rels.len(),
        "traversable": rels.iter().filter(|r| r.is_traversable == Some(true) && may_set(&r.name)).count(),
        "not_traversable": rels.iter().filter(|r| r.is_traversable == Some(false) && may_set(&r.name)).count(),
        // Kinds whose traversability CopperHound keeps (AD and Entra).
        "ignored": ignored,
    })
}

fn ignored(x: &ExtensionSchema) -> Vec<String> {
    x.relationship_kinds.iter().filter(|r| r.is_traversable.is_some() && !may_set(&r.name)).map(|r| r.name.clone()).collect()
}

/// Install (or replace) a schema. Returns its summary and whether attack-path
/// traversability changed (the graph must be reloaded).
pub fn install(st: &AppState, mut x: ExtensionSchema, source: &str) -> Result<(Value, bool), ApiError> {
    x.schema.name = x.schema.name.trim().to_string();
    validate(&x)?;
    let _g = st.extensions_lock.lock();
    let mut ext = load(st);
    let before = overrides(&ext);
    let name = x.schema.name.clone();
    if !ext.contains_key(&name) && ext.len() >= MAX_EXTENSIONS {
        return Err(ApiError::bad(format!("at most {MAX_EXTENSIONS} extensions")));
    }
    // Colours for kinds without one, so imported data looks as the collector intends.
    let mut styles = crate::kindstyle::load(st);
    let mut styled = false;
    for k in &x.node_kinds {
        let c = k.color.trim().to_ascii_lowercase();
        if crate::kindstyle::valid_color(&c) && styles.get(&k.name).is_none_or(|s| s.color.is_none()) && styles.len() < 500 {
            let e = styles.entry(k.name.clone()).or_default();
            e.color = Some(c);
            if !k.icon.trim().is_empty() && k.icon.len() <= 64 {
                e.icon_name = Some(k.icon.trim().to_string());
            }
            styled = true;
        }
    }
    let ign = ignored(&x);
    let entry = Installed { schema: x, installed_at: now_rfc3339(), source: source.to_string() };
    ext.insert(name.clone(), entry);
    store_json(&path(st), &ext)?;
    if styled {
        store_json(&st.data_dir.join("kind_styles.json"), &styles)?;
    }
    let changed = overrides(&ext) != before;
    Ok((summary(&name, &ext[&name], &ign), changed))
}

/// Install the schemas found among uploaded files; messages for the ingest
/// report. Called before the new graph is installed, so they apply to it.
pub fn install_uploaded(st: &AppState, schemas: &[ExtensionSchema]) -> Vec<String> {
    schemas
        .iter()
        .map(|x| match install(st, x.clone(), "upload") {
            Ok(_) => format!("installed extension schema {}", x.schema.name.trim()),
            Err(e) => format!("extension schema {:?} not installed: {}", x.schema.name, e.message()),
        })
        .collect()
}

fn reload_if(st: &Arc<AppState>, changed: bool) {
    if changed {
        let st = st.clone();
        std::thread::spawn(move || crate::dbadmin::reload_graph(&st));
    }
}

// ------------------------------------------------------------------- API

/// `GET /extensions`
pub async fn list(State(st): St) -> Json<Value> {
    let ext = load(&st);
    Json(json!({"extensions": ext.iter().map(|(n, x)| summary(n, x, &ignored(&x.schema))).collect::<Vec<_>>()}))
}

/// `GET /extensions/{name}`: the schema as installed.
pub async fn get_one(State(st): St, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let ext = load(&st);
    let x = ext.get(&name).ok_or_else(|| ApiError::not_found("no such extension"))?;
    Ok(Json(json!(x)))
}

/// `PUT /extensions` (body: the schema file).
pub async fn put(State(st): St, Json(x): Json<ExtensionSchema>) -> Result<Json<Value>, ApiError> {
    let (v, changed) = install(&st, x, "api")?;
    reload_if(&st, changed);
    Ok(Json(json!({"extension": v, "reanalysing": changed})))
}

/// BloodHound's `PUT /api/v2/extensions`.
pub async fn bh_put(State(st): St, Json(x): Json<ExtensionSchema>) -> Result<Json<Value>, ApiError> {
    let (v, changed) = install(&st, x, "api")?;
    reload_if(&st, changed);
    Ok(Json(json!({"data": v})))
}

/// `DELETE /extensions/{name}`: kind styles it set are kept.
pub async fn delete(State(st): St, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let changed = {
        let _g = st.extensions_lock.lock();
        let mut ext = load(&st);
        let before = overrides(&ext);
        if ext.remove(&name).is_none() {
            return Err(ApiError::not_found("no such extension"));
        }
        store_json(&path(&st), &ext)?;
        overrides(&ext) != before
    };
    reload_if(&st, changed);
    Ok(Json(json!({"deleted": name, "reanalysing": changed})))
}
