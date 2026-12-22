//! Each user's fix list (the what-if list of edges, edge kinds and nodes to
//! remove), kept on the server so it follows the user across browsers and
//! sessions. The server stores the web client's JSON as is (up to 8 MiB) in
//! `<data>/fixlists/<hex of the user name>.json`.

use crate::api::{ApiError, St};
use crate::auth::Principal;
use axum::extract::State;
use axum::{Extension, Json};
use serde_json::Value;

/// Room for a finding's 20,000 edges.
pub const MAX_BYTES: usize = 8 << 20;

fn path(st: &crate::state::AppState, user: &str) -> std::path::PathBuf {
    let name: String = user.bytes().map(|b| format!("{b:02x}")).collect();
    st.data_dir.join("fixlists").join(format!("{name}.json"))
}

/// Delete `user`'s list with the account, so a later account of the same
/// name starts empty.
pub fn remove(st: &crate::state::AppState, user: &str) {
    let _ = std::fs::remove_file(path(st, user));
}

/// `GET /me/fixlist`: the stored list, or `null`.
pub async fn get(State(st): St, Extension(who): Extension<Principal>) -> Json<Value> {
    let v = std::fs::read(path(&st, &who.username)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    Json(v)
}

/// `PUT /me/fixlist`: replace the stored list (a JSON object).
pub async fn put(State(st): St, Extension(who): Extension<Principal>, Json(v): Json<Value>) -> Result<Json<Value>, ApiError> {
    if !v.is_object() {
        return Err(ApiError::bad("the fix list must be a JSON object"));
    }
    let bytes = serde_json::to_vec(&v).map_err(|e| ApiError::bad(e.to_string()))?;
    if bytes.len() > MAX_BYTES {
        return Err(ApiError::bad("the fix list is too large (8 MiB at most)"));
    }
    let p = path(&st, &who.username);
    std::fs::create_dir_all(p.parent().expect("has parent")).map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, &p)).map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
    Ok(Json(serde_json::json!({"saved": true})))
}
