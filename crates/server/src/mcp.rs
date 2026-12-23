//! Model Context Protocol server: AI assistants query the graph through
//! read-only tools.
//!
//! `POST /api/v1/mcp` speaks JSON-RPC 2.0 over the MCP *Streamable HTTP*
//! transport, answering every request with a single JSON response (no event
//! streams, no sessions). Clients authenticate like any API client (a
//! personal API token as a bearer token); the endpoint needs the viewer role.
//!
//! Each tool is a call to an existing REST endpoint, made in-process for the
//! same account ([`InternalCall`]), so roles, environment limits and the
//! audit trail apply exactly as for the REST API.
//!
//! `copperhound mcp` ([`stdio_bridge`]) relays stdin/stdout JSON-RPC to the
//! endpoint for clients that only start local (stdio) servers.

use crate::api::St;
use crate::auth::Principal;
use crate::state::AppState;
use std::sync::Arc;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use http_body_util::BodyExt;
use serde_json::{json, Map, Value};
use tower::ServiceExt;

/// Marks an in-process request made for an account that is already
/// authenticated; `require_auth` takes its principal instead of checking
/// credentials. Only server code can attach request extensions.
#[derive(Clone)]
pub struct InternalCall(pub Principal);

/// Protocol revisions understood, newest first.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

/// Largest tool result text returned (characters).
const MAX_TEXT: usize = 100_000;

const INSTRUCTIONS: &str = "CopperHound holds an attack-path graph of Active Directory, Entra ID and related systems. \
Objects (users, groups, computers, GPOs, CAs, Entra users and roles, …) are nodes; edges are rights or relationships an attacker can use \
(MemberOf, AdminTo, GenericAll, HasSession, …). Tier Zero is the set of most privileged objects (domain controllers, Domain Admins, …). \
Use search_objects to find an object and its numeric id, then get_object, get_edges or shortest_path. Node ids change when the graph is rebuilt, \
so look them up again rather than reusing old ones. list_findings and get_finding cover detected misconfigurations; identity_risk ranks accounts; \
run_chql runs a Cypher-like query (MATCH (u:User)-[r:AdminTo]->(c:Computer) RETURN r LIMIT 10).";

fn tool(name: &str, title: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": false},
        "annotations": {"title": title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
    })
}

pub fn tools() -> Vec<Value> {
    let id = json!({"type": "integer", "minimum": 0, "description": "Numeric node id (from search_objects or other results)"});
    vec![
        tool("graph_summary", "Graph summary", "Counts of objects and edges by kind, and when the graph was built.", json!({}), &[]),
        tool(
            "search_objects",
            "Search objects",
            "Find objects by name or object id (substring, case-insensitive). Returns id, objectid, name, kind and flags.",
            json!({
                "query": {"type": "string", "description": "Name or object id to look for"},
                "kind": {"type": "string", "description": "Only this kind, e.g. User, Group, Computer, GPO, AZUser"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            }),
            &["query"],
        ),
        tool(
            "get_object",
            "Get object",
            "An object's properties, flags and edge counts per kind. Give its numeric id or its objectid (SID, GUID).",
            json!({"id": id, "objectid": {"type": "string", "description": "Object id such as S-1-5-21-…-512"}}),
            &[],
        ),
        tool(
            "get_edges",
            "Get edges",
            "An object's outbound (what it can do) or inbound (who can act on it) edges, optionally of one kind.",
            json!({
                "id": id,
                "direction": {"type": "string", "enum": ["out", "in"], "default": "out"},
                "kind": {"type": "string", "description": "Edge kind, e.g. MemberOf, AdminTo, GenericAll"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            }),
            &["id"],
        ),
        tool(
            "shortest_path",
            "Shortest attack path",
            "The shortest attack path from one object to another, or to the nearest Tier Zero object. Objects are numeric ids or exact names.",
            json!({
                "from": {"type": ["integer", "string"], "description": "Start: node id or exact name"},
                "to": {"type": ["integer", "string"], "description": "Target: node id or exact name"},
                "to_tier_zero": {"type": "boolean", "description": "Target the nearest Tier Zero object instead of `to`", "default": false},
            }),
            &["from"],
        ),
        tool(
            "run_chql",
            "Run CHQL query",
            "Run a read-only CHQL (Cypher-like) query, e.g. MATCH (u:User {enabled:true}) WHERE u.hasspn RETURN u.name LIMIT 20. Returns rows, or nodes and edges.",
            json!({
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
            }),
            &["query"],
        ),
        tool(
            "list_findings",
            "List findings",
            "Detected misconfigurations of the current graph with severity, item count and how much Tier Zero exposure fixing them removes.",
            json!({"severity": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Only this severity"}}),
            &[],
        ),
        tool(
            "get_finding",
            "Get finding",
            "One finding: description, impact, remediation, ATT&CK techniques and its items (objects or edges).",
            json!({
                "id": {"type": "string", "description": "Finding id from list_findings, e.g. dcsync-non-tier0"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
            }),
            &["id"],
        ),
        tool(
            "tier_zero_exposure",
            "Tier Zero exposure",
            "How many principals have an attack path to Tier Zero, and the choke-point edges most paths cross.",
            json!({"top": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}}),
            &[],
        ),
        tool(
            "identity_risk",
            "Identity risk",
            "Risk scores (0–100: privilege plus exposure from open findings) of accounts and computers, highest first; or one object's score with its reasons.",
            json!({
                "id": id,
                "band": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Lowest band listed"},
                "kind": {"type": "string", "description": "Only this kind, e.g. User or Computer"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            }),
            &[],
        ),
        tool(
            "detection_coverage",
            "Detection coverage",
            "Which steps on attack paths to Tier Zero the organisation's detections cover (ATT&CK techniques), and how many principals have a silent path.",
            json!({}),
            &[],
        ),
    ]
}

fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn query(pairs: &[(&str, Option<String>)]) -> String {
    let q: Vec<String> = pairs.iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", enc(v)))).collect();
    if q.is_empty() {
        String::new()
    } else {
        format!("?{}", q.join("&"))
    }
}

/// A REST call for `who`, in-process.
async fn forward(st: &Arc<AppState>, who: &Principal, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let app = crate::router(st.clone());
    let bytes = body.map(|b| b.to_string()).unwrap_or_default();
    let Ok(mut req) = Request::builder().method(method).uri(format!("/api/v1{path}")).header(header::CONTENT_TYPE, "application/json").body(Body::from(bytes))
    else {
        return (StatusCode::BAD_REQUEST, json!({"error": "bad request path"}));
    };
    req.extensions_mut().insert(InternalCall(who.clone()));
    let Ok(resp) = app.oneshot(req).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    let v = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, v)
}

/// Tool arguments, checked.
struct Args<'a>(&'a Map<String, Value>);

impl Args<'_> {
    fn str(&self, k: &str) -> Option<String> {
        self.0.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
    }
    fn int(&self, k: &str, max: u64) -> Option<u64> {
        self.0.get(k).and_then(Value::as_u64).map(|n| n.min(max))
    }
    fn req_str(&self, k: &str) -> Result<String, String> {
        self.str(k).ok_or_else(|| format!("'{k}' is required"))
    }
    fn req_id(&self, k: &str) -> Result<u64, String> {
        self.0.get(k).and_then(Value::as_u64).ok_or_else(|| format!("'{k}' must be a node id (a non-negative integer)"))
    }
}

fn trim_findings(v: &Value, severity: Option<&str>) -> Value {
    let list: Vec<Value> = v["findings"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|f| severity.is_none_or(|s| f["severity"] == s))
                .map(|f| {
                    json!({"id": f["id"], "title": f["title"], "severity": f["severity"], "category": f["category"], "count": f["count"],
                           "accepted": !f["accepted"].is_null(), "exposure": f["exposure"]})
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = json!({"snapshot_id": v["snapshot_id"], "open_by_severity": v["summary"], "findings": list});
    // Unknown is not the same as absent: whoever reads the list has to know.
    if v["not_evaluated"].as_array().is_some_and(|a| !a.is_empty()) {
        out["not_evaluated"] = v["not_evaluated"].clone();
    }
    out
}

/// Arguments the tool does not have (a misspelt name would be ignored
/// otherwise); an unknown tool is left to [`run_tool`].
fn unknown_arguments(name: &str, args: &Map<String, Value>) -> Option<String> {
    let tool = tools().into_iter().find(|t| t["name"] == name)?;
    let known = tool["inputSchema"]["properties"].as_object()?;
    let bad: Vec<String> = args.keys().filter(|k| !known.contains_key(*k)).map(|k| format!("'{k}'")).collect();
    if bad.is_empty() {
        return None;
    }
    let has = if known.is_empty() { "takes no arguments".to_string() } else { format!("takes {}", known.keys().map(|k| format!("'{k}'")).collect::<Vec<_>>().join(", ")) };
    Some(format!("unknown argument {}: {name} {has}", bad.join(", ")))
}

/// Run a tool: `Ok((status, result))`, or `Err` for bad arguments.
async fn run_tool(st: &Arc<AppState>, who: &Principal, name: &str, a: &Args<'_>) -> Result<(StatusCode, Value), String> {
    if let Some(e) = unknown_arguments(name, a.0) {
        return Err(e);
    }
    let get = |p: String| async move { forward(st, who, Method::GET, &p, None).await };
    Ok(match name {
        "graph_summary" => get("/stats".into()).await,
        "search_objects" => {
            let q = query(&[("q", Some(a.req_str("query")?)), ("kind", a.str("kind")), ("limit", Some(a.int("limit", 50).unwrap_or(20).to_string()))]);
            get(format!("/search{q}")).await
        }
        "get_object" => {
            let id = match (a.0.get("id").and_then(Value::as_u64), a.str("objectid")) {
                (Some(id), _) => id,
                (None, Some(oid)) => {
                    let (s, v) = forward(st, who, Method::POST, "/nodes/resolve", Some(json!({"objectids": [oid]}))).await;
                    if !s.is_success() {
                        return Ok((s, v));
                    }
                    match v.as_array().and_then(|x| x.first()).and_then(|n| n["id"].as_u64()) {
                        Some(id) => id,
                        None => return Ok((StatusCode::NOT_FOUND, json!({"error": format!("no object with objectid {oid}")}))),
                    }
                }
                (None, None) => return Err("give 'id' or 'objectid'".into()),
            };
            get(format!("/nodes/{id}")).await
        }
        "get_edges" => {
            let id = a.req_id("id")?;
            let dir = match a.str("direction").as_deref() {
                None | Some("out") => "out",
                Some("in") => "in",
                Some(d) => return Err(format!("direction must be out or in, not '{d}'")),
            };
            let q = query(&[("dir", Some(dir.into())), ("kind", a.str("kind")), ("limit", Some(a.int("limit", 200).unwrap_or(50).to_string()))]);
            get(format!("/nodes/{id}/edges{q}")).await
        }
        "shortest_path" => {
            let end = |k: &str| -> Option<Value> {
                match a.0.get(k)? {
                    Value::Number(n) => n.as_u64().map(|n| json!(n)),
                    Value::String(s) if !s.trim().is_empty() => Some(json!(s.trim())),
                    _ => None,
                }
            };
            let from = end("from").ok_or("'from' must be a node id or a name")?;
            let to_t0 = a.0.get("to_tier_zero").and_then(Value::as_bool).unwrap_or(false);
            let to = end("to");
            if !to_t0 && to.is_none() {
                return Err("give 'to' or set 'to_tier_zero'".into());
            }
            let mut body = json!({"from": from, "to_tier0": to_t0});
            if let (Some(to), false) = (to, to_t0) {
                body["to"] = to;
            }
            forward(st, who, Method::POST, "/path", Some(body)).await
        }
        "run_chql" => {
            let body = json!({"query": a.req_str("query")?, "limit": a.int("limit", 1000).unwrap_or(100), "timeout_ms": 30_000});
            forward(st, who, Method::POST, "/query", Some(body)).await
        }
        "list_findings" => {
            let sev = a.str("severity");
            let (s, v) = get("/findings".into()).await;
            if s == StatusCode::OK {
                (s, trim_findings(&v, sev.as_deref()))
            } else {
                (s, v)
            }
        }
        "get_finding" => {
            let id = a.req_str("id")?;
            let q = query(&[("limit", Some(a.int("limit", 200).unwrap_or(25).to_string()))]);
            let (s, mut v) = get(format!("/findings/{}{q}", enc(&id))).await;
            // The drawing data repeats the items; leave it out.
            if let Some(o) = v.as_object_mut() {
                o.remove("graph");
            }
            (s, v)
        }
        "tier_zero_exposure" => get(format!("/tier0?top={}", a.int("top", 50).unwrap_or(10))).await,
        "identity_risk" => match a.0.get("id").and_then(Value::as_u64) {
            Some(id) => get(format!("/nodes/{id}/risk")).await,
            None => {
                let q = query(&[("band", a.str("band")), ("kind", a.str("kind")), ("limit", Some(a.int("limit", 100).unwrap_or(20).to_string()))]);
                get(format!("/identities{q}")).await
            }
        },
        "detection_coverage" => {
            let (s, mut v) = get("/detection".into()).await;
            if let Some(c) = v.get_mut("coverage").and_then(Value::as_object_mut) {
                c.remove("list");
            }
            (s, v)
        }
        _ => return Err(format!("unknown tool '{name}'")),
    })
}

/// A tool result: the response as JSON text; errors (and "still computing")
/// flagged with `isError` so the model can react.
fn tool_result(status: StatusCode, v: Value) -> Value {
    if status == StatusCode::ACCEPTED {
        let p = v["progress"].as_u64().unwrap_or(0);
        return json!({"content": [{"type": "text", "text": format!("The analysis is still running ({p}%). Try again in a few seconds.")}], "isError": true});
    }
    if !status.is_success() {
        let msg = v["error"].as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
        return json!({"content": [{"type": "text", "text": format!("Error {}: {msg}", status.as_u16())}], "isError": true});
    }
    let mut text = serde_json::to_string(&v).unwrap_or_default();
    if text.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n… (truncated: ask for fewer items with limit or a narrower query)");
    }
    json!({"content": [{"type": "text", "text": text}], "isError": false})
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut r = (status, v.to_string()).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

/// Browsers send `Origin`; only the server's own origin may call (DNS
/// rebinding). Non-browser clients send none.
fn origin_ok(h: &HeaderMap) -> bool {
    let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return true };
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let o = origin.split_once("://").map_or(origin, |x| x.1);
    !host.is_empty() && o.eq_ignore_ascii_case(host)
}

/// `POST /api/v1/mcp`.
pub async fn post(State(st): St, Extension(who): Extension<Principal>, headers: HeaderMap, body: Bytes) -> Response {
    if !origin_ok(&headers) {
        return json_response(StatusCode::FORBIDDEN, &rpc_error(&Value::Null, -32600, "origin not allowed"));
    }
    if let Some(v) = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok()) {
        if !PROTOCOL_VERSIONS.contains(&v) {
            return json_response(StatusCode::BAD_REQUEST, &rpc_error(&Value::Null, -32600, format!("unsupported MCP protocol version '{v}'")));
        }
    }
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return json_response(StatusCode::BAD_REQUEST, &rpc_error(&Value::Null, -32700, format!("parse error: {e}"))),
    };
    let Some(obj) = msg.as_object() else {
        return json_response(StatusCode::BAD_REQUEST, &rpc_error(&Value::Null, -32600, "expected one JSON-RPC message (batches are not supported)"));
    };
    let method = obj.get("method").and_then(Value::as_str);
    let Some(id) = obj.get("id").cloned() else {
        // Notifications (and stray responses) need no answer.
        return StatusCode::ACCEPTED.into_response();
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method.is_none() {
        return json_response(StatusCode::BAD_REQUEST, &rpc_error(&id, -32600, "invalid JSON-RPC 2.0 request"));
    }
    let empty = Map::new();
    let params = obj.get("params").and_then(Value::as_object).unwrap_or(&empty);
    let reply = match method.unwrap_or_default() {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            let version = if PROTOCOL_VERSIONS.contains(&asked) { asked } else { PROTOCOL_VERSIONS[0] };
            rpc_result(
                &id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "copperhound", "title": "CopperHound", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => rpc_result(&id, json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").and_then(Value::as_object).unwrap_or(&empty);
            match run_tool(&st, &who, name, &Args(args)).await {
                Ok((s, v)) => rpc_result(&id, tool_result(s, v)),
                Err(e) if e.starts_with("unknown tool") => rpc_error(&id, -32602, e),
                // Bad arguments are reported to the model, which can fix them.
                Err(e) => rpc_result(&id, json!({"content": [{"type": "text", "text": e}], "isError": true})),
            }
        }
        m => rpc_error(&id, -32601, format!("method not found: {m}")),
    };
    json_response(StatusCode::OK, &reply)
}

/// `GET` / `DELETE /api/v1/mcp`: no event stream, no sessions.
pub async fn not_allowed() -> Response {
    let mut r = (StatusCode::METHOD_NOT_ALLOWED, "").into_response();
    r.headers_mut().insert(header::ALLOW, HeaderValue::from_static("POST"));
    r
}

/// Set to `1`: send tokens to `http://` servers on other computers.
pub const ALLOW_HTTP_ENV: &str = "COPPERHOUND_ALLOW_HTTP";

/// The token would cross the network readable by anyone on the way.
fn check_scheme(server: &str, allow_http: bool) -> anyhow::Result<()> {
    if !allow_http && crate::sso::plain_http(server) {
        anyhow::bail!("{server} is not encrypted: the API token could be read on the way. Use https://, or allow it with --allow-http or {ALLOW_HTTP_ENV}=1");
    }
    Ok(())
}

/// [`stdio_bridge_with`], with [`ALLOW_HTTP_ENV`] deciding about `http://`.
pub async fn stdio_bridge(server: &str, token: &str) -> anyhow::Result<()> {
    let allow = std::env::var(ALLOW_HTTP_ENV).ok().and_then(|v| crate::sso::parse_bool(&v)).unwrap_or(false);
    stdio_bridge_with(server, token, allow).await
}

/// Relay JSON-RPC messages between stdin/stdout (one per line) and the MCP
/// endpoint of `server` (`https://host:port`), with `token` as bearer token.
/// `http://` is refused, except to this computer or with `allow_http`.
pub async fn stdio_bridge_with(server: &str, token: &str, allow_http: bool) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    check_scheme(server, allow_http)?;
    crate::tls::install_provider();
    let url = format!("{}/api/v1/mcp", server.trim_end_matches('/'));
    let http = crate::tls::http_client().build()?;
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    let mut version: Option<String> = None;
    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let msg: Option<Value> = serde_json::from_str(line).ok();
        let id = msg.as_ref().and_then(|m| m.get("id")).cloned();
        let mut req = http.post(&url).bearer_auth(token).header("content-type", "application/json").header("accept", "application/json, text/event-stream");
        if let Some(v) = &version {
            req = req.header("mcp-protocol-version", v);
        }
        let reply = match req.body(line.to_string()).send().await {
            Ok(r) if r.status() == StatusCode::ACCEPTED => None,
            Ok(r) => {
                let status = r.status();
                let text = r.text().await.unwrap_or_default();
                match serde_json::from_str::<Value>(&text) {
                    Ok(v) if v.get("jsonrpc").is_some() => {
                        if let Some(pv) = v.pointer("/result/protocolVersion").and_then(Value::as_str) {
                            version = Some(pv.to_string());
                        }
                        Some(v)
                    }
                    _ => id.clone().map(|id| rpc_error(&id, -32603, format!("CopperHound answered {status}: {}", text.chars().take(300).collect::<String>()))),
                }
            }
            Err(e) => id.clone().map(|id| rpc_error(&id, -32603, format!("cannot reach CopperHound: {e}"))),
        };
        if let Some(v) = reply {
            out.write_all(format!("{v}\n").as_bytes()).await?;
            out.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_not_sent_in_the_clear() {
        for ok in ["https://ch.example.com", "http://127.0.0.1:8090", "http://localhost:8090/", "http://[::1]:8090"] {
            assert!(check_scheme(ok, false).is_ok(), "{ok}");
        }
        for bad in ["http://ch.example.com", "HTTP://10.0.0.5:8090", "http://localhost.example.com"] {
            assert!(check_scheme(bad, false).is_err(), "{bad}");
            assert!(check_scheme(bad, true).is_ok(), "{bad}");
        }
    }

    #[test]
    fn findings_that_could_not_be_checked_are_listed() {
        let v = |n: Value| json!({"snapshot_id": "g-1", "summary": {}, "findings": [], "not_evaluated": n});
        let failed = json!([{"id": "kerberoastable", "title": "t", "error": "timeout"}]);
        assert_eq!(trim_findings(&v(failed.clone()), Some("high"))["not_evaluated"], failed);
        assert!(trim_findings(&v(json!([])), None).get("not_evaluated").is_none());
    }

    #[test]
    fn misspelt_arguments_are_named() {
        let args = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(unknown_arguments("get_edges", &args(json!({"id": 1, "direction": "in", "kind": "AdminTo", "limit": 5}))), None);
        let e = unknown_arguments("get_edges", &args(json!({"id": 1, "dir": "in"}))).unwrap();
        assert!(e.contains("'dir'") && e.contains("'direction'"), "{e}");
        assert!(unknown_arguments("graph_summary", &args(json!({"x": 1}))).unwrap().contains("no arguments"));
        assert_eq!(unknown_arguments("nope", &args(json!({"x": 1}))), None);
    }
}
