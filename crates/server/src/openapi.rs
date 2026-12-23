//! OpenAPI 3.1 description of the HTTP API: `GET /api/v1/openapi.json`
//! (public) and `docs/openapi.json` (a test keeps the file current).
//!
//! Every route the router registers is listed here; a test compares the two.
//! The minimum role of each operation comes from [`crate::api::required_role`]
//! and [`crate::api::uploader_may`], the functions that enforce it. Core
//! objects have full schemas, checked against real responses in the API
//! tests; the rest point to their section of docs/API.md.

use crate::api::{required_role, uploader_may};
use axum::http::Method;
use serde_json::{json, Map, Value};

const DOCS: &str = "https://github.com/BenTheCyberOne/Copperhound/blob/main/docs/API.md";

/// Request or response body.
#[derive(Clone, Copy)]
enum Body {
    Empty,
    /// A JSON object described in docs/API.md.
    Json,
    /// A JSON array described in docs/API.md.
    JsonList,
    /// JSON described in docs/API.md, shape not pinned down here.
    Any,
    /// A component schema.
    Ref(&'static str),
    /// An array of a component schema.
    List(&'static str),
    Multipart,
    /// Raw bytes (zip, PDF, …) with the given media type.
    Bytes(&'static str),
    /// A browser redirect (302).
    Redirect,
}

use Body::*;

struct Op {
    method: &'static str,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    /// Section of docs/API.md.
    anchor: &'static str,
    /// Query parameters: `name` (string) or `name:integer` / `name:boolean`.
    query: &'static [&'static str],
    req: Body,
    resp: Body,
}

// One table row; a struct literal per row would triple the table.
#[allow(clippy::too_many_arguments)]
const fn op(
    method: &'static str,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    anchor: &'static str,
    query: &'static [&'static str],
    req: Body,
    resp: Body,
) -> Op {
    Op { method, path, tag, summary, anchor, query, req, resp }
}

const V1: &str = "/api/v1";

#[rustfmt::skip]
const OPS: &[Op] = &[
    // ---- authentication and own account
    op("POST", "/api/v1/login", "Authentication", "Sign in with a password (and a TOTP code when two-factor sign-in is on)", "authentication", &[], Ref("LoginRequest"), Ref("LoginResponse")),
    op("POST", "/api/v1/logout", "Authentication", "Revoke the bearer session token", "authentication", &[], Empty, Any),
    op("GET", "/api/v1/me", "Account", "The signed-in account, its role and permissions", "own-account-and-api-tokens", &[], Empty, Json),
    op("PUT", "/api/v1/me/password", "Account", "Change the own password (signs out other sessions)", "own-account-and-api-tokens", &[], Json, Any),
    op("GET", "/api/v1/me/mfa", "Account", "Two-factor sign-in status", "two-factor-sign-in-totp", &[], Empty, Json),
    op("POST", "/api/v1/me/mfa/setup", "Account", "Start two-factor setup: secret and otpauth URI", "two-factor-sign-in-totp", &[], Json, Any),
    op("POST", "/api/v1/me/mfa/enable", "Account", "Confirm a TOTP code to turn two-factor sign-in on; returns recovery codes", "two-factor-sign-in-totp", &[], Json, Any),
    op("POST", "/api/v1/me/mfa/disable", "Account", "Turn two-factor sign-in off", "two-factor-sign-in-totp", &[], Json, Any),
    op("GET", "/api/v1/me/tokens", "Account", "Own personal API tokens", "own-account-and-api-tokens", &[], Empty, Ref("Tokens")),
    op("POST", "/api/v1/me/tokens", "Account", "Create a personal API token (shown once)", "own-account-and-api-tokens", &[], Json, Any),
    op("DELETE", "/api/v1/me/tokens/{id}", "Account", "Revoke an own API token", "own-account-and-api-tokens", &[], Empty, Any),
    op("GET", "/api/v1/me/fixlist", "Account", "Own fix list (what-if edges, kinds and nodes), or null", "own-account-and-api-tokens", &[], Empty, Any),
    op("PUT", "/api/v1/me/fixlist", "Account", "Replace the own fix list (a JSON object, 1 MiB at most)", "own-account-and-api-tokens", &[], Json, Any),
    // ---- users and audit (admin)
    op("GET", "/api/v1/users", "Users", "List accounts", "users-admin", &[], Empty, Json),
    op("POST", "/api/v1/users", "Users", "Create an account", "users-admin", &[], Json, Any),
    op("PUT", "/api/v1/users/{name}", "Users", "Change an account's role, password, scope or state", "users-admin", &[], Json, Any),
    op("DELETE", "/api/v1/users/{name}", "Users", "Delete an account", "users-admin", &[], Empty, Any),
    op("DELETE", "/api/v1/users/{name}/tokens/{id}", "Users", "Revoke another account's API token", "users-admin", &[], Empty, Any),
    op("DELETE", "/api/v1/users/{name}/mfa", "Users", "Reset another account's two-factor sign-in", "two-factor-sign-in-totp", &[], Empty, Any),
    op("GET", "/api/v1/audit", "Users", "Audit log, newest first", "audit-log-admin", &["limit:integer", "before", "user", "action", "level"], Empty, Json),
    // ---- server state
    op("GET", "/api/v1/health", "Server", "Liveness, graph generation, version and limits", "health-and-statistics", &[], Empty, Ref("Health")),
    op("GET", "/api/v1/ready", "Server", "Readiness: 200 on the active instance, 503 on a standby", "health-and-statistics", &[], Empty, Json),
    op("GET", "/api/v1/stats", "Server", "Node and edge counts of the loaded graph", "health-and-statistics", &[], Empty, Ref("Stats")),
    op("GET", "/api/v1/settings", "Server", "Server settings (watch folder, ingest, analysis)", "settings-and-watch-folder-admin", &[], Empty, Json),
    op("PUT", "/api/v1/settings", "Server", "Change server settings", "settings-and-watch-folder-admin", &[], Json, Any),
    op("GET", "/api/v1/retention", "Server", "Retention settings and what the next pass would remove", "retention-admin", &[], Empty, Json),
    op("POST", "/api/v1/retention/run", "Server", "Run a retention pass now", "retention-admin", &[], Empty, Any),
    op("GET", "/api/v1/backup", "Server", "Download a backup zip of configuration and history", "backup-and-restore-admin", &["uploads:boolean", "tls:boolean"], Empty, Bytes("application/zip")),
    op("POST", "/api/v1/restore", "Server", "Stage a backup to apply at the next start", "backup-and-restore-admin", &[], Multipart, Any),
    op("POST", "/api/v1/database/clear", "Server", "Permanently delete stored data (confirm required)", "database-management-admin", &[], Json, Any),
    op("POST", "/api/v1/database/demo", "Server", "Load made-up demo data into an empty server", "database-management-admin", &[], Empty, Json),
    op("GET", "/api/v1/updates", "Server", "Result of the optional check for newer releases", "update-check", &[], Empty, Json),
    op("POST", "/api/v1/updates/check", "Server", "Check for a newer release now", "update-check", &[], Empty, Json),
    // ---- data in
    op("POST", "/api/v1/upload", "Data", "Upload collector files (multipart field `files`)", "upload-ingest-and-jobs", &[], Multipart, Any),
    op("GET", "/api/v1/uploads", "Data", "Uploaded files and whether each is in the loaded graph", "upload-ingest-and-jobs", &[], Empty, JsonList),
    op("DELETE", "/api/v1/uploads/{name}", "Data", "Delete an upload", "upload-ingest-and-jobs", &[], Empty, Any),
    op("POST", "/api/v1/ingest", "Data", "Rebuild the graph from all uploads, then swap it in", "upload-ingest-and-jobs", &[], Empty, Ref("JobStarted")),
    op("GET", "/api/v1/jobs", "Data", "Ingest jobs, newest first", "upload-ingest-and-jobs", &[], Empty, List("Job")),
    op("GET", "/api/v1/jobs/{id}", "Data", "One ingest job", "upload-ingest-and-jobs", &[], Empty, Ref("Job")),
    op("GET", "/api/v1/sources", "Data", "Input files and zip entries of the loaded graph", "collection-aware-merging-and-sources", &[], Empty, Json),
    op("GET", "/api/v1/environments", "Data", "AD domains and Entra tenants in the graph", "environments-scope-by-domain--tenant", &[], Empty, JsonList),
    op("GET", "/api/v1/quality", "Data", "Coverage and freshness per domain and tenant, and findings the data can't support", "data-quality", &[], Empty, Ref("Quality")),
    op("GET", "/api/v1/agent/targets", "Data", "Computers the session agent should poll", "agent-sessions-and-local-groups", &[], Empty, Json),
    op("POST", "/api/v1/agent/upload", "Data", "Upload a session agent result and start an ingest", "agent-sessions-and-local-groups", &[], Json, Any),
    // ---- collectors (admin)
    op("GET", "/api/v1/collectors", "Collectors", "Registered collector clients", "collector-clients-admin", &[], Empty, JsonList),
    op("POST", "/api/v1/collectors", "Collectors", "Register a collector client (creates an upload-only account)", "collector-clients-admin", &[], Json, Any),
    op("DELETE", "/api/v1/collectors/{id}", "Collectors", "Remove a collector client", "collector-clients-admin", &[], Empty, Any),
    op("GET", "/api/v1/collect/ldap", "Collectors", "Built-in LDAP collection targets", "built-in-ldap-collector-admin", &[], Empty, JsonList),
    op("PUT", "/api/v1/collect/ldap", "Collectors", "Add or change an LDAP collection target", "built-in-ldap-collector-admin", &[], Json, Any),
    op("DELETE", "/api/v1/collect/ldap/{id}", "Collectors", "Remove an LDAP collection target", "built-in-ldap-collector-admin", &[], Empty, Any),
    op("POST", "/api/v1/collect/ldap/{id}/run", "Collectors", "Collect from an LDAP target now", "built-in-ldap-collector-admin", &[], Empty, Any),
    op("POST", "/api/v1/collect/ldap/{id}/test", "Collectors", "Test connection and credentials of an LDAP target", "built-in-ldap-collector-admin", &[], Empty, Any),
    op("GET", "/api/v1/collect/entra", "Collectors", "Entra (Conditional Access, consent) collection tenants", "entra-collector-admin", &[], Empty, JsonList),
    op("PUT", "/api/v1/collect/entra", "Collectors", "Add or change an Entra tenant", "entra-collector-admin", &[], Json, Any),
    op("DELETE", "/api/v1/collect/entra/{id}", "Collectors", "Remove an Entra tenant", "entra-collector-admin", &[], Empty, Any),
    op("POST", "/api/v1/collect/entra/{id}/run", "Collectors", "Collect from an Entra tenant now", "entra-collector-admin", &[], Empty, Any),
    op("POST", "/api/v1/collect/entra/{id}/test", "Collectors", "Test sign-in and permissions of an Entra tenant", "entra-collector-admin", &[], Empty, Any),
    // ---- graph
    op("GET", "/api/v1/search", "Graph", "Find objects by name or object id", "search", &["q", "kind", "limit:integer", "env"], Empty, List("Node")),
    op("GET", "/api/v1/nodes", "Graph", "Nodes by id (`ids=1,2,3`)", "nodes", &["ids"], Empty, List("Node")),
    op("GET", "/api/v1/nodes/{id}", "Graph", "One node with its properties", "nodes", &[], Empty, Json),
    op("GET", "/api/v1/nodes/{id}/edges", "Graph", "A node's edges, one direction and kind at a time", "nodes", &["dir", "kind", "offset:integer", "limit:integer", "all_edges:boolean"], Empty, Ref("GraphResult")),
    op("POST", "/api/v1/nodes/{id}/marks", "Graph", "Mark a node owned or Tier Zero", "nodes", &[], Json, Ref("Node")),
    op("POST", "/api/v1/nodes/resolve", "Graph", "Nodes by object id", "nodes", &[], Json, List("Node")),
    op("POST", "/api/v1/nodes/filter", "Graph", "Nodes matching a property filter", "property-filters", &[], Json, Any),
    op("GET", "/api/v1/columns", "Graph", "Property columns and their types", "property-filters", &[], Empty, Json),
    op("POST", "/api/v1/subgraph", "Graph", "These nodes and every edge among them", "nodes", &[], Json, Ref("GraphResult")),
    op("GET", "/api/v1/node-kinds", "Graph", "Node kinds with counts", "node-and-edge-kinds", &[], Empty, JsonList),
    op("GET", "/api/v1/edge-kinds", "Graph", "Edge kinds, traversability and counts", "node-and-edge-kinds", &[], Empty, JsonList),
    op("GET", "/api/v1/edges/composition", "Graph", "What a derived edge is made of", "edge-composition", &["src:integer", "dst:integer", "kind"], Empty, Json),
    op("GET", "/api/v1/edges/session", "Graph", "First and last seen, sources and logon types of a session edge", "edge-composition", &["src:integer", "dst:integer"], Empty, Json),
    op("POST", "/api/v1/path", "Graph", "Shortest (or cheapest) attack path", "shortest-paths", &[], Ref("PathRequest"), Ref("GraphResult")),
    op("GET", "/api/v1/path-costs", "Graph", "Edge costs used by least-effort and stealthiest paths", "path-costs", &[], Empty, Json),
    op("PUT", "/api/v1/path-costs", "Graph", "Change edge costs", "path-costs", &[], Json, Any),
    op("GET", "/api/v1/tier0", "Graph", "Tier Zero exposure and choke points", "tier-zero-exposure-and-choke-points", &["env", "limit:integer"], Empty, Json),
    op("GET", "/api/v1/tier0/cheapest", "Graph", "Cheapest paths to Tier Zero", "path-costs", &["profile", "limit:integer"], Empty, Json),
    op("GET", "/api/v1/network", "Graph", "Network conduits (segmentation between zones)", "network-conduits", &[], Empty, Json),
    op("PUT", "/api/v1/network", "Graph", "Replace the network conduits", "network-conduits", &[], Json, Any),
    op("DELETE", "/api/v1/network", "Graph", "Remove the network conduits", "network-conduits", &[], Empty, Any),
    op("GET", "/api/v1/network/exposure", "Graph", "Exposure with network conduits applied", "network-conduits", &["zone"], Empty, Json),
    op("GET", "/api/v1/kind-styles", "Graph", "Icons and colours of node kinds", "node-kind-styles", &[], Empty, Json),
    op("PUT", "/api/v1/kind-styles", "Graph", "Change node kind styles", "node-kind-styles", &[], Json, Any),
    op("GET", "/api/v1/extensions", "Graph", "Installed OpenGraph extension schemas", "extension-schemas", &[], Empty, Json),
    op("PUT", "/api/v1/extensions", "Graph", "Install or replace an extension schema", "extension-schemas", &[], Json, Any),
    op("GET", "/api/v1/extensions/{name}", "Graph", "One extension schema", "extension-schemas", &[], Empty, Json),
    op("DELETE", "/api/v1/extensions/{name}", "Graph", "Remove an extension schema", "extension-schemas", &[], Empty, Any),
    // ---- CHQL
    op("POST", "/api/v1/query", "Queries", "Run a CHQL (Cypher dialect) query", "chql-queries", &[], Ref("QueryRequest"), Ref("GraphResult")),
    op("DELETE", "/api/v1/query/{id}", "Queries", "Cancel a running query by its client-chosen id", "chql-queries", &[], Empty, Any),
    op("POST", "/api/v1/query/compare", "Queries", "Compare a query's results between a past graph and the current one", "past-snapshots", &[], Json, Json),
    op("GET", "/api/v1/history/graphs", "Queries", "Kept graphs (current and past snapshots) that queries can run against", "past-snapshots", &[], Empty, Json),
    op("GET", "/api/v1/queries", "Queries", "Prebuilt queries", "prebuilt-queries", &[], Empty, JsonList),
    op("GET", "/api/v1/saved-queries", "Queries", "Saved custom queries", "saved-custom-queries", &[], Empty, List("SavedQuery")),
    op("POST", "/api/v1/saved-queries", "Queries", "Save a query", "saved-custom-queries", &[], Json, Ref("SavedQuery")),
    op("PUT", "/api/v1/saved-queries/{id}", "Queries", "Change a saved query", "saved-custom-queries", &[], Json, Ref("SavedQuery")),
    op("DELETE", "/api/v1/saved-queries/{id}", "Queries", "Delete a saved query", "saved-custom-queries", &[], Empty, Any),
    // ---- findings
    op("GET", "/api/v1/findings", "Findings", "Findings of the current snapshot with their impact", "findings", &["env"], Empty, Ref("Findings")),
    op("GET", "/api/v1/findings/{id}", "Findings", "One finding with its items", "findings", &["offset:integer", "limit:integer", "env"], Empty, Json),
    op("GET", "/api/v1/findings-involving", "Findings", "Findings that involve a node", "findings", &["node:integer"], Empty, JsonList),
    op("GET", "/api/v1/findings/{id}/history", "Findings", "A finding's count across snapshots", "finding-history", &[], Empty, Json),
    op("GET", "/api/v1/findings/accepted", "Findings", "Accepted risks, active and expired", "risk-acceptance", &[], Empty, JsonList),
    op("PUT", "/api/v1/findings/{id}/acceptance", "Findings", "Accept a finding as a risk", "risk-acceptance", &[], Json, Any),
    op("DELETE", "/api/v1/findings/{id}/acceptance", "Findings", "Revoke a risk acceptance", "risk-acceptance", &[], Empty, Any),
    // ---- zones
    op("GET", "/api/v1/zones", "Zones", "Privilege zones", "zones-privilege-zones", &[], Empty, List("Zone")),
    op("POST", "/api/v1/zones", "Zones", "Create a zone from a CHQL selector and hand-picked objects", "zones-privilege-zones", &[], Json, Ref("Zone")),
    op("PUT", "/api/v1/zones/{id}", "Zones", "Change a zone", "zones-privilege-zones", &[], Json, Ref("Zone")),
    op("DELETE", "/api/v1/zones/{id}", "Zones", "Delete a zone", "zones-privilege-zones", &[], Empty, Any),
    op("GET", "/api/v1/zones/{id}/members", "Zones", "A zone's members", "zones-privilege-zones", &["offset:integer", "limit:integer"], Empty, Json),
    op("PUT", "/api/v1/zones/{id}/weight", "Zones", "Set a zone's weight in cross-zone plans", "zones-privilege-zones", &[], Json, Any),
    op("POST", "/api/v1/zones/{id}/objects", "Zones", "Add or remove hand-picked objects", "zones-privilege-zones", &[], Json, Any),
    op("GET", "/api/v1/zones/{id}/review", "Zones", "Certification state of a zone's members", "zone-review", &[], Empty, Json),
    op("POST", "/api/v1/zones/{id}/review", "Zones", "Certify, revoke or reset members", "zone-review", &[], Json, Any),
    op("GET", "/api/v1/zones/{id}/exposure", "Zones", "Exposure and choke points toward a zone", "zones-privilege-zones", &[], Empty, Json),
    op("GET", "/api/v1/zones/{id}/levers", "Zones", "Kinds of access whose removal cuts the most exposure", "zones-privilege-zones", &[], Empty, Json),
    op("POST", "/api/v1/zones/membership", "Zones", "Zones each node belongs to", "zones-privilege-zones", &[], Json, Any),
    // ---- remediation
    op("POST", "/api/v1/simulate", "Remediation", "What-if: exposure after removing edges or objects", "what-if-simulation", &[], Json, Any),
    op("POST", "/api/v1/remediation-plan", "Remediation", "Fixes that cut the most principals off a target", "remediation-planner", &[], Json, Any),
    op("POST", "/api/v1/remediation/commands", "Remediation", "PowerShell / Graph commands for a fix list", "remediation-hand-off-commands-and-tickets", &[], Json, Any),
    op("GET", "/api/v1/tickets", "Remediation", "Tickets created from fixes", "remediation-hand-off-commands-and-tickets", &[], Empty, JsonList),
    op("POST", "/api/v1/tickets", "Remediation", "Create a ticket in Jira or ServiceNow", "remediation-hand-off-commands-and-tickets", &[], Json, Any),
    op("GET", "/api/v1/tickets/targets", "Remediation", "Ticketing targets", "remediation-hand-off-commands-and-tickets", &[], Empty, JsonList),
    op("PUT", "/api/v1/tickets/targets", "Remediation", "Replace the ticketing targets", "remediation-hand-off-commands-and-tickets", &[], Json, Any),
    op("POST", "/api/v1/tickets/targets/{id}/test", "Remediation", "Test a ticketing target", "remediation-hand-off-commands-and-tickets", &[], Empty, Any),
    // ---- posture and reports
    op("GET", "/api/v1/posture", "Posture", "Posture history: grade, exposure and findings per snapshot", "posture", &["env"], Empty, JsonList),
    op("GET", "/api/v1/posture/diff", "Posture", "What changed between two snapshots", "posture", &["from", "to", "env"], Empty, Json),
    op("DELETE", "/api/v1/posture/{id}", "Posture", "Delete a posture snapshot", "posture", &[], Empty, Any),
    op("GET", "/api/v1/compliance", "Posture", "Hygiene score and CIS Controls v8 / NIST SP 800-53 / ANSSI control status", "compliance", &["env"], Empty, Json),
    op("GET", "/api/v1/identities", "Findings", "Identity risk scores, highest first: privilege plus exposure from open findings (202 while findings compute)", "identity-risk-scores", &["kind", "band", "q", "env", "offset:integer", "limit:integer"], Empty, Json),
    op("GET", "/api/v1/nodes/{id}/risk", "Findings", "One identity's risk score, rank and the factors behind it", "identity-risk-scores", &[], Empty, Json),
    op("GET", "/api/v1/detection", "Findings", "Detection coverage of attack paths to Tier Zero: silent paths, edge kinds and their ATT&CK techniques", "detection-coverage", &[], Empty, Json),
    op("PUT", "/api/v1/detection/coverage", "Findings", "Set the ATT&CK techniques your detections cover (Navigator layer or technique ids)", "detection-coverage", &[], Json, Json),
    op("DELETE", "/api/v1/detection/coverage", "Findings", "Clear the detection coverage", "detection-coverage", &[], Empty, Json),
    op("GET", "/api/v1/detection/export", "Findings", "Purple-team test plan (CSV or JSON) or ATT&CK Navigator layer of the attack paths", "detection-coverage", &["format"], Empty, Bytes("text/csv")),
    op("POST", "/api/v1/mcp", "Integrations", "Model Context Protocol (Streamable HTTP, JSON-RPC 2.0): read-only tools for AI assistants", "mcp-server-for-ai-assistants", &[], Any, Any),
    op("GET", "/api/v1/mcp", "Integrations", "Not supported (no event stream): 405", "mcp-server-for-ai-assistants", &[], Empty, Empty),
    op("GET", "/api/v1/tiers", "Posture", "Computers and enabled accounts per tier (Tier Zero, Tier 1 servers, Tier 2 workstations)", "tiers", &[], Empty, Json),
    op("GET", "/api/v1/pqc", "Posture", "CA keys against the NIST IR 8547 post-quantum deadlines", "posture", &[], Empty, Json),
    op("GET", "/api/v1/report", "Posture", "Assessment report (HTML, PDF, Markdown or CSV; full or executive)", "reports", &["format", "kind", "title", "plan_steps:integer", "items:integer", "download:boolean", "env"], Empty, Bytes("text/html")),
    // ---- notifications, schedules, alerts (admin)
    op("GET", "/api/v1/notify/channels", "Notifications", "Notification channels (webhook, Slack, Teams, email)", "notification-channels-admin", &[], Empty, Json),
    op("PUT", "/api/v1/notify/channels", "Notifications", "Replace the notification channels", "notification-channels-admin", &[], Json, Any),
    op("POST", "/api/v1/notify/channels/{id}/test", "Notifications", "Send a test message", "notification-channels-admin", &[], Empty, Any),
    op("GET", "/api/v1/schedules", "Notifications", "Scheduled reports", "scheduled-reports-admin", &[], Empty, Json),
    op("POST", "/api/v1/schedules", "Notifications", "Create a scheduled report", "scheduled-reports-admin", &[], Json, Any),
    op("PUT", "/api/v1/schedules/{id}", "Notifications", "Change a scheduled report", "scheduled-reports-admin", &[], Json, Any),
    op("DELETE", "/api/v1/schedules/{id}", "Notifications", "Delete a scheduled report", "scheduled-reports-admin", &[], Empty, Any),
    op("POST", "/api/v1/schedules/{id}/run", "Notifications", "Run a scheduled report now", "scheduled-reports-admin", &[], Empty, Any),
    op("GET", "/api/v1/alerts/rules", "Notifications", "Change alert rules", "change-alerts", &[], Empty, Json),
    op("PUT", "/api/v1/alerts/rules", "Notifications", "Change the alert rules", "change-alerts", &[], Json, Any),
    op("GET", "/api/v1/alerts", "Notifications", "Alert history", "change-alerts", &[], Empty, Json),
    // ---- SIEM (admin)
    op("GET", "/api/v1/siem", "SIEM", "SIEM export destinations and queue state", "siem-export-admin", &[], Empty, Json),
    op("PUT", "/api/v1/siem", "SIEM", "Replace the SIEM destinations", "siem-export-admin", &[], Json, Any),
    op("GET", "/api/v1/siem/events", "SIEM", "Recent exported events", "siem-export-admin", &[], Empty, Json),
    op("POST", "/api/v1/siem/destinations/{id}/test", "SIEM", "Send a test event", "siem-export-admin", &[], Empty, Any),
    op("POST", "/api/v1/siem/destinations/{id}/skip", "SIEM", "Drop a destination's queued backlog", "siem-export-admin", &[], Empty, Any),
    // ---- single sign-on and provisioning
    op("GET", "/api/v1/auth/providers", "Single sign-on", "Sign-in options for the login page", "sign-in-providers", &[], Empty, Json),
    op("GET", "/api/v1/auth/oidc/login", "Single sign-on", "Start OpenID Connect sign-in (redirects to the provider)", "openid-connect", &["next"], Empty, Redirect),
    op("GET", "/api/v1/auth/oidc/callback", "Single sign-on", "OpenID Connect redirect target", "openid-connect", &["code", "state"], Empty, Redirect),
    op("POST", "/api/v1/auth/oidc/exchange", "Single sign-on", "Exchange a one-time code for a session token", "openid-connect", &[], Json, Ref("LoginResponse")),
    op("GET", "/api/v1/settings/sso", "Single sign-on", "OpenID Connect configuration", "oidc-configuration-admin", &[], Empty, Json),
    op("PUT", "/api/v1/settings/sso", "Single sign-on", "Change the OpenID Connect configuration", "oidc-configuration-admin", &[], Json, Any),
    op("POST", "/api/v1/settings/sso/test", "Single sign-on", "Test the provider's discovery document", "oidc-configuration-admin", &[], Json, Any),
    op("GET", "/api/v1/auth/saml/login", "Single sign-on", "Start SAML sign-in (redirects to the identity provider)", "saml-20", &["next"], Empty, Redirect),
    op("POST", "/api/v1/auth/saml/acs", "Single sign-on", "SAML assertion consumer service", "saml-20", &[], Bytes("application/x-www-form-urlencoded"), Redirect),
    op("GET", "/api/v1/auth/saml/metadata", "Single sign-on", "Service provider metadata", "saml-20", &[], Empty, Bytes("application/samlmetadata+xml")),
    op("GET", "/api/v1/settings/saml", "Single sign-on", "SAML configuration", "saml-20", &[], Empty, Json),
    op("PUT", "/api/v1/settings/saml", "Single sign-on", "Change the SAML configuration", "saml-20", &[], Json, Any),
    op("GET", "/api/v1/scim", "Provisioning", "SCIM provisioning settings", "scim-provisioning", &[], Empty, Json),
    op("PUT", "/api/v1/scim", "Provisioning", "Change SCIM provisioning settings", "scim-provisioning", &[], Json, Any),
    op("POST", "/api/v1/scim/token", "Provisioning", "Issue a new SCIM bearer token (shown once)", "scim-provisioning", &[], Empty, Any),
    op("GET", "/scim/v2/Users", "SCIM 2.0", "List provisioned users", "scim-provisioning", &["filter", "startIndex:integer", "count:integer"], Empty, Json),
    op("POST", "/scim/v2/Users", "SCIM 2.0", "Provision a user", "scim-provisioning", &[], Json, Any),
    op("GET", "/scim/v2/Users/{id}", "SCIM 2.0", "One provisioned user", "scim-provisioning", &[], Empty, Json),
    op("PUT", "/scim/v2/Users/{id}", "SCIM 2.0", "Replace a provisioned user", "scim-provisioning", &[], Json, Any),
    op("PATCH", "/scim/v2/Users/{id}", "SCIM 2.0", "Patch a provisioned user (active, role)", "scim-provisioning", &[], Json, Any),
    op("DELETE", "/scim/v2/Users/{id}", "SCIM 2.0", "Deprovision a user", "scim-provisioning", &[], Empty, Empty),
    op("GET", "/scim/v2/Groups", "SCIM 2.0", "Groups (always empty: roles come from user attributes)", "scim-provisioning", &[], Empty, Json),
    op("POST", "/scim/v2/Groups", "SCIM 2.0", "Not supported (501)", "scim-provisioning", &[], Json, Any),
    op("GET", "/scim/v2/Groups/{id}", "SCIM 2.0", "Not supported (501)", "scim-provisioning", &[], Empty, Json),
    op("PUT", "/scim/v2/Groups/{id}", "SCIM 2.0", "Not supported (501)", "scim-provisioning", &[], Json, Any),
    op("PATCH", "/scim/v2/Groups/{id}", "SCIM 2.0", "Not supported (501)", "scim-provisioning", &[], Json, Any),
    op("DELETE", "/scim/v2/Groups/{id}", "SCIM 2.0", "Not supported (501)", "scim-provisioning", &[], Empty, Any),
    op("GET", "/scim/v2/ServiceProviderConfig", "SCIM 2.0", "SCIM capabilities", "scim-provisioning", &[], Empty, Json),
    op("GET", "/scim/v2/ResourceTypes", "SCIM 2.0", "SCIM resource types", "scim-provisioning", &[], Empty, Json),
    // ---- BloodHound-compatible subset
    op("POST", "/api/v2/login", "BloodHound compatibility", "BloodHound-style sign-in", "8-bloodhound-compatible-api-apiv2", &[], Json, Any),
    op("GET", "/api/v2/file-upload", "BloodHound compatibility", "Upload jobs", "8-bloodhound-compatible-api-apiv2", &[], Empty, Json),
    op("POST", "/api/v2/file-upload/start", "BloodHound compatibility", "Start an upload job", "8-bloodhound-compatible-api-apiv2", &[], Empty, Any),
    op("POST", "/api/v2/file-upload/{id}", "BloodHound compatibility", "Add a file (JSON or zip body) to an upload job", "8-bloodhound-compatible-api-apiv2", &[], Bytes("application/json"), Any),
    op("POST", "/api/v2/file-upload/{id}/end", "BloodHound compatibility", "Finish an upload job and start an ingest", "8-bloodhound-compatible-api-apiv2", &[], Empty, Any),
    op("POST", "/api/v2/custom-nodes", "BloodHound compatibility", "BloodHound custom node icons", "node-kind-styles", &[], Json, Any),
    op("PUT", "/api/v2/extensions", "BloodHound compatibility", "BloodHound-style extension schema upload", "extension-schemas", &[], Json, Any),
    op("GET", "/api/v1/openapi.json", "Server", "This OpenAPI description", "openapi", &[], Empty, Json),
];

/// Routes that need no credentials.
fn public(path: &str) -> bool {
    let p = path.strip_prefix(V1).unwrap_or(path);
    matches!(p, "/health" | "/ready" | "/login" | "/openapi.json" | "/api/v2/login") || p.starts_with("/auth/")
}

fn body(b: Body) -> Option<Value> {
    let schema = |s: Value| json!({"content": {"application/json": {"schema": s}}});
    Some(match b {
        Empty => return None,
        Json => schema(json!({"type": "object"})),
        Any => schema(json!({})),
        JsonList => schema(json!({"type": "array", "items": {"type": "object"}})),
        Ref(name) => schema(json!({"$ref": format!("#/components/schemas/{name}")})),
        List(name) => schema(json!({"type": "array", "items": {"$ref": format!("#/components/schemas/{name}")}})),
        Multipart => json!({"content": {"multipart/form-data": {"schema": {"type": "object"}}}}),
        Bytes(media) => json!({"content": {media: {"schema": {"type": "string", "format": "binary"}}}}),
        Redirect => return None,
    })
}

fn operation(o: &Op) -> Value {
    let method = Method::from_bytes(o.method.as_bytes()).expect("valid method");
    let mut params: Vec<Value> = o
        .path
        .split('/')
        .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
        .collect();
    for q in o.query {
        let (name, ty) = q.split_once(':').unwrap_or((q, "string"));
        params.push(json!({"name": name, "in": "query", "required": false, "schema": {"type": ty}}));
    }
    let mut v = json!({
        "tags": [o.tag],
        "summary": o.summary,
        "operationId": operation_id(o),
        "externalDocs": {"url": format!("{DOCS}#{}", o.anchor)},
    });
    if !params.is_empty() {
        v["parameters"] = json!(params);
    }
    if let Some(b) = body(o.req) {
        v["requestBody"] = b;
    }
    let mut responses = Map::new();
    match o.resp {
        Redirect => {
            responses.insert("302".into(), json!({"description": "Redirect"}));
        }
        Empty => {
            responses.insert("204".into(), json!({"description": "No content"}));
        }
        r => {
            let mut ok = json!({"description": "OK"});
            if let Some(b) = body(r) {
                ok.as_object_mut().unwrap().extend(b.as_object().unwrap().clone());
            }
            responses.insert("200".into(), ok);
        }
    }
    let error = json!({"description": "Error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}});
    responses.insert("4XX".into(), error.clone());
    responses.insert("default".into(), error);
    v["responses"] = Value::Object(responses);

    if o.path.starts_with("/scim/v2") {
        v["security"] = json!([{"scimToken": []}]);
    } else if public(o.path) {
        v["security"] = json!([]);
    } else {
        let template = o.path;
        let role = required_role(&method, template);
        v["x-min-role"] = json!(role.as_str());
        if uploader_may(&method, template) {
            v["x-uploader"] = json!(true);
        }
    }
    v
}

fn operation_id(o: &Op) -> String {
    let mut id = o.method.to_ascii_lowercase();
    for seg in o.path.trim_start_matches(V1).split(['/', '-', '.']).filter(|s| !s.is_empty()) {
        let s = seg.trim_start_matches('{').trim_end_matches('}');
        let by = seg.starts_with('{');
        if by {
            id.push_str("By");
        }
        let mut c = s.chars();
        if let Some(f) = c.next() {
            id.extend(f.to_uppercase());
            id.push_str(c.as_str());
        }
    }
    id
}

fn schemas() -> Value {
    let nullable = |t: &str| json!({"type": [t, "null"]});
    let mut m = Map::new();
    m.insert("Error".into(), json!({"type": "object", "required": ["error"], "properties": {
            "error": {"type": "string"},
            "position": nullable("integer"),
            "code": {"type": "string"},
            "mfa_required": {"type": "boolean"}}}));
    m.insert("LoginRequest".into(), json!({"type": "object", "required": ["username", "password"], "properties": {
            "username": {"type": "string"}, "password": {"type": "string"},
            "otp": {"type": "string", "description": "TOTP or recovery code, when two-factor sign-in is on"}}}));
    m.insert("LoginResponse".into(), json!({"type": "object", "required": ["token", "username", "role"], "properties": {
            "token": {"type": "string"}, "username": {"type": "string"}, "role": {"$ref": "#/components/schemas/Role"}}}));
    m.insert("Role".into(), json!({"type": "string", "enum": ["uploader", "viewer", "analyst", "admin"]}));
    m.insert("Health".into(), json!({"type": "object", "required": ["status", "graph_loaded", "generation", "version", "limits"], "properties": {
            "status": {"type": "string"}, "graph_loaded": {"type": "boolean"},
            "generation": {"type": "integer", "minimum": 0}, "snapshot_id": nullable("string"),
            "version": {"type": "string"}, "limits": {"type": "object"}}}));
    m.insert("Stats".into(), json!({"type": "object", "required": ["nodes", "edges", "tier0", "owned", "node_kinds", "edge_kinds", "generation"], "properties": {
            "nodes": {"type": "integer"}, "edges": {"type": "integer"}, "tier0": {"type": "integer"}, "owned": {"type": "integer"},
            "node_kinds": {"type": "object", "additionalProperties": {"type": "integer"}},
            "edge_kinds": {"type": "object", "additionalProperties": {"type": "integer"}},
            "loaded_at": nullable("string"), "generation": {"type": "integer"}, "snapshot_id": {"type": "string"}}}));
    m.insert("Node".into(), json!({"type": "object", "required": ["id", "objectid", "name", "kind"], "properties": {
            "id": {"type": "integer", "description": "Valid within one graph generation"},
            "objectid": {"type": "string"}, "name": {"type": "string"}, "kind": {"type": "string"},
            "tier0": {"type": "boolean"}, "owned": {"type": "boolean"}, "enabled": nullable("boolean")}}));
    m.insert("Edge".into(), json!({"type": "object", "required": ["src", "dst", "kind"], "properties": {
            "src": {"type": "integer"}, "dst": {"type": "integer"}, "kind": {"type": "string"}}}));
    m.insert("GraphResult".into(), json!({"type": "object", "required": ["nodes", "edges", "truncated"], "properties": {
            "nodes": {"type": "array", "items": {"$ref": "#/components/schemas/Node"}},
            "edges": {"type": "array", "items": {"$ref": "#/components/schemas/Edge"}},
            "columns": {"type": "array", "items": {"type": "string"}},
            "rows": {"type": "array", "items": {"type": "array"}},
            "paths": {"type": "array", "items": {"type": "array", "items": {"type": "integer"}}},
            "truncated": {"type": "boolean"}, "elapsed_ms": {"type": "number"}, "generation": {"type": "integer"}}}));
    m.insert("QueryRequest".into(), json!({"type": "object", "required": ["query"], "properties": {
            "query": {"type": "string", "description": "CHQL; see docs/CHQL.md"},
            "limit": {"type": "integer"}, "timeout_ms": {"type": "integer"},
            "query_id": {"type": "string", "maxLength": 64},
            "snapshot": {"type": "string", "description": "Run against a kept past graph (GET /history/graphs)"}}}));
    m.insert("PathRequest".into(), json!({"type": "object", "required": ["from"], "properties": {
            "from": {"type": ["integer", "string"]}, "to": {"type": ["integer", "string", "null"]},
            "to_tier0": {"type": "boolean"}, "to_zone": nullable("string"),
            "exclude": {"type": "array", "items": {"type": "string"}},
            "all_edges": {"type": "boolean"}, "all": {"type": "boolean"},
            "cost": {"type": "string", "enum": ["effort", "stealth"]},
            "session_max_age_days": {"type": "integer"}}}));
    m.insert("JobStarted".into(), json!({"type": "object", "required": ["job_id"], "properties": {"job_id": {"type": "string"}}}));
    m.insert("Job".into(), json!({"type": "object", "required": ["id", "state", "created_at"], "properties": {
            "id": {"type": "string"},
            "state": {"type": "string", "enum": ["queued", "running", "done", "failed"]},
            "created_at": {"type": "string"}, "started_at": nullable("string"), "finished_at": nullable("string"),
            "message": nullable("string"), "phase": {"type": "string"}, "percent": {"type": "number"},
            "trigger": {"type": "string"}, "report": {"type": ["object", "null"]}}}));
    m.insert("Severity".into(), json!({"type": "string", "enum": ["critical", "high", "medium", "low"]}));
    m.insert("Finding".into(), json!({"type": "object", "required": ["id", "title", "severity", "category", "kind", "count"], "properties": {
            "id": {"type": "string"}, "title": {"type": "string"}, "severity": {"$ref": "#/components/schemas/Severity"},
            "category": {"type": "string"}, "kind": {"type": "string", "enum": ["edges", "nodes"]},
            "count": {"type": "integer"}, "exposure": {"type": ["object", "null"]},
            "description": {"type": "string"}, "impact": {"type": "string"}, "remediation": {"type": "string"},
            "mitre": {"type": "array", "items": {"type": "string"}}, "query": {"type": "string"},
            "accepted": {"type": ["object", "null"]}}}));
    m.insert("Findings".into(), json!({"type": "object", "required": ["status", "snapshot_id", "summary", "findings"], "properties": {
            "status": {"type": "string"}, "snapshot_id": {"type": "string"}, "computed_ms": {"type": "number"},
            "summary": {"type": "object", "additionalProperties": {"type": "integer"}},
            "summary_all": {"type": "object"}, "accepted_count": {"type": "integer"},
            "findings": {"type": "array", "items": {"$ref": "#/components/schemas/Finding"}}}}));
    m.insert("SavedQuery".into(), json!({"type": "object", "required": ["id", "name", "query"], "properties": {
            "id": {"type": "string"}, "name": {"type": "string"}, "category": {"type": "string"},
            "description": {"type": "string"}, "query": {"type": "string"},
            "created_at": {"type": "string"}, "updated_at": {"type": "string"}}}));
    m.insert("Zone".into(), json!({"type": "object", "required": ["id", "name", "selector", "builtin", "member_count"], "properties": {
            "id": {"type": "string"}, "name": {"type": "string"}, "description": {"type": "string"},
            "selector": {"type": "string"}, "color": {"type": "string"}, "builtin": {"type": "boolean"},
            "member_count": {"type": "integer"}, "weight": {"type": "integer"},
            "objects": {"type": "array", "items": {"type": "string"}}}}));
    m.insert("Token".into(), json!({"type": "object", "required": ["id", "name", "prefix", "created_at"], "properties": {
            "id": {"type": "string"}, "name": {"type": "string"}, "prefix": {"type": "string"},
            "created_at": {"type": "string"}, "expires_at": nullable("string"), "last_used": nullable("string")}}));
    m.insert("Tokens".into(), json!({"type": "object", "required": ["tokens"], "properties": {
            "tokens": {"type": "array", "items": {"$ref": "#/components/schemas/Token"}}}}));
    m.insert("Quality".into(), json!({"type": "object", "required": ["domains", "tenants"], "properties": {
            "domains": {"type": "array", "items": {"type": "object"}},
            "tenants": {"type": "array", "items": {"type": "object"}},
            "unknown_objects": {"type": "integer"},
            "advice": {"type": "object", "additionalProperties": {"type": "string"}},
            "not_checked": {"type": "array", "items": {"type": "object", "required": ["source", "label", "how", "findings"], "properties": {
                "source": {"type": "string"}, "label": {"type": "string"}, "how": {"type": "string"},
                "findings": {"type": "array", "items": {"type": "object", "required": ["id", "title", "severity"], "properties": {
                    "id": {"type": "string"}, "title": {"type": "string"}, "severity": {"$ref": "#/components/schemas/Severity"}}}}}}}}}));
    Value::Object(m)
}

fn tag_description(tag: &str) -> &'static str {
    match tag {
        "Authentication" => "Sign in and out.",
        "Account" => "The signed-in account: password, two-factor sign-in and API tokens.",
        "Users" => "Accounts and the audit log (admin).",
        "Server" => "Health, settings, retention, backup and restore.",
        "Data" => "Uploads, ingest jobs, sources and data quality.",
        "Collectors" => "Built-in LDAP and Entra collection, and collector clients (admin).",
        "Graph" => "Nodes, edges, search, paths, Tier Zero and kinds.",
        "Queries" => "CHQL queries, prebuilt and saved.",
        "Findings" => "Findings, their history and risk acceptance.",
        "Zones" => "Privilege zones and their review.",
        "Remediation" => "What-if simulation, the remediation planner and hand-off.",
        "Posture" => "Posture history, post-quantum readiness and reports.",
        "Notifications" => "Channels, scheduled reports and change alerts.",
        "SIEM" => "Export of events to a SIEM (admin).",
        "Integrations" => "The MCP server for AI assistants.",
        "Single sign-on" => "OpenID Connect and SAML 2.0.",
        "Provisioning" => "SCIM provisioning settings (admin).",
        "SCIM 2.0" => "SCIM 2.0 endpoints for identity providers.",
        "BloodHound compatibility" => "The /api/v2 subset existing BloodHound upload jobs use.",
        _ => "",
    }
}

/// The OpenAPI document.
pub fn spec() -> Value {
    let mut paths = Map::new();
    for o in OPS {
        let entry = paths.entry(o.path.to_string()).or_insert_with(|| json!({}));
        entry[o.method.to_ascii_lowercase()] = operation(o);
    }
    let mut tags: Vec<&str> = Vec::new();
    for o in OPS {
        if !tags.contains(&o.tag) {
            tags.push(o.tag);
        }
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "CopperHound API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Attack path analysis for Active Directory and Entra ID. Authenticate with `POST /api/v1/login` \
                or a personal API token (`cht_…`) as a bearer token. `x-min-role` is the lowest role allowed to call an \
                operation; `x-uploader` marks the ones upload-only accounts may use. Bodies typed as plain objects are \
                described in docs/API.md (each operation links its section).",
            "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"},
        },
        "externalDocs": {"url": DOCS},
        "servers": [{"url": "/"}],
        "tags": tags.iter().map(|t| json!({"name": t, "description": tag_description(t)})).collect::<Vec<_>>(),
        "paths": paths,
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer", "description": "Session token from /login or SSO, or a personal API token (cht_…)."},
                "scimToken": {"type": "http", "scheme": "bearer", "description": "SCIM token from POST /api/v1/scim/token."},
            },
            "schemas": schemas(),
        },
        "security": [{"bearer": []}],
    })
}

/// `GET /api/v1/openapi.json` (public).
pub async fn serve() -> axum::Json<Value> {
    static SPEC: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    axum::Json(SPEC.get_or_init(spec).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (method, path) of every route registered in the source, parsed from
    /// the `.route(...)` calls: the router itself can't list its routes.
    fn registered() -> Vec<(String, String)> {
        let src = |f: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(f)).unwrap();
        let routes = |text: &str, prefix: &str| -> Vec<(String, String)> {
            let mut out = Vec::new();
            for (at, _) in text.match_indices(".route(") {
                let rest = &text[at + ".route(".len()..];
                let rest = rest.trim_start();
                let Some(lit) = rest.strip_prefix('"') else { continue };
                let path = &lit[..lit.find('"').unwrap()];
                // The handler chain runs to the parenthesis closing `.route(`.
                let chain_start = &lit[path.len() + 1..];
                let mut depth = 1;
                let mut end = chain_start.len();
                for (i, ch) in chain_start.char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = i;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let chain = &chain_start[..end];
                for m in ["get", "post", "put", "delete", "patch"] {
                    let call = format!("{m}(");
                    for (i, _) in chain.match_indices(&call) {
                        let before = chain[..i].chars().last();
                        if before.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) {
                            out.push((m.to_ascii_uppercase(), format!("{prefix}{path}")));
                        }
                    }
                }
            }
            out
        };
        let lib = src("lib.rs");
        let body = &lib[lib.find("pub fn router").unwrap()..lib.find("let mut app = Router::new()").unwrap()];
        let (v1, v2) = body.split_at(body.find("let v2_authed").unwrap());
        let mut all = routes(v1, "/api/v1");
        all.extend(routes(v2, "/api/v2"));
        all.extend(routes(&src("sso.rs"), "/api/v1"));
        all.extend(routes(&src("saml.rs"), "/api/v1"));
        let scim = src("scim.rs");
        let scim = &scim[scim.find("pub fn routes").unwrap()..];
        all.extend(routes(&scim[..scim.find("\n}\n").unwrap()], "/scim/v2"));
        all.sort();
        all
    }

    #[test]
    fn every_route_is_described_and_nothing_else() {
        let reg = registered();
        assert!(reg.len() > 150, "route parsing broke: {} routes", reg.len());
        let mut described: Vec<(String, String)> = OPS.iter().map(|o| (o.method.to_string(), o.path.to_string())).collect();
        described.sort();
        let dup = described.windows(2).find(|w| w[0] == w[1]);
        assert!(dup.is_none(), "described twice: {dup:?}");
        let missing: Vec<_> = reg.iter().filter(|r| !described.contains(r)).collect();
        let extra: Vec<_> = described.iter().filter(|d| !reg.contains(d)).collect();
        assert!(missing.is_empty() && extra.is_empty(), "not described: {missing:?}\nnot routed: {extra:?}");
    }

    #[test]
    fn roles_follow_enforcement() {
        let s = spec();
        let op = |m: &str, p: &str| s["paths"][p][m].clone();
        assert_eq!(op("get", "/api/v1/stats")["x-min-role"], "viewer");
        assert_eq!(op("post", "/api/v1/query")["x-min-role"], "viewer");
        assert_eq!(op("post", "/api/v1/zones")["x-min-role"], "analyst");
        assert_eq!(op("get", "/api/v1/users")["x-min-role"], "admin");
        assert_eq!(op("post", "/api/v1/upload")["x-uploader"], true);
        assert_eq!(op("get", "/api/v1/health")["security"], json!([]));
        assert_eq!(op("get", "/scim/v2/Users")["security"], json!([{"scimToken": []}]));
        assert_eq!(op("get", "/api/v1/nodes/{id}")["parameters"][0]["name"], "id");
        // Every tag is described.
        assert!(s["tags"].as_array().unwrap().iter().all(|t| !t["description"].as_str().unwrap().is_empty()), "{}", s["tags"]);
        // Operation ids are unique.
        let mut ids: Vec<String> = OPS.iter().map(operation_id).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
    }

    /// docs/openapi.json is the generated document; regenerate with
    /// `UPDATE_OPENAPI=1 cargo test -p ch-server --lib openapi`.
    #[test]
    fn docs_copy_is_current() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi.json");
        let want = serde_json::to_string_pretty(&spec()).unwrap() + "\n";
        if std::env::var_os("UPDATE_OPENAPI").is_some() {
            std::fs::write(&path, &want).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        assert!(have == want, "docs/openapi.json is out of date: run UPDATE_OPENAPI=1 cargo test -p ch-server --lib openapi");
    }
}
