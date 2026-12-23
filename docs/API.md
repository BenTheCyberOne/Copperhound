# CopperHound REST API (v1)

The web UI (served from `/`) is built on this API, and scripts can use it too. Paths are relative to
`/api/v1` unless they start with `/api/v2`. Bodies are JSON unless stated otherwise.

## Contents

1. [Overview and conventions](#1-overview-and-conventions)
   - [Authentication](#authentication) · [Signed requests (CH-HMAC)](#signed-requests-ch-hmac) · [Roles](#roles) · [Errors and status codes](#errors-and-status-codes) · [Graph generations and snapshots](#graph-generations-and-snapshots) · [Common objects](#common-objects) · [Endpoint index](#endpoint-index) · [OpenAPI](#openapi)
2. [Graph and data](#2-graph-and-data)
   - [Health and statistics](#health-and-statistics) · [Upload, ingest and jobs](#upload-ingest-and-jobs) · [Collection-aware merging and sources](#collection-aware-merging-and-sources) · [Environments](#environments-scope-by-domain--tenant) · [Nodes](#nodes) · [Search](#search) · [Property filters](#property-filters) · [Node and edge kinds](#node-and-edge-kinds) · [Edge composition](#edge-composition)
3. [Paths and queries](#3-paths-and-queries)
   - [Shortest paths](#shortest-paths) · [CHQL queries](#chql-queries) · [Past snapshots](#past-snapshots) · [CHQL language summary](#chql-language-summary) · [Prebuilt queries](#prebuilt-queries) · [Saved queries](#saved-custom-queries)
4. [Risk analysis](#4-risk-analysis)
   - [Background analysis](#background-analysis) · [Tier Zero exposure and choke points](#tier-zero-exposure-and-choke-points) · [Findings](#findings) · [Finding history](#finding-history) · [Risk acceptance](#risk-acceptance) · [Identity risk scores](#identity-risk-scores) · [Detection coverage](#detection-coverage) · [Zones](#zones-privilege-zones) · [Zone review](#zone-review) · [What-if simulation](#what-if-simulation) · [Remediation planner](#remediation-planner) · [Remediation hand-off](#remediation-hand-off-commands-and-tickets) · [Posture](#posture) · [Data quality](#data-quality)
5. [Reports, notifications, schedules and alerts](#5-reports-notifications-schedules-and-alerts)
   - [Reports](#reports) · [Notification channels](#notification-channels-admin) · [Scheduled reports](#scheduled-reports-admin) · [Change alerts](#change-alerts) · [MCP server for AI assistants](#mcp-server-for-ai-assistants)
6. [Administration](#6-administration)
   - [Own account and API tokens](#own-account-and-api-tokens) · [Two-factor sign-in](#two-factor-sign-in-totp) · [Users](#users-admin) · [Audit log](#audit-log-admin) · [Settings and watch folder](#settings-and-watch-folder-admin) · [Retention](#retention-admin) · [Built-in LDAP collector](#built-in-ldap-collector-admin) · [Entra collector](#entra-collector-admin) · [Collector clients](#collector-clients-admin) · [Node kind styles](#node-kind-styles) · [Extension schemas](#extension-schemas) · [Network conduits](#network-conduits) · [Backup and restore](#backup-and-restore-admin) · [Database management](#database-management-admin)
7. [Single sign-on](#7-single-sign-on)
   - [Sign-in providers](#sign-in-providers) · [OpenID Connect](#openid-connect) · [SSO accounts](#sso-accounts) · [OIDC configuration](#oidc-configuration-admin) · [SAML 2.0](#saml-20) · [Break-glass](#break-glass-when-may-the-built-in-admin-use-its-password) · [SSO audit actions](#sso-audit-actions) · [SCIM provisioning](#scim-provisioning)
8. [BloodHound-compatible API (`/api/v2`)](#8-bloodhound-compatible-api-apiv2)
9. [Environment variables](#9-environment-variables)

## Quick start

Sign in, create an API token for scripts, upload collector output, rebuild the graph and ask
questions. Uses `curl` and `jq`; the demo data comes from
[`scripts/demo_data.py`](../scripts/demo_data.py) (fabricated).

```sh
CH=http://127.0.0.1:8090/api/v1

# 1. Sign in, then create a personal API token (shown once; store it in your secret manager).
SESSION=$(curl -s -X POST "$CH/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}' | jq -r .token)
TOKEN=$(curl -s -X POST "$CH/me/tokens" -H "Authorization: Bearer $SESSION" \
  -H 'Content-Type: application/json' -d '{"name":"ci","expires_days":90}' | jq -r .token)
AUTH="Authorization: Bearer $TOKEN"

# 2. Upload collector output (.zip / .json / .ldif …) and rebuild the graph.
curl -s -H "$AUTH" -F "files=@hollowbrook.zip" "$CH/upload"
JOB=$(curl -s -X POST -H "$AUTH" "$CH/ingest" | jq -r .job_id)
until curl -s -H "$AUTH" "$CH/jobs/$JOB" | jq -e '.state == "done" or .state == "failed"' >/dev/null; do sleep 2; done

# 3. Shortest path from a principal to the nearest Tier Zero object.
curl -s -X POST -H "$AUTH" -H 'Content-Type: application/json' "$CH/path" \
  -d '{"from":"SVC_WEB@HOLLOWBROOK.LOCAL","to_tier0":true}' | jq '[.edges[].kind]'
# → ["AllowedToDelegate","HasSession","MemberOf"]

# 4. A CHQL query with table output.
curl -s -X POST -H "$AUTH" -H 'Content-Type: application/json' "$CH/query" \
  -d '{"query":"MATCH (u:User {hasspn:true, enabled:true}) RETURN u.name","limit":100}' | jq -c .rows

# 5. Findings, Tier Zero exposure and a Markdown report.
curl -s -H "$AUTH" "$CH/findings" | jq '.findings[] | {severity, title, count}'
curl -s -H "$AUTH" "$CH/tier0" | jq '{exposed_principals, total_principals}'
curl -s -H "$AUTH" "$CH/report?format=md" -o report.md
```

---

## 1. Overview and conventions

### Authentication

`POST /login` `{"username":"admin","password":"...","otp"?:"123456"}` →
`{"token":"...","username":"admin","role":"admin"}`.

Every other endpoint except `/health`, `/ready`, `/login` and the single sign-on endpoints under `/auth/`
(see [Single sign-on](#7-single-sign-on)) requires authentication; missing/invalid credentials →
`401 {"error":"unauthorized"}`. Three ways to authenticate a request:

- `Authorization: Bearer <session token>` — a session token from `/login` or from SSO. It expires after 12 h
  without use, and 7 days after sign-in at the latest (`COPPERHOUND_SESSION_MAX_HOURS`).
- `Authorization: Bearer cht_…` — a personal API token (see [Own account and API tokens](#own-account-and-api-tokens)).
- `Authorization: CH-HMAC <token id>` — a request signed with an API token, without sending the token (see [Signed requests](#signed-requests-ch-hmac)).

The `/api/v2` compatibility API also accepts BloodHound's `bhesignature` request signing (see
[section 8](#8-bloodhound-compatible-api-apiv2)).

`POST /logout` revokes the bearer token → `{}`. Five failed logins lock the account for 5 minutes (`429`).
Accounts with two-factor sign-in enabled answer `401 {"error":"two-factor code required","mfa_required":true}`
until `otp` (a TOTP code or a recovery code) is sent with the password; see
[Two-factor sign-in](#two-factor-sign-in-totp). Wrong codes count towards the lockout. When single sign-on
policy refuses password sign-in for an account, `/login` returns `403` (see [Sign-in providers](#sign-in-providers)).

The built-in `admin` password comes from `COPPERHOUND_ADMIN_PASSWORD` (authoritative when set); if unset a
random one is generated at first start and written to `<data>/admin_password`; the log says where the file
is, not what is in it. On Unix only the server's account can read the file; on Windows it has the data
directory's permissions. The file is deleted when the password is changed.

Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and
`Content-Security-Policy: frame-ancestors 'self'`: other sites cannot show CopperHound in a frame.

### Signed requests (CH-HMAC)

A client can sign each request with an API token instead of sending it: the token never crosses the wire,
the request cannot be altered, and each signature is accepted once within ±5 minutes, also across a restart
(used signatures are kept in `<data>/signed_requests.log` until they expire).

```
Authorization:       CH-HMAC <token id>
X-CH-Date:           2026-11-10T12:00:00Z
X-CH-Content-SHA256: <hex SHA-256 of the body>   (or UNSIGNED-PAYLOAD; bodies over 16 MiB must use it)
X-CH-Signature:      base64(HMAC-SHA256(SHA-256(token), METHOD "\n" PATH?QUERY "\n" X-CH-Date "\n" X-CH-Content-SHA256))
```

```python
import base64, datetime, hashlib, hmac, requests
TOKEN, TOKEN_ID, BASE = "cht_…", "<id from /me/tokens>", "https://copperhound.example.com"
def call(method, path, body=b""):
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    content = hashlib.sha256(body).hexdigest()
    msg = f"{method}\n{path}\n{date}\n{content}".encode()
    sig = base64.b64encode(hmac.new(hashlib.sha256(TOKEN.encode()).digest(), msg, hashlib.sha256).digest()).decode()
    return requests.request(method, BASE + path, data=body, headers={
        "Authorization": f"CH-HMAC {TOKEN_ID}", "X-CH-Date": date,
        "X-CH-Content-SHA256": content, "X-CH-Signature": sig, "Content-Type": "application/json"})
print(call("GET", "/api/v1/stats").json())
```

The HMAC key is the token's stored SHA-256, so a copy of `users.json` is enough to sign requests (as with
BloodHound's HMAC keys); bearer use of the token is not exposed by that file.

### Roles

Roles are resolved on every request, so changes apply immediately. Roles are ordered
`viewer` < `analyst` < `admin`; `uploader` is a separate, restricted role.

| Role | Can |
|---|---|
| `uploader` | upload-only (collector service accounts): `POST /upload`, `POST /ingest`, `GET /uploads`, `GET /jobs`, `GET /jobs/{id}`, the `/api/v2/file-upload…` endpoints, `/logout` and own account (`/me…`, incl. API tokens); nothing else, not even reads of the graph. The web UI shows only an upload page. Anything else → `403 {"error":"upload-only accounts may only upload files and start an ingest"}`. |
| `viewer` | every `GET` except the admin-only ones below (and `GET /alerts`, analyst), plus read-only analysis that takes a request body: `POST /query`, `POST /query/compare`, `DELETE /query/{id}`, `/path`, `/subgraph`, `/nodes/resolve`, `/nodes/filter`, `/simulate`, `/remediation-plan`, `/zones/membership`, `/report`, `/remediation/commands`; own account (`/me…`) and `/logout` |
| `analyst` | viewer + every other change not listed under admin: marks, saved queries, zones and zone review, uploads (`POST /upload`, `DELETE /uploads/{name}`), ingest, risk acceptance, creating tickets (`POST /tickets`), alert history (`GET /alerts`) |
| `admin` | analyst + `/users…`, `/audit`, `/settings…` (including `/settings/sso` and `/settings/saml`), `/database/…`, `/collectors…`, `/collect/…`, `/backup`, `/restore`, `POST /updates/check`, `/notify/…`, `/schedules…`, `/alerts/rules`, `DELETE /posture/{id}`, changing or testing `/tickets/targets`, `PUT /kind-styles`, `POST /api/v2/custom-nodes`, changing `/extensions` and `PUT /api/v2/extensions` |

Too low → `403 {"error":"this action requires the analyst role"}` (and a `denied` audit entry).
`GET /me` returns `permissions: {analyse, upload, modify, admin}` so a client can adapt its UI.

### Errors and status codes

Non-2xx responses: `{"error":"human readable message"}`. Unknown endpoints → `404 {"error":"no such endpoint"}`.

| Status | When |
|---|---|
| `202 {"status":"computing","progress":0-100}` | analysis endpoints while background analysis runs (see [Background analysis](#background-analysis)) |
| `400` | invalid request. Query syntax / semantic errors: `{"error":"...","position": <byte offset or null>,"code":"syntax"\|"semantic"}` |
| `401` | missing/invalid credentials, or two-factor code required |
| `403` | role too low, or policy refused |
| `404` | unknown object / endpoint |
| `408 {"error":"...","code":"timeout"}` | query timed out |
| `409` | conflict, e.g. a cancelled query (`{"error":"...","code":"cancelled"}`), a schedule already running, or an ingest job running during database clear (and an ingest asked for while data is being cleared) |
| `429` | account locked after failed logins |
| `500` | internal error, also from analysis endpoints when the analysis itself stopped with an error (the message says why; rebuild the graph to try again) |
| `503` | `/login`: too many sign-ins at once; try again in a moment |

### Graph generations and snapshots

`/health` and `/stats` include `"generation": <u64>` (0 = no graph). It changes every time a new graph is
installed; node `id`s are only valid within one generation. `/path`, `/query` and `/subgraph` responses also
include `"generation"`.

Every snapshot (installed graph) has a stable string `snapshot_id` (also in `/health` and `/stats` as
`"snapshot_id"`). Posture history, findings and alerts refer to snapshots by this id.

### Common objects

**Node**
```json
{"id": 123, "objectid": "S-1-5-21-...-1104", "name": "ALICE@CORP.LOCAL", "kind": "User",
 "tier0": false, "owned": false, "enabled": true}
```
`id` is an integer, valid only within one [generation](#graph-generations-and-snapshots). `kind` is one of:
`User Group Computer Domain GPO OU Container CertTemplate EnterpriseCA RootCA AIACA
NTAuthStore IssuancePolicy AZTenant AZUser AZGroup AZApp AZServicePrincipal AZDevice
AZRole AZSubscription AZResourceGroup AZManagementGroup AZKeyVault AZVM AZAutomationAccount
AZContainerRegistry AZFunctionApp AZLogicApp AZManagedCluster AZVMScaleSet AZWebApp Unknown`,
or a custom OpenGraph kind name (see [Node and edge kinds](#node-and-edge-kinds)).

**Edge**
```json
{"src": 123, "dst": 456, "kind": "MemberOf"}
```

**GraphResult** — returned by anything that produces a subgraph.
```json
{"nodes": [Node], "edges": [Edge],
 "columns": ["n.name", "count"], "rows": [["ALICE@CORP.LOCAL", 3]],
 "paths": [[123, 456, 789]],
 "truncated": false, "elapsed_ms": 1.7}
```
`columns`/`rows` appear only for tabular query results, `paths` only for path results (node id sequences;
edges are in `edges`). `truncated` is true when a limit cut the result.

Other shared objects are defined where they are introduced: [Stats](#health-and-statistics),
[Job](#upload-ingest-and-jobs), [Source](#collection-aware-merging-and-sources),
[NodeDetail](#nodes), [PathRequest](#shortest-paths), [Tier0Report](#tier-zero-exposure-and-choke-points),
[Finding](#findings), [Zone](#zones-privilege-zones), [Token](#own-account-and-api-tokens),
[Delivery](#notification-channels-admin).

### Endpoint index

Minimum role per endpoint (see [Roles](#roles)). "public" = no authentication.

| Method | Path | Role | Section |
|---|---|---|---|
| GET | `/health` | public | [Health](#health-and-statistics) |
| GET | `/openapi.json` | public | [OpenAPI](#openapi) |
| POST | `/login` | public | [Authentication](#authentication) |
| POST | `/logout` | any | [Authentication](#authentication) |
| GET | `/stats` | viewer | [Health](#health-and-statistics) |
| POST | `/upload` | analyst (uploader) | [Upload](#upload-ingest-and-jobs) |
| GET | `/uploads` | viewer (uploader) | [Upload](#upload-ingest-and-jobs) |
| DELETE | `/uploads/{name}` | analyst | [Upload](#upload-ingest-and-jobs) |
| POST | `/ingest` | analyst (uploader) | [Upload](#upload-ingest-and-jobs) |
| GET | `/jobs`, `/jobs/{id}` | viewer (uploader) | [Upload](#upload-ingest-and-jobs) |
| GET | `/sources` | viewer | [Sources](#collection-aware-merging-and-sources) |
| GET | `/environments` | viewer | [Environments](#environments-scope-by-domain--tenant) |
| GET | `/nodes` | viewer | [Nodes](#nodes) |
| GET | `/nodes/{id}` | viewer | [Nodes](#nodes) |
| GET | `/nodes/{id}/edges` | viewer | [Nodes](#nodes) |
| POST | `/nodes/{id}/marks` | analyst | [Nodes](#nodes) |
| POST | `/nodes/resolve` | viewer | [Nodes](#nodes) |
| POST | `/subgraph` | viewer | [Nodes](#nodes) |
| GET | `/search` | viewer | [Search](#search) |
| POST | `/nodes/filter` | viewer | [Property filters](#property-filters) |
| GET | `/columns` | viewer | [Property filters](#property-filters) |
| GET | `/edge-kinds`, `/node-kinds` | viewer | [Kinds](#node-and-edge-kinds) |
| GET | `/edges/composition` | viewer | [Edge composition](#edge-composition) |
| GET | `/edges/session` | viewer | [Edge composition](#edge-composition) (session record) |
| POST | `/path` | viewer | [Shortest paths](#shortest-paths) |
| GET, PUT | `/path-costs` | viewer / admin | [Path costs](#path-costs) |
| GET | `/tier0/cheapest` | viewer | [Path costs](#path-costs) |
| POST | `/query` | viewer | [CHQL queries](#chql-queries) |
| DELETE | `/query/{query_id}` | viewer | [CHQL queries](#chql-queries) |
| POST | `/query/compare` | viewer | [Past snapshots](#past-snapshots) |
| GET | `/history/graphs` | viewer | [Past snapshots](#past-snapshots) |
| GET | `/queries` | viewer | [Prebuilt queries](#prebuilt-queries) |
| GET, POST | `/saved-queries` | viewer, analyst | [Saved queries](#saved-custom-queries) |
| PUT, DELETE | `/saved-queries/{id}` | analyst | [Saved queries](#saved-custom-queries) |
| GET | `/tier0` | viewer | [Tier Zero](#tier-zero-exposure-and-choke-points) |
| GET, PUT, DELETE | `/network` | viewer, admin | [Network conduits](#network-conduits) |
| GET | `/network/exposure` | viewer | [Network conduits](#network-conduits) |
| GET | `/findings`, `/findings/{id}` | viewer | [Findings](#findings) |
| GET | `/findings-involving` | viewer | [Findings](#findings) |
| GET | `/findings/{id}/history` | viewer | [Finding history](#finding-history) |
| PUT, DELETE | `/findings/{id}/acceptance` | analyst | [Risk acceptance](#risk-acceptance) |
| GET | `/findings/accepted` | viewer | [Risk acceptance](#risk-acceptance) |
| GET | `/identities`, `/nodes/{id}/risk` | viewer | [Identity risk scores](#identity-risk-scores) |
| GET | `/detection`, `/detection/export` | viewer | [Detection coverage](#detection-coverage) |
| POST | `/mcp` | viewer | [MCP server](#mcp-server-for-ai-assistants) |
| PUT, DELETE | `/detection/coverage` | analyst | [Detection coverage](#detection-coverage) |
| GET, POST | `/zones` | viewer, analyst | [Zones](#zones-privilege-zones) |
| PUT, DELETE | `/zones/{id}` | analyst | [Zones](#zones-privilege-zones) |
| PUT | `/zones/{id}/weight` | analyst | [Zones](#zones-privilege-zones) |
| POST | `/zones/{id}/objects` | analyst | [Zones](#zones-privilege-zones) |
| GET | `/zones/{id}/members`, `/zones/{id}/exposure`, `/zones/{id}/levers` | viewer | [Zones](#zones-privilege-zones) |
| POST | `/zones/membership` | viewer | [Zones](#zones-privilege-zones) |
| GET, POST | `/zones/{id}/review` | viewer, analyst | [Zone review](#zone-review) |
| POST | `/simulate` | viewer | [Simulation](#what-if-simulation) |
| POST | `/remediation-plan` | viewer | [Remediation planner](#remediation-planner) |
| POST | `/remediation/commands` | viewer | [Hand-off](#remediation-hand-off-commands-and-tickets) |
| GET, POST | `/tickets` | viewer, analyst | [Hand-off](#remediation-hand-off-commands-and-tickets) |
| GET, PUT | `/tickets/targets` | viewer, admin | [Hand-off](#remediation-hand-off-commands-and-tickets) |
| POST | `/tickets/targets/{id}/test` | admin | [Hand-off](#remediation-hand-off-commands-and-tickets) |
| GET | `/posture`, `/posture/diff`, `/pqc`, `/tiers`, `/compliance` | viewer | [Posture](#posture) |
| DELETE | `/posture/{snapshot_id}` | admin | [Posture](#posture) |
| GET | `/quality` | viewer | [Data quality](#data-quality) |
| GET | `/report` | viewer | [Reports](#reports) |
| GET, PUT | `/notify/channels` | admin | [Channels](#notification-channels-admin) |
| POST | `/notify/channels/{id}/test` | admin | [Channels](#notification-channels-admin) |
| GET, POST | `/schedules` | admin | [Scheduled reports](#scheduled-reports-admin) |
| PUT, DELETE | `/schedules/{id}` | admin | [Scheduled reports](#scheduled-reports-admin) |
| POST | `/schedules/{id}/run` | admin | [Scheduled reports](#scheduled-reports-admin) |
| GET, PUT | `/alerts/rules` | admin | [Change alerts](#change-alerts) |
| GET | `/alerts` | analyst | [Change alerts](#change-alerts) |
| GET | `/me` | any | [Own account](#own-account-and-api-tokens) |
| PUT | `/me/password` | any | [Own account](#own-account-and-api-tokens) |
| GET, POST | `/me/tokens` | any | [Own account](#own-account-and-api-tokens) |
| DELETE | `/me/tokens/{id}` | any | [Own account](#own-account-and-api-tokens) |
| GET, PUT | `/me/fixlist` | any | [Own account](#own-account-and-api-tokens) |
| GET | `/me/mfa` | any | [Two-factor](#two-factor-sign-in-totp) |
| POST | `/me/mfa/setup`, `/me/mfa/enable`, `/me/mfa/disable` | any | [Two-factor](#two-factor-sign-in-totp) |
| GET, POST | `/users` | admin | [Users](#users-admin) |
| PUT, DELETE | `/users/{name}` | admin | [Users](#users-admin) |
| DELETE | `/users/{name}/tokens/{id}` | admin | [Users](#users-admin) |
| DELETE | `/users/{name}/mfa` | admin | [Two-factor](#two-factor-sign-in-totp) |
| GET | `/audit` | admin | [Audit log](#audit-log-admin) |
| GET, PUT | `/settings` | admin | [Settings](#settings-and-watch-folder-admin) |
| GET | `/updates` | viewer | [Update check](#update-check) |
| POST | `/updates/check` | admin | [Update check](#update-check) |
| GET, PUT | `/collect/ldap` | admin | [LDAP collector](#built-in-ldap-collector-admin) |
| DELETE | `/collect/ldap/{id}` | admin | [LDAP collector](#built-in-ldap-collector-admin) |
| POST | `/collect/ldap/{id}/test`, `/collect/ldap/{id}/run` | admin | [LDAP collector](#built-in-ldap-collector-admin) |
| GET, PUT | `/collect/entra` | admin | [Entra collector](#entra-collector-admin) |
| DELETE | `/collect/entra/{id}` | admin | [Entra collector](#entra-collector-admin) |
| POST | `/collect/entra/{id}/test`, `/collect/entra/{id}/run` | admin | [Entra collector](#entra-collector-admin) |
| GET, POST | `/collectors` | admin | [Collector clients](#collector-clients-admin) |
| DELETE | `/collectors/{id}` | admin | [Collector clients](#collector-clients-admin) |
| GET | `/agent/targets` | viewer, uploader | [Agent](#agent-sessions-and-local-groups) |
| POST | `/agent/upload` | analyst, uploader | [Agent](#agent-sessions-and-local-groups) |
| GET, PUT | `/kind-styles` | viewer, admin | [Kind styles](#node-kind-styles) |
| GET, PUT | `/extensions` | viewer, admin | [Extension schemas](#extension-schemas) |
| GET, DELETE | `/extensions/{name}` | viewer, admin | [Extension schemas](#extension-schemas) |
| GET | `/backup` | admin | [Backup](#backup-and-restore-admin) |
| POST | `/restore` | admin | [Backup](#backup-and-restore-admin) |
| POST | `/database/clear`, `/database/demo` | admin | [Database management](#database-management-admin) |
| GET | `/auth/providers` | public | [Sign-in providers](#sign-in-providers) |
| GET | `/auth/oidc/login`, `/auth/oidc/callback` | public | [OpenID Connect](#openid-connect) |
| POST | `/auth/oidc/exchange` | public | [OpenID Connect](#openid-connect) |
| GET, PUT | `/settings/sso` | admin | [OIDC configuration](#oidc-configuration-admin) |
| POST | `/settings/sso/test` | admin | [OIDC configuration](#oidc-configuration-admin) |
| GET | `/auth/saml/login`, `/auth/saml/metadata` | public | [SAML 2.0](#saml-20) |
| POST | `/auth/saml/acs` | public | [SAML 2.0](#saml-20) |
| GET, PUT | `/settings/saml` | admin | [SAML 2.0](#saml-20) |
| POST | `/api/v2/login` | public | [`/api/v2`](#8-bloodhound-compatible-api-apiv2) |
| GET | `/api/v2/file-upload` | viewer (uploader) | [`/api/v2`](#8-bloodhound-compatible-api-apiv2) |
| POST | `/api/v2/file-upload/start`, `/api/v2/file-upload/{id}`, `/api/v2/file-upload/{id}/end` | analyst (uploader) | [`/api/v2`](#8-bloodhound-compatible-api-apiv2) |
| POST | `/api/v2/custom-nodes` | admin | [Kind styles](#node-kind-styles) |
| PUT | `/api/v2/extensions` | admin | [Extension schemas](#extension-schemas) |

### OpenAPI

`GET /openapi.json` (public) returns an OpenAPI 3.1 description of every endpoint, the same as
[`docs/openapi.json`](openapi.json). Each operation carries its minimum role (`x-min-role`, taken from the
code that enforces it), whether upload-only accounts may call it (`x-uploader`), and a link to its section
here. Core objects (Node, Edge, GraphResult, Job, Finding, Zone, …) have full schemas that the test suite
checks against real responses; other bodies are typed loosely and described in this document. Point a client
generator (openapi-generator, oapi-codegen, …) or an API tool such as Postman at it.

---

## 2. Graph and data

### Health and statistics

`GET /ready` (public) → `200 {"status":"ready"}` on the active instance, `503` on a standby (see
[High availability](DEPLOYMENT.md#high-availability)). Use it as the load balancer / readiness check; `/health`
answers on both (`"status":"standby"` on a standby) and suits liveness checks.

`GET /health` (public) →
```json
{"status": "ok", "graph_loaded": true, "generation": 4, "snapshot_id": "g-…", "version": "1.0.3",
 "limits": {"max_query_limit": 100000, "default_query_timeout_ms": 30000,
            "max_query_timeout_ms": 300000,
            "upload_extensions": [".json", ".zip", ".ldif", ".ldf", ".ldif.gz", ".dat"],
            "max_upload_bytes": null}}
```
`max_upload_bytes: null` = unlimited.

`GET /stats` → **Stats**
```json
{"nodes": 12500007, "edges": 65695752, "tier0": 7, "owned": 0,
 "node_kinds": {"User": 10000000}, "edge_kinds": {"MemberOf": 37155051},
 "loaded_at": "2026-11-05T12:00:00Z", "generation": 4, "snapshot_id": "g-…"}
```
When no graph is loaded yet, counts are 0 and maps empty.

### Upload, ingest and jobs

| Method | Path | Body / query | Response |
|---|---|---|---|
| POST | `/upload` | multipart, field `files` (any number of `.json` — collector or OpenGraph —, `.zip`, `.ldif`, `.ldf`, `.ldif.gz`, `.dat`) | `{"uploaded":["a.zip"]}` |
| GET | `/uploads` | | `[{"name","size","uploaded_at","in_graph","sources":[Source]}]` |
| DELETE | `/uploads/{name}` | | `{}` |
| POST | `/ingest` | | `{"job_id":"..."}` — rebuilds the graph from **all** uploads, then hot-swaps it |
| GET | `/jobs` | | `[Job]` newest first |
| GET | `/jobs/{id}` | | Job |

`/uploads` entries: `in_graph` = the file is part of the loaded graph; `sources` = the
[Source](#collection-aware-merging-and-sources) objects whose `file` is this upload (one per zip entry; `[]`
for uploads not yet ingested).

**Job**
```json
{"id": "j-3", "state": "queued|running|done|failed", "created_at": "...",
 "started_at": "...", "finished_at": "...", "message": "ingested 12.5M nodes",
 "report": {"files":4,"records":12500006,"nodes":12500007,"edges":65695752, "parse_errors":0, "seconds": 23.1,
            "merge_policy": "newest", "superseded_objects": 0, "superseded_edges": 0, "sources": 4}}
```
Running jobs include `"phase"` (`queued`, `extracting`, `scanning`, `parsing`, `merging`, `building`,
`post-processing`, `writing`, `loading`, `done`, `failed`) and `"percent"` (0–100, approximate). In `report`,
`sources` is a count; `extension_schemas` (one message per schema file among the uploads, e.g.
`"installed extension schema SCCM"`) is present when there were any. Jobs started by the watch folder carry
`trigger: "watch"`.

Uploads can also arrive through the [watch folder](#settings-and-watch-folder-admin), the
[built-in LDAP collector](#built-in-ldap-collector-admin), [collector clients](#collector-clients-admin) and the
[BloodHound-compatible upload API](#8-bloodhound-compatible-api-apiv2).

### Collection-aware merging and sources

Background: [DATA.md](DATA.md#importing-multiple-dumps); rules: docs/ARCHITECTURE.md "Merge semantics".

**Merge settings.** `settings.ingest` (in `GET/PUT /settings`, admin; omitted fields take defaults):

| key | default | |
|---|---|---|
| `merge_policy` | `"newest"` | `"newest"`: per object the newest collection's record wins and edges it supersedes are dropped. `"union"`: plain union of all sources. |
| `session_window_hours` | `0` | `newest` only: also keep `HasSession` edges from collections up to N hours older than a computer's newest session data. 0–8760. |
| `session_max_age_days` | `0` | Drop sessions last seen more than N days before the newest time in the input (collection and logon times). 0 = no limit; sessions with no known time stay. 0–3650. |
| `esc15_unpatched_cas` | `false` | Assume enterprise CAs lack the November 2024 update (CVE-2024-49019) and draw `ADCSESC15` edges from version 1 templates with a supplied subject. The data cannot show whether a CA is patched. |
| `password_writeback` | `false` | Entra Connect password writeback is on: draw `SyncedToADUser` edges (an Entra password reset sets the synced AD account's password). The data cannot show whether writeback is configured. |

Applies to the next ingest job (`POST /ingest` or the watch folder).

**Source** — one input file or zip entry of the loaded graph:

```jsonc
{"id": 3,                                         // sources are numbered by file, entry, then full path
 "file": "20240201093000_BloodHound.zip",        // path relative to the uploads dir (the archive for zip entries)
 "entry": "20240201093000_users.json",           // zip entry, or null
 "format": "sharphound",                          // sharphound | azurehound | ldapdomaindump | ldif | adexplorer | json (unparsed)
 "kind": "users",                                 // object type of the file when known, else null
 "domains": ["CORP.LOCAL"],                       // AD domain names / Azure tenant ids in the records (≤ 64)
 "collected_at": "2024-02-01T09:30:00Z",          // null = undated: merged as a plain union
 "collected_at_unix": 1706779800,
 "collected_at_source": "filename",               // snapshot | meta | filename | zip-entry | whenchanged | null
 "file_mtime": "2024-02-03T10:00:00Z",            // informational only, never used for ordering
 "records": 1200, "objects": 1200, "edges": 5400, // records parsed, object records, edges emitted
 "superseded_objects": 0,                         // object records overridden by a newer source
 "superseded_edges": 0,                           // edge records dropped: a newer record of the owner
                                                  // claims their category (includes edges the newer
                                                  // record states again, which stay in the graph)
 "parse_errors": 0}
```

`collected_at_source`: `snapshot` = AD Explorer header time, `meta` = a time field in the collector `meta`
block, `filename` = `YYYYMMDDHHMMSS_` name prefix (UTC), `zip-entry` = archive entry time, `whenchanged` =
latest LDAP `whenChanged` in the file (lower bound).

`GET /sources` (viewer) → sources of the **loaded** graph:
```json
{"generation": 4, "merge_policy": "newest", "superseded_objects": 10230,
 "superseded_edges": 81211, "sources": [Source]}
```
For a graph built without source metadata (an older graph directory): `merge_policy` and the counters are
`null`, `sources: []`.

**Node provenance.** With `merge_policy: "newest"`, a node described by more than one source has
`"_sources": [3, 0]` in its properties (never under `"union"`): source ids (index into `sources`), newest
collection first, at most 4, valid for the graph generation they came with.

**Graph directory.** `meta.json` carries `"ingest": {"merge_policy", "superseded_objects", "superseded_edges",
"sources": [Source]}` (absent in older graphs).

### Environments (scope by domain / tenant)

`GET /environments` → `[{"id": "<objectid>", "name", "kind": "ad|tenant", "objects"}]`. An object belongs to
the domain of its SID (else its `domainsid`) or the tenant that `AZContains` it (else its `tenantId`).

`GET /findings?env=<id>`, `GET /findings/{id}?env=<id>` and `GET /report?env=<id>` keep only finding items in
that environment: the target of edge items (the source when the target has none), the object of node items.
Findings left without items disappear; per-finding exposure figures are graph-wide and are omitted in a
scoped view. The scoped `/findings` response carries `"environment": {…}`; a scoped report is titled after
the environment unless a title is given.

### Nodes

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/nodes/{id}` | | NodeDetail (below) |
| GET | `/nodes/{id}/edges` | `dir=out\|in`, `kind?`, `limit?=500` | GraphResult (the node + neighbours) |
| GET | `/nodes` | `ids=1,2,3` | `[Node]` (unknown ids omitted, max 5000) |
| POST | `/nodes/resolve` | `{"objectids": [...]}` | `[Node]` (unknown omitted; more than 5000 → 400) |
| POST | `/subgraph` | `{"ids": [...]}` | GraphResult with those nodes and every edge (any kind) among them (max 5000 ids), plus `generation` |
| POST | `/nodes/{id}/marks` | `{"owned":true?,"tier0":false?,"reason":"…"?,"confirm_builtin":true?,"generation":7?}` | Node (persisted across re-ingest by objectid). With `generation` (the graph generation the id was read from), 409 when the graph was rebuilt since. |

**NodeDetail** = Node plus
```json
{"properties": {"name":"...","pwdlastset":1699999999, "...": "..."},
 "flags": ["enabled","admincount"],
 "in_degree": 4, "out_degree": 12,
 "edge_counts": {"out": {"MemberOf": 3}, "in": {"GenericAll": 1}}}
```
`properties` may include `_sources` (see [node provenance](#collection-aware-merging-and-sources)).
NodeDetail also has `tier0_reason` (one sentence: why the object is Tier Zero, such as "Member of the Tier
Zero group DOMAIN ADMINS@CORP.LOCAL."; `null` when it isn't), `tier0_unmarked` (an operator unmarked it) and
`tier0_builtin` (built-in Tier Zero: Domain Admins, Enterprise Admins, domain controllers and the like).
`flags` may include `tier0_derived`: Tier Zero because of other Tier Zero objects (see
[Tier Zero](#tier-zero-exposure-and-choke-points)).

Changing `tier0` with `/marks` re-derives that derived Tier Zero at once: unmarking Domain Admins also drops
its members, the OUs holding them and the GPOs linked there, unless they are Tier Zero for another reason. The
audit log entry names the object and the change (`DOMAIN ADMINS@CORP.LOCAL (S-1-5-…-512): tier0 true -> false
(n derived); reason: …`); ≤ 500 characters of `reason` are kept. Removing a Tier Zero mark needs a `reason`
(400 without one), and removing it from built-in Tier Zero also needs `"confirm_builtin": true` (409 without it).

### Search

`GET /search?q=&kind=&limit=20` → `[Node]`. Exact name / objectid matches come first, then name-prefix
matches, then name-substring matches; within each group shorter names first, then alphabetically. All
matching ignores ASCII case. `kind` also accepts custom OpenGraph kind names.

Substring matches need the property columns, which build in the background after a graph is loaded (or
upgraded from an older format); until `/columns` reports `ready`, `/search` is prefix-only.

### Property filters

`GET /columns` → `{"ready":false}` while property columns load, then
`{"ready":true,"origin","complete","columns":[{"key","type","count","distinct","eq_index"}]}`.

`POST /nodes/filter` `{"filter": Filter, "limit"?: 100, "offset"?: 0}` →
`{"total","offset","nodes":[Node],"filter_ms","elapsed_ms"}`.

It evaluates a Filter over every node using typed property columns and indexes (see `docs/ARCHITECTURE.md`)
and returns matches in node-id order, paged by `limit` (max 10 000) / `offset`. A Filter is a JSON tree:

```json
{"and": [
  {"kind": ["User"]},
  {"truthy": "enabled"},
  {"truthy": "hasspn"},
  {"cmp": {"key": "domain", "op": "eq", "value": "CORP.LOCAL"}},
  {"not": {"cmp": {"key": "lastlogon", "op": "gt", "value": 1700000000}}}
]}
```

| node | meaning |
|---|---|
| `{"const": true}` | all / no nodes |
| `{"kind": "User"}` or `{"kind": ["User","Computer"]}` | node kind |
| `{"cmp": {"key","op","value"}}` | `op`: `eq` `ne` `lt` `le` `gt` `ge` `starts_with` `ends_with` `contains` `in` (or `=` `<>` `<` `<=` `>` `>=`) |
| `{"is_null": {"key", "null?": true}}` | property absent / null (`"null": false` = present) |
| `{"truthy": key}` | true, non-zero, non-empty |
| `{"and": [...]}`, `{"or": [...]}`, `{"not": {...}}` | boolean combinations |

Keys are case-insensitive. `name`, `objectid`, `kind`, `id` and the flags (`enabled`, `tier0`, `owned`,
`admincount`, `highvalue`, `unconstraineddelegation`, `dontreqpreauth`, `hasspn`, `tier1`, `tier2`) are node attributes, and so is `isdisabled`: true for objects
collected as disabled, false for all others, also where `enabled` is false because it was not collected; any
other key is a collector property. Comparison semantics are CHQL's (string comparisons ignore ASCII case,
numeric strings compare as numbers, a list matches if any element does, `NOT` includes nulls).

### Node and edge kinds

- `GET /edge-kinds` → `[{"name","traversable","category","count","help","composite"}]`; `help` is
  `{"description","abuse","remediation"}` for derived / hybrid / trust kinds (see `docs/EDGES.md`), else
  `null`; `composite` is true for kinds that [`/edges/composition`](#edge-composition) can explain.
- `GET /node-kinds` → `[{"name","category","count"}]`; custom OpenGraph kinds follow the built-in ones with
  `"category": "Custom", "custom": true`.

`category` is one of `"Active Directory"`, `"ADCS"`, `"Azure"`, `"Hybrid"` (node kind `Unknown` has category
`"Other"`). `count` is the number of edges / nodes of that kind in the loaded graph (0 if none).

Shared colours and icons per kind: see [Node kind styles](#node-kind-styles).

### Edge composition

`GET /edges/session?src=<computer>&dst=<user>` → when and how a `HasSession` edge was seen:
`{"src", "dst", "first_seen", "last_seen", "sources": ["sessions" | "privileged-sessions" | "registry-sessions" | "logon-events" | "defender"], "logon_types": [10], "generation"}`
(times RFC 3339, `null` when unknown). `404` when the graph has no record (graphs built before 0.4.0, or no such edge).

`GET /edges/composition?src=12&dst=3&kind=ADCSESC1` explains why an edge derived by post-processing exists
(`/edge-kinds` marks these kinds `"composite": true`): DCSync, SyncLAPSPassword, CoerceToTGT, GoldenCert, the
ADCSESC* edges, the derived Entra role edges (AZGlobalAdmin, AZAddMembers, AZResetPassword, AZMG*, …) and the
hybrid edges. `400` for kinds that are not derived, `404` when the edge is not in the graph.

The response is a GraphResult holding the collected edges the rule used (group membership chains, rights,
the CA chain to the domain, role assignments, trusts) plus:
```json
{"edge": {"src": 12, "dst": 3, "kind": "ADCSESC1"},
 "notes": ["Template ESC1@CORP.LOCAL: enrolleesuppliessubject = true, ..."],
 "complete": true}
```
`notes` hold facts that are not edges (template and CA flags, DC registry values, implicit Authenticated
Users membership, sync attributes). ADCS edges are explained by replaying the ADCS pass and recording the
rule match (template, CA, victim) that emitted the edge. `complete` is false when part of the rule is no
longer in the loaded graph.

---

## 3. Paths and queries

### Path costs

Cheapest paths weigh each edge by what it takes to use it (`ch_engine::cost`). Two profiles:
`effort` (work and preconditions: credential theft, cracking, coercion) and `stealth` (likelihood of
detection: DCSync, password resets and group membership changes are loud). Every edge kind has a built-in
cost per profile (`MemberOf` 0; unknown kinds 2). A `HasSession` edge adds a penalty by the time since the
session was last seen, measured from the newest session time in the graph: same day +0, up to 7 days +1, up
to 30 days +3, older +6, unknown +2.

- `GET /path-costs` → `{"overrides": {"effort": {kind: cost}, "stealth": {…}}, "defaults": {"effort":
  {kind: cost}, "stealth": {…}}, "default_custom": 2, "max": 1000}` (defaults for the loaded graph's
  traversable kinds).
- `PUT /path-costs` (admin) `{"effort": {"AdminTo": 2}, "stealth": {"GenericAll": 4}}` replaces the
  overrides (costs 0–1000; stored in `<data>/path_costs.json`, included in backups).
- `GET /tier0/cheapest?profile=effort&limit=50[&session_max_age_days=N]` → the users, computers and Entra principals outside Tier Zero
  with the cheapest path to it: `{"profile", "items": [{"node": Node, "cost"}], "reachable", "by_cost":
  [{"cost", "count"}], "session_reference", "elapsed_ms", "generation"}`, ordered by cost then name. One
  reverse Dijkstra over the whole graph (about 1 s at 2.5M objects).

### Shortest paths

`POST /path` PathRequest → GraphResult with one path in `paths` (or empty if none), plus `hops` and
`generation`.

**PathRequest**
```json
{"from": 123, "to": 456, "to_tier0": false, "to_zone": null, "exclude": ["HasSession"], "all_edges": false, "all": false}
```
- `from`/`to` may be ids or names/objectids (strings).
- `to` is ignored when `to_tier0`. `"to_zone": "<zone id>"` targets the nearest member of that
  [zone](#zones-privilege-zones) and overrides `to`/`to_tier0`.
- `exclude` lists edge kinds not to follow; `all_edges` follows non-traversable kinds too.
- With `"cost": "effort"` or `"stealth"` the path is the cheapest by [edge cost](#path-costs) rather than
  the fewest hops, and the result adds `cost` = `{"profile", "total", "hop_costs": [..]}` (one cost per hop).
  Not combined with `all` or `network`.
- `"session_max_age_days": N` (N > 0) ignores `HasSession` edges last seen more than N days before the
  newest session time in the graph; sessions with no known time are still followed. Works with every
  mode (hops, cost, all, network).
- With `"all": true` (all shortest paths) the result holds every shortest path as one subgraph (up to
  2,000 relationships; `truncated` when capped), `paths`/`hops` give one of them, and `all_paths` =
  `{"length", "nodes", "edges", "truncated"}` (`nodes` / `edges` are counts).
- Whether Tier Zero targets span AD and Entra ID follows the `analysis.unified_tier0`
  [setting](#settings-and-watch-folder-admin).
- With `"network": true` the path must also pass the [network conduits](#network-conduits): the
  result is the shortest path the firewall rules allow (one path; `all` is ignored), with `"network": true`
  and `"zones"` (the `net_zone` of each path node, `null` for none). 400 when no conduits are configured.

Results include `"hops": [{"src","dst","kind"}]` in path order (one entry per hop, even when several kinds
connect the same pair).

### CHQL queries

`POST /query` `{"query":"...","limit":1000,"timeout_ms"?:30000,"query_id"?:"..."}` → GraphResult (plus
`generation`).

- `timeout_ms` is optional (default and maximum in `/health` `limits`); `query_id` is a client-chosen string
  (≤ 64 chars).
- `DELETE /query/{query_id}` cancels a running query → `{"cancelled": true|false}`. Ids belong to the user who
  sent the query: the same id from two users does not clash. An admin can cancel anybody's.
- Errors: `400` (syntax / semantic, with `position`), `408` (timeout), `409` (cancelled); bodies as in
  [Errors and status codes](#errors-and-status-codes).
- GraphResults that contain paths include `"path_hops"`: one hops list per entry of `paths`.
- `query_limit`: the query's own `LIMIT`, or `null`. `truncated` is also true when that `LIMIT` stopped the
  result, so compare the row count with `query_limit` to tell "LIMIT reached" from a cap.
- `notices` (only when there is one): hints for a query that probably did not ask what was meant, such as an
  empty result that filtered on BloodHound Legacy's `highvalue` flag instead of `tier0`.
- `"snapshot": "<snapshot_id>"` runs the query against a kept past graph (see
  [Past snapshots](#past-snapshots)); the result then carries `snapshot` instead of `generation`.

### Past snapshots

Each ingest writes a new graph; its directory name is the posture snapshot id. The server keeps the newest
`retention.keep_graphs` earlier graphs (default 3, 0 keeps none) so queries can run against them. Older ones,
ones older than `retention.history_days`, and the graph of a deleted posture snapshot are removed. A past graph
gets the current Tier Zero marks and edge overrides, so comparisons show changes in the data, not in settings.
Accounts limited to environments see the same environments of it.

- `GET /history/graphs` → `{"keep": 3, "graphs": [{"snapshot_id", "created_at", "active", "nodes", "edges",
  "findings", "hygiene"}]}`, newest first, the current graph included. Accounts limited to environments get
  `snapshot_id`, `created_at` and `active` only.
- `POST /query` with `"snapshot"`: see [CHQL queries](#chql-queries). `404` when that graph is not kept.
- `POST /query/compare` `{"query", "snapshot": "<earlier>", "to"?: "<later, default current>", "timeout_ms"?}` →
  `{"from", "to", "truncated", "columns"?, "rows"?: {"before", "after", "added_count", "removed_count", "added",
  "removed"}, "nodes": {…same…}, "edges": {…same…}}`. Table rows are compared as values (nodes appear by
  name, so a renamed object counts as removed and added); returned nodes by object id, relationships by
  (source object id, kind, target object id). `added` / `removed` list at most 5,000 each; the counts are
  exact. Both sides run up to the server's row maximum; `truncated: true` means one hit it and the
  comparison is incomplete.

### CHQL language summary

A read-only Cypher dialect compiled to native graph operations. The full reference — grammar, semantics,
functions, limits and the **Cypher compatibility table** — is in [CHQL.md](CHQL.md); most BloodHound CE /
legacy queries run unchanged.

```
[OPTIONAL] MATCH <pattern>[, <pattern>…] [WHERE <expr>]        (repeatable)
[UNWIND <expr> AS x]
[WITH [DISTINCT] <items> [ORDER BY …] [SKIP n] [LIMIT n] [WHERE <expr>]]
RETURN [DISTINCT] <items> [ORDER BY <expr> [ASC|DESC], …] [SKIP n] [LIMIT n]
[UNION [ALL] <query>]
```

Patterns
```
(n)                                   any node
(n:User)                              label (kind); (n:User|Computer) either; (n:Group:Base) all
(n:User {name:'ALICE@CORP.LOCAL'})    inline property equality
(a)-[:MemberOf]->(b)                  one hop; (a)<-[:AdminTo]-(b) reverse; (a)-[:X|Y]-(b) undirected
(a)-[r:AdminTo|CanRDP]->(b)           several edge kinds, bound to r
(a)-[:MemberOf*1..]->(g)              variable length (default *1..∞), any direction
(a)-->(g)-->(c), (c)-->(d)            chains; comma patterns / MATCH clauses join on shared variables
p = shortestPath((a)-[*1..]->(b))     one shortest path per start node a (per pair when both bound)
p = allShortestPaths((a)-[*1..]->(b)) union of all shortest paths from a-set to b-set
```
A fixed hop without edge kinds follows any kind; variable-length hops and path functions follow traversable
kinds.

Expressions
```
n.prop = 'x'   <>  <  <=  >  >=   + - * / % ^
n.name STARTS WITH 'ADM' | ENDS WITH | CONTAINS | =~ '(?i)adm.*'   (case-insensitive)
n.prop IN ['a','b']       n.prop IS NULL | IS NOT NULL
n:Computer                (label test)      NOT (a)-[:MemberOf]->(b)   (pattern predicate)
AND OR XOR NOT ( )        CASE … END        [x IN list WHERE … | …]    any/all/none/single(…)
toLower toUpper coalesce size length type labels nodes relationships id exists split substring …
count(*) count(DISTINCT x) collect min max sum avg
```
Literals: `'string'` / `"string"`, integers, floats, `true`, `false`, `null`, lists.

**Relative time.** `days_ago(n)` is a numeric literal equal to the Unix epoch seconds `n` days before now,
e.g. `MATCH (u:User {enabled:true}) WHERE u.lastlogontimestamp < days_ago(90) RETURN u`.

Built-in properties (fast, columnar): `name`, `objectid`, `kind`, `tier0`, `owned`, `enabled`, `admincount`,
`highvalue`, `unconstraineddelegation`, `dontreqpreauth`, `hasspn`, `tier1`, `tier2`, and `isdisabled` (true only when
the object was collected as disabled; `enabled` is also false when that is unknown). Any other property is
read from the collector's raw properties. `tier1` / `tier2`: computers by operating system (Windows Server, Linux and
Unix Tier 1; Windows clients and macOS Tier 2; appliances and unknown systems neither; Tier Zero computers neither), users and groups by the computers they are local admins
of, through nested groups. An account can be both.

RETURN: any expressions, `AS` aliases, `*`. Node/edge/path values (also in lists, e.g. `collect(n)`) fill
`nodes`/`edges`/`paths`; scalar items produce `columns`/`rows`.

Examples
```
MATCH (u:User {dontreqpreauth:true}) RETURN u
MATCH p = shortestPath((u:User {name:'ALICE@CORP.LOCAL'})-[*1..]->(t {tier0:true})) RETURN p
MATCH p = allShortestPaths((g:Group {name:'DOMAIN USERS@CORP.LOCAL'})-[*1..]->(t {tier0:true})) RETURN p
MATCH (c:Computer {unconstraineddelegation:true}) WHERE NOT c.tier0 RETURN c.name
MATCH (u:User)-[:AdminTo]->(c:Computer) RETURN count(u)
MATCH (n {owned:true}), (m:Group) WHERE m.objectid ENDS WITH '-512' MATCH p = shortestPath((n)-[*1..]->(m)) RETURN p
MATCH (n)-[:AdminTo]->(c:Computer) WITH c, count(n) AS admins RETURN c.name, admins ORDER BY admins DESC LIMIT 10
```

### Prebuilt queries

`GET /queries` → `[{"id","name","category","description","query","tags"}]` — `id` is a stable slug, `tags` a
string array. 173 queries in categories such as Domain Information, Dangerous Privileges,
Kerberos, Delegation, ACL Abuse, Sessions & Lateral Movement, GPO & OU, Hygiene, Shortest Paths, Tier Zero,
Owned, ADCS, Azure / Entra ID, Azure Resources, Hybrid, OT / ICS.

### Saved (custom) queries

Persisted server-side in the data directory.
- `GET /saved-queries` → `[SavedQuery]`
- `POST /saved-queries` `{name, category?, description?, query}` → SavedQuery
- `PUT /saved-queries/{id}` (same body) → SavedQuery
- `DELETE /saved-queries/{id}` → `{}`

`SavedQuery = {"id","name","category","description","query","created_at","updated_at"}`. `category` defaults
to `"Custom"`. Query text is validated (parsed) on save → `400` with `position` on syntax errors.

---

## 4. Risk analysis

### Background analysis

Analysis runs in the background after a graph is installed; dependent endpoints return
`202 {"status": "computing", "progress": 0-100}` until ready. Results are tied to the graph's `snapshot_id`.

### Tier Zero exposure and choke points

`GET /tier0?top=25` → Tier0Report (cached until the graph or marks change; changing
`analysis.unified_tier0` also drops the cache). `&session_max_age_days=N` ignores sessions last seen more
than N days before the newest session time; that report is computed on each request (not cached) and
carries `"session_max_age_days": N`.

**Tier0Report**
```json
{"tier0_nodes": 7, "max_depth": 16, "exposed_principals": 11337124, "total_principals": 12000000,
 "exposure": [{"kind":"User","with_path":9989945,"total":10000000,"counted":true}],
 "choke_points": [{"src": Node, "dst": Node, "kind": "MemberOf", "flow": 2183032.6, "cut": 0}],
 "elapsed_ms": 8050}
```
`flow` counts the shortest paths through a choke point; most of those principals have other routes. `cut`
(first 25 choke points) is how many lose every path when only that edge is removed, the same number
[`/simulate`](#what-if-simulation) gives for removing it. `/tier0` computes them once after each rebuild or Tier Zero change
and caches them with the report; each costs one exposure analysis.
Principals are enabled users, computers, Entra users and service principals, and Entra devices, outside
Tier Zero; disabled accounts are not counted (paths still run through them). `exposure` rows count the same
population per kind (objects outside the targets and Tier Zero, enabled ones for kinds with an enabled
state); rows with `counted: true` add up to `exposed_principals` / `total_principals`, the others (groups,
OUs, GPOs, …) are context.

The same shape is returned per zone by [`/zones/{id}/exposure`](#zones-privilege-zones). Mark objects as Tier
Zero with [`POST /nodes/{id}/marks`](#nodes).

**What is Tier Zero.** Ingest tags well-known principals (Domain Admins, Domain Controllers, Schema,
Enterprise, Key and Enterprise Key Admins, Cert Publishers, Enterprise Domain Controllers, Administrators,
Account / Server / Print / Backup Operators, matched on the SID), domains, AD CS trust objects and
certificate templates, Entra tenants and the Tier Zero Entra roles, domain controllers and CA hosts, Entra
Connect accounts and servers and the Seamless SSO account, and collector `highvalue` marks. From those it
derives, to a fixed point: holders of a tenant-wide Tier Zero Entra role (active or PIM-eligible), members of
Tier Zero groups (not through Domain Users and similar broad groups), OUs and containers that hold a Tier
Zero object, and GPOs linked to a Tier Zero domain, OU or container.

### Findings

- `GET /findings[?env=<id>]` → `{"status":"ready","snapshot_id":"...","computed_ms": n, "summary": {"critical":n,"high":n,"medium":n,"low":n}, "summary_all": {…}, "accepted_count": n, "not_evaluated": [{"id","title","error"}], "findings":[Finding]}`.
  `not_evaluated` lists findings that could not be checked this time (a timeout or an error). They are unknown, not
  resolved: posture, alerts, schedules and SIEM events go on with their last known result, and a report says so in its title
- `GET /findings/{id}?offset=0&limit=100[&env=<id>]` → Finding plus `"items": [Item]`, `"total": n`, and `"graph": GraphResult` (up to 500 items drawn); `limit` ≤ 5000
- `GET /findings-involving?node=<id>` → `[{"id","title","severity","items": n}]` (202 while computing)

```jsonc
Finding = {"id":"dcsync-non-tier0","title":"Non-Tier Zero principals can DCSync",
  "severity":"critical|high|medium|low","category":"Active Directory|ADCS|Azure|Hybrid",
  "kind":"edges|nodes","count": 3,
  "exposure": {"principals_cut": 1234, "principals_through": 20311, "percent_of_exposed": 12.5, "target": "Tier Zero"} | null,
  "description":"...","impact":"...","remediation":"...","mitre":["T1003.006"],
  "query":"CHQL used to detect it",
  "accepted": {…} | null, "accepted_items": 0}
Item (kind=edges) = {"src": Node, "dst": Node, "kind": "DCSync", "key": "S-1-…|DCSync|S-1-…", "accepted": {…} | null}
Item (kind=nodes) = {"node": Node, "key": "S-1-…", "accepted": {…} | null,
                     "fix"?: [{"src": Node, "dst": Node, "kind"}], "fix_edges"?: [{"src": Node, "dst": Node, "kind"}]}
```
Node items of `coerce-to-tgt`, `asrep-roastable` and `kerberoastable-privileged` carry `fix`: edges for
`POST /remediation/commands` (account settings are the pseudo kinds `NoPreAuth` and `HasSPN`, from the account to
itself), and `fix_edges`: the real ones among them, which a simulation can remove.
`exposure` (edge findings, and node findings measured through their edges): `principals_cut` is how many
principals would lose every path to Tier Zero if all of the finding's edges were removed (0 when they all
have another way in); `principals_through` how many have a path to Tier Zero that uses at least one of them;
`null` when not applicable. Findings are ordered by severity, then `principals_cut`, then
`principals_through`. Findings with `count: 0` are omitted. For
`accepted`, `summary`, `summary_all` and `accepted_count` see [Risk acceptance](#risk-acceptance); for `env`
see [Environments](#environments-scope-by-domain--tenant).

### Finding history

`GET /findings/{id}/history` → `{"id", "points": [{"snapshot_id", "created_at", "count"}] (oldest first), "latest_change": {"from", "to", "from_at", "to_at", "added", "removed", "added_sample": [label], "removed_sample": [label], "truncated": bool} | null, "not_evaluated": [snapshot_id]}`
— the finding's item count in every posture snapshot and what appeared / disappeared between the last two
snapshots with stored items (up to 50 labels each). `truncated`: a list was longer than a snapshot keeps, so
only changes known for certain are counted. Snapshots in which the finding could not be evaluated have no point
and are listed in `not_evaluated`.

### Risk acceptance

- `PUT /findings/{id}/acceptance` (analyst) `{"reason": "…", "expires_days"?: 90}` → `{"id", "acceptance": {"reason", "accepted_by", "accepted_at", "expires_at"?}}`
- `PUT /findings/{id}/acceptance` with `"items": ["<item key>", …]` (1-10000 keys from the finding's items)
  accepts those items only → `{"id", "items", "acceptance"}`
- `DELETE /findings/{id}/acceptance` (analyst) → `{"id", "acceptance": null, "revoked_items"}`; revokes the
  whole-finding acceptance and every item accepted one by one, so the finding is open again (404 when neither
  exists). `?item=<item key>` revokes one item's acceptance instead.
- `GET /findings/accepted` → `[{"id", "title", "item"?, "label"?, "active", "acceptance"}]` (expired ones listed with
  `"active": false`; `label` names an item still in the current analysis, `null` when it no longer is)

An accepted item is marked in the finding's items (`"accepted": {…}`), and `accepted_items` counts them. A
finding whose every current item is accepted counts as accepted as a whole (its `accepted.reason` starts with
"Every item accepted one by one"); a new item opens it again.

Accepted findings are still computed and returned by `/findings` (with `"accepted": {…}`; `null` when open).
`summary` counts open findings only (`summary_all` counts every finding, `accepted_count` the accepted ones);
new-finding alerts skip them; the report lists them under "Accepted risks" instead of the findings tables,
and its grade uses open findings. Posture snapshots keep measuring every finding. An acceptance lapses at
`expires_at`. Stored in `<data>/accepted_risks.json` and `<data>/accepted_items.json`.

### Identity risk scores

Every enabled identity (AD users and computers, Entra users, service principals and devices) gets a
score from 0 to 100, the sum of two parts:

- **Privilege**, up to 50: the largest of Tier Zero (50), a path to Tier Zero (45 for one step, 5 fewer
  per extra step, at least 20), administering servers (Tier 1, 25) or workstations (Tier 2, 10).
- **Exposure**, up to 50: each open finding the identity appears in, as an object or at either end of an
  edge, adds 25 (critical), 15 (high), 8 (medium) or 3 (low), once per finding. Accepted findings add
  nothing. An identity marked as owned gets the full 50.

Bands: critical 80+, high 60+, medium 40+, low below; Tier Zero, DCSync rights or any path to Tier Zero is at
least medium, whatever the score. Identities scoring 0 aren't listed. Scores use the
findings of the current snapshot, so both endpoints answer `202 {"status": "computing"}` until they are
ready, like `/findings`.

- `GET /identities?kind=&band=&q=&env=&offset=&limit=` → `{"environment", "scored", "bands": {"critical",
  "high", "medium", "low"}, "kinds": [{"kind", "count"}], "total", "offset", "items": [identity],
  "computed_ms"}`. `band` is the lowest band shown (`high` lists critical and high); `kind` a node kind
  (`User`, `Computer`, `AZUser`…); `q` a name substring; `env` a domain or tenant (see
  [Environments](#environments-scope-by-domain--tenant)): only its identities are listed and counted,
  though their scores still count paths through other environments. `limit` defaults to 100 (at most
  1,000).
- `GET /nodes/{id}/risk` → one identity with its `rank` (1 is the riskiest); `"score": 0` when nothing
  applies, `null` for objects that aren't scored (groups, disabled accounts).

An identity is a node (`id`, `objectid`, `name`, `kind`, `tier0`, `owned`, `enabled`) plus `score`,
`band`, `privilege`, `exposure` and `factors`: `[{"part": "privilege"|"exposure", "id", "label",
"points", "counted", "severity"?}]`. `id` is `tier0`, `path`, `tier1`, `tier2`, `owned` or a finding id.
`counted` is what the factor adds to the score: only the largest privilege factor counts, and exposure
stops at 50; the `counted` values add up to `score`.

### Detection coverage

Every edge kind that takes an action to use maps to the MITRE ATT&CK techniques used to abuse it and to
where that shows up (event IDs, audit logs); listed in `crates/model/src/detect.rs`.
Membership and containment steps are *passive*: nothing to detect. You list the techniques your detections
cover; an edge kind is **detected** when all its techniques are covered (an attacker picks whichever is
not), **partly** when some are. A covered parent technique (`T1003`) covers its sub-techniques. A **silent
path** to Tier Zero has no detected step.

- `PUT /detection/coverage` (analyst) `{"text": "…"}` (an ATT&CK Navigator layer as JSON text, or any
  text with technique ids such as `T1003.006`) or `{"techniques": ["T1003.006", …]}`, optional
  `"source"` (defaults to the layer's name) → `{"coverage": {"techniques": n, "list", "source",
  "updated_at", "updated_by"}}`. In a layer, techniques with `"enabled": false` or a score of 0 or less
  are left out. Stored in `<data>/detections.json`.
- `DELETE /detection/coverage` (analyst) → `{"coverage": null}`.
- `GET /detection` → `{"coverage", "techniques_covered", "tier0_nodes", "exposed_principals",
  "silent_principals", "total_principals", "kinds": [{"kind", "state", "on_paths", "techniques": [{"id",
  "covered"}], "signals"}], "silent_choke_points": [{"src", "dst", "kind", "flow"}], "elapsed_ms"}`.
  `state` is `detected`, `partly`, `undetected` or `unknown` (no detection data, e.g. custom kinds);
  `on_paths` counts edges from outside Tier Zero whose target can reach Tier Zero.
  `silent_choke_points` are the undetected edges that the most silent paths cross (up to 15): detecting
  or removing them silences the fewest attacks.
- `GET /detection/export?format=csv|json|navigator` → a download. `csv` (default) and `json`: a
  purple-team test plan, one case per edge kind on paths to Tier Zero, least detected first, with up to
  three example edges closest to Tier Zero, the procedure, the expected signals and empty *Executed*,
  *Detected* and *Notes* columns. `navigator`: an ATT&CK Navigator layer (enterprise) of the techniques on
  those paths, scored by edge count, each marked covered or not.

### Zones (privilege zones)

A zone is a set of target objects. The built-in zone `tier0` holds objects flagged Tier Zero and cannot be
edited or deleted. A custom zone's members are the node results of its CHQL **selector**.

- `GET /zones` → `[Zone]`
- `POST /zones` `{name, description?, selector, color?, weight?, objects?}` → Zone (selector parsed and run; `400` with `position`/`code` on error).
  `selector` may be empty; `objects` (object ids) are added by hand and certified in [zone review](#zone-review)
- `PUT /zones/{id}` same body → Zone (`weight` unchanged if absent; `objects`, if given, replaces the hand-added set)
- `POST /zones/{id}/objects` (analyst) `{"add": [objectid], "remove": [objectid]}` → `{"zone": Zone, "added", "removed",
  "still_matched": [objectid]}`. Members are the selector's matches plus the objects added by hand (up to 10 000; they
  must be in the graph). Added objects are certified (a revoked one comes back); removing one clears its decision, so
  if the selector still matches it, it stays as pending (`still_matched`). Not for `tier0` (use marks).
- `PUT /zones/{id}/weight` `{"weight": 5}` → `{"id","weight"}`: the zone's weight in
  [cross-zone plans](#cross-zone-weighted-plans), 0-100 (default 1; 0 leaves the zone out). Works for `tier0` too.
- `DELETE /zones/{id}` → `{}`
- `GET /zones/{id}/members?offset=0&limit=200` → `{"total": n, "items": [Node]}` (`limit` ≤ 20000). Tier Zero
  (`tier0`) members also carry `tier0_reason` (why, in one sentence) and `tier0_derived`
- `GET /zones/{id}/exposure?top=25` → Tier0Report shape (see [`/tier0`](#tier-zero-exposure-and-choke-points)) for that zone;
  `cut` as above (computed on each request)
- `GET /zones/{id}/levers` → `{"levers": [{"kind","action","edges","principals_cut","percent"}], "elapsed_ms"}`: the
  same `levers` as the [remediation plan](#remediation-planner), without computing the plan
- `POST /zones/membership` `{"ids": [1, 2]}` → `{"1": ["tier0", "z-ab12"]}` (max 20000 ids; nodes in no zone omitted)

`Zone = {"id","name","description","selector","color","builtin": bool,"member_count": n,"weight": n,"objects": [objectid],"error": null}`. `error` says why the
selector failed (it may run for 60 s; a failure is remembered for 5 minutes or until the zone is edited). `color` is a CSS
hex string (default chosen by server).

Zones are also targets for [`/path`](#shortest-paths) (`to_zone`), [`/simulate`](#what-if-simulation) and the
[remediation planner](#remediation-planner).

### Zone review

Each object a custom zone's selector matches is `pending` until an analyst certifies it or revokes it.
Revoked objects are left out of `member_count`, `/members`, exposure, plans and zone paths while the selector
still matches them; objects matched later start as pending. Decisions are keyed by object id
(case-insensitive), so they survive re-ingests. Not available for `tier0` (use marks).

- `GET /zones/{id}/review?status=pending|certified|revoked&offset=0&limit=200` →
  `{"zone", "counts": {"pending","certified","revoked"}, "total", "offset", "items": [{"node": Node, "status", "decision": {"status","by","at","note"?} | null}]}`
  (`total` counts the filtered rows)
- `POST /zones/{id}/review` (analyst) `{"objectids": [..], "status": "certified"|"revoked"|"pending", "note"?}` →
  `{"zone","updated": n,"status"}`; `pending` clears the decision. Up to 10 000 ids per call.

### What-if simulation

`POST /simulate`
```json
{"zone": "tier0",
 "remove_edges": [{"src": 12, "dst": 34, "kind": "MemberOf"}],
 "remove_kinds": ["HasSession"],
 "remove_nodes": [56],
 "add_targets": [78]}
```
All fields optional (`zone` defaults to `tier0`). Response:
```json
{"before": {"exposed_principals": n, "exposure":[KindExposure], "max_depth": d},
 "after":  {"exposed_principals": n, "exposure":[KindExposure], "max_depth": d},
 "reduction": n, "reduction_percent": 12.3, "elapsed_ms": 45.1}
```
`KindExposure` is an entry of Tier0Report `exposure` (`{"kind","with_path","total"}`).

### Remediation planner

`POST /remediation-plan` `{"zone":"tier0","steps":10,"fixed_kinds":["Contains"],"protect_target_membership": true, "respect_fix_cost": true, "live_first": false}`

Each step picks the **choke object** whose fix cuts the most principals off from the zone *entirely*,
computed exactly with a dominator tree over all attack paths. The fix is to remove the choke object's onward
attack edges (listed in `edges`; usually one or a few, e.g. a group's `AdminTo` on a Tier Zero server). The
plan is recomputed after every step. `fixed_kinds` are never proposed
for removal; with `protect_target_membership` (default true) members of zone groups count as part of the
zone, so the planner never proposes removing admins from admin groups. With `respect_fix_cost` (default true)
the `fix_cost` node property applies: choke objects with an edge to or from a `fixed` object are skipped, and
steps touching a `window` object have `"needs_window": true`; `live_first` puts every step without a window
first ([OT.md](OT.md#fix-cost)). Response:
```json
{"baseline": n, "truncated": false, "elapsed_ms": n,
 "steps": [{"node": Node, "edges": [{"src": Node, "dst": Node, "kind": "AdminTo"}],
            "principals_cut": n, "exposed_after": n, "cumulative_reduction_percent": p, "needs_window": false}],
 "levers": [{"kind": "HasSession", "action": "Keep privileged and service accounts off hosts others administer (tiered logons)",
             "edges": n, "principals_cut": n, "percent": p}]}
```
`edges` is capped at 50 per step (`edge_count` gives the full number). `levers` (up to 5) are the kinds of access
whose removal everywhere cuts the most exposed principals: not single changes, but the practices that matter
when most principals have several routes. Runs synchronously; may take seconds
on very large graphs (honours `timeout_ms`, default 120000).

#### Cross-zone (weighted) plans

With `"weighted": true` (`zone` is ignored) the planner works on every zone at once. Each zone counts with
its weight (`PUT /zones/{id}/weight`; `weights` in the request overrides them for this plan only, e.g.
`{"weighted": true, "weights": {"tier0": 10, "z-ab12": 3}}`). Each step severs the choke object with the
largest **weighted cut**: the sum over zones of weight × principals it alone cuts off from that zone, exact
with one dominator tree per zone. A principal exposed to two zones counts in both. Zones of weight 0 are
left out. Other options work as above. Response:
```json
{"weighted": true, "baseline": n, "truncated": false, "elapsed_ms": n,
 "zones": [{"id": "tier0", "name": "Tier Zero", "color": "#e5484d", "weight": 10, "baseline": n}],
 "excluded_zones": ["z-cd34"],
 "steps": [{"node": Node, "edges": [...], "edge_count": n, "score": n, "score_after": n,
            "principals_cut": n, "exposed_after": n, "cumulative_reduction_percent": p, "needs_window": false,
            "zones": [{"id": "tier0", "principals_cut": n, "exposed_after": n}]}]}
```
`baseline` and `score_after` are weighted exposure (sum of weight × exposed principals);
`cumulative_reduction_percent` is relative to it. `principals_cut` / `exposed_after` are summed over zones
without weights. `400` if `weights` names an unknown zone or every zone has weight 0.

CLI: `copperhound plan corp.chg --tier0-weight 10 --zone "Finance=3:MATCH (c:Computer) WHERE c.name STARTS WITH 'FIN' RETURN c"`
(`--zone NAME=WEIGHT:SELECTOR`, repeatable).

### Remediation hand-off (commands and tickets)

Edges are given by object id (`EdgeRef = {"src": "<objectid>", "kind": "MemberOf", "dst": "<objectid>"}`,
names also resolve), up to 200 per call.

- `POST /remediation/commands` `{"edges": [EdgeRef]}` (viewer) →
  `{"items": [{"src": Node, "dst": Node, "kind", "guidance": "<edge help remediation>"|null, "command": "<PowerShell>"|null}], "missing": [EdgeRef]}`.
  Commands remove that one relationship, identifying objects by SID / object id: AD group membership, local
  group membership (AdminTo, CanRDP, CanPSRemote, ExecuteDCOM), explicit ACEs for each ACL edge (filtered by
  the right and its property / extended-right GUID), ownership, constrained and resource-based delegation,
  SID history, gMSA readers, GPO links, certificate template enrolment, Entra group membership and
  ownership, directory role assignments and PIM eligibility, Microsoft Graph app role grants and Azure RBAC
  role assignments. `null` for edges with no single scripted fix (derived, structural, CA-side). Review
  before running: a right that comes from a GPO, an inherited ACE or a parent Azure scope must be fixed
  there.
- `GET /tickets/targets` (viewer) → `[TicketTarget]` with `token_set` instead of the token.
- `PUT /tickets/targets` (admin) `{"targets": [TicketTargetIn]}` replaces the list.
  `TicketTargetIn = {"id"?, "name", "type": "jira"|"servicenow"|"webhook", "enabled", "url", "username"?, "token"?, "project"?, "issue_type"?, "table"?, "labels"?, "fields"?}`;
  `token` absent keeps the stored one, `""` clears it.
  - **Jira** (Cloud or Data Center): `url` is the site, `username` the account email with an API token
    (Basic) or empty with a personal access token (Bearer); `project` required, `issue_type` default `Task`.
    Issues are created with `POST /rest/api/2/issue`; `fields` are merged into the issue fields.
  - **ServiceNow**: `url` is the instance, `username` / `token` a user and password, `table` default
    `incident`; `fields` (e.g. `assignment_group`) are merged into the record.
  - **Webhook**: JSON `{"event": "remediation.ticket", "title", "note", "description", "items": [...], "link"}`,
    with `X-CopperHound-Signature: sha256=<hmac>` when `token` is set. A response
    `{"key"|"id"|"number", "url"?}` is used as the ticket reference.
- `POST /tickets/targets/{id}/test` (admin) → `{"ok": true, "detail"}` or `{"ok": false, "error"}` (Jira
  `GET /rest/api/2/myself`, ServiceNow a one-row table read, webhook a `test` event).
- `POST /tickets` (analyst) `{"target", "edges": [EdgeRef], "title"?, "note"?, "split"?: bool}` →
  `{"created": [{"key", "url"?, "title", "edges"}], "errors": [{"title","error"}], "missing": [EdgeRef]}`.
  One ticket for all edges, or one per edge with `split` (at most 50). `502` when nothing could be created.
- `GET /tickets` (viewer) → the last 500 tickets created, newest first:
  `[{"at","by","target","target_name","key","url"?,"title","edges": ["SRC -[Kind]-> DST"]}]`.

### Posture

- `GET /posture` → `[Snapshot]` oldest first, where
  `Snapshot = {"snapshot_id","created_at","nodes","edges","tier0","exposed_principals","total_principals","exposure_percent","findings":{"critical":n,"high":n,"medium":n,"low":n}, "finding_counts": {"<finding id>": n}, "not_evaluated": ["<finding id>"]}`.
  Findings in `not_evaluated` could not be checked for that snapshot; the counts are the last known ones
- `GET /posture/diff?from=<snapshot_id>&to=<snapshot_id>` →
  `{"from","to","data_drops":[{"kind","domain"?,"before","after"}],"findings":[{"id","title","severity","added": n,"removed": n,"added_items":[ItemLabel],"removed_items":[ItemLabel],"unmeasurable"?: "…"}]}`
  where `ItemLabel = {"key": "...", "label": "ALICE@CORP -[AdminTo]-> WS1.CORP"}` (up to 200 per side). Only
  findings with changes are listed. Snapshots record collected objects per node kind (`kinds`); a kind that
  lost half or more of them (at least 5) is a `data_drop`, and a finding that needs it carries `unmeasurable`:
  its removed items may have stopped being collected rather than been fixed. Snapshots from before 1.0 have
  no counts.
- `DELETE /posture/{snapshot_id}` (admin) removes a history entry.
- `GET /compliance[?env=<id>]` → hygiene score and framework control status (`202` while analysis is
  computing, as for `/findings`):
  `{"snapshot_id","environment","hygiene": 0-100|null,"weights":{"critical":10,"high":5,"medium":2,"low":1},"frameworks":[{"id":"cis"|"nist"|"anssi","name","url","score": 0-100|null,"passed","partial","failed","not_checked","controls":[{"id","title","level"?,"status","findings":[{"id","title","severity","count","accepted","not_checked"}]}]}]}`.
  A control's `status` is `fail` (a finding has open, not accepted, items), `partial` (no open items, but some
  of its findings couldn't be checked with the loaded data), `pass` (no open items, all checked) or
  `not_checked`. `score` is (`pass` + `partial`) / (`pass` + `partial` + `fail`). `hygiene` is the
  severity-weighted share of checked findings with no open items. `level` is ANSSI's (1 most urgent).
  Posture snapshots carry the same numbers in `scores` (`hygiene`, `cis`, `nist`, `anssi`); snapshots
  from before 1.0 have none.
- `GET /tiers` → enabled computers and users per tier (`409` before a graph is loaded; scoped to the
  caller's environments):
  `{"tiered": bool, "computers": {"tier0","tier1","tier2","untiered"}, "accounts": {"tier0","tier1","tier2","tier1_and_tier2"}}`.
  `tiered` is false until some computer has a tier (no operating systems collected, or a graph built
  before 1.0). Accounts are counted once: `tier1_and_tier2` holds those in both.
- `GET /pqc` → post-quantum readiness of the certification authorities (not for environment-scoped users;
  `409` before a graph is loaded):
  `{"key_data": bool, "deprecated_after": "2030-12-31", "disallowed_after": "2035-12-31", "cas": [{"objectid","name","roles":["EnterpriseCA","AIACA"],"thumbprint","algorithm","key_size","parameters","signature_hash","not_after","expires":"YYYY-MM-DD","security_bits","status","status_label"}]}`.
  `status` is `too_weak` (under 112-bit security), `past_disallowed` (valid after 2035), `past_deprecated`
  (a 112-bit key such as RSA-2048 valid after 2030), `expires` (before its deadline), `post_quantum` (ML-DSA,
  SLH-DSA) or `unknown`; dates per NIST IR 8547. One entry per certificate, worst first. `key_data` is
  false when the graph has CAs but no key data (SharpHound input).

### Data quality

`GET /quality` → `{"domains": [...], "tenants": [...], "unknown_objects", "advice": {code: text}}` — per AD domain: users, enabled computers,
`session_coverage` (% of enabled computers with `HasSession`), `local_group_coverage` (% with inbound
`AdminTo` / `CanRDP` / `CanPSRemote` / `ExecuteDCOM`), `acl_coverage` (% of objects whose security
descriptor was read; `null` when the collector does not say); per Entra tenant: object counts,
`role_assignments`, `memberships`, `app_owner_coverage`, `device_owner_coverage`, `subscriptions`. Both carry
`collected_at` (newest source naming the domain / tenant; `collected_at_exact: false` when only the file date
is known), `age_days`, `sources`, short plain-language `warnings` (coverage below 10 % for sessions / local
groups, below 90 % for ACLs, missing role assignments, memberships, owners or subscriptions, data older than
30 days) and `warning_codes` (one per warning; `sessions`, `local_groups`, `acl`, `stale`, `az_roles`,
`az_members`, `az_owners`, `az_subscriptions`). `advice` explains how to fix each code, and `unknown` the
`unknown_objects` count (objects referenced but never described). `uncollected_domains`
(`[{"name","objectid","tier0"}]`) lists domains with no user, group or computer collected (only referenced by a trust or a foreign member, or their objects never loaded). `not_checked` lists the findings the data
can't support at all, by the data they need:
`[{"source": "sessions", "label": "Sessions", "how": "…", "findings": [{"id", "title", "severity"}]}]`. A finding
is listed when a label, relationship kind or property its query requires is absent from the graph and the source
that provides it wasn't collected (so absent derived edges, such as no ESC1 template, don't count); a listed
finding can't have results. Sources: `ad`, `sessions`, `local_groups`, `adcs`, `ca_keys`, `template_keys`,
`kerberos_enc`, `ntlm`, `entra`, `conditional_access`, `consent`, `sccm`, `mssql`, `ot`. `data_drops`
(`[{"kind","domain"?,"before","after"}]`) lists node kinds whose collected objects fell by half or more between
the last two posture snapshots, overall or (`domain`) in one domain (see [Posture](#posture)). Also available on the command line: `copperhound quality <graph>`.

---

## 5. Reports, notifications, schedules and alerts

Notification, schedule and alert-rule configuration is **admin-only** (it holds outbound targets and
secrets); the alert history is readable by **analysts**. Changes are [audited](#audit-log-admin) (e.g.
`"PUT /notify/channels"`). Stored in `<data>/notify.json`, `<data>/schedules.json`, `<data>/alert_rules.json`.

### Reports

`GET /report?format=html|pdf|md|csv&kind=full|executive&title=&plan_steps=10&items=25&download=1[&env=<id>]` — a
self-contained assessment report for the current snapshot.

- `kind=full` (default): posture grade, exposure, findings with measured impact, posture trend, remediation plan,
  choke points and per-finding details. With custom zones, it adds exposure per zone and a
  [cross-zone plan](#cross-zone-weighted-plans) by zone weight (HTML, PDF and Markdown). CSV has one row per finding item, with the source (`object_id`) and, for edges, the target (`target_object_id`) object ids,
  and a `status` column (`open`, or `accepted` for accepted findings and items, which are listed rather than left out).
- `kind=executive`: one or two pages: the grade and why, exposure and critical/high findings with the change since
  the previous snapshot, new and resolved findings, the biggest risks, the first five plan steps and accepted
  risks. HTML, PDF or Markdown (`400` for CSV).

HTML has inline CSS/SVG and no scripts. PDF (`application/pdf`, A4) embeds subsets of Liberation Sans, has a
bookmark per section and the same numbers as the HTML. Downloads are named `copperhound-report-<snapshot>.<ext>`
or `copperhound-executive-summary-<snapshot>.<ext>`. `202` while analysis is computing. See also
[Risk acceptance](#risk-acceptance) and [`env`](#environments-scope-by-domain--tenant).

CLI: `copperhound report <graph> -o report.html|.pdf|.md|.csv` (`--executive` for the summary: `.html|.pdf|.md`;
`--zone NAME=WEIGHT:SELECTOR` and `--tier0-weight` add zones).

### Notification channels (admin)

`GET /notify/channels` → `{"channels":[ChannelOut]}`

```jsonc
// ChannelOut — secrets are never returned
{"id":"c-1a2b3c4d5e6f","name":"SOC hook","type":"webhook","enabled":true,
 "url_set":true,"url_hint":"https://hooks.example.com/…","secret_set":true}            // webhook
{"id":"…","name":"…","type":"slack","enabled":true,"url_set":true,"url_hint":"https://hooks.slack.com/…"}
{"id":"…","name":"…","type":"teams","enabled":true,"url_set":true,"url_hint":"https://…/…",
 "teams_format":"adaptive"}                                                              // or "messagecard"
{"id":"…","name":"…","type":"email","enabled":true,"smtp_host":"smtp.example.com","smtp_port":587,
 "smtp_security":"starttls","smtp_username":"pd","smtp_password_set":true,
 "email_from":"CopperHound <pd@example.com>","email_to":["soc@example.com"]}
```

`PUT /notify/channels` `{"channels":[ChannelIn]}` replaces the **whole list** and returns the same shape as
`GET`.

```jsonc
// ChannelIn
{"id"?: "c-…",               // omit for a new channel (server assigns c-<12 hex>)
 "name": "1-100 chars", "type": "webhook|slack|teams|email", "enabled"?: true,
 "url"?: "https://…",        // webhook/slack/teams: required on create; http(s) only
 "secret"?: "…",             // webhook only: HMAC-SHA256 key
 "teams_format"?: "adaptive|messagecard",
 "smtp_host"?: "…", "smtp_port"?: 587, "smtp_security"?: "starttls|tls|none",
 "smtp_username"?: "…", "smtp_password"?: "…", "email_from"?: "…", "email_to"?: ["…"]}
```

- **Secret fields** (`url`, `secret`, `smtp_password`): absent or `null` keeps the stored value of the
  channel with the same `id` and `type`; `""` clears it; a string replaces it. The UI can send back what
  `GET` returned plus only the fields the user typed.
- Validation (`400 {"error"}`): name 1-100 chars, ≤ 50 channels, unique ids, URL scheme `http`/`https` with
  a host, `smtp_host` a bare host name, `email_from` and 1-50 `email_to` valid addresses, credentials
  refused with `smtp_security:"none"`. `smtp_port` defaults to 587 (`starttls`), 465 (`tls`, implicit TLS)
  or 25 (`none`).
- Removing a channel that a schedule or the alert rules still reference is allowed; those deliveries then
  report `"error":"unknown channel"`.
- `POST /notify/channels/{id}/test` sends a test message (also when the channel is disabled) and returns
  **Delivery**: `{"channel":"c-…","name":"…","ok":true,"attempts":1,"error"?: "HTTP 404: …"}` — `200` even
  when delivery failed (check `ok`); `404` for an unknown id. Can take up to ~1 min when the target is
  unreachable (retries).

**Delivery behaviour.** HTTP: 10 s connect / 15 s total timeout, redirects **not** followed. SMTP: 30 s. Up
to 3 attempts (backoff 2 s, 6 s) on network errors, timeouts, HTTP 429 / 5xx and transient SMTP errors;
other 4xx fail immediately. TLS is rustls (no OpenSSL); `starttls` requires the upgrade. Disabled channels
are skipped by schedules and alerts (`"error":"channel disabled"`).

**Payloads.**
- *Generic webhook*: `POST` JSON
  `{"source":"copperhound","event":"report|alert|test","sent_at":"RFC3339","title","text","facts":[{"name","value"}],"link":"…|null","data":{…}}`
  with headers `X-CopperHound-Event: <event>` and, when a secret is set,
  `X-CopperHound-Signature: sha256=<hex HMAC-SHA256(secret, raw request body)>`. Verify against the raw
  bytes, not re-serialised JSON.
- *Slack*: `{"text":"*title*\n…","unfurl_links":false}` (mrkdwn).
- *Teams*: `adaptive` — `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":<AdaptiveCard 1.4>}]}`
  (Workflows / Power Automate webhooks); `messagecard` — legacy Office 365 connector `MessageCard`.
- *Email*: plain-text body; scheduled reports attach the rendered report
  (`copperhound-report-<snapshot>.<html|md|csv>`).
- `link` is `COPPERHOUND_PUBLIC_URL` (e.g. `https://copperhound.corp.example`) when set, otherwise `null`.

**SSRF note.** The server makes outbound requests to admin-configured URLs and SMTP hosts. Internal
addresses are deliberately allowed (on-prem chat / SIEM relays); restrict egress at the network level if
admins should not reach internal services through CopperHound.

### Scheduled reports (admin)

```jsonc
// Schedule
{"id":"s-…","name":"Weekly posture","enabled":true,
 "when": {"kind":"daily","at":"07:30"}                    // HH:MM (two digits each), UTC
       | {"kind":"weekly","weekday":"mon","at":"07:30"}   // mon…sun (full names accepted on input, stored as 3 letters)
       | {"kind":"interval","hours":6},                   // 1-744, counted from the previous run
 "format":"html|pdf|md|csv",      // email attachment format
 "report":"full|executive",       // attached report (executive: not csv)
 "title":"",                      // report / message title ("" → name)
 "plan_steps":10,                 // 0-50 remediation-plan steps in the attached report
 "channels":["c-…"],
 "created_at":"RFC3339","next_run":"RFC3339|null","running":false,
 "last_run":"RFC3339|null","last_status":"ok|partial|failed|skipped|null","last_error":"…|null",
 "last_deliveries":[Delivery]}
```

- `GET /schedules` → `{"schedules":[Schedule],"public_url":"…|null"}`
- `POST /schedules` `{"name","when","format"?:"html","report"?:"full","title"?:"","plan_steps"?:10,"channels":["c-…"],"enabled"?:true}` → `Schedule`
- `PUT /schedules/{id}` same body (full replacement of the definition; run history kept; `next_run` recomputed) → `Schedule`
- `DELETE /schedules/{id}` → `{}`
- A report due while the analysis runs waits for it, up to an hour.
- `POST /schedules/{id}/run` → `202 {"started":true}`; `409` if already running; `404` unknown id. The run
  happens in the background — poll `GET /schedules` for `running` / `last_status`. A manual run does not
  move `next_run` (except for `interval` schedules, which count from the last run).
- Validation (`400`): name 1-100 chars, valid `when`, `format` and `report`, title ≤ 200 chars, `plan_steps` ≤ 50, 1-20
  existing channel ids, ≤ 100 schedules.
- A background task checks for due schedules every 20 s; a run missed while the server was down happens once
  at the next check. `skipped` = no finished analysis (no graph yet, or analysis still computing).
  `partial` = some channels failed.
- Message: grade, exposure % (exposed / total principals), counts by severity, top 5 findings and the delta
  vs. the previous posture snapshot. Webhook `data`:
  `{"snapshot_id","grade","exposure_percent","exposed_principals","total_principals","findings":{"critical","high","medium","low"},"top_findings":[{"id","title","severity","count"}],"not_evaluated":[id],"delta":{"previous_snapshot_id","previous_grade","previous_exposure_percent","exposure_points","new_findings":[id],"resolved_findings":[id],"item_change"}|null}`
- The report itself (with the remediation plan) is rendered only when one of the channels is email.

### Change alerts

After every ingest that produces a new posture snapshot (manual, watch folder, API), the posture is
compared with the previous one (`<data>/alert_state.json` keeps the exposed-principal set as 64-bit hashes
and the top choke points). Evaluation and delivery run in the background and never block ingest.

`GET /alerts/rules` (admin) → `AlertRules`; `PUT /alerts/rules` (admin) with the full object (missing fields
take the defaults) → `AlertRules`.

```jsonc
// AlertRules (defaults shown)
{"enabled":false,
 "channels":[],                                 // existing channel ids (≤ 20); ≥ 1 when enabled
 "grade_worse":true,                            // grade letter got worse (A→B…)
 "exposure_increase_points":5.0,                // exposure % rose by ≥ X points; null = off (0-100)
 "new_finding_severities":["critical","high"],  // finding types with 0 items before and > 0 now; [] = off
 "new_tier0_principals_min":10,                 // ≥ N principals newly have a path to Tier Zero; null = off (≥ 1)
 "choke_points_changed":false,                  // the top-N choke-point edge set changed
 "choke_points_top":10,                         // N, 1-100
 "watch":[]}                                    // object ids or names (≤ 500): alert when one newly has a path to Tier Zero
```

The first ingest never alerts. The exposed-set and choke-point rules need state saved by a previous ingest
(they start working from the second ingest that saves it); grade, exposure and findings fall back to the
previous posture snapshot. Accepted findings never trigger new-finding alerts.

`GET /alerts?limit=100` (analyst; max 500) → `{"alerts":[Alert]}` newest first. Stored in
`<data>/alerts.jsonl` (rotates to `alerts.1.jsonl` at 8 MB).

```jsonc
// Alert
{"id":"a-…","ts":"RFC3339","snapshot_id":"g-…","previous_snapshot_id":"g-…",
 "grade_before":"B","grade_after":"D","exposure_before":3.0,"exposure_after":9.5,
 "triggers":[{"rule":"grade_worse|exposure_increase|new_findings|new_tier0_principals|choke_points_changed|watched_gained_path","message":"…"}],
 "new_findings":[{"id","title","severity","count"}],
 "new_tier0_principals":3,"new_tier0_sample":["ALICE@CORP.LOCAL"],      // ≤ 10 names
 "choke_points_added":["A -[GenericAll]-> B"],"choke_points_removed":[], // ≤ 10 each
 "new_paths":[{"objectid","name","kind","watched":true,                 // watched first, then the sample
               "hops":[{"src","src_name","kind","dst","dst_name"}]}],   // a shortest path into Tier Zero at that snapshot
 "deliveries":[Delivery]}
```

**Watched principals.** `watch` fires `watched_gained_path` for a listed user, computer, service principal or
group that has an attack path to Tier Zero now and had none at the previous ingest. Groups count too (a group
"has a path" when the group itself does). An object added to the list since the last ingest fires only if it
is a principal known to have been unexposed then; otherwise it is recorded and can fire from the next ingest
on. Every alert with `watched_gained_path` or `new_tier0_principals` carries `new_paths`: one shortest path
per principal, which the Alerts page draws on the canvas.

Alerts are recorded only when at least one rule fired and `enabled` is true. They are in the history before
they are sent; `deliveries` is empty until then. `grade_worse` compares letters only: a snapshot without Tier
Zero objects has no grade (`-`) and fires nothing. Alert webhooks use
`event:"alert"` with the `Alert` object as `data`.

### SIEM export (admin)

One event stream for a SIEM: audit entries, change alerts, a posture summary per snapshot and the status of
each finding per snapshot. While export is on, every event is appended to `<data>/siem/events.jsonl` with an
increasing `seq` (rotates to `events.1.jsonl` at 64 MB; pruned with the audit log by retention). Each
destination remembers the last `seq` it delivered (`<data>/siem/state.json`), so a restart or an outage
resumes where it stopped. Delivery is at least once: deduplicate on `id`.

```jsonc
// Event
{"seq":42,"id":"<instance>-42","ts":"RFC3339",
 "kind":"audit|alert|posture|finding",
 "action":"…",            // audit: the audit action ("login-failed", "PUT /users/{name}"…); alert: "alert";
                          // posture: "snapshot"; finding: "open" | "resolved"
 "severity":"info|low|medium|high|critical",
 "message":"one line for people",
 "user":"…","src_ip":"…", // audit only, when known
 "data":{…}}              // audit: the AuditEntry; alert: the Alert (without deliveries);
                          // posture: the Snapshot plus "grade" and "previous_snapshot_id";
                          // finding: {"snapshot_id","finding_id","title","finding_severity","category","mitre",
                          //           "count","added","removed","accepted","added_sample","removed_sample"}
```

Severity: failed sign-ins and denied requests are `medium`, a lock-out `high`, other failed requests and
changes to accounts, SSO, SCIM, SIEM, collectors, notifications, backups and the database `low`, the rest
`info`. Alerts are `high` when principals newly reach Tier Zero, otherwise `medium`. A finding event carries
the finding's severity while it has items, `info` once resolved. Finding events are sent for findings with
items and for those that just went to zero.

`GET /siem` → `{"enabled","destinations":[Destination],"latest_seq","oldest_seq"}`.
`PUT /siem` with `{"enabled":bool,"destinations":[…]}` replaces the configuration (≤ 20 destinations;
omitted ones are removed). A new destination starts with events recorded from then on.

```jsonc
// Destination (GET; token never returned)
{"id":"s-…","name":"…","type":"syslog|splunk|sentinel|http","enabled":true,
 "kinds":[],                     // subset of audit, alert, posture, finding; [] = all
 "min_severity":"info",
 // syslog
 "host":"…","port":6514,         // default 6514 for TLS, 514 otherwise
 "transport":"tls|tcp|udp","format":"cef|json","framing":"octet|newline","facility":16,
 // splunk, http, sentinel
 "url":"…","token_set":true,
 "header":"",                    // http: header carrying the token; "" = Authorization: Bearer
 "index":"","sourcetype":"",     // splunk ("" = token default / "copperhound")
 "tenant_id":"","client_id":"","dcr_id":"dcr-…","stream":"Custom-CopperHound_CL",
 "authority":"https://login.microsoftonline.com",   // sentinel
 "ca_pem":"",                    // extra trusted CAs for TLS syslog and HTTPS
 "status":{"cursor","pending","delivered","skipped","last_ok","last_error","failures"}}
```

On `PUT`, `token` (HEC token, Sentinel client secret, HTTP credential) absent or `null` keeps the stored
one, `""` clears it. A stored token is dropped when the URL's origin changes (and for Sentinel also the
tenant, client or sign-in authority). Sentinel URLs must be `https` (`http` only on loopback).

How each type sends a batch:

- **syslog**: one RFC 5424 message per event (`<PRI>1 TS HOST copperhound - KIND - MSG`), PRI from the
  facility and severity (critical → 2 … info → 6). MSG is ArcSight CEF
  (`CEF:0|CopperHound|CopperHound|VERSION|kind:action|message|0-10|rt= externalId= cat= act= msg= suser= src=
  requestMethod= request= outcome= cn1= cs1=<data JSON>`) or the event JSON. TCP and TLS use one connection
  per batch with octet-counting (RFC 6587) or newline framing. Messages are capped at 8 KB over UDP and
  64 KB otherwise; past that, `data` is dropped (`cs1` omitted, or `"data":{"truncated":true}`).
- **splunk**: `POST <url>/services/collector/event` (when the URL has no path) with
  `Authorization: Splunk <token>`, one `{"time","host","source":"copperhound","sourcetype","index","event"}`
  per event.
- **sentinel**: client-credentials sign-in (`https://monitor.azure.com//.default`), then
  `POST <url>/dataCollectionRules/<dcr_id>/streams/<stream>?api-version=2023-01-01` with rows
  `{"TimeGenerated","EventId","Seq","Kind","Action","Severity","Message","User","SrcIp","Data"}`.
- **http**: `POST <url>`, `application/x-ndjson`, one event per line.

Up to 500 events (768 KB) per request. A failed batch is retried with backoff (5 s doubling to 5 min, or the
receiver's `Retry-After`); `last_error` says why.

`POST /siem/destinations/{id}/test` sends one `kind:"test"` event outside the stream → `{"ok":true}` or
`{"ok":false,"error"}`. `POST /siem/destinations/{id}/skip` drops the destination's backlog (counted in
`skipped`) → as `GET /siem`.

`GET /siem/events?after=<seq>&limit=1000&kinds=audit,alert` (limit ≤ 5000) → `{"events":[Event],"next",
"skipped","latest"}`: events after `seq`, oldest first. Pass `next` as `after` on the following call; it
advances past events filtered out by `kinds`. `skipped` counts events after `after` that rotation already
removed.

A destination's `status.skipped` counts events it did not get: removed by rotation or retention before their turn,
or refused. When a receiver answers `400`, `413` or `422` three times in a row, the batch is sent in smaller
pieces; events it still refuses are skipped and counted once it accepts others, and `last_error` says why.
If it refuses everything, events are kept and retried for 20 attempts before they are skipped.

### MCP server for AI assistants

`POST /mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI assistant can
look at the graph for you. It uses the Streamable HTTP transport with plain JSON responses: no event stream
(`GET /mcp` → 405) and no sessions. Protocol versions `2025-11-25`, `2025-06-18` and `2025-03-26`; an
`MCP-Protocol-Version` header with any other value → 400. Requests from a browser must come from the
server's own origin (an `Origin` that doesn't match `Host` → 403). Batches aren't supported.

Authenticate like any API client, preferably with a personal API token. Viewers and up may use it. Every
tool is read-only and runs the matching REST call as the same account, so roles, environment limits and
the audit log apply as they do for the API.

| Tool | Does | REST call |
|---|---|---|
| `graph_summary` | object and edge counts | `GET /stats` |
| `search_objects` | find objects by name or object id | `GET /search` |
| `get_object` | properties and edge counts (by `id` or `objectid`) | `GET /nodes/{id}` |
| `get_edges` | inbound or outbound edges, optionally of one kind | `GET /nodes/{id}/edges` |
| `shortest_path` | shortest attack path to an object or to Tier Zero | `POST /path` |
| `run_chql` | a CHQL query (30 s limit) | `POST /query` |
| `list_findings` | open findings with severity, count and impact, and those that could not be evaluated | `GET /findings` |
| `get_finding` | one finding with guidance and items | `GET /findings/{id}` |
| `tier_zero_exposure` | exposure and choke points | `GET /tier0` |
| `identity_risk` | riskiest identities, or one object's score | `GET /identities`, `GET /nodes/{id}/risk` |
| `detection_coverage` | silent paths and coverage per edge kind | `GET /detection` |

A tool result is the REST response as JSON text (cut at 100,000 characters). Errors, bad or unknown arguments and
"analysis still running" come back as results with `"isError": true`, so the assistant can correct itself.

For assistants that only start local servers, `copperhound mcp --server https://copperhound.example.com`
relays stdin/stdout to the endpoint. The token comes from `--token-file <file>` or `COPPERHOUND_TOKEN`;
`--token` still works, with a warning, because other programs on the computer can read it. A plain
`http://` server is refused unless it is this computer or you pass `--allow-http`
(`COPPERHOUND_ALLOW_HTTP=1`). For example, in an MCP client configuration:

```json
{"mcpServers": {"copperhound": {"command": "copperhound", "args": ["mcp", "--server", "https://copperhound.example.com"],
  "env": {"COPPERHOUND_TOKEN": "<personal API token>"}}}}
```

Clients that speak Streamable HTTP can use `https://copperhound.example.com/api/v1/mcp` directly with an
`Authorization: Bearer <token>` header.

---

## 6. Administration

### Own account and API tokens

- `GET /me` → `{"username","role","created_at","last_login","disabled","source","mfa","via_token","tokens":[Token],"permissions":{"analyse","upload","modify","admin"}}`
- `PUT /me/password` `{"current_password","new_password"}` (≥ 12 chars; signs out the user's other sessions;
  not allowed with an API token → `403`; SSO accounts → `400`) → `{"changed": true, "note"}`
- `GET /me/tokens` → `{"tokens":[Token]}`
- `POST /me/tokens` `{"name","expires_days"?}` (`expires_days` 1-3650; omit for no expiry) → `Token` plus
  `"token":"cht_…"` (**shown once**; only a SHA-256 hash is stored) and `"bloodhound_key"` (for
  [`bhesignature`](#8-bloodhound-compatible-api-apiv2) signing)
- `DELETE /me/tokens/{id}` → `{"deleted": "<id>"}`
- `GET /me/fixlist` → the caller's fix list (the web client's what-if list of edges, edge kinds and nodes), or
  `null`; `PUT /me/fixlist` with a JSON object (≤ 8 MiB) replaces it → `{"saved": true}`. Stored per user in
  `<data>/fixlists/`; not audited. Optional `"revs": [text]` names the revisions the list builds on, its own last:
  `409` when the stored list's last revision is not among them (saved elsewhere since).

`Token = {"id","name","prefix","created_at","expires_at","last_used"}`. For using tokens see
[Authentication](#authentication).

### Two-factor sign-in (TOTP)

Local accounts can protect password sign-in with a TOTP authenticator (RFC 6238: SHA-1, 30 s, 6 digits, ±1
step, each code accepted once) and 10 one-time recovery codes. API tokens and SSO accounts are not affected.
Changes need an interactive session (not an API token; otherwise `403`).

- `GET /me/mfa` → `{"enabled", "pending", "recovery_codes_left"}`
- `POST /me/mfa/setup` → `{"secret", "uri": "otpauth://…", "qr_svg"}` (new pending secret; refused while on)
- `POST /me/mfa/enable` `{"code"}` → `{"enabled": true, "recovery_codes": [...], "note"}` (shown once; stored hashed)
- `POST /me/mfa/disable` `{"code"}` (current code or a recovery code) → `{"enabled": false}`
- `DELETE /users/{name}/mfa` (admin) — reset for a lost device; ends the user's sessions →
  `{"username", "mfa": false}`

At sign-in, send the code as `otp` to `POST /login` (see [Authentication](#authentication)).
`GET /users` shows `"mfa": true` per account.

### Users (admin)

- `GET /users` → `{"users":[User],"roles":[{"id","description"}]}` where
  `User = {"username","role","created_at","disabled","last_login","tokens":[Token],"source":"local"|"oidc","mfa","environments":[]}` (SAML accounts also report `"oidc"`)
- `POST /users` `{"username","password","role","environments"?:[]}`
- `PUT /users/{name}` `{"role"?,"password"?,"disabled"?,"environments"?}` — `environments` replaces the list,
  `[]` lifts it; see [Environment-limited accounts](#environment-limited-accounts).
- `DELETE /users/{name}` → `{"deleted": "<name>"}`
- `DELETE /users/{name}/tokens/{id}` revokes another user's token → `{"deleted": "<id>"}`
- The last enabled admin cannot be demoted, disabled or deleted (`400`). Disabling or resetting a password
  ends that user's sessions. SSO accounts have no password (`password` → `400`; see
  [SSO accounts](#sso-accounts)).
- Stored in `<data>/users.json` (Argon2id hashes).

### Environment-limited accounts

`environments` lists the AD domains (domain SIDs) and Entra tenants (tenant ids) a viewer or analyst may see,
as `/environments` reports them; empty means all. Ids are stored upper-case, at most 200. Admins and uploaders
cannot be limited (`400`); changing an account's role to one of those clears the list. `GET /me` reports
`"scoped": true` for limited accounts. Changes apply to open sessions and API tokens immediately.

A limited account works on a view of the graph: the objects of its environments, plus objects that belong to
no domain or tenant but are directly connected to them, and the relationships between those. Node ids are
the view's own; `generation` is the graph's. Every open route answers from the view: `/stats`, `/search`,
`/nodes…`, `/columns`, `/subgraph`, `/path`, `/query` (also on past graphs, and `/query/compare`), `/history/graphs`, `/tier0`, `/tier0/cheapest`, `/edges/…`, `/edge-kinds`,
`/node-kinds`, `/environments`, `/quality`, `/findings…` (computed for the view on first request: `202`
until ready), `/simulate`, `/remediation-plan`, `/remediation/commands`, `/zones` (members, exposure,
membership; hand-added objects outside the view are left out), `/network`, `/network/exposure` and `/report`
(without posture history). Reading saved queries, accepted risks, path costs and kind styles, and managing
one's own saved queries, account and tokens, also work.

Every other route answers `403` (`"not available to accounts limited to some environments"`): uploads,
sources, jobs, ingest, posture, finding history, risk acceptance, marks, zone changes, tickets and alerts.
Views are built on first use (about 0.25 s for 375,000 objects and 2 million relationships) and rebuilt after
an ingest or a change of marks; each limited account's findings are then computed once per view.

### Audit log (admin)

- `GET /audit?limit=200&user=&action=` → `{"entries":[{"ts","user","role","action","method","path","status","ip","detail"}]}` newest first.
- Records every request that changes something (`action` = `"POST /zones"`, `"PUT /users/{name}"`, …),
  except `POST`s that only read (`/query`, `/path`, `/simulate`, `/remediation-plan`,
  `/remediation/commands`, `/subgraph`, `/nodes/resolve`, `/nodes/filter`, `/query/compare`,
  `/zones/membership`, `/zones/{id}/objects`) and saving one's own fix list. Tier Zero / owned marks carry a
  `detail` naming the object and the change. Also `login`,
  `login-failed`, `login-locked`, `denied`, `database-cleared`, and the SSO actions `sso-login`,
  `sso-login-failed`, `sso-config-changed` (see [SSO audit actions](#sso-audit-actions)). Stored in
  `<data>/audit.jsonl` (rotates at 64 MB).

### Settings and watch folder (admin)

- `GET /settings` → `{"settings":{"watch":{"enabled","dir","mode","settle_seconds","archive","keep_archives"},"analysis":{"unified_tier0":true},"ingest":{"merge_policy":"newest","session_window_hours":0,"session_max_age_days":0,"esc15_unpatched_cas":false,"password_writeback":false},"agent":{"retention_days":30,"stale_days":90}},"watch_dir_resolved","watch_status":{"last_scan","last_import","last_job","imported_files","pending":[],"last_error"}}`
- `PUT /settings` with the `settings` object. Omitted fields take their defaults.
- `analysis.unified_tier0` (default `true`): AD and Entra ID Tier Zero form one target set and `/tier0` and
  `/path` follow edges across the hybrid boundary (`SyncedTo*`, `SeamlessSSO`, `EntraConnectCredentials`).
  `false` keeps each realm separate. Changing it drops the cached `/tier0` report.
- `ingest`: see [Collection-aware merging](#collection-aware-merging-and-sources).
- `agent.retention_days` (1–3650, default 30) and `agent.stale_days` (0–3650, default 90): see
  [Agent](#agent-sessions-and-local-groups).
- `retention`: `{"history_days","archive_days","uploads_days","audit_days"}`, each 0–36500, 0 (default) keeps
  forever, and `keep_graphs` (0–100, default 3): past graphs kept for [past snapshots](#past-snapshots). See
  [Retention](#retention-admin).
- `updates`: `{"enabled": false, "repo": "BenTheCyberOne/Copperhound", "api_url": "https://api.github.com",
  "prereleases": false}`. See [Update check](#update-check).

### Update check

Off by default, so the server makes no outbound request. When `settings.updates.enabled` is on, the server asks
`{api_url}/repos/{repo}/releases` once a day (and when the setting changes) for the newest release that is not a
draft, skipping pre-releases unless `prereleases` is on. Any GitHub-compatible releases API works: a fork on
GitHub sets `repo`, one on Gitea or Forgejo also sets `api_url` to `https://<host>/api/v1`. The request sends
only a fixed `User-Agent: CopperHound-update-check`: no version, token or instance id. `HTTPS_PROXY` is honoured.

- `GET /updates` (any role) → `{"enabled": false, "current": "1.0.2"}` while off; when on
  `{"enabled": true, "current", "repo", "checking", "checked_at", "latest", "newer": bool, "url", "published_at", "error"}`
  (`latest` is the release tag, `url` its page; `null` until the first check). Nothing is fetched.
- `POST /updates/check` (admin) → the same, after checking now (waits for a check already running).
  `400` while off.
- **Watch folder.** When enabled, the server polls the folder (default `<data>/watch`; see
  [`COPPERHOUND_WATCH_DIR`](#9-environment-variables)) every 10 s. A collector file (any upload extension) is imported once its size and
  mtime are unchanged for `settle_seconds` and every file in the drop has settled. Files are **moved** into
  uploads and an ingest job starts (`trigger: "watch"`). `replace` mode archives the previous uploads to
  `<data>/archive/` (last `keep_archives` kept; deleted if `archive` is false); `merge` adds to them.

SSO settings live under `/settings/sso` and `/settings/saml` (see [Single sign-on](#7-single-sign-on)).

### Retention (admin)

A pass runs at start-up and daily with `settings.retention`:

| Setting | Removes |
|---|---|
| `history_days` | posture snapshots older than this (the newest is always kept), and past graphs older than this |
| `keep_graphs` | past graphs beyond the newest this many (a count; default 3) |
| `archive_days` | watch-folder archives (`<data>/archive/<stamp>`) older than this |
| `uploads_days` | uploads not modified for this long; the graph is rebuilt without them |
| `audit_days` | audit log and fired-alert entries older than this |

- `GET /retention` → `{"settings": {...}, "would_remove": Report}`: what a pass would remove now.
- `POST /retention/run` → `{"removed": Report}`; recorded in the audit log as `retention`.

`Report` = `{"snapshots": [id], "graphs": [id], "archives": [name], "uploads": [name], "audit_entries": n, "alert_entries": n, "errors": [text]}`.
`errors`: what could not be removed; the pass goes on and the next one tries again.

### Built-in LDAP collector (admin)

The server reads domain controllers itself (no SharpHound run):

- `GET /collect/ldap` → targets (`password` never returned; `password_set`, `running`, `last_run`,
  `last_ok`, `last_error`, `last_objects`, `last_seconds`).
- `PUT /collect/ldap` `{"id"?, "name", "enabled", "url": "ldaps://dc01.corp.local", "starttls"?, "allow_plain"?, "insecure_skip_verify"?, "bind_dn", "password"?, "base_dn"?, "include_configuration"?: true, "interval_hours"?: 24, "probe"?: false, "assume_ntlm_allowed"?: false}`
  — create or update (omit `password` to keep it). Plain `ldap://` needs `starttls` or an explicit
  `allow_plain`.
- `POST /collect/ldap/{id}/test` → `{"ok", "dns_host_name", "default_naming_context"}` or `{"ok": false, "error"}`.
- `POST /collect/ldap/{id}/run` → `{"started": "<id>"}`.
- `DELETE /collect/ldap/{id}` → `{"deleted": "<id>"}`.

A run binds (simple bind over TLS), reads the RootDSE, pages through the domain and configuration partitions
with the SD flags control (owner + DACL, readable without admin rights), completes `member` beyond 1,500
values by range retrieval, reads the LAPS schema GUIDs, writes `uploads/ldap-<name>.ldif.gz` (replaced each
run) and queues an ingest. Enabled targets run every `interval_hours` (0 = manual). Sessions and local groups
are not in LDAP. The bind password is stored in `<data>/ldap_collect.json`.

With `probe` (opt-in, active traffic), the run also probes every enabled computer with a DNS host name, 32 at
a time: an SMB2 negotiate on 445 (signing required → `smbsigning`), and on DCs a TCP check of 389 / 636
(`ldapavailable`, `ldapsavailable`) plus a simple bind on 389 with a throwaway DN and random password
(`strongerAuthRequired` → `ldapsigning: true`, `invalidCredentials` → `false`; the target's credentials are
never sent without TLS). Enterprise CA hosts get an unauthenticated `GET http://<host>/certsrv/`; a 401 offering
NTLM or Negotiate sets `hasvulnerableendpoint` and `httpenrollmentendpoints`. The facts are written into the
LDIF as `copperhound-*` attributes. `assume_ntlm_allowed` (only with `probe`) records
`restrictoutboundntlm: false` and `restrictoutboundntlmassumed: true` on probed computers, so relay edges can
be derived without SharpHound. WebClient, LDAPS channel binding, HTTPS EPA and CA RPC encryption are not
probed.

### Entra collector (admin)

Reads Conditional Access policies and OAuth2 permission grants from Microsoft Graph (client credentials),
to go with AzureHound data:

- `GET /collect/entra` → targets (`client_secret` never returned; `secret_set`, `running`, `last_run`,
  `last_ok`, `last_error`, `last_policies`, `last_grants`, `last_seconds`).
- `PUT /collect/entra` `{"id"?, "name", "enabled", "tenant_id", "client_id", "client_secret"?, "authority"?, "graph"?, "interval_hours"?: 24}`
  — create or update. `tenant_id` and `client_id` are GUIDs. Omit `client_secret` to keep the stored one;
  it is kept only while the tenant, client and endpoints stay the same. `authority` (default
  `https://login.microsoftonline.com`) and `graph` (default `https://graph.microsoft.com`) select a sovereign
  cloud and must be `https://`.
- `POST /collect/entra/{id}/test` → `{"ok", "checks": {"policies": {"ok", "error"?}, "grants": {…}}}` or
  `{"ok": false, "error"}` when sign-in fails.
- `POST /collect/entra/{id}/run` → `{"started": "<id>"}`; 409 while running.
- `DELETE /collect/entra/{id}` → `{"deleted": "<id>"}`.

A run reads `/v1.0/identity/conditionalAccess/policies` (`Policy.Read.All`), `/v1.0/oauth2PermissionGrants`
and service principal names (`Directory.Read.All`), following `@odata.nextLink` on the Graph host only and
honouring `Retry-After`. It writes `uploads/entra-<name>.json` (`copperhound-entra`, replaced each run) and
queues an ingest. The secret is stored in `<data>/entra_collect.json`.
### Collector clients (admin)

- `POST /collectors` `{"name", "kind": "sharphound|azurehound|bloodhound-python|ldap|agent", "interval_hours"?: 24}`
  → `{"collector": Collector, "token": "cht_…" (shown once), "token_id", "bloodhound_key", "note", "commands": {"script_name", "setup", "script", "schedule"}}`. `setup` runs once and stores the token in a file only the task account can read (empty for `agent`, whose script does that); `script` reads the token from that file, keeps the collected file when the upload fails, and runs on every collection; `schedule` registers it at `interval_hours` (cron runs more often when it cannot express the interval exactly).
  Creates the upload-only account `collector-<name>` with an API token; the commands collect, upload with
  that token and start an ingest.
- `GET /collectors` → `[Collector]` with `status`: `ok`, `stale` (no upload within twice `interval_hours`) or
  `never`, plus `last_upload_at`, `last_files`, `uploads`, and for agents `last_stats`
  (`{"targets", "reachable", "failed_calls", "sessions", "seconds"}` of the last run).
- `DELETE /collectors/{id}` deletes the client and its account and token → `{"deleted": "<id>", "account_removed": "collector-<name>"}`.

Each upload by a collector account counts as its check-in. Stored in `<data>/collectors.json`.

### Agent (sessions and local groups)

Used by `copperhound-agent` with a collector token (upload-only accounts may call both; `targets` is also
open to viewers, `upload` to analysts):

- `GET /agent/targets[?stale_days=N]` → `{"targets": [{"sid", "name", "domain", "ca"?}], "stale_days"}`: enabled
  computers by DNS name (lower case, sorted), skipping those whose `lastlogontimestamp` / `lastlogon` is older
  than N days (default `agent.stale_days`; 0 = all; an unknown last logon is kept). `"ca": true` marks
  computers that run an enterprise CA; the agent reads their CA key storage provider.
- `POST /agent/upload` with a `copperhound-agent` result (JSON body, up to 1 GiB) →
  `{"saved", "compacted": ["YYYYMMDD"], "expired": [file], "ingest": job id | null, "note"}`. Rejected with
  400 unless `meta.type` is `copperhound-agent`, `meta.version` is 1 and `meta.collected` is RFC 3339. Earlier
  days of the same account are compacted and days older than `agent.retention_days` deleted (see
  [docs/DATA.md](DATA.md#session-and-local-group-agent)). When an ingest is already running, another starts
  when it finishes (`trigger: "agent"`).

### Node kind styles

`GET /kind-styles` (viewer) → `{"<kind>": {"color"?: "#rrggbb", "icon"?: "🐙", "icon_name"?}}`;
`PUT /kind-styles` (admin) with the full map. Shared defaults for every user (a user's own colours in the web
settings still win).

BloodHound's `POST /api/v2/custom-nodes` (admin)
`{"custom_types": {"Kind": {"icon": {"type", "name", "color"}}}}` merges colours (Font Awesome names are kept
as `icon_name`, not drawn).

### Extension schemas

OpenGraph extension schemas published by collectors for other systems (details:
[SCCM_MSSQL.md](SCCM_MSSQL.md#schema-files)).

- `GET /extensions` (viewer) → `{"extensions": [{"name", "display_name", "version", "installed_at", "source":
  "api"|"upload", "node_kinds", "relationship_kinds", "traversable", "not_traversable", "ignored": [kind]}]}`.
  `traversable` / `not_traversable` count the relationship kinds the schema sets; `ignored` lists AD and Entra
  kinds whose traversability it may not change.
- `GET /extensions/{name}` (viewer) → the schema as installed, plus `installed_at` and `source`.
- `PUT /extensions` (admin) with the schema file (`{"schema": {"name", "display_name"?, "version"?,
  "namespace"?}, "node_kinds"?: [{"name", "display_name"?, "description"?, "icon"?, "color"?}],
  "relationship_kinds"?: [{"name", "description"?, "is_traversable"?}]}`; other keys are ignored) →
  `{"extension": {…summary}, "reanalysing": bool}`. A schema with the same `schema.name` is replaced. When the
  traversability of any kind changes, the graph is reloaded and analysis runs again. Node kinds get the
  schema's `color` (and `icon` as `icon_name`) in the [kind styles](#node-kind-styles) unless they already
  have a colour. 400 for a missing or invalid name, kind names other than letters, digits, `_` and `-`, more
  than 2000 kinds of either sort, or texts over 4000 characters.
- `DELETE /extensions/{name}` (admin) → `{"deleted", "reanalysing"}`; kind styles it set are kept.
- BloodHound's `PUT /api/v2/extensions` (admin) does the same as `PUT /extensions` → `{"data": {…summary}}`.

Schema files uploaded with the data are installed by the ingest (`"source": "upload"`); the job report lists
them under `extension_schemas`.

### Network conduits

Firewall conduits between network zones, so paths and exposure can respect them (details:
[OT.md](OT.md#network-reachability)). Hosts are placed in zones by their `net_zone` property.

`GET /network` (viewer) → `{"conduits": Conduits | null, "zones": [{"name", "hosts"}], "error": null}`;
`zones` and `error` are resolved against the loaded graph. `PUT /network` (admin) with Conduits replaces the
configuration (400 on unknown services or invalid names); `DELETE /network` (admin) removes it.

```json
{"attacker_zone": "IT",
 "conduits": [{"from": "IT", "to": "OT-DMZ", "services": ["rdp"], "note": "jump host"},
              {"from": "OT-L2", "to": "OT-L1", "services": ["plc"]}]}
```

Services: `smb`, `rdp`, `winrm`, `rpc`, `mssql`, `plc`, `ssh`, `*`; `"*"` as `from` or `to` is every zone.

`GET /network/exposure?zone=tier0` (viewer) → `{"zone", "identity_exposed", "network_exposed",
"total_principals", "elapsed_ms"}`: principals with any attack path to the zone, and those with a path the
conduits allow.

### Backup and restore (admin)

- `GET /backup[?uploads=1&tls=1]` → zip (`manifest.json` + files): `users.json`, `sso.json`, `saml.json`,
  `settings.json`, `notify.json`, `alert_rules.json`, `schedules.json`, `zones.json`, `saved_queries.json`,
  `marks.json`, `accepted_risks.json`, `accepted_items.json`, `detections.json`, `collectors.json`, `posture.json`,
  `snapshots/*`, `fixlists/*` (each user's fix list), `alert_state.json`,
  `kind_styles.json`, `extensions.json`, `siem.json` (SIEM destinations with their tokens), `audit.jsonl`,
  `alerts.jsonl` and the other configuration files; with `uploads=1` the collector uploads, with `tls=1` `tls/cert.pem` /
  `tls/key.pem`. Graphs are not included (rebuilt from the uploads). The archive holds password, token and
  SSO secrets: treat it as a credential.
- `POST /restore` (multipart field `backup`) →
  `{"staged_files", "includes_uploads", "backup_created_at", "restart_required": true}`. Only allow-listed
  names are accepted (anything else, e.g. `../x`, rejects the whole archive). The files are staged in
  `<data>/restore-pending/` and applied at the next start before any state is loaded; uploads in the backup
  replace the current ones and a rebuild is queued. A restore replaces, it does not merge: files a backup covers
  but this one does not have are removed, except uploads and TLS files, which stay when the backup has none. An
  interrupted restore is completed at the next start; one that fails puts the current files back, logs the
  error and is tried again at the next start (delete `<data>/restore-pending/` to give it up).

### Database management (admin)

`POST /database/clear` permanently deletes stored data; `"confirm": "DELETE"` is required and `409` is
returned while an ingest job runs:

```jsonc
{"confirm": "DELETE",
 "uploads": "all",            // or ["a.zip", …]; omit to keep uploads
 "rebuild": true,             // then ingest what is left (nothing left: unload the graph)
 "graph": false,              // unload the graph and delete stored snapshots
 "marks": false, "zones": false, "saved_queries": false, "posture_history": false}
```

→ `{"uploads_removed": [...], "graph_snapshots_removed": n, "marks_cleared": true, …, "job_id": "j-…"}` (only
the parts that ran; `job_id` is `null` when another ingest that covers it was already started). Users, SSO / notification settings and the audit log are never touched; the action is
audited as `database-cleared`. The web UI offers it under Data → Database management.

`POST /database/demo` loads made-up demo data into an empty server: one synthetic domain (2,000 users,
400 computers, 150 groups, with collector-like properties), written as the upload `demo-synthetic.zip` and
ingested → `{"job_id", "file": "demo-synthetic.zip"}`. `409` when anything is uploaded already, a graph is
loaded or kept, or an ingest is running. Delete that upload (or everything, above) before loading real data.
Audited as `demo-data-loaded`.

---

## 7. Single sign-on

CopperHound supports OpenID Connect and SAML 2.0. Both end in an ordinary session token, used exactly like
one from `/login`. The `/auth/…` endpoints are public.

### Sign-in providers

**`GET /auth/providers`** — what the sign-in page should offer:

```json
{
  "password_login": true,
  "admin_password_login": true,
  "sso": { "enabled": true, "type": "oidc", "display_name": "Corp SSO", "login_url": "/api/v1/auth/oidc/login" },
  "saml": { "enabled": false, "display_name": "Corp SSO", "login_url": "/api/v1/auth/saml/login" }
}
```

- `sso.enabled` — show the SSO button (label `display_name`); it is a plain link / full-page navigation to
  `login_url`, never an XHR. `saml` is the same for SAML.
- `password_login` — show the username/password form for everyone.
- `admin_password_login` — when `password_login` is `false` but this is `true`, keep a discreet
  "administrator sign-in" link to the password form (break-glass for the built-in `admin`). `POST /login`
  for an account that policy refuses returns
  `403 {"error":"password sign-in is disabled for this account; use single sign-on"}` (only after a correct
  password, so it does not reveal accounts).

### OpenID Connect

Authorization-code flow with PKCE (S256), `state` and `nonce`; works with Entra ID, Okta, Keycloak, Google
and any OIDC provider with discovery.

**`GET /auth/oidc/login?return_to=/#/findings`** — browser navigation. Redirects (`303`) to the IdP's
authorization endpoint and sets an HttpOnly, `SameSite=Lax` cookie `ch_oidc` (path `/api/v1/auth/oidc`,
10 min; `Secure` over HTTPS) binding the attempt to this browser. `return_to` is optional and only accepted as a same-origin
relative path (starts with `/`, not `//` or `/\`, no whitespace/control characters, ≤ 512 chars); anything
else is replaced by `/`.

**`GET /auth/oidc/callback`** — the redirect URI registered at the IdP. Always answers with a `303` back into
the SPA:

- success → `/#/sso?code=<64 hex chars>`
- failure → `/#/login?sso_error=<code>`

| `sso_error` | Meaning (details are in the audit log, never in the URL) |
|---|---|
| `disabled` | SSO is not enabled / not configured |
| `config` | OIDC: redirect URI could not be derived (set `redirect_url`). SAML: no configured address (set `COPPERHOUND_PUBLIC_URL`, or both `sp_entity_id` and `acs_url`), or bad IdP metadata |
| `idp_unreachable` | discovery document could not be fetched or is invalid |
| `state` | unknown/expired/re-used `state`, or the `ch_oidc` cookie is missing (sign-in started in another browser or took > 10 min) — just retry |
| `idp_error` | the IdP returned an error (e.g. user cancelled, consent denied) |
| `token` | code redemption failed or the ID token was rejected (signature, issuer, audience, expiry, nonce) |
| `denied` | the user is in no mapped group and `default_role` is `deny`, or the email domain is not allowed or the email not verified |
| `disabled_user` | the CopperHound account is disabled |
| `conflict` | the username already belongs to a local account or another IdP identity, or it is an unverified email and the account was provisioned over SCIM |
| `server` | could not store the account |

**`POST /auth/oidc/exchange`** `{"code":"<code from /#/sso>"}` →
`{"token":"…","username":"alice@corp.example","role":"analyst","return_to":"/#/findings"}`. The code is
single-use and valid for 60 s; otherwise `401 {"error":"invalid or expired sign-in code"}` (`403` if the
account was disabled in between). The SPA should call this immediately on `#/sso`, store the token like a
password-login token, remove the code from the URL (`history.replaceState`) and navigate to `return_to`.

### SSO accounts

- Created just-in-time on first SSO sign-in; `User` objects (`/users`, `/me`) carry
  `"source": "local" | "oidc"`. SSO accounts have no password: `POST /login` fails, `PUT /users/{name}` with
  `password` and `PUT /me/password` return `400`.
- Bound to the IdP's `(issuer, sub)`, not the username. The username comes from `username_claim` (default
  `preferred_username`), falling back to `email`, then `sub` (characters outside `A-Z a-z 0-9 . _ - @`
  become `_`). It is fixed at creation; a new identity whose username is already taken (by any local
  account, including `admin`, or another identity) is refused with `conflict`.
- A username taken from `email` binds to a SCIM-provisioned account only when the email is verified (see
  `accept_missing_email_verified` below). An account created with an unverified email as its name is not
  adopted by SCIM (`409`) until the same user signs in with the email verified.
- The role is re-evaluated on every SSO sign-in (the IdP is authoritative; a manual role change lasts until
  the next sign-in). A sign-in that maps to no role ends the account's existing sessions. Disabled accounts
  are refused. SSO users may create personal API tokens; disable the account to revoke access fully. Being
  removed at the IdP does not end a session or token by itself: sessions end after their maximum lifetime,
  tokens at their expiry date. Use [SCIM](#scim-provisioning) to disable accounts right away.
- SAML accounts are SSO accounts linked to `saml:<IdP entity id>` + NameID.

### OIDC configuration (admin)

**`GET /settings/sso`** →

```json
{
  "config": {
    "enabled": true,
    "display_name": "Corp SSO",
    "issuer": "https://login.microsoftonline.com/<tenant-id>/v2.0",
    "client_id": "…",
    "client_secret_set": true,
    "redirect_url": "",
    "scopes": ["openid", "profile", "email"],
    "username_claim": "preferred_username",
    "groups_claim": "groups",
    "role_mapping": { "admin": ["<group id or role>"], "analyst": [], "viewer": [] },
    "default_role": "deny",
    "allowed_email_domains": [],
    "accept_missing_email_verified": false,
    "allow_password_login": true,
    "disable_admin_password_login": false,
    "allow_insecure_http": false
  },
  "env_overrides": ["client_secret"],
  "redirect_url_effective": "https://copperhound.corp.example/api/v1/auth/oidc/callback",
  "callback_path": "/api/v1/auth/oidc/callback",
  "sso_admin_signed_in": false,
  "admin_password_login": true,
  "break_glass_env": false
}
```

`config` is the effective configuration (file + environment); the client secret is never returned. Fields
in `env_overrides` are set by [environment variables](#9-environment-variables), win over the stored value
and should be shown read-only. `redirect_url_effective` is the URL sent to the IdP for a browser reaching the
server the way this request did; register exactly this URL at the IdP.

**`PUT /settings/sso`** with the `config` object (unknown keys such as `client_secret_set` are ignored;
omitted keys take their defaults). `client_secret`: omitted or `null` keeps the stored secret, `""` clears
it, a string replaces it. Returns the same shape as `GET`. `400` with a message on validation errors:

| Field | Rules / default |
|---|---|
| `enabled` | default `false` |
| `display_name` | ≤ 64 chars, default `"Single sign-on"` |
| `issuer` | required when enabled; `https://` (plain `http://` only for loopback or with `allow_insecure_http`). Must equal the `issuer` of `<issuer>/.well-known/openid-configuration` (trailing `/` ignored) |
| `client_id` | required when enabled |
| `client_secret` | optional (public client + PKCE if empty); sent as `client_secret_basic` unless the IdP only supports `client_secret_post` |
| `redirect_url` | empty = derived: `COPPERHOUND_PUBLIC_URL` + callback path, else the request origin (`X-Forwarded-Proto` / `X-Forwarded-Host` honoured). If set, must end with `/api/v1/auth/oidc/callback` (a path prefix in front is allowed for reverse proxies) |
| `scopes` | default `["openid","profile","email"]`; `openid` is always added |
| `username_claim` | default `preferred_username` |
| `groups_claim` | default `groups`; comma-separated list of claims, dotted paths allowed — `groups,roles` (Entra groups + app roles), `realm_access.roles` (Keycloak) |
| `role_mapping` | `{admin:[], analyst:[], viewer:[]}` — claim values (case-insensitive exact match); highest matching role wins |
| `default_role` | `viewer`, `analyst` or `deny` (default). `admin` is not allowed |
| `allowed_email_domains` | optional; if non-empty the `email` claim must be in one of them and be verified |
| `accept_missing_email_verified` | default `false`. An email counts as verified when the ID token says `email_verified: true`. `true` here also accepts tokens without that claim; turn it on only if the IdP lets nobody choose their own address. A single Entra tenant (issuer with a tenant id) never sends the claim and is accepted without this. `email_verified: false` is always refused |
| `allow_password_login` | default `true`. `false`: local accounts other than the built-in `admin` cannot use passwords while SSO is enabled (their API tokens keep working) |
| `disable_admin_password_login` | default `false`. Only accepted with `enabled: true`, `allow_password_login: false` **and** after an enabled SSO account with the admin role has completed a sign-in (`sso_admin_signed_in`) |
| `allow_insecure_http` | default `false` |

Every change is audited as `sso-config-changed` (`detail: "changed: issuer, client_secret"`; values are never
logged).

**`POST /settings/sso/test`** `{}` (tests the effective config) or
`{"issuer":"https://…","allow_insecure_http":false}` (tests a candidate before saving) → always `200`:

```json
{ "ok": true, "issuer": "…", "authorization_endpoint": "…", "token_endpoint": "…", "jwks_uri": "…",
  "userinfo_endpoint": "…", "end_session_endpoint": "…", "scopes_supported": ["openid", "…"],
  "jwks_keys": 2, "warnings": [] }
```
or `{"ok": false, "error": "discovery document issuer \"…\" does not match the configured issuer \"…\""}`.

Outbound OIDC requests (10 s timeout, no redirects, 1 MiB response cap) use rustls with the built-in Mozilla
root set plus the system store if present, and honour `HTTPS_PROXY` / `NO_PROXY`. Use
`COPPERHOUND_OIDC_CA_FILE` for an internal IdP's CA.

### SAML 2.0

Public:

- `GET /auth/saml/login?return_to=/…` → `303` to the IdP (HTTP-Redirect AuthnRequest) and a `ch_saml`
  cookie (`HttpOnly; SameSite=None; Secure`) binding the request to the browser.
- `POST /auth/saml/acs` (form: `SAMLResponse`, `RelayState`) → `303` to `/#/sso?code=…` (redeem at
  `POST /auth/oidc/exchange`, as for OIDC) or `/#/login?sso_error=<code>` (`state`, `token`, `denied`,
  `disabled`, `config`, `conflict`, `disabled_user`; meanings as in the [OIDC table](#openid-connect)).
- `GET /auth/saml/metadata` → SP metadata XML (entity ID, ACS URL).
- `GET /auth/providers` returns `saml` (see [Sign-in providers](#sign-in-providers)).

Admin: `GET /settings/saml` →
`{"config": SamlConfig, "sp_entity_id_effective", "acs_url_effective", "metadata_url", "idp": {"entity_id", "sso_url", "certificates": [sha256 fingerprints]} | null, "identity_configured": bool, "identity_error": string | null}`;
`PUT /settings/saml` with a full `SamlConfig`:

```json
{"enabled": true, "display_name": "Corp SSO", "idp_metadata": "<md:EntityDescriptor …>",
 "sp_entity_id": "", "acs_url": "",
 "username_attribute": "", "groups_attribute": "groups", "email_attribute": "email",
 "role_mapping": {"admin": ["CH-Admins"], "analyst": [], "viewer": []},
 "default_role": "deny", "allowed_email_domains": []}
```

SAML needs a configured address for this server: `COPPERHOUND_PUBLIC_URL`, or both `sp_entity_id` and
`acs_url`. Without it `identity_configured` is `false` and `identity_error` says what to set, enabling SAML
returns `400`, sign-in ends with `sso_error=config`, and `/auth/saml/metadata` returns `409`. Request headers
are never used for it. Empty `sp_entity_id` / `acs_url` derive from `COPPERHOUND_PUBLIC_URL`; empty
`username_attribute` uses the NameID. Accounts are linked as described in [SSO accounts](#sso-accounts).
The password sign-in rules of `/settings/sso` apply while either OIDC or SAML is enabled. Stored in
`<data>/saml.json`.

### Break-glass: when may the built-in `admin` use its password?

Always, unless **all** of these hold: SSO is enabled and configured, `allow_password_login` is `false`,
`disable_admin_password_login` is `true`, an enabled SSO account with the admin role has signed in at least
once, and `COPPERHOUND_SSO_BREAK_GLASS` is not set. The condition is re-checked on every password attempt, so
disabling or demoting the last SSO admin, or disabling SSO, restores the admin password. If the
IdP itself is unavailable, set `COPPERHOUND_SSO_BREAK_GLASS=1` and restart (or edit/remove
`<data>/sso.json`). If `admin` was deleted, that restart creates it again with a new password in
`<data>/admin_password`. `COPPERHOUND_ADMIN_PASSWORD` still resets the admin password at start-up.

### SSO audit actions

`sso-login` (user, role, `detail: "sub=…; groups=N"`), `sso-login-failed`
(`detail: "<sso_error code>: <reason>"`, e.g. `token: ID token nonce does not match …`,
`denied: not in any mapped group …`), `sso-config-changed`; password attempts refused by policy are
`login-failed` with status `403`.

---

### SCIM provisioning

Identity providers (Entra ID, Okta) can manage single sign-on accounts over SCIM 2.0 at `/scim/v2`
(outside `/api/v1`). It authenticates with a bearer token made by an admin, not with user sessions.

Admin API:

- `GET /scim` → `{"enabled","token_set","token_created","default_role","allow_admin","users","endpoint":"/scim/v2"}`
- `PUT /scim` `{"enabled": true, "default_role": "viewer"|"analyst", "allow_admin": false}`
- `POST /scim/token` → the config plus `"token": "chscim_…"`, shown once. The previous token stops working.

SCIM endpoints (`Content-Type: application/scim+json`, errors use the SCIM error schema):

| Endpoint | |
|---|---|
| `GET /Users?filter=userName eq "x"&startIndex=1&count=100` | filters: `userName`, `externalId`, `id` with `eq`; at most 200 per page |
| `POST /Users` | `userName` required; `externalId`, `displayName`, `active`, `roles[].value` kept, other attributes ignored |
| `GET` / `PUT` / `PATCH` / `DELETE /Users/{id}` | PATCH takes `replace` / `add` with or without `path`, and string booleans (`"False"`) |
| `GET /Groups` | always empty; group changes → `501` |
| `GET /ServiceProviderConfig`, `/ResourceTypes` | discovery |

Rules:

- SCIM sees only accounts it created or adopted. Creating a user whose name belongs to an existing SSO account
  adopts it; a local account of that name → `409 uniqueness`.
- `roles[].value` (`viewer`, `analyst`, `admin`) sets the role, else `default_role`. `admin` becomes `analyst`
  unless `allow_admin` is on. SSO sign-in still applies its group mapping.
- `active: false` disables the account, ends its sessions and stops its API tokens; `DELETE` removes it.
  Renames end sessions. The last enabled admin cannot be disabled or demoted.
- A `PUT` or `PATCH` that is refused changes nothing, also when only one of its values is bad.
- A provisioned account has no password. Its first SSO sign-in with the same username binds it to that
  identity; later sign-ins must come from the same identity.
- Audit actions: `scim-user-created`, `scim-user-updated`, `scim-user-replaced`, `scim-user-deleted`,
  `scim-token-created` (user `scim`).

`GET /users` rows carry `"scim": true` for provisioned accounts.

## 8. BloodHound-compatible API (`/api/v2`)

A subset of BloodHound CE's API, so existing upload tooling works unchanged:

- `POST /api/v2/login` `{"login_method":"secret","username","secret"}` →
  `{"data":{"session_token","user_id","auth_expired":false}}` (accounts with two-factor sign-in must use a
  token).
- `POST /api/v2/file-upload/start` → `{"data":{"id",…}}`; `POST /api/v2/file-upload/{id}` with a JSON
  (`application/json`) or zip (`application/zip`) body, one file per call; `POST /api/v2/file-upload/{id}/end`
  starts an ingest of all uploads (`"ingest_job"`; `null` while one is running, another then follows it); `GET /api/v2/file-upload` lists your upload jobs.
  Upload-only accounts may use all of these (see [Roles](#roles)).
- `POST /api/v2/custom-nodes` (admin) merges kind colours; see [Node kind styles](#node-kind-styles).
- `PUT /api/v2/extensions` (admin) installs an OpenGraph extension schema; see [Extension schemas](#extension-schemas).
- Authentication: `Authorization: Bearer <session or cht_ token>`, or BloodHound request signing —
  `Authorization: bhesignature <token id>`, `RequestDate` (RFC 3339, within an hour), `Signature` =
  base64(HMAC-SHA256 chain over `METHOD+URI`, the first 13 characters of `RequestDate`, then the body), keyed
  by the token's **BloodHound-compatible key** (`bloodhound_key`, shown with the token when it is created;
  also returned for collectors). As in BloodHound, a signature covers only the hour of the date, so identical
  requests within the hour are accepted; use [`CH-HMAC`](#signed-requests-ch-hmac) for replay-proof signing.
  Bodies are limited to 16 MiB, except on the upload and restore routes (`COPPERHOUND_MAX_SIGNED_BODY_MB`).

---

## 9. Environment variables

| Variable | Purpose |
|---|---|
| `COPPERHOUND_LISTEN` | address to listen on (`copperhound serve --listen`, default `127.0.0.1:8080`) |
| `COPPERHOUND_DATA_DIR` | data directory (`--data-dir`, default `data`) — the `<data>` in this document |
| `COPPERHOUND_WEB_DIR` | directory with a built web UI to serve instead of the one built into the binary (`--web-dir`) |
| `COPPERHOUND_TLS` | `self-signed` (certificate generated in `<data>/tls/`) or `off` (default) |
| `COPPERHOUND_TLS_CERT`, `COPPERHOUND_TLS_KEY` | PEM certificate and key (set both) |
| `COPPERHOUND_TLS_HOSTNAMES` | comma-separated host names for the self-signed certificate |
| `COPPERHOUND_TLS_PQ` | `off` drops the post-quantum X25519MLKEM768 key exchange from every TLS connection (server, clients and the agent) |
| `COPPERHOUND_ADMIN_PASSWORD` | password of the built-in `admin` (authoritative when set; else generated at first start and written to `<data>/admin_password`) |
| `COPPERHOUND_SESSION_MAX_HOURS` | longest a sign-in lasts, however much it is used (1-8760, default 168 = 7 days) |
| `COPPERHOUND_WATCH_DIR` | enables the [watch folder](#settings-and-watch-folder-admin) on first start, at this path |
| `COPPERHOUND_MAX_SIGNED_BODY_MB` | largest `bhesignature`-signed upload or restore, read before its signature can be checked (default 4096) |
| `COPPERHOUND_PUBLIC_URL` | external base URL, e.g. `https://copperhound.corp.example`: `link` in notifications, derived OIDC redirect URL and SAML SP entity ID / ACS URL (SAML needs it, or both of those set). With `https://`, sign-in cookies are marked `Secure` |
| `COPPERHOUND_ALLOW_HTTP` | client side (`copperhound mcp`, `copperhound-agent`): `1` allows sending the API token to an `http://` server on another computer |
| `COPPERHOUND_OIDC_*` | OIDC configuration overrides (below) |
| `COPPERHOUND_OIDC_CA_FILE` | PEM bundle of extra trusted CAs for an internal IdP |
| `COPPERHOUND_SSO_BREAK_GLASS` | `1` re-enables the built-in admin's password sign-in (see [Break-glass](#break-glass-when-may-the-built-in-admin-use-its-password)) |
| `HTTPS_PROXY` / `NO_PROXY` | honoured by outbound OIDC requests |

**OIDC variables.** `COPPERHOUND_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URL`, `_SCOPES`
(space/comma separated), `_USERNAME_CLAIM`, `_GROUPS_CLAIM`, `_ADMIN_GROUPS`, `_ANALYST_GROUPS`,
`_VIEWER_GROUPS`, `_ALLOWED_EMAIL_DOMAINS` (comma separated), `_DEFAULT_ROLE`, `_DISPLAY_NAME`,
`_ALLOW_PASSWORD_LOGIN`, `_ALLOW_INSECURE_HTTP`, `_ACCEPT_MISSING_EMAIL_VERIFIED`, `_ENABLED` (setting `_ISSUER` implies `_ENABLED=true`). They
override the matching fields of `<data>/sso.json` (read at start-up) and are listed in `env_overrides` by
`GET /settings/sso`.
