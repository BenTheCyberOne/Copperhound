<p align="center"><img src="docs/logo.svg" width="112" alt="CopperHound logo"></p>

# CopperHound

**Open-source attack-path analysis for Active Directory, AD CS and Entra ID.** A BloodHound
alternative written in Rust: it reads the SharpHound and AzureHound data you already collect,
needs no graph database, and stays fast on graphs with millions of objects.

[![CI](https://github.com/BenTheCyberOne/Copperhound/actions/workflows/ci.yml/badge.svg)](https://github.com/BenTheCyberOne/Copperhound/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/BenTheCyberOne/Copperhound)](https://github.com/BenTheCyberOne/Copperhound/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Docker image](https://img.shields.io/badge/docker-ghcr.io-2496ED?logo=docker&logoColor=white)](https://github.com/BenTheCyberOne/Copperhound/pkgs/container/copperhound)
[![Docs](https://img.shields.io/badge/docs-website-e3965f)](https://benthecyberone.github.io/Copperhound/)

[Quick start](#quick-start-docker) · [Try it with demo data](docs/USER_GUIDE.md#try-it-with-demo-data) ·
[User guide](docs/USER_GUIDE.md) · [FAQ](#faq) · [Documentation website](https://benthecyberone.github.io/Copperhound/)

![Findings, a path to Tier Zero, choke points and a remediation plan in CopperHound](docs/assets/demo.gif)

## What it does

- **Attack paths to Tier Zero**: shortest, least-effort and stealthiest paths, all shortest
  paths, and paths from everything you have marked owned, on a WebGL graph.
- **Measured findings**: 83 finding types across AD, AD CS (ESC1 to ESC16), Entra ID, hybrid
  identity, NTLM relay, SCCM, SQL Server and OT. Each one says how many principals lose their
  path to Tier Zero if you fix it, so you fix the ones that matter first.
- **Remediation planner**: picks the fixes that cut the most attack paths, step by step, and
  hands them off as PowerShell, Jira, ServiceNow or webhooks.
- **Posture over time**: exposure, findings and a hygiene score per collection, with a diff
  between any two.
- **Queries**: CHQL, a Cypher dialect (most BloodHound CE queries run unchanged), with 173
  prebuilt queries.
- **One small container**: web UI, REST API, MCP server for AI assistants, SSO (OIDC, SAML),
  scheduled reports and alerts. Runs offline: no outbound connections unless you turn them on.

CopperHound ingests SharpHound, bloodhound-python, ldapdomaindump and AzureHound output, raw
LDIF dumps, Sysinternals AD Explorer snapshots and Windows / Defender logon data into a
memory-mapped graph store and runs path, exposure and CHQL queries directly on it.

| | |
|---|---|
| ![All shortest paths from a helpdesk user to Tier Zero](docs/screenshots/all-paths.png) | ![Findings ranked by exposure impact](docs/screenshots/findings.png) |
| ![Remediation planner](docs/screenshots/remediation.png) | ![Posture over time](docs/screenshots/posture.png) |

<sub>Screenshots use fabricated demo data (<code>scripts/demo_data.py</code>).</sub>

## How it compares

| | CopperHound | BloodHound CE |
|---|---|---|
| Collector data | SharpHound, AzureHound, bloodhound-python, ldapdomaindump, LDIF, AD Explorer, OpenGraph, built-in LDAP collector | SharpHound, AzureHound, bloodhound-python (CE), OpenGraph |
| Storage | Memory-mapped files in one container, no database to run | Neo4j and PostgreSQL |
| Query language | CHQL (Cypher dialect) | Cypher |
| License | Apache-2.0 | Apache-2.0 |

<sub>BloodHound CE as of December 2026. BloodHound, SharpHound and AzureHound are trademarks of
SpecterOps, Inc. CopperHound is not affiliated with or endorsed by SpecterOps.</sub>

Moving over? [Coming from BloodHound](docs/USER_GUIDE.md#coming-from-bloodhound) maps the
familiar features to where they live in CopperHound.

**Documentation:** [Requirements](docs/REQUIREMENTS.md) · [User guide](docs/USER_GUIDE.md) · [Deployment](docs/DEPLOYMENT.md) · [Upgrading](docs/UPGRADING.md) ·
[Data sources](docs/DATA.md) · [REST API](docs/API.md) ([OpenAPI](docs/openapi.json)) · [CHQL](docs/CHQL.md) ·
[Edge reference](docs/EDGES.md) · [OT](docs/OT.md) · [SCCM and SQL Server](docs/SCCM_MSSQL.md) · [Performance](docs/PERFORMANCE.md) ·
[Architecture](docs/ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

## Quick start (Docker)

Check [what you need](docs/REQUIREMENTS.md) first: a small server (2 GB RAM is enough for up to
~100k users and computers), a browser, and read access to your directory.

```sh
docker compose up -d --build
docker compose exec copperhound cat /data/admin_password; echo
```

Open <http://127.0.0.1:8090>, sign in as `admin`, drop your SharpHound /
AzureHound `.zip` or `.json` files on the **Data** tab and press **Rebuild
graph**. `COPPERHOUND_ADMIN_PASSWORD` sets the password (at every start), and
`COPPERHOUND_PORT` / `COPPERHOUND_HOST` change the published address (default
`127.0.0.1:8090`, so it can run next to BloodHound on 8080).

**No data yet?** `python scripts/demo_data.py demo/` writes a fabricated
environment (AD, ADCS and Entra ID with deliberate weaknesses) to upload; see
[Try it with demo data](docs/USER_GUIDE.md#try-it-with-demo-data).

**Ready-made builds:** each [release](https://github.com/BenTheCyberOne/Copperhound/releases/latest) has
signed Linux and Windows binaries with the web UI built in. Run
`copperhound serve --listen 127.0.0.1:8090` (data in `./data`; the first admin password is in
`data/admin_password`). The signed image is `ghcr.io/benthecyberone/copperhound:<version>`:
`docker run -d -p 127.0.0.1:8090:8080 -v copperhound-data:/data ghcr.io/benthecyberone/copperhound:1.0`.

From source without Docker: `cd web && npm ci && npm run build`, then
`cargo run --release -- serve` (defaults: `127.0.0.1:8080`, data in `./data`;
the UI built in `web/dist` is compiled into the binary).

Accounts, API tokens, the watch folder, scheduled reports, change alerts, HTTPS
and single sign-on (OpenID Connect, SAML 2.0): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Risk analysis

Computed in the background after every ingest:

- **Attack-path findings** — 83 finding types across AD, ADCS, Entra ID,
  hybrid, OT, SCCM and SQL Server (DCSync outside Tier Zero, control of Tier Zero, rights of broad groups,
  delegation to Tier Zero, ESC escalations, NTLM relay, tenant-takeover Graph permissions,
  synced accounts holding Entra Tier Zero roles, …), each with severity,
  impact, remediation guidance and MITRE ATT&CK techniques. Every edge finding
  is **measured**: "fixing this removes N principals' paths to Tier Zero",
  computed by re-running the exposure analysis without its edges.
- **MCP server** — let an AI assistant search the graph, follow attack paths and
  read findings, read-only and with your own permissions.
- **Detection coverage** — map attack paths to ATT&CK techniques and the events
  they leave, compare them with what your SOC detects (an ATT&CK Navigator layer),
  find silent paths to Tier Zero, and export a purple-team test plan.
- **Identity risk scores** — every enabled account and computer scored 0–100:
  privilege (Tier Zero, steps to Tier Zero, admin rights) plus the open findings
  it appears in, with each point explained.
- **NTLM relay** — coercion-and-relay paths to SMB, LDAP, LDAPS and AD CS
  (ESC8 web enrollment, ESC11 RPC), modelled like BloodHound CE, plus ESC5
  (rogue CA trust), ESC7 (CA managers), ESC12 (YubiHSM CA keys, read by the agent), ESC14, ESC15 (opt-in,
  for unpatched CAs) and ESC16. The built-in LDAP collector can optionally probe SMB signing, DC LDAP
  signing and AD CS web enrollment itself.
- **Session and local-admin agent** — `copperhound-agent` polls domain computers
  on a schedule (NetSessionEnum, NetWkstaUserEnum, local Administrators / RDP /
  DCOM / WinRM groups) and uploads to the server, which hands it the computer
  list. Sessions keep first/last seen; failed calls never erase older data.
- **Sessions from logon data** — where SharpHound cannot see sessions, upload
  Security event 4624 exports (`scripts/Export-CopperHoundLogons.ps1`) or Defender
  XDR `DeviceLogonEvents`. Every session records when it was first and last
  seen; old ones can age out.
- **Cost-aware paths** — besides the fewest hops, find the path that takes the
  least effort or is least likely to be noticed (session age counts), and rank
  the principals with the cheapest route to Tier Zero. Admins tune the costs in
  the UI; CHQL has `cheapestPath()`, `stealthiestPath()` and `cost(p)`.
- **What-if simulation** — remove any set of edges, edge kinds or nodes (or add
  targets) and see before/after exposure per kind, instantly.
- **Remediation planner** — a dominator tree over every attack path finds the
  choke object whose fix cuts the most principals off from the zone
  *entirely*. The plan is recomputed after each step, so the cumulative
  reduction curve is exact. Members of zone groups are treated
  as part of the zone, so it never proposes "remove the admins from Domain
  Admins", and Tier Zero objects are never proposed as fixes for any zone. Give zones weights and it plans across all of them at once,
  ranking fixes by weighted exposure cut.
- **Remediation hand-off** — turn fix-list edges or plan steps into a
  PowerShell script (one suggested command per edge, objects named by SID /
  object id) or into Jira issues, ServiceNow records or signed webhook events
  with the guidance and command for each edge.
- **Privilege zones** — define your own target sets with a CHQL selector
  ("Tier 1 servers", "Finance file servers", …) and get exposure, choke points
  and remediation plans for each. In a zone's member review you certify the
  members that belong and revoke ones the rule picked up by mistake (they drop
  out of the zone); new matches show as pending.
- **OT** — mark Purdue levels and add PLCs with `CanProgram` edges from an
  asset inventory (OpenGraph). OT findings, zone templates and queries then find
  paths from IT into the plant. Two more inputs are optional: fix costs for
  maintenance windows, and network conduits so paths respect the firewall.
  See [docs/OT.md](docs/OT.md).
- **SCCM and SQL Server** — load what SCCM and SQL Server OpenGraph collectors
  write and get their attack paths (an SCCM admin deploying to a domain
  controller, a relayable site server, a SQL link that logs in as sysadmin) and
  findings for them. Collectors' schema files install as extensions. See
  [docs/SCCM_MSSQL.md](docs/SCCM_MSSQL.md).
- **Posture over time** — one snapshot per ingest (exposure %, findings by
  severity, per-finding counts) and a diff between any two snapshots listing
  exactly which finding items appeared or were resolved.

CLI equivalents: `copperhound findings corp.chg`, `copperhound plan corp.chg --steps 10`.

## Web UI

A WebGL graph canvas (sigma.js) with search, pathfinding, node details, "How was
this derived?" for every derived edge, the CHQL editor and query library, and
pages for findings, remediation, zones, posture, reports, data and
administration. Walkthrough with screenshots: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## CHQL

A read-only Cypher dialect compiled to native graph operations — multiple
patterns and `MATCH` clauses, `OPTIONAL MATCH`, `WITH`, aggregation,
`ORDER BY`/`SKIP`/`LIMIT`, `UNION`, undirected and variable-length hops, path
functions and pattern predicates. Most BloodHound CE and legacy queries run
unchanged; see the [CHQL reference and Cypher compatibility table](docs/CHQL.md).

```
MATCH p = shortestPath((u:User {name:'JDOE@CORP.LOCAL'})-[*1..]->(t {tier0:true})) RETURN p
MATCH p = allShortestPaths((g:Group)-[*1..]->(t {tier0:true})) WHERE g.name STARTS WITH 'DOMAIN USERS@' RETURN p
MATCH (u:User {hasspn:true, enabled:true}) WHERE u.pwdlastset < 1600000000 RETURN u.name, u.pwdlastset
MATCH (g:Group)-[:AdminTo]->(c:Computer) RETURN g.name, count(c)
MATCH (p)-[r:ADCSESC1|ADCSESC6a]->(d:Domain) RETURN p, r, d
MATCH (n {owned:true}), (m:Group) WHERE m.objectid ENDS WITH '-512' MATCH p = shortestPath((n)-[*1..]->(m)) RETURN p
MATCH (dc)-[:MemberOf*0..]->(g:Group) WHERE g.objectid ENDS WITH '-516' WITH collect(dc) AS dcs
  MATCH (c:Computer {unconstraineddelegation:true}) WHERE NOT c IN dcs RETURN c
```

On the command line: `copperhound query corp.chg "MATCH …"`. `days_ago(n)`
gives relative timestamps, e.g. `WHERE u.lastlogontimestamp < days_ago(90)`.

The UI ships with **173 prebuilt queries** in 16 categories (Domain
Information, Dangerous Privileges, Kerberos, Delegation, ACL Abuse, Sessions &
Lateral Movement, GPO & OU, Hygiene, Shortest Paths, Tier Zero, Owned, ADCS,
Azure / Entra ID, Azure Resources, Hybrid and OT / ICS), each tagged and tested against a
synthetic graph. Your own queries can be saved server-side.

## Performance

Records are scanned from memory-mapped files on every core into a compressed
sparse row graph that opens in milliseconds; paths and Tier Zero exposure run as
purpose-built BFS passes on it. A 10 GB SharpHound collection (12.5M objects,
65.7M edges) ingests in 23–31 s, and a shortest path to Tier Zero on it takes
under 1 ms. Design, choke-point algorithm and benchmarks:
[docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Usage

```sh
# Ingest: any mix of .json files, .zip archives and directories
copperhound ingest 20241105_BloodHound.zip ldd_out/ -o corp.chg
# Several collections of the same domain: the newest collection wins per object
# (see docs/DATA.md; `--merge union` for a plain union)
copperhound ingest 20241001093000_BloodHound.zip 20241105101500_BloodHound.zip -o corp.chg

copperhound stats corp.chg

# Shortest attack path (names or SIDs/GUIDs, case-insensitive)
copperhound path corp.chg --from jdoe@corp.local --to "DOMAIN ADMINS@CORP.LOCAL"
copperhound path corp.chg --from jdoe@corp.local --to-tier0 --exclude HasSession
# Cheapest path by attacker effort (or --cost stealth) instead of fewest hops
copperhound path corp.chg --from jdoe@corp.local --to-tier0 --cost effort

# Tier Zero exposure and the edges whose removal cuts the most attack paths
copperhound tier0 corp.chg --top 25
copperhound tier0 corp.chg --json > exposure.json

# Blast radius
copperhound reach corp.chg --from WS042.CORP.LOCAL

# Property filter (JSON filter tree, see docs/API.md) and name search
copperhound filter corp.chg '{"and":[{"kind":"User"},{"truthy":"enabled"},{"truthy":"hasspn"}]}'
copperhound search corp.chg backup --kind User
copperhound columns corp.chg        # list property columns (builds them for older graphs)
```

`--all-edges` includes non-traversable edges (e.g. `GetChanges`, `TrustedBy`);
`--exclude A,B` drops edge kinds; `--threads N` caps parallelism.

## Supported input

SharpHound (v4–v6, CE) and bloodhound-python JSON, SharpHound ADCS, AzureHound
(v2, v3), ldapdomaindump, LDIF (`ldapsearch`, `ldifde`, gzipped), Sysinternals AD
Explorer snapshots and OpenGraph JSON for custom node and edge kinds, as files,
directories or `.zip` archives. Sessions can also come from logon data (Security
event 4624 via `scripts/Export-CopperHoundLogons.ps1`, or Defender XDR
`DeviceLogonEvents`). CopperHound can also collect over LDAP itself, and
`copperhound-agent` (Windows) polls computers for sessions and local group members.
Several collections of the same domain merge object by object, newest wins.
Formats, raw LDAP collection, derived edges, Tier Zero defaults and merge rules:
[docs/DATA.md](docs/DATA.md).

## FAQ

**Is this a fork of BloodHound?**
No. CopperHound is written from scratch in Rust and reads the open collector output formats.
It isn't affiliated with SpecterOps.

**Can I use my existing SharpHound or AzureHound data?**
Yes. Drop the `.zip` or `.json` files on the **Data** page. SharpHound v4 to v6 and CE,
bloodhound-python and AzureHound v2 and v3 all work.

**Do I need Neo4j or another database?**
No. The graph lives in memory-mapped files next to the server; there is nothing else to run.

**Does it work offline or air-gapped?**
Yes. Run the container image or the binary; the full documentation is built into the app's
**Help** panel. The server makes no outbound connection unless you set one up (update check,
single sign-on, notifications).

**How big an environment can it handle?**
A 2 GB server is enough for about 100k users and computers. A 10 GB SharpHound collection
(12.5M objects) ingests in under a minute. See [Requirements](docs/REQUIREMENTS.md) and
[Performance](docs/PERFORMANCE.md).

**Will my BloodHound Cypher queries work?**
Most BloodHound CE and legacy queries run unchanged. The [CHQL reference](docs/CHQL.md) lists
the differences.

**Can it collect data itself?**
Yes. The built-in LDAP collector (**Admin → Collectors**) needs nothing installed on your
network, and `copperhound-agent` collects sessions and local group members on Windows.

**Can I use it commercially?**
Yes, under the Apache-2.0 license. Use it only against environments you are authorised to
assess.

## Layout

| crate | role |
|---|---|
| `ch-model` | node/edge kinds, flags, Tier Zero rules |
| `ch-store` | CSR build, on-disk columnar format, mmap open, lookups |
| `ch-ingest` | scanner, SharpHound / ldapdomaindump / AzureHound / LDIF / AD Explorer parsers, interner, merge, ADCS + Azure post-processing |
| `ch-engine` | paths, Tier Zero exposure, choke points, reach |
| `ch-query` | CHQL parser, planner, executor |
| `ch-analysis` | findings, remediation planner, what-if simulation, coverage, reports |
| `ch-server` | REST API (axum), auth, uploads, ingest jobs, static UI |
| `ch-synth` | synthetic dataset generator |
| `copperhound` | CLI (`ingest`, `serve`, `query`, `findings`, `plan`, `report`, `path`, `tier0`, `reach`, `filter`, `search`, `stats`, `quality`, `columns`, `synth`, `mcp`, `healthcheck`) |
| `ch-agent` | `copperhound-agent`: Windows session and local-group collector |
| `web/` | React + TypeScript + sigma.js UI |
| `scripts/` | `demo_data.py`: fabricated demo environment; `accuracy-diff.sh`; `Export-CopperHoundLogons.ps1`, `-Passwords.ps1`, `-Sysvol.ps1`: data from logon events, a password audit and SYSVOL; `sbom.sh`; `smoke.sh`, `chart-check.sh`, `release-check.sh`: used by CI |
| `tools/` | helper scripts (`ldap-member-ranges.sh` / `.ps1`: complete large-group `member` ranges for LDIF dumps) |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details and the roadmap.

## Changelog

Each version, in short; the details are in [CHANGELOG.md](CHANGELOG.md).

- **1.0.3** (2026-12-23): security and reliability fixes from a full review. SAML,
  OpenID Connect and restore behave differently: read
  [docs/UPGRADING.md](docs/UPGRADING.md) first.
- **1.0.2** (2026-12-21): security fixes for SAML, sign-in and API tokens; fixes
  for SharpHound merges, CHQL lookups and cycles, and out-of-date findings.
- **1.0.1** (2026-12-16): release binaries include the web UI; the README
  explains how to download a binary or pull the image.
- **1.0.0** (2026-12-16): first stable release.
  - Tier Zero now covers the OUs, containers and GPOs above it, and every
    object says why it is Tier Zero; fix commands stop on the first error
    and print how to undo.
  - Identity risk scores, password audit, detection coverage with ATT&CK
    export, post-quantum readiness and weak-crypto findings, PDF reports.
  - MCP server, OpenAPI, SCIM, SIEM export, high availability, Helm chart,
    post-quantum TLS and signed releases with SBOMs.
  - Rebuild the graph after upgrading; see the CHANGELOG.
- **0.5.0** (2026-11-30): more AD CS edges, cost tuning and CHQL cheapest paths.
  - `ADCSESC5` (rogue CA trust through a root CA object and the NTAuth store)
    and opt-in `ADCSESC15` for CAs without the November 2024 update.
  - Path costs editable in Admin → Server; CHQL `cheapestPath()`,
    `stealthiestPath()` and `cost(p)`; per-search session age.
  - UI fixes from a bug sweep.
- **0.4.1** (2026-11-17): bug fixes. The remediation planner no longer proposes
  Tier Zero objects as fixes, and Tier Zero objects no longer count as exposed in
  other zones; chart axes fixed for small values.
- **0.4.0** (2026-11-17): NTLM relay, sessions from logon data and cost-aware paths.
  - NTLM relay edges (SMB, LDAP, LDAPS, AD CS web and RPC enrollment), ESC16,
    ESC14 and more AD edges, with opt-in network probes in the LDAP collector.
  - Sessions from Windows logon events or Defender XDR, with first / last seen
    times and a maximum session age.
  - Paths by least effort or stealth, and the cheapest routes to Tier Zero.
  - Members of Tier Zero groups now count as Tier Zero; UI and data quality
    fixes.
- **0.3.0** (2026-11-13): zone weights and cross-zone planning.
  - Weight each zone, and the remediation planner ranks fixes by weighted
    exposure across all zones at once; reports gain a zone section.
  - **Add to zone…** from the canvas, and new zone templates for
    infrastructure, risky accounts and the cloud.
- **0.2.0** (2026-11-13): OT support and bug fixes.
  - OT: `CanProgram` edges, Purdue levels, OT findings, queries and zone
    templates; fix costs in the remediation planner; network reachability
    through firewall conduits. See [docs/OT.md](docs/OT.md).
  - Fixes from a security review: query and ingest denial of service, report
    and PowerShell injection, SSO login CSRF, secret handling. Plus query
    correctness fixes, and BloodHound-signed uploads over 8 MiB work again.
- **0.1.0** (2026-11-11): first public release.

## Acknowledgements

CopperHound builds on public work by SpecterOps and the BloodHound community. It reads the
output formats of SharpHound and AzureHound, and its standard edge names and AD CS and NTLM
relay edge rules follow [BloodHound CE](https://github.com/SpecterOps/BloodHound) (Apache-2.0).
CopperHound reimplements these in its own code, so existing collector data and queries work
unchanged.

## License

Apache-2.0. PDF reports embed Liberation Sans, under the SIL Open Font License 1.1
(`crates/analysis/fonts/LICENSE-OFL.txt`). CopperHound is an independent project and is not affiliated with
or endorsed by SpecterOps. BloodHound, SharpHound and AzureHound are trademarks of SpecterOps, Inc.;
they are named here only to say which data CopperHound reads.

Use CopperHound only against environments you are authorised to assess.
