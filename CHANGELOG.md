# Changelog

Notable changes to CopperHound. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- TLS connections without post-quantum key exchange now prefer P-384 over X25519. This is the new default of the
  TLS library: stronger, slightly slower. Post-quantum key exchange still comes first where both sides support it.
- Updated dependencies, among them rustls, tokio, zip, getrandom, pdf-writer, qrcode and graphology. Releases and
  the container image are built with Rust 1.100 and Node.js 26. The minimum Rust version is still 1.89.

## [1.0.3] - 2026-12-23

### Security

- CHQL: a query with thousands of relationships, patterns or clauses is refused (256 of each). It could
  overflow the stack and stop the server; a signed-in account was needed.
- CHQL: memory is bounded when a `MATCH` step yields very many rows and when a collected list is unwound.
- SAML: the work done before a response's signature is checked is bounded (elements, namespaces, prefixes) and
  no longer blocks other requests (SAML enabled only).
- Sign-in behind a reverse proxy: set the new `COPPERHOUND_TRUSTED_PROXIES` to the proxy's address, so lockouts
  and the audit log use the real client address. Without it all clients share the proxy's address, and the
  per-address lockout of 1.0.2 does not protect accounts there.
- A flood of sign-ins gets `503` instead of holding up every other request.
- A deleted built-in `admin` no longer comes back at the next restart while another administrator is enabled,
  and `admin_password` is removed once it is out of date. `COPPERHOUND_SSO_BREAK_GLASS=1` brings it back with a
  new password when single sign-on is down.
- Accounts limited to environments no longer see acceptance reasons, authors and counts, or data-drop counts,
  of other environments.
- Renaming a SCIM user moves the fix list too; a later account with the old name could inherit it.
- The first administrator password is no longer written to the log. The log names the file it is in
  (`admin_password` in the data directory).
- SAML needs `COPPERHOUND_PUBLIC_URL`, or both the SP entity ID and the ACS URL. The server's own address was
  taken from the request before, which the sender chooses.
- OpenID Connect: an e-mail address without an `email_verified` claim no longer counts as verified, except from
  a single Entra tenant. `accept_missing_email_verified` allows it for providers that never send the claim.
- Sign-ins end after 7 days, also when used every day (`COPPERHOUND_SESSION_MAX_HOURS`).
- The agent and `copperhound mcp` refuse to send their token over `http://` to another computer unless started
  with `--allow-http`.
- A signed API request cannot be repeated after a restart or a failover, and a malformed date in one no longer
  causes an internal error.
- A flood of started single sign-ons pushes out its own entries, not those of other people.
- Pages cannot be shown in a frame of another site, and sign-in cookies are marked `Secure` behind HTTPS.

### Changed

- `AbuseTGTDelegation` points from the trusting to the trusted domain. It was reversed, which mattered for
  one-way trusts. Rebuild the graph to apply this and the other edge changes below.
- Domain controllers no longer get `CoerceToTGT`: they have unconstrained delegation by design. The fix script
  for `CoerceToTGT` refuses to run against one; the 1.0.2 script did not.
- ESC9: a domain controller counts as weakly bound only when `StrongCertificateBindingEnforcement` is 0 or 1.
  Not set means enforced since the February 2025 updates.
- SYSVOL exports: the newest export of a domain replaces the older ones, so a fixed policy clears its finding.
- `POST /nodes/resolve` refuses more than 5,000 ids instead of ignoring the rest.
- Reports leave accepted risks out on both sides when they compare with an earlier snapshot.
- CHQL: in `WITH … ORDER BY … LIMIT n WHERE cond` the condition filters the rows `LIMIT` leaves, as in Cypher.
  It was applied first, so "the enabled ones among the 10 oldest" gave the 10 oldest enabled ones.
- Remediation plans list only the edges that need removing. A step also listed edges into objects that reach
  the target only through the step's own object, and skipped the object when one of those could not be removed.
- A zone selector may run for 60 seconds. It ran without a limit, holding up every zone list, report and plan.
  Zones say why their selector failed (`error`).
- Two LDAP or Entra collection targets can no longer have names that write the same file ("Corp DC" and
  "corp-dc"), and renaming a target renames its file; the old one used to stay and be ingested for ever.
- Helm: with `ha.enabled`, an upgrade replaces both pods together. The rollout never finished before, because
  a standby is never Ready.
- Restoring a backup replaces what is there; files the backup did not have used to stay. Uploads and TLS files
  still stay when the backup has none. An interrupted restore is completed at the next start.
- A finding that cannot be evaluated is listed as not checked and keeps its last known result in history,
  scores and alerts. It used to look resolved.
- No grade is given (`-`) while the data has no Tier Zero objects; it was an A.
- CHQL: `x IN null` and `CASE null WHEN null` match nothing. The default row limit applies to a `UNION` as a
  whole. `shortestPath` and `allShortestPaths` with a minimum length above 1 are errors, and so is using an end
  of `allShortestPaths` that has no value of its own. `=~` matches lists. Results say in more cases that they
  were cut off. The new property `isdisabled` is true only for accounts collected as disabled.
- `copperhound search` takes `--kind`. `findings` and `report` warn about findings that could not be checked.
- The agent retries failed uploads. With `--out`, a result it could not send is sent by a later run.
- Helm: `extraEnv`, `envFrom`, image digests, a network policy and HTTPS probes. See UPGRADING for the upgrade
  command that keeps your settings.

### Fixed

- CHQL: `1 < x < 5` compares both sides (it was always true); `shortestPath` with one variable at both ends is
  an error instead of wrong rows (since 1.0.2); undirected `*2..` hops do not reuse a relationship;
  `collect(DISTINCT x)` keeps its order; found paths show the strongest edge of each hop at any size.
- Merging: the newest value wins whatever order files are read in, also between more than two sources, and
  OpenGraph records that only add properties no longer clear an object's AD flags.
- ADCS: ESC4 checks the right write permissions, and relay, ESC9 and ESC10 edges are found when only broad
  groups such as Authenticated Users can enroll.
- Entra ID: `AZAddMembers`, `AZMGAddMember` and `AZMGAddOwner` are kept when a group does not say whether it is
  role-assignable; guest conditions in Conditional Access are read as guests only; the explanation of an edge
  names the permission that grants it.
- A collector file that mentions the SYSVOL export type in a text is no longer refused as one.
- The `MemberOf` fix script works for members from another domain.
- Remediation plans no longer treat everyone as protected when a broad group is nested in a Tier Zero group.
- Reports: an environment's report is not compared with whole-graph history; the message of a scheduled report
  matches its attachment; wording for OT controllers, keys and empty plans corrected.
- Alerts: one is no longer lost when a Tier Zero mark arrives as the analysis ends, and turning unified Tier
  Zero on does not raise "gained an attack path".
- A scheduled report due while the analysis runs waits for it instead of being skipped.
- Graphs are written completely or not at all, leftovers of failed writes are removed, and the server opens an
  older kept graph when the newest one cannot be read. Marks made while a graph is installed are kept.
- Installing an extension while an ingest finishes no longer brings back the old graph.
- Retention goes on when a file cannot be deleted and says which (`errors`).
- High availability: a half-sent request to the standby no longer blocks failover.
- Uploads whose names have non-ASCII letters no longer overwrite each other; renaming a collection target while
  it runs leaves no old file behind.
- The data-quality page updates the age of the data daily; risk scores and zone reviews are recomputed after
  every change.
- Web UI, after the data was rebuilt while a page is open: plans and searches ask to be run again, new results
  replace the old canvas, and the fix list looks its objects up again. Old ids could name other objects.
- Web UI: fix lists with more than 5,000 objects no longer lose items after a rebuild.
- Web UI: saving agent settings or node styles keeps what others changed since the page was opened.
- Web UI: zone counts and rings follow Tier Zero marks at once; the unmark dialog keeps the reason on errors;
  large result tables show 500 rows at a time; upload-only accounts can pick `.csv` and `.txt` files.
- DCSync and SyncLAPSPassword were missed when the two rights came together inside a membership cycle (two
  groups that are members of each other, each holding one right).
- AzureHound: Key Vault access policies grant `AZGetKeys`, `AZGetSecrets` and `AZGetCertificates` whatever the
  case of the permission names, and for `all`.
- Exposure and reach tables, and `copperhound stats`, list custom OpenGraph kinds under their own names. They
  were counted as `AZOAuth2PermissionGrant`.
- CHQL: `ORDER BY` with a very large `LIMIT` no longer buffers more than 5 million rows.
- BloodHound-compatible uploads get file names of their own: names started again after a server restart and
  overwrote earlier uploads, and two files sent to one job at the same time could overwrite each other.
- Web UI: large fix lists are saved (up to 8 MiB, was 1 MiB), and when saving fails the page says so. A change
  is kept when the tab closes before it is saved, and changes made in two browsers are combined instead of one
  replacing the other.
- Web UI: "Re-layout" no longer stays on "Laying out…" when a node is moved while the layout runs.
- Web UI: when a changed filter or environment cannot be loaded, the error is shown instead of the previous
  results, and a failed refresh says so.
- Collector files: UTF-16 LDIF and JSON, folded and unusual LDIF lines, CSV variants and archives with odd entry
  names are read. AD Explorer snapshots keep objects that share values with earlier ones, within limits.
- `AllowedToDelegate` and `SQLAdmin` match the host by its full name. The same short name in another domain
  gave a wrong edge. Group names may contain `/`.
- Entra ID: synced users and computers are also linked by their GUID, and AKS managed identities are read.
- CHQL: `(g)-[:MemberOf*1..]->(g)` finds cycles; it returned nothing.
- Remediation plans look past the first 256 candidates when those cannot be changed.
- Snapshot comparisons of findings with more than 20,000 items no longer report items as new that were only cut
  off before.
- Zones are found whatever the spelling of their name. Damaged search columns are noticed and rebuilt.
- Windows 11 25H2 end-of-support dates.
- A crash in one finding, schedule or collection no longer stops the others or leaves it "running" for ever.
- LDAP collection gives up when the directory server stops answering, and no longer holds the whole directory
  in memory.
- SIEM forwarding gets past events the receiver refuses, and counts the events it skipped.
- Alerts are stored before they are sent, so a shutdown no longer loses them.
- Account changes, rebuild requests and the SMTP password are no longer lost when two changes come together.
- Agent accounts with similar names (`a.b` and `a-b`) no longer share files.
- Web UI: a query started from a notice is not run again at the next sign-in in the same tab, and a late answer
  from an ended session no longer signs you out.
- Web UI: zone review and finding pages no longer keep ticks or the page number of what was shown before.
  A simulation says when the fix list has changed since. A plan's file is named after its zone. Blanks sort
  last, dates are local, and a path hop no longer shows the explanation of another edge.
- Web UI: findings that could not be checked are named, skipped SIEM events show for failing destinations too, and
  the reason is shown when the analysis stops with an error.
- Web UI: it opens in Safari before 16.4.

## [1.0.2] - 2026-12-21

### Security

- SAML: a response nested more than 64 elements deep is refused. A deeply nested response could overflow the
  stack before its signature was checked and stop the server, without signing in (SAML enabled only).
- Sign-in: failed attempts are counted per account and client address, so wrong guesses from one client no
  longer lock the account for everyone; 100 failures over all addresses still lock it. Names no account can have
  are refused without being hashed, counted or written to the audit log in full, and at most four password
  hashes are computed at once.
- An API token can no longer create API tokens (`POST /me/tokens` needs an interactive session): a leaked
  short-lived token could make itself a permanent one.
- `GET /findings/accepted` shows an account limited to some environments only the accepted items of those
  environments.
- CHQL: patterns nested in one another's property maps more than 8 deep are refused. They took exponential time
  to parse, which no timeout covered, and could overflow the stack.
- Web UI: CSV exports prefix text cells that a spreadsheet would run as a formula (`=`, `+`, `-`, `@`) with an
  apostrophe, and the fix script drops line breaks from object names in its comment lines.

### Added

- Finding `domain-control`: principals outside Tier Zero that hold GenericAll, GenericWrite, WriteDacl,
  WriteOwner, Owns or AllExtendedRights on the domain object. No finding listed them before.
- `POST /nodes/{id}/marks` takes `generation`: the mark is refused with 409 when the graph was rebuilt since
  the node id was read. The web UI sends it.
- Web UI: an error screen with a reload button instead of a blank page when the page fails.

### Fixed

- SharpHound: a later collection that ran fewer methods (a session loop) no longer clears what an earlier one
  found. SharpHound writes empty `Aces`, `Members`, `AllowedToAct` and similar lists for methods it did not
  run; an empty list now replaces older edges only when the file's `meta.methods` says the method ran. Flags
  such as enabled and unconstrained delegation keep their earlier value when the newer record does not state
  them.
- `ClaimSpecialIdentity` used `S-1-64-10` and `S-1-64-14` for NTLM and Schannel Authentication; the SIDs are
  `S-1-5-64-10` and `S-1-5-64-14`, so rights granted to these identities led nowhere.
- LDIF: a file starting with a UTF-8 byte order mark (PowerShell `Out-File -Encoding utf8`) lost its first
  entry, usually the domain itself, and with it trusts, DCSync and certificate authority edges.
- An LDIF, AD Explorer or ldapdomaindump ingest stopped with an error on a distinguished name with an escaped
  comma followed by non-ASCII text (`CN=Иванов\, Иван,…`); OpenGraph kinds, logon exports and timestamps with
  non-ASCII text in certain positions did the same.
- ldapdomaindump: built-in groups (`S-1-5-32-544`) are stored under their domain like other collectors' data,
  so two domains' Administrators are no longer one node, and members that are foreign security principals
  resolve to their SID.
- CHQL: a lookup by `name` or `objectid` returns every node with that value. Only the first was returned, so
  `MATCH (g:Group {name:'USERS@CORP.LOCAL'})` found nothing when a container of the same name came first.
- CHQL: a variable repeated inside one pattern closes a cycle; `MATCH (u)-[:AdminTo]->(c)-[:HasSession]->(u)`
  returned no rows.
- Findings no longer stay out of date after two Tier Zero marks in quick succession: only the newest analysis
  run finishes. The Tier Zero report is not cached when a mark or an ingest came in while it was computed, and
  a mark clears the cached members of zones.
- With the unified Tier Zero setting off, what-if, the remediation plans, zone exposure and levers, finding
  impact, the posture history, alerts, network exposure and the reports follow the same paths as the Tier Zero
  page. They counted AD-to-Entra paths the page left out, so their numbers disagreed with it. Changing the
  setting recomputes the findings. Nothing changes with the setting on (the default).
- Web UI: marking or expanding a node of a canvas drawn before a re-ingest is refused until the canvas is
  reloaded; the old node id would name another object.
- Web UI: an address with a broken escape (`#/findings/100%`) shows "not found" instead of a blank page.

## [1.0.1] - 2026-12-16

### Fixed

- Release binaries now include the web UI. 1.0.0's binaries served only the API unless pointed at a built
  `web/dist`; the container image was not affected. The UI is compiled into the binary, and `--web-dir` /
  `COPPERHOUND_WEB_DIR` still serve another one instead. Release builds fail if the UI is missing.
- The README explains how to download a release binary or pull the signed image.

## [1.0.0] - 2026-12-16

First stable release: Tier Zero you can explain, findings you can fix, and the tooling to run it in production.

### Upgrading from 0.5

See [Upgrading](docs/UPGRADING.md) for the general steps and rollback.

- Nothing to change: existing TLS certificates and keys (RSA, ECDSA, Ed25519; PKCS#1, PKCS#8, SEC1),
  SSO, notification channels and schedules keep working. Servers that don't offer post-quantum key
  exchange get a classical one, as before.
- Rebuild the graph once (Data → Rebuild graph) to get the new CA key data, template key sizes and Kerberos
  encryption types behind the post-quantum readiness section and the weak-crypto findings, and the Tier 1 /
  Tier 2 placement behind the tiering findings.
- If a TLS-inspecting proxy breaks connections after the upgrade, set `COPPERHOUND_TLS_PQ=off`.
- Rebuild the graph once more after this release: Tier Zero now includes OUs, containers and GPOs above
  Tier Zero objects and Entra role holders, so Tier Zero grows and exposure, findings and plans shift. The
  next posture snapshot will show the jump; it is the rule change, not the environment.
- Rebuilds now keep the last 3 graphs for past-snapshot queries, each as large as the current one. Set
  **Data retention → Past graphs kept** lower (0 keeps none) if disk is tight.
- Rebuild again after this release, and expect exposure to move: enabled accounts now count as members of
  Authenticated Users and Everyone, so rights given to those groups (or groups nested under them) become
  exposure; partner domains you only reference and templates no collected CA publishes are no longer Tier Zero (with no CA data, templates keep it);
  `SyncedToADUser` needs the new `password_writeback` ingest setting (Admin → Server) if you use Entra password
  writeback.
- *Unconstrained delegation outside Tier Zero* (`coerce-to-tgt`) now lists accounts, not one edge per domain.
  Posture diffs compare old snapshots by account, so the upgrade alone shows no change.
- Collector clients: the setup commands changed. Re-open the collector under Admin → Collectors and run the new
  one-time setup (it writes the upload token to a file only the task's account can read) and schedule lines;
  scripts no longer contain the token, and schedules now follow the interval you set.

### Added

- **Help in the app, offline**: press `?` or Help in the top bar for a getting-started checklist, a glossary of
  every term the UI uses, keyboard shortcuts and all the docs, bundled into the build so air-gapped installs
  have them. Dotted terms explain themselves on click or tap. Preferences and Help are in the account menu.
- **Optional update check** (off by default; Admin → Settings → System): once a day the server asks a releases
  API for a newer version and the top bar says so. The repository and API are configurable, so forks on GitHub,
  Gitea or Forgejo can point at their own releases. Only a fixed User-Agent is sent. `GET /updates`,
  `POST /updates/check`.
- **Load demo data** on an empty server (admins; `POST /database/demo`): a made-up domain to try everything.
- Findings: "What cuts the most exposure" (`GET /zones/{id}/levers`), sorting by paths cut, and an accepted-risk
  register with who, when, why and expiry (`GET /findings/accepted` gains `title` and item `label`). Choke points
  gain `cut`: principals that lose every path when only that edge goes.
- Graph queries using the legacy `highvalue` flag, or returning nothing, say so (`notices` in query results).

- **MCP server**: AI assistants can query CopperHound through the Model Context Protocol at `POST /api/v1/mcp`
  (Streamable HTTP) or through `copperhound mcp`, a stdio bridge. Eleven read-only tools: search, objects and
  edges, shortest paths, CHQL, findings, Tier Zero exposure, identity risk and detection coverage. Each runs the
  matching REST call as the signed-in account, so roles, environment limits and the audit log apply.
- **Detection coverage and purple-team export**: every attack edge kind now maps to the ATT&CK techniques used
  to abuse it and where that shows up (event IDs, audit logs); docs/EDGES.md gains an ATT&CK column. Upload an
  ATT&CK Navigator layer or a list of techniques your detections cover, and the new Detection page shows how
  many principals have a silent path to Tier Zero, which steps are detected, and which undetected edges the
  most silent paths cross. Export a purple-team test plan (CSV or JSON) or a Navigator layer of the techniques
  on attack paths. API: `GET /detection`, `PUT`/`DELETE /detection/coverage`, `GET /detection/export`.
- **Identity risk scores**: a new Identities page ranks enabled accounts and computers from 0 to 100,
  privilege (Tier Zero, steps to Tier Zero, Tier 1 / Tier 2 admin) plus the open findings each one is in,
  with every point listed. Also in the details panel, the report ("Riskiest identities") and the API
  (`GET /identities`, `GET /nodes/{id}/risk`).
- **Getting started**: with no data loaded, Explore, Findings and the other analysis views show three short
  steps (collect, upload, rebuild) instead of an error.
- **Not checked**: Data quality lists the findings the loaded data can't support (no sessions, no AD CS, no
  Conditional Access…), with where to get that data; the Findings page links to it. Derived from each finding's
  query, so new findings are covered automatically.
- **Hygiene score and frameworks**: a severity-weighted hygiene score, and each finding mapped to CIS
  Controls v8, NIST SP 800-53 Rev. 5 and ANSSI's Active Directory checkpoints, with per-control status
  (open findings, partly checked, no open findings, not checked). On the Posture page with a trend, in
  the full report, recorded in each posture snapshot, and at `GET /api/v1/compliance`. A finding counts
  against a control only when everything it reports falls within that control.
- **Group Policy content**: SharpHound's `GPOChanges` (local groups set by GPOs) now become `AdminTo`,
  `CanRDP`, `ExecuteDCOM` and `CanPSRemote` edges to the computers under the linked OU. For other collectors,
  `scripts/Export-CopperHoundSysvol.ps1` exports SYSVOL's Restricted Groups and Preferences local groups,
  read the same way. It also flags GPOs whose Preferences store a password (`gpppassword`) for the new
  `gpp-passwords` finding.
- **Past snapshots**: rebuilds keep earlier graphs (last 3 by default, `retention.keep_graphs`), and a CHQL
  query can run against one (**Graph** picker in Queries) or be compared with now: rows, objects and
  relationships added or removed since. Results open in the table by name and object id. `POST /query` takes
  `snapshot`; `POST /query/compare` and `GET /history/graphs` are new.
- **Password audit**: upload a DSInternals `Test-PasswordQuality` report (text or JSON), or run
  `scripts/Export-CopperHoundPasswords.ps1`, which adds account SIDs. Accounts get `weakpassword`,
  `emptypassword`, `lmhash` and `reversiblepassword`; accounts with the same password get `SharedPassword`
  edges, which paths can follow. Seven findings: weak or empty passwords (privileged and other accounts),
  computer default passwords, Tier Zero accounts sharing a password, shared passwords, reversible encryption
  and LM hashes. The newest audit of a domain wins. The files hold names only, never hashes.
- **Tiering**: computers get a tier from their operating system (servers Tier 1, other systems Tier 2) and
  accounts from where they hold local admin, as `tier1` / `tier2` in CHQL. Three findings: Tier 2 principals
  controlling Tier 1, accounts that administer both servers and workstations, and server admins logged on to
  workstations. Counts per tier on the Posture page and at `GET /api/v1/tiers`. Needs one rebuild.
- **Phones and tablets**: below 900px the views move to a bar along the bottom, Explore stacks its panels and
  multi-column pages go to one column; no more sideways scrolling below 1024px.
- **OpenAPI**: `GET /api/v1/openapi.json` (public) and [docs/openapi.json](docs/openapi.json) describe all 175
  operations with their minimum role. Tests keep the description in step with the router, and check real
  responses against the schemas.
- **Docs**: [Requirements](docs/REQUIREMENTS.md) (measured sizing, ports, collector permissions) and
  [Upgrading](docs/UPGRADING.md) (steps, graph format versions, rollback). The docs are also published as
  a [website](https://benthecyberone.github.io/Copperhound/), and the repository has a contributing guide,
  a code of conduct and issue templates.
- **Post-quantum TLS**: all TLS, in and out (HTTPS, SSO, webhooks, SMTP, LDAPS, SIEM, the agent),
  now prefers the hybrid X25519MLKEM768 key exchange, with classical fallback. rustls now uses the
  aws-lc-rs provider instead of ring.
- **Post-quantum readiness**: CA certificates with their key, signature hash and expiry, checked
  against the NIST IR 8547 dates (112-bit keys such as RSA-2048 deprecated after 2030, all RSA and
  ECC disallowed after 2035). On the Posture page, in the full report and at `GET /api/v1/pqc`.
- **Weak-crypto findings**: CA keys under 2048 bits, subordinate CA certificates signed with SHA-1 or
  MD5, published templates allowing RSA keys under 2048 bits, and enabled accounts limited to RC4 or
  DES Kerberos. LDAP input (built-in collector, LDIF, AD Explorer) now records CA key and validity
  data, template minimum key sizes and `supportedencryptiontypes` (in SharpHound's format).
- **PDF reports and an executive summary**: the full report is now also a PDF, and a new one-to-two-page
  executive summary (grade and why, change since the last snapshot, new and resolved findings, biggest risks,
  first fixes) comes as PDF, HTML or Markdown. Reports page, `GET /report?format=pdf&kind=executive`,
  `copperhound report --executive`, and scheduled reports can attach either. PDFs are built in-process with
  embedded Liberation Sans (SIL OFL 1.1); no browser or external tool is needed.

- `ADCSESC7`: CA managers. A certificate manager with Enroll on the CA, or a CA administrator on a CA without
  role separation, reaches the domain through a template that takes the subject from the request; the
  manager issues the request the CA denied.
- `ADCSESC12`: users who can log on to a CA host whose CA key is on a YubiHSM. `copperhound-agent` now reads
  the CA key storage provider on CA hosts (Remote Registry) into the computer's `cakeyproviders` property;
  `/agent/targets` marks CA hosts with `"ca": true`.
- **SCCM and SQL Server**: the OpenGraph output of SCCM and SQL Server collectors is understood natively.
  Their 61 relationship kinds are built in, with help text, attack-path costs and their own categories, and
  10 new findings cover SCCM admins who can deploy to Tier Zero, NTLM relay to SCCM and SQL Server, network
  access and other stored accounts, SQL Server on Tier Zero hosts, sysadmin linked servers, TRUSTWORTHY
  databases and SQL service accounts with passwords. See docs/SCCM_MSSQL.md.
- **Collector extension schemas** (Admin → Server → Collector extensions, `PUT /api/v1/extensions`, or
  BloodHound's `PUT /api/v2/extensions`): a collector's schema file decides which of its relationships are
  attack paths and colours its kinds. Schema files uploaded with the data are installed automatically.
- **SIEM export** (Admin → Notifications → SIEM): the audit log, change alerts, posture snapshots and finding
  status as one event stream, to syslog (RFC 5424, CEF or JSON, over TLS, TCP or UDP), Splunk HEC,
  Microsoft Sentinel (Logs Ingestion API) or any HTTP endpoint, with per-destination filters. Events queue on
  disk and each destination resumes where it stopped after an outage or restart. Also pullable with a cursor:
  `GET /api/v1/siem/events?after=<seq>`.
- **Signed releases with SBOMs**: tagged releases build Linux and Windows binaries and a multi-arch image
  (`ghcr.io/benthecyberone/copperhound`), with CycloneDX SBOMs for the server, agent, web UI and image,
  `SHA256SUMS`, Sigstore keyless signatures and GitHub build-provenance attestations. Binaries embed their
  dependency list (`cargo auditable`). How to verify: SECURITY.md. `scripts/sbom.sh` makes the source SBOMs.
- CI on every push: clippy, tests on Linux and Windows, minimum Rust version, web lint and build, `npm audit`,
  `cargo deny` (advisories, licences, sources) and the Helm chart lint.
- **High availability**: a second instance on the same (shared) data directory waits as a standby and takes
  over within seconds when the active one stops. New `GET /api/v1/ready` (503 on a standby). Sessions are
  now saved (as token hashes), so restarts and failovers keep people signed in.
- **Helm chart** in `deploy/helm/copperhound`: non-root, read-only root filesystem, PVC, ingress, readiness
  on `/api/v1/ready`, optional active / standby (`ha.enabled`).
- **SCIM 2.0 provisioning** at `/scim/v2` (Users; Groups empty): identity providers create, rename, disable
  and delete single sign-on accounts. Admin → SSO → SCIM provisioning makes the bearer token. A provisioned
  account binds to its SSO identity on first sign-in; deactivation ends sessions and stops API tokens.
- **Data retention** (Admin → Server): days to keep posture history, watch-folder archives, uploads and
  audit / alert entries, applied daily, with a preview and *Run now* (`GET /retention`, `POST /retention/run`).

- **copperhound-agent**: a Windows collector for sessions (NetSessionEnum, NetWkstaUserEnum) and local
  Administrators / Remote Desktop / DCOM / Remote Management members. Register it under Admin → Collectors
  (type *CopperHound agent*); it fetches its targets from the server (`GET /agent/targets`), polls them in
  parallel and uploads (`POST /agent/upload`). Sessions accumulate with first / last seen; a failed call never
  removes older data. Earlier days' results are compacted into one file per day and expire after
  `agent.retention_days`.
- An ingest requested while another runs (by an agent upload) starts when the first one finishes.
- **Environment-limited accounts**: viewers and analysts can be limited to some AD domains and Entra tenants
  (Admin → Users → *Can see*). They work on a view of the graph holding only those environments: search,
  queries, paths, Tier Zero, findings, zones and reports never show other objects, and paths into other
  environments stop at the border. Graph-wide pages (posture history, data, alerts, tickets) and changes
  that affect everyone (marks, risk acceptance, zone edits) are closed to them.
- **Entra Conditional Access and consent**: an Entra collector (Admin → Collectors) reads Conditional Access
  policies and OAuth2 permission grants from Microsoft Graph, next to AzureHound. New `AZConditionalAccessPolicy`
  and `AZOAuth2PermissionGrant` nodes; `AZCAIncludes`, `AZCAExcludes`, `AZDelegatedGrant`, `AZGrantTo`,
  `AZConsentFor` edges; and `AZMFAEnforced` from each policy to every user it really forces through MFA
  (nested groups, eligible roles and exclusions resolved). Six findings: privileged users without enforced MFA,
  MFA policies excluding privileged users, report-only MFA policies, directory-control delegated grants,
  organisation-wide mail / file grants, users without enforced MFA.
- **Why Tier Zero**: each object's detail says why it is Tier Zero (built-in group, member of …, contains …,
  linked to …, holds an Entra role, marked by an operator).
- **Risk acceptance per item**: accept or revoke single items of a finding; a finding whose items are all
  accepted counts as accepted.
- **Fix list on the server**: the what-if fix list follows the account across browsers (`/me/fixlist`).
- Findings show how many principals have a path through their edges (`principals_through`) next to how many
  lose every path, and are ranked by both. Report CSV gains `target_object_id`.
- Posture compare and data quality warn when a kind of collected data shrank by half or more, and mark the
  findings it affects as no longer measurable instead of resolved.
- CHQL `os_end_of_support(os, version)`; date-only `YYYYMMDD_` file-name prefixes date a collection.

### Changed

- **Tier Zero** (from usability testing with AD owners): OUs and containers holding Tier Zero objects, GPOs
  linked to them, holders and PIM-eligible holders of Tier Zero Entra roles, and Enterprise Domain
  Controllers (S-1-5-9) are Tier Zero. Well-known groups are matched on anchored SIDs only, so an Entra or
  OpenGraph id ending in `-512` is no longer Tier Zero. Marking or unmarking Tier Zero re-derives members,
  containers and GPOs immediately, and the audit log records the object, the change and an optional reason.
  Read-only POSTs (queries, paths, simulations, plans) are no longer audited.
- Exposure counts enabled accounts only, and per-kind rows use the same population as the headline.
- Linux and Unix computers are Tier 1 (servers); appliances and unknown systems get no tier.
- Findings: `kerberoastable-privileged` covers accounts that control Tier Zero (DCSync, ACLs, group
  membership) and skips gMSAs; `privileged-sessions` includes Tier Zero accounts without adminCount;
  `coerce-to-tgt` lists each computer once; `legacy-os` uses Microsoft end-of-support dates (Windows 10 is out
  of support, LTSC by build); `no-laps` is limited to Windows; `credential-readers` skips the computer running a
  gMSA; `tier-cross-admin` covers groups and drops members already listed through a group; edits of Tier Zero
  GPOs moved to `tier0-control`.
- Fix commands stop at their first error, save the ACL (SDDL) before changing it and print how to undo; GPO
  permissions are removed with `Set-GPPermission`; ownership changes check the current owner; DCSync through
  groups offers one function per option; trust fixes name the real domains. Exec report "What to fix first"
  leads with the findings that cut the most paths, and the plan explains its running totals.
- CHQL `EXISTS {…}` / `COUNT {…}` / `COLLECT {…}` give a hint, and an unknown label is a semantic error.
  Query results carry `query_limit`. Pattern comprehensions get a clear "not supported" error.
- Second round of usability testing:
  - Every enabled user and computer gets `ClaimSpecialIdentity` to its domain's Authenticated Users, and
    Authenticated Users to Everyone; new critical finding `broad-group-in-tier0` (Domain Users, Authenticated
    Users or Everyone nested into a Tier Zero group).
  - Domains that were only referenced (by a trust) and share no forest with a collected domain are not Tier
    Zero, nor are certificate templates no enterprise CA publishes. Data quality lists uncollected domains.
  - `SyncedToADUser` only with the `password_writeback` ingest setting (CLI `--password-writeback`).
  - `ADCSESC13` only to linked groups without members (AD refuses members in a linked group).
  - Unmarking Tier Zero needs a reason; built-in Tier Zero (Domain Admins, domain controllers, ...) also needs
    `confirm_builtin` (409 otherwise). Node details carry `tier0_builtin`; Tier Zero zone members carry
    `tier0_reason` and `tier0_derived` (shown as "Why Tier Zero").
  - Snapshot compare detects data that shrank in one domain (`data_drops[].domain`), not only overall.
  - Identity risk: any path to Tier Zero is at least Medium.
  - Fix commands: every AD and Group Policy cmdlet targets the changed object's domain (`-Server`), AD CS
    objects are looked up in the configuration partition, the undo line prints correctly, trust fixes read the
    trust type, and DCSync fixes for sync-looking accounts warn about password hash sync. Node findings
    (`coerce-to-tgt`, `asrep-roastable`, `kerberoastable-privileged`) have fix commands again, and
    `coerce-to-tgt` items can go to the fix list.
  - Report CSV lists accepted findings and items with a `status` column instead of leaving them out. The
    Findings header shows the live hygiene score.
  - Planner and executive report show the biggest "levers" (kinds of access whose removal cuts most
    exposure) when single fixes cut little. Shortest paths show the strongest of parallel edges.
  - `tier0-control` leaves Entra Connect server admins to `entra-connect-admins`; `az-hybrid-group-roles`
    covers Azure roles of synced groups; the Domain Admins share query counts enabled users only.
  - Canvas: graphs up to 300 nodes keep their labels when zoomed out to fit (open legend), opening the
    drawer keeps the scale and brings the selected node into view, long paths fold into rows, and large or
    node-only query results are also listed as a table. A new query clears the previous table.

- Third round of usability testing:
  - Fix scripts: `-DryRun` / `-WhatIf` no longer aborts at the ACL backup or AD drive, and removing a local
    administrator honours it (it ran for real before). DCSync-like fixes for directory sync accounts and items
    you accepted are left out of "Add all to fix list" and only run in a handed-off script with
    `-IncludeSyncAccounts` / `-IncludeAccepted`; tickets warn about both.
  - Hybrid `SyncedToEntraUser` items have a read-only Graph PowerShell listing of the account's Entra roles.
  - Prebuilt queries match the findings: kerberoastable queries skip gMSAs, MSAs and krbtgt; AS-REP and
    unconstrained delegation queries skip disabled accounts.
  - Data quality lists a domain as uncollected when none of its users, groups or computers were loaded.
  - Revoking a finding's acceptance also revokes its item acceptances. Marking Tier Zero again after an
    unmark restores the rule-based state instead of a manual mark.
  - Findings show the posture grade next to the hygiene score; "Paths routed" is now "Paths through it",
    without the claim that removing a choke point cuts them all. Identities opens on high and critical.
  - The audit log says what was accepted (finding, item, reason, expiry) and which files were uploaded.
  - Navigation: one Admin entry with its own sub-menu (Users, SSO, Collectors, Notifications, Audit log,
    Settings), "Zones" is now "Tier Zero", Preferences moved to the account menu, and the left bar fits a
    1280x800 screen. Unknown addresses show "Page not found". `/` and Ctrl+K search, `?` opens Help.
  - Settings is split into tabs (Ingest & watch folder, Analysis, Retention & backup, Appearance, Extensions &
    network, System) with an unsaved-changes bar and a prompt before leaving. System shows version, health and
    readiness.
  - Data is split into Upload & rebuild, Loaded graph & data quality, Sources and Danger zone, and says what to
    look at after a rebuild.
  - Tier Zero & zones: names open the object, members can be sorted and filtered by source (built in,
    derived, marked).
  - Remediation: clearing the fix list can be undone, results from an older fix list are marked stale, fix-list
    items say whether they are still present after a re-ingest, and plan steps say why they were chosen.
  - Confirmation dialogs name the object and the action instead of the browser's own prompt. Buttons you lack
    the role for stay visible and say why. Calmer link and badge colours, fewer type sizes, larger click
    targets, and no sideways scrolling on phones. Sign-in remembers the last user name instead of "admin".
  - Graph: owned objects have a thick red ring, distinct from the selection. After marking something owned you
    are offered its paths to Tier Zero; the Path tab can start from all owned objects. Several shortest paths
    can be stepped through one by one. Back / forward (and Ctrl+Z) undo canvas changes. Each path has "Read
    this path", one plain sentence per step. Labels no longer overlap or get crossed out by edges; edges are
    easier to click; edge details open in the side panel.
  - Object details gain "Access and control": sessions, local admins, members, and what the object controls
    or is controlled by, directly and through chains. Each count draws on the canvas.
  - Long queries and path searches show progress with Cancel. The query editor completes labels, edge kinds
    and properties. On phones a path opens as a step list.

### Security

- Collector client scripts read their upload token from a file only the task's account can read, instead of
  embedding it; the PowerShell script stops on a failed upload instead of deleting the collection.
- Dependency updates for RustSec advisories: `zip` 9 (archive extraction issues), `lettre` 0.11.26 (SMTP
  command and header injection, STARTTLS response injection), `serde_json` 1.0.157 (stack overflow on deeply
  nested input), `url` 2.5.9. `humantime` (unmaintained) is replaced by a vendored copy of its RFC 3339
  module, checked identical on 60 million parses and 15 million formats.
- The Docker base images are pinned by digest. Minimum Rust version is now 1.89.

### Fixed

- Inbound-only trusts no longer produce `SpoofSIDHistory` / `AbuseTGTDelegation` edges in the wrong direction.
- Logon exports are dated by their newest event instead of a `whenChanged` they don't have.
- ESC13 explains that AD only links an issuance policy to an empty universal group.
- Merging dated collections: a newer collection that read only some relationships of an object (a
  SharpHound session loop, for example) hid what an older full collection had removed. ACEs, members or
  local admins dropped between two full collections came back. The newest claim now counts per relationship
  category.

## [0.5.0] - 2026-11-30

More AD CS edges, cost tuning and CHQL cheapest paths.

### Added

- `ADCSESC5`: control of both a root CA object and the NTAuth store of a domain that uses certificate logon
  lets a principal make its own CA trusted and forge logon certificates.
- `ADCSESC15` (EKUwu, CVE-2024-49019) from version 1 templates with a supplied subject, drawn only when the
  new ingest setting `esc15_unpatched_cas` is on (Admin → Server, CLI `--esc15-unpatched-cas`): the data cannot
  show whether a CA is patched.
- CHQL `cheapestPath(...)`, `stealthiestPath(...)` and `cost(p [, 'effort'|'stealth'])`, using the server's
  path-cost overrides.
- Admin → Server → **Path costs**: edit per-edge-kind costs for the least-effort and stealthiest searches.
- Per-request session age: `session_max_age_days` on `POST /path`, `GET /tier0` and `GET /tier0/cheapest`, and
  **Sessions seen in the last N days** in the Path tab.

### Fixed

- **path** in Cheapest routes to Tier Zero now opens that principal's cheapest path (Tier Zero target and the
  chosen profile set) instead of a Path tab with no destination.
- A path search from a Tier Zero object says the start is already Tier Zero.
- Object pickers show "Searching…" instead of "No matches" while results load.
- Card headings and text inside forms are no longer double-spaced.
- Finding details no longer repeat "no principal loses its path" under a count of 0.

## [0.4.1] - 2026-11-17

### Fixed

- The remediation planner never proposes a Tier Zero object as a fix. For zones other than Tier Zero it
  could suggest removing, say, Domain Admins' rights over its own members, which also inflated
  weighted plans and the report's cross-zone figure.
- Tier Zero objects no longer count as exposed principals of other zones (zone exposure, plans, finding
  impact against other targets): whoever holds Tier Zero already controls every zone.
- Planner and posture chart axes no longer repeat "1%" when values are small.

## [0.4.0] - 2026-11-17

NTLM relay paths, sessions from logon data and cost-aware paths.

### Added

- NTLM relay edges, as in BloodHound CE: `CoerceAndRelayNTLMToSMB`, `CoerceAndRelayNTLMToLDAP`,
  `CoerceAndRelayNTLMToLDAPS`, `CoerceAndRelayNTLMToADCS` (ESC8) and `CoerceAndRelayNTLMToADCSRPC`
  (ESC11), from Authenticated Users to each coercible computer, with edge composition naming the relay
  target. SharpHound's `SmbInfo`, `IsWebClientRunning`, `NTLMRegistryData`, `HttpEnrollmentEndpoints`
  and CA RPC encryption data are now read.
- `ADCSESC16` (CA with the SID security extension disabled and requester-specified SANs).
- `WriteAltSecurityIdentities` (ESC14A), `DCFor`, `DumpSMSAPassword`, `SQLAdmin`,
  `ClaimSpecialIdentity` and `ProtectAdminGroups` (not traversable). The LDAP reader derives
  `WritePublicInformation`, `WriteAltSecurityIdentities`, `DumpSMSAPassword` and `SQLAdmin` too.
- Findings: `ntlm-relay-tier0`, `ntlm-relay-adcs`, `ntlm-relay-ldap`, `ntlm-relay-smb`,
  `adcs-web-enrollment-relay`, `dc-ldap-relay`, `smb-signing-off`, `adminsdholder-control`.
- Built-in LDAP collector: opt-in network probes per target (SMB signing, DC LDAP signing, AD CS web
  enrollment over HTTP) and an "assume outgoing NTLM allowed" option.

- Sessions from logon data: `scripts/Export-CopperHoundLogons.ps1` (Security event 4624, local or
  forwarded) and Microsoft Defender XDR `DeviceLogonEvents` (JSON or CSV upload). Only logon types
  that leave credentials count; endpoints must already be in the graph.
- Session times: each `HasSession` edge records when it was first and last seen, by which source and
  with which logon types (`sessions.bin`). CHQL `r.lastseen`, `r.firstseen`, `r.sessionsources`,
  `r.logontypes`; `GET /edges/session`; shown in the edge details.
- Cost-aware paths: **Optimise for** fewest hops, least effort or stealthiest in the Path tab
  (`POST /path` `cost`, CLI `path --cost`). Edge costs per kind and profile, a session-age penalty,
  admin overrides (`GET/PUT /path-costs`), and **Cheapest routes to Tier Zero** in the Exposure tab
  (`GET /tier0/cheapest`).
- `session_max_age_days` ingest setting (CLI `--session-max-age-days`): sessions not seen recently stop
  counting as attack paths.

### Changed

- Members of Tier Zero groups are Tier Zero (transitively, not through Domain Users, Authenticated
  Users, Everyone and similar broad groups). Exposure no longer counts Domain Admins members as exposed
  principals; control over them shows up in `tier0-control`.
- `WritePublicInformation` is traversable (ESC14A): exposure can rise for existing data. Built-in edge
  traversability now follows the running release for graphs written earlier.
- New relay and AD edges need a re-ingest of existing data to appear.

### Fixed

- Data page: Data quality no longer leaves a gap under Loaded graph; Database management spans the page.
- Data quality lists each problem once with the affected domains and its advice, tells tenants that share a
  name apart by id, and explains objects of unknown kind (`/quality`: `warning_codes`, `advice`,
  `unknown_objects`; warnings are now short facts).
- The navigation rail fits windows down to 900 px high; the Explore toolbar stays on one row with the details
  drawer open.
- Posture: the exposure chart axis fits small percentages.
- Zone header spacing, the Users role cards and the SSO status tag.
- Node details hide empty properties behind "Show N empty"; Exposure collapses kinds with no path.
- Ingest job messages use thousands separators; collector and server settings text mention logon data.
- The web UI is served with cache headers (`no-cache` for the page, long-lived for hashed assets), so an
  upgrade shows without a hard refresh.

## [0.3.0] - 2026-11-13

Zone weights and cross-zone planning.

### Added

- **Cross-zone remediation plans**. Zones have a weight (0-100, default 1;
  Tier Zero included). **All zones, by weight** in the remediation planner
  picks, at each step, the fix that cuts the most weighted exposure (weight ×
  principals cut off, summed over zones) and shows the cut per zone.
  `PUT /zones/{id}/weight`, `"weighted": true` on `POST /remediation-plan`,
  and `copperhound plan --zone NAME=WEIGHT:SELECTOR --tier0-weight N`.
- **Add to zone…** on the canvas context menu and the details drawer puts
  objects into a zone by hand, or starts a new zone with them. Hand-added
  objects are members whatever the selector matches and are certified in
  zone review; a zone's selector may now be empty.
  `POST /zones/{id}/objects`.
- Zone templates for infrastructure (domain controllers, PKI, member
  servers, backup), risky accounts and hosts (unconstrained delegation,
  service accounts, operators, `adminCount`) and the cloud (Azure control
  plane, key vaults), grouped by category in **Start from a template**.
- Reports (HTML and Markdown, including scheduled ones) have a **Zones**
  section with exposure per zone and the cross-zone plan, when custom zones
  exist. `copperhound report --zone …` does the same from the command line.

### Fixed

- On the canvas, a node kept following the mouse after a right-click
  (for example after **Add to zone…**).

## [0.2.0] - 2026-11-13

OT support and bug fixes.

### Added

- **Operational technology (OT)**. See [docs/OT.md](docs/OT.md).
  - Built-in `CanProgram` edge (new "OT" category) for engineering
    workstations or accounts that can program a controller. It is supplied as
    OpenGraph from an OT asset inventory.
  - `purdue_level` and `ot_role` properties. 14 OT / ICS library queries. OT
    zone templates in **Zones → New zone**.
  - Five OT findings: IT access to engineering workstations, IT access to OT
    hosts, legacy Windows, missing LAPS and enabled vendor accounts. Their
    impact is measured against OT controllers instead of Tier Zero.
  - `scripts/demo_data.py --ot` adds a fabricated production site.
- **Fix cost**. A `fix_cost` node property (`window` or `fixed`) lets the
  remediation planner skip objects that must not change and flag steps that
  need a maintenance window. It adds **Fixes that need no maintenance window
  first** in the planner and `copperhound plan --live-first`.
- **Network reachability**. Hosts get a `net_zone` property, and firewall
  conduits between zones are set under **Admin → Server → Network conduits**.
  Paths can then follow only routes the network allows: **Only paths the
  network allows** in the Path tab, `--conduits` on `copperhound path` /
  `tier0`, `GET /network/exposure` and `"network": true` on `POST /path`.
- `CHANGELOG.md`.

### Changed

- Findings name what their impact is measured against (`exposure.target`:
  "Tier Zero" or "OT controllers"), in the API, UI, CLI and reports.
- The `legacy-os` finding and query also flag Windows 2000, 8 / 8.1,
  Embedded Standard 7 and Server 2012 / 2012 R2.
- In CHQL, a comparison with `null` is never true: `x = null` and
  `{key: null}` match nothing (`IS NULL` tests for null).
- In CHQL, variable-length relationships (`*min..max`) return every node
  reachable by a walk of `min..max` hops. Before, only nodes whose shortest
  distance was in range were returned.

### Fixed

- **Security** (from an internal review)
  - CHQL: a long chain of operators (`1+1+…`, `… OR … OR …`) overflowed the
    stack and stopped the server. Chains now count toward the nesting limit.
  - CHQL: list comprehensions, quantifiers and `range()` ignored the query
    timeout. Lists and strings a query builds are now limited by a memory
    budget, and over-large queries fail with `too_large`.
  - Ingest: a 3-byte file (`[}]`) made ingest loop forever.
  - Ingest: zip and gzip decompression bombs are refused. Entries may expand
    at most 200x (64 MiB floor). Zips with over 100,000 entries are refused.
  - Ingest: crafted AD Explorer snapshots no longer use memory quadratic in
    their size.
  - Reports: custom node kind names were not escaped in the HTML and Markdown
    reports. The HTML report now carries its own Content-Security-Policy.
  - Remediation commands: names containing typographic quotes (U+2018 to
    U+201B) could break out of PowerShell strings.
  - BloodHound-signed requests: the body read before the signature check is
    capped (`COPPERHOUND_MAX_SIGNED_BODY_MB`), and spool files are always
    removed.
  - Webhook URLs no longer appear in delivery errors or, for non-admins, in
    `GET /tickets/targets`.
  - Stored ticketing, SMTP and LDAP passwords are no longer reused when a
    target is pointed at another server, or when its TLS settings are
    weakened.
  - SSO: the sign-in exchange code is bound to the browser that completed
    sign-in, which prevents login CSRF.
  - Disabling 2FA with a wrong code is rate-limited like sign-in.
  - `/api/v2/login`, backup downloads and audit-log reads are recorded in the
    audit log.
  - Graph files are validated on open, so a corrupt file is refused instead
    of crashing the server later.
  - Ticket links returned by a webhook are shown only when they are
    `http(s)` URLs.
- OpenGraph records without a `name` replaced the collected object's name with
  its id.
- BloodHound-signed uploads larger than 8 MiB failed.
- CHQL: `WHERE n.kind = 'X'` returned no rows for custom (OpenGraph) kinds.
- CHQL: `shortestPath` gave different results depending on the number of
  start nodes when a start was also a target. `allShortestPaths` dropped such
  starts.
- Ingest: graphs with tens of thousands of custom relationship kinds ingested
  very slowly. Kinds beyond the registry limit were turned into `GenericAll`;
  they are now dropped and reported.
- The CLI printed custom node kinds as `Unknown`.

## [0.1.0] - 2026-11-11

First public release.

- Rust workspace and a single binary. Ingests SharpHound (v4 to v6, CE),
  bloodhound-python, AzureHound, ldapdomaindump, LDIF, AD Explorer snapshots
  and OpenGraph data into a memory-mapped graph store. No graph database is
  needed.
- CHQL, a read-only Cypher dialect, with 159 prebuilt queries.
- Findings measured by exposure impact, a what-if simulator, a dominator-tree
  remediation planner, and hand-off to PowerShell, Jira, ServiceNow or a
  webhook.
- Privilege zones, posture over time, change alerts and scheduled reports.
- Web UI and REST API, with OIDC and SAML sign-on, 2FA, API tokens and a
  BloodHound-compatible upload API.
