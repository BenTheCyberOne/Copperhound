# CopperHound user guide

CopperHound shows how someone who takes over any account could work their way up to
**Tier Zero**: Domain Admins, domain controllers, Global Administrators and everything else
that controls your whole environment. Then it tells you what to fix first.

This guide is also in the app: press **?** (or **Help** in the top bar). For the REST API see
[API.md](API.md); for the query language see [CHQL.md](CHQL.md).

All screenshots use **fabricated data**: "Hollowbrook" (`HOLLOWBROOK.LOCAL`, tenant
`hollowbrook.example`) is a made-up company produced by
[`scripts/demo_data.py`](../scripts/demo_data.py).

- [Your first 15 minutes](#your-first-15-minutes)
- [Where things are](#where-things-are)
- [Coming from BloodHound](#coming-from-bloodhound)
- [Try it with demo data](#try-it-with-demo-data)
- [Load your own data](#load-your-own-data)
- [Explore: paths and the graph](#explore-paths-and-the-graph)
- [Queries (CHQL)](#queries-chql)
- [Property search](#property-search)
- [Findings](#findings)
- [Identities](#identities)
- [Detection](#detection)
- [Remediation: simulate and plan](#remediation-simulate-and-plan)
- [Tier Zero and zones](#tier-zero-and-zones)
- [Posture and alerts](#posture-and-alerts)
- [Reports](#reports)
- [Ask an AI assistant](#ask-an-ai-assistant)
- [Administration](#administration)
- [Roles](#roles)

## Your first 15 minutes

No data yet? An admin can press **Load demo data** on the start page, or see
[Load your own data](#load-your-own-data). Then:

1. **Read the headline** at the top of **Findings**. *Exposure* is how many accounts and
   computers have some path to Tier Zero. The grade sums up exposure and the worst
   findings. The hygiene score (out of 100, higher is better) only counts open findings.
2. **Open the top finding.** It says what's wrong, who it affects, how an attacker uses
   it and how to fix it, with a PowerShell command per item.
3. **Check what counts as Tier Zero** (**Tier Zero** in the left bar). Every member says
   why it's there. Something missing or wrong? Mark or unmark it there.
4. **Follow one path.** In **Explore → Path**, pick an account and *Any Tier Zero object*.
   Click the ⓘ on each step to see what it means and how to remove it.
5. **Plan the fixes.** **Remediation** picks the fixes that cut the most paths, one at a
   time, and hands them off as a script or tickets.
6. **Share it.** **Reports → Executive summary** is a page or two for the people who decide.

A checklist at the top of Findings ticks these off as you go. Dotted words explain
themselves when you click them, and **Help → Glossary** has them all.

## Where things are

| You want to… | Go to |
|---|---|
| See what's wrong, worst first | **Findings** |
| Draw a path from one object to another, or to Tier Zero | **Explore → Path** |
| Run a Cypher-style query, or a prebuilt one | **Explore → Queries** |
| See how exposed Tier Zero is, and the choke points | **Explore → To Tier Zero**, or **Tier Zero** |
| Find objects by their properties, without a query | **Properties** (Property search) |
| See the riskiest accounts | **Identities** |
| Find the paths your SOC would not notice | **Detection** |
| Decide what to fix, try it out, hand it off | **Remediation** |
| Follow progress over time | **Posture** |
| Upload data, see what the collection is missing | **Data** |
| PDF, HTML or Markdown reports | **Reports** |
| Users, SSO, collectors, notifications, audit log, settings | **Admin** |
| Your own theme and canvas options, API tokens, help | your name, top right |

**/** or **Ctrl+K** jumps to the search box, **?** opens Help, **Esc** closes things.

## Coming from BloodHound

Most of it will feel familiar. The differences worth knowing:

| BloodHound | CopperHound |
|---|---|
| Pathfinding | **Explore → Path**, with *Least effort* and *Stealthiest* besides fewest hops |
| Cypher search | **Explore → Queries**. CHQL is a Cypher dialect; most BloodHound CE queries run as they are |
| High value, `highvalue` | Tier Zero, `n.tier0`. Mark or unmark it from a node's right-click menu |
| Mark as owned | Right-click → **Mark owned** |
| Attack path findings | **Findings**, each with its *exposure impact*: how many lose their path if you fix it |
| Privilege zones | **Tier Zero** (left bar): Tier Zero and your own zones |
| Edge help | The ⓘ next to an edge; derived edges also show how they were derived |
| File ingest | **Data**, which also takes LDIF, ldapdomaindump and AD Explorer snapshots |

## Try it with demo data

On an empty server, admins see **Load demo data** on the start page. It loads a made-up
domain of 2,000 users and 400 computers. Delete it under **Data** before loading your own.

For a richer story, generate "Hollowbrook", the company in the screenshots:

```sh
python scripts/demo_data.py demo/             # SharpHound + AzureHound JSON, current state
cd demo && zip ../hollowbrook.zip *.json      # or select all the files in the upload dialog
```

Upload `hollowbrook.zip` on the **Data** page and press **Rebuild graph**. The data has
about 450 users, 190 computers, an ADCS PKI and an Entra ID tenant, with deliberate
weaknesses: a helpdesk that can reset server admins' passwords, a kerberoastable Domain
Admin, an ESC1 certificate template, unconstrained delegation and more.

`--stage 1` … `--stage 4` produce monthly collections (August to November) in which those
weaknesses get fixed in batches. Ingest them in order (delete the previous upload each
time) to see posture history and change alerts at work.

## Load your own data

![Data page](screenshots/data.png)

**Data** shows what is loaded and accepts uploads:

- SharpHound CE / legacy and bloodhound-python JSON or zips, AzureHound JSON,
  ldapdomaindump output, LDIF exports (`ldapsearch`, `ldifde`, gzipped), Sysinternals AD
  Explorer snapshots (`.dat`) and OpenGraph JSON for custom node and edge kinds.
- SCCM and SQL Server collector output (OpenGraph): upload all of it, schema files
  included, with your AD data. See [SCCM_MSSQL.md](SCCM_MSSQL.md).
- Logon data for sessions, when SharpHound cannot collect them: the output of
  `scripts/Export-CopperHoundLogons.ps1` (Security event 4624) or a Defender XDR
  `DeviceLogonEvents` export (CSV or JSON). Click a `HasSession` edge to see when
  the session was last seen and by which source. **Admin → Settings → Analysis →
  Session max age** drops sessions not seen recently.
- Group Policy content: the output of `scripts/Export-CopperHoundSysvol.ps1`, which
  any domain user can run. It adds local admin and remote access rights that GPOs
  grant, and finds GPOs that store passwords. SharpHound collects the local groups
  itself. See [Group Policy content](DATA.md#group-policy-content).
- A password audit: a DSInternals `Test-PasswordQuality` report, or the output of
  `scripts/Export-CopperHoundPasswords.ps1`. It adds weak, empty and shared
  passwords to the accounts and their findings. See [Password audit](DATA.md#password-audit).
- **Rebuild graph** re-ingests every upload and swaps the new graph in without downtime.
  Several collections of the same domain are merged object by object, newest wins
  ("How merging works").
- **Data quality** shows what the collection is missing (sessions, local groups,
  Azure subscriptions…), so a short list of paths is not mistaken for a clean
  environment. **Not checked** lists the findings that can't run at all on the
  loaded data, grouped by what they need and where to get it; the Findings page
  links to it.

Other ways in: the watch folder (**Admin → Settings**), the built-in LDAP collector and
collector clients (**Admin → Collectors**), and the BloodHound-compatible upload API, which
lets existing SharpHound / AzureHound upload jobs point at CopperHound.

**Sessions and local admins.** LDAP can't tell you who's logged on where or who's in
each machine's local Administrators group. Register a *CopperHound agent* under
**Admin → Collectors**, run the install script on one domain-joined Windows box, and
it polls your computers every hour. Its account needs local admin on them. Details:
[Session and local-group agent](DATA.md#session-and-local-group-agent).

NTLM relay edges (`CoerceAndRelayNTLMTo…`) need data LDAP does not hold: SMB
signing, LDAP signing, the WebClient service, AD CS web enrollment and each
computer's outgoing NTLM policy. SharpHound collects all of them. The built-in
LDAP collector can probe some of them over the network (**More options → Probe
computers for NTLM relay**, off by default). Probing sends traffic to every
enabled computer. It covers SMB signing, DC LDAP signing and AD CS web
enrollment over HTTP, but not WebClient. Relay edges are only drawn where outgoing
NTLM is known to be allowed: from SharpHound, or because you ticked **Assume
outgoing NTLM is allowed** (the Windows default) on the target.

## Explore: paths and the graph

![Shortest path from a service account to Tier Zero](screenshots/path.png)

**Explore** is the graph canvas with three tabs on the left:

- **Path**: pick a start, then an end object or **Any Tier Zero object**. The path is drawn
  and listed hop by hop; the ⓘ next to each edge explains what it means, how it is abused
  and how to fix it. **All shortest paths** draws every path of the shortest length:

  ![All shortest paths from a helpdesk user](screenshots/all-paths.png)

  **Optimise for** chooses what "shortest" means. **Fewest hops** is the classic
  shortest path. **Least effort** and **Stealthiest** find the cheapest path by edge cost,
  and each hop shows what it adds (see "Path costs" below). **Sessions seen in the last
  N days** ignores older sessions for this search (sessions with no known time still
  count). Starting from a Tier Zero object, the status line says so: the path then
  leads to another Tier Zero object.

- **Queries**: the CHQL editor and the query library (below).
- **To Tier Zero**: how many principals of each kind can reach Tier Zero (or any zone), and
  the choke-point edges that most paths cross. **Cheapest routes to Tier Zero** ranks the
  principals whose path costs least, by effort or stealth; **path** next to one opens
  that principal's cheapest path in the Path tab.

On the canvas:

- Search for any object in the top bar. Click a node for its details and all collector
  properties. **Access and control** there counts its sessions, admins, members and what it
  controls, directly and through chains; click a count to draw it.
- **Read this path** under a path tells the story one plain sentence per step.
- ◀ / ▶ in the toolbar (or Ctrl+Z) undo and redo changes to the canvas.
- Right-click a node to expand inbound or outbound edges, set it as path start or end,
  mark it owned or Tier Zero, add it to a zone, or remove it in a simulation. After marking
  something owned, CopperHound offers its paths to Tier Zero; **All owned objects** in the Path
  tab starts from everything owned.
- Derived edges (DCSync, ADCS ESC*, CoerceToTGT, hybrid sync, Entra role edges) have
  **How was this derived?**, which draws the collected edges and the facts the rule used.
- **Table** lists everything on the canvas; **Export** (PNG or JSON) and **Import**
  save and restore a canvas; **Filters** hides kinds.

### Path costs

An attacker rarely takes the path with the fewest steps; they take the easiest or the
quietest one. Each edge kind has a cost in two profiles:

| | Cheap | Expensive |
|---|---|---|
| **Effort** | group membership (0), admin rights, ACL control, password reads | targeted Kerberoasting (`WriteSPN`), NTLM relay, AD CS chains, coercion |
| **Stealth** | membership, shadow credentials, LAPS / gMSA reads | DCSync, password resets, group membership changes, NTLM relay |

A session edge costs more the longer ago it was seen: the credentials may be gone. Age
counts from the newest session in the data, so the same data always gives the same
result. Admins can change any kind's cost under **Admin → Settings → Analysis → Path costs** (an
empty field keeps the default) or with `PUT /path-costs` (docs/API.md, "Path costs").
From the CLI: `copperhound path <graph> --from X --to-tier0 --cost effort`. In CHQL,
`cheapestPath(...)` and `stealthiestPath(...)` find the same paths and `cost(p)` adds up
a path's cost (docs/CHQL.md).

## Queries (CHQL)

![CHQL query drawing kerberoastable accounts' paths to Tier Zero](screenshots/query.png)

CHQL is a read-only Cypher dialect, so most BloodHound CE queries run unchanged. Queries
returning paths draw on the canvas; others return a table you can export as CSV. The
library has 173 prebuilt queries, searchable and filterable by tag. Save your own with
**Save…** (they are stored on the server). Reference: [CHQL.md](CHQL.md).

**Earlier snapshots.** Each rebuild keeps the previous graphs (the last 3 by default;
**Admin → Settings → Retention & backup**). Pick one under **Graph** to run a query on it, then
**Compare with now** to see which rows, objects or relationships were added or removed
since, say which accounts gained a path to Tier Zero last week. These results open in the
table, by name.

## Property search

![Property search](screenshots/filter.png)

**Property search** (**Properties** in the left bar) finds objects by kind and properties without writing a query: nested AND / OR
groups, comparisons, "90 days ago" for timestamps. It runs on typed property columns, so it
stays fast on very large graphs. Pick one of the **Examples** to start.

## Findings

![Findings](screenshots/findings.png)

**Findings** lists detected misconfigurations: 83 types across AD, ADCS,
Entra ID, hybrid, OT, SCCM and SQL Server. Each row shows its severity, MITRE ATT&CK techniques and **exposure
impact**: how many principals lose their path to Tier Zero if you fix it, measured by
re-running the analysis without those edges.

Open a finding to see its items, guidance and history across snapshots. From there you can:

- **Fix command** for one item: the PowerShell that removes it, to copy or send as a ticket
  (account settings such as Kerberos pre-authentication get one too);
- **Add to fix list** (one item, or **Add all to fix list**) to measure the change in the simulator;
- **Accept risk** with a reason and an optional expiry date, for the whole finding or
  single items. Accepted findings move from the **Open** list to **Accepted risks**, which
  also lists every acceptance with who, when, why and until when.

Fixing one finding often cuts few paths, because most accounts have other routes. **What cuts
the most exposure** above the list shows the practices that do (such as keeping admins off
workstations), measured the same way. **By paths cut** sorts the list by exposure impact
instead of severity.

## Identities

**Identities** ranks enabled accounts and computers by a risk score from 0 to 100.
Half of it is privilege: Tier Zero, how few steps away from Tier Zero the identity
is, or admin rights over servers or workstations. The other half is exposure: the
open findings it appears in, more for severe ones. Open a row to see every point.

Start with the critical and high ones: they are privileged *and* exposed. Accepting
a finding as a risk removes its points. The same score shows in an object's details
panel, and the report lists the ten riskiest identities.

## Detection

**Detection** shows which attack paths to Tier Zero your SOC would notice.

1. Export what your detections cover as an ATT&CK Navigator layer (most SIEM and
   detection-engineering tools can), or list the technique ids, like `T1003.006`.
2. Upload or paste it under **Your detections** (analysts and admins).
3. Read the result. A step on a path counts as detected only when every technique
   used to abuse it is covered. A **silent path** has no detected step at all.
   **Where silent paths meet** lists the edges worth detecting or removing first.

Then hand the **test plan** to your red team: one case per kind of step, least
detected first, with real examples from your data, what to do, and which events
should fire. It has empty *Executed*, *Detected* and *Notes* columns to fill in. The
**Navigator layer** shows the same techniques on the ATT&CK matrix.

## Remediation: simulate and plan

![Remediation planner](screenshots/remediation.png)

- **What-if simulator**: remove edges, edge kinds or objects (from findings, choke points
  or the canvas context menu) and see exposure before and after.
- **Remediation planner**: each step removes the object whose onward attack edges cut the
  most principals off the zone entirely. The plan is recomputed after every step, so the
  cumulative curve is exact. It never proposes removing admins from admin groups, and never
  proposes a Tier Zero object as the fix; Tier Zero objects do not count as exposed in other
  zones either, since whoever holds Tier Zero controls every zone. Objects
  with the `fix_cost` property are skipped (`fixed`) or flagged as needing a maintenance
  window (`window`); see [OT.md](OT.md#fix-cost).
  - **All zones, by weight** plans for every zone at once. Give each zone a weight
    (**Plan weight** on its page, or in the planner for one plan); each step then cuts the
    most weighted exposure, so a fix that protects Tier Zero and the finance servers beats
    one that protects only a low-weight zone. The step shows what it cuts per zone.
- **Hand off…** turns the fix list, a whole plan or one step into:
  - a PowerShell script with one suggested command per edge;
  - Jira issues, ServiceNow records or signed webhook events.

  Review the commands before running them.

## Tier Zero and zones

**Tier Zero** (left bar) lists everything that counts as Tier Zero, and why: built in (such
as Domain Admins), derived (it controls something in Tier Zero), or marked by hand. Unmark
what doesn't belong; **Restore** undoes an unmark.

**Zones** are target sets beyond Tier Zero, such as "Finance file servers" or "Tier 1
servers", defined by a CHQL selector. Each zone gets its own exposure, choke points and
plan. On the **Review** tab, certify the members that belong and revoke the ones the rule
picked up by mistake; revoked members leave the zone. **Start from a template** offers
ready-made selectors by category: infrastructure (domain controllers, PKI, member servers,
backup), risky accounts and hosts (unconstrained delegation, service accounts, operators,
`adminCount`), cloud (Azure control plane, key vaults) and OT (Purdue levels, engineering
workstations, OT DMZ; see [OT.md](OT.md)).

To add objects without writing a query, right-click one on the canvas (or use the
details drawer) → **Add to zone…**, and pick a zone or start a new one. Objects added by
hand stay in the zone whatever the selector matches and count as certified; a zone can
consist of hand-added objects only. Remove them on the zone's **Members** tab.

## Posture and alerts

![Posture over five monthly collections](screenshots/posture.png)

Every ingest records a **posture snapshot**: exposure, findings by severity and per-finding
counts. **Posture** charts them. Tick two snapshots to see exactly which finding items
appeared or were resolved.

**Hygiene and frameworks** (on Posture and in the full report) scores the findings two ways.
The hygiene score is the share of findings with nothing open, weighted by severity. Each
finding is also mapped to CIS Controls v8, NIST SP 800-53 and ANSSI's AD checkpoints, so you
can see which controls have open findings. A finding only counts against a control when
everything it reports falls within that control, and "no open findings" isn't the same as
meeting the control: these cover what the graph can show. Accepted risks don't count, and
findings your data can't check leave their controls "partly checked" or "not checked".

**Tiers** (on Posture) splits computers and admin accounts across the tier model. Servers are
Tier 1 and workstations Tier 2, going by operating system; an account takes the tier of the
computers it's a local admin of. Accounts in both tiers, Tier 2 control over Tier 1 and server
admins signing in to workstations each have a finding. In CHQL: `n.tier1`, `n.tier2`.

**Post-quantum readiness** (on Posture and in the full report) lists your CA certificates with their
keys and expiry dates. RSA-2048 and similar keys are deprecated after 2030 and every RSA or ECC key
is disallowed after 2035 (NIST IR 8547); a CA that outlives its date needs a new hierarchy, so you
want to see it coming. This needs data from the built-in LDAP collector or an LDIF / AD Explorer
dump; SharpHound doesn't collect CA keys.

Admins can set up **change alerts** (Admin → Notifications) to post to Slack, Teams, email
or a webhook after an ingest. Alerts can fire when:

- the grade gets worse or exposure rises;
- new critical findings appear;
- many principals newly reach Tier Zero;
- a watched user or group gains a path, in which case the alert includes the path.

**Alerts** keeps the history. **Scheduled reports** send a summary on a timetable. To get all of this
into your SIEM, along with the audit log, add a destination under Notifications → SIEM.

## Reports

**Reports** makes two documents, each as PDF, HTML or Markdown:

- **Executive summary**: a page or two for the people who decide. The grade and why, what changed since last
  time, the biggest risks and the first fixes.
- **Full report**: everything, for the people doing the work. Every finding with guidance, exposure and
  choke points, the remediation plan and, with custom zones, exposure per zone. Also as CSV, one row per
  finding item.

Scheduled reports can email either one. Both are in the CLI too (`copperhound report`, `--executive` for the
summary) and the API.

## Ask an AI assistant

CopperHound is also an MCP server, so an assistant such as Claude can search the
graph, follow paths and read findings for you. Everything it can do is read-only.

1. Create a personal API token under **Account & API tokens** (your name, top right). The assistant gets
   your access, so a viewer account is enough.
2. Add CopperHound to the assistant. If it supports remote MCP servers, use
   `https://<your server>/api/v1/mcp` with the header `Authorization: Bearer <token>`.
   Otherwise let it start `copperhound mcp --server https://<your server>`, with the
   token in the `COPPERHOUND_TOKEN` environment variable or in a file (`--token-file`). The `copperhound` binary
   comes with each release download; on a laptop that only talks to the server,
   that one file is all you need.

Then just ask: "Which users can reach Domain Admins in two steps?" or "What should
we fix first?". The tools are listed in [API.md](API.md#mcp-server-for-ai-assistants).

## Administration

| Page | What it does |
|---|---|
| **Users** | Local accounts with roles; reset passwords and 2FA; revoke tokens |
| **SSO** | OpenID Connect and SAML 2.0 sign-in, group-to-role mapping, break-glass rules, SCIM provisioning |
| **Collectors** | Built-in LDAP collection targets and upload-only collector clients |
| **Notifications** | Channels (webhook, Slack, Teams, SMTP), scheduled reports, alert rules, ticketing targets, SIEM export |
| **Audit log** | Every change, who made it and when |
| **Settings** | Watch folder, analysis and merge settings, data retention and backup, node kind styles, extensions, update check |

Database management (clearing data) is on the **Data** page for admins.

### Install and sign in

```sh
docker compose up -d --build
docker compose exec copperhound cat /data/admin_password; echo
```

Open <http://127.0.0.1:8090> and sign in as `admin` with that password. Change it under **Account & API
tokens**, and turn on **two-factor sign-in** there too. For HTTPS, single sign-on, air-gapped
installs and the optional update check, see [DEPLOYMENT.md](DEPLOYMENT.md). You can also set
the password with `COPPERHOUND_ADMIN_PASSWORD`; it then applies at every start, so change it there.

## Roles

| Role | Can |
|---|---|
| `viewer` | Read everything: explore, query, findings, posture, reports |
| `analyst` | Viewer, plus upload and ingest, marks, saved queries, zones, risk acceptance, tickets and alert history |
| `admin` | Everything, including users, SSO, collectors, notifications and server settings |
| `uploader` | Upload and start an ingest only (for collector service accounts) |

Personal API tokens (`cht_…`, under **Account**) act with their owner's role.

### Limiting what someone can see

Viewers and analysts can be limited to some AD domains and Entra tenants: on
**Users**, click **Can see** and tick them. They then work on just that part
of the graph. Search, queries, paths, findings, zones and reports all leave
the rest out, and paths that lead into another domain or tenant stop at the
border. Posture history, the Data page, alerts and tickets cover the whole
graph, so they're hidden. Marking objects, accepting risks and editing zones
change things for everyone, so they're off too.

Changes apply straight away, API tokens included.

With SCIM on (**SSO** page), your identity provider creates accounts before
people first sign in, so you can set this up ahead of time.
