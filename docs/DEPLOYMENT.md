# Deploying CopperHound

Running the server, accounts and automation, notifications, HTTPS and single
sign-on. For a first run see the [README quick start](../README.md#quick-start-docker).

## Running

Released images are on GitHub Container Registry, signed and with an SBOM attached
(`ghcr.io/benthecyberone/copperhound:<version>`; see
[Verifying releases](../SECURITY.md#verifying-releases)). The compose file builds from source instead.

`COPPERHOUND_ADMIN_PASSWORD` sets the password of the built-in `admin`. While it is set it applies at
every start, so a password changed in the UI is replaced again at the next restart. Leave it out to have
one generated on first start and manage it in the UI.
`COPPERHOUND_PORT` / `COPPERHOUND_HOST` change the published address (default
`127.0.0.1:8090`, so it can run next to BloodHound on 8080).

Release binaries (Linux x86_64 and arm64, Windows) have the web UI built in:
`copperhound serve` is all it takes. From source: `cd web && npm ci && npm run build`, then
`cargo run --release -- serve` (defaults: `127.0.0.1:8080`, data in `./data`). The build compiles
`web/dist` into the binary; `--web-dir` / `COPPERHOUND_WEB_DIR` serve another built UI instead.

## Without internet access

The server needs no internet connection. Bring the image over on approved media:

```sh
docker pull ghcr.io/benthecyberone/copperhound:<version>      # on a connected machine
docker save ghcr.io/benthecyberone/copperhound:<version> -o copperhound.tar
docker load -i copperhound.tar                                # on the isolated one
```

Or copy a release binary, which has the web UI and the documentation built in. Verify the download
before you carry it over ([Verifying releases](../SECURITY.md#verifying-releases)).

## Users and automation

Create `viewer` / `analyst` / `admin` accounts under
**Admin → Users**; every change is recorded in the **audit log**. Personal API
tokens (`cht_…`) authenticate scripts and CI. **Auto-ingest:** enable the watch
folder (**Admin → Settings**, or `COPPERHOUND_WATCH_DIR`) and drop collector
output into it; CopperHound waits for the files to finish copying, ingests them
and records a posture snapshot. **Reports:** HTML / Markdown / CSV assessment
reports from the UI, `GET /api/v1/report` or `copperhound report`.

## Scheduled reports and change alerts

Admins configure notification channels
(generic JSON webhook with optional HMAC-SHA256 signature, Slack, Microsoft Teams,
and SMTP email with STARTTLS or implicit TLS, rustls only) and schedule reports
daily or weekly at a UTC time, or every N hours. A report posts the posture
grade, exposure, top findings and the change since the last snapshot; emails
attach the full report. After every ingest CopperHound compares the new posture
with the previous one and alerts on the rules you choose: grade got worse,
exposure up by X points, new critical/high findings, N or more principals newly
able to reach Tier Zero, a watched user or group gaining a path to Tier Zero
(the alert carries the path and draws it), or changed choke points. Set
`COPPERHOUND_PUBLIC_URL` to include a link back to the UI. See
[docs/API.md](API.md#5-reports-notifications-schedules-and-alerts).

## SIEM export

**Admin → Notifications → SIEM** streams the audit log, change alerts, posture snapshots and finding
status to a SIEM. Events wait on disk until each destination has them, so an outage or restart loses
nothing (they are kept up to 128 MB; *Skip backlog* drops a destination's queue). Each destination can take
only some kinds of event, from a minimum severity. *Test* sends one test event.

- **Syslog**: QRadar, ArcSight, LogRhythm, rsyslog / syslog-ng relays, Sentinel and Chronicle forwarders.
  RFC 5424 over TLS (default port 6514), TCP or UDP, with CEF or JSON messages. Add your CA under
  *Private CA* when the receiver's certificate is not publicly trusted (the receiver needs a server
  certificate issued by that CA; a self-signed CA certificate used directly is refused). rsyslog truncates messages over
  8 KB by default; raise `$MaxMessageSize` or the alert payload is cut.
- **Splunk**: an HTTP Event Collector token (with indexer acknowledgement off). Give the base URL
  (`https://splunk.example.com:8088`) or the full collector URL.
- **Microsoft Sentinel**: the Logs Ingestion API. Once per workspace:
  1. Create a custom table `CopperHound_CL` with these columns: `TimeGenerated` (datetime), `EventId`
     (string), `Seq` (long), `Kind`, `Action`, `Severity`, `Message`, `User`, `SrcIp` (string) and `Data`
     (dynamic).
  2. Create a data collection rule for it (stream `Custom-CopperHound_CL` with the same columns, transform
     `source`) and a data collection endpoint, or use the rule's own logs ingestion endpoint.
  3. Register an app, create a client secret and give the app *Monitoring Metrics Publisher* on the rule.
  4. Enter the endpoint, tenant, app ID, secret and the rule's immutable ID (`dcr-…`).
- **HTTP**: newline-delimited JSON to any collector (Logstash, Vector, Fluent Bit, Cribl, a SOAR). An
  optional credential is sent as a bearer token or in a header you name.

Pull instead of push with `GET /api/v1/siem/events?after=<seq>` and an admin API token. Field reference and
formats: [SIEM export](API.md#siem-export-admin).

## Kubernetes

A Helm chart is in [`deploy/helm/copperhound`](../deploy/helm/copperhound). It uses the released
image by default; set `image.repository` for your own build.

```sh
helm install copperhound deploy/helm/copperhound \
  --set adminPassword=change-me \
  --set ingress.enabled=true --set ingress.host=copperhound.example.com
```

Keep your options in a `values.yaml` (`-f values.yaml`) once there are more than a few.

- **Secrets:** `extraEnv` takes values from existing Secrets, `envFrom` whole ones, and
  `existingAdminSecret` the admin password. `adminPassword` applies at every start, like
  `COPPERHOUND_ADMIN_PASSWORD` above.
- **Ingress:** set `env.COPPERHOUND_TRUSTED_PROXIES` to the ingress controller's address range. With
  `ingress.tls` the chart sets `COPPERHOUND_PUBLIC_URL` for you; if TLS ends elsewhere, set it under `env`.
- **Built-in HTTPS:** with `env.COPPERHOUND_TLS=self-signed`, also set `probeScheme=HTTPS`.
- **Network:** `networkPolicy.enabled=true` with `networkPolicy.from` limits who can reach the pod.
- There is no PodDisruptionBudget on purpose: only one pod is ever Ready, so one would block node drains.

It runs one pod as uid 10001 with a read-only root filesystem and keeps data on a PersistentVolumeClaim
(kept on uninstall). Size memory for the graph: about 2–3 GB per million objects.

## High availability

Only one instance serves a data directory. It holds a lock on `<data>/server.lock`; a second instance
started on the same directory waits as a **standby**: `/api/v1/health` answers, `/api/v1/ready` and
everything else return 503. When the active instance stops or dies, the standby takes the lock within a few
seconds, loads the data and starts serving. Sessions are saved in the data directory, so people stay signed
in.

- Point the load balancer's health check at `/api/v1/ready`.
- The data directory must be shared storage that supports file locks: NFSv4, SMB, Azure Files, EFS, CephFS.
  NFSv3 without a lock daemon does not work.
- In the Helm chart, `--set ha.enabled=true` runs two replicas on a ReadWriteMany volume, on different nodes
  where possible. An upgrade replaces both pods together, so the service is away for one graph load;
  `helm --wait` does not wait for it (a standby is never Ready).
- A standby holds no graph in memory; taking over costs one graph load.

## Data retention

Under **Admin → Settings → Retention & backup**, set how many days to keep posture history, watch-folder archives,
uploads and the audit log, alert history and SIEM queue (0 keeps forever). A pass runs daily; *Run now* shows what will go first. Removing
uploads rebuilds the graph without them. See [Retention](API.md#retention-admin).

## Update check

Off by default: CopperHound makes no outbound request unless you turn it on under **Admin → Settings → System**.
Then it asks the releases API once a day, and the top bar shows when a newer version is out. Running a fork?
Set the repository (`owner/name`), and for Gitea or Forgejo the API address too (`https://<host>/api/v1`).
Only a fixed User-Agent is sent; set `HTTPS_PROXY` if the server reaches the internet through a proxy. See
[Update check](API.md#update-check).

## HTTPS

CopperHound can terminate TLS itself with rustls, no proxy needed.
`COPPERHOUND_TLS=self-signed` generates a certificate into the data volume
(extra names in `COPPERHOUND_TLS_HOSTNAMES`); alternatively, point
`COPPERHOUND_TLS_CERT` / `COPPERHOUND_TLS_KEY` at PEM files, and renewed files
are picked up within 30 s. With TLS on, responses carry HSTS and generated URLs
(SSO redirect, SAML ACS) use `https`. SAML sign-in requires HTTPS.

**Post-quantum key exchange.** Every TLS connection CopperHound makes or accepts (HTTPS, OIDC,
webhooks and chat, SMTP, LDAPS, SIEM, the agent) prefers the hybrid X25519MLKEM768 key exchange,
so recorded traffic can't be decrypted later with a quantum computer. Peers that don't support it
fall back to P-384, X25519 or P-256 automatically. Certificates are still RSA or ECDSA: that is up to
your CA. If an old TLS-inspecting proxy chokes on the larger handshake, set
`COPPERHOUND_TLS_PQ=off` (server and agent) to go back to classical key exchange only.

## Single sign-on (OpenID Connect)

CopperHound signs users in through any OIDC provider (Entra ID, Okta, Keycloak,
Google, …) using the authorization-code flow with PKCE. Accounts are created on
first sign-in, and their role (`viewer` / `analyst` / `admin`) is taken from IdP
groups or app roles on every sign-in. Configure it under **Admin → Settings → Single sign-on**
(`/api/v1/settings/sso`) or with environment variables. Register this redirect URI
at the IdP:

```
https://<your CopperHound host>/api/v1/auth/oidc/callback
```

Behind a reverse proxy set `COPPERHOUND_PUBLIC_URL=https://copperhound.corp.example`
(or `COPPERHOUND_OIDC_REDIRECT_URL`) so the redirect URI is exact. Also set
`COPPERHOUND_TRUSTED_PROXIES` to the proxy's address or range (e.g. `10.0.0.5,10.1.0.0/16`).
Sign-in lockouts and the audit log go by client address; without it every client looks
like the proxy, and anyone's wrong guesses can lock out an account for all.

**Entra ID** — App registrations → New registration, platform *Web*, redirect URI as
above; Certificates & secrets → new client secret. For roles, either add *App roles*
(e.g. `CopperHound.Admin`, `CopperHound.Analyst`) and assign users/groups under
Enterprise applications, or Token configuration → *Add groups claim* (security
groups; use object IDs). Use the tenant-specific issuer (`common` /
`organizations` are not supported):

```yaml
environment:
  COPPERHOUND_OIDC_ISSUER: https://login.microsoftonline.com/<tenant-id>/v2.0
  COPPERHOUND_OIDC_CLIENT_ID: <application (client) id>
  COPPERHOUND_OIDC_CLIENT_SECRET: <client secret value>
  COPPERHOUND_OIDC_GROUPS_CLAIM: groups,roles
  COPPERHOUND_OIDC_ADMIN_GROUPS: CopperHound.Admin,<admin group object id>
  COPPERHOUND_OIDC_ANALYST_GROUPS: CopperHound.Analyst
  COPPERHOUND_OIDC_DEFAULT_ROLE: viewer      # or deny (default)
  COPPERHOUND_PUBLIC_URL: https://copperhound.corp.example
```

Users in more than ~200 groups get no `groups` claim (overage) — prefer app roles,
or "Groups assigned to the application".

**Keycloak** — Clients → Create client, *OpenID Connect*, client authentication
on, standard flow on, valid redirect URI as above. Add a *Group Membership* mapper
(token claim name `groups`, *Full group path* off, *Add to ID token* on), or map
realm roles with `COPPERHOUND_OIDC_GROUPS_CLAIM=realm_access.roles` after enabling
*Add to ID token* on the `realm roles` mapper:

```yaml
environment:
  COPPERHOUND_OIDC_ISSUER: https://keycloak.corp.example/realms/corp
  COPPERHOUND_OIDC_CLIENT_ID: copperhound
  COPPERHOUND_OIDC_CLIENT_SECRET: <credentials tab>
  COPPERHOUND_OIDC_ADMIN_GROUPS: copperhound-admins
  COPPERHOUND_OIDC_ANALYST_GROUPS: copperhound-analysts
  COPPERHOUND_OIDC_VIEWER_GROUPS: copperhound-viewers
  # COPPERHOUND_OIDC_CA_FILE: /data/corp-ca.pem   # internal CA
```

**Google** (issuer `https://accounts.google.com`) emits no groups claim: restrict
sign-in with `COPPERHOUND_OIDC_ALLOWED_EMAIL_DOMAINS=corp.example` and set
`COPPERHOUND_OIDC_DEFAULT_ROLE=viewer` (or `analyst`). Since roles are re-evaluated
on every sign-in, keep admin work on local accounts in that case.
**Okta**: issuer `https://<org>.okta.com` (or `…/oauth2/default`), add a *groups*
claim to the ID token in the app's sign-on settings.

**Break-glass.** The built-in `admin` keeps password sign-in unless you set both
`allow_password_login: false` and `disable_admin_password_login: true`. The latter
is only accepted, and only enforced, once an SSO account with the admin role has
successfully signed in. If the IdP is down, start with
`COPPERHOUND_SSO_BREAK_GLASS=1`. Every SSO sign-in, failure (with reason) and
configuration change is in the audit log. Details: [docs/API.md](API.md#openid-connect).

## Provisioning (SCIM)

Entra ID and Okta can create, disable and remove single sign-on accounts through SCIM 2.0. Under
**Admin → SSO → SCIM provisioning**, turn it on and make a token. In the identity provider, add a SCIM
app with tenant URL `https://<copperhound>/scim/v2` and that token as the secret. Map `userName` to the
same claim SSO uses for usernames (`username_claim`), or first sign-ins won't match.

Accounts appear before people first sign in, so admins can limit their environments ahead of time.
Disabling someone in the identity provider ends their sessions and API tokens here at the next sync.
Details: [SCIM provisioning](API.md#scim-provisioning).

## Single sign-on (SAML 2.0)

For IdPs without OIDC (AD FS, Shibboleth, PingFederate, …) CopperHound also acts
as a SAML 2.0 service provider (Admin → SSO → SAML 2.0). Paste the IdP's metadata
XML, register the shown SP entity ID and ACS URL (or the SP metadata URL
`/api/v1/auth/saml/metadata`) at the IdP, and map group attribute values to
roles as for OIDC. Sign-in is SP-initiated (HTTP-Redirect request, HTTP-POST
response); unsolicited (IdP-initiated) responses are refused.

Responses are verified in pure Rust (no libxml2 / xmlsec): exclusive C14N,
enveloped RSA-SHA256/384/512 signatures on the response or the assertion with
the metadata's certificates only, `InResponseTo`, destination, issuer,
audience, bearer confirmation and validity window, one-time assertion IDs, no
DTDs, and signature-wrapping defences (a signature only counts for its own
parent element, IDs must be unique, exactly one assertion). SHA-1 and encrypted
assertions are not accepted. The verifier is tested against responses signed
with libxml2's canonicalisation (`crates/server/tests/fixtures/saml/gen.py`),
including tampered, wrapped and wrong-key ones. HTTPS (or `localhost`) is
required because the IdP's POST is cross-site and the sign-in cookie is
`SameSite=None; Secure`.
