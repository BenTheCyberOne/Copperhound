# Requirements

What you need to run CopperHound, and what each way of collecting data needs.
Short version: one small server, a browser, and read access to your directory.

## The server

Run it either way:

- **Docker** (easiest): any 64-bit Linux, Windows or macOS host with Docker and
  Compose v2. Images are published for `amd64` and `arm64`.
- **Single binary**: Linux `x86_64` / `arm64` with glibc 2.38 or newer (Ubuntu
  24.04, Debian 13, RHEL 10, Fedora 39 and later), or Windows 10 / Server 2016
  and later (`x64`). Older distros (Debian 12, RHEL 9) and anything else: use
  Docker.

Everything stays on that machine: no database to install, no cloud service, no
telemetry. The server only reaches out for features you switch on (below).

### How big a machine

The server holds the graph in memory-mapped files, so it's small. Rebuilding
the graph (ingest) is the peak, and it runs inside the server, so size for it.

| Your environment | Collector output | RAM | Disk |
|---|---|---|---|
| Up to ~100k users and computers | ~100 MB | 2 GB | 1 GB |
| ~1M users and computers | ~1 GB | 4 GB | 5 GB |
| ~5M+ users and computers | ~5 GB | 16 GB | 20 GB |

Any modern 64-bit CPU works; more cores make ingest faster (it uses all of
them). Disk covers the uploaded files, the graph (about 40% of the input), a
second copy while a rebuild runs, and posture history.

<details>
<summary>Where these numbers come from</summary>

Measured on synthetic SharpHound data (`copperhound synth`), release build:

| Users / computers / groups | Objects | Input | Graph | Ingest peak | Server after analysis | PDF report peak |
|---|---|---|---|---|---|---|
| 100k / 20k / 5k | 135k | 104 MB | 44 MB | 231 MB | 94 MB | — |
| 1M / 200k / 50k | 1.35M | 1.0 GB | 439 MB | 1.7 GB | 715 MB | 738 MB |
| 5M / 1M / 250k | 6.75M | 5.3 GB | 2.2 GB | 8.1 GB | 2.3 GB | 2.7 GB |

Real data with more ACLs or properties uses a bit more, hence the headroom in
the table above. See also [Performance](PERFORMANCE.md).
</details>

### Network

- **In:** one port for the web UI and API: `8090` with the compose file,
  `8080` for the binary. HTTPS is built in ([Deployment](DEPLOYMENT.md#https)).
- **Out:** nothing by default. Only what you configure: your SSO provider,
  Slack / Teams / webhooks, SMTP, a SIEM, ticketing, and the collectors below.

## Browser

Any current Chrome, Edge, Firefox or Safari. The graph view needs WebGL, which
all of them have unless it is turned off by policy.

## Collecting data

Pick whichever fits; you can mix them.

| Source | What it needs |
|---|---|
| **SharpHound / AzureHound / bloodhound-python** output | Nothing extra: upload the files. |
| **Built-in LDAP collector** | Network access from the server to a domain controller on 636 (LDAPS) or 389 with StartTLS, and a normal domain account. Any authenticated user can read what it collects, ACLs included; no admin rights. |
| **LDIF or AD Explorer dump** | The same read access, wherever you run `ldapsearch` or AD Explorer. See [Data sources](DATA.md#raw-ldap-dumps-ldif-ad-explorer). |
| **CopperHound agent** (sessions and local groups) | A Windows machine to run it on, a domain account that is **local admin on the computers it polls**, TCP 445 to those computers, and HTTPS to the server. Reading CA key storage also needs the Remote Registry service on CA hosts. |
| **Entra collector** (Conditional Access, consent grants) | An app registration with `Policy.Read.All` and `Directory.Read.All` application permissions (admin consented) and a client secret; HTTPS to `login.microsoftonline.com` and `graph.microsoft.com`. |
| **Logon sessions** from event 4624 | Rights to read the Security log on the machines you export from (`scripts/Export-CopperHoundLogons.ps1`). |

The agent and the logon export only matter if you want sessions and local
admin rights; LDAP data alone gives you ACL, group, delegation, trust and ADCS
attack paths.

## Building from source

- Rust 1.89 or newer
- Node.js 24 or later (for the web UI)
- A C compiler for the TLS library: Visual Studio Build Tools on Windows
  (already needed for Rust), `gcc` or `clang` on Linux. No CMake or NASM
  needed.

Then `cd web && npm ci && npm run build` and `cargo build --release`, in that order: the build
compiles the web UI into the binary.
