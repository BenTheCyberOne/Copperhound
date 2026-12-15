# Upgrading

Everything CopperHound keeps lives in its data directory (`./data`, or the
`copperhound-data` volume with Docker): accounts, settings, uploads, graphs and
history. An upgrade swaps the program and leaves that directory alone.

## Before you start

Stop the server and copy the data directory. That copy is your way back.

An **Admin → Settings → Retention & backup** download works too, with *Include
uploaded collector files* ticked.
It leaves out the graphs, which get rebuilt from the uploads after a restore.

## Upgrade

- **Docker Compose** (builds from source): `git pull`, then
  `docker compose up -d --build`.
- **Released image**: change the tag (`ghcr.io/benthecyberone/copperhound:<version>`)
  and recreate the container.
- **Helm**: `helm upgrade copperhound deploy/helm/copperhound --set image.tag=<version>`.
- **Binary**: replace `copperhound` (and `copperhound-agent` on your
  collection hosts) and start it again.

On start, the new version opens the existing graph and data as they are.
Nothing is converted, so there's no migration step and nothing to wait for.

## After upgrading

Check the release's *Upgrading* notes in the [changelog](../CHANGELOG.md). When
a release reads new data out of your collections, it asks for one rebuild:
**Data → Rebuild graph**. That re-ingests the uploads already on the server.

A rebuild adds a posture snapshot. Findings that the new version can now see
show up as *new* in the posture diff and in change alerts, so expect a
one-off bump in the alert after an upgrade.

If retention has already deleted some uploads, the rebuild only covers the
uploads that are left. Re-upload older collections first if you need them.

## Rolling back

Stop the new version, put back the copy you took, and start the old one.

Older versions can usually also open a data directory the newer one has used.
0.5.0 opens one written by 1.0, rebuilt graph included. Settings the old
version doesn't know about are ignored, though. For example, 0.5 treats a
schedule set to PDF or the executive summary as a CSV report. The copy is the
safe route.

## Graph format

Graphs on disk carry a format number in `meta.json`. A version reads every
format in its range and writes the newest.

| Format | Written by | Read by |
|---|---|---|
| 3 | 0.1.0 and later | 0.1.0 and later |
| 2 | pre-release builds | 0.1.0 and later (search columns build in the background after opening) |

A graph in a format the server can't read is skipped with a warning in the
log; **Rebuild graph** writes a fresh one.

## Version notes

### 0.5 → 1.0

- One rebuild picks up CA key data, template key sizes and Kerberos encryption
  types, which feed post-quantum readiness and four new findings, and places
  computers and admins in Tier 1 / Tier 2 for the three tiering findings.
  It also applies the 1.0 Tier Zero rules in full: until then, unmarking a
  group can leave its members Tier Zero. The Data page says so while a graph
  from 0.5 is loaded.
- TLS now prefers a post-quantum key exchange and falls back on its own.
  Existing certificates, SSO, notifications and schedules keep working as
  they are. If a TLS-inspecting proxy breaks connections, set
  `COPPERHOUND_TLS_PQ=off`.
- Rebuilds now keep the last 3 graphs, so you can query and compare earlier
  snapshots. Each takes as much disk as the current graph. Check free space on
  the data volume, or lower **Admin → Settings → Retention & backup → Past graphs
  kept** (0 keeps none).
