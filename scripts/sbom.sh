#!/usr/bin/env bash
# CycloneDX SBOMs for the Rust binaries and the web UI.
#
#   scripts/sbom.sh OUT_DIR [VERSION]
#
# Needs cargo-cyclonedx (`cargo install --locked cargo-cyclonedx`) and the web
# UI's dependencies installed (`cd web && npm ci`). Writes
#   OUT_DIR/copperhound-VERSION-server.cdx.json   (copperhound CLI and server)
#   OUT_DIR/copperhound-VERSION-agent.cdx.json    (copperhound-agent, Windows)
#   OUT_DIR/copperhound-VERSION-web.cdx.json      (web UI, production deps)
set -euo pipefail

out=${1:?usage: scripts/sbom.sh OUT_DIR [VERSION]}
root=$(cd "$(dirname "$0")/.." && pwd)
version=${2:-v$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)}
mkdir -p "$out"
out=$(cd "$out" && pwd)

cd "$root"
# One SBOM per shipped binary, with only the dependencies compiled into it.
# The agent is built for Windows, so resolve its Windows-only crates too.
sbom() { # crate, binary, name, target
  # cargo-cyclonedx writes one file per workspace binary next to its manifest.
  cargo cyclonedx --format json --spec-version 1.5 --describe binaries \
    --target "$4" --manifest-path "crates/$1/Cargo.toml" >/dev/null
  mv "crates/$1/$2_bin.cdx.json" "$out/copperhound-$version-$3.cdx.json"
  rm -f crates/*/*.cdx.json
}
sbom cli copperhound server x86_64-unknown-linux-gnu
sbom agent copperhound-agent agent x86_64-pc-windows-msvc

(cd web && npx --yes @cyclonedx/cyclonedx-npm@7.0.0 --omit dev --output-format JSON --spec-version 1.5 \
  --output-file "$out/copperhound-$version-web.cdx.json" >/dev/null)

ls -1 "$out"/*.cdx.json
