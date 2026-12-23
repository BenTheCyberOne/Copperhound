#!/usr/bin/env bash
# Is this tag fit to release, and which image tags does it get?
#
#   scripts/release-check.sh v1.2.3
#
# The version must be the one in Cargo.toml, web/package.json and the Helm
# chart. A pre-release tag (v1.2.3-rc.1) may be made while they say 1.2.3.
# Prints lines for $GITHUB_OUTPUT: `tags=` holds the image tags. `latest` and
# `1.2` only move to the highest stable version among the repository's tags.
set -euo pipefail

tag=${1:?usage: scripts/release-check.sh TAG}
cd "$(dirname "$0")/.."

if ! [[ $tag =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "'$tag' is not a version tag like v1.2.3 or v1.2.3-rc.1" >&2
  exit 1
fi
version=${tag#v}
minor=${BASH_REMATCH[1]}.${BASH_REMATCH[2]}
base=$minor.${BASH_REMATCH[3]}
pre=${BASH_REMATCH[4]}

bad=0
check() { # file, version in it
  if [ "$2" != "$version" ] && { [ -z "$pre" ] || [ "$2" != "$base" ]; }; then
    echo "$1 says '$2', the tag says '$version'" >&2
    bad=1
  fi
}
first() { sed -n "$1" "$2" | head -n 1; }
chart=deploy/helm/copperhound/Chart.yaml
check Cargo.toml "$(first 's/^version = "\(.*\)".*/\1/p' Cargo.toml)"
check web/package.json "$(first 's/^  "version": "\(.*\)".*/\1/p' web/package.json)"
check "$chart (version)" "$(first 's/^version: *"\{0,1\}\([^" ]*\).*/\1/p' "$chart")"
check "$chart (appVersion)" "$(first 's/^appVersion: *"\{0,1\}\([^" ]*\).*/\1/p' "$chart")"
[ "$bad" = 0 ] || exit 1

tags=$version
if [ -z "$pre" ]; then
  stable=$({ git tag -l 'v*'; echo "$tag"; } | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -Vu)
  if [ "$(grep "^v${minor//./\\.}\\." <<< "$stable" | tail -n 1)" = "$tag" ]; then tags="$tags $minor"; fi
  if [ "$(tail -n 1 <<< "$stable")" = "$tag" ]; then tags="$tags latest"; fi
fi
echo "version=$version"
echo "tags=$tags"
