#!/usr/bin/env bash
# Does a built CopperHound start and serve its API and web UI?
#
#   scripts/smoke.sh ./copperhound [PORT]     start this binary and check it
#   scripts/smoke.sh http://127.0.0.1:8080    check a running server
set -euo pipefail

target=${1:?usage: scripts/smoke.sh BINARY [PORT] | URL}
tmp=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() {
  echo "smoke test failed: $*" >&2
  if [ -f "$tmp/log" ]; then cat "$tmp/log" >&2; fi
  exit 1
}

case $target in
  http://* | https://*) url=$target ;;
  *)
    url=http://127.0.0.1:${2:-18080}
    bin=$(cd "$(dirname "$target")" && pwd)/$(basename "$target")
    mkdir "$tmp/run"
    # An empty working directory: a web/dist there would hide a missing built-in UI.
    (cd "$tmp/run" && exec env -u COPPERHOUND_WEB_DIR "$bin" serve --listen "${url#http://}" --data-dir data) > "$tmp/log" 2>&1 &
    pid=$!
    ;;
esac

ok=
for _ in $(seq 60); do
  if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then fail "the server exited"; fi
  if curl -fsS -m 5 -o "$tmp/health" "$url/api/v1/health" 2>/dev/null; then ok=1; break; fi
  sleep 1
done
[ -n "$ok" ] || fail "$url/api/v1/health does not answer 200"

type=$(curl -sS -m 30 -o "$tmp/index" -w '%{http_code} %{content_type}' "$url/") || fail "$url/ does not answer"
case $type in "200 text/html"*) ;; *) fail "$url/ answers '$type', not the web UI" ;; esac
grep -q 'id="root"' "$tmp/index" || fail "$url/ is not the web UI"
echo "ok: $(cat "$tmp/health")"
