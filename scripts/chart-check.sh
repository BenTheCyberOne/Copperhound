#!/usr/bin/env bash
# Lint the Helm chart and render it with the options people combine.
# Needs Docker, or HELM="helm" to use an installed Helm.
set -euo pipefail

chart=$(cd "$(dirname "$0")/../deploy/helm/copperhound" && pwd)
helm() {
  if [ -n "${HELM:-}" ]; then "$HELM" "$@" "$chart"; return; fi
  # alpine/helm:3.16.3
  docker run --rm -v "$chart:/chart:ro" \
    alpine/helm@sha256:ed9dfc49d43d034df3f9880eb777caf0183e5156508672478b80412c63f3db4f "$@" /chart
}
has() { # text, times expected in $out
  local n
  n=$(grep -cF -- "$1" <<< "$out" || true)
  [ "$n" = "$2" ] || { echo "'$1' is there $n times, expected $2" >&2; exit 1; }
}

helm lint --strict
helm lint --strict --set ha.enabled=true --set ingress.enabled=true --set adminPassword=x

out=$(helm template ch)
has 'kind: Deployment' 1
has 'kind: Ingress' 0
has 'kind: NetworkPolicy' 0
has 'type: Recreate' 1
has 'automountServiceAccountToken: false' 1

out=$(helm template ch --set ha.enabled=true --set adminPassword=x --set networkPolicy.enabled=true)
has 'replicas: 2' 1
has 'maxUnavailable: 2' 1
has 'ReadWriteMany' 1
has 'kind: Secret' 1
has 'kind: NetworkPolicy' 1

out=$(helm template ch --set ingress.enabled=true --set 'ingress.tls[0].secretName=tls' --set ingress.host=ch.example.com \
  --set-string 'ingress.annotations.nginx\.ingress\.kubernetes\.io/proxy-read-timeout=900' \
  --set image.digest=sha256:0 --set probeScheme=HTTPS \
  --set 'extraEnv[0].name=A' --set 'extraEnv[0].value=b' --set 'envFrom[0].secretRef.name=env')
has 'nginx.ingress.kubernetes.io/proxy-read-timeout: "900"' 1
has 'proxy-read-timeout' 1
has 'value: "https://ch.example.com"' 1
has '@sha256:0"' 1
has 'scheme: HTTPS' 3
has 'name: env' 1

# Values saved by an older chart (helm upgrade --reuse-values) lack the newer keys.
out=$(helm template ch --set networkPolicy=null --set extraEnv=null --set envFrom=null --set probeScheme=null)
has 'scheme: HTTP }' 3
echo "chart ok"
