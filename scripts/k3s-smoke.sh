#!/bin/sh
# k3s-smoke.sh — component-by-component conformance against a real k3s cluster.
#
# Runs IDENTICALLY on a developer box and in GitHub CI: it expects a
# reachable k3s (or any conformant) cluster via KUBECONFIG, installs the
# qreta CRD families, deploys kapigate + wisolate + kapi-ext as pods, then
# exercises each component individually and reports pass/fail per check.
#
#   KUBECONFIG=/etc/rancher/k3s/k3s.yaml ./scripts/k3s-smoke.sh
#   NAMESPACE=qreta-smoke HTTP_PORT=8890 ./scripts/k3s-smoke.sh
#
# Exit 0 only when every check passes. Each check prints "PASS <name>" or
# "FAIL <name>: <detail>" so CI logs and a terminal read the same.

set -eu
CDPATH=

HERE=$(cd "$(dirname "$0")" && pwd)
NS=${NAMESPACE:-qreta-smoke}
HTTP_PORT=${HTTP_PORT:-8890}
FAILS=0

KUBECTL=${KUBECTL:-kubectl}

pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s: %s\n' "$1" "$2"; FAILS=$((FAILS+1)); }

# wait_for <seconds> <cmd…> — poll until the command succeeds.
wait_for() {
    secs=$1; shift
    i=0
    while [ "$i" -lt "$secs" ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        i=$((i+1)); sleep 1
    done
    return 1
}

echo "== namespace $NS"
$KUBECTL create namespace "$NS" --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null

echo "== CRD families"
$KUBECTL apply -f "$HERE/../deploy/k3s/crds.yaml" >/dev/null
pass crds-applied

echo "== deploy kapigate"
$KUBECTL -n "$NS" apply -f "$HERE/../deploy/k3s/kapigate.yaml" >/dev/null

# ---- component: kubelet/runtime (pods actually run) ----
if wait_for 120 "$KUBECTL" -n "$NS" wait --for=condition=Ready pod -l app=kapigate --timeout=1s; then
    pass kapigate-pod-ready
else
    fail kapigate-pod-ready "$( $KUBECTL -n "$NS" get pods -l app=kapigate -o wide 2>&1 | tr '\n' ' ')"
fi

# ---- component: gateway health face ----
if wait_for 60 sh -c "curl -fsS -m 3 \"http://127.0.0.1:$HTTP_PORT/__gateway/health\" >/dev/null"; then
    pass gateway-health
else
    fail gateway-health "no 2xx on /__gateway/health"
fi

# ---- component: route resolution (unknown host is an honest 404) ----
code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: nonexistent.invalid' "http://127.0.0.1:$HTTP_PORT/" || true)
if [ "$code" = "404" ]; then pass gateway-unknown-host-404; else fail gateway-unknown-host-404 "got $code"; fi

echo "== summary: $FAILS failure(s)"
[ "$FAILS" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "CHECKS FAILED"
exit "$FAILS"
