#!/bin/sh
# Smoke test against a running stack (docker compose up). Exits non-zero on the first failure.
#   scripts/smoke.sh [base_url]
set -eu
BASE="${1:-http://127.0.0.1:8070}"
EMAIL="${E2E_OPERATOR_EMAIL:-operator@localhost}"
PASSWORD="${E2E_OPERATOR_PASSWORD:-operator-local-only}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
expect() { # expect <name> <want> <got>
    if [ "$2" != "$3" ]; then echo "FAIL $1: want $2 got $3" >&2; exit 1; fi
    echo "ok   $1"
}

for i in $(seq 1 60); do
    [ "$(code "$BASE/readyz" || true)" = "200" ] && break
    sleep 2
done
expect "readyz" 200 "$(code "$BASE/readyz")"
expect "healthz" 200 "$(code "$BASE/healthz")"
expect "console" 200 "$(code "$BASE/")"
expect "openapi docs (local mode)" 200 "$(code "$BASE/docs")"
expect "unauthenticated API is rejected" 401 "$(code "$BASE/platform/v1/tenants")"
expect "wrong password is rejected" 401 "$(code -X POST "$BASE/platform/v1/session" \
    -H 'content-type: application/json' -d "{\"email\":\"$EMAIL\",\"password\":\"definitely-wrong\"}")"
expect "login" 200 "$(code -c "$JAR" -X POST "$BASE/platform/v1/session" \
    -H 'content-type: application/json' -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}")"
expect "authenticated tenants list" 200 "$(code -b "$JAR" "$BASE/platform/v1/tenants")"
headers="$(curl -sS -D - -o /dev/null "$BASE/")"
for h in x-content-type-options x-frame-options content-security-policy referrer-policy; do
    echo "$headers" | grep -qi "^$h:" || { echo "FAIL missing header $h" >&2; exit 1; }
done
echo "ok   security headers"
echo "smoke passed"
