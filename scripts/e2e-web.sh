#!/usr/bin/env bash
# Web stack check: core + Agent sync + Caddy (findex-web) serving the built UI and proxying the
# API. Exercises what a browser does, with curl: page and security headers, login cookie through
# the proxy, search with the cookie, offline Availability, MCP routing.
# Usage: scripts/e2e-web.sh <sample-dir>   (needs release builds, Modules, web/dist and caddy)
set -euo pipefail
cd "$(dirname "$0")/.."
sample_src=${1:?usage: scripts/e2e-web.sh <sample-dir>}
bin=${CARGO_TARGET_DIR:-target}/release
work=$(mktemp -d)
core=127.0.0.1:18481
web=127.0.0.1:18082

export FINDEX_DATA_DIR=$work/server FINDEX_HTTP_BIND=$core
cp -a "$sample_src" "$work/sample"
mkdir -p "$work/server/modules"
cp "${CARGO_TARGET_DIR:-target}/wasm32-wasip2/release/compat_mcp.wasm" "$work/server/modules/"
"$bin/findex-server" module enable compat-mcp >/dev/null
"$bin/findex-server" 2>"$work/server.log" &
server=$!
FINDEX_CORE=$core FINDEX_WEB_ADDRESS="http://$web" FINDEX_WEB_ROOT="$PWD/web/dist" \
    caddy run --config web/Caddyfile --adapter caddyfile >"$work/caddy.log" 2>&1 &
caddy=$!
trap 'kill $server $caddy 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 1 50); do
    curl -sf "http://$core/healthz" >/dev/null && curl -sf "http://$web/" >/dev/null && break
    sleep 0.2
done

fail() { echo "FAIL: $*"; exit 1; }

printf 'web-password-0123\n' | "$bin/findex-server" add-user alex >/dev/null 2>&1
code=$("$bin/findex-server" enroll alex laptop "ws://$web/api/v1/sync" 2>/dev/null)
"$bin/findex-agent" enroll "$work/agent" "$code" >/dev/null 2>&1 || fail "enroll through the web proxy"
"$bin/findex-agent" sync "$work/agent" "$work/sample" --active >/dev/null 2>&1 || fail "sync through the web proxy"

page=$(curl -s -D "$work/h" "http://$web/")
[[ $page == *"<title>findex</title>"* ]] || fail "index.html not served"
grep -qi "content-security-policy: default-src 'self'" "$work/h" || fail "CSP header missing"
grep -qi "x-content-type-options: nosniff" "$work/h" || fail "nosniff missing"
curl -sf "http://$web/app.js" >/dev/null || fail "app.js not served"

status=$(curl -s -o /dev/null -w '%{http_code}' "http://$web/api/v1/search?q=x")
[[ $status == 401 ]] || fail "search without login returned $status"
bad=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    -d '{"user":"alex","password":"nope"}' "http://$web/api/v1/login")
[[ $bad == 401 ]] || fail "wrong password returned $bad"
curl -s -c "$work/jar" -o /dev/null -X POST -H 'Content-Type: application/json' \
    -d '{"user":"alex","password":"web-password-0123"}' "http://$web/api/v1/login"
grep -q '__Host-findex' "$work/jar" || fail "no session cookie through the proxy"

result=$(curl -s -b "$work/jar" "http://$web/api/v1/search?q=README&sort=size&desc=1&count=5")
[[ $result == *'"total":'* && $result == *README* ]] || fail "search through the proxy: $result"
[[ $result == *'"availability":"offline"'* ]] || fail "Agent is disconnected, results must be offline: $result"

mcp=$(curl -s -o /dev/null -w '%{http_code}' "http://$web/mcp")
[[ $mcp == 405 ]] || fail "GET /mcp through the proxy returned $mcp"

if grep -qE 'ERROR' "$work/server.log"; then grep -E 'ERROR' "$work/server.log"; fail "server errors"; fi
echo "web e2e passed (page + headers, login cookie, search via proxy, offline Availability, MCP route)"
