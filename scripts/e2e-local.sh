#!/usr/bin/env bash
# Local end-to-end check: server + agent + search on a copy of <sample-dir>, with the compat-mcp
# and compat-etp Modules installed the way an owner does it (file in modules/, then enable).
# Usage: scripts/e2e-local.sh <sample-dir>
#   (needs release builds of findex-server, findex-agent and findex, and scripts/build-modules.sh)
set -euo pipefail
cd "$(dirname "$0")/.."
sample_src=${1:?usage: scripts/e2e-local.sh <sample-dir>}
bin=${CARGO_TARGET_DIR:-target}/release
work=$(mktemp -d)
port=18480

etp=12121
wasm=${CARGO_TARGET_DIR:-target}/wasm32-wasip2/release

export FINDEX_DATA_DIR=$work/server FINDEX_HTTP_BIND=127.0.0.1:$port
cp -a "$sample_src" "$work/sample"
mkdir -p "$work/server/modules"
cp "$wasm/compat_mcp.wasm" "$wasm/compat_etp.wasm" "$work/server/modules/"
listed=$("$bin/findex-server" module list)
[[ $listed == *$'compat-mcp\t'*$'\tdisabled'* ]] || { echo "FAIL: a dropped-in Module must start disabled: $listed"; exit 1; }
"$bin/findex-server" module enable compat-mcp >/dev/null
"$bin/findex-server" module enable compat-etp >/dev/null
"$bin/findex-server" module set compat-etp etp.bind "127.0.0.1:$etp" >/dev/null
if "$bin/findex-server" module set compat-etp path_style bogus 2>/dev/null; then
    echo "FAIL: an invalid Setting was accepted"; exit 1
fi
"$bin/findex-server" 2>"$work/server.log" &
server=$!
trap 'kill $server 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && break; sleep 0.1; done

total() {
    curl -s -H "Authorization: Bearer $token" "http://127.0.0.1:$port/api/v1/search?q=$1&count=1" |
        grep -o '"total":[0-9]*' | cut -d: -f2
}

printf 'e2e-password-0123\n' | "$bin/findex-server" add-user e2e >/dev/null 2>&1
token=$("$bin/findex-server" add-token e2e e2e-cli 2>/dev/null)
unauth=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/api/v1/search?q=x")
if [[ $unauth != 401 ]]; then echo "FAIL: search without credentials returned $unauth"; exit 1; fi
code=$("$bin/findex-server" enroll e2e e2e-device "ws://127.0.0.1:$port/api/v1/sync" 2>/dev/null)
"$bin/findex-agent" enroll "$work/agent" "$code" >/dev/null 2>&1
if "$bin/findex-agent" enroll "$work/agent2" "$code" >/dev/null 2>&1; then
    echo "FAIL: a used enrollment code was accepted again"; exit 1
fi
"$bin/findex-agent" sync "$work/agent" "$work/sample" 2>/dev/null

victim=$(find "$work/sample" -maxdepth 1 -type f ! -name 'README*' | sort | head -n 1)
name=$(basename "$victim")
before=$(total "$name")
rm "$victim"
"$bin/findex-agent" sync "$work/agent" "$work/sample" --active 2>/dev/null
after=$(total "$name")

mcp=$(curl -s -X POST "http://127.0.0.1:$port/mcp" -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H 'Mcp-Name: search_files' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_files","arguments":{"query":"README"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"e2e","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}')
if [[ $mcp != *'"isError":false'* || $mcp != *README* ]]; then echo "FAIL: MCP search: $mcp"; exit 1; fi

# ETP (Everything app protocol) through the compat-etp Module: findex User + API Token.
etp_query() {
    exec 3<>"/dev/tcp/127.0.0.1/$etp"
    printf 'USER e2e\r\nPASS %s\r\nEVERYTHING SEARCH README\r\nEVERYTHING COUNT 10\r\nEVERYTHING QUERY\r\nQUIT\r\n' "$1" >&3
    timeout 10 cat <&3
    exec 3<&-
}
etp_ok=$(etp_query "$token")
if [[ $etp_ok != *"230 Logged on."* || $etp_ok != *" FILE README"* ]]; then echo "FAIL: ETP query: $etp_ok"; exit 1; fi
# The account password is refused: ETP is plaintext, so only API Tokens are accepted.
for secret in wrong e2e-password-0123; do
    etp_bad=$(etp_query "$secret")
    if [[ $etp_bad != *"530 Login or password incorrect!"* || $etp_bad == *README* ]]; then
        echo "FAIL: ETP accepted '$secret': $etp_bad"; exit 1
    fi
done

# CLI: login (into a throwaway config folder), search, Tool Aliases.
export XDG_CONFIG_HOME=$work/config
"$bin/findex" login "http://127.0.0.1:$port" "$token" >/dev/null
cli=$("$bin/findex" search -n 3 README | head -n 1)
if [[ $cli != */README* ]]; then echo "FAIL: findex search: $cli"; exit 1; fi
"$bin/findex" aliases install "$work/aliases" >/dev/null
located=$("$work/aliases/locate" -c README)
es_first=$("$work/aliases/es" -n 1 README)
if [[ ! $located =~ ^[1-9][0-9]*$ || $es_first != */README* ]]; then
    echo "FAIL: Tool Aliases: locate -c -> '$located', es -> '$es_first'"; exit 1
fi
if "$work/aliases/locate" -r 'a.*b' >/dev/null 2>&1; then echo "FAIL: locate -r should be refused"; exit 1; fi

echo "'$name' matches: $before -> $after; MCP and ETP Modules ok; CLI ok (locate -c README = $located)"
if (( after != before - 1 )); then echo "FAIL: deleted file still found"; exit 1; fi
# The refused re-enrollment is expected to log one warning; nothing else may.
if (( $(grep -cE 'WARN|ERROR' "$work/server.log") > 1 )); then
    echo "FAIL: unexpected server warnings:"; grep -E 'WARN|ERROR' "$work/server.log"; exit 1
fi
echo "e2e passed"
