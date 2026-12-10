#!/usr/bin/env bash
# Builds the findex-core image from a release build of findex-server plus the Module .wasm files
# built in the findex-module-* repos (copied into $CARGO_TARGET_DIR/wasm32-wasip2/release/).
# Usage: scripts/package-core.sh <image tag>   (needs docker; CARGO_TARGET_DIR as for the build)
# The build context goes under TMPDIR, which must be visible to the Docker host (default: the
# NAS SSD pool, not this container's /tmp).
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?usage: package-core.sh <image tag>}
target=${CARGO_TARGET_DIR:-target}
wasm="$target/wasm32-wasip2/release"
for m in compat_etp compat_mcp; do
    if [[ ! -f "$wasm/$m.wasm" ]]; then
        echo "package-core: missing $wasm/$m.wasm (build findex-module-* and copy it there)" >&2
        exit 1
    fi
done
[[ -x "$target/release/findex-server" ]] || { echo "package-core: no release build in $target" >&2; exit 1; }
ctx=$(mktemp -d "${TMPDIR:-/mnt/tertiary_cache/t3/tmp}/findex-core.XXXXXX")
trap 'rm -rf "$ctx"' EXIT
mkdir "$ctx/modules"
cp "$target/release/findex-server" "$ctx/"
cp "$wasm/compat_etp.wasm" "$wasm/compat_mcp.wasm" "$ctx/modules/"
docker build -f "$PWD/docker/core-prebuilt.Dockerfile" -t "$tag" "$ctx"
