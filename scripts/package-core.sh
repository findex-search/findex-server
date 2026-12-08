#!/usr/bin/env bash
# Builds the findex-core image from a release build of findex-server plus the Module .wasm files
# built in the findex-module-* repos (copied into $CARGO_TARGET_DIR/wasm32-wasip2/release/).
# Usage: scripts/package-core.sh <image tag>   (needs docker; CARGO_TARGET_DIR as for the build)
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?usage: package-core.sh <image tag>}
target=${CARGO_TARGET_DIR:-target}
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir "$ctx/modules"
cp "$target/release/findex-server" "$ctx/"
cp "$target/wasm32-wasip2/release/compat_etp.wasm" "$target/wasm32-wasip2/release/compat_mcp.wasm" "$ctx/modules/"
docker build -f "$PWD/docker/core-prebuilt.Dockerfile" -t "$tag" "$ctx"
