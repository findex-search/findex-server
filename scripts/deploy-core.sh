#!/usr/bin/env bash
# Packages findex-core:latest and recreates the container, only if packaging succeeded.
# Usage: scripts/deploy-core.sh   (CARGO_TARGET_DIR as for the release build; needs rebuild_container)
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/package-core.sh findex-core:latest
rebuild_container findex-core
echo "deployed findex-core"
