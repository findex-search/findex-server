#!/usr/bin/env bash
# The gate before every commit: test Modules (the Module host tests load them), format, clippy
# with warnings as errors, tests. Run inside the buildbox (`bb scripts/gate.sh`).
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-modules.sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
