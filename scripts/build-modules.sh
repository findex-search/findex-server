#!/usr/bin/env bash
# Builds every Module in modules/ as a WebAssembly component (wasm32-wasip2, release).
# Output: $CARGO_TARGET_DIR/wasm32-wasip2/release/<crate>.wasm (target/ when unset).
# Usage: scripts/build-modules.sh
set -euo pipefail
cd "$(dirname "$0")/.."
packages=()
for manifest in modules/*/Cargo.toml; do
    name=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$manifest" | head -n 1)
    packages+=(-p "$name")
done
cargo build --release --locked --target wasm32-wasip2 "${packages[@]}"
