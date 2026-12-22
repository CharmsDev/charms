#!/usr/bin/env bash
# Build the seven teeVM guests (eight modules) for wasm32-wasip1 and copy the modules to target/teevm-guests.
# Deployment pins come from the environment (see charms-client's V16DeploymentPins::from_env);
# an unset pin is compiled in as a fail-closed sentinel.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

target_dir="${CARGO_TARGET_DIR:-$root/target/guests}"
out="$root/target/teevm-guests"
# teeVM v0 rejects larger modules.
max_bytes=$((10 * 1024 * 1024))

if command -v rustup >/dev/null 2>&1; then
  rustup target add wasm32-wasip1 >/dev/null
fi

guests=(
  charms-spell-checker:charms-spell-checker
  charms-scrolls-bitcoin-guest:charms-scrolls-bitcoin-guest
  charms-scrolls-litecoin-guest:charms-scrolls-litecoin-guest
  charms-scrolls-dogecoin-guest:charms-scrolls-dogecoin-guest
  charms-cardano-guest:charms-cardano-guest
  charms-cardano-guest:charms-cardano-guest-stub
  charms-eth-verifier-guest:charms-eth-verifier-guest
  charms-metadata-guest:charms-metadata-guest
)

mkdir -p "$out"
for guest in "${guests[@]}"; do
  crate=${guest%%:*}
  bin=${guest#*:}
  cargo build --locked --release --target wasm32-wasip1 \
    --manifest-path "guests/$crate/Cargo.toml" --bin "$bin" --target-dir "$target_dir"
  wasm="$target_dir/wasm32-wasip1/release/$bin.wasm"
  size=$(wc -c <"$wasm")
  if ((size > max_bytes)); then
    echo "$bin.wasm is $size bytes, over the $max_bytes byte teeVM module cap" >&2
    exit 1
  fi
  cp "$wasm" "$out/$bin.wasm"
done

wc -c "$out"/*.wasm
