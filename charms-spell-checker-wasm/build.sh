#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${CARGO_TARGET_DIR:-}" && "${CARGO_TARGET_DIR}" != /* ]]; then
  CARGO_TARGET_DIR="${PWD}/${CARGO_TARGET_DIR}"
  export CARGO_TARGET_DIR
fi

dir="$(cd "$(dirname "$0")" && pwd)"
cd "$dir"

TOOLCHAIN="${WASM_GUEST_TOOLCHAIN:-nightly-2026-12-01}"
MAX_BYTES="${WASM_GUEST_MAX_BYTES:-2000000}"

for cmd in rustup clang wasm-opt; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required tool: ${cmd}" >&2
    exit 1
  fi
done

install_hint="rustup toolchain install ${TOOLCHAIN} --profile minimal --component rust-src --target wasm32-wasip1"
if ! rustup run "$TOOLCHAIN" rustc --version >/dev/null 2>&1; then
  echo "missing Rust toolchain '${TOOLCHAIN}'; install with:" >&2
  echo "  ${install_hint}" >&2
  exit 1
fi
if ! rustup component list --toolchain "$TOOLCHAIN" --installed | grep -qx 'rust-src'; then
  echo "missing 'rust-src' component on '${TOOLCHAIN}'; install with:" >&2
  echo "  ${install_hint}" >&2
  exit 1
fi
if ! rustup target list --toolchain "$TOOLCHAIN" --installed | grep -qx 'wasm32-wasip1'; then
  echo "missing 'wasm32-wasip1' target on '${TOOLCHAIN}'; install with:" >&2
  echo "  ${install_hint}" >&2
  exit 1
fi

target_dir="${CARGO_TARGET_DIR:-${dir}/target}"
raw_wasm="${target_dir}/wasm32-wasip1/release/charms-spell-checker-wasm.wasm"
opt_wasm="${target_dir}/wasm32-wasip1/release/charms-spell-checker-wasm.opt.wasm"
tmp_wasm="${opt_wasm}.tmp.$$"
trap 'rm -f "$tmp_wasm"' EXIT

# secp256k1-sys compiles C sources for wasm32-wasip1 using its bundled wasm-sysroot,
# which requires -ffreestanding so clang does not include host libc headers.
CC_wasm32_wasip1="${CC_wasm32_wasip1:-clang}" \
CFLAGS_wasm32_wasip1="-ffreestanding -Oz" \
RUSTFLAGS="-Z unstable-options -C panic=immediate-abort -Z location-detail=none -C link-arg=-O2 -C link-arg=--compress-relocations" \
  cargo "+${TOOLCHAIN}" build \
    --release \
    --locked \
    --target wasm32-wasip1 \
    -Z build-std=std,panic_abort \
    -Z build-std-features=optimize_for_size

wasm-opt \
  -Oz \
  --converge \
  --enable-bulk-memory \
  --enable-sign-ext \
  --enable-nontrapping-float-to-int \
  --enable-mutable-globals \
  --strip-debug \
  --strip-producers \
  --strip-dwarf \
  "$raw_wasm" \
  -o "$tmp_wasm"

mv "$tmp_wasm" "$opt_wasm"

raw_bytes="$(wc -c < "$raw_wasm" | tr -d '[:space:]')"
opt_bytes="$(wc -c < "$opt_wasm" | tr -d '[:space:]')"

printf 'raw wasm: %s bytes (%s)\n' "$raw_bytes" "$raw_wasm"
printf 'opt wasm: %s bytes (%s)\n' "$opt_bytes" "$opt_wasm"

if (( opt_bytes >= MAX_BYTES )); then
  printf 'error: optimized wasm (%s bytes) is not smaller than %s bytes\n' "$opt_bytes" "$MAX_BYTES" >&2
  exit 1
fi
