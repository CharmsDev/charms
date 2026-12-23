set positional-arguments

# `cargo nextest run` when `cargo-nextest` is on PATH, otherwise `cargo test`.
# Override with `just test-runner='cargo test' <recipe>` or `CARGO_TEST_RUNNER`.
test-runner := `if [ -n "${CARGO_TEST_RUNNER:-}" ]; then printf '%s' "$CARGO_TEST_RUNNER"; elif command -v cargo-nextest >/dev/null 2>&1; then printf '%s' 'cargo nextest run'; else printf '%s' 'cargo test'; fi`

[private]
default:
    @{{just_executable()}} --list

[private]
_rust *args:
    #!/bin/sh
    set -eu
    set -f
    runner='{{test-runner}}'
    set -- $runner "$@"
    exec "$@"

# `cargo test` already ran doctests. nextest does not.
[private]
_doctests:
    #!/bin/sh
    set -eu
    if [ '{{test-runner}}' = 'cargo test' ]; then
        exit 0
    fi
    exec cargo test --locked --workspace --doc

# Workspace, charms-client, and doctests.
[group: 'test']
test: \
    (_rust "--locked" "--workspace") \
    (_rust "--locked" "-p" "charms-client") \
    _doctests

# Every CI test suite.
[group: 'test']
test-all: test test-component test-guests test-scrolls test-ethereum test-cardano

# Build the wasm32-wasip3 CLI, then run the ignored show_spell_absent tests.
[group: 'test']
test-component: build-component (_rust "--locked" "--test" "show_spell_absent" "--" "--ignored")

# Eight guest workspaces.
[group: 'test']
test-guests: \
    (_rust "--locked" "--manifest-path" "guests/charms-spell-checker/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-scrolls-guest-common/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-scrolls-bitcoin-guest/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-scrolls-litecoin-guest/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-scrolls-dogecoin-guest/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-cardano-guest/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-eth-verifier-guest/Cargo.toml") \
    (_rust "--locked" "--manifest-path" "guests/charms-metadata-guest/Cargo.toml")

# charms_metadata, charms_blobs, scrolls_ethereum, and the finality crates.
[group: 'test']
test-scrolls: (
    _rust
    "--locked"
    "--manifest-path"
    "scrolls/Cargo.toml"
    "-p"
    "charms_metadata"
    "-p"
    "charms_blobs"
    "-p"
    "scrolls_ethereum"
    "-p"
    "finality_pow"
    "-p"
    "finality_falcon"
    "-p"
    "finality_bitcoin"
    "-p"
    "finality_litecoin"
    "-p"
    "finality_dogecoin"
    "-p"
    "finality_cardano"
)

# Golden spell vectors and Foundry tests.
[group: 'test']
test-ethereum:
    cargo run --locked --manifest-path ethereum/vectors/Cargo.toml -- --check ethereum/test/vectors/spells.json
    cd ethereum && forge soldeer install
    cd ethereum && forge test

# Format, check, and build the Aiken validators.
[group: 'test']
[working-directory: 'cardano']
test-cardano:
    aiken fmt --check
    aiken check
    aiken build

# PocketIC guest runs against the pinned teeVM wasm.
[group: 'test']
test-pocket:
    #!/bin/sh
    set -eu
    teevm_dir=${TEEVM_DIR:-"$HOME/teevm"}
    wasm=${TEEVM_WASM:-"$teevm_dir/target/wasm32-unknown-unknown/release/teevm.wasm"}
    ledger=${TEEVM_LEDGER_WASM:-"$teevm_dir/target/wasm32-unknown-unknown/release/teevm_ledger.wasm"}
    if [ ! -f "$wasm" ]; then
        echo "Missing teeVM wasm: $wasm" >&2
        echo "Set TEEVM_WASM, or build teevm.wasm in the checkout named by TEEVM_DIR." >&2
        exit 1
    fi
    if [ ! -f "$ledger" ]; then
        echo "Missing teeVM ledger wasm: $ledger" >&2
        echo "Set TEEVM_LEDGER_WASM, or build teevm_ledger.wasm in the checkout named by TEEVM_DIR." >&2
        exit 1
    fi
    export TEEVM_WASM="$wasm"
    export TEEVM_LEDGER_WASM="$ledger"
    "{{just_executable()}}" test-runner='{{test-runner}}' _rust --locked --manifest-path teevm-pocket-tests/Cargo.toml -- --nocapture

# wasm32-wasip3 CLI component.
[group: 'build']
build-component:
    cargo build --locked --profile=test --target wasm32-wasip3 -p charms-cli --features component

# wasm32-wasip3 charms component.
[group: 'build']
build-prove:
    cargo build --locked --profile=test --target wasm32-wasip3 --features component

# wasm32-wasip3 verifier component.
[group: 'build']
build-verifier:
    cargo build --locked --profile=test --target wasm32-wasip3 -p charms-verifier --features component

# Stage the wrapper, helper scripts, template, and component under target/debug.
[group: 'build']
stage-cli: build-component
    #!/bin/sh
    set -eu
    target_dir=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    dest="$target_dir/debug"
    mkdir -p "$dest"
    install -m 755 bin/charms "$dest/charms"
    install -m 755 bin/charms-app-new "$dest/charms-app-new"
    install -m 755 bin/charms-app-build "$dest/charms-app-build"
    install -m 755 bin/charms-package-name "$dest/charms-package-name"
    rm -rf "$dest/charms-app-template"
    cp -R app-template "$dest/charms-app-template"
    install -m 644 "$target_dir/wasm32-wasip3/debug/charms_cli.wasm" "$dest/charms.wasm"

# Install the test-profile charms wrapper and charms.wasm as a user-local app.
[group: 'build']
install: stage-cli
    #!/bin/sh
    set -eu
    target_dir=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    data_home=${XDG_DATA_HOME:-}
    case $data_home in
        /*) ;;
        *) data_home=$HOME/.local/share ;;
    esac
    data_dir=$data_home/charms
    bin_dir=$HOME/.local/bin
    mkdir -p "$data_dir" "$bin_dir"
    install -m 755 bin/charms "$data_dir/charms"
    install -m 755 bin/charms-app-new "$data_dir/charms-app-new"
    install -m 755 bin/charms-app-build "$data_dir/charms-app-build"
    install -m 755 bin/charms-package-name "$data_dir/charms-package-name"
    rm -rf "$data_dir/charms-app-template"
    cp -R app-template "$data_dir/charms-app-template"
    install -m 644 "$target_dir/wasm32-wasip3/debug/charms_cli.wasm" "$data_dir/charms.wasm"
    ln -sfn "$data_dir/charms" "$bin_dir/charms"
    rm -f "$HOME/.cargo/bin/charms" \
        "$HOME/.cargo/bin/charms.wasm" \
        "$HOME/.cargo/bin/charms-app-new" \
        "$HOME/.cargo/bin/charms-app-build" \
        "$HOME/.cargo/bin/charms-package-name"
    rm -rf "$HOME/.cargo/bin/charms-app-template"

# Remove the user-local charms install and leftover ~/.cargo/bin copies.
[group: 'build']
uninstall:
    #!/bin/sh
    set -eu
    data_home=${XDG_DATA_HOME:-}
    case $data_home in
        /*) ;;
        *) data_home=$HOME/.local/share ;;
    esac
    if [ -L "$HOME/.local/bin/charms" ]; then
        rm -f "$HOME/.local/bin/charms"
    fi
    rm -rf "$data_home/charms"
    rm -f "$HOME/.cargo/bin/charms" \
        "$HOME/.cargo/bin/charms.wasm" \
        "$HOME/.cargo/bin/charms-app-new" \
        "$HOME/.cargo/bin/charms-app-build" \
        "$HOME/.cargo/bin/charms-package-name"
    rm -rf "$HOME/.cargo/bin/charms-app-template"

# Eight teeVM guest modules. Fails when a module is over 10 MiB.
[group: 'build']
build-guests:
    guests/build-guests.sh

# Every release artifact in this repository. Does not deploy.
[group: 'build']
build-all:
    cargo build --locked --release --workspace
    cargo build --locked --release --target wasm32-wasip3 -p charms-cli --features component
    cargo build --locked --release --target wasm32-wasip3 --features component
    sh -eu -c 'target_dir=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c "import json,sys; print(json.load(sys.stdin)[\"target_directory\"])"); mkdir -p "$target_dir/release"; install -m 755 bin/charms "$target_dir/release/charms"; install -m 755 bin/charms-app-new "$target_dir/release/charms-app-new"; install -m 755 bin/charms-app-build "$target_dir/release/charms-app-build"; install -m 755 bin/charms-package-name "$target_dir/release/charms-package-name"; rm -rf "$target_dir/release/charms-app-template"; cp -R app-template "$target_dir/release/charms-app-template"; install -m 644 "$target_dir/wasm32-wasip3/release/charms_cli.wasm" "$target_dir/release/charms.wasm"'
    cargo build --locked --release --target wasm32-wasip3 -p charms-verifier --features component
    guests/build-guests.sh
    env -u NEXT_SCROLLS_BITCOIN_CANISTER_ID -u NEXT_SCROLLS_LITECOIN_CANISTER_ID cargo build --locked --release --target wasm32-unknown-unknown --manifest-path scrolls/Cargo.toml -p scrolls_bitcoin -p scrolls_litecoin -p scrolls_cardano -p scrolls_ethereum -p charms_metadata -p charms_blobs -p finality_bitcoin -p finality_litecoin -p finality_dogecoin -p finality_cardano
    cargo build --locked --release --manifest-path teevm-pocket-tests/Cargo.toml
    cargo build --locked --release --manifest-path ethereum/vectors/Cargo.toml
    cd scrolls/src/scrolls-api && RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --locked --release --target wasm32-unknown-unknown
    cd cardano && aiken build
    cd ethereum && forge soldeer install
    cd ethereum && forge build
