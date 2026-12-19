# charms-sdk

The dependency a Charms app needs. It re-exports `charms-data` as `charms_sdk::data` and provides the `main!` and `app_version!` macros.

Create an app with the CLI:

```sh
charms app new my-app
```

The generated crate depends on this SDK:

```toml
[dependencies]
charms-sdk = { version = "16.0.0" }
```

`src/main.rs` hands the contract to the runtime:

```rust
#![no_main]
charms_sdk::main!(my_app::app_contract);
```

The contract lives in `src/lib.rs`:

```rust
use charms_sdk::data::{check, App, Data, Transaction, NFT, TOKEN};

pub fn app_contract(app: &App, tx: &Transaction, x: &Data, w: &Data) -> bool {
    match app.tag {
        NFT => {
            check!(nft_contract_satisfied(app, tx, x, w))
        }
        TOKEN => {
            check!(token_contract_satisfied(app, tx, x, w))
        }
        _ => todo!(),
    }
    true
}
```

A versioned app calls `charms_sdk::app_version!(N)` once. The crate must use edition 2024.
