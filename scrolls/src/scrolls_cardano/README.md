# scrolls_cardano

Pre-v16 ICP canister that signs Cardano Charms transactions with Ed25519.

Version 16 Cardano mints, burns, and Scrolls spends go through `V16_CARDANO_SCRIPT` and the `CARDANO_VK` teeVM guest. This canister stays deployed because it holds keys for pre-v16 outputs. Do not delete or upgrade it.

The crate builds as a `cdylib` for `wasm32-unknown-unknown`. The mainnet canister id is `tty7k-waaaa-aaaak-qvngq-cai`.
