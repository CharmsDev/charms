# scrolls_litecoin

Pre-v16 ICP canister that signs Litecoin Scrolls transactions.

Version 16 Litecoin Scrolls spends go through the `SCROLLS_LITECOIN_VK` teeVM guest. This canister stays deployed because it holds keys for pre-v16 outputs. Do not delete or upgrade it.

The crate builds as a `cdylib` for `wasm32-unknown-unknown`. The mainnet canister id is `ya3wx-vqaaa-aaaak-qzmja-cai`.
