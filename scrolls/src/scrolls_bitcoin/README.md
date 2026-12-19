# scrolls_bitcoin

Pre-v16 ICP canister that signs Bitcoin Scrolls transactions with threshold ECDSA.

Version 16 Bitcoin Scrolls spends go through the `SCROLLS_BITCOIN_VK` teeVM guest. This canister stays deployed because it holds keys for pre-v16 outputs. Do not delete or upgrade it.

The crate builds as a `cdylib` for `wasm32-unknown-unknown`. Mainnet ids are `scrolls_bitcoin_v15` (`rpgc6-oqaaa-aaaak-qy3uq-cai`) and `scrolls_bitcoin_v14` (`lmbwh-3qaaa-aaaak-qunha-cai`).
