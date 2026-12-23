# charms-cli

The `charms` command line. The crate builds as a `wasm32-wasip3` component whose entry is `wasi:cli/run@0.3.0`. `bin/charms` starts that component under Wasmtime 51.

`spell prove` reads an ICP identity PEM, opens a teeVM session, and calls the `charms` library. PEM parsing stays in this crate. The proving component takes raw Ed25519 or secp256k1 keys.

```sh
cargo build --locked --profile=test --target wasm32-wasip3 -p charms-cli --features component
./bin/charms --help
```

## Off-chain spell blobs (`charms_blobs`) and PoW finality canisters

v16 UTXO transactions commit to their CBOR `(NormalizedSpell, Proof)` payload with a 32-byte BLAKE3 digest in `OP_RETURN` and carry Falcon-1024 finality certificates in `UtxoTx::Extended.finality`.

- `charms blob put | get | has` writes, fetches, and checks BLAKE3-indexed blobs against `charms_blobs`.
- `charms finality tip | vkey | submit-headers | certify` queries PoW finality canisters, submits block headers, and attaches Falcon-1024 finality certificates to UTXO transactions across Bitcoin, Litecoin, and the third UTXO chain. `finality tip` and `finality vkey` are uncertified IC queries; always compare `finality vkey` output against the deployment's pinned finality key rather than trusting the query response directly.
- `charms spell prove` hydrates missing off-chain spells on commitment-backed `prev_txs` when a `charms_blobs` endpoint is configured, fetches and attaches PoW finality certificates via `--finality-proofs <PATH>`, and uploads newly built UTXO spell blobs when `--publish-blobs` is passed.
- `charms spell check` and `charms tx show-spell` hydrate missing off-chain spell blobs automatically when a `charms_blobs` endpoint is configured (`spell check` also accepts `--finality-proofs <PATH>`).

### Configuration environment variables

Every setting has a matching CLI flag that overrides the environment variable:

| Variable | CLI flag | Purpose |
| --- | --- | --- |
| `CHARMS_IC_URL` | `--ic-url` | IC HTTP API boundary URL (defaults to `https://icp-api.io`; `https://` required outside test builds). |
| `CHARMS_IC_CYCLES_WALLET` | `--cycles-wallet` | Optional ICP cycles wallet canister for paying cycles via `wallet_call128`. |
| `CHARMS_BLOBS_CANISTER` | `--blobs-canister` | `charms_blobs` canister principal for Candid `put`/`get`/`has`. |
| `CHARMS_BLOBS_HTTP_URL` | `--blobs-http-url` | Optional `charms_blobs` HTTP gateway base URL for `GET /<hash>?format=raw` (`https://` required outside test builds). |
| `CHARMS_BLOBS_MAX_CYCLES` | `--blobs-max-cycles` | Optional cycle cap on a single `charms_blobs::put` call. |
| `CHARMS_FINALITY_BITCOIN_CANISTER` | `--finality-bitcoin-canister` | Bitcoin PoW finality canister principal. |
| `CHARMS_FINALITY_LITECOIN_CANISTER` | `--finality-litecoin-canister` | Litecoin PoW finality canister principal. |
| `CHARMS_FINALITY_DOGECOIN_CANISTER` | `--finality-dogecoin-canister` | Third UTXO chain PoW finality canister principal. |
| `CHARMS_FINALITY_CERTIFY_CYCLES` | `--finality-certify-cycles` | Cycles attached to `certify_final` when using a cycles wallet (defaults to `5000000000`). |
