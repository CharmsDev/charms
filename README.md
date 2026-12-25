![Charms](.github/logo-charms.png)

---
[![crates.io](https://img.shields.io/crates/v/charms)](https://crates.io/crates/charms)

`charms` is a library and CLI tool for programmable tokens and NFTs on Bitcoin, Litecoin, Cardano, and Ethereum.

_Charms_ are bundles of tokens, NFTs and arbitrary app state, enchanting UTXOs, that can be used to build
**apps** directly on Bitcoin — no extra chains or layer-2s required.

For example: Charms NFTs have state, so it's easy to create a token managed by an NFT: the token's remaining unminted
supply is stored in the NFT state, and you can only mint the token when updating the NFT state accordingly (in the same
transaction).

Charms are created using _spells_ — special messages added to transactions, manifesting creation and
**transformation** of charms. The same charms can live on several chains and move between them via _beaming_.

## How version 16 verifies spells

A spell is correct when it carries a Falcon-1024 signature from the Charms spell checker. The spell checker is an
immutable WASI module that runs inside [teeVM](https://github.com/teevm/teevm), a canister on the Internet Computer.
It runs the apps' contracts, checks every previous transaction the spell depends on, and prints the spell's public
values. teeVM signs that output with a key that only this module can use, so the base chain needs no changes. Spells
from versions 0 through 15 keep their Groth16 proofs, and the spell checker still verifies them.

Developer-signed teeVM modules under `guests/` carry spells onto each chain:

- **Bitcoin and Litecoin.** A 39-byte `OP_RETURN` BLAKE3 commitment (`OP_RETURN PUSH4(0xf09f928e) PUSH32(blake3(cbor))`) commits to the off-chain CBOR `(NormalizedSpell, Proof)` payload, which can be stored in the `charms_blobs` ICP canister and fetched over Candid or HTTP. Inline `OP_RETURN` payloads remain accepted for compatibility. Scrolls outputs are Taproot outputs whose key teeVM derives per output. The Scrolls module for each chain signs a spend only for a transaction with a valid spell.
- **Cardano.** Charms are plain Cardano native tokens, so ordinary transfers need no script. Mints, burns, and Scrolls spends go through one Aiken validator, which requires a signature from the Cardano module.
- **Ethereum.** The `Charms` contract verifies BIP-340 signatures from the Ethereum verifier module for spells and from the metadata module for v16 token metadata.

Updatable guest deploys can be signed through the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) using `charms teevm sign --remote-signer charms/v16/<guest>` (or offline Falcon-1024 keyfiles via `charms teevm keygen` and `--key`). Each remote signer call costs `$0.25` from the caller's teeVM ledger credit balance (`charms teevm balance`), and each derived Falcon-1024 key is tied to `(msg_caller, identifier)`, the signer canister's write-once hedge secret `S`, and canister survival — keep offline backups of both the ICP identity PEM and `S`.

Beams between chains need the source transaction to be final. A dedicated finality canister on the Internet Computer certifies this for each chain: checkpointed `HeaderTree` proof-of-work header chains for UTXO chains, Mithril certificates for Cardano, and a beacon light client for Ethereum. Each finality canister signs with hedged Falcon-1024 (`fn-dsa` 0.4.0, combining ICP vetKD with an operator hedge secret on an AMD SEV-SNP confidential subnet), and the spell checker verifies that Falcon-1024 signature.

The `charms` CLI is the `charms-cli` WASI P3 component (`wasm32-wasip3`) plus the POSIX shell wrapper `bin/charms`. Wasmtime 51 runs the component. The root `charms` WASI P3 component exposes two WIT methods, `prove` and `extract-and-verify-spell`, and calls teeVM through `teevm-wasi-p3`. `extract-and-verify-spell` takes JSON of a transaction and returns CBOR of the verified spell. jco 1.44 hosts these components in JavaScript; Node 26 or a JSPI-enabled browser is required. `charms-verifier` is a separate, much smaller WASI P3 component for reading and verifying a spell without proving. Apps and teeVM guests under `guests/` target `wasm32-wasip1`.

## Get Started

Build the CLI (Rust 1.100.1, clang 23, Wasmtime 51; see `BUILD.md`). The `charms` wrapper starts Wasmtime. `app new` and `app build` run as shell scripts. `app keygen` and `teevm keygen` print key JSON from the component, and the wrapper writes the file with mode `0600`.

```sh
cargo build --locked --target wasm32-wasip3 -p charms-cli --features component
./bin/charms --help
```

Build the `charms` component for proving and for extracting a spell:

```sh
cargo build --locked --target wasm32-wasip3 --features component
npx @bytecodealliance/jco@1.44.0 transpile target/wasm32-wasip3/debug/charms.wasm -o dist/charms --name charms
```

```js
import { api } from "./dist/charms/charms.js";
import { readFileSync } from "node:fs";

const txJson = readFileSync("charms-verifier/test/bitcoin-tx.json", "utf8");
const spellCbor = await api.extractAndVerifySpell(txJson);
```

Callers that only read a spell should use `charms-verifier`. That component is much smaller.

Install the same CLI as a user-local app with the test profile. The command is `~/.local/bin/charms`. Put `~/.local/bin` on `PATH`.

```sh
just install
charms --help
```

Create your first app (your own token on Bitcoin):

```sh
./bin/charms app new my-token
cd ./my-token
ls -l
```

Now head on to [docs.charms.dev](https://docs.charms.dev) to learn more!

## Documentation

Concepts and guides: [docs.charms.dev](https://docs.charms.dev)

A recorded Bitcoin-to-Ethereum eBTC beam: [docs/ebtc-ethereum-beam.md](docs/ebtc-ethereum-beam.md).

Version 16 design: [docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md](docs/plans/2026-11-27-0145-charms-v16-teevm-spell-verification-design.md).
Version 16 deploy runbook: [scrolls/BITCOIN-V16.md](scrolls/BITCOIN-V16.md).

Charms CLI:

```sh
charms --help
```

## Inspiration

Charms are inspired by [Runes](https://docs.ordinals.com/runes.html) — a way to create tokens on top of Bitcoin. Charms
are, in a way, a generalization of Runes.

The main difference is that Charms are programmable (and composable).

---
©️2026 Charms Inc.
