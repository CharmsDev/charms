# charms-verifier

Extract a spell from a chain transaction and verify it. The crate builds as an `rlib` for Rust callers and as a `wasm32-wasip3` component for browsers and Node.

Default features verify released v0 to v15 Groth16 proofs (`pre-v16-groth16`). Pass `--no-default-features` to leave those checks out.

This crate does not prove spells. Proving is the `charms` component calling teeVM.

`build.rs` compiles in `SPELL_VK`, `V16_FALCON_PUBKEY`, and the other v16 deployment pins. When `CHARMS_V16_PINS_FILE` is unset, it embeds the committed v16 mainnet pins from `charms-verifier/v16-mainnet-pins.json`. Override them with `CHARMS_V16_PINS_FILE` or `CHARMS_V16_<FIELD>`. To request an unpinned build where every pin compiles to a fail-closed sentinel, point `CHARMS_V16_PINS_FILE` at a JSON file containing `{}`.

## Rust

```toml
[dependencies]
charms-verifier = "16.0.0"
```

Call `extract_and_verify_spell` with a `Tx`. Use `extract_and_verify_spell_with_pins` when you supply the spell VK and verification pins yourself. `extract_and_verify_spell_cbor` takes JSON of a `Tx` and returns CBOR of the spell. CBOR keeps every `Data` map key. JSON cannot.

Scrolls canisters and the other workspace crates depend on the `rlib`.

## Component

```sh
rustup target add wasm32-wasip3
cargo build --release --locked --target wasm32-wasip3 -p charms-verifier --features component
```

The component is `target/wasm32-wasip3/release/charms_verifier.wasm`. The WIT export is `extract-and-verify-spell`. `tx-json` is JSON of a Charms `Tx`. The result is CBOR of the verified `NormalizedSpell`.

This component is much smaller than the `charms` component. Use it when you only need to read a spell.

## Node.js

jco 1.44.0 and `@bytecodealliance/preview3-shim` 0.15.1 host the component. Node 26 or later is required because the bindings use WebAssembly JSPI.

```sh
npx @bytecodealliance/jco@1.44.0 transpile \
  target/wasm32-wasip3/release/charms_verifier.wasm \
  -o dist/charms-verifier --name charms-verifier
```

```js
import { verify } from "./dist/charms-verifier/charms-verifier.js";
import { readFileSync } from "node:fs";

const txJson = readFileSync("charms-verifier/test/bitcoin-tx.json", "utf8");
const spellCbor = await verify.extractAndVerifySpell(txJson);
```

jco maps the WIT name `extract-and-verify-spell` to `extractAndVerifySpell`.

## Browser

Transpile as above, then bundle for the browser:

```sh
npx esbuild dist/charms-verifier/charms-verifier.js --bundle --format=esm --platform=browser --outfile=dist/charms-verifier.browser.js
```

The page needs JSPI. Await the same `extractAndVerifySpell` export after the bundle loads. jco returns a Promise for that call.
