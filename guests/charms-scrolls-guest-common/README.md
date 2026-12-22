# charms-scrolls-guest-common

Spend verification shared by the Bitcoin, Litecoin, and Dogecoin Scrolls teeVM guests.

`verify_and_sighash` decodes a `ScrollsSpendInput`, checks that the spending transaction carries a v16 spell proven under the pinned `(SPELL_VK, V16_FALCON_PUBKEY)`, and returns the 32-byte spending sighash of the Scrolls input (Tapscript for Bitcoin and Litecoin, legacy P2PKH `SIGHASH_ALL` for Dogecoin).

The `test-support` feature builds a proven spend fixture for the guest crate tests.

```sh
cargo test --locked --manifest-path guests/charms-scrolls-guest-common/Cargo.toml
```
