# finality_pow

Library of Merkle inclusion and header-chain work checks shared by `finality_bitcoin` and `finality_litecoin`.

`block_height` returns the BIP34 height of the block that contains a transaction. `chain_work` sums header work along a chain that extends that block, using a caller-supplied proof-of-work predicate.

This crate is not a canister.
