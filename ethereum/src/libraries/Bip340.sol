// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {
    SchnorrVerifierLib
} from "ecrecover-schnorr-verifier/contracts/libs/crypto/SchnorrVerifierLib.sol";

/// @notice Adapter over `BlockstreamResearch/ecrecover-schnorr-verifier`
/// (commit `b3af33486cb01640cd5abd753b6cd6b52859c6fd`, MIT).
/// @dev Accepts exact 32-byte BIP-340 messages, requires `0 < pubkeyX < n`, and compares points
/// by 160-bit Ethereum address.
library Bip340 {
    uint256 internal constant P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 internal constant N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function verify(bytes32 pubkeyX, bytes32 message, bytes32 r, bytes32 s)
        internal
        view
        returns (bool)
    {
        return SchnorrVerifierLib.verify(uint256(pubkeyX), uint256(s), message, uint256(r));
    }

    /// @notice Whether `verify` can accept a signature under `pubkeyX`: a BIP-340 x-only key with
    /// `x < N`.
    /// @dev `ecrecover` takes `x` as its `r`, which must be below `N`. A key with `x` in `[N, P)`
    /// is valid BIP-340 but occurs with probability about 2^-128.
    function isValidPubkey(bytes32 pubkeyX) internal view returns (bool ok) {
        if (uint256(pubkeyX) >= N) return false;
        (ok,) = _liftX(uint256(pubkeyX));
    }

    /// @dev BIP-340 `lift_x`: the even `y` with `y^2 = x^3 + 7`, when `x` is a coordinate.
    function _liftX(uint256 x) private view returns (bool ok, uint256 y) {
        if (x >= P) return (false, 0);
        uint256 c = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, 0x20)
            mstore(add(m, 0x20), 0x20)
            mstore(add(m, 0x40), 0x20)
            mstore(add(m, 0x60), c)
            mstore(add(m, 0x80), shr(2, add(P, 1)))
            mstore(add(m, 0xa0), P)
            if iszero(staticcall(gas(), 0x05, m, 0xc0, m, 0x20)) { revert(0, 0) }
            y := mload(m)
        }
        if (mulmod(y, y, P) != c) return (false, 0);
        if (y & 1 == 1) y = P - y;
        ok = true;
    }
}
