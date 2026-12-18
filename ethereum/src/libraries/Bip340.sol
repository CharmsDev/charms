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
    function verify(bytes32 pubkeyX, bytes32 message, bytes32 r, bytes32 s)
        internal
        view
        returns (bool)
    {
        return SchnorrVerifierLib.verify(uint256(pubkeyX), uint256(s), message, uint256(r));
    }

    /// @notice Whether `pubkeyX` is a valid BIP-340 x-only key accepted by `verify`:
    /// `0 < pubkeyX < n` and `pubkeyX^3 + 7` is a quadratic residue mod `p`.
    /// @dev `ecrecover(0, 27, pubkeyX, 1)` lifts `pubkeyX` to its even-y curve point and computes
    /// `pubkeyX^-1 * P`, returning `address(0)` iff `pubkeyX == 0`, `pubkeyX >= n`, or off-curve.
    function isValidPubkey(bytes32 pubkeyX) internal pure returns (bool) {
        return ecrecover(bytes32(0), 27, pubkeyX, bytes32(uint256(1))) != address(0);
    }
}
