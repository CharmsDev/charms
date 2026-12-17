// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice BIP-340 Schnorr verification over secp256k1.
/// @dev `ecrecover(-s*x(P), 27, x(P), -e*x(P))` recovers the address of `s*G - e*P`, with `P` the
/// even-y point of the key. The signature holds when that is the address of `(r, even y)`.
/// `ecrecover` fails for a key that `isValidPubkey` refuses, so `verify` needs no key check.
library Bip340 {
    uint256 internal constant P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 internal constant N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    /// @dev `sha256("BIP0340/challenge")`.
    bytes32 internal constant CHALLENGE_TAG =
        0x7bb52d7a9fef58323eb1bf7a407db382d2f3f2d81bb1224f49fe518f6d48d37c;

    function verify(bytes32 pubkeyX, bytes32 message, bytes32 r, bytes32 s)
        internal
        view
        returns (bool)
    {
        bytes32 challenge = sha256(abi.encode(CHALLENGE_TAG, CHALLENGE_TAG, r, pubkeyX, message));
        return _verify(pubkeyX, challenge, r, s);
    }

    function verifyBytes(bytes32 pubkeyX, bytes memory message, bytes32 r, bytes32 s)
        internal
        view
        returns (bool)
    {
        bytes32 challenge =
            sha256(abi.encodePacked(CHALLENGE_TAG, CHALLENGE_TAG, r, pubkeyX, message));
        return _verify(pubkeyX, challenge, r, s);
    }

    function _verify(bytes32 pubkeyX, bytes32 challenge, bytes32 r, bytes32 s)
        private
        view
        returns (bool)
    {
        if (uint256(s) >= N) return false;
        (bool onCurve, uint256 ry) = _liftX(uint256(r));
        if (!onCurve) return false;
        uint256 px = uint256(pubkeyX);
        uint256 e = uint256(challenge) % N;
        address recovered = ecrecover(
            bytes32(mulmod(N - uint256(s), px, N)), 27, pubkeyX, bytes32(mulmod(N - e, px, N))
        );
        // `ecrecover` returns zero for `s*G - e*P` at infinity and for `e == 0`.
        if (recovered == address(0)) return false;
        return recovered == address(uint160(uint256(keccak256(abi.encodePacked(r, ry)))));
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
