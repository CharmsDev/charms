// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";

/// @notice BIP-340 default signing for tests. `vm.createWallet` computes `k*G`.
library Bip340Signer {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function pubkey(uint256 secret) internal returns (bytes32) {
        return bytes32(VM.createWallet(secret).publicKeyX);
    }

    function sign(uint256 secret, bytes32 message) internal returns (bytes32 r, bytes32 s) {
        return sign(secret, abi.encodePacked(message), bytes32(0));
    }

    function sign(uint256 secret, bytes memory message, bytes32 auxRand)
        internal
        returns (bytes32 r, bytes32 s)
    {
        Vm.Wallet memory key = VM.createWallet(secret);
        uint256 d = key.publicKeyY & 1 == 0 ? secret : N - secret;
        bytes32 px = bytes32(key.publicKeyX);
        bytes32 t = bytes32(d) ^ _tagged("BIP0340/aux", abi.encodePacked(auxRand));
        uint256 k = uint256(_tagged("BIP0340/nonce", abi.encodePacked(t, px, message))) % N;
        Vm.Wallet memory nonce = VM.createWallet(k);
        if (nonce.publicKeyY & 1 == 1) k = N - k;
        r = bytes32(nonce.publicKeyX);
        uint256 e = uint256(_tagged("BIP0340/challenge", abi.encodePacked(r, px, message))) % N;
        s = bytes32(addmod(k, mulmod(e, d, N), N));
    }

    /// @notice `r = 1` and `s = e*d`, so `s*G - e*P` is the point at infinity.
    function signAtInfinity(uint256 secret, bytes memory message)
        internal
        returns (bytes32 r, bytes32 s)
    {
        Vm.Wallet memory key = VM.createWallet(secret);
        uint256 d = key.publicKeyY & 1 == 0 ? secret : N - secret;
        r = bytes32(uint256(1));
        bytes32 px = bytes32(key.publicKeyX);
        uint256 e = uint256(_tagged("BIP0340/challenge", abi.encodePacked(r, px, message))) % N;
        s = bytes32(mulmod(e, d, N));
    }

    function _tagged(string memory tag, bytes memory data) private pure returns (bytes32) {
        bytes32 h = sha256(bytes(tag));
        return sha256(abi.encodePacked(h, h, data));
    }
}
