// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";

import {Bip340} from "../src/libraries/Bip340.sol";
import {Bip340Signer} from "./utils/Bip340Signer.sol";

/// @notice The official BIP-340 vectors in `test-vectors/bip340-vectors.json`, copied from
/// `bip-0340/test-vectors.csv`.
contract Bip340Test is Test {
    struct Vector {
        bytes auxRand;
        string comment;
        uint256 index;
        bytes message;
        bytes32 publicKey;
        bytes secretKey;
        bytes signature;
        bool valid;
    }

    uint256 internal constant P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 internal constant N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function test_everyOfficialVectorVerifiesAsSpecified() public view {
        Vector[] memory v = _vectors();
        assertEq(v.length, 19);
        uint256 valid;
        for (uint256 i; i < v.length; ++i) {
            (bytes32 r, bytes32 s) = _split(v[i].signature);
            bool ok = Bip340.verifyBytes(v[i].publicKey, v[i].message, r, s);
            assertEq(ok, v[i].valid, _label(v[i]));
            if (ok) ++valid;
        }
        assertEq(valid, 9);
    }

    function test_thirtyTwoByteMessagesVerifyAsDigests() public view {
        Vector[] memory v = _vectors();
        uint256 n;
        for (uint256 i; i < v.length; ++i) {
            if (v[i].message.length != 32) continue;
            (bytes32 r, bytes32 s) = _split(v[i].signature);
            bool ok = Bip340.verify(v[i].publicKey, bytes32(v[i].message), r, s);
            assertEq(ok, v[i].valid, _label(v[i]));
            ++n;
        }
        assertEq(n, 15);
    }

    function test_signerReproducesEveryOfficialSignature() public {
        Vector[] memory v = _vectors();
        uint256 n;
        for (uint256 i; i < v.length; ++i) {
            if (v[i].secretKey.length == 0) continue;
            uint256 secret = uint256(bytes32(v[i].secretKey));
            assertEq(Bip340Signer.pubkey(secret), v[i].publicKey, _label(v[i]));
            (bytes32 r, bytes32 s) = Bip340Signer.sign(secret, v[i].message, bytes32(v[i].auxRand));
            assertEq(abi.encodePacked(r, s), v[i].signature, _label(v[i]));
            ++n;
        }
        assertEq(n, 8);
    }

    function test_officialKeysAreValidExceptOffCurveAndOverField() public view {
        Vector[] memory v = _vectors();
        for (uint256 i; i < v.length; ++i) {
            bool bad = v[i].index == 5 || v[i].index == 14;
            assertEq(Bip340.isValidPubkey(v[i].publicKey), !bad, _label(v[i]));
        }
    }

    function test_zeroIsNotAKey() public view {
        assertFalse(Bip340.isValidPubkey(bytes32(0)));
    }

    function test_aCurvePointWhoseXIsAtLeastTheGroupOrderIsNotAKey() public view {
        assertTrue(_isSquare(addmod(mulmod(mulmod(N, N, P), N, P), 7, P)), "x = N is on the curve");
        assertFalse(Bip340.isValidPubkey(bytes32(N)));
        assertFalse(Bip340.isValidPubkey(bytes32(P - 1)));
        assertFalse(Bip340.isValidPubkey(bytes32(P)));
    }

    function test_aSignatureWithRAtInfinityIsRejected() public {
        uint256 secret = uint256(keccak256("infinity"));
        bytes32 message = keccak256("message");
        (bytes32 r, bytes32 s) = Bip340Signer.signAtInfinity(secret, abi.encodePacked(message));
        assertFalse(Bip340.verify(Bip340Signer.pubkey(secret), message, r, s));
    }

    function testFuzz_aSignatureVerifiesAndAnyFlippedBitFails(
        uint256 secret,
        bytes32 message,
        uint8 bit
    ) public {
        secret = bound(secret, 1, N - 1);
        bytes32 pubkey = Bip340Signer.pubkey(secret);
        (bytes32 r, bytes32 s) = Bip340Signer.sign(secret, message);
        bytes32 flip = bytes32(uint256(1) << bit);

        assertTrue(Bip340.verify(pubkey, message, r, s));
        assertFalse(Bip340.verify(pubkey, message ^ flip, r, s));
        assertFalse(Bip340.verify(pubkey, message, r ^ flip, s));
        assertFalse(Bip340.verify(pubkey, message, r, s ^ flip));
        assertFalse(Bip340.verify(pubkey ^ flip, message, r, s));
    }

    function _vectors() internal view returns (Vector[] memory) {
        return abi.decode(
            vm.parseJsonTypeArray(
                vm.readFile("../test-vectors/bip340-vectors.json"),
                ".vectors",
                "Vector(bytes auxRand,string comment,uint256 index,bytes message,bytes32 publicKey,"
                "bytes secretKey,bytes signature,bool valid)"
            ),
            (Vector[])
        );
    }

    function _split(bytes memory sig) internal pure returns (bytes32 r, bytes32 s) {
        assembly ("memory-safe") {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
        }
    }

    function _label(Vector memory v) internal pure returns (string memory) {
        return string.concat("vector ", vm.toString(v.index), " ", v.comment);
    }

    /// @dev Euler's criterion.
    function _isSquare(uint256 c) internal view returns (bool) {
        (bool ok, bytes memory out) =
            address(0x05).staticcall(abi.encode(32, 32, 32, c, (P - 1) / 2, P));
        require(ok);
        return abi.decode(out, (uint256)) == 1;
    }
}
