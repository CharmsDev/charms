// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";

import {ICharms, ICharmsTypes} from "../src/interfaces/ICharms.sol";
import {SpellCodec} from "../src/libraries/SpellCodec.sol";

/// @notice `proved-claim-call.hex` is `charms_client::ethereum_tx::transact_calldata` of the rich
/// claim with salt 0 and proof `0xabcd`. The Rust test checks the same two files.
contract ProvedCallTest is Test {
    function test_a_rich_proved_call_matches_the_guest_spell() public view {
        bytes memory data = vm.parseBytes(vm.readFile("test/vectors/proved-claim-call.hex"));
        bytes memory expect = vm.parseBytes(vm.readFile("test/vectors/proved-claim-cbor.hex"));
        bytes memory body = new bytes(data.length - 4);
        for (uint256 i; i < body.length; ++i) {
            body[i] = data[i + 4];
        }
        (
            ICharmsTypes.Spell memory spell,
            bytes32 salt,
            bytes memory proof,
            bytes[] memory signatures
        ) = abi.decode(body, (ICharmsTypes.Spell, bytes32, bytes, bytes[]));
        assertEq(abi.encodeCall(ICharms.transact, (spell, salt, proof, signatures)), data);
        assertEq(salt, bytes32(0));
        assertEq(proof, hex"abcd");
        assertEq(signatures.length, 0);
        assertEq(SpellCodec.encode(spell), expect);
        assertEq(spell.apps.length, 2);
        assertEq(spell.versionedApps.length, 1);
        assertEq(spell.ins.length, 1);
        assertEq(spell.refs.length, 1);
        assertEq(spell.outs.length, 3);
        assertEq(spell.beamedOuts.length, 1);
    }
}
