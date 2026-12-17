// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script, console} from "forge-std/Script.sol";

import {CharmToken} from "../src/CharmToken.sol";
import {CharmTokenProxy} from "../src/CharmTokenProxy.sol";
import {Charms} from "../src/Charms.sol";
import {CharmsApply} from "../src/CharmsApply.sol";
import {CharmsInitializer} from "../src/CharmsInitializer.sol";
import {CharmsProxy} from "../src/CharmsProxy.sol";
import {ICharmsLedger} from "../src/interfaces/ICharms.sol";
import {Bip340} from "../src/libraries/Bip340.sol";

/// @notice Installs Charms at spell version 16. The proxy address is `ETHEREUM_CHARMS`.
/// @dev `deployer` is a CREATE2 factory that takes `salt ‖ initCode` as calldata, such as
/// 0x4e59b44847b379578588920ca78fbf26c0b4956c. `ethVerifierPubkey` and `metadataSignerV16` are
/// the BIP-340 keys teeVM `public_keys` reports for `ETH_VERIFIER_VK` and `METADATA_VK`.
///
/// forge script script/Deploy.s.sol \
///     --sig "run(address,address,address,bytes32,bytes32)" \
///     <deployer> <admin> <metadataSigner> <ethVerifierPubkey> <metadataSignerV16> \
///     --rpc-url <url> --broadcast --private-key <admin key>
contract Deploy is Script {
    uint32 public constant SPELL_VERSION = 16;

    bytes32 public constant APPLY_SALT = keccak256("charms-apply");
    bytes32 public constant INITIALIZER_SALT = keccak256("charms-initializer-v2");
    bytes32 public constant TOKEN_SALT = keccak256("charms-token");
    bytes32 public constant IMPLEMENTATION_SALT = keccak256("charms-implementation");
    bytes32 public constant PROXY_SALT = keccak256("charms-proxy-v2");

    bytes32 internal constant IMPLEMENTATION_SLOT =
        bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1);

    function run(
        address deployer,
        address admin,
        address metadataSigner,
        bytes32 ethVerifierPubkey,
        bytes32 metadataSignerV16
    ) external returns (Charms charms) {
        require(deployer.code.length != 0, "deployer has no code");
        require(admin != address(0), "admin is zero");
        require(metadataSigner != address(0), "metadata signer is zero");
        require(Bip340.isValidPubkey(ethVerifierPubkey), "eth verifier pubkey");
        require(Bip340.isValidPubkey(metadataSignerV16), "metadata signer v16");

        vm.startBroadcast(admin);
        address initializer =
            _create2(deployer, INITIALIZER_SALT, type(CharmsInitializer).creationCode);
        bytes memory proxyInit = abi.encodePacked(
            type(CharmsProxy).creationCode,
            abi.encode(initializer, abi.encodeCall(CharmsInitializer.initialize, (admin)))
        );
        address predicted = vm.computeCreate2Address(PROXY_SALT, keccak256(proxyInit), deployer);
        address token = _create2(
            deployer,
            TOKEN_SALT,
            abi.encodePacked(type(CharmToken).creationCode, abi.encode(ICharmsLedger(predicted)))
        );
        address applier = _create2(
            deployer,
            APPLY_SALT,
            abi.encodePacked(
                type(CharmsApply).creationCode, abi.encode(SPELL_VERSION, ethVerifierPubkey)
            )
        );
        address implementation = _create2(
            deployer,
            IMPLEMENTATION_SALT,
            abi.encodePacked(
                type(Charms).creationCode,
                abi.encode(applier, token, metadataSigner, metadataSignerV16)
            )
        );
        charms = Charms(payable(_create2(deployer, PROXY_SALT, proxyInit)));
        if (_implementation(address(charms)) == initializer) {
            charms.upgradeToAndCall(implementation, "");
        }
        vm.stopBroadcast();

        check(charms, admin, metadataSigner, ethVerifierPubkey, metadataSignerV16);
        console.log("CharmsApply", applier);
        console.log("CharmsInitializer", initializer);
        console.log("CharmToken", token);
        console.log("CharmTokenProxy", vm.computeCreateAddress(address(charms), 1));
        console.log("Charms implementation", implementation);
        console.log("ETHEREUM_CHARMS", address(charms));
    }

    /// @notice Reverts unless `charms` is this release under `admin`.
    function check(
        Charms charms,
        address admin,
        address metadataSigner,
        bytes32 ethVerifierPubkey,
        bytes32 metadataSignerV16
    ) public view {
        require(admin != address(0), "admin is zero");
        require(metadataSigner != address(0), "metadata signer is zero");
        require(ethVerifierPubkey != 0, "eth verifier pubkey is zero");
        require(metadataSignerV16 != 0, "metadata signer v16 is zero");
        require(charms.admin() == admin, "admin");
        require(charms.metadataSigner() == metadataSigner, "metadata signer");
        require(charms.metadataSignerV16() == metadataSignerV16, "metadata signer v16");
        require(charms.SPELL_VERSION() == SPELL_VERSION, "spell version");
        require(charms.tokenImplementation().code.length != 0, "token implementation");
        require(
            address(CharmToken(charms.tokenImplementation()).charms()) == address(charms),
            "token charms"
        );
        address forwarder = vm.computeCreateAddress(address(charms), 1);
        require(forwarder.code.length != 0, "forwarder");
        require(address(CharmTokenProxy(forwarder).charms()) == address(charms), "forwarder charms");
        require(charms.APPLY().ETH_VERIFIER_PUBKEY() == ethVerifierPubkey, "eth verifier pubkey");
    }

    function _create2(address deployer, bytes32 salt, bytes memory initCode)
        internal
        returns (address deployed)
    {
        deployed = vm.computeCreate2Address(salt, keccak256(initCode), deployer);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = deployer.call(abi.encodePacked(salt, initCode));
        require(ok && deployed.code.length != 0, "CREATE2 deployment failed");
    }

    function _implementation(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
    }
}
