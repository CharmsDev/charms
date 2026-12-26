// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";

import {CharmToken} from "../../src/CharmToken.sol";
import {Charms} from "../../src/Charms.sol";
import {CharmsApply} from "../../src/CharmsApply.sol";
import {CharmsInitializer} from "../../src/CharmsInitializer.sol";
import {CharmsProxy} from "../../src/CharmsProxy.sol";
import {ICharmsLedger, ICharmsTypes} from "../../src/interfaces/ICharms.sol";
import {CharmsIds} from "../../src/libraries/CharmsIds.sol";
import {SpellCodec} from "../../src/libraries/SpellCodec.sol";
import {Bip340Signer} from "./Bip340Signer.sol";

abstract contract CharmsTestBase is Test, ICharmsTypes {
    uint32 internal constant T = 0x74;
    uint32 internal constant N = 0x6e;
    uint32 internal constant S = 0x73;
    uint32 internal constant X = 0x78;
    bytes internal constant NULL = hex"f6";
    bytes32 internal constant VAULT_VK = sha256("charms/ethereum/vault/v1");
    bytes32 internal constant SPELL_VK = keccak256("v16 spell vk");
    bytes32 internal constant ETH_VERIFIER_DOMAIN = keccak256("charms/ethereum/eth-verifier/v16");
    uint256 internal constant ETH_VERIFIER_KEY = uint256(keccak256("eth verifier key"));
    uint256 internal constant METADATA_V16_KEY = uint256(keccak256("metadata v16 key"));

    address internal admin = makeAddr("admin");
    address internal metadataSigner = makeAddr("metadataSigner");
    bytes32 internal ethVerifierPubkey;
    bytes32 internal metadataSignerV16;
    Charms internal charms;

    uint256 internal salts;

    function setUp() public virtual {
        ethVerifierPubkey = Bip340Signer.pubkey(ETH_VERIFIER_KEY);
        metadataSignerV16 = Bip340Signer.pubkey(METADATA_V16_KEY);
        charms = _deploy(16, ethVerifierPubkey);
    }

    function _deploy(uint32 version, bytes32 verifierPubkey) internal returns (Charms) {
        CharmsApply applier = new CharmsApply(version, verifierPubkey);
        (CharmsInitializer initializer, address predicted) = _beginBoot();
        CharmToken token = new CharmToken(ICharmsLedger(predicted));
        Charms impl = new Charms(applier, address(token), metadataSigner, metadataSignerV16);
        return _finishBoot(initializer, predicted, address(impl));
    }

    function _beginBoot() internal returns (CharmsInitializer initializer, address predicted) {
        initializer = new CharmsInitializer();
        uint64 nonce = vm.getNonce(address(this));
        predicted = vm.computeCreateAddress(address(this), nonce + 2);
    }

    function _finishBoot(CharmsInitializer initializer, address predicted, address logic)
        internal
        returns (Charms)
    {
        CharmsProxy proxy = new CharmsProxy(
            address(initializer), abi.encodeCall(CharmsInitializer.initialize, (admin))
        );
        assertEq(address(proxy), predicted);
        vm.prank(admin);
        Charms(payable(address(proxy))).upgradeToAndCall(logic, "");
        return Charms(payable(address(proxy)));
    }

    function _deployPhase1() internal {
        charms = _deploy(15, bytes32(0));
    }

    /// @dev What `ETH_VERIFIER_VK` returns for `s` on this chain and proxy.
    function _proof(Spell memory s) internal returns (bytes memory) {
        return _proof(s, SPELL_VK, _falconProof(), block.chainid, address(charms));
    }

    function _proof(
        Spell memory s,
        bytes32 spellVk,
        bytes memory falconProof,
        uint256 chainId,
        address proxy
    ) internal returns (bytes memory) {
        bytes32 digest = _proofDigest(s, spellVk, falconProof, chainId, proxy);
        (bytes32 r, bytes32 sig) = Bip340Signer.sign(ETH_VERIFIER_KEY, digest);
        return bytes.concat(spellVk, r, sig, falconProof);
    }

    /// @dev Computed from the design rather than read from the contract.
    function _proofDigest(
        Spell memory s,
        bytes32 spellVk,
        bytes memory falconProof,
        uint256 chainId,
        address proxy
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ETH_VERIFIER_DOMAIN,
                chainId,
                proxy,
                _publicValues(s, spellVk),
                keccak256(falconProof)
            )
        );
    }

    /// @dev CBOR of `([u8; 32] spellVk, "ethereum", spell)`.
    function _publicValues(Spell memory s, bytes32 spellVk) internal pure returns (bytes memory) {
        bytes memory cbor = SpellCodec.encode(s);
        return bytes.concat(hex"83", _uintArray(spellVk), hex"68657468657265756d", cbor);
    }

    function _falconProof() internal pure returns (bytes memory) {
        return bytes.concat(keccak256("falcon proof"), new bytes(1280 - 32));
    }

    /// @dev `[u8; 32]` in ciborium's serde: `0x98 0x20`, then each byte as a shortest-form uint.
    function _uintArray(bytes32 b) internal pure returns (bytes memory out) {
        out = hex"9820";
        for (uint256 i; i < 32; ++i) {
            uint8 x = uint8(b[i]);
            out = x < 24 ? bytes.concat(out, bytes1(x)) : bytes.concat(out, hex"18", bytes1(x));
        }
    }

    function _app(uint32 tag, string memory label) internal pure returns (App memory) {
        return App(tag, keccak256(bytes(label)), keccak256(abi.encodePacked(label, "/vk")));
    }

    function _spell(App[] memory apps, uint256 nIns, uint256 nOuts)
        internal
        view
        returns (Spell memory s)
    {
        s.version = charms.SPELL_VERSION();
        s.apps = apps;
        s.publicInputs = new bytes[](apps.length);
        for (uint256 i; i < apps.length; ++i) {
            s.publicInputs[i] = NULL;
        }
        s.ins = new Input[](nIns);
        s.outs = new Output[](nOuts);
    }

    function _apps(App memory a) internal pure returns (App[] memory apps) {
        apps = new App[](1);
        apps[0] = a;
    }

    function _apps(App memory a, App memory b) internal pure returns (App[] memory apps) {
        apps = new App[](2);
        (apps[0], apps[1]) = _lt(a, b) ? (a, b) : (b, a);
    }

    function _lt(App memory a, App memory b) internal pure returns (bool) {
        if (a.tag != b.tag) return a.tag < b.tag;
        if (a.identity != b.identity) return a.identity < b.identity;
        return a.vk < b.vk;
    }

    function _token(uint32 app, uint64 amount) internal pure returns (Charm memory) {
        return Charm(app, amount, "");
    }

    function _nft(uint32 app, bytes memory data) internal pure returns (Charm memory) {
        return Charm(app, 0, data);
    }

    function _charms(Charm memory a) internal pure returns (Charm[] memory c) {
        c = new Charm[](1);
        c[0] = a;
    }

    function _charms(Charm memory a, Charm memory b) internal pure returns (Charm[] memory c) {
        c = new Charm[](2);
        (c[0], c[1]) = (a, b);
    }

    function _input(bytes32 txId, uint32 index, Charm[] memory opening)
        internal
        pure
        returns (Input memory input)
    {
        input.utxo = UtxoRef(txId, index);
        input.charms = opening;
    }

    function _txId(Spell memory s, address sender, bytes32 salt) internal view returns (bytes32) {
        bytes32 anchor = s.ins.length == 0 ? keccak256(abi.encode(sender, salt)) : bytes32(0);
        return CharmsIds.ethTxId(block.chainid, address(charms), anchor, SpellCodec.encode(s));
    }

    /// @dev Computed from the CHIP rather than read from the contract.
    function _spendDigest(bytes32 txId) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("Charms"),
                keccak256("1"),
                block.chainid,
                address(charms)
            )
        );
        bytes32 structHash = keccak256(abi.encode(keccak256("Spend(bytes32 txId)"), txId));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _sign(uint256 key, bytes32 txId) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _spendDigest(txId));
        return abi.encodePacked(r, s, v);
    }

    function _transact(address sender, Spell memory s) internal returns (bytes32) {
        vm.prank(sender);
        return charms.transact(s, bytes32(0), "", new bytes[](0));
    }

    function _placeholder(address owner) internal returns (bytes32 txId) {
        Spell memory s = _spell(new App[](0), 0, 1);
        s.outs[0].owner = owner;
        vm.prank(owner);
        txId = charms.transact(s, bytes32(++salts), "", new bytes[](0));
    }

    /// @dev Needs the default v16 deployment.
    function _mint(App[] memory apps, Output[] memory outs) internal returns (bytes32 txId) {
        address owner = outs[0].owner;
        bytes32 placeholder = _placeholder(owner);
        Spell memory s = _spell(apps, 1, 0);
        s.ins[0].utxo = UtxoRef(placeholder, 0);
        s.outs = outs;
        bytes memory proof = _proof(s);
        vm.prank(owner);
        txId = charms.transact(s, bytes32(0), proof, new bytes[](0));
    }

    function _mintOne(address owner, App[] memory apps, Charm[] memory held)
        internal
        returns (bytes32)
    {
        Output[] memory outs = new Output[](1);
        outs[0] = Output(owner, held);
        return _mint(apps, outs);
    }

    function _balance(App memory app, address owner) internal view returns (uint256) {
        return charms.balanceOf(_key(app), owner);
    }

    function _key(App memory app) internal pure returns (bytes32) {
        return keccak256(abi.encode(app.tag, app.identity, app.vk));
    }

    function _metadataHash(Metadata memory metadata) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                metadata.name,
                metadata.symbol,
                metadata.decimals,
                metadata.description,
                metadata.url,
                metadata.image,
                metadata.imageHash
            )
        );
    }

    function _metadataV16Digest(
        App memory app,
        uint64 version,
        bytes32 metadataHash,
        uint256 chainId,
        address proxy
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("charms/ethereum/metadata/v16"),
                chainId,
                proxy,
                _key(app),
                version,
                metadataHash
            )
        );
    }

    function _signMetadataV16(uint256 key, App memory app, uint64 version, bytes32 metadataHash)
        internal
        returns (bytes memory)
    {
        bytes32 digest =
            _metadataV16Digest(app, version, metadataHash, block.chainid, address(charms));
        (bytes32 r, bytes32 s) = Bip340Signer.sign(key, digest);
        return bytes.concat(r, s);
    }

    /// @dev `vaults` is slot 8 of the frozen layout, and `locked` is the third word of a `Vault`.
    function _locked(address token) internal view returns (uint256) {
        bytes32 vault = keccak256(abi.encode(token, uint256(8)));
        return uint256(vm.load(address(charms), bytes32(uint256(vault) + 2)));
    }

    /// @dev `head` is slot 4 of the frozen layout. `utxo` does not return kind or the Plain
    /// amount; both stay in the first word of `Head` (`address`, `Kind`, `index`, `uint64`).
    function _storedHead(bytes32 txId, uint32 index)
        internal
        view
        returns (uint8 kind, address owner, uint64 amount)
    {
        bytes32 key = keccak256(abi.encodePacked(txId, index));
        uint256 word = uint256(vm.load(address(charms), keccak256(abi.encode(key, uint256(4)))));
        owner = address(uint160(word));
        kind = uint8(word >> 160);
        amount = uint64(word >> 176);
    }

    function _kind(bytes32 txId, uint32 index) internal view returns (uint8 kind, address owner) {
        (kind,,) = _storedHead(txId, index);
        (owner,) = charms.utxo(UtxoRef(txId, index));
    }
}
