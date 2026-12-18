// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Succinct's stock Groth16 verifier. `verifyProof` reverts when the proof does not verify.
interface IStockSP1Verifier {
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view;
    function VERIFIER_HASH() external pure returns (bytes32);
    function VK_ROOT() external pure returns (bytes32);
}
