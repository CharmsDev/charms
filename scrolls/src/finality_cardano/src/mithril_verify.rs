use std::collections::BTreeMap;

use anyhow::{Context, anyhow, ensure};
use ed25519_dalek::VerifyingKey;
use hex_literal::hex;
use mithril_common::{
    crypto_helper::{
        GenesisEd25519Signature, MKMapProof, MKTreeNode,
        ProtocolAggregateVerificationKeyForConcatenation, ProtocolMultiSignature,
    },
    entities::{
        BlockRange, CardanoTransactionsSetProof, Certificate, CertificateSignature, Epoch,
        ProtocolMessage, ProtocolMessagePartKey, ProtocolParameters,
    },
    messages::{CardanoTransactionsProofsMessage, CertificateMessage},
};
use serde::{Deserialize, Serialize};

/// Mithril network name this canister accepts on a certificate.
pub const MITHRIL_NETWORK: &str = "mainnet";
/// Ed25519 genesis verification key that must sign the first Mithril certificate.
pub const MITHRIL_GENESIS_VK: [u8; 32] =
    hex!("bf428cb98a0bedcffa901b02bc1e0c519bcc0ab34b178ac4d9050e14394f27b0");
/// Blocks a certified transaction must sit below the certificate's latest block.
pub const MIN_CARDANO_FINALITY_DEPTH: u64 = 180;
/// Current schema version for persisted [`VerifiedChain`] snapshots.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Decodes a Mithril `genesis.vkey` file: the hex of a JSON array of the key bytes.
#[cfg(test)]
pub fn decode_genesis_vkey_file(hex_json: &str) -> anyhow::Result<[u8; 32]> {
    let json = hex::decode(hex_json.trim()).context("the genesis key file is not hex")?;
    serde_json::from_slice(&json).context("the genesis key file is not a JSON array of 32 bytes")
}

/// Parses Mithril certificate JSON into a Mithril `Certificate`.
pub fn parse_certificate(json: &str) -> anyhow::Result<Certificate> {
    let message: CertificateMessage =
        serde_json::from_str(json).context("invalid certificate JSON")?;
    Certificate::try_from(message)
}

/// Parses Mithril Cardano transactions proof JSON.
pub fn parse_transactions_proof(json: &str) -> anyhow::Result<CardanoTransactionsProofsMessage> {
    serde_json::from_str(json).context("invalid Cardano transactions proof JSON")
}

/// What a successor or a transaction proof needs from a verified certificate.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedCertificate {
    epoch: Epoch,
    aggregate_verification_key: ProtocolAggregateVerificationKeyForConcatenation,
    protocol_parameters: ProtocolParameters,
    protocol_message: ProtocolMessage,
}

#[derive(Serialize)]
struct VerifiedChainSnapshotRef<'a> {
    schema_version: u32,
    genesis_vk: [u8; 32],
    network: &'a str,
    certificates: &'a BTreeMap<String, VerifiedCertificate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedChainSnapshot {
    schema_version: u32,
    genesis_vk: [u8; 32],
    network: String,
    certificates: BTreeMap<String, VerifiedCertificate>,
}

/// Certificates of one Mithril network verified back to a genesis certificate signed with the
/// genesis key, by certificate hash.
pub struct VerifiedChain {
    genesis_vk: [u8; 32],
    network: String,
    certificates: BTreeMap<String, VerifiedCertificate>,
}

impl VerifiedChain {
    /// An empty chain that trusts `genesis_vk` on `network`.
    pub fn new(genesis_vk: [u8; 32], network: &str) -> Self {
        Self {
            genesis_vk,
            network: network.to_string(),
            certificates: BTreeMap::new(),
        }
    }

    /// Whether this chain already holds a verified certificate with `certificate_hash`.
    pub fn contains(&self, certificate_hash: &str) -> bool {
        self.certificates.contains_key(certificate_hash)
    }

    /// Number of verified certificates currently cached across the two-epoch window.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Serializes this two-epoch chain snapshot with its schema version, `genesis_vk`, and `network`.
    pub fn encode_snapshot_json(&self) -> anyhow::Result<Vec<u8>> {
        let snapshot = VerifiedChainSnapshotRef {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            genesis_vk: self.genesis_vk,
            network: &self.network,
            certificates: &self.certificates,
        };
        serde_json::to_vec(&snapshot).context("failed to serialize VerifiedChain snapshot")
    }

    /// Deserializes and validates a persisted chain snapshot against the compiled `genesis_vk` and
    /// `network`. Fails closed on schema mismatch, identity mismatch, or invariant violation.
    pub fn decode_snapshot_json(
        bytes: &[u8],
        expected_genesis_vk: [u8; 32],
        expected_network: &str,
    ) -> anyhow::Result<Self> {
        let snapshot: VerifiedChainSnapshot =
            serde_json::from_slice(bytes).context("invalid VerifiedChain snapshot JSON")?;
        ensure!(
            snapshot.schema_version == SNAPSHOT_SCHEMA_VERSION,
            "unsupported VerifiedChain snapshot schema version {}, expected {SNAPSHOT_SCHEMA_VERSION}",
            snapshot.schema_version
        );
        ensure!(
            snapshot.genesis_vk == expected_genesis_vk,
            "VerifiedChain snapshot genesis_vk does not match compiled key"
        );
        ensure!(
            snapshot.network == expected_network,
            "VerifiedChain snapshot network {} does not match compiled network {expected_network}",
            snapshot.network
        );
        let latest_epoch = snapshot.certificates.values().map(|c| c.epoch).max();
        for (hash, cert) in &snapshot.certificates {
            ensure!(
                !hash.is_empty(),
                "VerifiedChain snapshot contains an empty certificate hash"
            );
            let phi_f = cert.protocol_parameters.phi_f;
            ensure!(
                phi_f.is_finite() && (0.0..=1.0).contains(&phi_f),
                "VerifiedChain snapshot contains invalid phi_f for certificate {hash}"
            );
            let signed_epoch = cert
                .protocol_message
                .get_message_part(&ProtocolMessagePartKey::CurrentEpoch);
            ensure!(
                signed_epoch.is_some_and(|epoch| *epoch == cert.epoch.to_string()),
                "VerifiedChain snapshot epoch does not match signed protocol message for certificate {hash}"
            );
            if let Some(latest) = latest_epoch {
                ensure!(
                    !cert.epoch.has_gap_with(&latest),
                    "VerifiedChain snapshot exceeds two-epoch window for certificate {hash}"
                );
            }
        }
        Ok(Self {
            genesis_vk: snapshot.genesis_vk,
            network: snapshot.network,
            certificates: snapshot.certificates,
        })
    }

    /// Verifies and keeps `certificates` in order: each must be a genesis certificate or chain to
    /// a certificate verified before it. To bound memory, only certificates of the two latest
    /// epochs stay.
    pub fn extend(&mut self, certificates: &[Certificate]) -> anyhow::Result<()> {
        let result = self.verify_all(certificates);
        if let Some(latest) = self.certificates.values().map(|c| c.epoch).max() {
            self.certificates
                .retain(|_, c| !c.epoch.has_gap_with(&latest));
        }
        result
    }

    /// Checks that `proof` places the transaction with body hash `tx_body_hash` in the Cardano
    /// transactions set of a verified certificate, at least `min_depth` blocks below the latest
    /// block that certificate signs.
    pub fn verify_transaction(
        &self,
        tx_body_hash: &[u8; 32],
        proof: &CardanoTransactionsProofsMessage,
        min_depth: u64,
    ) -> anyhow::Result<()> {
        let tip = self
            .certificates
            .get(&proof.certificate_hash)
            .ok_or_else(|| anyhow!("certificate {} is not verified", proof.certificate_hash))?;
        let signed = |key| {
            tip.protocol_message.get_message_part(&key).ok_or_else(|| {
                anyhow!(
                    "certificate {} does not certify Cardano transactions",
                    proof.certificate_hash
                )
            })
        };
        let merkle_root = signed(ProtocolMessagePartKey::CardanoTransactionsMerkleRoot)?;
        let latest_block: u64 = signed(ProtocolMessagePartKey::LatestBlockNumber)?
            .parse()
            .context("invalid certified latest block number")?;

        let tx_hash = hex::encode(tx_body_hash);
        let part = proof
            .certified_transactions
            .iter()
            .find(|part| part.transactions_hashes.contains(&tx_hash))
            .ok_or_else(|| anyhow!("the proof does not certify transaction {tx_hash}"))?;
        let set_proof = CardanoTransactionsSetProof::try_from(part.clone())?;
        set_proof.verify().context("invalid Merkle proof")?;
        ensure!(
            set_proof.merkle_root() == *merkle_root,
            "invalid Merkle proof: its root is not the certified one"
        );

        let tx_block = last_possible_block(&part.proof, &MKTreeNode::from(tx_hash))?;
        ensure!(
            latest_block >= tx_block.saturating_add(min_depth),
            "the transaction is not {min_depth} blocks deep"
        );
        Ok(())
    }

    fn verify_all(&mut self, certificates: &[Certificate]) -> anyhow::Result<()> {
        for certificate in certificates {
            if self.contains(&certificate.hash) {
                continue;
            }
            let verified = self
                .verify(certificate)
                .with_context(|| format!("certificate {}", certificate.hash))?;
            self.certificates.insert(certificate.hash.clone(), verified);
        }
        Ok(())
    }

    fn verify(&self, certificate: &Certificate) -> anyhow::Result<VerifiedCertificate> {
        ensure!(
            certificate.metadata.network == self.network,
            "the certificate is for network {}, not {}",
            certificate.metadata.network,
            self.network
        );
        ensure!(
            !certificate.is_chaining_to_itself(),
            "the certificate chains to itself"
        );
        ensure!(
            certificate.try_compute_hash()? == certificate.hash,
            "the certificate hash does not match its content"
        );
        ensure!(
            certificate.protocol_message.compute_hash() == certificate.signed_message,
            "the signed message does not match the protocol message"
        );
        let signed_epoch = certificate
            .protocol_message
            .get_message_part(&ProtocolMessagePartKey::CurrentEpoch);
        ensure!(
            signed_epoch.is_some_and(|epoch| *epoch == certificate.epoch.to_string()),
            "the certificate epoch is not the signed one"
        );
        match &certificate.signature {
            CertificateSignature::GenesisSignature(signature) => {
                self.verify_genesis(certificate, signature)?
            }
            CertificateSignature::MultiSignature(_, signature) => {
                self.verify_link(certificate, signature)?
            }
        }
        Ok(VerifiedCertificate {
            epoch: certificate.epoch,
            aggregate_verification_key: certificate.aggregate_verification_key.clone(),
            protocol_parameters: certificate.metadata.protocol_parameters.clone(),
            protocol_message: certificate.protocol_message.clone(),
        })
    }

    fn verify_genesis(
        &self,
        certificate: &Certificate,
        signature: &GenesisEd25519Signature,
    ) -> anyhow::Result<()> {
        let genesis_vk = VerifyingKey::from_bytes(&self.genesis_vk)?;
        genesis_vk
            .verify_strict(certificate.signed_message.as_bytes(), signature)
            .context("the genesis signature does not verify under the genesis key")?;
        // The signature covers only the protocol message, yet successors in the genesis epoch
        // chain to these fields.
        let (avk_signed, parameters_signed) =
            signed_as_next(&certificate.protocol_message, certificate);
        ensure!(
            avk_signed,
            "the genesis aggregate verification key is not the signed one"
        );
        ensure!(
            parameters_signed,
            "the genesis protocol parameters are not the signed ones"
        );
        Ok(())
    }

    /// Mirrors `MithrilCertificateVerifier::verify_standard_certificate`, cheapest checks first.
    fn verify_link(
        &self,
        certificate: &Certificate,
        signature: &ProtocolMultiSignature,
    ) -> anyhow::Result<()> {
        let previous = self
            .certificates
            .get(&certificate.previous_hash)
            .ok_or_else(|| {
                anyhow!(
                    "the previous certificate {} is not verified",
                    certificate.previous_hash
                )
            })?;
        ensure!(
            !certificate.epoch.has_gap_with(&previous.epoch),
            "the certificate skips an epoch"
        );
        let (avk_chains, parameters_chain) = if previous.epoch == certificate.epoch {
            (
                previous.aggregate_verification_key == certificate.aggregate_verification_key,
                previous.protocol_parameters == certificate.metadata.protocol_parameters,
            )
        } else {
            signed_as_next(&previous.protocol_message, certificate)
        };
        ensure!(avk_chains, "the aggregate verification key does not chain");
        ensure!(parameters_chain, "the protocol parameters do not chain");
        signature
            .verify(
                certificate.signed_message.as_bytes(),
                &certificate.create_aggregate_verification_key(),
                &certificate.metadata.protocol_parameters.clone().into(),
                certificate
                    .ancillary_verifier_data
                    .clone()
                    .map(|data| data.into_inner()),
                None,
            )
            .map_err(|e| anyhow!("the multi-signature does not verify: {e}"))
    }
}

/// Whether `certificate` carries the aggregate verification key and the protocol parameters that
/// `message` signs as the next ones.
fn signed_as_next(message: &ProtocolMessage, certificate: &Certificate) -> (bool, bool) {
    let next = |key| message.get_message_part(&key);
    let avk = next(ProtocolMessagePartKey::NextAggregateVerificationKey)
        .and_then(|avk| {
            ProtocolAggregateVerificationKeyForConcatenation::try_from(avk.as_str()).ok()
        })
        .is_some_and(|avk| avk == certificate.aggregate_verification_key);
    let parameters = next(ProtocolMessagePartKey::NextProtocolParameters)
        .is_some_and(|hash| *hash == certificate.metadata.protocol_parameters.compute_hash());
    (avk, parameters)
}

#[derive(Deserialize)]
struct BlockRangeProofs {
    sub_proofs: Vec<(BlockRange, MKMapProof<BlockRange>)>,
}

/// The last block of the block range whose sub-proof holds `leaf`.
fn last_possible_block(proof_json_hex: &str, leaf: &MKTreeNode) -> anyhow::Result<u64> {
    let json = hex::decode(proof_json_hex.trim())?;
    let proof: BlockRangeProofs = serde_json::from_slice(&json)?;
    proof
        .sub_proofs
        .iter()
        .filter(|(_, sub_proof)| sub_proof.contains(leaf).is_ok())
        .map(|(range, _)| range.end.saturating_sub(1))
        .max()
        .ok_or_else(|| anyhow!("the proof does not place the transaction in a block range"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use charms_client::cardano_tx::original_tx_body_hash_from_raw;
    use ed25519_dalek::SigningKey;
    use mithril_common::{
        AggregateSignatureType, AncillaryProofInput,
        crypto_helper::{GenesisEd25519VerificationKey, MKTreeStoreInMemory, ProtocolClerk},
        entities::{BlockNumber, SignedEntityType},
        test::{
            builder::{CertificateChainBuilder, CertificateChainBuilderContext},
            double::Dummy,
            entities_extensions::CardanoTransactionsSetProofTestExtension,
        },
    };

    const GENESIS_VKEY_FILE: &str = include_str!("../testdata/genesis.vkey");
    const GENESIS_CERTIFICATE: &str = include_str!("../testdata/genesis-certificate.json");
    const GENESIS_CERTIFICATE_HASH: &str =
        "25acfcfe76db231ca9fb394937e9ebde07ba3608cffd51e3a164413bb83bf641";

    /// The last block of the range `[90, 105)`, where the range bound is exact.
    pub(crate) const TX_BLOCK: u64 = 104;

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum ConfirmingInputKind {
        Input,
        ReferenceInput,
        CollateralInput,
    }

    fn encode_cbor_uint(buf: &mut Vec<u8>, value: u64) {
        if value < 24 {
            buf.push(value as u8);
        } else if value <= u8::MAX as u64 {
            buf.push(0x18);
            buf.push(value as u8);
        } else if value <= u16::MAX as u64 {
            buf.push(0x19);
            buf.extend_from_slice(&(value as u16).to_be_bytes());
        } else if value <= u32::MAX as u64 {
            buf.push(0x1a);
            buf.extend_from_slice(&(value as u32).to_be_bytes());
        } else {
            buf.push(0x1b);
            buf.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn encode_tx_input(buf: &mut Vec<u8>, tx_hash: &[u8; 32], index: u64) {
        buf.push(0x82);
        buf.extend_from_slice(&[0x58, 0x20]);
        buf.extend_from_slice(tx_hash);
        encode_cbor_uint(buf, index);
    }

    fn encode_tx_output(buf: &mut Vec<u8>, addr_seed: u8) {
        buf.push(0x82);
        buf.extend_from_slice(&[0x58, 0x1d, 0x61]);
        buf.extend_from_slice(&[addr_seed; 28]);
        encode_cbor_uint(buf, 1_000_000);
    }

    const CBOR_KEY_INPUTS: u8 = 0x00;
    const CBOR_KEY_OUTPUTS: u8 = 0x01;
    const CBOR_KEY_FEE: u8 = 0x02;
    const CBOR_KEY_COLLATERAL_INPUTS: u8 = 0x0d;
    const CBOR_KEY_COLLATERAL_RETURN: u8 = 0x10;
    const CBOR_KEY_REFERENCE_INPUTS: u8 = 0x12;

    /// Minimal valid Cardano CBOR transaction with `num_outputs` regular outputs, optional
    /// `collateral_return` (at ledger index `num_outputs` when invalid), and `is_valid`.
    pub(crate) fn build_cardano_tx(
        num_outputs: usize,
        with_collateral_return: bool,
        is_valid: bool,
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.push(0x84);
        let map_len = 3 + usize::from(with_collateral_return);
        raw.push(0xa0 + map_len as u8);
        raw.push(CBOR_KEY_INPUTS);
        raw.push(0x81);
        encode_tx_input(&mut raw, &[0x41; 32], 0);
        raw.push(CBOR_KEY_OUTPUTS);
        raw.push(0x80 + num_outputs as u8);
        for i in 0..num_outputs {
            encode_tx_output(&mut raw, 0x51 + i as u8);
        }
        raw.push(CBOR_KEY_FEE);
        encode_cbor_uint(&mut raw, 200_000);
        if with_collateral_return {
            raw.push(CBOR_KEY_COLLATERAL_RETURN);
            encode_tx_output(&mut raw, 0x5f);
        }
        raw.push(0xa0);
        raw.push(if is_valid { 0xf5 } else { 0xf4 });
        raw.push(0xf6);
        raw
    }

    /// Minimal valid Cardano CBOR transaction referencing `(target_hash, index)` in `kind`.
    pub(crate) fn build_confirming_tx(
        target_hash: [u8; 32],
        index: u64,
        kind: ConfirmingInputKind,
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.push(0x84);
        let map_len = match kind {
            ConfirmingInputKind::Input => 3u8,
            ConfirmingInputKind::ReferenceInput | ConfirmingInputKind::CollateralInput => 4u8,
        };
        raw.push(0xa0 + map_len);
        raw.push(CBOR_KEY_INPUTS);
        raw.push(0x81);
        match kind {
            ConfirmingInputKind::Input => encode_tx_input(&mut raw, &target_hash, index),
            ConfirmingInputKind::ReferenceInput | ConfirmingInputKind::CollateralInput => {
                encode_tx_input(&mut raw, &[0x77; 32], 0)
            }
        }
        raw.push(CBOR_KEY_OUTPUTS);
        raw.push(0x81);
        encode_tx_output(&mut raw, 0x61);
        raw.push(CBOR_KEY_FEE);
        encode_cbor_uint(&mut raw, 200_000);
        match kind {
            ConfirmingInputKind::Input => {}
            ConfirmingInputKind::CollateralInput => {
                raw.push(CBOR_KEY_COLLATERAL_INPUTS);
                raw.push(0x81);
                encode_tx_input(&mut raw, &target_hash, index);
            }
            ConfirmingInputKind::ReferenceInput => {
                raw.push(CBOR_KEY_REFERENCE_INPUTS);
                raw.push(0x81);
                encode_tx_input(&mut raw, &target_hash, index);
            }
        }
        raw.push(0xa0);
        raw.push(0xf5);
        raw.push(0xf6);
        raw
    }

    pub(crate) fn sample_t1() -> Vec<u8> {
        build_cardano_tx(1, true, true)
    }

    pub(crate) fn sample_t2() -> Vec<u8> {
        build_confirming_tx(tx_body_hash(), 0, ConfirmingInputKind::Input)
    }

    pub(crate) struct Fixture {
        pub(crate) genesis_vk: [u8; 32],
        /// Genesis first, the Cardano transactions certificate last.
        pub(crate) certificates: Vec<Certificate>,
        pub(crate) proof: CardanoTransactionsProofsMessage,
    }

    pub(crate) fn fixture(network: &str, latest_block: u64) -> Fixture {
        fixture_with_txs(
            network,
            &[
                (TX_BLOCK, tx_body_hash()),
                (TX_BLOCK, original_tx_body_hash_from_raw(&sample_t2()).unwrap()),
            ],
            latest_block,
        )
    }

    /// A chain of four certificates over three epochs whose tip certifies a transactions set
    /// holding every `(block, tx_hash)` in `txs`, with `latest_block` as the latest block.
    pub(crate) fn fixture_with_txs(
        network: &str,
        txs: &[(u64, [u8; 32])],
        latest_block: u64,
    ) -> Fixture {
        let mut leaves = vec![(BlockNumber(12), "an-earlier-transaction".to_string())];
        for (block, hash) in txs {
            leaves.push((BlockNumber(*block), hex::encode(hash)));
        }
        leaves.push((BlockNumber(TX_BLOCK), "a-neighbour".to_string()));
        leaves.push((BlockNumber(130), "a-later-transaction".to_string()));
        let set_proof =
            CardanoTransactionsSetProof::from_leaves::<MKTreeStoreInMemory>(&leaves).unwrap();
        // The builder only takes `'static` processors.
        let network: &'static str = network.to_string().leak();
        let merkle_root: &'static str = set_proof.merkle_root().leak();
        let chain = CertificateChainBuilder::new()
            .with_total_certificates(4)
            .with_certificates_per_epoch(2)
            .with_genesis_certificate_processor(&move |mut certificate, _, _| {
                certificate.metadata.network = network.to_string();
                certificate
            })
            .with_standard_certificate_processor(&move |mut certificate, context| {
                certificate.metadata.network = network.to_string();
                if context.is_last_certificate() {
                    certify_transactions(certificate, context, merkle_root, latest_block)
                } else {
                    certificate
                }
            })
            .build();
        let proof = CardanoTransactionsProofsMessage::new(
            &chain.latest_certificate().hash,
            vec![set_proof.try_into().unwrap()],
            vec![],
            BlockNumber(latest_block),
        );
        Fixture {
            genesis_vk: chain
                .genesis_verifier
                .to_ed25519_verification_key()
                .to_bytes(),
            certificates: chain.reversed_chain(),
            proof,
        }
    }

    fn fixture_at(network: &str, tx_block: u64, latest_block: u64) -> Fixture {
        fixture_with_txs(network, &[(tx_block, tx_body_hash())], latest_block)
    }

    fn transactions_set_proof(tx_block: u64, neighbour: &str) -> CardanoTransactionsSetProof {
        CardanoTransactionsSetProof::from_leaves::<MKTreeStoreInMemory>(&[
            (BlockNumber(12), "an-earlier-transaction".to_string()),
            (BlockNumber(tx_block), hex::encode(tx_body_hash())),
            (BlockNumber(tx_block), neighbour.to_string()),
            (BlockNumber(130), "a-later-transaction".to_string()),
        ])
        .unwrap()
    }

    fn certify_transactions(
        mut certificate: Certificate,
        context: &CertificateChainBuilderContext,
        merkle_root: &str,
        latest_block: u64,
    ) -> Certificate {
        let mut message = context.compute_protocol_message_seed();
        message.set_message_part(
            ProtocolMessagePartKey::CardanoTransactionsMerkleRoot,
            merkle_root.to_string(),
        );
        message.set_message_part(
            ProtocolMessagePartKey::LatestBlockNumber,
            latest_block.to_string(),
        );
        certificate.signed_message = message.compute_hash();
        certificate.protocol_message = message;
        let signers = context.fixture.signers_fixture();
        let signatures = signers
            .iter()
            .filter_map(|s| {
                s.protocol_signer
                    .sign(certificate.signed_message.as_bytes())
            })
            .collect::<Vec<_>>();
        let (multi_signature, _) =
            ProtocolClerk::new_clerk_from_signer(&signers[0].protocol_signer)
                .aggregate_signatures_with_type(
                    &signatures,
                    certificate.signed_message.as_bytes(),
                    AggregateSignatureType::Concatenation,
                    AncillaryProofInput::dummy(),
                )
                .unwrap();
        certificate.signature = CertificateSignature::MultiSignature(
            SignedEntityType::CardanoTransactions(context.epoch, BlockNumber(latest_block)),
            multi_signature.into(),
        );
        certificate
    }

    pub(crate) fn tx_body_hash() -> [u8; 32] {
        original_tx_body_hash_from_raw(&sample_t1()).unwrap()
    }

    fn verify(f: &Fixture, min_depth: u64) -> anyhow::Result<()> {
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        chain.extend(&f.certificates)?;
        chain.verify_transaction(&tx_body_hash(), &f.proof, min_depth)
    }

    #[test]
    fn the_pinned_genesis_key_is_the_official_mainnet_key() {
        assert_eq!(
            decode_genesis_vkey_file(GENESIS_VKEY_FILE).unwrap(),
            MITHRIL_GENESIS_VK
        );
        let mithril_decoded = GenesisEd25519VerificationKey::from_json_hex(GENESIS_VKEY_FILE);
        assert_eq!(mithril_decoded.unwrap().to_bytes(), MITHRIL_GENESIS_VK);
    }

    #[test]
    fn the_mainnet_genesis_certificate_verifies() {
        let certificate = parse_certificate(GENESIS_CERTIFICATE).unwrap();
        assert_eq!(certificate.hash, GENESIS_CERTIFICATE_HASH);
        assert_eq!(certificate.epoch, Epoch(539));
        let mut chain = VerifiedChain::new(MITHRIL_GENESIS_VK, MITHRIL_NETWORK);
        chain.extend(&[certificate]).unwrap();
        assert!(chain.contains(GENESIS_CERTIFICATE_HASH));
    }

    #[test]
    fn another_genesis_key_rejects_the_mainnet_genesis_certificate() {
        let certificate = parse_certificate(GENESIS_CERTIFICATE).unwrap();
        let other_key = SigningKey::from_bytes(&[0x3c; 32])
            .verifying_key()
            .to_bytes();
        let mut chain = VerifiedChain::new(other_key, MITHRIL_NETWORK);
        let err = chain.extend(&[certificate]).unwrap_err();
        assert!(format!("{err:#}").contains("genesis signature"), "{err:#}");
        assert!(!chain.contains(GENESIS_CERTIFICATE_HASH));
    }

    #[test]
    fn the_mainnet_genesis_certificate_is_not_a_preprod_certificate() {
        let certificate = parse_certificate(GENESIS_CERTIFICATE).unwrap();
        let mut chain = VerifiedChain::new(MITHRIL_GENESIS_VK, "preprod");
        let err = chain.extend(&[certificate]).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("network mainnet, not preprod"), "{err}");
    }

    #[test]
    fn a_mainnet_genesis_certificate_with_another_key_is_rejected() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut certificate = parse_certificate(GENESIS_CERTIFICATE).unwrap();
        certificate.aggregate_verification_key =
            f.certificates[1].aggregate_verification_key.clone();
        certificate.hash = certificate.try_compute_hash().unwrap();
        let mut chain = VerifiedChain::new(MITHRIL_GENESIS_VK, MITHRIL_NETWORK);
        let err = chain.extend(&[certificate]).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.ends_with("the genesis aggregate verification key is not the signed one"),
            "{err}"
        );
    }

    #[test]
    fn a_transaction_the_minimum_depth_deep_or_deeper_is_final() {
        let depth = MIN_CARDANO_FINALITY_DEPTH;
        verify(&fixture(MITHRIL_NETWORK, TX_BLOCK + depth), depth).unwrap();
        verify(&fixture(MITHRIL_NETWORK, TX_BLOCK + depth + 50), depth).unwrap();
    }

    #[test]
    fn a_transaction_one_block_short_of_the_minimum_depth_is_not_final() {
        let depth = MIN_CARDANO_FINALITY_DEPTH;
        let err = verify(&fixture(MITHRIL_NETWORK, TX_BLOCK + depth - 1), depth).unwrap_err();
        assert_eq!(err.to_string(), "the transaction is not 180 blocks deep");
    }

    #[test]
    fn the_depth_counts_from_the_last_block_of_the_range() {
        let depth = MIN_CARDANO_FINALITY_DEPTH;
        let f = fixture_at(MITHRIL_NETWORK, 95, 95 + depth);
        let err = verify(&f, depth).unwrap_err();
        assert_eq!(err.to_string(), "the transaction is not 180 blocks deep");
    }

    #[test]
    fn a_chain_under_another_genesis_key_is_rejected() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut chain = VerifiedChain::new(MITHRIL_GENESIS_VK, MITHRIL_NETWORK);
        let err = chain.extend(&f.certificates).unwrap_err();
        assert!(format!("{err:#}").contains("genesis signature"), "{err:#}");
        let err = chain
            .verify_transaction(&tx_body_hash(), &f.proof, 0)
            .unwrap_err();
        assert!(err.to_string().ends_with("is not verified"), "{err}");
    }

    #[test]
    fn a_preprod_chain_is_rejected() {
        let f = fixture("preprod", TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let err = verify(&f, MIN_CARDANO_FINALITY_DEPTH).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("network preprod, not mainnet"), "{err}");
    }

    #[test]
    fn a_certificate_without_its_predecessor_is_rejected() {
        let mut f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        f.certificates.remove(1);
        let err = verify(&f, MIN_CARDANO_FINALITY_DEPTH).unwrap_err();
        assert!(format!("{err:#}").contains("is not verified"), "{err:#}");
    }

    #[test]
    fn a_tip_its_signers_did_not_sign_is_rejected() {
        let mut f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let tip = f.certificates.last_mut().unwrap();
        tip.protocol_message.set_message_part(
            ProtocolMessagePartKey::LatestBlockNumber,
            (TX_BLOCK + 10 * MIN_CARDANO_FINALITY_DEPTH).to_string(),
        );
        tip.signed_message = tip.protocol_message.compute_hash();
        tip.hash = tip.try_compute_hash().unwrap();
        f.proof.certificate_hash = tip.hash.clone();
        let err = verify(&f, MIN_CARDANO_FINALITY_DEPTH).unwrap_err();
        assert!(format!("{err:#}").contains("multi-signature"), "{err:#}");
    }

    #[test]
    fn a_merkle_proof_for_another_transactions_set_is_rejected() {
        let mut f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let other_set = transactions_set_proof(TX_BLOCK, "another-neighbour");
        f.proof.certified_transactions = vec![other_set.try_into().unwrap()];
        let err = verify(&f, MIN_CARDANO_FINALITY_DEPTH).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid Merkle proof: its root is not the certified one"
        );
    }

    #[test]
    fn a_proof_without_the_transaction_is_rejected() {
        let mut f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let tx_hash = hex::encode(tx_body_hash());
        f.proof.certified_transactions[0]
            .transactions_hashes
            .retain(|hash| *hash != tx_hash);
        let err = verify(&f, MIN_CARDANO_FINALITY_DEPTH).unwrap_err();
        let err = err.to_string();
        assert!(err.starts_with("the proof does not certify"), "{err}");
    }

    #[test]
    fn the_chain_extends_across_calls_and_drops_old_epochs() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        chain.extend(&f.certificates[..3]).unwrap();
        assert!(chain.contains(&f.certificates[0].hash));
        chain.extend(&f.certificates[3..]).unwrap();
        assert!(!chain.contains(&f.certificates[0].hash));
        chain
            .verify_transaction(&tx_body_hash(), &f.proof, MIN_CARDANO_FINALITY_DEPTH)
            .unwrap();
    }

    #[test]
    fn snapshot_json_roundtrips_and_rejects_invariant_violations() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        chain.extend(&f.certificates).unwrap();

        let bytes = chain.encode_snapshot_json().unwrap();
        let restored =
            VerifiedChain::decode_snapshot_json(&bytes, f.genesis_vk, MITHRIL_NETWORK).unwrap();
        assert_eq!(restored.len(), 3);
        restored
            .verify_transaction(&tx_body_hash(), &f.proof, MIN_CARDANO_FINALITY_DEPTH)
            .unwrap();

        // Unknown top-level field is rejected (`deny_unknown_fields`).
        let mut with_extra: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        with_extra["unexpected"] = serde_json::json!(true);
        assert!(
            VerifiedChain::decode_snapshot_json(
                &serde_json::to_vec(&with_extra).unwrap(),
                f.genesis_vk,
                MITHRIL_NETWORK,
            )
            .is_err()
        );

        // Out-of-range `phi_f` is rejected before any `U8F24::from_num` conversion.
        let mut bad_phi: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let first_hash = f.certificates[1].hash.clone();
        bad_phi["certificates"][&first_hash]["protocol_parameters"]["phi_f"] =
            serde_json::json!(500.0);
        assert!(
            VerifiedChain::decode_snapshot_json(
                &serde_json::to_vec(&bad_phi).unwrap(),
                f.genesis_vk,
                MITHRIL_NETWORK,
            )
            .is_err()
        );

        // Certificate spanning >2 epochs is rejected.
        let mut epoch_gap: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        epoch_gap["certificates"][&first_hash]["epoch"] = serde_json::json!(1);
        epoch_gap["certificates"][&first_hash]["protocol_message"]["message_parts"]["current_epoch"] =
            serde_json::json!("1");
        assert!(
            VerifiedChain::decode_snapshot_json(
                &serde_json::to_vec(&epoch_gap).unwrap(),
                f.genesis_vk,
                MITHRIL_NETWORK,
            )
            .is_err()
        );

        // Mismatch between `epoch` and `protocol_message.current_epoch` is rejected.
        let mut epoch_mismatch: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        epoch_mismatch["certificates"][&first_hash]["protocol_message"]["message_parts"]["current_epoch"] =
            serde_json::json!("999");
        assert!(
            VerifiedChain::decode_snapshot_json(
                &serde_json::to_vec(&epoch_mismatch).unwrap(),
                f.genesis_vk,
                MITHRIL_NETWORK,
            )
            .is_err()
        );

        // Empty certificate hash key is rejected.
        let mut empty_key: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let entry = empty_key["certificates"][&first_hash].clone();
        empty_key["certificates"]
            .as_object_mut()
            .unwrap()
            .insert(String::new(), entry);
        assert!(
            VerifiedChain::decode_snapshot_json(
                &serde_json::to_vec(&empty_key).unwrap(),
                f.genesis_vk,
                MITHRIL_NETWORK,
            )
            .is_err()
        );
    }
}
