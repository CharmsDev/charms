//! Verifier for the SP1 gnark Groth16 (BN254) proofs of released spell versions V0..=V15.
//!
//! Version 16 proofs are Falcon-1024 signatures and are not verified here.

use crate::{CURRENT_VERSION, V11, V13, tx::groth16_vk};
use anyhow::{anyhow, bail, ensure};
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInt, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey, prepare_verifying_key};
use hex_literal::hex;
use sha2::{Digest, Sha256};

const VK_HASH_PREFIX_LENGTH: usize = 4;
const GNARK_PROOF_LENGTH: usize = 256;

/// `VK_ROOT_BYTES` from `sp1-verifier-legacy` 6.0.2: spell versions V12 and V13.
pub const SP1_V6_0_VK_ROOT: [u8; 32] =
    hex!("008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670");

/// `VK_ROOT_BYTES` from `sp1-verifier` 6.2.0: spell versions V14 and V15.
pub const SP1_V6_2_VK_ROOT: [u8; 32] =
    hex!("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352");

const FLAG_MASK: u8 = 0b11 << 6;
const FLAG_SMALLEST_Y: u8 = 0b10 << 6;
const FLAG_LARGEST_Y: u8 = 0b11 << 6;

/// SP1's public-values digest: SHA-256 truncated to 253 bits so it fits the BN254 scalar field.
pub fn hash_public_inputs_bn254(public_values: &[u8]) -> [u8; 32] {
    let mut digest: [u8; 32] = Sha256::digest(public_values).into();
    digest[0] &= 0x1f;
    digest
}

/// Verify a released (V0..=V15) spell proof: a 4-byte Groth16 VK hash prefix, then either the
/// gnark v5 proof (V0..=V11) or exit code, VK root, nonce and the gnark v6 proof (V12..=V15).
pub fn verify_snark_proof(
    proof: &[u8],
    public_values: &[u8],
    sp1_vkey_hash: &[u8; 32],
    spell_version: u32,
) -> anyhow::Result<()> {
    ensure!(
        spell_version < CURRENT_VERSION,
        "spell version {spell_version} is not proven with Groth16"
    );
    verify_under_vk(
        groth16_vk(spell_version)?,
        proof,
        public_values,
        sp1_vkey_hash,
        spell_version,
    )
}

fn verify_under_vk(
    groth16_vk: &[u8],
    proof: &[u8],
    public_values: &[u8],
    sp1_vkey_hash: &[u8; 32],
    spell_version: u32,
) -> anyhow::Result<()> {
    ensure!(
        proof.len() >= VK_HASH_PREFIX_LENGTH,
        "could not verify spell proof: invalid proof"
    );
    let (vk_hash_prefix, proof) = proof.split_at(VK_HASH_PREFIX_LENGTH);
    ensure!(
        Sha256::digest(groth16_vk)[..VK_HASH_PREFIX_LENGTH] == *vk_hash_prefix,
        "could not verify spell proof: groth16 vkey hash mismatch"
    );
    let vk = parse_verifying_key(groth16_vk)?;
    let pv_hash = hash_public_inputs_bn254(public_values);

    let (gnark_proof, inputs) = match spell_version {
        v if v <= V11 => (proof, vec![*sp1_vkey_hash, pv_hash]),
        v => {
            let expected_vk_root = match v <= V13 {
                true => SP1_V6_0_VK_ROOT,
                false => SP1_V6_2_VK_ROOT,
            };
            ensure!(
                proof.len() >= 96,
                "could not verify spell proof: invalid proof"
            );
            let (header, gnark_proof) = proof.split_at(96);
            let exit_code: [u8; 32] = header[..32].try_into()?;
            let vk_root: [u8; 32] = header[32..64].try_into()?;
            let nonce: [u8; 32] = header[64..].try_into()?;
            ensure!(
                exit_code == [0u8; 32],
                "could not verify spell proof: exit code mismatch"
            );
            ensure!(
                vk_root == expected_vk_root,
                "could not verify spell proof: vkey root mismatch"
            );
            (
                gnark_proof,
                vec![*sp1_vkey_hash, pv_hash, exit_code, vk_root, nonce],
            )
        }
    };

    let proof = parse_proof(gnark_proof)?;
    let inputs = inputs
        .iter()
        .map(scalar)
        .collect::<anyhow::Result<Vec<_>>>()?;
    ensure!(
        vk.gamma_abc_g1.len() == inputs.len() + 1,
        "could not verify spell proof: public input count mismatch"
    );
    let pvk: PreparedVerifyingKey<Bn254> = prepare_verifying_key(&vk);
    let ok = Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs)
        .map_err(|e| anyhow!("could not verify spell proof: {e:?}"))?;
    ensure!(ok, "could not verify spell proof: pairing check failed");
    Ok(())
}

fn be_bigint(bytes: &[u8; 32]) -> BigInt<4> {
    let limb =
        |i: usize| u64::from_be_bytes(bytes[32 - 8 * (i + 1)..32 - 8 * i].try_into().unwrap());
    BigInt::new([limb(0), limb(1), limb(2), limb(3)])
}

fn scalar(bytes: &[u8; 32]) -> anyhow::Result<Fr> {
    Fr::from_bigint(be_bigint(bytes)).ok_or_else(|| anyhow!("non-canonical scalar field element"))
}

fn fq(bytes: &[u8]) -> anyhow::Result<Fq> {
    let bytes: &[u8; 32] = bytes.try_into()?;
    Fq::from_bigint(be_bigint(bytes)).ok_or_else(|| anyhow!("non-canonical base field element"))
}

fn checked_g1(p: G1Affine) -> anyhow::Result<G1Affine> {
    ensure!(
        p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve(),
        "invalid G1 point"
    );
    Ok(p)
}

fn checked_g2(p: G2Affine) -> anyhow::Result<G2Affine> {
    ensure!(
        p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve(),
        "invalid G2 point"
    );
    Ok(p)
}

/// gnark uncompressed G1: `x || y`, big-endian. The all-zero encoding is not on the curve.
fn g1_uncompressed(buf: &[u8]) -> anyhow::Result<G1Affine> {
    ensure!(buf.len() == 64, "invalid G1 length");
    checked_g1(G1Affine::new_unchecked(fq(&buf[..32])?, fq(&buf[32..])?))
}

/// gnark uncompressed G2: `x.c1 || x.c0 || y.c1 || y.c0`, big-endian.
fn g2_uncompressed(buf: &[u8]) -> anyhow::Result<G2Affine> {
    ensure!(buf.len() == 128, "invalid G2 length");
    let x = Fq2::new(fq(&buf[32..64])?, fq(&buf[..32])?);
    let y = Fq2::new(fq(&buf[96..])?, fq(&buf[64..96])?);
    checked_g2(G2Affine::new_unchecked(x, y))
}

/// Split the gnark compression flag off the first 32-byte limb; reject infinity and the
/// uncompressed flag.
fn compressed_x(buf: &[u8]) -> anyhow::Result<(u8, [u8; 32])> {
    let mut x: [u8; 32] = buf[..32].try_into()?;
    let flag = x[0] & FLAG_MASK;
    ensure!(
        flag == FLAG_SMALLEST_Y || flag == FLAG_LARGEST_Y,
        "unsupported compressed point flag"
    );
    x[0] &= !FLAG_MASK;
    Ok((flag, x))
}

fn g1_compressed(buf: &[u8]) -> anyhow::Result<G1Affine> {
    let (flag, x) = compressed_x(buf)?;
    let x = fq(&x)?;
    let (smallest, largest) =
        G1Affine::get_ys_from_x_unchecked(x).ok_or_else(|| anyhow!("G1 x not on curve"))?;
    let y = match flag {
        FLAG_SMALLEST_Y => smallest,
        _ => largest,
    };
    checked_g1(G1Affine::new_unchecked(x, y))
}

/// gnark compressed G2: flagged `x.c1 || x.c0`; y order compares `c1` first, as ark does.
fn g2_compressed(buf: &[u8]) -> anyhow::Result<G2Affine> {
    ensure!(buf.len() == 64, "invalid compressed G2 length");
    let (flag, x1) = compressed_x(buf)?;
    let x = Fq2::new(fq(&buf[32..])?, fq(&x1)?);
    let (smallest, largest) =
        G2Affine::get_ys_from_x_unchecked(x).ok_or_else(|| anyhow!("G2 x not on curve"))?;
    let y = match flag {
        FLAG_SMALLEST_Y => smallest,
        _ => largest,
    };
    checked_g2(G2Affine::new_unchecked(x, y))
}

fn parse_proof(buf: &[u8]) -> anyhow::Result<Proof<Bn254>> {
    ensure!(
        buf.len() == GNARK_PROOF_LENGTH,
        "could not verify spell proof: invalid gnark proof length"
    );
    Ok(Proof {
        a: g1_uncompressed(&buf[..64])?,
        b: g2_uncompressed(&buf[64..192])?,
        c: g1_uncompressed(&buf[192..])?,
    })
}

/// gnark VK layout: alpha G1 [0..32], beta G1 [32..64] (unused), beta G2 [64..128],
/// gamma G2 [128..192], delta G1 [192..224] (unused), delta G2 [224..288], then a big-endian
/// `u32` count of compressed `K` G1 points.
fn parse_verifying_key(buf: &[u8]) -> anyhow::Result<VerifyingKey<Bn254>> {
    if buf.len() < 292 {
        bail!("invalid groth16 vk length");
    }
    let num_k = u32::from_be_bytes(buf[288..292].try_into()?) as usize;
    let k_end = num_k
        .checked_mul(32)
        .and_then(|n| n.checked_add(292))
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| anyhow!("invalid groth16 vk length"))?;
    Ok(VerifyingKey {
        alpha_g1: g1_compressed(&buf[..32])?,
        beta_g2: g2_compressed(&buf[64..128])?,
        gamma_g2: g2_compressed(&buf[128..192])?,
        delta_g2: g2_compressed(&buf[224..288])?,
        gamma_abc_g1: buf[292..k_end]
            .chunks_exact(32)
            .map(g1_compressed)
            .collect::<anyhow::Result<_>>()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NormalizedSpell, V0, V0_SPELL_VK, V1, V1_SPELL_VK, V2, V3, V4, V6, V7, V8, V9, V10, V11,
        V12, V13, V14, V15, V16, cardano_tx,
        tx::{
            EnchantedTx, Tx, UnsupportedSpellVersion, V0_GROTH16_VK_BYTES, VerificationPins,
            spell_vk, test_falcon, to_serialized_pv, verify_spell_proof,
        },
    };
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, Field};

    struct Vector {
        program_vk: [u8; 32],
        proof: Vec<u8>,
        public_values: Vec<u8>,
    }

    fn v15_vector() -> Vector {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../ethereum/test/vectors/v15-proof.json"))
                .unwrap();
        let bytes =
            |key: &str| hex::decode(json[key].as_str().unwrap().trim_start_matches("0x")).unwrap();
        assert_eq!(json["version"], 15);
        Vector {
            program_vk: bytes("programVKey").try_into().unwrap(),
            proof: bytes("proof"),
            public_values: bytes("publicValues"),
        }
    }

    #[test]
    fn real_v15_proof_verifies() {
        let v = v15_vector();
        verify_snark_proof(&v.proof, &v.public_values, &v.program_vk, V15).unwrap();
    }

    #[test]
    fn every_released_groth16_vk_parses() {
        for version in [V0, V1, V4, V12, V14] {
            let vk = parse_verifying_key(groth16_vk(version).unwrap()).unwrap();
            let expected_inputs = if version <= V11 { 2 } else { 5 };
            assert_eq!(vk.gamma_abc_g1.len(), expected_inputs + 1, "v{version}");
        }
    }

    #[test]
    fn flipped_proof_byte_fails() {
        let v = v15_vector();
        for i in [VK_HASH_PREFIX_LENGTH + 96 + 10, v.proof.len() - 1] {
            let mut proof = v.proof.clone();
            proof[i] ^= 1;
            assert!(verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).is_err());
        }
    }

    #[test]
    fn wrong_vk_fails() {
        let v = v15_vector();
        let mut program_vk = v.program_vk;
        program_vk[31] ^= 1;
        assert!(verify_snark_proof(&v.proof, &v.public_values, &program_vk, V15).is_err());
        assert!(verify_snark_proof(&v.proof, &v.public_values, &v.program_vk, V12).is_err());
    }

    #[test]
    fn wrong_public_values_fail() {
        let v = v15_vector();
        let mut public_values = v.public_values.clone();
        *public_values.last_mut().unwrap() ^= 1;
        assert!(verify_snark_proof(&v.proof, &public_values, &v.program_vk, V15).is_err());
    }

    #[test]
    fn v16_is_never_groth16() {
        let v = v15_vector();
        let err = verify_snark_proof(&v.proof, &v.public_values, &v.program_vk, V16).unwrap_err();
        assert!(err.to_string().contains("not proven with Groth16"), "{err}");
        assert_eq!(
            groth16_vk(V16)
                .unwrap_err()
                .downcast_ref::<UnsupportedSpellVersion>(),
            Some(&UnsupportedSpellVersion(V16))
        );
    }

    #[test]
    fn nonzero_exit_code_and_wrong_vk_root_fail() {
        let v = v15_vector();
        let mut proof = v.proof.clone();
        proof[VK_HASH_PREFIX_LENGTH + 31] = 1;
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("exit code"), "{err}");

        let mut proof = v.proof.clone();
        proof[VK_HASH_PREFIX_LENGTH + 63] ^= 1;
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("vkey root"), "{err}");

        let mut proof = v.proof.clone();
        proof[0] ^= 1;
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("groth16 vkey hash"), "{err}");
    }

    #[test]
    fn non_canonical_field_elements_are_rejected() {
        let v = v15_vector();
        let mut proof = v.proof.clone();
        let modulus = hex!("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
        proof[VK_HASH_PREFIX_LENGTH + 96..VK_HASH_PREFIX_LENGTH + 128].copy_from_slice(&modulus);
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("non-canonical"), "{err}");

        let fr_modulus = hex!("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
        assert!(scalar(&fr_modulus).is_err());
    }

    #[test]
    fn off_curve_points_are_rejected() {
        let v = v15_vector();
        let mut proof = v.proof.clone();
        let i = VK_HASH_PREFIX_LENGTH + 96 + 63;
        proof[i] = proof[i].wrapping_add(1);
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("invalid G1 point"), "{err}");
    }

    #[test]
    fn public_values_hash_is_masked() {
        assert_eq!(hash_public_inputs_bn254(b"")[0] & 0xe0, 0);
    }

    struct Released {
        spell: NormalizedSpell,
        program_vk: [u8; 32],
        proof: Vec<u8>,
    }

    impl Released {
        fn public_values(&self) -> Vec<u8> {
            to_serialized_pv(
                self.spell.version,
                &self.program_vk,
                crate::tx::Chain::Bitcoin,
                &self.spell,
            )
        }
    }

    fn released(json: &str) -> (Tx, Released) {
        let tx: Tx = serde_json::from_str(json).unwrap();
        let (spell, proof) = match &tx {
            Tx::Bitcoin(btc) => (
                btc.spell_for_display().unwrap(),
                btc.parse_spell_and_proof().unwrap().1,
            ),
            Tx::Cardano(ada) => (
                ada.spell_for_display().unwrap(),
                cardano_tx::decode_carried(ada.inner()).unwrap().1,
            ),
            _ => unreachable!(),
        };
        let program_vk = *spell_vk(spell.version, &[0; 32]).unwrap();
        let released = Released {
            spell,
            program_vk,
            proof,
        };
        (tx, released)
    }

    fn released_v8_and_v10() -> [(Tx, Released); 2] {
        [
            released(include_str!("../testdata/bitcoin-v8-tx.json")),
            released(include_str!("../testdata/cardano-v10-tx.json")),
        ]
    }

    #[test]
    fn released_gnark_v5_spells_verify() {
        for ((tx, r), version) in released_v8_and_v10().into_iter().zip([V8, V10]) {
            let spell = tx
                .extract_and_verify_spell_with_pins(&[0; 32], &VerificationPins::default())
                .unwrap();
            assert_eq!(spell.version, version);
            assert_eq!(spell, r.spell);
            verify_snark_proof(&r.proof, &r.public_values(), &r.program_vk, version).unwrap();
        }
    }

    #[test]
    fn real_pre_v16_transactions_verify() {
        let fixtures = [
            (
                include_str!("../testdata/pre-v16/bitcoin-v1-testnet4.json"),
                V1,
            ),
            (
                include_str!("../testdata/pre-v16/bitcoin-v2-testnet4.json"),
                V2,
            ),
            (include_str!("../testdata/pre-v16/bitcoin-v3.json"), V3),
            (include_str!("../testdata/pre-v16/bitcoin-v4.json"), V4),
            (include_str!("../testdata/pre-v16/bitcoin-v6.json"), V6),
            (include_str!("../testdata/pre-v16/bitcoin-v7.json"), V7),
            (include_str!("../testdata/bitcoin-v8-tx.json"), V8),
            (include_str!("../testdata/pre-v16/bitcoin-v9.json"), V9),
            (include_str!("../testdata/pre-v16/bitcoin-v10.json"), V10),
            (include_str!("../testdata/pre-v16/bitcoin-v11.json"), V11),
            (include_str!("../testdata/pre-v16/bitcoin-v12.json"), V12),
            (include_str!("../testdata/pre-v16/bitcoin-v13.json"), V13),
            (include_str!("../testdata/pre-v16/bitcoin-v14.json"), V14),
            (include_str!("../testdata/pre-v16/bitcoin-v15.json"), V15),
        ];
        for (json, version) in fixtures {
            let (tx, released) = released(json);
            let spell = tx.extract_and_verify_spell(&[0; 32]).unwrap();
            assert_eq!(spell.version, version);
            assert_eq!(spell, released.spell);
            verify_snark_proof(
                &released.proof,
                &released.public_values(),
                &released.program_vk,
                version,
            )
            .unwrap();
        }
    }

    #[test]
    fn a_flipped_byte_in_a_released_gnark_v5_proof_fails() {
        for (_, r) in released_v8_and_v10() {
            let public_values = r.public_values();
            let a = VK_HASH_PREFIX_LENGTH;
            for i in [0, a + 31, a + 64 + 100, a + 192 + 10, r.proof.len() - 1] {
                let mut proof = r.proof.clone();
                proof[i] ^= 1;
                assert!(
                    verify_snark_proof(&proof, &public_values, &r.program_vk, r.spell.version)
                        .is_err(),
                    "byte {i}"
                );
            }
        }
    }

    #[test]
    fn altered_public_values_fail_a_released_gnark_v5_proof() {
        for (_, r) in released_v8_and_v10() {
            let version = r.spell.version;
            let mut flipped = r.public_values();
            *flipped.last_mut().unwrap() ^= 1;
            let mut extra_output = r.spell.clone();
            extra_output.tx.outs.push(Default::default());
            for public_values in [
                flipped,
                to_serialized_pv(
                    version,
                    &r.program_vk,
                    crate::tx::Chain::Bitcoin,
                    &extra_output,
                ),
                to_serialized_pv(V0, &r.program_vk, crate::tx::Chain::Bitcoin, &r.spell),
                to_serialized_pv(V15, &r.program_vk, crate::tx::Chain::Bitcoin, &r.spell),
            ] {
                let err = verify_snark_proof(&r.proof, &public_values, &r.program_vk, version)
                    .unwrap_err();
                assert!(err.to_string().contains("pairing check failed"), "{err}");
            }

            let mut other_program = r.program_vk;
            other_program[31] ^= 1;
            assert!(
                verify_snark_proof(&r.proof, &r.public_values(), &other_program, version).is_err()
            );
        }
    }

    #[test]
    fn a_released_gnark_v5_proof_is_neither_a_v12_nor_a_v16_proof() {
        for (_, r) in released_v8_and_v10() {
            let public_values = r.public_values();

            let err = verify_snark_proof(&r.proof, &public_values, &r.program_vk, V12).unwrap_err();
            assert!(err.to_string().contains("groth16 vkey hash"), "{err}");
            let own_vk = groth16_vk(r.spell.version).unwrap();
            let err =
                verify_under_vk(own_vk, &r.proof, &public_values, &r.program_vk, V12).unwrap_err();
            assert!(err.to_string().contains("exit code"), "{err}");

            let err = verify_snark_proof(&r.proof, &public_values, &r.program_vk, V16).unwrap_err();
            assert!(err.to_string().contains("not proven with Groth16"), "{err}");
            let falcon = Some(test_falcon::keypair().1.as_slice());
            let err = verify_spell_proof(&r.proof, &public_values, &r.program_vk, V16, falcon)
                .unwrap_err();
            assert!(err.to_string().contains("v16 spell proof must be"), "{err}");
        }
    }

    fn fq_bytes(x: Fq) -> Vec<u8> {
        x.into_bigint().to_bytes_be()
    }

    fn y_flag(is_smallest: bool) -> u8 {
        match is_smallest {
            true => FLAG_SMALLEST_Y,
            false => FLAG_LARGEST_Y,
        }
    }

    fn g1_compressed_bytes(p: G1Affine) -> Vec<u8> {
        let (smallest, _) = G1Affine::get_ys_from_x_unchecked(p.x).unwrap();
        let mut bytes = fq_bytes(p.x);
        bytes[0] |= y_flag(p.y == smallest);
        bytes
    }

    fn g2_compressed_bytes(p: G2Affine) -> Vec<u8> {
        let (smallest, _) = G2Affine::get_ys_from_x_unchecked(p.x).unwrap();
        let mut bytes = [fq_bytes(p.x.c1), fq_bytes(p.x.c0)].concat();
        bytes[0] |= y_flag(p.y == smallest);
        bytes
    }

    fn g1_uncompressed_bytes(p: G1Affine) -> Vec<u8> {
        [fq_bytes(p.x), fq_bytes(p.y)].concat()
    }

    fn g2_uncompressed_bytes(p: G2Affine) -> Vec<u8> {
        [p.x.c1, p.x.c0, p.y.c1, p.y.c0].map(fq_bytes).concat()
    }

    /// A two-input gnark v5 VK and a proof of `(sp1_vkey_hash, public_values)` under it, built
    /// from a known trapdoor.
    fn synthetic_gnark_v5(sp1_vkey_hash: &[u8; 32], public_values: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let [alpha, beta, gamma, delta, a, b, k0, k1, k2] =
            [3u64, 5, 7, 11, 13, 17, 19, 23, 29].map(Fr::from);
        let x0 = scalar(sp1_vkey_hash).unwrap();
        let x1 = scalar(&hash_public_inputs_bn254(public_values)).unwrap();
        let ic = k0 + x0 * k1 + x1 * k2;
        let c = (a * b - alpha * beta - ic * gamma) * delta.inverse().unwrap();
        let g1 = |s: Fr| (G1Affine::generator() * s).into_affine();
        let g2 = |s: Fr| (G2Affine::generator() * s).into_affine();

        let vk = [
            g1_compressed_bytes(g1(alpha)),
            vec![0; 32],
            g2_compressed_bytes(g2(beta)),
            g2_compressed_bytes(g2(gamma)),
            vec![0; 32],
            g2_compressed_bytes(g2(delta)),
            3u32.to_be_bytes().to_vec(),
            g1_compressed_bytes(g1(k0)),
            g1_compressed_bytes(g1(k1)),
            g1_compressed_bytes(g1(k2)),
        ]
        .concat();
        let proof = [
            Sha256::digest(&vk)[..VK_HASH_PREFIX_LENGTH].to_vec(),
            g1_uncompressed_bytes(g1(a)),
            g2_uncompressed_bytes(g2(b)),
            g1_uncompressed_bytes(g1(c)),
        ]
        .concat();
        (vk, proof)
    }

    fn v0_public_values() -> Vec<u8> {
        to_serialized_pv(
            V0,
            &V0_SPELL_VK,
            crate::tx::Chain::Bitcoin,
            &NormalizedSpell::default(),
        )
    }

    #[test]
    fn a_two_input_gnark_v5_proof_verifies_as_v0() {
        let public_values = v0_public_values();
        let (vk, proof) = synthetic_gnark_v5(&V0_SPELL_VK, &public_values);
        verify_under_vk(&vk, &proof, &public_values, &V0_SPELL_VK, V0).unwrap();
    }

    #[test]
    fn a_tampered_or_truncated_v0_proof_fails() {
        let public_values = v0_public_values();
        let (vk, proof) = synthetic_gnark_v5(&V0_SPELL_VK, &public_values);
        let verify = |proof: &[u8]| verify_under_vk(&vk, proof, &public_values, &V0_SPELL_VK, V0);

        let a = VK_HASH_PREFIX_LENGTH;
        for i in [0, a + 31, a + 64 + 127, proof.len() - 1] {
            let mut tampered = proof.clone();
            tampered[i] ^= 1;
            assert!(verify(&tampered).is_err(), "byte {i}");
        }

        let mut swapped = proof.clone();
        swapped[a..a + 64].copy_from_slice(&proof[a + 192..]);
        swapped[a + 192..].copy_from_slice(&proof[a..a + 64]);
        let err = verify(&swapped).unwrap_err();
        assert!(err.to_string().contains("pairing check failed"), "{err}");

        for len in [0, a - 1, a, a + 64, proof.len() - 1] {
            let err = verify(&proof[..len]).unwrap_err();
            assert!(err.to_string().contains("invalid"), "length {len}: {err}");
        }
        let err = verify(&[proof.as_slice(), &[0]].concat()).unwrap_err();
        assert!(
            err.to_string().contains("invalid gnark proof length"),
            "{err}"
        );

        let mut other_public_values = public_values.clone();
        other_public_values.push(0);
        for (public_values, sp1_vkey_hash) in [
            (&other_public_values, &V0_SPELL_VK),
            (&public_values, &V1_SPELL_VK),
        ] {
            let err = verify_under_vk(&vk, &proof, public_values, sp1_vkey_hash, V0).unwrap_err();
            assert!(err.to_string().contains("pairing check failed"), "{err}");
        }
    }

    #[test]
    fn v0_proofs_are_checked_against_the_released_v0_vk() {
        let public_values = v0_public_values();
        let (_, proof) = synthetic_gnark_v5(&V0_SPELL_VK, &public_values);
        let verify = |proof: &[u8]| verify_snark_proof(proof, &public_values, &V0_SPELL_VK, V0);

        let err = verify(&proof).unwrap_err();
        assert!(err.to_string().contains("groth16 vkey hash"), "{err}");

        let mut forged = proof.clone();
        forged[..VK_HASH_PREFIX_LENGTH]
            .copy_from_slice(&Sha256::digest(V0_GROTH16_VK_BYTES)[..VK_HASH_PREFIX_LENGTH]);
        let err = verify(&forged).unwrap_err();
        assert!(err.to_string().contains("pairing check failed"), "{err}");

        for len in [0, VK_HASH_PREFIX_LENGTH, forged.len() - 1] {
            let err = verify(&forged[..len]).unwrap_err();
            assert!(err.to_string().contains("invalid"), "length {len}: {err}");
        }
    }
}
