//! Verifier for the SP1 gnark Groth16 (BN254) proofs of released spell versions V0..=V15.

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
    let groth16_vk = groth16_vk(spell_version)?;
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
    use crate::{V0, V1, V4, V12, V14, V15, V16, tx::UnsupportedSpellVersion};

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
        // V12 shares the gnark v6 layout but pins a different Groth16 VK and VK root.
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
        // A's x coordinate replaced by the base field modulus itself.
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
        // Bump A's y coordinate by one: still canonical, no longer on the curve.
        let i = VK_HASH_PREFIX_LENGTH + 96 + 63;
        proof[i] = proof[i].wrapping_add(1);
        let err = verify_snark_proof(&proof, &v.public_values, &v.program_vk, V15).unwrap_err();
        assert!(err.to_string().contains("invalid G1 point"), "{err}");
    }

    #[test]
    fn public_values_hash_is_masked() {
        assert_eq!(hash_public_inputs_bn254(b"")[0] & 0xe0, 0);
    }
}
