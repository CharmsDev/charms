//! teeVM v0 signature schemes, scheme ids, and key and signature lengths.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// teeVM v0 signature schemes. Variant names are the Candid labels.
///
/// Ordered by [`SignatureScheme::id`] in ascending UTF-8 byte order, so `BTreeMap` and `BTreeSet`
/// iteration, Candid maps, and `public_keys` attestation messages share one canonical order.
#[allow(non_camel_case_types)]
#[cfg_attr(feature = "candid", derive(candid::CandidType))]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    /// Raw 32-byte prehash. Verifiers must check against a digest they computed themselves.
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    /// Ed25519. Public keys are 32 bytes and signatures are 64 bytes.
    Ed25519,
    /// fn-dsa 0.4.0, degree 1024: a pre-1.0 FN-DSA draft, not FIPS 206.
    Fn_Dsa_1024_V0_4_0,
}

impl Ord for SignatureScheme {
    fn cmp(&self, other: &Self) -> Ordering {
        self.id().cmp(other.id())
    }
}

impl PartialOrd for SignatureScheme {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl SignatureScheme {
    /// Every scheme, in declaration order.
    pub const ALL: [SignatureScheme; 4] = [
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
    ];

    /// The scheme id hashed into updatable VKs, teeVM key derivation, and attestation messages.
    pub const fn id(self) -> &'static str {
        match self {
            SignatureScheme::Ecdsa_Secp256k1 => "ecdsa-secp256k1",
            SignatureScheme::Schnorr_Secp256k1 => "schnorr-secp256k1",
            SignatureScheme::Ed25519 => "ed25519",
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => "fn-dsa-1024-v0-4-0",
        }
    }

    /// Byte length of a public key for this scheme.
    pub const fn public_key_len(self) -> usize {
        match self {
            SignatureScheme::Ecdsa_Secp256k1 => 33,
            SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 32,
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => 1793,
        }
    }

    /// Byte length of a signature for this scheme.
    pub const fn signature_len(self) -> usize {
        match self {
            SignatureScheme::Ecdsa_Secp256k1
            | SignatureScheme::Schnorr_Secp256k1
            | SignatureScheme::Ed25519 => 64,
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => 1280,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn ids_are_the_teevm_scheme_strings() {
        assert_eq!(
            SignatureScheme::ALL.map(SignatureScheme::id),
            [
                "ecdsa-secp256k1",
                "schnorr-secp256k1",
                "ed25519",
                "fn-dsa-1024-v0-4-0"
            ]
        );
        for scheme in SignatureScheme::ALL {
            assert_eq!(
                scheme.id(),
                format!("{scheme:?}").to_lowercase().replace('_', "-")
            );
        }
    }

    #[test]
    fn order_is_ascending_id_bytes_not_declaration_order() {
        let sorted: Vec<_> = BTreeSet::from(SignatureScheme::ALL).into_iter().collect();
        assert_eq!(
            sorted,
            [
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Schnorr_Secp256k1,
            ]
        );
        for pair in sorted.windows(2) {
            assert!(pair[0].id().as_bytes() < pair[1].id().as_bytes());
        }
    }

    #[test]
    fn key_and_signature_lengths() {
        assert_eq!(
            SignatureScheme::ALL.map(SignatureScheme::public_key_len),
            [33, 32, 32, 1793]
        );
        assert_eq!(
            SignatureScheme::ALL.map(SignatureScheme::signature_len),
            [64, 64, 64, 1280]
        );
    }
}
