//! Canonical compact target (`nBits`) decoding and encoding.

use anyhow::{bail, ensure};

use crate::u256::U256;

/// Encodes a 256-bit unsigned target into Bitcoin's canonical compact `nBits` form.
pub fn encode_compact_target(target: U256) -> u32 {
    if target.is_zero() {
        return 0;
    }
    let mut size = target.bits().div_ceil(8);
    let mut compact = if size <= 3 {
        target.low_u64() << (8 * (3 - size))
    } else {
        target.shr(8 * (size - 3)).low_u64()
    };
    if (compact & 0x0080_0000) != 0 {
        compact >>= 8;
        size += 1;
    }
    (size << 24) | ((compact as u32) & 0x007f_ffff)
}

/// Decodes a compact `nBits` value into a `U256` target, rejecting negative, zero, overflowing,
/// non-canonical, or `> pow_limit` encodings.
pub fn decode_compact_target(nbits: u32, pow_limit: U256) -> anyhow::Result<U256> {
    let size = nbits >> 24;
    let word = nbits & 0x007f_ffff;
    let negative = (nbits & 0x0080_0000) != 0;

    ensure!(!negative, "compact target nBits {nbits:#010x} is negative");
    ensure!(word != 0, "compact target nBits {nbits:#010x} is zero");

    let overflows = (size > 34) || (word > 0xff && size > 33) || (word > 0xffff && size > 32);
    if overflows {
        bail!("compact target nBits {nbits:#010x} overflows 256 bits");
    }

    let target = if size <= 3 {
        U256::from_u64(u64::from(word >> (8 * (3 - size))))
    } else {
        U256::from_u64(u64::from(word)).shl(8 * (size - 3))
    };

    ensure!(
        !target.is_zero(),
        "compact target nBits {nbits:#010x} decodes to zero"
    );
    ensure!(
        encode_compact_target(target) == nbits,
        "compact target nBits {nbits:#010x} is non-canonical (canonical {:#010x})",
        encode_compact_target(target)
    );
    ensure!(
        target <= pow_limit,
        "compact target nBits {nbits:#010x} exceeds powLimit"
    );
    Ok(target)
}

/// Decodes a known-valid consensus `powLimit` compact constant (used for chain parameters).
pub fn pow_limit_from_compact(nbits: u32) -> U256 {
    decode_compact_target(nbits, U256::MAX).expect("powLimit compact constant must be canonical")
}
