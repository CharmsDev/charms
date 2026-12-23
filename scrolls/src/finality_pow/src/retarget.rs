//! Chain-specific difficulty retargeting rules for Bitcoin, Litecoin, and Dogecoin.

use anyhow::{anyhow, ensure};

use crate::{
    compact::{decode_compact_target, encode_compact_target},
    u256::U256,
};

/// Difficulty adjustment rule for a proof-of-work chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetargetRule {
    /// Bitcoin retarget: every `interval` blocks (2,016), reference timestamp at `h - interval`,
    /// timespan clamped to `[target_timespan / 4, target_timespan * 4]`.
    Bitcoin {
        /// Blocks per retarget period (2,016 on mainnet).
        interval: u64,
        /// Target period timespan in seconds (1,209,600 on mainnet).
        target_timespan: u64,
    },
    /// Litecoin retarget: every `interval` blocks (2,016), reference timestamp at `h - interval - 1`
    /// (`h - 2017` on mainnet), timespan clamped to `[target_timespan / 4, target_timespan * 4]`,
    /// with Litecoin Core's 1-bit right-shift overflow guard when `bnNew.bits() > powLimit.bits() - 1`.
    Litecoin {
        /// Blocks per retarget period (2,016 on mainnet).
        interval: u64,
        /// Target period timespan in seconds (302,400 on mainnet).
        target_timespan: u64,
    },
    /// Dogecoin DigiShield retarget: every block, `actual = t(h - 1) - t(h - 2)`,
    /// `modulated = clamp(spacing + (actual - spacing) / 8, min_span, max_span)` using C++
    /// signed division truncating toward zero, `new_target = min(powLimit, target(h - 1) * modulated / spacing)`.
    DigiShield {
        /// Target block spacing in seconds (60 on Dogecoin mainnet).
        target_spacing: u64,
    },
}

/// Computes the exact expected compact `nBits` for the next block at height `parent_height + 1`.
///
/// `lookup_ancestor_time(height)` returns the Unix timestamp of the ancestor on `parent`'s branch
/// at `height`.
pub fn expected_next_target(
    rule: RetargetRule,
    pow_limit: U256,
    parent_height: u64,
    parent_bits: u32,
    parent_time: u32,
    mut lookup_ancestor_time: impl FnMut(u64) -> anyhow::Result<u32>,
) -> anyhow::Result<u32> {
    let next_height = parent_height
        .checked_add(1)
        .ok_or_else(|| anyhow!("block height overflow"))?;

    match rule {
        RetargetRule::Bitcoin {
            interval,
            target_timespan,
        } => {
            ensure!(
                interval > 0 && target_timespan >= 4,
                "invalid Bitcoin retarget params"
            );
            if next_height % interval != 0 {
                return Ok(parent_bits);
            }
            let ref_height = next_height
                .checked_sub(interval)
                .ok_or_else(|| anyhow!("retarget reference height underflow"))?;
            let t_first = lookup_ancestor_time(ref_height)?;
            let clamped = clamp_timespan(
                parent_time,
                t_first,
                target_timespan / 4,
                target_timespan * 4,
            );
            let bn_prev = decode_compact_target(parent_bits, pow_limit)?;
            let bn_new = bn_prev
                .checked_mul_u64(clamped)
                .ok_or_else(|| anyhow!("Bitcoin retarget multiplication overflow"))?
                .div_u64(target_timespan)
                .min(pow_limit);
            Ok(encode_compact_target(bn_new))
        }
        RetargetRule::Litecoin {
            interval,
            target_timespan,
        } => {
            ensure!(
                interval > 0 && target_timespan >= 4,
                "invalid Litecoin retarget params"
            );
            if next_height % interval != 0 {
                return Ok(parent_bits);
            }
            // Litecoin Core uses `h - 2017` (the last block of the prior period) rather than `h - 2016`.
            let ref_height = next_height
                .checked_sub(interval + 1)
                .ok_or_else(|| anyhow!("Litecoin retarget reference height underflow"))?;
            let t_first = lookup_ancestor_time(ref_height)?;
            let clamped = clamp_timespan(
                parent_time,
                t_first,
                target_timespan / 4,
                target_timespan * 4,
            );
            let mut bn_new = decode_compact_target(parent_bits, pow_limit)?;
            // Litecoin Core 1-bit right-shift overflow guard before multiplying.
            let shift = bn_new.bits() > pow_limit.bits().saturating_sub(1);
            if shift {
                bn_new = bn_new.shr(1);
            }
            bn_new = bn_new
                .checked_mul_u64(clamped)
                .ok_or_else(|| anyhow!("Litecoin retarget multiplication overflow"))?
                .div_u64(target_timespan);
            if shift {
                bn_new = bn_new.shl(1);
            }
            bn_new = bn_new.min(pow_limit);
            Ok(encode_compact_target(bn_new))
        }
        RetargetRule::DigiShield { target_spacing } => {
            ensure!(target_spacing >= 4, "invalid DigiShield spacing");
            let prev_parent_height = parent_height
                .checked_sub(1)
                .ok_or_else(|| anyhow!("DigiShield requires height >= 2"))?;
            let t_prev = lookup_ancestor_time(prev_parent_height)?;
            let spacing = target_spacing as i64;
            let actual = i64::from(parent_time) - i64::from(t_prev);
            // Rust `/` on signed integers truncates toward zero, matching C++ DigiShield.
            let modulated = (spacing + (actual - spacing) / 8)
                .clamp(spacing - spacing / 4, spacing + spacing / 2)
                as u64;
            let bn_prev = decode_compact_target(parent_bits, pow_limit)?;
            let bn_new = bn_prev
                .checked_mul_u64(modulated)
                .ok_or_else(|| anyhow!("DigiShield retarget multiplication overflow"))?
                .div_u64(target_spacing)
                .min(pow_limit);
            Ok(encode_compact_target(bn_new))
        }
    }
}

fn clamp_timespan(t_last: u32, t_first: u32, min_span: u64, max_span: u64) -> u64 {
    let raw = i64::from(t_last) - i64::from(t_first);
    raw.clamp(min_span as i64, max_span as i64) as u64
}
