//! Fixed-width 256-bit unsigned integer arithmetic for PoW targets and chainwork.

use std::cmp::Ordering;

/// Unsigned 256-bit integer stored as four 64-bit limbs in little-endian order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    /// Additive identity (`0`).
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    /// Multiplicative identity (`1`).
    pub const ONE: Self = Self([1, 0, 0, 0]);
    /// Maximum representable value (`2^256 - 1`).
    pub const MAX: Self = Self([u64::MAX; 4]);

    /// Constructs a `U256` from a `u64`.
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    /// Returns the lowest 64 bits.
    pub const fn low_u64(self) -> u64 {
        self.0[0]
    }

    /// Returns `true` if `self == 0`.
    pub const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    /// Decodes a 32-byte little-endian integer.
    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ])
    }

    /// Encodes as a 32-byte little-endian integer.
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.0[3].to_le_bytes());
        out
    }

    /// Decodes a 32-byte big-endian integer.
    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ])
    }

    /// Encodes as a 32-byte big-endian integer.
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    /// Bit length: `0` for zero, otherwise `1 + floor(log2(self))` in `1..=256`.
    pub const fn bits(self) -> u32 {
        if self.0[3] != 0 {
            256 - self.0[3].leading_zeros()
        } else if self.0[2] != 0 {
            192 - self.0[2].leading_zeros()
        } else if self.0[1] != 0 {
            128 - self.0[1].leading_zeros()
        } else if self.0[0] != 0 {
            64 - self.0[0].leading_zeros()
        } else {
            0
        }
    }

    /// Bitwise negation (`!self == 2^256 - 1 - self`).
    pub const fn bitnot(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    /// Checked addition (`self + rhs`).
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let (l0, c0) = self.0[0].overflowing_add(rhs.0[0]);
        let (t1, c1a) = self.0[1].overflowing_add(rhs.0[1]);
        let (l1, c1b) = t1.overflowing_add(c0 as u64);
        let c1 = c1a || c1b;
        let (t2, c2a) = self.0[2].overflowing_add(rhs.0[2]);
        let (l2, c2b) = t2.overflowing_add(c1 as u64);
        let c2 = c2a || c2b;
        let (t3, c3a) = self.0[3].overflowing_add(rhs.0[3]);
        let (l3, c3b) = t3.overflowing_add(c2 as u64);
        if c3a || c3b {
            None
        } else {
            Some(Self([l0, l1, l2, l3]))
        }
    }

    /// Checked subtraction (`self - rhs`).
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (l0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (t1, b1a) = self.0[1].overflowing_sub(rhs.0[1]);
        let (l1, b1b) = t1.overflowing_sub(b0 as u64);
        let b1 = b1a || b1b;
        let (t2, b2a) = self.0[2].overflowing_sub(rhs.0[2]);
        let (l2, b2b) = t2.overflowing_sub(b1 as u64);
        let b2 = b2a || b2b;
        let (t3, b3a) = self.0[3].overflowing_sub(rhs.0[3]);
        let (l3, b3b) = t3.overflowing_sub(b2 as u64);
        if b3a || b3b {
            None
        } else {
            Some(Self([l0, l1, l2, l3]))
        }
    }

    /// Checked multiplication by a `u64`.
    pub const fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        let rhs = rhs as u128;
        let p0 = (self.0[0] as u128) * rhs;
        let p1 = (self.0[1] as u128) * rhs + (p0 >> 64);
        let p2 = (self.0[2] as u128) * rhs + (p1 >> 64);
        let p3 = (self.0[3] as u128) * rhs + (p2 >> 64);
        if (p3 >> 64) != 0 {
            None
        } else {
            Some(Self([p0 as u64, p1 as u64, p2 as u64, p3 as u64]))
        }
    }

    /// Floor division by a non-zero `u64`.
    pub const fn div_u64(self, rhs: u64) -> Self {
        assert!(rhs != 0, "division by zero");
        let d = rhs as u128;
        let mut rem = 0u128;
        let mut q = [0u64; 4];

        let cur3 = (rem << 64) | (self.0[3] as u128);
        q[3] = (cur3 / d) as u64;
        rem = cur3 % d;

        let cur2 = (rem << 64) | (self.0[2] as u128);
        q[2] = (cur2 / d) as u64;
        rem = cur2 % d;

        let cur1 = (rem << 64) | (self.0[1] as u128);
        q[1] = (cur1 / d) as u64;
        rem = cur1 % d;

        let cur0 = (rem << 64) | (self.0[0] as u128);
        q[0] = (cur0 / d) as u64;

        Self(q)
    }

    /// Left shift by `shift` bits, discarding bits shifted past 256.
    pub const fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = word_shift;
        while i < 4 {
            let src = i - word_shift;
            let mut val = self.0[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                val |= self.0[src - 1] >> (64 - bit_shift);
            }
            out[i] = val;
            i += 1;
        }
        Self(out)
    }

    /// Right shift by `shift` bits.
    pub const fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = 0;
        while i + word_shift < 4 {
            let src = i + word_shift;
            let mut val = self.0[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 4 {
                val |= self.0[src + 1] << (64 - bit_shift);
            }
            out[i] = val;
            i += 1;
        }
        Self(out)
    }

    /// Returns bit `index` (`0` = LSB, `255` = MSB).
    const fn bit(self, index: u32) -> bool {
        let word = (index / 64) as usize;
        let offset = index % 64;
        ((self.0[word] >> offset) & 1) != 0
    }

    /// Sets bit `index` (`0` = LSB, `255` = MSB).
    fn set_bit(&mut self, index: u32) {
        let word = (index / 64) as usize;
        let offset = index % 64;
        self.0[word] |= 1u64 << offset;
    }

    /// Floor division by a non-zero `U256`.
    pub fn div_u256(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero(), "division by zero");
        if self < rhs {
            return Self::ZERO;
        }
        if rhs == Self::ONE {
            return self;
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for i in (0..self.bits()).rev() {
            remainder = remainder.shl(1);
            if self.bit(i) {
                remainder.0[0] |= 1;
            }
            if remainder >= rhs {
                remainder = remainder.checked_sub(rhs).expect("remainder >= rhs");
                quotient.set_bit(i);
            }
        }
        quotient
    }

    /// Block work `floor(2^256 / (target + 1))`.
    ///
    /// Returns `None` if `target == 0`.
    pub fn work_from_target(target: Self) -> Option<Self> {
        if target.is_zero() {
            return None;
        }
        if target == Self::MAX {
            return Some(Self::ONE);
        }
        // (!target) / (target + 1) + 1 == floor(2^256 / (target + 1)) without 257-bit overflow.
        let denom = target.checked_add(Self::ONE)?;
        let q = target.bitnot().div_u256(denom);
        q.checked_add(Self::ONE)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0[3]
            .cmp(&other.0[3])
            .then_with(|| self.0[2].cmp(&other.0[2]))
            .then_with(|| self.0[1].cmp(&other.0[1]))
            .then_with(|| self.0[0].cmp(&other.0[0]))
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
