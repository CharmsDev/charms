//! Stable-memory [`HeaderStore`] backed by `ic-stable-structures` so canisters preserve their
//! validated header tree across upgrades without `pre_upgrade` serialization.

use std::borrow::Cow;

use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, StableCell, Storable, memory_manager::VirtualMemory,
    storable::Bound,
};

use crate::{
    header::PURE_HEADER_LEN,
    tree::{HeaderStore, StoredHeader},
    u256::U256,
};

type StableMem = VirtualMemory<DefaultMemoryImpl>;

const STORED_HEADER_BYTES: u32 = (PURE_HEADER_LEN + 8 + 32) as u32;
const TIP_CELL_BYTES: u32 = 1 + 32 + 8;

/// Fixed-size (120-byte) `Storable` encoding of [`StoredHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredHeaderBytes(StoredHeader);

impl Storable for StoredHeaderBytes {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(STORED_HEADER_BYTES as usize);
        buf.extend_from_slice(&self.0.raw);
        buf.extend_from_slice(&self.0.height.to_le_bytes());
        buf.extend_from_slice(&self.0.chainwork.to_le_bytes());
        buf
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        assert_eq!(
            bytes.len(),
            STORED_HEADER_BYTES as usize,
            "corrupt StoredHeader record length"
        );
        let raw: [u8; PURE_HEADER_LEN] = bytes[0..PURE_HEADER_LEN].try_into().unwrap();
        let height = u64::from_le_bytes(
            bytes[PURE_HEADER_LEN..PURE_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        let chainwork = U256::from_le_bytes(
            bytes[PURE_HEADER_LEN + 8..PURE_HEADER_LEN + 40]
                .try_into()
                .unwrap(),
        );
        Self(StoredHeader {
            raw,
            height,
            chainwork,
        })
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: STORED_HEADER_BYTES,
        is_fixed_size: true,
    };
}

/// Fixed-size (41-byte) `Storable` encoding of `Option<([u8; 32], u64)>` for `StableCell`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TipCell(Option<([u8; 32], u64)>);

impl Storable for TipCell {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut buf = vec![0u8; TIP_CELL_BYTES as usize];
        if let Some((hash, height)) = self.0 {
            buf[0] = 1;
            buf[1..33].copy_from_slice(&hash);
            buf[33..41].copy_from_slice(&height.to_le_bytes());
        }
        buf
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        assert_eq!(
            bytes.len(),
            TIP_CELL_BYTES as usize,
            "corrupt TipCell length"
        );
        match bytes[0] {
            0 => Self(None),
            1 => {
                let hash: [u8; 32] = bytes[1..33].try_into().unwrap();
                let height = u64::from_le_bytes(bytes[33..41].try_into().unwrap());
                Self(Some((hash, height)))
            }
            tag => panic!("corrupt TipCell tag: {tag}"),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: TIP_CELL_BYTES,
        is_fixed_size: true,
    };
}

/// Stable-memory [`HeaderStore`] backed by four `VirtualMemory` slots.
pub struct StableHeaderStore {
    tip: StableCell<TipCell, StableMem>,
    headers: StableBTreeMap<[u8; 32], StoredHeaderBytes, StableMem>,
    canonical: StableBTreeMap<u64, [u8; 32], StableMem>,
    side_blocks: StableBTreeMap<(u64, [u8; 32]), (), StableMem>,
}

impl StableHeaderStore {
    /// Initializes or attaches to four distinct `VirtualMemory` regions.
    pub fn init(
        tip_mem: StableMem,
        headers_mem: StableMem,
        canonical_mem: StableMem,
        side_mem: StableMem,
    ) -> Self {
        let tip = StableCell::init(tip_mem, TipCell(None));
        let headers = StableBTreeMap::init(headers_mem);
        let canonical = StableBTreeMap::init(canonical_mem);
        let side_blocks = StableBTreeMap::init(side_mem);
        Self {
            tip,
            headers,
            canonical,
            side_blocks,
        }
    }

    /// Number of headers currently persisted in stable memory.
    pub fn header_count(&self) -> u64 {
        self.headers.len()
    }

    /// Number of non-canonical side-branch headers currently indexed in stable memory.
    pub fn side_block_count(&self) -> u64 {
        self.side_blocks.len()
    }
}

impl HeaderStore for StableHeaderStore {
    fn tip(&self) -> Option<([u8; 32], u64)> {
        self.tip.get().0
    }

    fn set_tip(&mut self, hash: [u8; 32], height: u64) {
        self.tip.set(TipCell(Some((hash, height))));
    }

    fn get_header(&self, hash: &[u8; 32]) -> Option<StoredHeader> {
        self.headers.get(hash).map(|entry| entry.0)
    }

    fn insert_header(&mut self, hash: [u8; 32], record: StoredHeader) {
        self.headers.insert(hash, StoredHeaderBytes(record));
    }

    fn remove_header(&mut self, hash: &[u8; 32]) {
        self.headers.remove(hash);
    }

    fn get_canonical(&self, height: u64) -> Option<[u8; 32]> {
        self.canonical.get(&height)
    }

    fn set_canonical(&mut self, height: u64, hash: [u8; 32]) {
        self.canonical.insert(height, hash);
    }

    fn remove_canonical(&mut self, height: u64) {
        self.canonical.remove(&height);
    }

    fn insert_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_blocks.insert((height, hash), ());
    }

    fn remove_side_block(&mut self, height: u64, hash: [u8; 32]) {
        self.side_blocks.remove(&(height, hash));
    }

    fn first_side_block_height(&self) -> Option<u64> {
        self.side_blocks.first_key_value().map(|((h, _), _)| h)
    }

    fn side_blocks_sorted(&self) -> Vec<(u64, [u8; 32])> {
        self.side_blocks.keys().collect()
    }
}
