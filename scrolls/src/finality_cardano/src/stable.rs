//! Stable-memory persistence for `finality_cardano`'s two-epoch Mithril [`VerifiedChain`].
//!
//! Uses `MemoryId(FIRST_APP_MEMORY_ID)` (`MemoryId(3)`) from `finality_falcon`'s shared
//! `MemoryManager`, leaving `StableHedgeStore`'s reserved `MemoryId(0..=2)` untouched.
//!
//! Wire layout in `MemoryId(3)`:
//! - `0..4`:   magic `b"FCMC"`
//! - `4..8`:   big-endian `u32` schema version ([`SNAPSHOT_SCHEMA_VERSION`])
//! - `8..12`:  big-endian `u32` JSON payload byte length
//! - `12..`:   JSON-encoded `VerifiedChainSnapshot`

use anyhow::{Context, bail, ensure};
use finality_falcon::{FIRST_APP_MEMORY_ID, app_memory};
use ic_stable_structures::{
    DefaultMemoryImpl, Memory,
    memory_manager::{MemoryId, VirtualMemory},
};

use crate::mithril_verify::{SNAPSHOT_SCHEMA_VERSION, VerifiedChain};

/// `MemoryId` allocated for the persisted two-epoch Mithril certificate chain.
pub(crate) const VERIFIED_CHAIN_MEMORY_ID: MemoryId = MemoryId::new(FIRST_APP_MEMORY_ID);

pub(crate) const SNAPSHOT_MAGIC: [u8; 4] = *b"FCMC";
pub(crate) const HEADER_LEN: u64 = 12;
const WASM_PAGE_SIZE: u64 = 65_536;
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn chain_memory() -> VirtualMemory<DefaultMemoryImpl> {
    app_memory(VERIFIED_CHAIN_MEMORY_ID)
}

pub(crate) fn save<M: Memory>(mem: &M, chain: &VerifiedChain) -> anyhow::Result<()> {
    let payload = chain.encode_snapshot_json()?;
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_SNAPSHOT_BYTES,
        "VerifiedChain snapshot payload size {} out of bounds",
        payload.len()
    );
    let payload_len =
        u32::try_from(payload.len()).context("VerifiedChain snapshot payload exceeds u32")?;
    let total_bytes = HEADER_LEN
        .checked_add(u64::from(payload_len))
        .context("VerifiedChain snapshot length overflow")?;
    let needed_pages = total_bytes.div_ceil(WASM_PAGE_SIZE).max(1);
    let current_pages = mem.size();
    if current_pages < needed_pages && mem.grow(needed_pages - current_pages) < 0 {
        bail!("failed to grow stable memory for VerifiedChain snapshot");
    }

    let mut header = [0u8; HEADER_LEN as usize];
    header[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
    header[4..8].copy_from_slice(&SNAPSHOT_SCHEMA_VERSION.to_be_bytes());
    header[8..12].copy_from_slice(&payload_len.to_be_bytes());

    mem.write(HEADER_LEN, &payload);
    mem.write(0, &header);
    Ok(())
}

pub(crate) fn load<M: Memory>(
    mem: &M,
    expected_genesis_vk: [u8; 32],
    expected_network: &str,
) -> anyhow::Result<Option<VerifiedChain>> {
    let total_bytes = mem
        .size()
        .checked_mul(WASM_PAGE_SIZE)
        .context("stable memory size overflow")?;
    if total_bytes == 0 {
        return Ok(None);
    }
    ensure!(
        total_bytes >= HEADER_LEN,
        "stable memory region smaller than snapshot header"
    );

    let mut header = [0u8; HEADER_LEN as usize];
    mem.read(0, &mut header);
    if header == [0u8; HEADER_LEN as usize] {
        return Ok(None);
    }

    ensure!(
        header[0..4] == SNAPSHOT_MAGIC,
        "unexpected VerifiedChain snapshot magic"
    );
    let header_version = u32::from_be_bytes(header[4..8].try_into().unwrap());
    ensure!(
        header_version == SNAPSHOT_SCHEMA_VERSION,
        "unsupported VerifiedChain snapshot schema version {header_version}, expected {SNAPSHOT_SCHEMA_VERSION}"
    );
    let payload_len = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
    ensure!(
        payload_len > 0 && payload_len <= MAX_SNAPSHOT_BYTES,
        "invalid VerifiedChain snapshot payload length {payload_len}"
    );
    let end = HEADER_LEN
        .checked_add(payload_len as u64)
        .context("VerifiedChain snapshot length overflow")?;
    ensure!(
        end <= total_bytes,
        "VerifiedChain snapshot payload extends past stable memory ({end} > {total_bytes})"
    );

    let mut payload = vec![0u8; payload_len];
    mem.read(HEADER_LEN, &mut payload);
    let chain =
        VerifiedChain::decode_snapshot_json(&payload, expected_genesis_vk, expected_network)?;
    Ok(Some(chain))
}

pub(crate) fn clear<M: Memory>(mem: &M) {
    if mem.size() > 0 {
        mem.write(0, &[0u8; HEADER_LEN as usize]);
    }
}

#[cfg(test)]
mod tests {
    use ic_stable_structures::VectorMemory;

    use super::*;
    use crate::mithril_verify::{
        MIN_CARDANO_FINALITY_DEPTH, MITHRIL_NETWORK,
        tests::{TX_BLOCK, fixture, tx_body_hash},
    };

    #[test]
    fn empty_and_cleared_memory_load_as_none() {
        let mem = VectorMemory::default();
        assert!(load(&mem, [0xaa; 32], MITHRIL_NETWORK).unwrap().is_none());

        assert!(mem.grow(1) >= 0);
        assert!(load(&mem, [0xaa; 32], MITHRIL_NETWORK).unwrap().is_none());

        let chain = VerifiedChain::new([0xaa; 32], MITHRIL_NETWORK);
        save(&mem, &chain).unwrap();
        assert!(load(&mem, [0xaa; 32], MITHRIL_NETWORK).unwrap().is_some());

        clear(&mem);
        assert!(load(&mem, [0xaa; 32], MITHRIL_NETWORK).unwrap().is_none());
    }

    #[test]
    fn save_and_load_roundtrip_two_epoch_chain_and_shorter_overwrite() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        chain.extend(&f.certificates).unwrap();
        assert!(!chain.contains(&f.certificates[0].hash));
        assert!(chain.contains(&f.certificates[1].hash));
        assert!(chain.contains(&f.certificates[2].hash));
        assert!(chain.contains(&f.certificates[3].hash));
        assert_eq!(chain.len(), 3);

        let mem = VectorMemory::default();
        save(&mem, &chain).unwrap();

        let restored = load(&mem, f.genesis_vk, MITHRIL_NETWORK)
            .unwrap()
            .expect("restored snapshot");
        assert_eq!(restored.len(), 3);
        assert!(!restored.contains(&f.certificates[0].hash));
        assert!(restored.contains(&f.certificates[1].hash));
        assert!(restored.contains(&f.certificates[2].hash));
        assert!(restored.contains(&f.certificates[3].hash));
        restored
            .verify_transaction(&tx_body_hash(), &f.proof, MIN_CARDANO_FINALITY_DEPTH)
            .unwrap();

        // Overwriting with a shorter (empty) snapshot ignores trailing bytes from the prior one.
        let empty = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        save(&mem, &empty).unwrap();
        let restored_empty = load(&mem, f.genesis_vk, MITHRIL_NETWORK)
            .unwrap()
            .expect("restored empty snapshot");
        assert_eq!(restored_empty.len(), 0);
    }

    #[test]
    fn mismatched_magic_version_length_genesis_network_or_json_returns_err() {
        let f = fixture(MITHRIL_NETWORK, TX_BLOCK + MIN_CARDANO_FINALITY_DEPTH);
        let mut chain = VerifiedChain::new(f.genesis_vk, MITHRIL_NETWORK);
        chain.extend(&f.certificates).unwrap();

        let make_mem = || {
            let mem = VectorMemory::default();
            save(&mem, &chain).unwrap();
            mem
        };

        // Wrong genesis_vk
        let mut other_vk = f.genesis_vk;
        other_vk[0] ^= 0xff;
        assert!(load(&make_mem(), other_vk, MITHRIL_NETWORK).is_err());

        // Wrong network
        assert!(load(&make_mem(), f.genesis_vk, "preprod").is_err());

        // Bad header magic
        let bad_magic = make_mem();
        bad_magic.write(0, b"XXXX");
        assert!(load(&bad_magic, f.genesis_vk, MITHRIL_NETWORK).is_err());

        // Bad header schema version
        let bad_ver = make_mem();
        bad_ver.write(4, &(SNAPSHOT_SCHEMA_VERSION + 1).to_be_bytes());
        assert!(load(&bad_ver, f.genesis_vk, MITHRIL_NETWORK).is_err());

        // Zero payload length with valid magic + version
        let zero_len = make_mem();
        zero_len.write(8, &0u32.to_be_bytes());
        assert!(load(&zero_len, f.genesis_vk, MITHRIL_NETWORK).is_err());

        // Out-of-bounds payload length
        let huge_len = make_mem();
        huge_len.write(8, &u32::MAX.to_be_bytes());
        assert!(load(&huge_len, f.genesis_vk, MITHRIL_NETWORK).is_err());

        // Corrupt JSON body
        let bad_json = make_mem();
        bad_json.write(HEADER_LEN, b"not-json");
        assert!(load(&bad_json, f.genesis_vk, MITHRIL_NETWORK).is_err());

        // Corrupt JSON schema_version field while header matches
        let raw_json = chain.encode_snapshot_json().unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&raw_json).unwrap();
        value["schema_version"] = serde_json::json!(SNAPSHOT_SCHEMA_VERSION + 1);
        let tampered = serde_json::to_vec(&value).unwrap();
        let bad_inner_ver = VectorMemory::default();
        assert!(bad_inner_ver.grow(1) >= 0);
        let mut header = [0u8; HEADER_LEN as usize];
        header[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
        header[4..8].copy_from_slice(&SNAPSHOT_SCHEMA_VERSION.to_be_bytes());
        header[8..12].copy_from_slice(&(tampered.len() as u32).to_be_bytes());
        bad_inner_ver.write(HEADER_LEN, &tampered);
        bad_inner_ver.write(0, &header);
        assert!(load(&bad_inner_ver, f.genesis_vk, MITHRIL_NETWORK).is_err());
    }
}
