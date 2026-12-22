//! ICP canister for BLAKE3 hash-indexed immutable blob storage.
//!
//! Blobs are stored in stable memory via `ic-stable-structures` under their 32-byte BLAKE3
//! digest, charged in cycles on `put`, and served over both Candid (`get`, `has`) and the ICP
//! HTTP gateway (`http_request`).

#![warn(missing_docs)]

mod http;
mod store;
mod types;

pub use http::{
    CanisterHttpResponse, STREAM_CHUNK_HEX_INPUT_BYTES, STREAM_CHUNK_RAW_BYTES, StreamingCallback,
    StreamingCallbackHttpResponse, StreamingStrategy, StreamingToken,
};
pub use types::{
    Config, ConfigError, ConfigUpdate, DEFAULT_BASE_FEE_CYCLES, DEFAULT_CYCLES_PER_BYTE,
    DEFAULT_MAX_BLOB_BYTES, MAX_BLOB_BYTES_LIMIT, PutError, Stats,
};

use ic_http_certification::{
    HttpRequest, HttpResponse,
    utils::{add_skip_certification_header, skip_certification_certified_data},
};
use ic_stable_structures::{
    DefaultMemoryImpl,
    memory_manager::{MemoryManager, VirtualMemory},
};
use serde_bytes::{ByteArray, ByteBuf};
use std::cell::RefCell;
use store::{BLOBS_MEMORY_ID, BlobStore, META_MEMORY_ID};

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static STORE: RefCell<BlobStore<VirtualMemory<DefaultMemoryImpl>>> = RefCell::new(
        MEMORY_MANAGER.with(|m| {
            let manager = m.borrow();
            BlobStore::init(manager.get(META_MEMORY_ID), manager.get(BLOBS_MEMORY_ID))
        })
    );
}

fn set_http_certified_data() {
    ic_cdk::api::certified_data_set(skip_certification_certified_data());
}

#[ic_cdk::init]
fn init(args: Option<ConfigUpdate>) {
    STORE.with(|store| {
        if let Some(patch) = args {
            store
                .borrow_mut()
                .apply_config_update(patch)
                .unwrap_or_else(|e| ic_cdk::trap(format!("invalid init config: {e:?}")));
        }
    });
    set_http_certified_data();
}

#[ic_cdk::post_upgrade]
fn post_upgrade(args: Option<ConfigUpdate>) {
    STORE.with(|store| {
        if let Some(patch) = args {
            store
                .borrow_mut()
                .apply_config_update(patch)
                .unwrap_or_else(|e| ic_cdk::trap(format!("invalid post_upgrade config: {e:?}")));
        }
    });
    set_http_certified_data();
}

#[ic_cdk::inspect_message]
fn inspect_message() {
    if ic_cdk::api::msg_method_name() == "put" {
        let cfg = STORE.with(|store| store.borrow().config());
        if cfg.base_fee_cycles > 0 || cfg.cycles_per_byte > 0 {
            ic_cdk::trap("put requires cycles via an inter-canister call");
        }
    }
    ic_cdk::api::accept_message();
}

#[ic_cdk::update]
fn put(blob: ByteBuf) -> Result<ByteArray<32>, PutError> {
    STORE.with(|store| {
        store
            .borrow_mut()
            .put(
                blob.into_vec(),
                ic_cdk::api::msg_cycles_available(),
                ic_cdk::api::msg_cycles_accept,
            )
            .map(ByteArray::new)
    })
}

#[ic_cdk::update]
fn set_config(update: ConfigUpdate) -> Result<Config, ConfigError> {
    if !ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        return Err(ConfigError::Unauthorized);
    }
    STORE.with(|store| store.borrow_mut().apply_config_update(update))
}

#[ic_cdk::query]
fn get(hash: ByteArray<32>) -> Option<ByteBuf> {
    STORE.with(|store| store.borrow().get(&hash.into_array()).map(ByteBuf::from))
}

#[ic_cdk::query]
fn has(hash: ByteArray<32>) -> bool {
    STORE.with(|store| store.borrow().has(&hash.into_array()))
}

#[ic_cdk::query]
fn get_config() -> Config {
    STORE.with(|store| store.borrow().config())
}

#[ic_cdk::query]
fn stats() -> Stats {
    STORE.with(|store| store.borrow().stats())
}

#[ic_cdk::query]
fn http_request(req: HttpRequest<'static>) -> CanisterHttpResponse {
    let mut response = http::handle_http_request(&req, ic_cdk::api::canister_self(), |hash| {
        STORE.with(|store| store.borrow().get(hash))
    });
    if let Some(cert) = ic_cdk::api::data_certificate() {
        let mut stub = HttpResponse::builder().build();
        add_skip_certification_header(cert, &mut stub);
        response.headers.extend(stub.headers().iter().cloned());
    }
    response
}

#[ic_cdk::query]
fn http_request_streaming_callback(token: StreamingToken) -> StreamingCallbackHttpResponse {
    http::handle_streaming_callback(token, |hash| STORE.with(|store| store.borrow().get(hash)))
}

::ic_cdk::__candid::export_service!(::ic_cdk::__candid);

/// Pointer to a C string of this canister's Candid interface.
#[unsafe(no_mangle)]
pub fn get_candid_pointer() -> *mut std::os::raw::c_char {
    let c_string = std::ffi::CString::new(__export_service()).unwrap();
    c_string.into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_file_matches_the_service() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/charms_blobs.did");
        let on_disk = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(on_disk, __export_service());
    }
}
