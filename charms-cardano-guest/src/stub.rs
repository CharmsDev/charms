//! Non-signing `version = 1` guest deployed at `CARDANO_VK` to seal `CARDANO_VKEY` before
//! `V16_CARDANO_SCRIPT`, which embeds `CARDANO_VKEY_HASH`, exists. It traps, so teeVM never
//! signs an output for it.

fn main() {
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable();
    #[cfg(not(target_arch = "wasm32"))]
    std::process::abort();
}
