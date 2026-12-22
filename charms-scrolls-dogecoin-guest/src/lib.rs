//! teeVM guest behind `SCROLLS_DOGECOIN_VK`. Outputs the legacy P2PKH `SIGHASH_ALL` digest of a
//! Dogecoin Scrolls input once its spending transaction carries a proven v16 spell.

#![warn(missing_docs)]

use charms_client::pins::V16DeploymentPins;
use charms_scrolls_guest_common::{ScrollsChain, ScrollsPins, verify_and_sighash};

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// This guest serves Dogecoin.
pub const CHAIN: ScrollsChain = ScrollsChain::Dogecoin;

/// Spell-checker pins compiled into this guest.
pub type Pins = ScrollsPins;

/// Pins from the build environment. Unset pins fail closed.
pub fn compiled_pins() -> Pins {
    ScrollsPins::from_deployment(
        &V16DeploymentPins::from_json(DEPLOYMENT_PINS_JSON).expect("build.rs validated the pins"),
    )
}

/// Decodes `ScrollsSpendInput` and returns the 32 B sighash teeVM signs with the Scrolls key.
pub fn process(stdin: &[u8], pins: &Pins) -> anyhow::Result<Vec<u8>> {
    Ok(verify_and_sighash(stdin, pins, CHAIN)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use charms_scrolls_guest_common::test_support::dogecoin_spend;

    #[test]
    fn a_proven_spend_yields_its_sighash() {
        let spend = dogecoin_spend();
        let expected = verify_and_sighash(&spend.stdin(), &spend.pins, CHAIN).unwrap();
        assert_eq!(process(&spend.stdin(), &spend.pins).unwrap(), expected);
    }

    #[test]
    fn unset_pins_fail_closed() {
        let err = process(&dogecoin_spend().stdin(), &Pins::default()).unwrap_err();
        assert!(err.to_string().contains("SPELL_VK is not pinned"), "{err}");
    }

    #[test]
    fn the_compiled_pins_decode() {
        compiled_pins();
    }
}
