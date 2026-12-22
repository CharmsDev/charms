//! Each guest's instructions on teeVM against the 40B cap of one application-subnet message.

use teevm_pocket_tests::teevm::MAX_RUN_INSTRUCTIONS;

use crate::flows::{
    CARDANO, ETH_VERIFIER, METADATA, SCROLLS_BITCOIN, SCROLLS_DOGECOIN, SCROLLS_LITECOIN,
    SPELL_CHECKER, flows,
};

#[test]
fn every_guest_runs_within_the_instruction_cap() {
    let measurements = &flows().measurements;
    let cap = MAX_RUN_INSTRUCTIONS as f64;
    println!();
    println!("teeVM `run` instructions (setup + exec_guest + signing), cap {MAX_RUN_INSTRUCTIONS}");
    println!("{:<32} {:<52} {:>16} {:>9}", "guest", "scenario", "instructions", "% of 40B");
    for m in measurements {
        let share = 100.0 * m.instructions as f64 / cap;
        println!("{:<32} {:<52} {:>16} {:>8.3}%", m.guest, m.scenario, m.instructions, share);
    }
    for guest in [
        SPELL_CHECKER,
        SCROLLS_BITCOIN,
        SCROLLS_LITECOIN,
        SCROLLS_DOGECOIN,
        CARDANO,
        ETH_VERIFIER,
        METADATA,
    ] {
        let worst = (measurements.iter())
            .filter(|m| m.guest == guest)
            .map(|m| m.instructions)
            .max()
            .unwrap_or_else(|| panic!("{guest} was not measured"));
        println!("{guest:<32} max {worst:>16} = {:.3}% of 40B", 100.0 * worst as f64 / cap);
        assert!(worst < MAX_RUN_INSTRUCTIONS, "{guest} needs {worst} instructions");
    }
}
