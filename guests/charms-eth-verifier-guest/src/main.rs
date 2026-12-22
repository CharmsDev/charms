//! WASI entry point for the Ethereum verifier guest.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read stdin");
    let output =
        charms_eth_verifier_guest::process(&input, &charms_eth_verifier_guest::compiled_pins())
            .expect("the spell must be certifiable for Ethereum");
    let mut stdout = std::io::stdout();
    stdout.write_all(&output).expect("write stdout");
    stdout.flush().expect("flush stdout");
}
