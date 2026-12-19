//! WASI entry point for the Cardano guest.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read stdin");
    let output = charms_cardano_guest::process(&input, &charms_cardano_guest::compiled_pins())
        .expect("the Cardano transaction must comply with v16");
    let mut stdout = std::io::stdout();
    stdout.write_all(&output).expect("write stdout");
    stdout.flush().expect("flush stdout");
}
