//! WASI entry point for the metadata guest.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read stdin");
    let output = charms_metadata_guest::process(&input, &charms_metadata_guest::compiled_pins())
        .expect("the reference NFT metadata must be certifiable");
    let mut stdout = std::io::stdout();
    stdout.write_all(&output).expect("write stdout");
    stdout.flush().expect("flush stdout");
}
