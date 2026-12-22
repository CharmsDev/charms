//! WASI entry point for the Bitcoin Scrolls guest.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read stdin");
    let output = charms_scrolls_bitcoin_guest::process(
        &input,
        &charms_scrolls_bitcoin_guest::compiled_pins(),
    )
    .expect("the Scrolls spend must verify");
    let mut stdout = std::io::stdout();
    stdout.write_all(&output).expect("write stdout");
    stdout.flush().expect("flush stdout");
}
