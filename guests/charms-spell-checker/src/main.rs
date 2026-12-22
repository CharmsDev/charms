//! WASI entry point for the immutable spell-checker guest.

use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read stdin");
    let output = charms_spell_checker::process(&input, &charms_spell_checker::compiled_pins())
        .expect("the spell must be correct");
    let mut stdout = std::io::stdout();
    stdout.write_all(&output).expect("write stdout");
    stdout.flush().expect("flush stdout");
}
