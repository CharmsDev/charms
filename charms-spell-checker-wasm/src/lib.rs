use charms_client::{NormalizedSpell, SpellProverInput, is_correct};
use charms_data::util;
use std::io::{self, Read, Write};

pub fn main() {
    let mut input_vec = Vec::new();
    io::stdin()
        .read_to_end(&mut input_vec)
        .expect("reading SpellProverInput from stdin");
    let input: SpellProverInput = util::read(input_vec.as_slice()).unwrap();

    let output = run(input);

    let output_vec = util::write(&output).unwrap();
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(output_vec.as_slice())
        .expect("writing verified output to stdout");
    stdout.flush().expect("flushing stdout");
}

pub fn run(input: SpellProverInput) -> ([u8; 32], NormalizedSpell) {
    let SpellProverInput {
        self_spell_vk,
        prev_txs,
        spell,
        tx_ins_beamed_source_utxos,
        app_input,
        scroll_outputs,
    } = input;

    assert!(
        is_correct(
            &spell,
            &prev_txs,
            app_input,
            &self_spell_vk,
            &tx_ins_beamed_source_utxos,
            scroll_outputs.as_ref(),
        )
        .unwrap()
    );

    eprintln!("Spell is correct!");

    (self_spell_vk, spell)
}
