//! WIT export of [`crate::extract_and_verify_spell_json`].

wit_bindgen::generate!({
    path: "wit",
    world: "verifier",
});

use exports::charms::verifier::verify::Guest;

export!(Component);

/// Component guest implementation.
pub struct Component;

impl Guest for Component {
    fn extract_and_verify_spell(tx_json: String) -> Result<String, String> {
        crate::extract_and_verify_spell_json(&tx_json)
    }
}
