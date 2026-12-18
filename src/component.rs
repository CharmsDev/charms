//! The charms CLI as one WASI 0.3.0 component.
//!
//! `wasi:cli/run` is the command. `wasi:http/client` is how `spell prove` reaches teeVM.
//! JavaScript hosts the same component through `jco` and `@bytecodealliance/preview3-shim`.

wasip3::cli::command::export!(Charms);

struct Charms;

impl wasip3::exports::cli::run::Guest for Charms {
    async fn run() -> Result<(), ()> {
        match charms::cli::run().await {
            Ok(()) => Ok(()),
            Err(error) => {
                eprintln!("Error: {error:#}");
                Err(())
            }
        }
    }
}
