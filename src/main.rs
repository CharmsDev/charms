#[cfg(feature = "native")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    charms::cli::run()
        .await
        .inspect_err(|e| tracing::error!("Error: {}", e))
}

#[cfg(not(feature = "native"))]
fn main() -> anyhow::Result<()> {
    charms::cli::run().inspect_err(|e| tracing::error!("Error: {}", e))
}
