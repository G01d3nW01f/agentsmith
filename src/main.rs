
mod dns;
mod utils;

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    // Display banner
    utils::banner::show();

    // Initialize logger
    utils::logger::init();

    // Parse CLI arguments
    let args = utils::cli::parse_args();

    // Run DNS scan
    utils::engine::run(&args.domain).await?;

    Ok(())
}

