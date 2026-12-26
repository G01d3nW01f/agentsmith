
use clap::Parser;

/// agentsmith - DNS-driven Attack Surface Mapper
#[derive(Debug, Parser)]
#[command(
    name = "agentsmith",
    version,
    about = "DNS-driven Attack Surface Mapper"
)]
pub struct Args {
    /// Target domain to scan
    #[arg(value_name = "DOMAIN")]
    pub domain: String,

    // Enable deeper DNS enumeration
    //#[arg(long, short)]
    //pub deep: bool,

    // Export results as JSON
    //#[arg(long)]
    //pub json: bool,

    // Export results as HTML
    //#[arg(long)]
    //pub html: bool,

    // Compare with previous scan
    //#[arg(long)]
    //pub diff: bool,
}

/// Parse command-line arguments
pub fn parse_args() -> Args {
    Args::parse()
}

