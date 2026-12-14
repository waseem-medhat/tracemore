//! Command-line args
use clap::Parser;

#[derive(Parser)]
pub struct Args {
    /// Target hostname or IP
    pub host: String,

    /// Max TTL (number of hops) for outgoing packets
    #[arg(short, long, default_value_t = 64)]
    pub max_hops: u32,

    /// Number of queries to try per TTL
    #[arg(short, long, default_value_t = 3)]
    pub n_queries: u8,

    /// Skip ASN info lookup
    #[arg(long, default_value_t = false)]
    pub skip_asn: bool,

    /// Classic mode, i.e., match the original `traceroute` tool output and disable ASN lookup
    #[arg(long, default_value_t = false)]
    pub classic: bool,

    /// JSON output file
    #[arg(long, short)]
    pub output: Option<String>,
}
