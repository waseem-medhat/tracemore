//! Tracemore's entry point
mod asn;
mod printer;
mod tracer;
mod tui;

use std::net::{SocketAddr, ToSocketAddrs};

use anyhow::{Context, bail};
use clap::Parser;

use crate::tracer::Tracer;

#[derive(Parser)]
struct Args {
    /// Target hostname or IP
    host: String,

    /// Max TTL (number of hops) for outgoing packets
    #[arg(short, long, default_value_t = 64)]
    max_hops: u32,

    /// Number of queries to try per TTL
    #[arg(short, long, default_value_t = 3)]
    n_queries: u8,

    /// Skip ASN info lookup
    #[arg(long, default_value_t = false)]
    skip_asn: bool,

    /// Classic mode, i.e., match the original `traceroute` tool output and disable ASN lookup
    #[arg(long, default_value_t = false)]
    classic: bool,

    /// TUI mode
    #[arg(long, default_value_t = false)]
    tui: bool,
}

const PORT: u16 = 33434;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let target_addrs: Vec<SocketAddr> = (args.host.as_str(), PORT)
        .to_socket_addrs()
        .context("couldn't resolve given hostname")?
        .collect();

    let target_addr = match target_addrs.len() {
        1 => target_addrs[0],
        0 => {
            bail!("given hostname resolved to zero addresses");
        }
        _ => {
            let addr = target_addrs[0];
            println!("{} has multiple addresses; using {}", args.host, addr.ip());
            addr
        }
    };

    let skip_asn = args.classic || args.skip_asn;
    let tracer = Tracer::new(target_addr, args.max_hops, args.n_queries, skip_asn)
        .context("couldn't initialize tracer")?;

    let mut tracer_rx = tracer.run();

    if args.tui {
        tui::start_tui(tracer_rx).context("tui error")?;
    } else {
        println!(
            "traceroute to {} ({}), {} hops max, 32 byte packets",
            args.host,
            target_addr.ip(),
            args.max_hops,
        );

        printer::print_outcomes(&mut tracer_rx, args.max_hops, args.classic, skip_asn)
            .await
            .context("print error")?;
    }

    Ok(())
}
