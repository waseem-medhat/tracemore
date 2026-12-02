//! Tracemore's entry point
mod asn;
mod display;
mod tracer;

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

    println!(
        "traceroute to {} ({}), {} hops max, 32 byte packets",
        args.host,
        target_addr.ip(),
        args.max_hops,
    );

    let mut tracer = Tracer::new(target_addr).context("couldn't initialize tracer")?;

    let skip_asn = args.classic || args.skip_asn;

    // display::start_tui().unwrap();

    for ttl in 1..=args.max_hops {
        if !args.classic {
            display::print_ttl(ttl)?;
        }

        tracer.set_ttl(ttl).context("couldn't set ttl")?;
        let outcome = tracer.probe(args.n_queries, skip_asn).await;

        if outcome.hosts.is_empty() {
            display::print_error(&format!("{ttl:>2} [no response]"))?;
        }

        for (ip, host) in outcome.hosts {
            if args.classic {
                display::print_host_classic(ttl, &ip, &host);
            } else {
                display::print_host(&ip, &host, args.skip_asn)?;
            }
            if outcome.found_destination {
                return Ok(());
            }
        }
    }

    Ok(())
}
