//! Tracemore's entry point
mod asn;
mod print;
mod probe;

use std::net::{SocketAddr, ToSocketAddrs};

use anyhow::{Context, bail};
use clap::Parser;

use crate::probe::{ProbeOutcome, Tracer};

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
}

const PORT: u16 = 33434;

fn main() -> anyhow::Result<()> {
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

    for ttl in 1..=args.max_hops {
        println!("\nTTL: {ttl}");
        tracer.set_ttl(ttl).context("couldn't set ttl")?;
        for outcome in tracer.probe(args.n_queries) {
            match outcome? {
                ProbeOutcome::Ttl(hop) => {
                    let _ = print::hop(&hop);
                }
                ProbeOutcome::FoundDestination(hop) => {
                    let _ = print::hop(&hop);
                    return Ok(());
                }
                ProbeOutcome::NoResponse => println!("*"),
            }
        }
    }

    Ok(())
}
