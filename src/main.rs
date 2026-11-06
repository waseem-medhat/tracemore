//! Tracemore's entry point
mod probe;

use std::net::{SocketAddr, ToSocketAddrs};

use anyhow::{Context, bail};
use clap::Parser;

use crate::probe::{Probe, ProbeOutcome};

#[derive(Parser)]
struct Args {
    host: String,

    #[arg(short, long, default_value_t = 64)]
    max_hops: u32,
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

    let mut probe = Probe::new(target_addr).context("couldn't create probe")?;

    for ttl in 1..=args.max_hops {
        match probe.send(ttl).context("probe error")? {
            ProbeOutcome::Ttl(recv_hostname, recv_ip, elapsed) => {
                println!("{ttl:>2} {recv_hostname} ({recv_ip}) {elapsed:.3?}");
            }
            ProbeOutcome::FoundDestination(recv_hostname, recv_ip, elapsed) => {
                println!("{ttl:>2} {recv_hostname} ({recv_ip}) {elapsed:.3?}");
                break;
            }
            ProbeOutcome::NoResponse => println!("{ttl:>2} * * *"),
        }
    }

    Ok(())
}
