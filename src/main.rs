//! Tracemore's entry point
mod args;
mod asn;
mod printer;
mod tracer;
mod tui;

use anyhow::Context;
use clap::Parser;
use std::net::ToSocketAddrs;

use crate::args::Args;
use crate::tracer::Tracer;

const PORT: u16 = 33434;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let mut target_addrs = (args.host.as_str(), PORT)
        .to_socket_addrs()
        .context("couldn't resolve given hostname")?;

    let Some(target_addr) = target_addrs.next() else {
        // Normally it shouldn't be possible to resolve to zero addresses (without an error).
        unreachable!();
    };

    let skip_asn = args.classic || args.skip_asn;
    let tracer = Tracer::new(target_addr, args.max_hops, args.n_queries, skip_asn)
        .context("couldn't initialize tracer")?;

    let mut tracer_rx = tracer.run();

    if !args.classic {
        return tui::start(tracer_rx).context("tui error");
    }

    if target_addrs.len() > 1 {
        println!(
            "{} has multiple addresses; using {}",
            args.host,
            target_addr.ip()
        );
    }
    println!(
        "traceroute to {} ({}), {} hops max, 32 byte packets",
        args.host,
        target_addr.ip(),
        args.max_hops,
    );

    printer::print_outcomes(&mut tracer_rx, args.max_hops)
        .await
        .context("print error")
}
