//! Tracemore's entry point
mod args;
mod asn;
mod printer;
mod tracer;
mod tui;

use std::fs::File;
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs};

use anyhow::Context;
use clap::Parser;

use crate::args::Args;
use crate::tracer::Tracer;

const PORT: u16 = 33434;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let target_addrs: Vec<SocketAddr> = (args.host.as_str(), PORT)
        .to_socket_addrs()
        .context("couldn't resolve given hostname")?
        .collect();

    let Some(target_addr) = target_addrs.first() else {
        // Normally it shouldn't be possible to resolve to zero addresses (without an error).
        unreachable!();
    };

    let skip_asn = args.classic || args.skip_asn;
    let tracer = Tracer::new(*target_addr, args.max_hops, args.n_queries, skip_asn)
        .context("couldn't initialize tracer")?;

    let mut tracer_rx = tracer.run();

    // TUI mode
    if !args.classic && args.output.is_none() {
        return tui::start(tracer_rx).context("tui error");
    }

    // Output mode
    if let Some(file_path) = args.output {
        let mut file = File::create(file_path).context("couldn't create file")?;
        let mut outcomes = Vec::with_capacity(args.max_hops as usize);

        for _ttl in 1..=args.max_hops {
            let Some(Ok(outcome)) = tracer_rx.recv().await else {
                break;
            };
            outcomes.push(outcome);
        }

        let json_str = serde_json::to_string(&outcomes).context("couldn't serialize json")?;
        file.write_all(json_str.as_bytes())
            .context("couldn't write json file")?;

        return Ok(());
    }

    // Classic mode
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
