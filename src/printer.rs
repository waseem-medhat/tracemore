//! Console printer

use std::net::IpAddr;

use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::{HostInfo, Outcome};

pub async fn print_outcomes(
    tracer_rx: &mut UnboundedReceiver<anyhow::Result<Outcome>>,
    max_hops: u32,
) -> anyhow::Result<()> {
    for ttl in 1..=max_hops {
        let Some(outcome) = tracer_rx.recv().await else {
            return Ok(());
        };
        let outcome = outcome?;

        if outcome.hosts.is_empty() {
            println!("{ttl:>2} [no response]");
        }

        for (ip, host) in outcome.hosts {
            print_host_classic(ttl, &ip, &host);
        }
    }

    Ok(())
}

/// Prints a host's info from a multi-query probe in "classic" mode, i.e., matching the original
/// `traceroute` tool.
fn print_host_classic(ttl: u32, ip: &IpAddr, info: &HostInfo) {
    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    if let Some(hostname) = &info.hostname {
        println!("{ttl:>2} {hostname} ({ip}) {durations_fmt}");
    } else {
        println!("{ttl:>2} {ip} ({ip}) {durations_fmt}");
    }
}
