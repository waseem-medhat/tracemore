//! Console printer

use std::{
    io::{self, Write},
    net::IpAddr,
};

use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::{HostInfo, Outcome};

enum TermColor {
    White,
    Red,
}

/// Terminal color helper
fn set_color(stream: &mut StandardStream, color: TermColor, bold: bool) -> io::Result<()> {
    match (color, bold) {
        (TermColor::White, true) => stream.set_color(ColorSpec::new().set_bold(true)),
        (TermColor::White, false) => stream.reset(),
        (TermColor::Red, _) => stream.set_color(ColorSpec::new().set_fg(Some(Color::Red))),
    }
}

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
            print_error(&format!("{ttl:>2} [no response]"))?;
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

/// Prints an error message.
pub fn print_error(msg: &str) -> io::Result<()> {
    let mut stderr = StandardStream::stderr(ColorChoice::Always);
    set_color(&mut stderr, TermColor::Red, false)?;
    writeln!(&mut stderr, "{msg}")?;
    set_color(&mut stderr, TermColor::White, false)?;
    Ok(())
}
