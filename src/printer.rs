//! Console printer

use std::{
    io::{self, Write},
    net::IpAddr,
};

use anyhow::{Context, anyhow};
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::{HostInfo, Outcome};

pub async fn print_outcomes(
    tracer_rx: &mut UnboundedReceiver<anyhow::Result<Outcome>>,
    max_hops: u32,
    classic: bool,
    skip_asn: bool,
) -> anyhow::Result<()> {
    for ttl in 1..=max_hops {
        if !classic {
            print_ttl(ttl)?;
        }

        let outcome = tracer_rx
            .recv()
            .await
            .ok_or(anyhow!("no outcome received"))?
            .context("probe error")?;

        if outcome.hosts.is_empty() {
            if classic {
                print_error(&format!("{ttl:>2} [no response]"))?;
            } else {
                print_error("[no response]")?;
            }
        }

        for (ip, host) in outcome.hosts {
            if classic {
                print_host_classic(ttl, &ip, &host);
            } else {
                print_host(&ip, &host, skip_asn)?;
            }
            if outcome.found_destination {
                return Ok(());
            }
        }
    }

    Ok(())
}

/// Prints a host's info from a multi-query probe.
fn print_host(ip: &IpAddr, info: &HostInfo, skip_asn: bool) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_bold(true))?;

    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    if let Some(hostname) = &info.hostname {
        writeln!(&mut stdout, "{hostname} ({ip}) {durations_fmt}")?;
    } else {
        writeln!(&mut stdout, "{ip} {durations_fmt}")?;
    };
    if !skip_asn {
        if let Some(asn_info) = &info.asn_info {
            stdout.set_color(ColorSpec::new().set_fg(Some(Color::Green)))?;
            writeln!(&mut stdout, "{asn_info}")?;
        } else {
            stdout.set_color(ColorSpec::new().set_fg(Some(Color::Ansi256(239))))?;
            writeln!(&mut stdout, "[No AS info]")?;
        }
    }
    stdout.set_color(ColorSpec::new().set_reset(true))?;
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

/// Prints TTL number.
fn print_ttl(ttl: u32) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_fg(Some(Color::Blue)))?;
    writeln!(&mut stdout, "\nTTL = {ttl}")?;
    stdout.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}

/// Prints an error message.
pub fn print_error(msg: &str) -> io::Result<()> {
    let mut stderr = StandardStream::stderr(ColorChoice::Always);
    stderr.set_color(ColorSpec::new().set_fg(Some(Color::Red)))?;
    writeln!(&mut stderr, "{msg}")?;
    stderr.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}
