//! Console printer

use std::{
    io::{self, Write},
    net::IpAddr,
};

use anyhow::{Context, anyhow};
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::{HostInfo, Outcome};

enum TermColor {
    White,
    Blue,
    Green,
    Gray,
    Red,
}

/// Terminal color helper
fn set_color(stream: &mut StandardStream, color: TermColor, bold: bool) -> io::Result<()> {
    match (color, bold) {
        (TermColor::White, true) => stream.set_color(ColorSpec::new().set_bold(true)),
        (TermColor::White, false) => stream.reset(),
        (TermColor::Green, false) => stream.set_color(ColorSpec::new().set_fg(Some(Color::Green))),
        (TermColor::Green, true) => {
            stream.set_color(ColorSpec::new().set_fg(Some(Color::Green)).set_bold(true))
        }
        (TermColor::Blue, false) => stream.set_color(ColorSpec::new().set_fg(Some(Color::Blue))),
        (TermColor::Blue, true) => {
            stream.set_color(ColorSpec::new().set_fg(Some(Color::Blue)).set_bold(true))
        }
        (TermColor::Red, _) => stream.set_color(ColorSpec::new().set_fg(Some(Color::Red))),
        (TermColor::Gray, _) => {
            stream.set_color(ColorSpec::new().set_fg(Some(Color::Ansi256(239))))
        }
    }
}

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
            } else if outcome.found_destination {
                print_host(&ip, &host, skip_asn, true)?;
                return Ok(());
            } else {
                print_host(&ip, &host, skip_asn, false)?;
            }
        }
    }

    Ok(())
}

/// Prints a host's info from a multi-query probe.
fn print_host(
    ip: &IpAddr,
    info: &HostInfo,
    skip_asn: bool,
    is_destination: bool,
) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);

    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    if is_destination {
        set_color(&mut stdout, TermColor::Green, true)?;
    } else {
        set_color(&mut stdout, TermColor::White, true)?;
    }

    if let Some(hostname) = &info.hostname {
        writeln!(&mut stdout, "{hostname} ({ip}) {durations_fmt}")?;
    } else {
        writeln!(&mut stdout, "{ip} {durations_fmt}")?;
    }
    if !skip_asn {
        if let Some(asn_info) = &info.asn_info {
            if is_destination {
                set_color(&mut stdout, TermColor::Green, false)?;
            } else {
                set_color(&mut stdout, TermColor::White, false)?;
            }
            writeln!(&mut stdout, "{asn_info}")?;
        } else {
            set_color(&mut stdout, TermColor::Gray, false)?;
            writeln!(&mut stdout, "[No AS info]")?;
        }
    }
    set_color(&mut stdout, TermColor::White, false)?;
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
    set_color(&mut stdout, TermColor::Blue, false)?;
    writeln!(&mut stdout, "\nTTL = {ttl}")?;
    set_color(&mut stdout, TermColor::White, false)?;
    Ok(())
}

/// Prints an error message.
pub fn print_error(msg: &str) -> io::Result<()> {
    let mut stderr = StandardStream::stderr(ColorChoice::Always);
    set_color(&mut stderr, TermColor::Red, false)?;
    writeln!(&mut stderr, "{msg}")?;
    set_color(&mut stderr, TermColor::White, false)?;
    Ok(())
}
