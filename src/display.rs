//! Printing and TUI display utilities
use std::{
    io::{self, Write},
    net::IpAddr,
};

use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};

use crate::probe::HostInfo;

/// Prints a host's info from a multi-query probe.
pub fn print_host(ip: &IpAddr, info: &HostInfo, skip_asn: bool) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_bold(true))?;

    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    writeln!(&mut stdout, "{} ({ip}) {durations_fmt}", info.hostname)?;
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
pub fn print_host_classic(ttl: u32, ip: &IpAddr, info: &HostInfo) {
    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    println!("{ttl:>2} {} ({ip}) {durations_fmt}", info.hostname);
}

/// Prints TTL number.
pub fn print_ttl(ttl: u32) -> io::Result<()> {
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
