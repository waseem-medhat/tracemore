use std::{
    io::{self, Write},
    net::IpAddr,
};

use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};

use crate::probe::HostInfo;

/// Prints a no-response message.
pub fn no_response() -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_fg(Some(Color::Red)))?;
    writeln!(&mut stdout, "[No response]")?;
    stdout.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}

/// Prints a host's info from a multi-query probe.
pub fn host(ip: &IpAddr, info: &HostInfo, skip_asn: bool) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_bold(true))?;

    let durations_fmt = info
        .durations
        .iter()
        .map(|d| format!("{d:.1?}"))
        .collect::<Vec<_>>()
        .join(" ");

    writeln!(&mut stdout, "{} ({}) {}", info.hostname, ip, durations_fmt)?;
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

/// Prints TTL number.
pub fn ttl(ttl: u32) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_fg(Some(Color::Blue)))?;
    writeln!(&mut stdout, "\nTTL = {ttl}")?;
    stdout.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}
