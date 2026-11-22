use std::io::{self, Write};

use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};

use crate::probe::Hop;

/// Prints TTL number.
pub fn ttl(ttl: u32) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    stdout.set_color(ColorSpec::new().set_fg(Some(Color::Blue)).set_bold(true))?;
    writeln!(&mut stdout, "\nTTL = {ttl}")?;
    stdout.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}

/// Pretty-prints hop info.
pub fn hop(h: &Hop) -> io::Result<()> {
    let mut stdout = StandardStream::stdout(ColorChoice::Always);
    // stdout.set_color(ColorSpec::new().set_fg(Some(Color::Green)))?;
    writeln!(&mut stdout, "{} ({}) {:.3?}", h.hostname, h.ip, h.duration)?;
    if let Some(info) = &h.asn_info {
        stdout.set_color(ColorSpec::new().set_fg(Some(Color::Yellow)))?;
        writeln!(&mut stdout, "{info}")?;
    } else {
        stdout.set_color(ColorSpec::new().set_fg(Some(Color::Ansi256(239))))?;
        writeln!(&mut stdout, "[No AS info]")?;
    }
    stdout.set_color(ColorSpec::new().set_reset(true))?;
    Ok(())
}
