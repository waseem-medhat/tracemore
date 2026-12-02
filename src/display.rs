//! Printing and TUI display utilities
use std::{
    io::{self, Write},
    net::IpAddr,
};

use ratatui::{
    DefaultTerminal, Frame,
    buffer::Buffer,
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::Style,
    widgets::{Block, Paragraph, Widget},
};
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};

use crate::tracer::{HostInfo, Outcome};

#[derive(Default)]
struct App {
    outcomes: Vec<Outcome>,
    exit: bool,
}

// TODO: delete allow
#[allow(clippy::while_immutable_condition)]
impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        while !self.exit {
            terminal.draw(|frame| self.draw(frame))?;
            self.handle_events()?;
        }
        Ok(())
    }

    fn draw(&self, frame: &mut Frame) {
        frame.render_widget(self, frame.area());
    }

    fn handle_events(&mut self) -> io::Result<()> {
        match event::read()? {
            Event::Key(key_event) if key_event.kind == KeyEventKind::Press => {
                match key_event.code {
                    KeyCode::Char('q') => self.exit = true,
                    KeyCode::Char('c') if key_event.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.exit = true;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Widget for &App {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let block = Block::bordered()
            .title("TRACEMORE")
            .border_style(Style::new().dark_gray());
        Paragraph::new("Hello worldz")
            .centered()
            .block(block)
            .render(area, buf);
    }
}

pub fn start_tui() -> io::Result<()> {
    ratatui::run(|term| App::default().run(term))
}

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
