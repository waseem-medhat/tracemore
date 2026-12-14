//! TUI display
use std::io::{self};
use std::net::SocketAddr;
use std::time::Duration;

use ratatui::crossterm::event::poll;
use ratatui::layout::Constraint;
use ratatui::style::Color;
use ratatui::text::Line;
use ratatui::widgets::{Padding, Row, Table};
use ratatui::{
    DefaultTerminal, Frame,
    buffer::Buffer,
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::Style,
    widgets::{Block, Widget},
};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::Probe;

struct App {
    target_host: String,
    target_addr: SocketAddr,
    tracer_rx: UnboundedReceiver<anyhow::Result<Probe>>,
    probes: Vec<Probe>,
    exit: bool,
}

impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        while !self.exit {
            self.maybe_recv_probe();
            terminal.draw(|frame| self.draw(frame))?;
            self.handle_events()?;
        }
        Ok(())
    }

    fn draw(&self, frame: &mut Frame) {
        let area = frame.area();

        let outer_block = Block::bordered()
            .title(" TRACEMORE ")
            .title(Line::from(format!(" {} ", self.target_host)).right_aligned())
            .padding(Padding::symmetric(2, 1))
            .border_style(Style::new().dark_gray());

        let inner_area = outer_block.inner(area);

        frame.render_widget(outer_block, area);
        frame.render_widget(self, inner_area);
    }

    fn handle_events(&mut self) -> io::Result<()> {
        if let Ok(false) = poll(Duration::from_millis(100)) {
            return Ok(());
        }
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

    fn maybe_recv_probe(&mut self) {
        if let Ok(Ok(probe)) = self.tracer_rx.try_recv() {
            self.probes.push(probe);
        }
    }
}

impl Widget for &App {
    fn render(self, area: Rect, buf: &mut Buffer) {
        // empty strings are fake padding
        let header = Row::new(["", "TTL", "Host", "Time", "Country", "AS Name", ""])
            .style(Style::new().bold().black().bg(Color::DarkGray));

        let mut rows = vec![];
        for probe in &self.probes {
            if probe.hosts.is_empty() {
                rows.push(
                    Row::new([
                        String::new(),
                        format!("{:>3}", probe.ttl),
                        String::from("[No response]"),
                        String::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ])
                    .style(Style::new().red()),
                );
            }

            for (i, (ip, info)) in probe.hosts.iter().enumerate() {
                let ttl_fmt = if i == 0 {
                    format!("{:>3}", probe.ttl)
                } else {
                    String::new()
                };
                let durations_fmt = info
                    .rtts
                    .iter()
                    .map(|d| format!("{d:.1?}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let host_fmt = if let Some(hostname) = &info.name {
                    format!("{hostname} ({ip})")
                } else {
                    ip.to_string()
                };
                let (asn_name, country) = match &info.asn_info {
                    Some(info) => (info.name.clone(), info.country.clone()),
                    None => (String::from("-"), String::from("-")),
                };

                let row = if probe.hosts.keys().any(|ip| *ip == self.target_addr.ip()) {
                    Row::new([
                        String::new(),
                        ttl_fmt,
                        host_fmt,
                        durations_fmt,
                        country,
                        asn_name,
                        String::new(),
                    ])
                    .style(Style::new().green())
                } else {
                    Row::new([
                        String::new(),
                        ttl_fmt,
                        host_fmt,
                        durations_fmt,
                        country,
                        asn_name,
                        String::new(),
                    ])
                };
                rows.push(row);
            }
        }

        let widths = [
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Fill(1),
            Constraint::Length(23),
            Constraint::Length(7),
            Constraint::Fill(1),
            Constraint::Length(1),
        ];
        let table = Table::new(rows, widths).header(header).column_spacing(2);
        table.render(area, buf);
    }
}

pub fn start(
    tracer_rx: UnboundedReceiver<anyhow::Result<Probe>>,
    target_host: String,
    target_addr: SocketAddr,
) -> io::Result<()> {
    let mut app = App {
        target_addr,
        target_host,
        tracer_rx,
        exit: false,
        probes: vec![],
    };
    ratatui::run(|term| app.run(term))
}
