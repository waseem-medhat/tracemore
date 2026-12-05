//! TUI display
use std::io::{self};
use std::time::Duration;

use ratatui::crossterm::event::poll;
use ratatui::layout::Constraint;
use ratatui::widgets::{Row, Table};
use ratatui::{
    DefaultTerminal, Frame,
    buffer::Buffer,
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::Style,
    widgets::{Block, Widget},
};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::Outcome;

struct App {
    tracer_rx: UnboundedReceiver<anyhow::Result<Outcome>>,
    outcomes: Vec<Outcome>,
    exit: bool,
}

// TODO: delete allow
#[allow(clippy::while_immutable_condition)]
impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        while !self.exit {
            self.maybe_recv_outcome();
            terminal.draw(|frame| self.draw(frame))?;
            self.handle_events()?;
        }
        Ok(())
    }

    fn draw(&self, frame: &mut Frame) {
        let area = frame.area();

        let outer_block = Block::bordered()
            .title("TRACEMORE")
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

    fn maybe_recv_outcome(&mut self) {
        if let Ok(Ok(outcome)) = self.tracer_rx.try_recv() {
            self.outcomes.push(outcome);
        }
    }
}

impl Widget for &App {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let header = Row::new(["IP", "Host", "Time", "ASN info"]).style(Style::new().bold().blue());

        let mut rows = vec![];
        for outcome in &self.outcomes {
            for (ip, info) in &outcome.hosts {
                let durations_fmt = info
                    .durations
                    .iter()
                    .map(|d| format!("{d:.1?}"))
                    .collect::<Vec<_>>()
                    .join(" ");

                let row = Row::new([
                    format!("{ip}"),
                    info.hostname.clone().unwrap_or_default(),
                    durations_fmt,
                    info.asn_info.clone().unwrap_or_default(),
                ]);
                rows.push(row);
            }
        }

        let widths = [
            Constraint::Percentage(15),
            Constraint::Percentage(15),
            Constraint::Percentage(20),
            Constraint::Percentage(50),
        ];
        let table = Table::new(rows, widths).header(header).column_spacing(1);
        table.render(area, buf);
    }
}

pub fn start_tui(tracer_rx: UnboundedReceiver<anyhow::Result<Outcome>>) -> io::Result<()> {
    let mut app = App {
        tracer_rx,
        exit: false,
        outcomes: vec![],
    };
    ratatui::run(|term| app.run(term))
}
