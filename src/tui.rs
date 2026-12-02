//! TUI display
use std::io::{self};

use ratatui::{
    DefaultTerminal, Frame,
    buffer::Buffer,
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::Style,
    widgets::{Block, Paragraph, Widget},
};

use crate::tracer::Outcome;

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
