//! Which-key style hint bar above the bottom edge.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::app::App;
use crate::state::connect::ConnectFlow;
use crate::state::mode::Mode;
use crate::ui::Ui;

pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    if area.height == 0 {
        return;
    }
    let pairs = hints(app.mode(), ui);
    let mut spans = vec![Span::raw(" ")];
    for (index, (key, description)) in pairs.into_iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("   "));
        }
        spans.push(Span::styled(
            key.to_owned(),
            Style::default()
                .fg(theme.yellow())
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            description.to_owned(),
            Style::default().fg(theme.muted()),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.bg())),
        area,
    );
}

fn hints(mode: &Mode, ui: &Ui) -> Vec<(&'static str, &'static str)> {
    match mode {
        Mode::Browse(_) => vec![
            ("?", "help"),
            ("⏎", "connect"),
            ("d", "disconnect"),
            ("x", "forget"),
            ("a", "autoconnect"),
            ("R", "edit"),
            ("H", "add hidden"),
            ("w", "wi-fi"),
            ("r", "rescan"),
            ("/", "filter"),
            ("e", "details"),
            ("q", "quit"),
        ],
        Mode::Filter(_) => vec![("⏎", "apply"), ("Esc", "cancel"), ("type", "to filter")],
        Mode::Connect(ConnectFlow::NeedPassword(_)) => {
            vec![("⏎", "connect"), ("Esc", "cancel")]
        }
        Mode::Connect(ConnectFlow::AgentPassword(_)) => vec![("⏎", "submit"), ("Esc", "cancel")],
        Mode::Connect(ConnectFlow::InFlight(_)) => vec![("Esc", "cancel connection")],
        Mode::Connect(ConnectFlow::Failed(_)) => vec![("⏎", "retry"), ("Esc", "close")],
        Mode::ConfirmForget(_) => vec![("⏎", "forget"), ("Esc", "cancel")],
        Mode::Editor(editor) => {
            if editor.can_cycle_security() {
                vec![("⏎", "connect"), ("Tab", "security"), ("Esc", "cancel")]
            } else if editor.is_add() {
                vec![("⏎", "connect"), ("Esc", "cancel")]
            } else {
                vec![("⏎", "save"), ("Esc", "cancel")]
            }
        }
        Mode::Details(_) | Mode::Help(_) => vec![("Esc", "close")],
    }
    .into_iter()
    .map(|(key, description)| {
        if ui.theme.ascii && key == "⏎" {
            ("Enter", description)
        } else {
            (key, description)
        }
    })
    .collect()
}
