//! Lualine-style bottom statusline.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
};

use crate::app::App;
use crate::nm::DeviceKind;
use crate::state::mode::Mode;
use crate::ui::Ui;
use crate::widgets::signal;

pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border_inactive()))
        .style(Style::default().bg(theme.bg()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mode_color = mode_color(app.mode(), ui);
    let mut spans = vec![
        Span::styled(
            format!(" {} ", app.mode().name()),
            Style::default()
                .fg(theme.bg())
                .bg(mode_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            theme.icons.separator,
            Style::default().fg(theme.border_inactive()),
        ),
    ];

    match &app.data().active {
        Some(active) => {
            let icon = match active.kind {
                DeviceKind::Wifi => theme.icons.wifi,
                DeviceKind::Ethernet => theme.icons.ethernet,
                DeviceKind::Vpn => theme.icons.vpn,
                DeviceKind::Other => theme.icons.dot,
            };
            let label = match &active.interface {
                Some(interface) => format!(" {icon} {interface} · {} ", active.name),
                None => format!(" {icon} {} ", active.name),
            };
            spans.push(Span::styled(
                label,
                Style::default()
                    .fg(theme.green())
                    .add_modifier(Modifier::BOLD),
            ));
            spans.push(sep(ui));
            if let Some(ip4) = &active.ip4 {
                spans.push(Span::styled(
                    format!(" {ip4} "),
                    Style::default().fg(theme.fg()),
                ));
                spans.push(sep(ui));
            }
            if let Some(speed) = active.speed_mbps.filter(|speed| *speed > 0) {
                spans.push(Span::styled(
                    format!(" {speed} Mbps "),
                    Style::default().fg(theme.cyan()),
                ));
            } else if let Some(strength) = active.signal {
                spans.push(Span::styled(
                    format!(" {} {}% ", signal::bars(strength, theme), strength),
                    Style::default().fg(signal::color(strength, theme)),
                ));
            } else {
                spans.push(Span::styled(" — ", Style::default().fg(theme.muted())));
            }
            spans.push(sep(ui));
            spans.push(Span::styled(
                format!(" {} ", app.data().connectivity.label()),
                Style::default().fg(connectivity_color(app, ui)),
            ));
        }
        None => {
            spans.push(Span::styled(
                " disconnected ",
                Style::default().fg(theme.red()),
            ));
            spans.push(sep(ui));
            spans.push(Span::styled(
                format!(" {} ", app.data().connectivity.label()),
                Style::default().fg(theme.muted()),
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.bg())),
        inner,
    );
}

fn sep(ui: &Ui) -> Span<'static> {
    Span::styled(
        ui.theme.icons.separator,
        Style::default().fg(ui.theme.border_inactive()),
    )
}

fn mode_color(mode: &Mode, ui: &Ui) -> ratatui::style::Color {
    let theme = &ui.theme;
    match mode {
        Mode::Browse(_) => theme.blue(),
        Mode::Filter(_) => theme.purple(),
        Mode::Connect(_) => theme.yellow(),
        Mode::ConfirmForget(_) => theme.red(),
        Mode::Editor(editor) => {
            if editor.kind().is_add() {
                theme.blue()
            } else {
                theme.cyan()
            }
        }
        Mode::Details(_) | Mode::Help(_) => theme.cyan(),
    }
}

fn connectivity_color(app: &App, ui: &Ui) -> ratatui::style::Color {
    use crate::nm::Connectivity;
    match app.data().connectivity {
        Connectivity::Full => ui.theme.green(),
        Connectivity::Limited | Connectivity::Portal => ui.theme.yellow(),
        Connectivity::None => ui.theme.red(),
        Connectivity::Unknown => ui.theme.muted(),
    }
}
