//! Bufferline-style tab bar.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
};

use crate::app::App;
use crate::state::nav::Tab;
use crate::ui::Ui;

pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border_inactive()))
        .style(Style::default().bg(theme.bg()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut spans = vec![Span::raw(" ")];
    for (index, tab) in Tab::ALL.into_iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(
                theme.icons.separator,
                Style::default().fg(theme.border_inactive()),
            ));
        }
        let count = count_for(app, tab);
        let icon = icon_for(tab, ui);
        let text = format!(" {icon} {} {count} ", tab.label());
        let style = if app.nav().tab() == tab {
            Style::default()
                .fg(theme.blue())
                .bg(theme.selection())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.muted())
        };
        spans.push(Span::styled(text, style));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.bg())),
        inner,
    );
}

fn count_for(app: &App, tab: Tab) -> usize {
    match tab {
        Tab::Wifi => app.data().networks.len(),
        Tab::Ethernet => app.data().ethernet_devices().len(),
        Tab::Vpn => app.data().vpns.len(),
        Tab::Saved => app.data().saved.len(),
    }
}

fn icon_for(tab: Tab, ui: &Ui) -> &'static str {
    match tab {
        Tab::Wifi => ui.theme.icons.wifi,
        Tab::Ethernet => ui.theme.icons.ethernet,
        Tab::Vpn => ui.theme.icons.vpn,
        Tab::Saved => ui.theme.icons.saved,
    }
}
