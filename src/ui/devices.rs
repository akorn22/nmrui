//! Device sidebar with a radios section at the bottom.

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::app::App;
use crate::state::nav::Pane;
use crate::ui::Ui;
use crate::ui::list::{
    device_columns, device_line, fit, paint_selection, pane_block, visible_range,
};

pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    let active = app.nav().pane() == Pane::Devices;
    let block = pane_block(
        Line::from(Span::styled(" Devices ", Style::default().fg(theme.fg()))),
        active,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    let radios_height = inner.height.min(5);
    let device_height = inner.height.saturating_sub(radios_height);
    let device_area = Rect::new(inner.x, inner.y, inner.width, device_height);
    let radios_area = Rect::new(inner.x, inner.y + device_height, inner.width, radios_height);

    let devices = app.visible_devices();
    let selected = app
        .nav()
        .selected(app.nav().tab(), Pane::Devices)
        .min(devices.len().saturating_sub(1));
    let height = device_area.height as usize;
    let (start, end) = visible_range(height, selected, devices.len());
    let widths = device_columns(&devices, ui, device_area.width as usize);

    if devices.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " no devices",
                Style::default().fg(theme.muted()),
            )),
            device_area,
        );
    }

    for (row, device) in devices[start..end].iter().enumerate() {
        let index = start + row;
        let rect = Rect::new(
            device_area.x,
            device_area.y + row as u16,
            device_area.width,
            1,
        );
        if index == selected && active {
            paint_selection(frame, rect, theme);
        }
        let line = device_line(device, &widths, ui);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if index == selected && active {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }

    draw_radios(frame, app, ui, radios_area);
}

fn draw_radios(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    if area.height == 0 {
        return;
    }
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .split(area);

    let sep = format!(" {}", fit("── Radios ──", area.width as usize));
    frame.render_widget(
        Paragraph::new(Span::styled(sep, Style::default().fg(theme.muted()))),
        rows[0],
    );

    let radios = app.data().radios;
    let wifi_state = if !radios.wifi_present {
        "absent"
    } else if !radios.wifi_hardware_enabled {
        "blocked"
    } else if radios.wifi_enabled {
        "on"
    } else {
        "off"
    };
    let wifi_color = if radios.wifi_enabled && radios.wifi_hardware_enabled {
        theme.green()
    } else {
        theme.muted()
    };
    let wifi = Line::from(vec![
        Span::styled(
            format!("   {} Wi-Fi", theme.icons.wifi),
            Style::default().fg(theme.blue()),
        ),
        Span::raw("  "),
        Span::styled(
            wifi_state,
            Style::default().fg(wifi_color).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(wifi).style(Style::default().bg(theme.bg())),
        rows[1],
    );

    let wwan_state = if !radios.wwan_present {
        "absent"
    } else if radios.wwan_enabled {
        "on"
    } else {
        "off"
    };
    let wwan_color = if radios.wwan_enabled {
        theme.green()
    } else {
        theme.muted()
    };
    let wwan = Line::from(vec![
        Span::styled(
            format!("   {} WWAN", theme.icons.dot),
            Style::default().fg(theme.purple()),
        ),
        Span::raw("  "),
        Span::styled(wwan_state, Style::default().fg(wwan_color)),
    ]);
    frame.render_widget(
        Paragraph::new(wwan).style(Style::default().bg(theme.bg())),
        rows[2],
    );
}
