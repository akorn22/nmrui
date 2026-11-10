//! Device sidebar with a radios section below the device rows.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::nm::Radios;
use crate::state::data::NetworkData;
use crate::state::nav::Pane;
use crate::ui::Ui;
use crate::ui::columns::{self, Cell};
use crate::ui::list::{DEVICE_COLUMNS, device_line, paint_selection, pane_block, visible_range};

/// Rows used by the radios section: the separator and the two radio rows.
const RADIOS_HEIGHT: u16 = 3;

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

    let radios = &app.data().radios;
    let widths = columns::layout(
        DEVICE_COLUMNS,
        &natural_widths(app.data()),
        inner.width as usize,
    );

    // The radios sit directly below the device rows, with any spare height
    // left below them rather than stretched into a gap.
    let devices = app.visible_devices();
    let radios_height = RADIOS_HEIGHT.min(inner.height);
    let available = inner.height - radios_height;
    let device_height = (devices.len().max(1) as u16).min(available);
    let device_area = Rect::new(inner.x, inner.y, inner.width, device_height);
    let radios_area = Rect::new(inner.x, inner.y + device_height, inner.width, radios_height);

    let selected = app
        .nav()
        .selected(app.nav().tab(), Pane::Devices)
        .min(devices.len().saturating_sub(1));
    let (start, end) = visible_range(device_area.height as usize, selected, devices.len());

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

    draw_radios(frame, radios, ui, radios_area, &widths);
}

/// Natural width of the sidebar content, borders excluded.
///
/// Used by the layout to size the sidebar to its content.
#[must_use]
pub fn natural_width(data: &NetworkData) -> u16 {
    columns::total_width(&natural_widths(data)) as u16
}

/// Widest content of each sidebar column: icon, interface/radio label, state.
///
/// The icon column is a one-cell leading space plus a single-cell glyph, which
/// both the Nerd and ASCII icon sets use.
fn natural_widths(data: &NetworkData) -> [usize; 3] {
    const ICON_COLUMN: usize = 2;
    let mut interface = UnicodeWidthStr::width("Wi-Fi").max(UnicodeWidthStr::width("WWAN"));
    let mut state = UnicodeWidthStr::width(wifi_state(&data.radios))
        .max(UnicodeWidthStr::width(wwan_state(&data.radios)));
    for device in &data.devices {
        interface = interface.max(UnicodeWidthStr::width(device.interface.as_str()));
        state = state.max(UnicodeWidthStr::width(device.state.label()));
    }
    [ICON_COLUMN, interface, state]
}

fn radio_rows(radios: &Radios) -> [RadioRow<'_>; 2] {
    [
        RadioRow {
            radios,
            kind: RadioKind::Wifi,
        },
        RadioRow {
            radios,
            kind: RadioKind::Wwan,
        },
    ]
}

fn draw_radios(frame: &mut Frame, radios: &Radios, ui: &Ui, area: Rect, widths: &[usize]) {
    let theme = &ui.theme;
    if area.height == 0 {
        return;
    }

    frame.render_widget(
        Paragraph::new(Span::styled(
            separator(area.width),
            Style::default().fg(theme.muted()),
        )),
        Rect::new(area.x, area.y, area.width, 1),
    );

    for (index, row) in radio_rows(radios).iter().enumerate() {
        let y = area.y + 1 + index as u16;
        if y >= area.y + area.height {
            break;
        }
        let rect = Rect::new(area.x, y, area.width, 1);
        let line = columns::line(widths, DEVICE_COLUMNS, row.cells(ui));
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(theme.bg())),
            rect,
        );
    }
}

/// `── Radios ────…` across the full pane width, in the muted separator style.
fn separator(width: u16) -> String {
    const PREFIX: &str = "── Radios ";
    const PREFIX_WIDTH: u16 = 10;
    if width <= PREFIX_WIDTH {
        return PREFIX.chars().take(width as usize).collect();
    }
    let mut out = String::with_capacity(width as usize);
    out.push_str(PREFIX);
    out.extend(std::iter::repeat_n('─', (width - PREFIX_WIDTH) as usize));
    out
}

fn wifi_state(radios: &Radios) -> &'static str {
    if !radios.wifi_present {
        "absent"
    } else if !radios.wifi_hardware_enabled {
        "blocked"
    } else if radios.wifi_enabled {
        "on"
    } else {
        "off"
    }
}

fn wwan_state(radios: &Radios) -> &'static str {
    if !radios.wwan_present {
        "absent"
    } else if radios.wwan_enabled {
        "on"
    } else {
        "off"
    }
}

#[derive(Debug, Clone, Copy)]
enum RadioKind {
    Wifi,
    Wwan,
}

/// One row of the radios section, laid out with the same columns as the
/// device rows so the labels and states line up with them.
struct RadioRow<'a> {
    radios: &'a Radios,
    kind: RadioKind,
}

impl RadioRow<'_> {
    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let (icon, icon_color, label, state, state_color, bold) = match self.kind {
            RadioKind::Wifi => {
                let state = wifi_state(self.radios);
                let color = if self.radios.wifi_enabled && self.radios.wifi_hardware_enabled {
                    theme.green()
                } else {
                    theme.muted()
                };
                (theme.icons.wifi, theme.blue(), "Wi-Fi", state, color, true)
            }
            RadioKind::Wwan => {
                let state = wwan_state(self.radios);
                let color = if self.radios.wwan_enabled {
                    theme.green()
                } else {
                    theme.muted()
                };
                (
                    theme.icons.wwan,
                    theme.purple(),
                    "WWAN",
                    state,
                    color,
                    false,
                )
            }
        };
        let state_style = Style::default().fg(state_color).add_modifier(if bold {
            Modifier::BOLD
        } else {
            Modifier::empty()
        });
        vec![
            Cell::new(format!(" {icon}"), Style::default().fg(icon_color)),
            Cell::new(label, Style::default().fg(theme.fg())),
            Cell::new(state, state_style),
        ]
    }
}
