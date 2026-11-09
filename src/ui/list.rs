//! Shared list rendering helpers.

use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
};
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::nm::{Device, DeviceKind, SavedKind, SavedProfile, VpnProfile, WifiNetwork};
use crate::state::nav::{Pane, Tab};
use crate::theme::Theme;
use crate::ui::Ui;
use crate::widgets::signal;

/// Truncate to `width` display cells, using an ellipsis when necessary.
#[must_use]
pub fn fit(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for character in text.chars() {
        let char_width = unicode_width::UnicodeWidthChar::width(character).unwrap_or(0);
        if used + char_width + 1 > width {
            break;
        }
        out.push(character);
        used += char_width;
    }
    out.push('…');
    out
}

/// Truncate and pad to exactly `width` display cells.
#[must_use]
pub fn pad(text: &str, width: usize) -> String {
    let fitted = fit(text, width);
    let used = UnicodeWidthStr::width(fitted.as_str());
    let mut out = fitted;
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Visible row range for a scrolled list that keeps `selected` on screen.
#[must_use]
pub fn visible_range(height: usize, selected: usize, len: usize) -> (usize, usize) {
    if height == 0 || len == 0 {
        return (0, 0);
    }
    let start = if selected >= height {
        selected + 1 - height
    } else {
        0
    };
    (start, (start + height).min(len))
}

/// Fill the background for the whole frame.
pub fn paint_background(frame: &mut Frame, area: Rect, theme: &Theme) {
    frame
        .buffer_mut()
        .set_style(area, Style::default().bg(theme.bg()).fg(theme.fg()));
}

/// Highlight the full width of a selected row.
pub fn paint_selection(frame: &mut Frame, area: Rect, theme: &Theme) {
    frame
        .buffer_mut()
        .set_style(area, Style::default().bg(theme.selection()).fg(theme.fg()));
}

/// Standard rounded pane block.
#[must_use]
pub fn pane_block<'a>(title: Line<'a>, active: bool, theme: &Theme) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if active {
            theme.border_active()
        } else {
            theme.border_inactive()
        }))
        .style(Style::default().bg(theme.bg()))
        .title(title)
}

/// Render the main list for the current tab.
pub fn draw(frame: &mut Frame, app: &App, ui: &Ui, area: Rect) {
    let theme = &ui.theme;
    let tab = app.nav().tab();
    let pane_active = app.nav().pane() == Pane::List;
    let mut title = format!(" {} {} ", tab_icon(tab, ui), tab.label());
    let scan_label = app.scan_label(std::time::Instant::now());
    title.push_str("· ");
    title.push_str(&scan_label);
    if let Some(filter) = app.active_filter() {
        title.push_str("  /");
        title.push_str(&fit(filter, 18));
    }
    title.push(' ');

    let block = pane_block(
        Line::from(Span::styled(title, Style::default().fg(theme.fg()))),
        pane_active,
        theme,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 {
        return;
    }

    // The list keeps its own selection while the device sidebar is focused.
    let selected = app.nav().selected(tab, Pane::List);
    let len = match tab {
        Tab::Wifi => draw_wifi(frame, app, ui, inner, selected),
        Tab::Ethernet => draw_ethernet(frame, app, ui, inner, selected),
        Tab::Vpn => draw_vpns(frame, app, ui, inner, selected),
        Tab::Saved => draw_saved(frame, app, ui, inner, selected),
    };

    if len == 0 {
        let (message, hint) = empty_message(tab, app);
        let lines = vec![
            Line::from(Span::styled(message, Style::default().fg(theme.muted()))),
            Line::from(Span::styled(hint, Style::default().fg(theme.muted()))),
        ];
        frame.render_widget(
            Paragraph::new(lines).style(Style::default().bg(theme.bg())),
            inner,
        );
    }
}

fn draw_wifi(
    frame: &mut Frame,
    app: &App,
    ui: &Ui,
    inner: ratatui::layout::Rect,
    selected: usize,
) -> usize {
    let theme = &ui.theme;
    let networks = app.visible_networks();
    let list_active = app.nav().pane() == Pane::List;
    let height = inner.height as usize;
    let (start, end) = visible_range(height, selected, networks.len());
    let width = inner.width as usize;

    for (row, network) in networks[start..end].iter().enumerate() {
        let index = start + row;
        let rect = ratatui::layout::Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
        if list_active && index == selected {
            paint_selection(frame, rect, theme);
        }
        let line = wifi_line(network, width, ui);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if list_active && index == selected {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }
    networks.len()
}

fn draw_ethernet(
    frame: &mut Frame,
    app: &App,
    ui: &Ui,
    inner: ratatui::layout::Rect,
    selected: usize,
) -> usize {
    let theme = &ui.theme;
    let devices = app.visible_ethernet();
    let list_active = app.nav().pane() == Pane::List;
    let height = inner.height as usize;
    let (start, end) = visible_range(height, selected, devices.len());
    let width = inner.width as usize;

    for (row, device) in devices[start..end].iter().enumerate() {
        let index = start + row;
        let rect = ratatui::layout::Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
        if list_active && index == selected {
            paint_selection(frame, rect, theme);
        }
        let line = ethernet_line(device, width, ui);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if list_active && index == selected {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }
    devices.len()
}

fn draw_vpns(
    frame: &mut Frame,
    app: &App,
    ui: &Ui,
    inner: ratatui::layout::Rect,
    selected: usize,
) -> usize {
    let theme = &ui.theme;
    let vpns = app.visible_vpns();
    let list_active = app.nav().pane() == Pane::List;
    let height = inner.height as usize;
    let (start, end) = visible_range(height, selected, vpns.len());
    let width = inner.width as usize;

    for (row, vpn) in vpns[start..end].iter().enumerate() {
        let index = start + row;
        let rect = ratatui::layout::Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
        if list_active && index == selected {
            paint_selection(frame, rect, theme);
        }
        let line = vpn_line(vpn, width, ui);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if list_active && index == selected {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }
    vpns.len()
}

fn draw_saved(
    frame: &mut Frame,
    app: &App,
    ui: &Ui,
    inner: ratatui::layout::Rect,
    selected: usize,
) -> usize {
    let theme = &ui.theme;
    let saved = app.visible_saved();
    let list_active = app.nav().pane() == Pane::List;
    let height = inner.height as usize;
    let (start, end) = visible_range(height, selected, saved.len());
    let width = inner.width as usize;

    for (row, profile) in saved[start..end].iter().enumerate() {
        let index = start + row;
        let rect = ratatui::layout::Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
        if list_active && index == selected {
            paint_selection(frame, rect, theme);
        }
        let line = saved_line(profile, width, ui);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if list_active && index == selected {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }
    saved.len()
}

fn wifi_line<'a>(network: &WifiNetwork, width: usize, ui: &Ui) -> Line<'a> {
    let theme = &ui.theme;
    let ssid_width = width.saturating_sub(2 + 9 + 5 + 5 + 3 + 2).max(6);
    let signal_color = signal::color(network.signal, theme);
    let security_color = security_color(network.security, theme);
    let suffix = if network.active {
        Span::styled(
            format!(" {}", theme.icons.connected),
            Style::default()
                .fg(theme.green())
                .add_modifier(Modifier::BOLD),
        )
    } else if network.saved {
        Span::styled(
            format!(" {}", theme.icons.saved),
            Style::default().fg(theme.muted()),
        )
    } else {
        Span::raw(" ")
    };

    Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.wifi),
            Style::default().fg(if network.active {
                theme.green()
            } else {
                theme.blue()
            }),
        ),
        Span::styled(
            pad(&network.ssid, ssid_width),
            Style::default()
                .fg(if network.active {
                    theme.green()
                } else {
                    theme.fg()
                })
                .add_modifier(if network.active {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        ),
        Span::styled(
            pad(network.security.label(), 9),
            Style::default().fg(security_color),
        ),
        Span::styled(pad(network.band(), 5), Style::default().fg(theme.muted())),
        Span::styled(
            format!("{} ", signal::bars(network.signal, theme)),
            Style::default().fg(signal_color),
        ),
        Span::styled(
            format!("{:>3}% ", network.signal),
            Style::default().fg(signal_color),
        ),
        suffix,
    ])
}

fn ethernet_line<'a>(device: &Device, width: usize, ui: &Ui) -> Line<'a> {
    let theme = &ui.theme;
    let ip = device.ip4.as_deref().unwrap_or("—");
    let speed = device
        .speed_mbps
        .filter(|speed| *speed > 0)
        .map_or_else(|| "—".into(), |speed| format!("{speed}M"));
    let interface_width = 12.min(width / 4).max(6);
    let state_width = 12.min(width / 4).max(6);
    let speed_width = 6;
    let ip_width = width
        .saturating_sub(2 + interface_width + state_width + speed_width + 2)
        .max(6);
    let state_color = if device.state.is_connected() {
        theme.green()
    } else if device.state.is_transitional() {
        theme.yellow()
    } else {
        theme.muted()
    };
    let suffix = if device.state.is_connected() {
        Span::styled(
            format!(" {}", theme.icons.connected),
            Style::default().fg(theme.green()),
        )
    } else {
        Span::raw(" ")
    };

    Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.ethernet),
            Style::default().fg(theme.cyan()),
        ),
        Span::styled(
            pad(&device.interface, interface_width),
            Style::default().fg(theme.fg()),
        ),
        Span::styled(
            pad(device.state.label(), state_width),
            Style::default().fg(state_color),
        ),
        Span::styled(pad(ip, ip_width), Style::default().fg(theme.fg())),
        Span::styled(pad(&speed, speed_width), Style::default().fg(theme.muted())),
        suffix,
    ])
}

fn vpn_line<'a>(vpn: &VpnProfile, width: usize, ui: &Ui) -> Line<'a> {
    let theme = &ui.theme;
    let name_width = width.saturating_sub(2 + 12 + 8 + 2).max(8);
    let state_color = if vpn.active {
        theme.green()
    } else {
        theme.muted()
    };
    let suffix = if vpn.active {
        Span::styled(
            format!(" {}", theme.icons.connected),
            Style::default().fg(theme.green()),
        )
    } else {
        Span::raw(" ")
    };
    Line::from(vec![
        Span::styled(
            format!(" {} ", theme.icons.vpn),
            Style::default().fg(theme.purple()),
        ),
        Span::styled(pad(&vpn.id, name_width), Style::default().fg(theme.fg())),
        Span::styled(pad(&vpn.provider, 12), Style::default().fg(theme.muted())),
        Span::styled(
            pad(if vpn.active { "connected" } else { "inactive" }, 8),
            Style::default().fg(state_color),
        ),
        suffix,
    ])
}

fn saved_line<'a>(profile: &SavedProfile, width: usize, ui: &Ui) -> Line<'a> {
    let theme = &ui.theme;
    let name_width = width.saturating_sub(2 + 12 + 6 + 2).max(8);
    let kind_color = match &profile.kind {
        SavedKind::Wifi { .. } => theme.blue(),
        SavedKind::Ethernet => theme.cyan(),
        SavedKind::Vpn { .. } => theme.purple(),
        SavedKind::Other { .. } => theme.muted(),
    };
    let icon = match &profile.kind {
        SavedKind::Wifi { .. } => theme.icons.wifi,
        SavedKind::Ethernet => theme.icons.ethernet,
        SavedKind::Vpn { .. } => theme.icons.vpn,
        SavedKind::Other { .. } => theme.icons.saved,
    };
    let suffix = if profile.active {
        Span::styled(
            format!(" {}", theme.icons.connected),
            Style::default().fg(theme.green()),
        )
    } else {
        Span::raw(" ")
    };
    Line::from(vec![
        Span::styled(format!(" {icon} "), Style::default().fg(kind_color)),
        Span::styled(
            pad(&profile.id, name_width),
            Style::default().fg(theme.fg()),
        ),
        Span::styled(
            pad(&fit(&profile.kind.label(), 12), 12),
            Style::default().fg(kind_color),
        ),
        Span::styled(
            pad(
                if profile.autoconnect {
                    "auto"
                } else {
                    "manual"
                },
                6,
            ),
            Style::default().fg(theme.muted()),
        ),
        suffix,
    ])
}

fn security_color(security: crate::nm::SecurityKind, theme: &Theme) -> ratatui::style::Color {
    use crate::nm::SecurityKind;
    match security {
        SecurityKind::Open => theme.muted(),
        SecurityKind::Wep => theme.red(),
        SecurityKind::Wpa2 => theme.blue(),
        SecurityKind::Wpa3 => theme.purple(),
        SecurityKind::Wpa2Wpa3 => theme.cyan(),
        SecurityKind::Enterprise => theme.yellow(),
        SecurityKind::Owe => theme.cyan(),
        SecurityKind::Unknown => theme.muted(),
    }
}

fn tab_icon(tab: Tab, ui: &Ui) -> &'static str {
    match tab {
        Tab::Wifi => ui.theme.icons.wifi,
        Tab::Ethernet => ui.theme.icons.ethernet,
        Tab::Vpn => ui.theme.icons.vpn,
        Tab::Saved => ui.theme.icons.saved,
    }
}

fn empty_message(tab: Tab, app: &App) -> (&'static str, &'static str) {
    match tab {
        Tab::Wifi => {
            if !app.data().radios.wifi_enabled {
                ("Wi-Fi is disabled", "press w to turn the radio on")
            } else if app.active_filter().is_some() {
                ("No matching networks", "press Esc to clear the filter")
            } else {
                ("No networks found", "press r to scan")
            }
        }
        Tab::Ethernet => (
            "No Ethernet devices",
            "plug in a cable or check NetworkManager",
        ),
        Tab::Vpn => (
            "No saved VPN profiles",
            "import one with nmcli or the NetworkManager UI",
        ),
        Tab::Saved => ("No saved profiles", "connect to a network to create one"),
    }
}

/// Device row used by the sidebar.
pub fn device_line<'a>(device: &Device, width: usize, ui: &Ui) -> Line<'a> {
    let theme = &ui.theme;
    let state_color = if device.state.is_connected() {
        theme.green()
    } else if device.state.is_transitional() {
        theme.yellow()
    } else if device.state == crate::nm::DeviceState::Unavailable {
        theme.muted()
    } else {
        theme.fg()
    };
    let icon = match device.kind {
        DeviceKind::Wifi => theme.icons.wifi,
        DeviceKind::Ethernet => theme.icons.ethernet,
        DeviceKind::Vpn => theme.icons.vpn,
        DeviceKind::Other => theme.icons.dot,
    };
    let state_width = 10;
    let interface_width = width.saturating_sub(2 + 2 + state_width + 1).max(5);
    Line::from(vec![
        Span::styled(format!(" {icon} "), Style::default().fg(theme.blue())),
        Span::styled(
            pad(&device.interface, interface_width),
            Style::default().fg(theme.fg()),
        ),
        Span::raw(" "),
        Span::styled(
            pad(device.state.label(), state_width),
            Style::default().fg(state_color),
        ),
    ])
}
