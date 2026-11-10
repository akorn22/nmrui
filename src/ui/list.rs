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
use crate::ui::columns::{self, Align, Cell, Column};
use crate::widgets::signal;

pub use crate::ui::columns::{fit, pad};

/// A list row that knows its columns and can build their cells.
///
/// Widths are resolved once per list from the natural (widest-content) widths
/// of *every* row, so the columns stay aligned while scrolling.
trait Row {
    /// Column specs, in display order.
    const COLUMNS: &'static [Column];
    /// One cell per column, in display order.
    fn cells(&self, ui: &Ui) -> Vec<Cell>;
}

/// Widest content per column across every row of a list.
fn natural_widths<T: Row>(rows: &[T], ui: &Ui) -> Vec<usize> {
    let mut widths = vec![0usize; T::COLUMNS.len()];
    for row in rows {
        for (slot, cell) in widths.iter_mut().zip(row.cells(ui)) {
            *slot = (*slot).max(UnicodeWidthStr::width(cell.text.as_str()));
        }
    }
    widths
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

fn draw_wifi(frame: &mut Frame, app: &App, ui: &Ui, inner: Rect, selected: usize) -> usize {
    let networks = app.visible_networks();
    let rows: Vec<WifiRow<'_>> = networks.into_iter().map(WifiRow).collect();
    draw_rows(
        frame,
        ui,
        inner,
        selected,
        app.nav().pane() == Pane::List,
        &rows,
    )
}

fn draw_ethernet(frame: &mut Frame, app: &App, ui: &Ui, inner: Rect, selected: usize) -> usize {
    let devices = app.visible_ethernet();
    let rows: Vec<EthernetRow<'_>> = devices.into_iter().map(EthernetRow).collect();
    draw_rows(
        frame,
        ui,
        inner,
        selected,
        app.nav().pane() == Pane::List,
        &rows,
    )
}

fn draw_vpns(frame: &mut Frame, app: &App, ui: &Ui, inner: Rect, selected: usize) -> usize {
    let vpns = app.visible_vpns();
    let rows: Vec<VpnRow<'_>> = vpns.into_iter().map(VpnRow).collect();
    draw_rows(
        frame,
        ui,
        inner,
        selected,
        app.nav().pane() == Pane::List,
        &rows,
    )
}

fn draw_saved(frame: &mut Frame, app: &App, ui: &Ui, inner: Rect, selected: usize) -> usize {
    let saved = app.visible_saved();
    let rows: Vec<SavedRow<'_>> = saved.into_iter().map(SavedRow).collect();
    draw_rows(
        frame,
        ui,
        inner,
        selected,
        app.nav().pane() == Pane::List,
        &rows,
    )
}

/// Render one-line rows with scrolling and selection highlighting.
///
/// Column widths are resolved across all of `rows` (not just the visible
/// slice) so scrolling does not make the columns jump.
fn draw_rows<T: Row>(
    frame: &mut Frame,
    ui: &Ui,
    inner: Rect,
    selected: usize,
    list_active: bool,
    rows: &[T],
) -> usize {
    let theme = &ui.theme;
    let height = inner.height as usize;
    let (start, end) = visible_range(height, selected, rows.len());
    let widths = columns::layout(T::COLUMNS, &natural_widths(rows, ui), inner.width as usize);

    for (row, item) in rows[start..end].iter().enumerate() {
        let index = start + row;
        let rect = Rect::new(inner.x, inner.y + row as u16, inner.width, 1);
        if list_active && index == selected {
            paint_selection(frame, rect, theme);
        }
        let line = columns::line(&widths, T::COLUMNS, item.cells(ui));
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(if list_active && index == selected {
                theme.selection()
            } else {
                theme.bg()
            })),
            rect,
        );
    }
    rows.len()
}

const WIFI_COLUMNS: &[Column] = &[
    Column::keep(2, Align::Left),      // leading icon
    Column::flex(6, Align::Left),      // SSID
    Column::keep(0, Align::Right),     // security
    Column::keep(0, Align::Right),     // band
    Column::keep(0, Align::Right),     // signal bars
    Column::keep(0, Align::Right),     // signal %
    Column::optional(1, Align::Right), // frequency
    Column::optional(0, Align::Right), // BSSID
    Column::keep(0, Align::Right),     // connected/saved marker
];

struct WifiRow<'a>(&'a WifiNetwork);

impl Row for WifiRow<'_> {
    const COLUMNS: &'static [Column] = WIFI_COLUMNS;

    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let network = self.0;
        let signal_color = signal::color(network.signal, theme);
        let ssid_style = Style::default()
            .fg(if network.active {
                theme.green()
            } else {
                theme.fg()
            })
            .add_modifier(if network.active {
                Modifier::BOLD
            } else {
                Modifier::empty()
            });
        let marker = if network.active {
            Cell::new(
                theme.icons.connected,
                Style::default()
                    .fg(theme.green())
                    .add_modifier(Modifier::BOLD),
            )
        } else if network.saved {
            Cell::new(theme.icons.saved, Style::default().fg(theme.muted()))
        } else {
            Cell::new(" ", Style::default())
        };
        vec![
            Cell::new(
                format!(" {}", theme.icons.wifi),
                Style::default().fg(if network.active {
                    theme.green()
                } else {
                    theme.blue()
                }),
            ),
            Cell::new(network.ssid.clone(), ssid_style),
            Cell::new(
                network.security.label(),
                Style::default().fg(security_color(network.security, theme)),
            ),
            Cell::new(network.band(), Style::default().fg(theme.muted())),
            Cell::new(
                signal::bars(network.signal, theme),
                Style::default().fg(signal_color),
            ),
            Cell::new(
                format!("{:>3}%", network.signal),
                Style::default().fg(signal_color),
            ),
            Cell::new(
                network
                    .frequency_mhz
                    .map_or_else(String::new, |mhz| format!("{mhz} MHz")),
                Style::default().fg(theme.muted()),
            ),
            Cell::new(
                network.bssid.clone().unwrap_or_default(),
                Style::default().fg(theme.muted()),
            ),
            marker,
        ]
    }
}

const ETHERNET_COLUMNS: &[Column] = &[
    Column::keep(2, Align::Left),      // leading icon
    Column::flex(4, Align::Left),      // interface
    Column::keep(0, Align::Right),     // state
    Column::keep(0, Align::Right),     // IPv4
    Column::keep(0, Align::Right),     // speed
    Column::optional(0, Align::Right), // MAC
    Column::optional(1, Align::Right), // active connection name
    Column::keep(0, Align::Right),     // connected marker
];

struct EthernetRow<'a>(&'a Device);

impl Row for EthernetRow<'_> {
    const COLUMNS: &'static [Column] = ETHERNET_COLUMNS;

    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let device = self.0;
        let state_color = if device.state.is_connected() {
            theme.green()
        } else if device.state.is_transitional() {
            theme.yellow()
        } else {
            theme.muted()
        };
        let ip = device.ip4.as_deref().unwrap_or("—");
        let speed = device
            .speed_mbps
            .filter(|speed| *speed > 0)
            .map_or_else(|| "—".to_owned(), |speed| format!("{speed}M"));
        let marker = if device.state.is_connected() {
            Cell::new(theme.icons.connected, Style::default().fg(theme.green()))
        } else {
            Cell::new(" ", Style::default())
        };
        vec![
            Cell::new(
                format!(" {}", theme.icons.ethernet),
                Style::default().fg(theme.cyan()),
            ),
            Cell::new(device.interface.clone(), Style::default().fg(theme.fg())),
            Cell::new(device.state.label(), Style::default().fg(state_color)),
            Cell::new(ip, Style::default().fg(theme.fg())),
            Cell::new(speed, Style::default().fg(theme.muted())),
            Cell::new(
                device.mac.clone().unwrap_or_default(),
                Style::default().fg(theme.muted()),
            ),
            Cell::new(
                device.active_connection.clone().unwrap_or_default(),
                Style::default().fg(theme.muted()),
            ),
            marker,
        ]
    }
}

const VPN_COLUMNS: &[Column] = &[
    Column::keep(2, Align::Left),      // leading icon
    Column::flex(6, Align::Left),      // name
    Column::keep(0, Align::Right),     // provider
    Column::keep(0, Align::Right),     // state
    Column::optional(0, Align::Right), // interface
    Column::keep(0, Align::Right),     // connected marker
];

struct VpnRow<'a>(&'a VpnProfile);

impl Row for VpnRow<'_> {
    const COLUMNS: &'static [Column] = VPN_COLUMNS;

    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let vpn = self.0;
        let state_color = if vpn.active {
            theme.green()
        } else {
            theme.muted()
        };
        let marker = if vpn.active {
            Cell::new(theme.icons.connected, Style::default().fg(theme.green()))
        } else {
            Cell::new(" ", Style::default())
        };
        vec![
            Cell::new(
                format!(" {}", theme.icons.vpn),
                Style::default().fg(theme.purple()),
            ),
            Cell::new(vpn.id.clone(), Style::default().fg(theme.fg())),
            Cell::new(vpn.provider.clone(), Style::default().fg(theme.muted())),
            Cell::new(
                if vpn.active { "connected" } else { "inactive" },
                Style::default().fg(state_color),
            ),
            Cell::new(
                vpn.interface.clone().unwrap_or_default(),
                Style::default().fg(theme.muted()),
            ),
            marker,
        ]
    }
}

const SAVED_COLUMNS: &[Column] = &[
    Column::keep(2, Align::Left),             // leading icon
    Column::flex(6, Align::Left),             // name
    Column::keep(0, Align::Right).capped(12), // kind
    Column::keep(0, Align::Right),            // auto/manual
    Column::optional(0, Align::Right),        // interface
    Column::keep(0, Align::Right),            // connected marker
];

struct SavedRow<'a>(&'a SavedProfile);

impl Row for SavedRow<'_> {
    const COLUMNS: &'static [Column] = SAVED_COLUMNS;

    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let profile = self.0;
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
        let marker = if profile.active {
            Cell::new(theme.icons.connected, Style::default().fg(theme.green()))
        } else {
            Cell::new(" ", Style::default())
        };
        vec![
            Cell::new(format!(" {icon}"), Style::default().fg(kind_color)),
            Cell::new(profile.id.clone(), Style::default().fg(theme.fg())),
            Cell::new(profile.kind.label(), Style::default().fg(kind_color)),
            Cell::new(
                if profile.autoconnect {
                    "auto"
                } else {
                    "manual"
                },
                Style::default().fg(theme.muted()),
            ),
            Cell::new(
                profile.interface.clone().unwrap_or_default(),
                Style::default().fg(theme.muted()),
            ),
            marker,
        ]
    }
}

const DEVICE_COLUMNS: &[Column] = &[
    Column::keep(2, Align::Left),  // leading icon
    Column::flex(4, Align::Left),  // interface
    Column::keep(0, Align::Right), // state
];

struct DeviceRow<'a>(&'a Device);

impl Row for DeviceRow<'_> {
    const COLUMNS: &'static [Column] = DEVICE_COLUMNS;

    fn cells(&self, ui: &Ui) -> Vec<Cell> {
        let theme = &ui.theme;
        let device = self.0;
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
        vec![
            Cell::new(format!(" {icon}"), Style::default().fg(theme.blue())),
            Cell::new(device.interface.clone(), Style::default().fg(theme.fg())),
            Cell::new(device.state.label(), Style::default().fg(state_color)),
        ]
    }
}

/// Resolve the sidebar device column widths for `devices`.
#[must_use]
pub fn device_columns(devices: &[&Device], ui: &Ui, available: usize) -> Vec<usize> {
    let rows: Vec<DeviceRow<'_>> = devices.iter().copied().map(DeviceRow).collect();
    columns::layout(DEVICE_COLUMNS, &natural_widths(&rows, ui), available)
}

/// Device row used by the sidebar.
pub fn device_line<'a>(device: &Device, widths: &[usize], ui: &Ui) -> Line<'a> {
    columns::line(widths, DEVICE_COLUMNS, DeviceRow(device).cells(ui))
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
