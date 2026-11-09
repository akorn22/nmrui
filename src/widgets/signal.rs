//! Signal bars and related formatting.

use ratatui::style::Color;

use crate::theme::Theme;

/// Four-character signal meter.
#[must_use]
pub fn bars(signal: u8, theme: &Theme) -> String {
    let (full, three, two, one) = if theme.ascii {
        ("****", "***-", "**--", "*---")
    } else {
        ("▂▄▆█", "▂▄▆_", "▂▄__", "▂___")
    };
    match signal {
        75..=100 => full.to_owned(),
        50..=74 => three.to_owned(),
        25..=49 => two.to_owned(),
        _ => one.to_owned(),
    }
}

/// Signal color thresholds: green > 70, yellow 40–70, red < 40.
#[must_use]
pub fn color(signal: u8, theme: &Theme) -> Color {
    if signal > 70 {
        theme.green()
    } else if signal >= 40 {
        theme.yellow()
    } else {
        theme.red()
    }
}

/// Band label from a frequency in MHz.
#[must_use]
pub fn band(frequency_mhz: Option<u32>) -> &'static str {
    match frequency_mhz {
        Some(freq) if freq < 3_000 => "2.4G",
        Some(freq) if freq < 6_000 => "5G",
        Some(_) => "6G",
        None => "—",
    }
}
