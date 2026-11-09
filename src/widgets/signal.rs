//! Signal bars and related formatting.

use ratatui::style::Color;

use crate::theme::Theme;

/// Four-character signal meter.
///
/// Values above 100 are clamped so they still render a full meter.
#[must_use]
pub fn bars(signal: u8, theme: &Theme) -> String {
    let (full, three, two, one) = if theme.ascii {
        ("****", "***-", "**--", "*---")
    } else {
        ("▂▄▆█", "▂▄▆_", "▂▄__", "▂___")
    };
    match signal.min(100) {
        75..=100 => full.to_owned(),
        50..=74 => three.to_owned(),
        25..=49 => two.to_owned(),
        _ => one.to_owned(),
    }
}

/// Signal color thresholds, aligned with [`bars`]: green at 75+, yellow at
/// 50–74, red below 50. Values above 100 are clamped.
#[must_use]
pub fn color(signal: u8, theme: &Theme) -> Color {
    match signal.min(100) {
        75..=100 => theme.green(),
        50..=74 => theme.yellow(),
        _ => theme.red(),
    }
}

#[cfg(test)]
mod tests {
    use super::{bars, color};
    use crate::theme::Theme;

    #[test]
    fn bars_follow_signal_thresholds() {
        let theme = Theme::new(false, false, false);
        assert_eq!(bars(100, &theme), "▂▄▆█");
        assert_eq!(bars(255, &theme), "▂▄▆█");
        assert_eq!(bars(75, &theme), "▂▄▆█");
        assert_eq!(bars(74, &theme), "▂▄▆_");
        assert_eq!(bars(50, &theme), "▂▄▆_");
        assert_eq!(bars(49, &theme), "▂▄__");
        assert_eq!(bars(25, &theme), "▂▄__");
        assert_eq!(bars(24, &theme), "▂___");
    }

    #[test]
    fn ascii_bars_are_plain_text() {
        let theme = Theme::new(false, false, true);
        assert_eq!(bars(90, &theme), "****");
        assert_eq!(bars(60, &theme), "***-");
        assert_eq!(bars(30, &theme), "**--");
        assert_eq!(bars(10, &theme), "*---");
    }

    #[test]
    fn color_thresholds_align_with_bars() {
        let theme = Theme::new(false, false, false);
        assert_eq!(color(100, &theme), theme.green());
        assert_eq!(color(255, &theme), theme.green());
        assert_eq!(color(75, &theme), theme.green());
        // 71–74 used to be green while showing only three bars.
        assert_eq!(color(74, &theme), theme.yellow());
        assert_eq!(color(71, &theme), theme.yellow());
        assert_eq!(color(50, &theme), theme.yellow());
        assert_eq!(color(49, &theme), theme.red());
        assert_eq!(color(25, &theme), theme.red());
        assert_eq!(color(0, &theme), theme.red());
    }
}
