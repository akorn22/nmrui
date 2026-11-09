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

#[cfg(test)]
mod tests {
    use super::{bars, color};
    use crate::theme::Theme;

    #[test]
    fn bars_follow_signal_thresholds() {
        let theme = Theme::new(false, false, false);
        assert_eq!(bars(100, &theme), "▂▄▆█");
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
    fn color_thresholds_are_distinct() {
        let theme = Theme::new(false, false, false);
        assert_eq!(color(100, &theme), theme.green());
        assert_eq!(color(70, &theme), theme.yellow());
        assert_eq!(color(40, &theme), theme.yellow());
        assert_eq!(color(39, &theme), theme.red());
    }
}
