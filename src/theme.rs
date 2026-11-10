//! TokyoNight Night palette and icon set.

use ratatui::style::Color;

/// Nerd Font (or ASCII fallback) glyphs.
#[derive(Debug, Clone, Copy)]
pub struct Icons {
    pub wifi: &'static str,
    pub ethernet: &'static str,
    pub wwan: &'static str,
    pub vpn: &'static str,
    pub saved: &'static str,
    pub connected: &'static str,
    pub disconnected: &'static str,
    pub lock: &'static str,
    pub search: &'static str,
    pub dot: &'static str,
    pub separator: &'static str,
    pub bar_empty: &'static str,
    pub cursor: &'static str,
    pub spinner: &'static [&'static str],
}

pub const NERD_ICONS: Icons = Icons {
    wifi: "󰤨",
    ethernet: "󰈀",
    wwan: "\u{f08be}",
    vpn: "󰦝",
    saved: "󰉉",
    connected: "󰄬",
    disconnected: "󰅖",
    lock: "󰌾",
    search: "󰍉",
    dot: "",
    separator: "│",
    bar_empty: "_",
    cursor: "▏",
    spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
};

pub const ASCII_ICONS: Icons = Icons {
    wifi: "*",
    ethernet: "=",
    wwan: "*",
    vpn: "v",
    saved: "+",
    connected: "*",
    disconnected: "o",
    lock: "#",
    search: "?",
    dot: "*",
    separator: "|",
    bar_empty: "_",
    cursor: "|",
    spinner: &["-", "\\", "|", "/"],
};

/// Runtime theme with capability-aware color conversion.
#[derive(Debug, Clone)]
pub struct Theme {
    true_color: bool,
    mono: bool,
    pub ascii: bool,
    pub icons: Icons,
}

impl Theme {
    /// Detect terminal capabilities.
    #[must_use]
    pub fn detect(ascii: bool) -> Self {
        let mono = std::env::var_os("NO_COLOR").is_some();
        let color_term = std::env::var("COLORTERM").unwrap_or_default();
        let term = std::env::var("TERM").unwrap_or_default();
        let true_color = color_term.contains("truecolor")
            || color_term.contains("24bit")
            || term.contains("direct")
            || term.contains("truecolor");
        Self {
            true_color,
            mono,
            ascii,
            icons: if ascii { ASCII_ICONS } else { NERD_ICONS },
        }
    }

    /// Construct with explicit capabilities (used by tests).
    #[must_use]
    pub fn new(true_color: bool, mono: bool, ascii: bool) -> Self {
        Self {
            true_color,
            mono,
            ascii,
            icons: if ascii { ASCII_ICONS } else { NERD_ICONS },
        }
    }

    #[must_use]
    pub fn icons(&self) -> Icons {
        self.icons
    }

    fn color(&self, rgb: (u8, u8, u8), index: u8) -> Color {
        if self.mono {
            Color::Reset
        } else if self.true_color {
            Color::Rgb(rgb.0, rgb.1, rgb.2)
        } else {
            Color::Indexed(index)
        }
    }

    #[must_use]
    pub fn bg(&self) -> Color {
        self.color((0x1a, 0x1b, 0x26), 234)
    }

    #[must_use]
    pub fn surface(&self) -> Color {
        self.color((0x1f, 0x23, 0x35), 235)
    }

    #[must_use]
    pub fn selection(&self) -> Color {
        self.color((0x29, 0x2e, 0x42), 237)
    }

    #[must_use]
    pub fn fg(&self) -> Color {
        self.color((0xc0, 0xca, 0xf5), 189)
    }

    #[must_use]
    pub fn muted(&self) -> Color {
        self.color((0x56, 0x5f, 0x89), 60)
    }

    #[must_use]
    pub fn blue(&self) -> Color {
        self.color((0x7a, 0xa2, 0xf7), 75)
    }

    #[must_use]
    pub fn cyan(&self) -> Color {
        self.color((0x7d, 0xcf, 0xff), 117)
    }

    #[must_use]
    pub fn purple(&self) -> Color {
        self.color((0xbb, 0x9a, 0xf7), 141)
    }

    #[must_use]
    pub fn green(&self) -> Color {
        self.color((0x9e, 0xce, 0x6a), 149)
    }

    #[must_use]
    pub fn yellow(&self) -> Color {
        self.color((0xe0, 0xaf, 0x68), 179)
    }

    #[must_use]
    pub fn red(&self) -> Color {
        self.color((0xf7, 0x76, 0x8e), 204)
    }

    #[must_use]
    pub fn border_active(&self) -> Color {
        self.blue()
    }

    #[must_use]
    pub fn border_inactive(&self) -> Color {
        self.color((0x3b, 0x42, 0x61), 238)
    }

    #[must_use]
    pub fn shadow(&self) -> Color {
        if self.mono {
            Color::Reset
        } else {
            Color::Black
        }
    }

    /// Spinner frame for elapsed milliseconds.
    #[must_use]
    pub fn spinner(&self, elapsed_ms: u128) -> &'static str {
        let frames = self.icons.spinner;
        frames[(elapsed_ms / 80) as usize % frames.len()]
    }
}

#[cfg(test)]
mod tests {
    use unicode_width::UnicodeWidthStr;

    use super::{ASCII_ICONS, NERD_ICONS};

    /// The sidebar sizes its icon column as one leading space plus one cell, so
    /// every icon glyph has to stay single-width.
    #[test]
    fn sidebar_icons_are_single_cell() {
        for icons in [NERD_ICONS, ASCII_ICONS] {
            for glyph in [icons.wifi, icons.ethernet, icons.wwan, icons.vpn, icons.dot] {
                assert!(
                    UnicodeWidthStr::width(glyph) <= 1,
                    "{glyph:?} is too wide for the icon column"
                );
            }
        }
    }
}
