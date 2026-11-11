//! Built-in palettes, icon sets, and capability-aware color conversion.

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

/// A palette slot: an RGB value or a fixed xterm-256 index.
///
/// RGB values are rendered directly in true color and mapped to the nearest
/// 256-color entry otherwise. An index is used as-is in both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotColor {
    Rgb(u8, u8, u8),
    Indexed(u8),
}

impl SlotColor {
    /// Parse one `[theme.colors]` value: `#rrggbb` or an integer 0–255.
    fn parse(value: &toml::Value) -> Result<Self, String> {
        match value {
            toml::Value::String(text) => parse_hex(text),
            toml::Value::Integer(index) => u8::try_from(*index)
                .map(Self::Indexed)
                .map_err(|_| format!("expected an index 0-255, got {index}")),
            other => Err(format!(
                "expected \"#rrggbb\" or an index 0-255, got {}",
                other.type_str()
            )),
        }
    }
}

/// Parse `#rrggbb` (the `#` is required, hex digits are case-insensitive).
fn parse_hex(text: &str) -> Result<SlotColor, String> {
    let hex = text
        .strip_prefix('#')
        .filter(|hex| hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| format!("expected \"#rrggbb\", got {text:?}"))?;
    let value =
        u32::from_str_radix(hex, 16).map_err(|_| format!("expected \"#rrggbb\", got {text:?}"))?;
    Ok(SlotColor::Rgb(
        (value >> 16) as u8,
        (value >> 8) as u8,
        value as u8,
    ))
}

/// Map an RGB value to the nearest xterm-256 index.
///
/// Searches the 6×6×6 color cube (indices 16–231, levels 0/95/135/175/215/255)
/// and the grayscale ramp (232–255, values `8 + 10·i`) using squared Euclidean
/// distance. The cube is searched first, so it wins exact ties.
fn nearest_256(rgb: (u8, u8, u8)) -> u8 {
    const LEVELS: [i32; 6] = [0, 95, 135, 175, 215, 255];
    let (r, g, b) = (i32::from(rgb.0), i32::from(rgb.1), i32::from(rgb.2));

    let mut best = 16u8;
    let mut best_distance = i32::MAX;
    for (ri, &red) in LEVELS.iter().enumerate() {
        for (gi, &green) in LEVELS.iter().enumerate() {
            for (bi, &blue) in LEVELS.iter().enumerate() {
                let distance = square(r - red) + square(g - green) + square(b - blue);
                if distance < best_distance {
                    best_distance = distance;
                    best = 16 + 36 * ri as u8 + 6 * gi as u8 + bi as u8;
                }
            }
        }
    }
    for i in 0..24u8 {
        let level = 8 + 10 * i32::from(i);
        let distance = square(r - level) + square(g - level) + square(b - level);
        if distance < best_distance {
            best_distance = distance;
            best = 232 + i;
        }
    }
    best
}

fn square(value: i32) -> i32 {
    value * value
}

/// The colors the UI draws with. Field names are the `[theme.colors]` keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub bg: SlotColor,
    pub surface: SlotColor,
    pub selection: SlotColor,
    pub fg: SlotColor,
    pub muted: SlotColor,
    pub blue: SlotColor,
    pub cyan: SlotColor,
    pub purple: SlotColor,
    pub green: SlotColor,
    pub yellow: SlotColor,
    pub red: SlotColor,
    pub border: SlotColor,
    pub border_active: SlotColor,
}

const fn rgb(r: u8, g: u8, b: u8) -> SlotColor {
    SlotColor::Rgb(r, g, b)
}

const TOKYONIGHT: Palette = Palette {
    bg: rgb(0x1a, 0x1b, 0x26),
    surface: rgb(0x1f, 0x23, 0x35),
    selection: rgb(0x29, 0x2e, 0x42),
    fg: rgb(0xc0, 0xca, 0xf5),
    muted: rgb(0x56, 0x5f, 0x89),
    blue: rgb(0x7a, 0xa2, 0xf7),
    cyan: rgb(0x7d, 0xcf, 0xff),
    purple: rgb(0xbb, 0x9a, 0xf7),
    green: rgb(0x9e, 0xce, 0x6a),
    yellow: rgb(0xe0, 0xaf, 0x68),
    red: rgb(0xf7, 0x76, 0x8e),
    border: rgb(0x3b, 0x42, 0x61),
    border_active: rgb(0x7a, 0xa2, 0xf7),
};

const TOKYONIGHT_STORM: Palette = Palette {
    bg: rgb(0x24, 0x28, 0x3b),
    surface: rgb(0x1f, 0x23, 0x35),
    selection: rgb(0x29, 0x2e, 0x42),
    fg: rgb(0xc0, 0xca, 0xf5),
    muted: rgb(0x56, 0x5f, 0x89),
    blue: rgb(0x7a, 0xa2, 0xf7),
    cyan: rgb(0x7d, 0xcf, 0xff),
    purple: rgb(0xbb, 0x9a, 0xf7),
    green: rgb(0x9e, 0xce, 0x6a),
    yellow: rgb(0xe0, 0xaf, 0x68),
    red: rgb(0xf7, 0x76, 0x8e),
    border: rgb(0x3b, 0x42, 0x61),
    border_active: rgb(0x7a, 0xa2, 0xf7),
};

const TOKYONIGHT_DAY: Palette = Palette {
    bg: rgb(0xe1, 0xe2, 0xe7),
    surface: rgb(0xd0, 0xd5, 0xe3),
    selection: rgb(0xc4, 0xc8, 0xda),
    fg: rgb(0x37, 0x60, 0xbf),
    muted: rgb(0x84, 0x8c, 0xb5),
    blue: rgb(0x2e, 0x7d, 0xe9),
    cyan: rgb(0x00, 0x71, 0x97),
    purple: rgb(0x98, 0x54, 0xf1),
    green: rgb(0x58, 0x75, 0x39),
    yellow: rgb(0x8c, 0x6c, 0x3e),
    red: rgb(0xf5, 0x2a, 0x65),
    border: rgb(0xa8, 0xae, 0xcb),
    border_active: rgb(0x2e, 0x7d, 0xe9),
};

const CATPPUCCIN_MOCHA: Palette = Palette {
    bg: rgb(0x1e, 0x1e, 0x2e),
    surface: rgb(0x18, 0x18, 0x25),
    selection: rgb(0x31, 0x32, 0x44),
    fg: rgb(0xcd, 0xd6, 0xf4),
    muted: rgb(0x6c, 0x70, 0x86),
    blue: rgb(0x89, 0xb4, 0xfa),
    cyan: rgb(0x89, 0xdc, 0xeb),
    purple: rgb(0xcb, 0xa6, 0xf7),
    green: rgb(0xa6, 0xe3, 0xa1),
    yellow: rgb(0xf9, 0xe2, 0xaf),
    red: rgb(0xf3, 0x8b, 0xa8),
    border: rgb(0x45, 0x47, 0x5a),
    border_active: rgb(0x89, 0xb4, 0xfa),
};

const GRUVBOX_DARK: Palette = Palette {
    bg: rgb(0x28, 0x28, 0x28),
    surface: rgb(0x3c, 0x38, 0x36),
    selection: rgb(0x50, 0x49, 0x45),
    fg: rgb(0xeb, 0xdb, 0xb2),
    muted: rgb(0x92, 0x83, 0x74),
    blue: rgb(0x83, 0xa5, 0x98),
    cyan: rgb(0x8e, 0xc0, 0x7c),
    purple: rgb(0xd3, 0x86, 0x9b),
    green: rgb(0xb8, 0xbb, 0x26),
    yellow: rgb(0xfa, 0xbd, 0x2f),
    red: rgb(0xfb, 0x49, 0x34),
    border: rgb(0x66, 0x5c, 0x54),
    border_active: rgb(0x83, 0xa5, 0x98),
};

/// Built-in palettes, in `--list-themes` order.
pub const BUILT_IN_THEMES: &[(&str, Palette)] = &[
    ("tokyonight", TOKYONIGHT),
    ("tokyonight-storm", TOKYONIGHT_STORM),
    ("tokyonight-day", TOKYONIGHT_DAY),
    ("catppuccin-mocha", CATPPUCCIN_MOCHA),
    ("gruvbox-dark", GRUVBOX_DARK),
];

/// Override keys, in [`Palette`] field order.
const COLOR_SLOTS: [&str; 13] = [
    "bg",
    "surface",
    "selection",
    "fg",
    "muted",
    "blue",
    "cyan",
    "purple",
    "green",
    "yellow",
    "red",
    "border",
    "border_active",
];

impl Default for Palette {
    fn default() -> Self {
        TOKYONIGHT
    }
}

impl Palette {
    /// Assign one override slot. Callers filter against [`COLOR_SLOTS`] first.
    fn set(&mut self, slot: &str, color: SlotColor) {
        match slot {
            "bg" => self.bg = color,
            "surface" => self.surface = color,
            "selection" => self.selection = color,
            "fg" => self.fg = color,
            "muted" => self.muted = color,
            "blue" => self.blue = color,
            "cyan" => self.cyan = color,
            "purple" => self.purple = color,
            "green" => self.green = color,
            "yellow" => self.yellow = color,
            "red" => self.red = color,
            "border" => self.border = color,
            "border_active" => self.border_active = color,
            _ => {}
        }
    }
}

/// Built-in theme names, one per line for `--list-themes`.
pub fn theme_names() -> impl Iterator<Item = &'static str> {
    BUILT_IN_THEMES.iter().map(|(name, _)| *name)
}

/// Look up a built-in palette, case-insensitively.
///
/// `tokyonight-night` is accepted as an alias for `tokyonight`.
#[must_use]
pub fn palette_for(name: &str) -> Option<Palette> {
    let normalized = name.to_ascii_lowercase();
    let name = match normalized.as_str() {
        "tokyonight-night" => "tokyonight",
        other => other,
    };
    BUILT_IN_THEMES
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, palette)| *palette)
}

/// Resolve a theme name and its `[theme.colors]` overrides into a palette.
///
/// Unknown theme names fall back to the default. Unknown slot names and
/// malformed values are ignored and reported as warnings, one per entry.
#[must_use]
pub fn resolve_palette(name: &str, overrides: &toml::Table) -> (Palette, Vec<String>) {
    let mut warnings = Vec::new();
    let mut palette = match palette_for(name) {
        Some(palette) => palette,
        None => {
            warnings.push(format!("unknown theme {name:?}; using tokyonight"));
            Palette::default()
        }
    };

    let mut border_active_overridden = false;
    for (slot, value) in overrides {
        if !COLOR_SLOTS.contains(&slot.as_str()) {
            warnings.push(format!("unknown theme color {slot:?}; ignored"));
            continue;
        }
        match SlotColor::parse(value) {
            Ok(color) => {
                palette.set(slot, color);
                border_active_overridden |= slot == "border_active";
            }
            Err(reason) => warnings.push(format!("invalid theme color {slot:?}: {reason}")),
        }
    }
    if !border_active_overridden {
        // `border_active` follows the theme's `blue` unless set explicitly.
        palette.border_active = palette.blue;
    }
    (palette, warnings)
}

/// Runtime theme with capability-aware colors resolved once at construction.
#[derive(Debug, Clone)]
pub struct Theme {
    pub ascii: bool,
    pub icons: Icons,
    palette: Palette,
    bg: Color,
    surface: Color,
    selection: Color,
    fg: Color,
    muted: Color,
    blue: Color,
    cyan: Color,
    purple: Color,
    green: Color,
    yellow: Color,
    red: Color,
    border_active: Color,
    border_inactive: Color,
    shadow: Color,
}

/// Resolve one palette slot for the terminal's color capabilities.
fn resolve_color(true_color: bool, mono: bool, slot: SlotColor) -> Color {
    if mono {
        Color::Reset
    } else {
        match slot {
            SlotColor::Rgb(r, g, b) if true_color => Color::Rgb(r, g, b),
            SlotColor::Rgb(r, g, b) => Color::Indexed(nearest_256((r, g, b))),
            SlotColor::Indexed(index) => Color::Indexed(index),
        }
    }
}

impl Theme {
    /// Detect terminal capabilities and use the default palette.
    #[must_use]
    pub fn detect(ascii: bool) -> Self {
        Self::detect_with(ascii, Palette::default())
    }

    /// Detect terminal capabilities with an explicit palette.
    #[must_use]
    pub fn detect_with(ascii: bool, palette: Palette) -> Self {
        let mono = std::env::var_os("NO_COLOR").is_some();
        let color_term = std::env::var("COLORTERM").unwrap_or_default();
        let term = std::env::var("TERM").unwrap_or_default();
        let true_color = color_term.contains("truecolor")
            || color_term.contains("24bit")
            || term.contains("direct")
            || term.contains("truecolor");
        Self::with_palette(true_color, mono, ascii, palette)
    }

    /// Construct with explicit capabilities and the default palette (tests).
    #[must_use]
    pub fn new(true_color: bool, mono: bool, ascii: bool) -> Self {
        Self::with_palette(true_color, mono, ascii, Palette::default())
    }

    /// Construct with explicit capabilities and an explicit palette.
    #[must_use]
    pub fn with_palette(true_color: bool, mono: bool, ascii: bool, palette: Palette) -> Self {
        Self {
            ascii,
            icons: if ascii { ASCII_ICONS } else { NERD_ICONS },
            palette,
            bg: resolve_color(true_color, mono, palette.bg),
            surface: resolve_color(true_color, mono, palette.surface),
            selection: resolve_color(true_color, mono, palette.selection),
            fg: resolve_color(true_color, mono, palette.fg),
            muted: resolve_color(true_color, mono, palette.muted),
            blue: resolve_color(true_color, mono, palette.blue),
            cyan: resolve_color(true_color, mono, palette.cyan),
            purple: resolve_color(true_color, mono, palette.purple),
            green: resolve_color(true_color, mono, palette.green),
            yellow: resolve_color(true_color, mono, palette.yellow),
            red: resolve_color(true_color, mono, palette.red),
            border_active: resolve_color(true_color, mono, palette.border_active),
            border_inactive: resolve_color(true_color, mono, palette.border),
            shadow: if mono { Color::Reset } else { Color::Black },
        }
    }

    #[must_use]
    pub fn icons(&self) -> Icons {
        self.icons
    }

    /// The active palette.
    #[must_use]
    pub fn palette(&self) -> Palette {
        self.palette
    }

    #[must_use]
    pub fn bg(&self) -> Color {
        self.bg
    }

    #[must_use]
    pub fn surface(&self) -> Color {
        self.surface
    }

    #[must_use]
    pub fn selection(&self) -> Color {
        self.selection
    }

    #[must_use]
    pub fn fg(&self) -> Color {
        self.fg
    }

    #[must_use]
    pub fn muted(&self) -> Color {
        self.muted
    }

    #[must_use]
    pub fn blue(&self) -> Color {
        self.blue
    }

    #[must_use]
    pub fn cyan(&self) -> Color {
        self.cyan
    }

    #[must_use]
    pub fn purple(&self) -> Color {
        self.purple
    }

    #[must_use]
    pub fn green(&self) -> Color {
        self.green
    }

    #[must_use]
    pub fn yellow(&self) -> Color {
        self.yellow
    }

    #[must_use]
    pub fn red(&self) -> Color {
        self.red
    }

    #[must_use]
    pub fn border_active(&self) -> Color {
        self.border_active
    }

    #[must_use]
    pub fn border_inactive(&self) -> Color {
        self.border_inactive
    }

    #[must_use]
    pub fn shadow(&self) -> Color {
        self.shadow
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

    use super::{
        ASCII_ICONS, BUILT_IN_THEMES, NERD_ICONS, Palette, SlotColor, Theme, nearest_256,
        palette_for, resolve_palette, theme_names,
    };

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

    fn overrides(entries: &[(&str, toml::Value)]) -> toml::Table {
        entries
            .iter()
            .map(|(slot, value)| ((*slot).to_string(), value.clone()))
            .collect()
    }

    #[test]
    fn nearest_256_exact_cube_colors() {
        assert_eq!(nearest_256((0, 0, 0)), 16);
        assert_eq!(nearest_256((255, 0, 0)), 196);
        assert_eq!(nearest_256((0, 255, 0)), 46);
        assert_eq!(nearest_256((255, 255, 255)), 231);
    }

    #[test]
    fn nearest_256_grayscale_ramp() {
        assert_eq!(nearest_256((8, 8, 8)), 232);
        assert_eq!(nearest_256((238, 238, 238)), 255);
    }

    #[test]
    fn nearest_256_between_levels() {
        // 100 is 5 above the cube level 95 but only 2 from the gray 98.
        assert_eq!(nearest_256((100, 100, 100)), 241);
    }

    #[test]
    fn every_built_in_theme_resolves_to_its_table_bg() {
        let expected = [
            ("tokyonight", 0x1a, 0x1b, 0x26),
            ("tokyonight-storm", 0x24, 0x28, 0x3b),
            ("tokyonight-day", 0xe1, 0xe2, 0xe7),
            ("catppuccin-mocha", 0x1e, 0x1e, 0x2e),
            ("gruvbox-dark", 0x28, 0x28, 0x28),
        ];
        assert_eq!(expected.len(), BUILT_IN_THEMES.len());
        for (name, r, g, b) in expected {
            let palette = palette_for(name).unwrap_or_else(|| panic!("{name} missing"));
            assert_eq!(palette.bg, SlotColor::Rgb(r, g, b), "{name}");
        }
    }

    #[test]
    fn theme_names_are_case_insensitive_with_an_alias() {
        assert_eq!(palette_for("TokyoNight"), palette_for("tokyonight"));
        assert_eq!(palette_for("tokyonight-night"), palette_for("tokyonight"));
        assert_eq!(
            palette_for("CATPPUCCIN-MOCHA"),
            palette_for("catppuccin-mocha")
        );
    }

    #[test]
    fn listed_theme_names_all_resolve() {
        assert_eq!(theme_names().count(), BUILT_IN_THEMES.len());
        for name in theme_names() {
            assert!(palette_for(name).is_some(), "{name} does not resolve");
        }
    }

    #[test]
    fn overrides_accept_hex_and_index() {
        let table = overrides(&[
            ("blue", toml::Value::String("#89B4FA".into())),
            ("muted", toml::Value::Integer(244)),
        ]);
        let (palette, warnings) = resolve_palette("tokyonight", &table);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(palette.blue, SlotColor::Rgb(0x89, 0xb4, 0xfa));
        assert_eq!(palette.muted, SlotColor::Indexed(244));
    }

    #[test]
    fn unknown_slot_is_ignored_with_a_warning() {
        let table = overrides(&[("teal", toml::Value::String("#00ff00".into()))]);
        let (palette, warnings) = resolve_palette("tokyonight", &table);
        assert_eq!(palette, Palette::default());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("teal"), "{warnings:?}");
    }

    #[test]
    fn malformed_colors_are_ignored_with_a_warning() {
        for bad in [
            toml::Value::String("89b4fa".into()),
            toml::Value::String("#89b4f".into()),
            toml::Value::String("#gggggg".into()),
            toml::Value::Integer(256),
            toml::Value::Integer(-1),
            toml::Value::Boolean(true),
        ] {
            let table = overrides(&[("blue", bad.clone())]);
            let (palette, warnings) = resolve_palette("tokyonight", &table);
            assert_eq!(palette.blue, Palette::default().blue, "{bad:?}");
            assert_eq!(warnings.len(), 1, "{bad:?}");
        }
    }

    #[test]
    fn border_active_defaults_to_blue() {
        let table = overrides(&[("blue", toml::Value::String("#123456".into()))]);
        let (palette, warnings) = resolve_palette("tokyonight", &table);
        assert!(warnings.is_empty());
        assert_eq!(palette.border_active, palette.blue);

        let table = overrides(&[
            ("blue", toml::Value::String("#123456".into())),
            ("border_active", toml::Value::String("#abcdef".into())),
        ]);
        let (palette, _) = resolve_palette("tokyonight", &table);
        assert_eq!(palette.border_active, SlotColor::Rgb(0xab, 0xcd, 0xef));
    }

    #[test]
    fn unknown_theme_falls_back_to_default() {
        let (palette, warnings) = resolve_palette("nope", &toml::Table::new());
        assert_eq!(palette, Palette::default());
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn index_overrides_are_used_as_is_in_both_color_modes() {
        let palette = Palette {
            blue: SlotColor::Indexed(244),
            ..Palette::default()
        };
        assert_eq!(
            Theme::with_palette(true, false, false, palette).blue(),
            ratatui::style::Color::Indexed(244)
        );
        assert_eq!(
            Theme::with_palette(false, false, false, palette).blue(),
            ratatui::style::Color::Indexed(244)
        );
    }

    #[test]
    fn indexed_theme_colors_match_the_old_lookup() {
        // Literal values produced by the previous per-getter `nearest_256`
        // conversion for a non-true-color terminal.
        let expected = [
            ("tokyonight", 234, 153, 236),
            ("catppuccin-mocha", 235, 189, 237),
            ("gruvbox-dark", 235, 187, 239),
        ];
        for (name, bg, fg, selection) in expected {
            let palette = palette_for(name).unwrap_or_else(|| panic!("{name} missing"));
            let theme = Theme::with_palette(false, false, false, palette);
            assert_eq!(theme.bg(), ratatui::style::Color::Indexed(bg), "{name} bg");
            assert_eq!(theme.fg(), ratatui::style::Color::Indexed(fg), "{name} fg");
            assert_eq!(
                theme.selection(),
                ratatui::style::Color::Indexed(selection),
                "{name} selection"
            );
        }
    }

    #[test]
    fn mono_resets_every_slot() {
        let theme = Theme::new(true, true, false);
        assert_eq!(theme.bg(), ratatui::style::Color::Reset);
        assert_eq!(theme.blue(), ratatui::style::Color::Reset);
        assert_eq!(theme.shadow(), ratatui::style::Color::Reset);
    }

    #[test]
    fn default_palette_is_tokyonight() {
        assert_eq!(Palette::default(), palette_for("tokyonight").unwrap());
    }
}
