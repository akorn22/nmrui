//! Configuration loading and XDG paths.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use directories::BaseDirs;
use serde::Deserialize;

use crate::keymap::{Keymap, default_key_table};

/// How icons are rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IconMode {
    #[default]
    Nerd,
    Ascii,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub icons: IconMode,
    pub theme: String,
    pub mouse: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            icons: IconMode::Nerd,
            theme: "tokyonight".into(),
            mouse: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BehaviorConfig {
    pub scan_interval_secs: u64,
    pub confirm_forget: bool,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            scan_interval_secs: 15,
            confirm_forget: true,
        }
    }
}

/// `[theme]` table from `config.toml`.
///
/// `colors` stays raw so one malformed entry does not invalidate the whole
/// file; [`crate::theme::resolve_palette`] validates the entries at startup.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ThemeConfig {
    pub colors: toml::Table,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct Config {
    pub ui: UiConfig,
    pub behavior: BehaviorConfig,
    pub theme: ThemeConfig,
    /// Raw `[keys]` table. Kept untyped so one bad entry never discards the
    /// rest of the file; [`crate::keymap::Keymap::from_config`] validates it.
    #[serde(default)]
    pub keys: toml::Table,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ui: UiConfig::default(),
            behavior: BehaviorConfig::default(),
            theme: ThemeConfig::default(),
            keys: default_key_table(),
        }
    }
}

impl Config {
    /// Load configuration. A missing default file is fine; a malformed file is
    /// reported as a warning and replaced with defaults.
    #[must_use]
    pub fn load(explicit_path: Option<&Path>) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let path = explicit_path
            .map(Path::to_path_buf)
            .or_else(default_config_path);

        let Some(path) = path else {
            warnings.push("cannot determine config directory; using defaults".into());
            return (Self::default(), warnings);
        };

        if !path.exists() {
            if explicit_path.is_some() {
                warnings.push(format!(
                    "config file {} not found; using defaults",
                    path.display()
                ));
            }
            return (Self::default(), warnings);
        }

        match fs::read_to_string(&path) {
            Ok(contents) => match toml::from_str::<Self>(&contents) {
                Ok(config) => (config, warnings),
                Err(error) => {
                    warnings.push(format!(
                        "invalid config {}: {error}; using defaults",
                        path.display()
                    ));
                    (Self::default(), warnings)
                }
            },
            Err(error) => {
                warnings.push(format!(
                    "cannot read config {}: {error}; using defaults",
                    path.display()
                ));
                (Self::default(), warnings)
            }
        }
    }

    /// Scan interval, clamped to a safe minimum.
    #[must_use]
    pub fn scan_interval(&self) -> Duration {
        Duration::from_secs(self.behavior.scan_interval_secs.max(5))
    }

    /// Whether ASCII icons are requested by config.
    #[must_use]
    pub fn ascii_icons(&self) -> bool {
        self.ui.icons == IconMode::Ascii
    }

    /// Theme name from the CLI flag, then `ui.theme`, then the default.
    #[must_use]
    pub fn theme_name(&self, cli: Option<&str>) -> String {
        cli.map_or_else(|| self.ui.theme.clone(), str::to_owned)
    }

    /// Build the active keymap from `[keys]`, with warnings for bad entries.
    #[must_use]
    pub fn keymap(&self) -> (Keymap, Vec<String>) {
        Keymap::from_config(&self.keys)
    }
}

/// A complete, commented `config.toml` with every default. It parses back into
/// [`Config::default`] with no warnings.
#[must_use]
pub fn default_config_toml() -> String {
    let mut out = String::from(
        "# nmrui configuration.\n\
         #\n\
         # Every key is optional. `nmrui --print-default-config` prints this file;\n\
         # copy it to ~/.config/nmrui/config.toml and edit what you need.\n\
         \n\
         [ui]\n\
         icons = \"nerd\"        # nerd | ascii\n\
         theme = \"tokyonight\"  # any built-in theme name (see --list-themes)\n\
         mouse = true\n\
         \n\
         [behavior]\n\
         scan_interval_secs = 15\n\
         confirm_forget = true\n\
         \n\
         # Built-in themes:\n\
         #   tokyonight, tokyonight-storm, tokyonight-day, catppuccin-mocha, gruvbox-dark\n\
         #\n\
         # The theme selected above can be tweaked per color slot. Slots are\n\
         # `#rrggbb` strings or xterm-256 indices 0-255. Unknown keys and\n\
         # malformed values are ignored.\n\
         [theme]\n\
         # [theme.colors]\n\
         # bg = \"#1a1b26\"\n\
         # surface = \"#1f2335\"\n\
         # selection = \"#292e42\"\n\
         # fg = \"#c0caf5\"\n\
         # muted = \"#565f89\"\n\
         # blue = \"#7aa2f7\"\n\
         # cyan = \"#7dcfff\"\n\
         # purple = \"#bb9af7\"\n\
         # green = \"#9ece6a\"\n\
         # yellow = \"#e0af68\"\n\
         # red = \"#f7768e\"\n\
         # border = \"#3b4261\"\n\
         # border_active = \"#7aa2f7\"\n\
         \n\
         # Key bindings. Each context is a table of commands; a command's list\n\
         # replaces its default chords, and an empty list unbinds it:\n\
         #\n\
         #   [keys.browse]\n\
         #   connect = [\"Enter\", \"l\"]\n\
         #   next_tab = [\"L\"]\n\
         #   rescan = []          # unbind\n\
         #\n\
         # A chord is a single case-sensitive character (\"j\", \"G\", \"?\"), a\n\
         # named key (Enter, Esc, Tab, Backspace, Delete, Up, Down, Left, Right,\n\
         # Home, End, PageUp, PageDown, Space, F1-F12), or a named key with\n\
         # ctrl+ or alt+ (\"ctrl+d\", \"alt+x\"). Uppercase covers shifted\n\
         # letters and shift+tab is the back-tab key; no other shift+<key> is\n\
         # accepted.\n",
    );
    for context in crate::keymap::Context::ALL {
        out.push_str(&format!("\n[keys.{}]\n", context.name()));
        for spec in context.commands() {
            out.push_str(&format!(
                "{} = [{}]\n",
                spec.name,
                spec.default_chords
                    .iter()
                    .map(|chord| format!("\"{chord}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out
}

/// `~/.config/nmrui/config.toml`
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    BaseDirs::new().map(|dirs| dirs.config_dir().join("nmrui").join("config.toml"))
}

/// `~/.local/state/nmrui/nmrui.log`
#[must_use]
pub fn log_path() -> Option<PathBuf> {
    BaseDirs::new().and_then(|dirs| {
        dirs.state_dir()
            .map(|dir| dir.join("nmrui").join("nmrui.log"))
    })
}

#[cfg(test)]
mod tests {
    use super::{Config, default_config_toml};

    #[test]
    fn printed_default_config_round_trips() {
        let printed = default_config_toml();
        let config: Config = toml::from_str(&printed).expect("printed config parses");
        assert_eq!(config, Config::default());

        let (_, keymap_warnings) = config.keymap();
        assert!(keymap_warnings.is_empty(), "{keymap_warnings:?}");
        let (_, theme_warnings) =
            crate::theme::resolve_palette(&config.ui.theme, &config.theme.colors);
        assert!(theme_warnings.is_empty(), "{theme_warnings:?}");
    }

    #[test]
    fn a_config_without_keys_leaves_them_empty() {
        // Field-level `default` keeps an absent `[keys]` from inheriting the
        // default bindings as if they were user overrides.
        let config: Config =
            toml::from_str("[ui]\ntheme = \"gruvbox-dark\"\n").expect("parse config");
        assert!(config.keys.is_empty());
        let (keymap, warnings) = config.keymap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(keymap, crate::keymap::Keymap::default());
    }

    #[test]
    fn theme_name_prefers_cli_then_config_then_default() {
        assert_eq!(Config::default().theme_name(None), "tokyonight");

        let mut config = Config::default();
        config.ui.theme = "gruvbox-dark".into();
        assert_eq!(config.theme_name(None), "gruvbox-dark");
        assert_eq!(
            config.theme_name(Some("catppuccin-mocha")),
            "catppuccin-mocha"
        );
    }

    #[test]
    fn lenient_parsing_keeps_settings_beside_a_bad_color() {
        let text = r##"
[behavior]
scan_interval_secs = 42

[theme.colors]
blue = "not-a-color"
muted = 244
"##;
        let config: Config = toml::from_str(text).expect("lenient parse");
        assert_eq!(config.behavior.scan_interval_secs, 42);
        assert_eq!(
            config.theme.colors.get("blue"),
            Some(&toml::Value::String("not-a-color".into()))
        );
        assert_eq!(
            config.theme.colors.get("muted"),
            Some(&toml::Value::Integer(244))
        );
    }

    #[test]
    fn load_keeps_settings_beside_a_malformed_color() {
        let path = std::env::temp_dir().join(format!("nmrui-config-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            "[behavior]\nscan_interval_secs = 42\n\n[theme.colors]\nblue = 300\n",
        )
        .expect("write test config");
        let (config, warnings) = Config::load(Some(&path));
        let _ = std::fs::remove_file(&path);

        assert_eq!(config.behavior.scan_interval_secs, 42);
        assert_eq!(
            config.theme.colors.get("blue"),
            Some(&toml::Value::Integer(300))
        );
        // Color validation is deferred to `theme::resolve_palette`.
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
