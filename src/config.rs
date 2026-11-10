//! Configuration loading and XDG paths.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use directories::BaseDirs;
use serde::Deserialize;

/// How icons are rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IconMode {
    #[default]
    Nerd,
    Ascii,
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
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
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ThemeConfig {
    pub colors: toml::Table,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub ui: UiConfig,
    pub behavior: BehaviorConfig,
    pub theme: ThemeConfig,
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
}

/// `~/.config/nmru/config.toml`
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    BaseDirs::new().map(|dirs| dirs.config_dir().join("nmru").join("config.toml"))
}

/// `~/.local/state/nmru/nmru.log`
#[must_use]
pub fn log_path() -> Option<PathBuf> {
    BaseDirs::new().and_then(|dirs| {
        dirs.state_dir()
            .map(|dir| dir.join("nmru").join("nmru.log"))
    })
}

#[cfg(test)]
mod tests {
    use super::Config;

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
        let path = std::env::temp_dir().join(format!("nmru-config-{}.toml", std::process::id()));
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
