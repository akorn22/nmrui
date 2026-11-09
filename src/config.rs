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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub ui: UiConfig,
    pub behavior: BehaviorConfig,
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
