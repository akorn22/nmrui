//! Command-line interface.

use std::path::PathBuf;

use clap::{ArgAction, Parser};

#[derive(Debug, Parser)]
#[command(
    name = "nmrui",
    version,
    about = "A LazyVim-flavored NetworkManager TUI",
    long_about = None
)]
pub struct Cli {
    /// Config file (default: ~/.config/nmrui/config.toml)
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Force ASCII icons and separators
    #[arg(long)]
    pub ascii: bool,

    /// Theme name (see --list-themes)
    #[arg(long, value_name = "NAME")]
    pub theme: Option<String>,

    /// List built-in theme names and exit
    #[arg(long)]
    pub list_themes: bool,

    /// Print a complete default config file and exit
    #[arg(long)]
    pub print_default_config: bool,

    /// Increase log verbosity (repeat for trace)
    #[arg(short, long, action = ArgAction::Count)]
    pub verbose: u8,
}
