//! Configurable, table-driven key mapping.
//!
//! A [`Chord`] is a normalized key. `SHIFT` is folded into the key itself — an
//! uppercase character already carries its case, and `shift+tab` is
//! [`KeyCode::BackTab`] — so only `CONTROL` and `ALT` are tracked. This mirrors
//! the original hand-written matcher, which looked at `KeyCode` and only
//! special-cased `CONTROL`; a `KeyEvent` is normalized the same way before
//! lookup, so an uppercase `G` still matches the `G` chord even though
//! crossterm reports it with `SHIFT`.
//!
//! Commands are grouped into [`Context`]s. Each context has a fixed, ordered
//! list of commands with their default chords; [`Keymap::from_config`] applies
//! the `[keys.*]` overrides on top.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::action::Action;
use crate::nm::NewProfileKind;
use crate::state::connect::ConnectFlow;
use crate::state::mode::Mode;

/// A normalized key chord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chord {
    code: KeyCode,
    modifiers: KeyModifiers,
}

impl Chord {
    /// Parse a chord from config syntax: a single case-sensitive character
    /// (`"j"`, `"G"`, `"?"`), a named key (`"Enter"`, `"PageDown"`, `"F5"`), or
    /// a modifier combination (`"ctrl+d"`, `"alt+x"`, `"shift+tab"`).
    pub fn parse(text: &str) -> Result<Self, String> {
        // A lone character is literal and case-sensitive, so `"+"` works too.
        let mut characters = text.chars();
        if let (Some(character), None) = (characters.next(), characters.next()) {
            return Ok(Self {
                code: KeyCode::Char(character),
                modifiers: KeyModifiers::NONE,
            });
        }

        let segments = text.split('+').collect::<Vec<_>>();
        let (key, modifiers) = segments.split_last().expect("split yields one item");
        let mut parsed = KeyModifiers::NONE;
        for modifier in modifiers {
            match modifier.to_ascii_lowercase().as_str() {
                "ctrl" => parsed |= KeyModifiers::CONTROL,
                "alt" => parsed |= KeyModifiers::ALT,
                "shift" => parsed |= KeyModifiers::SHIFT,
                other => return Err(format!("unknown modifier {other:?}")),
            }
        }

        let code = parse_named_key(key)?;
        // `shift` is not a separate modifier: uppercase characters carry their
        // case, and `shift+tab` is the one named combination with its own code.
        // Any other `shift+<key>` would silently alias the unshifted key, so it
        // is rejected instead.
        let shifted = parsed.contains(KeyModifiers::SHIFT);
        if shifted && code != KeyCode::Tab {
            return Err("shift is only supported as shift+tab".into());
        }
        let code = if shifted { KeyCode::BackTab } else { code };
        Ok(Self {
            code,
            modifiers: parsed & (KeyModifiers::CONTROL | KeyModifiers::ALT),
        })
    }

    /// Normalize a crossterm event for lookup.
    fn from_event(key: &KeyEvent) -> Self {
        Self {
            code: key.code,
            modifiers: key.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT),
        }
    }

    /// Human-readable label, e.g. `⏎`, `Ctrl-d` or `Shift-Tab`.
    #[must_use]
    pub fn label(self, ascii: bool) -> String {
        let mut label = String::new();
        if self.modifiers.contains(KeyModifiers::CONTROL) {
            label.push_str("Ctrl-");
        }
        if self.modifiers.contains(KeyModifiers::ALT) {
            label.push_str("Alt-");
        }
        label.push_str(&match self.code {
            KeyCode::Char(' ') => "Space".to_owned(),
            KeyCode::Char(character) => character.to_string(),
            KeyCode::Enter if ascii => "Enter".to_owned(),
            KeyCode::Enter => "⏎".to_owned(),
            KeyCode::Esc => "Esc".to_owned(),
            KeyCode::Tab => "Tab".to_owned(),
            KeyCode::BackTab => "Shift-Tab".to_owned(),
            KeyCode::Backspace => "Backspace".to_owned(),
            KeyCode::Delete => "Delete".to_owned(),
            KeyCode::Up => "↑".to_owned(),
            KeyCode::Down => "↓".to_owned(),
            KeyCode::Left => "←".to_owned(),
            KeyCode::Right => "→".to_owned(),
            KeyCode::Home => "Home".to_owned(),
            KeyCode::End => "End".to_owned(),
            KeyCode::PageUp => "PageUp".to_owned(),
            KeyCode::PageDown => "PageDown".to_owned(),
            KeyCode::F(number) => format!("F{number}"),
            other => format!("{other:?}"),
        });
        label
    }
}

/// Parse a named key, case-insensitively. A single character is literal.
fn parse_named_key(text: &str) -> Result<KeyCode, String> {
    let mut characters = text.chars();
    if let (Some(character), None) = (characters.next(), characters.next()) {
        return Ok(KeyCode::Char(character));
    }

    let lowered = text.to_ascii_lowercase();
    let code = match lowered.as_str() {
        "enter" => KeyCode::Enter,
        "esc" | "escape" => KeyCode::Esc,
        "tab" => KeyCode::Tab,
        "backtab" => KeyCode::BackTab,
        "backspace" => KeyCode::Backspace,
        "delete" => KeyCode::Delete,
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "pageup" => KeyCode::PageUp,
        "pagedown" => KeyCode::PageDown,
        "space" => KeyCode::Char(' '),
        other => match other.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()) {
            Some(number) if (1..=12).contains(&number) => KeyCode::F(number),
            _ => return Err(format!("unknown key {text:?}")),
        },
    };
    Ok(code)
}

/// The interaction contexts a command can be bound in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Context {
    Browse,
    Confirm,
    Failed,
    Overlay,
    InFlight,
    Chooser,
    Editor,
    Form,
    AgentPrompt,
}

impl Context {
    /// All contexts, in conflict-resolution order.
    pub const ALL: [Self; 9] = [
        Self::Browse,
        Self::Confirm,
        Self::Failed,
        Self::Overlay,
        Self::InFlight,
        Self::Chooser,
        Self::Editor,
        Self::Form,
        Self::AgentPrompt,
    ];

    /// Context name used in `[keys.<name>]`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Browse => "browse",
            Self::Confirm => "confirm",
            Self::Failed => "failed",
            Self::Overlay => "overlay",
            Self::InFlight => "in_flight",
            Self::Chooser => "chooser",
            Self::Editor => "editor",
            Self::Form => "form",
            Self::AgentPrompt => "agent_prompt",
        }
    }

    /// Look up a context by its config name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|context| context.name() == name)
    }

    /// The context's commands, in conflict-resolution order.
    #[must_use]
    pub fn commands(self) -> &'static [CommandSpec] {
        match self {
            Self::Browse => &BROWSE_COMMANDS,
            Self::Confirm => &CONFIRM_COMMANDS,
            Self::Failed => &FAILED_COMMANDS,
            Self::Overlay => &OVERLAY_COMMANDS,
            Self::InFlight => &IN_FLIGHT_COMMANDS,
            Self::Chooser => &CHOOSER_COMMANDS,
            Self::Editor => &EDITOR_COMMANDS,
            Self::Form => &FORM_COMMANDS,
            Self::AgentPrompt => &AGENT_PROMPT_COMMANDS,
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Browse => 0,
            Self::Confirm => 1,
            Self::Failed => 2,
            Self::Overlay => 3,
            Self::InFlight => 4,
            Self::Chooser => 5,
            Self::Editor => 6,
            Self::Form => 7,
            Self::AgentPrompt => 8,
        }
    }
}

/// Short hint-bar label and fitting priority for one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HintSpec {
    pub label: &'static str,
    pub priority: u8,
}

const fn hint(label: &'static str, priority: u8) -> HintSpec {
    HintSpec { label, priority }
}

/// One bindable command in a context.
#[derive(Debug, PartialEq, Eq)]
pub struct CommandSpec {
    /// Stable snake_case name used in `config.toml`.
    pub name: &'static str,
    /// Action produced when the command fires.
    pub action: Action,
    /// Help-overlay description, if the command is listed there.
    pub help: Option<&'static str>,
    /// Hint-bar label and priority, if the command is hinted.
    pub hint: Option<HintSpec>,
    /// Default chords, in config syntax.
    pub default_chords: &'static [&'static str],
}

static BROWSE_COMMANDS: [CommandSpec; 27] = [
    CommandSpec {
        name: "move_down",
        action: Action::Move(1),
        help: Some("move selection"),
        hint: None,
        default_chords: &["j", "Down"],
    },
    CommandSpec {
        name: "move_up",
        action: Action::Move(-1),
        help: Some("move selection"),
        hint: None,
        default_chords: &["k", "Up"],
    },
    CommandSpec {
        name: "top",
        action: Action::Top,
        help: Some("top / bottom"),
        hint: None,
        default_chords: &["g"],
    },
    CommandSpec {
        name: "bottom",
        action: Action::Bottom,
        help: Some("top / bottom"),
        hint: None,
        default_chords: &["G"],
    },
    CommandSpec {
        name: "half_page_down",
        action: Action::HalfPage(1),
        help: Some("half page down / up"),
        hint: None,
        default_chords: &["ctrl+d"],
    },
    CommandSpec {
        name: "half_page_up",
        action: Action::HalfPage(-1),
        help: Some("half page down / up"),
        hint: None,
        default_chords: &["ctrl+u"],
    },
    CommandSpec {
        name: "switch_pane",
        action: Action::SwitchPane,
        help: Some("switch pane"),
        hint: None,
        default_chords: &["Tab", "shift+tab"],
    },
    CommandSpec {
        name: "prev_tab",
        action: Action::SwitchTab(-1),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["h", "Left"],
    },
    CommandSpec {
        name: "next_tab",
        action: Action::SwitchTab(1),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["l", "Right"],
    },
    CommandSpec {
        name: "tab_1",
        action: Action::SetTab(0),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["1"],
    },
    CommandSpec {
        name: "tab_2",
        action: Action::SetTab(1),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["2"],
    },
    CommandSpec {
        name: "tab_3",
        action: Action::SetTab(2),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["3"],
    },
    CommandSpec {
        name: "tab_4",
        action: Action::SetTab(3),
        help: Some("switch tab"),
        hint: None,
        default_chords: &["4"],
    },
    CommandSpec {
        name: "connect",
        action: Action::Enter,
        help: Some("connect / activate"),
        hint: Some(hint("connect", 11)),
        default_chords: &["Enter"],
    },
    CommandSpec {
        name: "disconnect",
        action: Action::Disconnect,
        help: Some("disconnect"),
        hint: Some(hint("disconnect", 10)),
        default_chords: &["d"],
    },
    CommandSpec {
        name: "forget",
        action: Action::Forget,
        help: Some("forget saved profile"),
        hint: Some(hint("forget", 7)),
        default_chords: &["x"],
    },
    CommandSpec {
        name: "toggle_autoconnect",
        action: Action::ToggleAutoconnect,
        help: Some("toggle autoconnect"),
        hint: Some(hint("autoconnect", 3)),
        default_chords: &["a"],
    },
    CommandSpec {
        name: "toggle_wifi",
        action: Action::ToggleWifi,
        help: Some("toggle Wi-Fi radio"),
        hint: Some(hint("wi-fi", 1)),
        default_chords: &["w"],
    },
    CommandSpec {
        name: "add_hidden",
        action: Action::AddConnection,
        help: Some("add hidden Wi-Fi"),
        hint: Some(hint("add hidden", 4)),
        default_chords: &["H"],
    },
    CommandSpec {
        name: "edit",
        action: Action::EditConnection,
        help: Some("edit saved profile"),
        hint: Some(hint("edit", 6)),
        default_chords: &["R"],
    },
    CommandSpec {
        name: "new_profile",
        action: Action::NewProfile,
        help: Some("new Wi-Fi or Ethernet profile"),
        hint: Some(hint("new", 5)),
        default_chords: &["n"],
    },
    CommandSpec {
        name: "rescan",
        action: Action::Rescan,
        help: Some("rescan (cooldown-aware)"),
        hint: Some(hint("rescan", 2)),
        default_chords: &["r"],
    },
    CommandSpec {
        name: "filter",
        action: Action::Filter,
        help: Some("filter current list"),
        hint: Some(hint("filter", 9)),
        default_chords: &["/"],
    },
    CommandSpec {
        name: "details",
        action: Action::Details,
        help: Some("details"),
        hint: Some(hint("details", 8)),
        default_chords: &["e"],
    },
    CommandSpec {
        name: "help",
        action: Action::Help,
        help: Some("toggle this help"),
        hint: Some(hint("help", 12)),
        default_chords: &["?"],
    },
    CommandSpec {
        name: "quit",
        action: Action::Quit,
        help: Some("quit"),
        hint: Some(hint("quit", 0)),
        default_chords: &["q"],
    },
    CommandSpec {
        name: "back",
        action: Action::Escape,
        help: None,
        hint: None,
        default_chords: &["Esc"],
    },
];

static CONFIRM_COMMANDS: [CommandSpec; 2] = [
    CommandSpec {
        name: "confirm",
        action: Action::Enter,
        help: None,
        hint: Some(hint("forget", 1)),
        default_chords: &["Enter", "y"],
    },
    CommandSpec {
        name: "cancel",
        action: Action::Escape,
        help: None,
        hint: Some(hint("cancel", 0)),
        default_chords: &["Esc", "n", "q"],
    },
];

static FAILED_COMMANDS: [CommandSpec; 2] = [
    CommandSpec {
        name: "retry",
        action: Action::Enter,
        help: None,
        hint: Some(hint("retry", 1)),
        default_chords: &["Enter"],
    },
    CommandSpec {
        name: "close",
        action: Action::Escape,
        help: None,
        hint: Some(hint("close", 0)),
        default_chords: &["Esc", "q"],
    },
];

static OVERLAY_COMMANDS: [CommandSpec; 1] = [CommandSpec {
    name: "close",
    action: Action::Escape,
    help: None,
    hint: Some(hint("close", 0)),
    default_chords: &["Esc", "q", "e", "?"],
}];

static IN_FLIGHT_COMMANDS: [CommandSpec; 1] = [CommandSpec {
    name: "cancel",
    action: Action::Escape,
    help: None,
    hint: Some(hint("cancel connection", 0)),
    default_chords: &["Esc"],
}];

static CHOOSER_COMMANDS: [CommandSpec; 8] = [
    CommandSpec {
        name: "move_down",
        action: Action::Move(1),
        help: None,
        hint: None,
        default_chords: &["j", "Down"],
    },
    CommandSpec {
        name: "move_up",
        action: Action::Move(-1),
        help: None,
        hint: None,
        default_chords: &["k", "Up"],
    },
    CommandSpec {
        name: "wifi",
        action: Action::SelectNewProfile(NewProfileKind::Wifi),
        help: None,
        hint: None,
        default_chords: &["w"],
    },
    CommandSpec {
        name: "ethernet",
        action: Action::SelectNewProfile(NewProfileKind::Ethernet),
        help: None,
        hint: None,
        default_chords: &["e"],
    },
    CommandSpec {
        name: "wireguard",
        action: Action::SelectNewProfile(NewProfileKind::Wireguard),
        help: None,
        hint: None,
        default_chords: &["g"],
    },
    CommandSpec {
        name: "import",
        action: Action::ImportFile,
        help: None,
        hint: None,
        default_chords: &["i"],
    },
    CommandSpec {
        name: "confirm",
        action: Action::Enter,
        help: None,
        hint: None,
        default_chords: &["Enter"],
    },
    CommandSpec {
        name: "cancel",
        action: Action::Escape,
        help: None,
        hint: None,
        default_chords: &["Esc", "q"],
    },
];

static EDITOR_COMMANDS: [CommandSpec; 2] = [
    CommandSpec {
        name: "cycle_security_next",
        action: Action::CycleSecurity(1),
        help: None,
        hint: Some(hint("security", 1)),
        default_chords: &["Tab"],
    },
    CommandSpec {
        name: "cycle_security_prev",
        action: Action::CycleSecurity(-1),
        help: None,
        hint: None,
        default_chords: &["shift+tab"],
    },
];

static FORM_COMMANDS: [CommandSpec; 14] = [
    CommandSpec {
        name: "next_field",
        action: Action::NextField,
        help: Some("next / previous field"),
        hint: Some(hint("next field", 7)),
        default_chords: &["j", "Down", "Tab"],
    },
    CommandSpec {
        name: "prev_field",
        action: Action::PrevField,
        help: Some("previous field"),
        hint: Some(hint("previous field", 6)),
        default_chords: &["k", "Up", "shift+tab"],
    },
    CommandSpec {
        name: "edit_field",
        action: Action::EditField,
        help: Some("edit text field"),
        hint: Some(hint("edit", 5)),
        default_chords: &["Enter", "i"],
    },
    CommandSpec {
        name: "toggle",
        action: Action::ToggleField,
        help: Some("toggle / cycle field"),
        hint: Some(hint("toggle", 4)),
        default_chords: &["Space"],
    },
    CommandSpec {
        name: "cycle_next",
        action: Action::CycleField(1),
        help: Some("next / previous choice"),
        hint: Some(hint("next choice", 3)),
        default_chords: &["l", "Right"],
    },
    CommandSpec {
        name: "cycle_prev",
        action: Action::CycleField(-1),
        help: Some("previous choice"),
        hint: Some(hint("previous choice", 2)),
        default_chords: &["h", "Left"],
    },
    CommandSpec {
        name: "generate_key",
        action: Action::GenerateKey,
        help: Some("generate a WireGuard private key"),
        hint: Some(hint("generate key", 5)),
        default_chords: &["ctrl+g"],
    },
    CommandSpec {
        name: "add_peer",
        action: Action::AddPeer,
        help: Some("add a WireGuard peer"),
        hint: Some(hint("add peer", 4)),
        default_chords: &["a"],
    },
    CommandSpec {
        name: "remove_peer",
        action: Action::RemovePeer,
        help: Some("remove a WireGuard peer"),
        hint: Some(hint("remove peer", 3)),
        default_chords: &["X"],
    },
    CommandSpec {
        name: "save",
        action: Action::SaveProfile,
        help: Some("save profile"),
        hint: Some(hint("save", 10)),
        default_chords: &["ctrl+s", "w"],
    },
    CommandSpec {
        name: "delete",
        action: Action::DeleteProfile,
        help: Some("delete profile"),
        hint: Some(hint("delete", 8)),
        default_chords: &["D"],
    },
    CommandSpec {
        name: "close",
        action: Action::Escape,
        help: Some("close (twice if edited)"),
        hint: Some(hint("close", 9)),
        default_chords: &["Esc", "q"],
    },
    CommandSpec {
        name: "top",
        action: Action::Top,
        help: Some("first field"),
        hint: Some(hint("top", 1)),
        default_chords: &["g"],
    },
    CommandSpec {
        name: "bottom",
        action: Action::Bottom,
        help: Some("last field"),
        hint: Some(hint("bottom", 0)),
        default_chords: &["G"],
    },
];

static AGENT_PROMPT_COMMANDS: [CommandSpec; 1] = [CommandSpec {
    name: "toggle_remember",
    action: Action::ToggleRemember,
    help: None,
    hint: Some(hint("remember", 1)),
    default_chords: &["Tab"],
}];

/// How a help row lays out its commands' chords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowLayout {
    /// Merge the commands' chords position by position: `j / k, ↓ / ↑`.
    Parallel,
    /// Join one command's chords with ` / `: `Tab / Shift-Tab`.
    All,
    /// `prev`/`next` first chords, then the numeric range: `h / l, 1–4`.
    Tabs,
}

/// One row of the browse help overlay.
struct HelpRowSpec {
    commands: &'static [&'static str],
    layout: RowLayout,
}

static BROWSE_HELP_ROWS: [HelpRowSpec; 18] = [
    HelpRowSpec {
        commands: &["move_down", "move_up"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["top", "bottom"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["half_page_down", "half_page_up"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["switch_pane"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["prev_tab", "next_tab", "tab_1", "tab_2", "tab_3", "tab_4"],
        layout: RowLayout::Tabs,
    },
    HelpRowSpec {
        commands: &["connect"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["disconnect"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["forget"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["toggle_autoconnect"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["edit"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["new_profile"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["add_hidden"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["toggle_wifi"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["rescan"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["filter"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["details"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["help"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["quit"],
        layout: RowLayout::All,
    },
];

static FORM_HELP_ROWS: [HelpRowSpec; 10] = [
    HelpRowSpec {
        commands: &["next_field", "prev_field"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["edit_field"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["toggle"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["cycle_next", "cycle_prev"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["generate_key"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["add_peer", "remove_peer"],
        layout: RowLayout::Parallel,
    },
    HelpRowSpec {
        commands: &["save"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["delete"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["close"],
        layout: RowLayout::All,
    },
    HelpRowSpec {
        commands: &["top", "bottom"],
        layout: RowLayout::Parallel,
    },
];

/// One context's commands with their active chords.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bindings {
    commands: Vec<BoundCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundCommand {
    spec: &'static CommandSpec,
    chords: Vec<Chord>,
}

impl Bindings {
    fn defaults(context: Context) -> Self {
        Self {
            commands: context
                .commands()
                .iter()
                .map(|spec| BoundCommand {
                    spec,
                    chords: spec
                        .default_chords
                        .iter()
                        .map(|text| Chord::parse(text).expect("default chords are valid"))
                        .collect(),
                })
                .collect(),
        }
    }

    /// The action bound to `key`, if any.
    #[must_use]
    pub fn lookup(&self, key: &KeyEvent) -> Option<Action> {
        let chord = Chord::from_event(key);
        self.commands
            .iter()
            .find(|command| command.chords.contains(&chord))
            .map(|command| command.spec.action.clone())
    }

    /// Active chords of `command`, or `None` if it is not in this context.
    #[must_use]
    pub fn chords(&self, command: &str) -> Option<&[Chord]> {
        self.commands
            .iter()
            .find(|entry| entry.spec.name == command)
            .map(|entry| entry.chords.as_slice())
    }

    /// First active chord of `command`, if it is bound.
    #[must_use]
    pub fn first_chord(&self, command: &str) -> Option<Chord> {
        self.chords(command)
            .and_then(|chords| chords.first().copied())
    }

    /// Hint label and priority of `command`, if it is hinted.
    #[must_use]
    pub fn hint(&self, command: &str) -> Option<HintSpec> {
        self.command(command)?.hint
    }

    fn command(&self, name: &str) -> Option<&'static CommandSpec> {
        self.commands
            .iter()
            .find(|entry| entry.spec.name == name)
            .map(|entry| entry.spec)
    }

    /// Rows of the browse help overlay, using the active chords.
    #[must_use]
    pub fn help_rows(&self, ascii: bool) -> Vec<(String, &'static str)> {
        self.help_rows_for(Context::Browse, ascii)
    }

    /// Rows of a context's help overlay, using its active chords.
    #[must_use]
    pub fn help_rows_for(&self, context: Context, ascii: bool) -> Vec<(String, &'static str)> {
        let rows: &[HelpRowSpec] = match context {
            Context::Browse => &BROWSE_HELP_ROWS,
            Context::Form => &FORM_HELP_ROWS,
            _ => return Vec::new(),
        };
        rows.iter()
            .filter_map(|row| self.help_row(row, ascii))
            .collect()
    }

    fn help_row(&self, row: &HelpRowSpec, ascii: bool) -> Option<(String, &'static str)> {
        let description = self.command(row.commands[0])?.help?;
        let keys = match row.layout {
            RowLayout::All => {
                let chords = self.chords(row.commands[0])?;
                if chords.is_empty() {
                    return None;
                }
                chords
                    .iter()
                    .map(|chord| chord.label(ascii))
                    .collect::<Vec<_>>()
                    .join(" / ")
            }
            RowLayout::Parallel => {
                let columns = row
                    .commands
                    .iter()
                    .filter_map(|name| self.chords(name))
                    .filter(|chords| !chords.is_empty())
                    .collect::<Vec<_>>();
                if columns.is_empty() {
                    return None;
                }
                parallel(&columns, ascii)
            }
            RowLayout::Tabs => {
                let mut segments = Vec::new();
                let mut commands = row.commands.iter();
                // The first two commands are prev/next; the rest are the range.
                let pair = commands
                    .by_ref()
                    .take(2)
                    .filter_map(|name| self.first_chord(name))
                    .map(|chord| chord.label(ascii))
                    .collect::<Vec<_>>();
                if !pair.is_empty() {
                    segments.push(pair.join(" / "));
                }
                let tabs = commands
                    .filter_map(|name| self.first_chord(name))
                    .map(|chord| chord.label(ascii))
                    .collect::<Vec<_>>();
                match tabs.as_slice() {
                    [] => {}
                    [only] => segments.push(only.clone()),
                    [first, .., last] => segments.push(format!("{first}–{last}")),
                }
                if segments.is_empty() {
                    return None;
                }
                segments.join(", ")
            }
        };
        Some((keys, description))
    }
}

/// Merge columns of chords position by position, joining alternatives with
/// ` / ` and positions with `, `.
fn parallel(columns: &[&[Chord]], ascii: bool) -> String {
    let height = columns.iter().map(|column| column.len()).max().unwrap_or(0);
    (0..height)
        .map(|index| {
            columns
                .iter()
                .filter_map(|column| column.get(index))
                .map(|chord| chord.label(ascii))
                .collect::<Vec<_>>()
                .join(" / ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The active keymap: one [`Bindings`] per [`Context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keymap {
    contexts: [Bindings; Context::ALL.len()],
}

impl Default for Keymap {
    fn default() -> Self {
        Self {
            contexts: Context::ALL.map(Bindings::defaults),
        }
    }
}

impl Keymap {
    /// Bindings for one context.
    #[must_use]
    pub fn bindings(&self, context: Context) -> &Bindings {
        &self.contexts[context.index()]
    }

    /// Bindings for the browse context.
    #[must_use]
    pub fn browse(&self) -> &Bindings {
        self.bindings(Context::Browse)
    }

    /// Build a keymap from the raw `[keys]` table, applying overrides on top of
    /// the defaults. Problems are returned as warnings, one per issue.
    #[must_use]
    pub fn from_config(keys: &toml::Table) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let mut keymap = Self::default();
        for (name, value) in keys {
            let Some(context) = Context::from_name(name) else {
                warnings.push(format!("unknown key context {name:?}; ignored"));
                continue;
            };
            let toml::Value::Table(table) = value else {
                warnings.push(format!("[keys.{name}] must be a table; ignored"));
                continue;
            };
            keymap.contexts[context.index()] = build_bindings(context, table, &mut warnings);
        }
        (keymap, warnings)
    }
}

/// The complete default `[keys]` table, as it appears in the printed config.
#[must_use]
pub fn default_key_table() -> toml::Table {
    let mut table = toml::Table::new();
    for context in Context::ALL {
        let mut context_table = toml::Table::new();
        for spec in context.commands() {
            let chords = spec
                .default_chords
                .iter()
                .map(|chord| toml::Value::String((*chord).to_owned()))
                .collect();
            context_table.insert(spec.name.to_owned(), toml::Value::Array(chords));
        }
        table.insert(context.name().to_owned(), toml::Value::Table(context_table));
    }
    table
}

fn build_bindings(context: Context, table: &toml::Table, warnings: &mut Vec<String>) -> Bindings {
    struct Working {
        spec: &'static CommandSpec,
        chords: Vec<Chord>,
        user: bool,
    }

    let specs = context.commands();
    for name in table.keys() {
        if !specs.iter().any(|spec| spec.name == name) {
            warnings.push(format!(
                "unknown key command {name:?} in [keys.{}]; ignored",
                context.name()
            ));
        }
    }

    let mut commands = specs
        .iter()
        .map(|spec| Working {
            spec,
            chords: spec
                .default_chords
                .iter()
                .map(|text| Chord::parse(text).expect("default chords are valid"))
                .collect(),
            user: false,
        })
        .collect::<Vec<_>>();

    for entry in &mut commands {
        let Some(value) = table.get(entry.spec.name) else {
            continue;
        };
        if let Some(chords) = parse_chord_list(value, entry.spec.name, context, warnings) {
            entry.chords = chords;
            entry.user = true;
        }
    }

    // Two user entries on the same chord: the earlier command in the context
    // keeps it.
    let mut claimed: Vec<(Chord, &'static str)> = Vec::new();
    for entry in &mut commands {
        if !entry.user {
            continue;
        }
        let mut kept = Vec::new();
        for chord in entry.chords.drain(..) {
            if let Some((_, first)) = claimed.iter().find(|(taken, _)| *taken == chord) {
                warnings.push(format!(
                    "key {} is bound twice in [keys.{}]; keeping {first}",
                    chord.label(false),
                    context.name()
                ));
            } else {
                claimed.push((chord, entry.spec.name));
                kept.push(chord);
            }
        }
        entry.chords = kept;
    }

    // A user chord also used as another command's default: the user binding
    // wins, and the other command loses it.
    let user_chords = commands
        .iter()
        .filter(|entry| entry.user)
        .flat_map(|entry| entry.chords.iter().copied())
        .collect::<Vec<_>>();
    for entry in &mut commands {
        if entry.user {
            continue;
        }
        let had_chords = !entry.chords.is_empty();
        entry.chords.retain(|chord| !user_chords.contains(chord));
        if had_chords && entry.chords.is_empty() {
            warnings.push(format!(
                "key {} is now unbound in [keys.{}] because its chords were rebound",
                entry.spec.name,
                context.name()
            ));
        }
    }

    Bindings {
        commands: commands
            .into_iter()
            .map(|entry| BoundCommand {
                spec: entry.spec,
                chords: entry.chords,
            })
            .collect(),
    }
}

/// Parse one command's chord list. `None` means the entry is malformed and the
/// command keeps its defaults.
fn parse_chord_list(
    value: &toml::Value,
    command: &str,
    context: Context,
    warnings: &mut Vec<String>,
) -> Option<Vec<Chord>> {
    let toml::Value::Array(items) = value else {
        warnings.push(format!(
            "key {command:?} in [keys.{}] must be an array of chords; ignored",
            context.name()
        ));
        return None;
    };
    let mut chords = Vec::new();
    for item in items {
        let toml::Value::String(text) = item else {
            warnings.push(format!(
                "key chord for {command:?} in [keys.{}] must be a string; ignored",
                context.name()
            ));
            continue;
        };
        match Chord::parse(text) {
            Ok(chord) => chords.push(chord),
            Err(reason) => warnings.push(format!(
                "invalid key chord {text:?} for {command:?} in [keys.{}]: {reason}",
                context.name()
            )),
        }
    }
    Some(chords)
}

/// Map a key event to a semantic action for the current mode.
#[must_use]
pub fn map_key(key: &KeyEvent, mode: &Mode, keymap: &Keymap) -> Option<Action> {
    // Ctrl-C always quits, whatever the mode, so the UI can never be locked out.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return Some(Action::Quit);
    }

    match mode {
        Mode::Browse(_) => keymap.browse().lookup(key),
        Mode::Filter(_) | Mode::Connect(ConnectFlow::NeedPassword(_)) => map_input(key),
        Mode::Connect(ConnectFlow::AgentPassword(_)) => {
            if let Some(action) = keymap.bindings(Context::AgentPrompt).lookup(key) {
                return Some(action);
            }
            map_input(key)
        }
        Mode::Connect(ConnectFlow::InFlight(_)) => keymap.bindings(Context::InFlight).lookup(key),
        Mode::Connect(ConnectFlow::Failed(_)) => keymap.bindings(Context::Failed).lookup(key),
        Mode::ConfirmForget(_) => keymap.bindings(Context::Confirm).lookup(key),
        Mode::Editor(editor) => {
            if editor.can_cycle_security()
                && let Some(action) = keymap.bindings(Context::Editor).lookup(key)
            {
                return Some(action);
            }
            map_input(key)
        }
        Mode::ProfileEditor(editor) => {
            if editor.is_editing() {
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && let Some(action) = keymap.bindings(Context::Form).lookup(key)
                {
                    return Some(action);
                }
                map_input(key)
            } else {
                keymap.bindings(Context::Form).lookup(key)
            }
        }
        Mode::NewProfileEditor(editor) => {
            if editor.is_editing() {
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && let Some(action) = keymap.bindings(Context::Form).lookup(key)
                {
                    return Some(action);
                }
                map_input(key)
            } else {
                keymap.bindings(Context::Form).lookup(key)
            }
        }
        Mode::Chooser(_) => keymap.bindings(Context::Chooser).lookup(key),
        Mode::ImportPath(_) => map_input(key),
        Mode::Details(_) | Mode::Help(_) => keymap.bindings(Context::Overlay).lookup(key),
    }
}

/// Fixed text-input bindings shared by every text field.
fn map_input(key: &KeyEvent) -> Option<Action> {
    // The old matcher treated `CONTROL` keys as non-text; keep that so control
    // chords never type characters.
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        return None;
    }
    match key.code {
        KeyCode::Enter => Some(Action::Enter),
        KeyCode::Esc => Some(Action::Escape),
        KeyCode::Backspace => Some(Action::Backspace),
        KeyCode::Delete => Some(Action::Delete),
        KeyCode::Left => Some(Action::Left),
        KeyCode::Right => Some(Action::Right),
        KeyCode::Home => Some(Action::Home),
        KeyCode::End => Some(Action::End),
        KeyCode::Char(character) => Some(Action::Char(character)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{SecretKind, SecretRequestId};
    use crate::nm::{AppError, Target};
    use crate::state::connect::{AttemptId, Flow, Remember, RetryPlan};
    use crate::state::form::{Existing, ProfileEditor};
    use crate::state::mode::{
        Browse, Chooser, ConfirmForget, ConnectionEditor, Details, Filter, Help, ImportPath,
    };
    use uuid::Uuid;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn press_with(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, modifiers)
    }

    fn target() -> Target {
        Target::Profile {
            uuid: Uuid::nil(),
            interface: None,
        }
    }

    /// One instance of every mode, with a stable name for failure messages.
    fn modes() -> Vec<(&'static str, Mode)> {
        vec![
            ("browse", Mode::Browse(Browse::new())),
            ("filter", Mode::Filter(Filter::new(Browse::new()))),
            (
                "need_password",
                Mode::Connect(ConnectFlow::NeedPassword(Flow::prompt(
                    target(),
                    AttemptId::new(1),
                ))),
            ),
            (
                "agent_password",
                Mode::Connect(ConnectFlow::AgentPassword(
                    Flow::start(target(), AttemptId::new(1)).prompt_for_secret(
                        SecretRequestId::new(1),
                        SecretKind::WifiPsk {
                            ssid: "ssid".into(),
                        },
                        Remember::Available(true),
                    ),
                )),
            ),
            (
                "in_flight",
                Mode::Connect(ConnectFlow::InFlight(Flow::start(
                    target(),
                    AttemptId::new(1),
                ))),
            ),
            (
                "failed",
                Mode::Connect(ConnectFlow::Failed(
                    Flow::start(target(), AttemptId::new(1))
                        .fail(AppError::Timeout, RetryPlan::Silent),
                )),
            ),
            (
                "confirm",
                Mode::ConfirmForget(ConfirmForget::new(target(), "office", Browse::new())),
            ),
            (
                "editor_cycle",
                Mode::Editor(ConnectionEditor::add_hidden_wifi(Browse::new())),
            ),
            (
                "editor_text",
                Mode::Editor(ConnectionEditor::edit_saved(
                    Uuid::nil(),
                    "office",
                    Browse::new(),
                )),
            ),
            (
                "import_path",
                Mode::ImportPath(ImportPath::new(Browse::new())),
            ),
            (
                "details",
                Mode::Details(Details::new("home-5G", Vec::new(), Browse::new())),
            ),
            ("help", Mode::Help(Help::new(Browse::new()))),
        ]
    }

    fn keys() -> Vec<(&'static str, KeyEvent)> {
        vec![
            ("j", press(KeyCode::Char('j'))),
            ("k", press(KeyCode::Char('k'))),
            ("g", press(KeyCode::Char('g'))),
            ("G", press(KeyCode::Char('G'))),
            ("h", press(KeyCode::Char('h'))),
            ("l", press(KeyCode::Char('l'))),
            ("1", press(KeyCode::Char('1'))),
            ("2", press(KeyCode::Char('2'))),
            ("3", press(KeyCode::Char('3'))),
            ("4", press(KeyCode::Char('4'))),
            ("Tab", press(KeyCode::Tab)),
            ("BackTab", press(KeyCode::BackTab)),
            ("Enter", press(KeyCode::Enter)),
            ("Esc", press(KeyCode::Esc)),
            ("d", press(KeyCode::Char('d'))),
            ("x", press(KeyCode::Char('x'))),
            ("a", press(KeyCode::Char('a'))),
            ("w", press(KeyCode::Char('w'))),
            ("H", press(KeyCode::Char('H'))),
            ("R", press(KeyCode::Char('R'))),
            ("r", press(KeyCode::Char('r'))),
            ("/", press(KeyCode::Char('/'))),
            ("e", press(KeyCode::Char('e'))),
            ("?", press(KeyCode::Char('?'))),
            ("q", press(KeyCode::Char('q'))),
            ("y", press(KeyCode::Char('y'))),
            ("n", press(KeyCode::Char('n'))),
            ("Down", press(KeyCode::Down)),
            ("Up", press(KeyCode::Up)),
            ("Left", press(KeyCode::Left)),
            ("Right", press(KeyCode::Right)),
            ("Home", press(KeyCode::Home)),
            ("End", press(KeyCode::End)),
            ("Backspace", press(KeyCode::Backspace)),
            ("Delete", press(KeyCode::Delete)),
            (
                "ctrl+c",
                press_with(KeyCode::Char('c'), KeyModifiers::CONTROL),
            ),
            (
                "ctrl+d",
                press_with(KeyCode::Char('d'), KeyModifiers::CONTROL),
            ),
            (
                "ctrl+u",
                press_with(KeyCode::Char('u'), KeyModifiers::CONTROL),
            ),
            (
                "ctrl+z",
                press_with(KeyCode::Char('z'), KeyModifiers::CONTROL),
            ),
            // A `G` event carries SHIFT; the old matcher matched it anyway.
            (
                "shift+G",
                press_with(KeyCode::Char('G'), KeyModifiers::SHIFT),
            ),
            ("shift+Down", press_with(KeyCode::Down, KeyModifiers::SHIFT)),
            (
                "shift+Tab",
                press_with(KeyCode::BackTab, KeyModifiers::SHIFT),
            ),
            // Unbound keys.
            ("z", press(KeyCode::Char('z'))),
            ("F5", press(KeyCode::F(5))),
            ("Space", press(KeyCode::Char(' '))),
        ]
    }

    // --- The old hand-written matcher, kept for the equivalence test. ---

    fn old_map_key(key: &KeyEvent, mode: &Mode) -> Option<Action> {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('c') => Some(Action::Quit),
                KeyCode::Char('d') if matches!(mode, Mode::Browse(_)) => Some(Action::HalfPage(1)),
                KeyCode::Char('u') if matches!(mode, Mode::Browse(_)) => Some(Action::HalfPage(-1)),
                _ => None,
            };
        }
        match mode {
            Mode::Browse(_) => old_map_browse(key),
            Mode::Filter(_) => old_map_input(key),
            Mode::Connect(ConnectFlow::NeedPassword(_) | ConnectFlow::AgentPassword(_)) => {
                old_map_input(key)
            }
            Mode::Connect(ConnectFlow::InFlight(_)) => match key.code {
                KeyCode::Esc => Some(Action::Escape),
                _ => None,
            },
            Mode::Connect(ConnectFlow::Failed(_)) => match key.code {
                KeyCode::Enter => Some(Action::Enter),
                KeyCode::Esc | KeyCode::Char('q') => Some(Action::Escape),
                _ => None,
            },
            Mode::ConfirmForget(_) => match key.code {
                KeyCode::Enter | KeyCode::Char('y') => Some(Action::Enter),
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('q') => Some(Action::Escape),
                _ => None,
            },
            Mode::Editor(editor) => {
                if editor.can_cycle_security() {
                    match key.code {
                        KeyCode::Tab => Some(Action::CycleSecurity(1)),
                        KeyCode::BackTab => Some(Action::CycleSecurity(-1)),
                        _ => old_map_input(key),
                    }
                } else {
                    old_map_input(key)
                }
            }
            Mode::ProfileEditor(_) | Mode::NewProfileEditor(_) | Mode::Chooser(_) => None,
            Mode::ImportPath(_) => old_map_input(key),
            Mode::Details(_) => match key.code {
                KeyCode::Esc | KeyCode::Char('e') | KeyCode::Char('q') => Some(Action::Escape),
                _ => None,
            },
            Mode::Help(_) => match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => Some(Action::Escape),
                _ => None,
            },
        }
    }

    fn old_map_browse(key: &KeyEvent) -> Option<Action> {
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => Some(Action::Move(1)),
            KeyCode::Char('k') | KeyCode::Up => Some(Action::Move(-1)),
            KeyCode::Char('g') => Some(Action::Top),
            KeyCode::Char('G') => Some(Action::Bottom),
            KeyCode::Char('h') | KeyCode::Left => Some(Action::SwitchTab(-1)),
            KeyCode::Char('l') | KeyCode::Right => Some(Action::SwitchTab(1)),
            KeyCode::Char('1') => Some(Action::SetTab(0)),
            KeyCode::Char('2') => Some(Action::SetTab(1)),
            KeyCode::Char('3') => Some(Action::SetTab(2)),
            KeyCode::Char('4') => Some(Action::SetTab(3)),
            KeyCode::Tab | KeyCode::BackTab => Some(Action::SwitchPane),
            KeyCode::Enter => Some(Action::Enter),
            KeyCode::Char('d') => Some(Action::Disconnect),
            KeyCode::Char('x') => Some(Action::Forget),
            KeyCode::Char('a') => Some(Action::ToggleAutoconnect),
            KeyCode::Char('w') => Some(Action::ToggleWifi),
            KeyCode::Char('H') => Some(Action::AddConnection),
            KeyCode::Char('R') => Some(Action::EditConnection),
            KeyCode::Char('r') => Some(Action::Rescan),
            KeyCode::Char('/') => Some(Action::Filter),
            KeyCode::Char('e') => Some(Action::Details),
            KeyCode::Char('?') => Some(Action::Help),
            KeyCode::Char('q') => Some(Action::Quit),
            KeyCode::Esc => Some(Action::Escape),
            _ => None,
        }
    }

    fn old_map_input(key: &KeyEvent) -> Option<Action> {
        match key.code {
            KeyCode::Enter => Some(Action::Enter),
            KeyCode::Esc => Some(Action::Escape),
            KeyCode::Backspace => Some(Action::Backspace),
            KeyCode::Delete => Some(Action::Delete),
            KeyCode::Left => Some(Action::Left),
            KeyCode::Right => Some(Action::Right),
            KeyCode::Home => Some(Action::Home),
            KeyCode::End => Some(Action::End),
            KeyCode::Char(character) => Some(Action::Char(character)),
            _ => None,
        }
    }

    // --- Tests. ---

    #[test]
    fn defaults_match_the_old_matcher() {
        let keymap = Keymap::default();
        // The overlay context merges the details and help close keys, so these
        // two pairs are the only intentional differences. The agent prompt also
        // binds Tab to the remember toggle, which the old matcher ignored, and
        // the browse context gained `n` for a new profile.
        let overlay_differences = [("details", "?"), ("help", "e")];
        for (mode_name, mode) in modes() {
            for (key_name, event) in keys() {
                let old = old_map_key(&event, &mode);
                let new = map_key(&event, &mode, &keymap);
                if overlay_differences.contains(&(mode_name, key_name)) {
                    assert_eq!(new, Some(Action::Escape), "{mode_name} {key_name}");
                } else if (mode_name, key_name) == ("agent_password", "Tab") {
                    assert_eq!(new, Some(Action::ToggleRemember), "{mode_name} {key_name}");
                } else if (mode_name, key_name) == ("browse", "n") {
                    assert_eq!(new, Some(Action::NewProfile), "{mode_name} {key_name}");
                } else {
                    assert_eq!(old, new, "mode {mode_name}, key {key_name}");
                }
            }
        }
    }

    #[test]
    fn agent_prompt_tab_toggles_remember_but_typing_still_works() {
        let keymap = Keymap::default();
        let mode = Mode::Connect(ConnectFlow::AgentPassword(
            Flow::start(target(), AttemptId::new(1)).prompt_for_secret(
                SecretRequestId::new(1),
                SecretKind::WifiPsk {
                    ssid: "ssid".into(),
                },
                Remember::Available(true),
            ),
        ));
        assert_eq!(
            map_key(&press(KeyCode::Tab), &mode, &keymap),
            Some(Action::ToggleRemember)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('a')), &mode, &keymap),
            Some(Action::Char('a'))
        );
        assert_eq!(
            map_key(&press(KeyCode::Enter), &mode, &keymap),
            Some(Action::Enter)
        );
    }

    #[test]
    fn overlay_close_also_closes_the_other_modal() {
        // Documented consequence of the shared `overlay` context: `?` closes
        // details and `e` closes help, where the old code ignored them.
        let keymap = Keymap::default();
        let details = Mode::Details(Details::new("home-5G", Vec::new(), Browse::new()));
        let help = Mode::Help(Help::new(Browse::new()));
        assert_eq!(
            map_key(&press(KeyCode::Char('?')), &details, &keymap),
            Some(Action::Escape)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('e')), &help, &keymap),
            Some(Action::Escape)
        );
    }

    fn profile_editor() -> ProfileEditor<Existing> {
        let raw = crate::nm::RawSettings::new();
        let settings = crate::nm::profile::parse(&raw).settings;
        ProfileEditor::new(Uuid::nil(), raw, settings, Browse::new())
    }

    #[test]
    fn form_context_has_the_default_chords() {
        let keymap = Keymap::default();
        let form = keymap.bindings(Context::Form);
        assert_eq!(
            form.chords("next_field"),
            Some(
                &[
                    Chord::parse("j").unwrap(),
                    Chord::parse("Down").unwrap(),
                    Chord::parse("Tab").unwrap(),
                ][..]
            )
        );
        assert_eq!(
            form.chords("prev_field"),
            Some(
                &[
                    Chord::parse("k").unwrap(),
                    Chord::parse("Up").unwrap(),
                    Chord::parse("shift+tab").unwrap(),
                ][..]
            )
        );
        assert_eq!(
            form.chords("edit_field"),
            Some(&[Chord::parse("Enter").unwrap(), Chord::parse("i").unwrap()][..])
        );
        assert_eq!(
            form.chords("toggle"),
            Some(&[Chord::parse("Space").unwrap()][..])
        );
        assert_eq!(
            form.chords("cycle_next"),
            Some(&[Chord::parse("l").unwrap(), Chord::parse("Right").unwrap()][..])
        );
        assert_eq!(
            form.chords("cycle_prev"),
            Some(&[Chord::parse("h").unwrap(), Chord::parse("Left").unwrap()][..])
        );
        assert_eq!(
            form.chords("save"),
            Some(&[Chord::parse("ctrl+s").unwrap(), Chord::parse("w").unwrap()][..])
        );
        assert_eq!(
            form.chords("close"),
            Some(&[Chord::parse("Esc").unwrap(), Chord::parse("q").unwrap()][..])
        );
        assert_eq!(
            form.chords("generate_key"),
            Some(&[Chord::parse("ctrl+g").unwrap()][..])
        );
        assert_eq!(
            form.chords("add_peer"),
            Some(&[Chord::parse("a").unwrap()][..])
        );
        assert_eq!(
            form.chords("remove_peer"),
            Some(&[Chord::parse("X").unwrap()][..])
        );
        assert_eq!(form.chords("top"), Some(&[Chord::parse("g").unwrap()][..]));
        assert_eq!(
            form.chords("bottom"),
            Some(&[Chord::parse("G").unwrap()][..])
        );
    }

    #[test]
    fn form_help_rows_are_generated() {
        let keymap = Keymap::default();
        let rows = keymap
            .bindings(Context::Form)
            .help_rows_for(Context::Form, false);
        assert!(
            rows.iter().any(
                |(keys, description)| keys == "j / k, ↓ / ↑, Tab / Shift-Tab"
                    && *description == "next / previous field"
            ),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(keys, description)| keys == "⏎ / i" && *description == "edit text field"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(keys, description)| keys == "Ctrl-s / w" && *description == "save profile"),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|(keys, description)| keys == "Esc / q"
                && *description == "close (twice if edited)"),
            "{rows:?}"
        );
    }

    #[test]
    fn form_keys_are_typed_while_editing_a_field() {
        let keymap = Keymap::default();
        let mut editor = profile_editor();
        editor.begin_edit();
        let mode = Mode::ProfileEditor(editor);
        assert_eq!(
            map_key(&press(KeyCode::Char('j')), &mode, &keymap),
            Some(Action::Char('j'))
        );
        assert_eq!(map_key(&press(KeyCode::Tab), &mode, &keymap), None);
        assert_eq!(
            map_key(&press(KeyCode::Enter), &mode, &keymap),
            Some(Action::Enter)
        );
        assert_eq!(
            map_key(&press(KeyCode::Esc), &mode, &keymap),
            Some(Action::Escape)
        );
    }

    #[test]
    fn form_keys_are_commands_while_navigating() {
        let keymap = Keymap::default();
        let mode = Mode::ProfileEditor(profile_editor());
        assert_eq!(
            map_key(&press(KeyCode::Char('j')), &mode, &keymap),
            Some(Action::NextField)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('k')), &mode, &keymap),
            Some(Action::PrevField)
        );
        assert_eq!(
            map_key(&press(KeyCode::Enter), &mode, &keymap),
            Some(Action::EditField)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char(' ')), &mode, &keymap),
            Some(Action::ToggleField)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('l')), &mode, &keymap),
            Some(Action::CycleField(1))
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('h')), &mode, &keymap),
            Some(Action::CycleField(-1))
        );
        assert_eq!(
            map_key(
                &press_with(KeyCode::Char('s'), KeyModifiers::CONTROL),
                &mode,
                &keymap
            ),
            Some(Action::SaveProfile)
        );
        assert_eq!(
            map_key(&press(KeyCode::Esc), &mode, &keymap),
            Some(Action::Escape)
        );
    }

    #[test]
    fn ctrl_c_quits_in_every_mode() {
        let keymap = Keymap::default();
        let ctrl_c = press_with(KeyCode::Char('c'), KeyModifiers::CONTROL);
        for (mode_name, mode) in modes() {
            assert_eq!(
                map_key(&ctrl_c, &mode, &keymap),
                Some(Action::Quit),
                "{mode_name}"
            );
        }
    }

    #[test]
    fn alt_is_a_distinct_modifier() {
        // `alt+` is bindable, so it is no longer folded away like the old
        // matcher did.
        let keymap = Keymap::default();
        let alt_j = press_with(KeyCode::Char('j'), KeyModifiers::ALT);
        assert_eq!(map_key(&alt_j, &Mode::Browse(Browse::new()), &keymap), None);
    }

    #[test]
    fn new_profile_key_opens_the_chooser() {
        let keymap = Keymap::default();
        let browse = Mode::Browse(Browse::new());
        assert_eq!(
            map_key(&press(KeyCode::Char('n')), &browse, &keymap),
            Some(Action::NewProfile)
        );
    }

    #[test]
    fn chooser_context_picks_a_kind() {
        let keymap = Keymap::default();
        let chooser = Mode::Chooser(Chooser::new(Browse::new()));
        assert_eq!(
            map_key(&press(KeyCode::Char('w')), &chooser, &keymap),
            Some(Action::SelectNewProfile(NewProfileKind::Wifi))
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('e')), &chooser, &keymap),
            Some(Action::SelectNewProfile(NewProfileKind::Ethernet))
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('g')), &chooser, &keymap),
            Some(Action::SelectNewProfile(NewProfileKind::Wireguard))
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('i')), &chooser, &keymap),
            Some(Action::ImportFile)
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('j')), &chooser, &keymap),
            Some(Action::Move(1))
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('k')), &chooser, &keymap),
            Some(Action::Move(-1))
        );
        assert_eq!(
            map_key(&press(KeyCode::Enter), &chooser, &keymap),
            Some(Action::Enter)
        );
        assert_eq!(
            map_key(&press(KeyCode::Esc), &chooser, &keymap),
            Some(Action::Escape)
        );
    }

    #[test]
    fn delete_key_is_bound_in_the_form() {
        let keymap = Keymap::default();
        let form = keymap.bindings(Context::Form);
        assert_eq!(
            form.chords("delete"),
            Some(&[Chord::parse("D").unwrap()][..])
        );
    }

    #[test]
    fn parses_single_characters_case_sensitively() {
        assert_eq!(Chord::parse("j").unwrap().label(false), "j");
        assert_eq!(Chord::parse("G").unwrap().label(false), "G");
        assert_eq!(Chord::parse("?").unwrap().label(false), "?");
        assert_eq!(Chord::parse("/").unwrap().label(false), "/");
        assert_eq!(Chord::parse("+").unwrap().label(false), "+");
        assert_ne!(Chord::parse("j").unwrap(), Chord::parse("J").unwrap());
    }

    #[test]
    fn parses_named_keys_case_insensitively() {
        let enter = Chord::parse("Enter").unwrap();
        for text in ["enter", "ENTER", "eNtEr"] {
            assert_eq!(Chord::parse(text).unwrap(), enter);
        }
        assert_eq!(Chord::parse("esc").unwrap().label(false), "Esc");
        assert_eq!(Chord::parse("PAGEUP").unwrap().label(false), "PageUp");
        assert_eq!(Chord::parse("f5").unwrap().label(false), "F5");
        assert_eq!(Chord::parse("Space").unwrap().label(false), "Space");
    }

    #[test]
    fn parses_modifiers() {
        assert_eq!(Chord::parse("ctrl+d").unwrap().label(false), "Ctrl-d");
        assert_eq!(Chord::parse("alt+x").unwrap().label(false), "Alt-x");
        assert_eq!(Chord::parse("shift+tab").unwrap().label(false), "Shift-Tab");
        assert_eq!(
            Chord::parse("ctrl+Enter").unwrap().label(true),
            "Ctrl-Enter"
        );
        // `shift+tab` keeps `CONTROL` when combined with it.
        assert_eq!(
            Chord::parse("ctrl+shift+tab").unwrap().label(false),
            "Ctrl-Shift-Tab"
        );
    }

    #[test]
    fn rejects_bad_chords() {
        for text in [
            "",
            "ctrl+",
            "meta+x",
            "f0",
            "f13",
            "notakey",
            "page",
            "shift+j",
            "shift+down",
            "shift+enter",
            "shift+f5",
        ] {
            assert!(Chord::parse(text).is_err(), "{text:?} should fail");
        }
    }

    #[test]
    fn shifted_events_match_their_chord() {
        let keymap = Keymap::default();
        let browse = Mode::Browse(Browse::new());
        assert_eq!(
            map_key(
                &press_with(KeyCode::Char('G'), KeyModifiers::SHIFT),
                &browse,
                &keymap
            ),
            Some(Action::Bottom)
        );
        assert_eq!(
            map_key(
                &press_with(KeyCode::Down, KeyModifiers::SHIFT),
                &browse,
                &keymap
            ),
            Some(Action::Move(1))
        );
        assert_eq!(
            map_key(
                &press_with(KeyCode::BackTab, KeyModifiers::SHIFT),
                &browse,
                &keymap
            ),
            Some(Action::SwitchPane)
        );
    }

    fn keys_table(text: &str) -> toml::Table {
        toml::from_str::<toml::Table>(text).expect("parse keys table")
    }

    fn browse() -> Mode {
        Mode::Browse(Browse::new())
    }

    #[test]
    fn a_listed_command_replaces_its_defaults() {
        let (keymap, warnings) = Keymap::from_config(&keys_table("[browse]\nrescan = [\"F5\"]\n"));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            keymap.browse().first_chord("rescan"),
            Some(Chord::parse("F5").unwrap())
        );
        assert_eq!(
            map_key(&press(KeyCode::Char('r')), &browse(), &keymap),
            None
        );
        assert_eq!(
            map_key(&press(KeyCode::F(5)), &browse(), &keymap),
            Some(Action::Rescan)
        );
    }

    #[test]
    fn an_empty_list_unbinds() {
        let (keymap, warnings) = Keymap::from_config(&keys_table("[browse]\nrescan = []\n"));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(keymap.browse().chords("rescan").unwrap().is_empty());
        assert_eq!(
            map_key(&press(KeyCode::Char('r')), &browse(), &keymap),
            None
        );
    }

    #[test]
    fn a_user_chord_beats_another_commands_default() {
        // `q` is quit's default; rebinding it to help leaves quit unbound.
        let (keymap, warnings) = Keymap::from_config(&keys_table("[browse]\nhelp = [\"q\"]\n"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("quit"), "{warnings:?}");
        assert_eq!(
            map_key(&press(KeyCode::Char('q')), &browse(), &keymap),
            Some(Action::Help)
        );
    }

    #[test]
    fn a_user_chord_that_only_trims_a_default_does_not_warn() {
        // `l` is next_tab's default; next_tab keeps `Right`, so no warning.
        let (keymap, warnings) =
            Keymap::from_config(&keys_table("[browse]\nconnect = [\"Enter\", \"l\"]\n"));
        assert!(warnings.is_empty(), "{warnings:?}");
        let next_tab = keymap.browse().chords("next_tab").unwrap();
        assert_eq!(next_tab.len(), 1);
        assert_eq!(next_tab[0], Chord::parse("Right").unwrap());
        assert_eq!(
            map_key(&press(KeyCode::Char('l')), &browse(), &keymap),
            Some(Action::Enter)
        );
    }

    #[test]
    fn two_user_entries_on_one_chord_keep_the_first_command() {
        // `connect` precedes `disconnect` in the browse command order.
        let (keymap, warnings) = Keymap::from_config(&keys_table(
            "[browse]\nconnect = [\"z\"]\ndisconnect = [\"z\"]\n",
        ));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(
            map_key(&press(KeyCode::Char('z')), &browse(), &keymap),
            Some(Action::Enter)
        );
        assert!(keymap.browse().chords("disconnect").unwrap().is_empty());
    }

    #[test]
    fn unknown_entries_warn_and_are_skipped() {
        let (keymap, warnings) = Keymap::from_config(&keys_table(
            "[browse]\nnope = [\"z\"]\nrescan = [\"not-a-chord\"]\n[nonsense]\nx = [\"y\"]\n",
        ));
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("nope")), "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("nonsense")),
            "{warnings:?}"
        );
        // The invalid chord is dropped, leaving the command unbound.
        assert!(keymap.browse().chords("rescan").unwrap().is_empty());
    }

    #[test]
    fn help_rows_follow_a_custom_keymap() {
        let (keymap, warnings) = Keymap::from_config(&keys_table("[browse]\nrescan = [\"F5\"]\n"));
        assert!(warnings.is_empty(), "{warnings:?}");
        let rows = keymap.browse().help_rows(false);
        assert!(
            rows.iter().any(
                |(keys, description)| keys == "F5" && *description == "rescan (cooldown-aware)"
            ),
            "{rows:?}"
        );
    }

    #[test]
    fn help_rows_omit_unbound_commands() {
        let (keymap, _) = Keymap::from_config(&keys_table("[browse]\ndetails = []\nquit = []\n"));
        let rows = keymap.browse().help_rows(false);
        assert!(
            !rows
                .iter()
                .any(|(_, description)| *description == "details"),
            "{rows:?}"
        );
        assert!(
            !rows.iter().any(|(_, description)| *description == "quit"),
            "{rows:?}"
        );
    }

    #[test]
    fn default_key_table_matches_the_defaults() {
        // The printed table must round-trip through `from_config` unchanged.
        let (keymap, warnings) = Keymap::from_config(&default_key_table());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(keymap, Keymap::default());
    }
}
