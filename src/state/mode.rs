//! Interaction modes.
//!
//! `App` holds exactly one `Mode`, which makes "two overlays open at once" and
//! "filter open while typing a password" unrepresentable.

use tui_input::Input;
use uuid::Uuid;

use crate::action::Command;
use crate::nm::{SecurityKind, Target};
use crate::state::connect::ConnectFlow;

/// The normal browsing state. A filter may persist after its overlay closes.
#[derive(Debug, Clone)]
pub struct Browse {
    filter: Option<String>,
}

impl Browse {
    #[must_use]
    pub fn new() -> Self {
        Self { filter: None }
    }

    #[must_use]
    pub fn filter(&self) -> Option<&str> {
        self.filter.as_deref().filter(|value| !value.is_empty())
    }

    #[must_use]
    pub fn with_filter(mut self, filter: impl Into<String>) -> Self {
        let filter = filter.into();
        self.filter = (!filter.trim().is_empty()).then_some(filter);
        self
    }

    #[must_use]
    pub fn clear_filter(mut self) -> Self {
        self.filter = None;
        self
    }

    #[must_use]
    pub fn open_filter(self) -> Mode {
        Mode::Filter(Filter::new(self))
    }
}

impl Default for Browse {
    fn default() -> Self {
        Self::new()
    }
}

/// The filter overlay. Keeps the previous browse state so cancel restores it.
#[derive(Debug)]
pub struct Filter {
    input: Input,
    previous: Browse,
}

impl Filter {
    #[must_use]
    pub fn new(previous: Browse) -> Self {
        let input = previous
            .filter()
            .map_or_else(Input::default, |value| Input::new(value.to_owned()));
        Self { input, previous }
    }

    #[must_use]
    pub fn query(&self) -> &str {
        self.input.value()
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        self.input.cursor()
    }

    pub fn input_mut(&mut self) -> &mut Input {
        &mut self.input
    }

    /// Apply the filter and return to browsing.
    #[must_use]
    pub fn accept(self) -> Mode {
        let query = self.input.value().trim().to_owned();
        let browse = if query.is_empty() {
            self.previous.clear_filter()
        } else {
            self.previous.with_filter(query)
        };
        Mode::Browse(browse)
    }

    /// Discard edits and return to browsing with the previous filter intact.
    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(self.previous)
    }
}

/// Confirmation for `x` (forget profile).
#[derive(Debug)]
pub struct ConfirmForget {
    target: Target,
    name: String,
    return_to: Browse,
}

impl ConfirmForget {
    #[must_use]
    pub fn new(target: Target, name: impl Into<String>, return_to: Browse) -> Self {
        Self {
            target,
            name: name.into(),
            return_to,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(self.return_to)
    }

    #[must_use]
    pub fn confirm(self) -> (Mode, Command) {
        (
            Mode::Browse(self.return_to),
            Command::Forget {
                target: self.target,
            },
        )
    }
}

/// What a [`ConnectionEditor`] is editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorKind {
    /// Add a new Wi-Fi profile for a network that does not broadcast its SSID.
    AddHiddenWifi,
    /// Edit the `connection.id` of an existing saved profile.
    EditSaved { uuid: Uuid },
}

impl EditorKind {
    /// Whether this editor creates a new profile.
    #[must_use]
    pub fn is_add(self) -> bool {
        matches!(self, Self::AddHiddenWifi)
    }

    /// Statusline mode chip.
    #[must_use]
    pub fn label(self) -> &'static str {
        if self.is_add() { "ADD" } else { "EDIT" }
    }

    /// Label for the editable text field.
    #[must_use]
    pub fn field_label(self) -> &'static str {
        if self.is_add() {
            "Network name (SSID)"
        } else {
            "Connection name"
        }
    }

    /// Validation message for an empty text field.
    #[must_use]
    pub fn empty_message(self) -> &'static str {
        if self.is_add() {
            "SSID cannot be empty"
        } else {
            "Connection name cannot be empty"
        }
    }
}

/// Shared add/edit overlay for connection profiles.
///
/// The add variant edits an SSID and security choice, then starts a hidden
/// Wi-Fi activation. The edit variant edits an existing profile's
/// `connection.id`. Both share input handling, validation, and return-to-list
/// behaviour, so future editable fields only need a new [`EditorKind`].
#[derive(Debug)]
pub struct ConnectionEditor {
    kind: EditorKind,
    input: Input,
    security: SecurityKind,
    return_to: Browse,
}

impl ConnectionEditor {
    /// Editor for joining a network that does not broadcast its SSID.
    #[must_use]
    pub fn add_hidden_wifi(return_to: Browse) -> Self {
        Self {
            kind: EditorKind::AddHiddenWifi,
            input: Input::default(),
            security: SecurityKind::Open,
            return_to,
        }
    }

    /// Editor for renaming an existing saved profile.
    #[must_use]
    pub fn edit_saved(uuid: Uuid, name: impl Into<String>, return_to: Browse) -> Self {
        Self {
            kind: EditorKind::EditSaved { uuid },
            input: Input::new(name.into()),
            security: SecurityKind::Open,
            return_to,
        }
    }

    #[must_use]
    pub fn kind(&self) -> EditorKind {
        self.kind
    }

    #[must_use]
    pub fn name(&self) -> &str {
        self.input.value()
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        self.input.cursor()
    }

    #[must_use]
    pub fn security(&self) -> SecurityKind {
        self.security
    }

    /// Security cycling only applies to the add form.
    pub fn cycle_security(&mut self, delta: i32) {
        if self.kind.is_add() {
            self.security = self.security.cycle(delta);
        }
    }

    pub fn input_mut(&mut self) -> &mut Input {
        &mut self.input
    }

    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(self.return_to)
    }

    /// Consume the editor into its intent, trimmed text, and browse state.
    #[must_use]
    pub fn into_parts(self) -> (EditorKind, String, SecurityKind, Browse) {
        (
            self.kind,
            self.input.value().trim().to_owned(),
            self.security,
            self.return_to,
        )
    }
}

/// A read-only details popup.
#[derive(Debug)]
pub struct Details {
    title: String,
    rows: Vec<(String, String)>,
    return_to: Browse,
}

impl Details {
    #[must_use]
    pub fn new(title: impl Into<String>, rows: Vec<(String, String)>, return_to: Browse) -> Self {
        Self {
            title: title.into(),
            rows,
            return_to,
        }
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn rows(&self) -> &[(String, String)] {
        &self.rows
    }

    #[must_use]
    pub fn close(self) -> Mode {
        Mode::Browse(self.return_to)
    }
}

/// The which-key / help overlay.
#[derive(Debug)]
pub struct Help {
    return_to: Browse,
}

impl Help {
    #[must_use]
    pub fn new(return_to: Browse) -> Self {
        Self { return_to }
    }

    #[must_use]
    pub fn close(self) -> Mode {
        Mode::Browse(self.return_to)
    }
}

/// Exactly one interaction mode is active at a time.
#[derive(Debug)]
pub enum Mode {
    Browse(Browse),
    Filter(Filter),
    Connect(ConnectFlow),
    ConfirmForget(ConfirmForget),
    Editor(ConnectionEditor),
    Details(Details),
    Help(Help),
}

impl Mode {
    /// Label shown in the statusline mode chip.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Browse(_) => "NORMAL",
            Self::Filter(_) => "FILTER",
            Self::Connect(ConnectFlow::NeedPassword(_)) => "PASSWORD",
            Self::Connect(ConnectFlow::InFlight(_)) => "CONNECT",
            Self::Connect(ConnectFlow::Failed(_)) => "FAILED",
            Self::ConfirmForget(_) => "CONFIRM",
            Self::Editor(editor) => editor.kind().label(),
            Self::Details(_) => "DETAILS",
            Self::Help(_) => "HELP",
        }
    }

    /// Whether typing should be routed to a text field.
    #[must_use]
    pub fn is_text_input(&self) -> bool {
        matches!(
            self,
            Self::Filter(_) | Self::Connect(ConnectFlow::NeedPassword(_)) | Self::Editor(_)
        )
    }

    /// The filter inherited from the mode underneath any overlay.
    #[must_use]
    pub fn filter_query(&self) -> Option<&str> {
        match self {
            Self::Browse(browse) => browse.filter(),
            Self::Filter(_) => None,
            Self::Connect(_) => None,
            Self::ConfirmForget(confirm) => confirm.return_to.filter(),
            Self::Editor(editor) => editor.return_to.filter(),
            Self::Details(details) => details.return_to.filter(),
            Self::Help(help) => help.return_to.filter(),
        }
    }
}

impl Default for Mode {
    fn default() -> Self {
        Self::Browse(Browse::new())
    }
}
