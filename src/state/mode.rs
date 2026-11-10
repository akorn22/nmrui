//! Interaction modes.
//!
//! `App` holds exactly one `Mode`, which makes "two overlays open at once" and
//! "filter open while typing a password" unrepresentable.

use tui_input::Input;
use uuid::Uuid;

use crate::action::Command;
use crate::nm::profile::NewProfileKind;
use crate::nm::{SecurityKind, Target};
use crate::state::connect::ConnectFlow;
use crate::state::form::{Existing, New, ProfileEditor};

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

/// Where [`ConfirmForget`] returns on cancel and confirm.
#[derive(Debug)]
enum ConfirmReturn {
    /// A confirmation opened over the list returns to browsing.
    Browse(Browse),
    /// A confirmation opened from the profile editor returns to that editor on
    /// cancel, keeping its edits; confirming closes it.
    Editor(Box<ProfileEditor<Existing>>),
}

/// Confirmation for `x` (forget profile).
#[derive(Debug)]
pub struct ConfirmForget {
    target: Target,
    name: String,
    return_to: ConfirmReturn,
}

impl ConfirmForget {
    #[must_use]
    pub fn new(target: Target, name: impl Into<String>, return_to: Browse) -> Self {
        Self {
            target,
            name: name.into(),
            return_to: ConfirmReturn::Browse(return_to),
        }
    }

    /// Confirmation opened from the profile editor's delete command.
    #[must_use]
    pub fn from_editor(
        target: Target,
        name: impl Into<String>,
        editor: ProfileEditor<Existing>,
    ) -> Self {
        Self {
            target,
            name: name.into(),
            return_to: ConfirmReturn::Editor(Box::new(editor)),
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

    /// The filter inherited from whatever the confirmation was opened over.
    #[must_use]
    pub fn filter(&self) -> Option<&str> {
        match &self.return_to {
            ConfirmReturn::Browse(browse) => browse.filter(),
            ConfirmReturn::Editor(editor) => editor.filter(),
        }
    }

    #[must_use]
    pub fn cancel(self) -> Mode {
        match self.return_to {
            ConfirmReturn::Browse(browse) => Mode::Browse(browse),
            ConfirmReturn::Editor(editor) => Mode::ProfileEditor(*editor),
        }
    }

    #[must_use]
    pub fn confirm(self) -> (Mode, Command) {
        let mode = match self.return_to {
            ConfirmReturn::Browse(browse) => Mode::Browse(browse),
            ConfirmReturn::Editor(editor) => editor.into_mode(),
        };
        (
            mode,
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
}

/// Add form for a hidden Wi-Fi network.
#[derive(Debug)]
pub struct AddHiddenEditor {
    input: Input,
    security: SecurityKind,
    existing: Option<Uuid>,
    return_to: Browse,
}

/// Rename form for a saved profile's `connection.id`.
#[derive(Debug)]
pub struct RenameEditor {
    uuid: Uuid,
    input: Input,
    return_to: Browse,
}

/// Shared add/edit overlay for connection profiles.
///
/// The variants only carry fields that are meaningful for them: security and
/// the matched saved profile exist only in the add form, so the rename form
/// cannot accidentally hold or cycle a dummy security value.
#[derive(Debug)]
pub enum ConnectionEditor {
    AddHidden(AddHiddenEditor),
    Rename(RenameEditor),
}

/// Validated editor contents, with mode-specific ownership.
#[derive(Debug)]
pub enum EditorSubmission {
    AddHidden {
        ssid: String,
        security: SecurityKind,
        existing: Option<Uuid>,
        return_to: Browse,
    },
    Rename {
        uuid: Uuid,
        name: String,
        return_to: Browse,
    },
}

impl ConnectionEditor {
    /// Editor for joining a network that does not broadcast its SSID.
    #[must_use]
    pub fn add_hidden_wifi(return_to: Browse) -> Self {
        Self::AddHidden(AddHiddenEditor {
            input: Input::default(),
            security: SecurityKind::Open,
            existing: None,
            return_to,
        })
    }

    /// Editor for renaming an existing saved profile.
    #[must_use]
    pub fn edit_saved(uuid: Uuid, name: impl Into<String>, return_to: Browse) -> Self {
        Self::Rename(RenameEditor {
            uuid,
            input: Input::new(name.into()),
            return_to,
        })
    }

    #[must_use]
    pub fn kind(&self) -> EditorKind {
        match self {
            Self::AddHidden(_) => EditorKind::AddHiddenWifi,
            Self::Rename(rename) => EditorKind::EditSaved { uuid: rename.uuid },
        }
    }

    #[must_use]
    pub fn is_add(&self) -> bool {
        matches!(self, Self::AddHidden(_))
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::AddHidden(add) => add.input.value(),
            Self::Rename(rename) => rename.input.value(),
        }
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        match self {
            Self::AddHidden(add) => add.input.cursor(),
            Self::Rename(rename) => rename.input.cursor(),
        }
    }

    /// The add form's security choice; renames never expose one.
    #[must_use]
    pub fn security(&self) -> Option<SecurityKind> {
        match self {
            Self::AddHidden(add) => Some(add.security),
            Self::Rename(_) => None,
        }
    }

    /// Existing saved Wi-Fi profile matched by the typed SSID.
    #[must_use]
    pub fn existing_profile(&self) -> Option<Uuid> {
        match self {
            Self::AddHidden(add) => add.existing,
            Self::Rename(_) => None,
        }
    }

    /// Update the matched saved profile after the SSID changes.
    pub fn set_existing_profile(&mut self, profile: Option<Uuid>) {
        if let Self::AddHidden(add) = self {
            add.existing = profile;
        }
    }

    /// Whether `Tab` should change the security choice.
    #[must_use]
    pub fn can_cycle_security(&self) -> bool {
        matches!(self, Self::AddHidden(add) if add.existing.is_none())
    }

    pub fn cycle_security(&mut self, delta: i32) {
        if let Self::AddHidden(add) = self
            && add.existing.is_none()
        {
            add.security = add.security.cycle(delta);
        }
    }

    /// The filter inherited from the list the editor was opened over.
    #[must_use]
    pub fn filter(&self) -> Option<&str> {
        match self {
            Self::AddHidden(add) => add.return_to.filter(),
            Self::Rename(rename) => rename.return_to.filter(),
        }
    }

    pub fn input_mut(&mut self) -> &mut Input {
        match self {
            Self::AddHidden(add) => &mut add.input,
            Self::Rename(rename) => &mut rename.input,
        }
    }

    /// Validate before submitting. SSIDs are not trimmed: leading and
    /// trailing spaces are legal SSID characters.
    #[must_use]
    pub fn validation_error(&self) -> Option<&'static str> {
        match self {
            Self::AddHidden(add) => {
                let ssid = add.input.value();
                if ssid.is_empty() {
                    Some("SSID cannot be empty")
                } else if ssid.len() > 32 {
                    Some("SSID cannot be longer than 32 bytes")
                } else {
                    None
                }
            }
            Self::Rename(rename) => {
                if rename.input.value().trim().is_empty() {
                    Some("Connection name cannot be empty")
                } else {
                    None
                }
            }
        }
    }

    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(match self {
            Self::AddHidden(add) => add.return_to,
            Self::Rename(rename) => rename.return_to,
        })
    }

    /// Consume a validated editor into its submission.
    #[must_use]
    pub fn into_submission(self) -> EditorSubmission {
        match self {
            Self::AddHidden(add) => EditorSubmission::AddHidden {
                // Preserve the SSID exactly as typed.
                ssid: add.input.value().to_owned(),
                security: add.security,
                existing: add.existing,
                return_to: add.return_to,
            },
            Self::Rename(rename) => EditorSubmission::Rename {
                uuid: rename.uuid,
                name: rename.input.value().trim().to_owned(),
                return_to: rename.return_to,
            },
        }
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

/// Small modal that picks the kind of a new profile.
#[derive(Debug)]
pub struct Chooser {
    selected: NewProfileKind,
    return_to: Browse,
}

impl Chooser {
    #[must_use]
    pub fn new(return_to: Browse) -> Self {
        Self {
            selected: NewProfileKind::Wifi,
            return_to,
        }
    }

    /// The highlighted kind.
    #[must_use]
    pub fn selected(&self) -> NewProfileKind {
        self.selected
    }

    /// Move the highlight through the offered kinds.
    pub fn move_selection(&mut self, delta: i32) {
        self.selected = self.selected.cycle(delta);
    }

    /// Cancel the chooser and return to the list it was opened over.
    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(self.return_to)
    }

    /// Open the create form for `kind`.
    #[must_use]
    pub fn select(self, kind: NewProfileKind) -> Mode {
        Mode::NewProfileEditor(ProfileEditor::new_profile(kind, self.return_to))
    }

    /// Open the path prompt for importing a file.
    #[must_use]
    pub fn import(self) -> Mode {
        Mode::ImportPath(ImportPath::new(self.return_to))
    }
}

/// A one-line prompt for the path of a wg-quick file to import.
#[derive(Debug)]
pub struct ImportPath {
    input: Input,
    return_to: Browse,
}

impl ImportPath {
    #[must_use]
    pub fn new(return_to: Browse) -> Self {
        Self {
            input: Input::default(),
            return_to,
        }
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

    #[must_use]
    pub fn return_to(&self) -> &Browse {
        &self.return_to
    }

    /// Cancel the prompt and return to the list it was opened over.
    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(self.return_to)
    }
}

/// Exactly one interaction mode is active at a time.
///
/// The profile editor is the largest variant, but it is a mode in its own
/// right and is moved around as a whole; boxing it would only add indirection
/// to the one place that needs it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Mode {
    Browse(Browse),
    Filter(Filter),
    Connect(ConnectFlow),
    ConfirmForget(ConfirmForget),
    Chooser(Chooser),
    ImportPath(ImportPath),
    Editor(ConnectionEditor),
    ProfileEditor(ProfileEditor<Existing>),
    NewProfileEditor(ProfileEditor<New>),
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
            Self::Connect(ConnectFlow::AgentPassword(_)) => "PASSWORD",
            Self::Connect(ConnectFlow::InFlight(_)) => "CONNECT",
            Self::Connect(ConnectFlow::Failed(_)) => "FAILED",
            Self::ConfirmForget(_) => "CONFIRM",
            Self::Chooser(_) => "NEW",
            Self::ImportPath(_) => "IMPORT",
            Self::Editor(editor) => editor.kind().label(),
            Self::ProfileEditor(_) => "EDIT",
            Self::NewProfileEditor(_) => "NEW",
            Self::Details(_) => "DETAILS",
            Self::Help(_) => "HELP",
        }
    }

    /// Whether typing should be routed to a text field.
    #[must_use]
    pub fn is_text_input(&self) -> bool {
        matches!(
            self,
            Self::Filter(_)
                | Self::Connect(ConnectFlow::NeedPassword(_))
                | Self::Connect(ConnectFlow::AgentPassword(_))
                | Self::Editor(_)
                | Self::ImportPath(_)
        ) || matches!(self, Self::ProfileEditor(editor) if editor.is_editing())
            || matches!(self, Self::NewProfileEditor(editor) if editor.is_editing())
    }

    /// The filter inherited from the mode underneath any overlay.
    #[must_use]
    pub fn filter_query(&self) -> Option<&str> {
        match self {
            Self::Browse(browse) => browse.filter(),
            Self::Filter(_) => None,
            Self::Connect(_) => None,
            Self::ConfirmForget(confirm) => confirm.filter(),
            Self::Chooser(chooser) => chooser.return_to.filter(),
            Self::ImportPath(path) => path.return_to.filter(),
            Self::Editor(editor) => editor.filter(),
            Self::ProfileEditor(editor) => editor.filter(),
            Self::NewProfileEditor(editor) => editor.filter(),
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
