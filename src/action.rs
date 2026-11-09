//! Actions, commands, and backend events crossing the UI/worker boundary.

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::nm::{AppError, Snapshot, Target};
use crate::state::connect::AttemptId;

/// A semantic UI action produced by the keymap or mouse handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Move(i32),
    Top,
    Bottom,
    HalfPage(i32),
    SwitchPane,
    SwitchTab(i32),
    SetTab(usize),
    Enter,
    Disconnect,
    Forget,
    AddConnection,
    EditConnection,
    CycleSecurity(i32),
    ToggleAutoconnect,
    ToggleWifi,
    Rescan,
    Filter,
    Details,
    Help,
    Quit,
    Escape,
    Char(char),
    Backspace,
    Delete,
    Left,
    Right,
    Home,
    End,
}

/// Whether the UI should keep running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFlow {
    Continue,
    Quit,
}

/// A secret that is wiped when it is dropped.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the secret for the single call that needs it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Secret(***)")
    }
}

/// Commands sent from the UI to the NetworkManager worker.
#[derive(Debug)]
pub enum Command {
    RefreshAll,
    Scan,
    Activate {
        attempt: AttemptId,
        target: Target,
        secret: Option<Secret>,
    },
    CancelActivation {
        attempt: AttemptId,
        target: Target,
    },
    Disconnect {
        target: Target,
    },
    ToggleWifi {
        enabled: bool,
    },
    ToggleAutoconnect {
        uuid: Uuid,
        enabled: bool,
    },
    Forget {
        target: Target,
    },
    Rename {
        uuid: Uuid,
        name: String,
    },
}

/// Classifies non-connect worker results for toast text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Refresh,
    Scan,
    Disconnect,
    Forget,
    Rename,
    ToggleWifi,
    ToggleAutoconnect,
    Cancel,
}

/// Events sent from the worker (or an activation child task) to the UI.
pub enum BackendEvent {
    Snapshot(Box<Snapshot>),
    ActivationResult {
        attempt: AttemptId,
        target: Target,
        result: Result<(), AppError>,
    },
    OperationResult {
        operation: Operation,
        result: Result<(), AppError>,
    },
}
