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
    Resize { width: u16, height: u16 },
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

/// Monotonic identifier for one pending secret-agent request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretRequestId(u64);

impl SecretRequestId {
    #[must_use]
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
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

/// How the UI answers a NetworkManager secret request.
#[derive(Debug)]
pub enum SecretAnswer {
    /// Send the typed Wi-Fi passphrase back to NetworkManager.
    Psk(Secret),
    /// Tell NetworkManager the user cancelled the prompt.
    Cancel,
    /// Tell NetworkManager no secrets are available.
    NoSecrets,
}

/// A reply for a pending secret request, forwarded from the worker to the glue.
pub type AgentReply = (SecretRequestId, SecretAnswer);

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
    /// Answer a pending NetworkManager secret request.
    AnswerSecret {
        request: SecretRequestId,
        answer: SecretAnswer,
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
    /// NetworkManager is asking for the Wi-Fi password of one of nmru's own
    /// connection attempts.
    SecretRequested {
        request: SecretRequestId,
        connection: Uuid,
        ssid: String,
    },
    /// NetworkManager aborted a pending secret request.
    SecretRequestCancelled {
        request: SecretRequestId,
    },
    /// The secret agent could not be registered; show one toast and carry on.
    AgentError {
        message: String,
    },
}
