//! Actions, commands, and backend events crossing the UI/worker boundary.

use std::{fmt, path::PathBuf};

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::nm::{AppError, NewProfileKind, Snapshot, Target};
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
    /// Open the chooser for a new Wi-Fi or Ethernet profile.
    NewProfile,
    /// Pick a new-profile kind from the chooser.
    SelectNewProfile(NewProfileKind),
    /// Open the path prompt for importing a wg-quick file.
    ImportFile,
    /// Delete the profile being edited.
    DeleteProfile,
    CycleSecurity(i32),
    NextField,
    PrevField,
    EditField,
    ToggleField,
    CycleField(i32),
    SaveProfile,
    /// Append an empty WireGuard peer section to the editor.
    AddPeer,
    /// Remove the WireGuard peer under the cursor (after confirmation).
    RemovePeer,
    /// Generate a WireGuard private key into the focused field.
    GenerateKey,
    ToggleAutoconnect,
    ToggleWifi,
    ToggleRemember,
    Rescan,
    Filter,
    Details,
    Resize {
        width: u16,
        height: u16,
    },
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

/// What NetworkManager is asking a connection for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretKind {
    /// The passphrase of a Wi-Fi network.
    WifiPsk { ssid: String },
    /// One secret of a VPN connection. `name` is the profile's connection id,
    /// `key` the secret key NetworkManager hinted at, and `message` an optional
    /// text NetworkManager sent as an `x-vpn-message:` hint.
    Vpn {
        name: String,
        key: String,
        message: Option<String>,
    },
}

/// How the UI answers a NetworkManager secret request.
#[derive(Debug)]
pub enum SecretAnswer {
    /// Send the typed Wi-Fi passphrase back to NetworkManager. The flag is the
    /// "remember in wallet" toggle; when set, the agent saves it after the
    /// activation succeeds.
    Psk(Secret, bool),
    /// Send a typed VPN secret back under its key (`vpn.secrets.<key>`).
    Vpn(String, Secret),
    /// Tell NetworkManager the user cancelled the prompt.
    Cancel,
    /// Tell NetworkManager no secrets are available.
    NoSecrets,
}

/// A message from the worker to the secret agent glue.
#[derive(Debug)]
pub enum AgentReply {
    /// Answer a pending NetworkManager secret request.
    Answer(SecretRequestId, SecretAnswer),
    /// The attempt this request belonged to succeeded: store the password that
    /// was typed for it, if "remember" was on.
    Commit(SecretRequestId),
    /// The attempt failed or was cancelled: drop that password unsaved.
    Discard(SecretRequestId),
}

/// Activate a newly created profile once `AddProfile` succeeds.
///
/// Only the create form opened from an unsaved network row carries this; the
/// `n` chooser creates without connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectAfterCreate {
    pub interface: Option<String>,
}

/// How a profile update should change the wallet.
#[derive(Debug, Clone)]
pub enum WalletChange {
    /// Leave the wallet untouched.
    None,
    /// Store a new agent-owned password after the profile is updated.
    Store(Secret),
    /// Delete the profile's stored password after the profile is updated.
    Delete,
}

impl WalletChange {
    /// Whether the update leaves the wallet untouched.
    #[must_use]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// Commands sent from the UI to the NetworkManager worker.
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
    /// Read a saved profile's raw settings for the profile editor.
    LoadProfile {
        uuid: Uuid,
    },
    /// Read a wg-quick file so the UI can parse it.
    LoadImport {
        path: PathBuf,
    },
    /// Import an OpenVPN `.ovpn` file through nmcli.
    ImportOpenVpn {
        path: PathBuf,
    },
    /// Replace a saved profile with the map produced by the editor.
    UpdateProfile {
        uuid: Uuid,
        map: crate::nm::RawSettings,
        /// The wallet change to apply after a successful update.
        wallet: WalletChange,
    },
    /// Create a new saved profile from the map produced by the editor.
    AddProfile {
        map: crate::nm::RawSettings,
        /// The wallet change to apply after a successful create.
        wallet: WalletChange,
        /// Activate the new profile when it was created from an unsaved
        /// network row.
        connect: Option<ConnectAfterCreate>,
    },
    /// Answer a pending NetworkManager secret request.
    AnswerSecret {
        request: SecretRequestId,
        answer: SecretAnswer,
    },
    /// Save the password typed for `request` to the wallet. Sent when the
    /// connection attempt it was typed for has succeeded: NetworkManager never
    /// sends `SaveSecrets` for agent-owned secrets obtained during activation,
    /// so nmrui decides itself.
    CommitSecret {
        request: SecretRequestId,
    },
    /// Drop the password typed for `request` without saving it.
    DiscardSecret {
        request: SecretRequestId,
    },
}

impl fmt::Debug for Command {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::nm::profile::RedactedSettings;

        match self {
            Self::RefreshAll => formatter.write_str("RefreshAll"),
            Self::Scan => formatter.write_str("Scan"),
            Self::Activate {
                attempt,
                target,
                secret,
            } => formatter
                .debug_struct("Activate")
                .field("attempt", attempt)
                .field("target", target)
                .field("secret", secret)
                .finish(),
            Self::CancelActivation { attempt, target } => formatter
                .debug_struct("CancelActivation")
                .field("attempt", attempt)
                .field("target", target)
                .finish(),
            Self::Disconnect { target } => formatter
                .debug_struct("Disconnect")
                .field("target", target)
                .finish(),
            Self::ToggleWifi { enabled } => formatter
                .debug_struct("ToggleWifi")
                .field("enabled", enabled)
                .finish(),
            Self::ToggleAutoconnect { uuid, enabled } => formatter
                .debug_struct("ToggleAutoconnect")
                .field("uuid", uuid)
                .field("enabled", enabled)
                .finish(),
            Self::Forget { target } => formatter
                .debug_struct("Forget")
                .field("target", target)
                .finish(),
            Self::Rename { uuid, name } => formatter
                .debug_struct("Rename")
                .field("uuid", uuid)
                .field("name", name)
                .finish(),
            Self::LoadProfile { uuid } => formatter
                .debug_struct("LoadProfile")
                .field("uuid", uuid)
                .finish(),
            Self::LoadImport { path } => formatter
                .debug_struct("LoadImport")
                .field("path", path)
                .finish(),
            Self::ImportOpenVpn { path } => formatter
                .debug_struct("ImportOpenVpn")
                .field("path", path)
                .finish(),
            Self::UpdateProfile { uuid, map, wallet } => formatter
                .debug_struct("UpdateProfile")
                .field("uuid", uuid)
                .field("map", &RedactedSettings(map))
                .field("wallet", wallet)
                .finish(),
            Self::AddProfile {
                map,
                wallet,
                connect,
            } => formatter
                .debug_struct("AddProfile")
                .field("map", &RedactedSettings(map))
                .field("wallet", wallet)
                .field("connect", connect)
                .finish(),
            Self::AnswerSecret { request, answer } => formatter
                .debug_struct("AnswerSecret")
                .field("request", request)
                .field("answer", answer)
                .finish(),
            Self::CommitSecret { request } => formatter
                .debug_struct("CommitSecret")
                .field("request", request)
                .finish(),
            Self::DiscardSecret { request } => formatter
                .debug_struct("DiscardSecret")
                .field("request", request)
                .finish(),
        }
    }
}

/// Classifies non-connect worker results for toast text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Refresh,
    Scan,
    Disconnect,
    Forget,
    Rename,
    UpdateProfile {
        name: String,
    },
    AddProfile {
        name: String,
        uuid: Uuid,
        connect: Option<ConnectAfterCreate>,
    },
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
    /// A saved profile's raw settings were read for the profile editor.
    ProfileLoaded {
        uuid: Uuid,
        result: Result<crate::nm::RawSettings, AppError>,
    },
    /// A wg-quick file was read; its contents are wiped when dropped.
    ImportLoaded {
        file_name: String,
        result: Result<Secret, AppError>,
    },
    /// An `.ovpn` import finished; `Ok` is the new profile's UUID.
    ImportResult {
        result: Result<Uuid, AppError>,
    },
    /// NetworkManager is asking for a secret of one of nmrui's own connection
    /// attempts.
    SecretRequested {
        request: SecretRequestId,
        connection: Uuid,
        kind: SecretKind,
    },
    /// NetworkManager aborted a pending secret request.
    SecretRequestCancelled {
        request: SecretRequestId,
    },
    /// The secret agent could not be registered; show one toast and carry on.
    AgentError {
        message: String,
    },
    /// The wallet (Secret Service) could not be used. `unavailable` disables
    /// the "remember" toggle for the rest of the run.
    WalletProblem {
        message: String,
        unavailable: bool,
    },
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use nmrs::raw::zvariant::{OwnedValue, Str, Value};

    use super::*;

    fn string(value: &str) -> OwnedValue {
        OwnedValue::from(Str::from(value))
    }

    fn secret_map() -> crate::nm::RawSettings {
        let mut wireguard = HashMap::new();
        wireguard.insert("private-key".to_owned(), string("SECRET-PRIVATE-KEY"));
        let mut peer = HashMap::new();
        peer.insert("public-key".to_owned(), string("PUBLIC-KEY-VALUE"));
        peer.insert("preshared-key".to_owned(), string("SECRET-PEER-PSK"));
        wireguard.insert(
            "peers".to_owned(),
            OwnedValue::try_from(Value::from(vec![peer])).expect("peers value"),
        );

        let mut security = HashMap::new();
        security.insert("psk".to_owned(), string("SECRET-WIFI-PSK"));

        let mut secrets = HashMap::new();
        secrets.insert("password".to_owned(), "SECRET-VPN-PASSWORD".to_owned());
        let mut vpn = HashMap::new();
        vpn.insert(
            "secrets".to_owned(),
            OwnedValue::try_from(Value::from(secrets)).expect("vpn secrets"),
        );

        HashMap::from([
            ("wireguard".to_owned(), wireguard),
            ("802-11-wireless-security".to_owned(), security),
            ("vpn".to_owned(), vpn),
        ])
    }

    fn assert_map_is_redacted(text: &str) {
        for secret in [
            "SECRET-PRIVATE-KEY",
            "SECRET-PEER-PSK",
            "SECRET-WIFI-PSK",
            "SECRET-VPN-PASSWORD",
            "SECRET-WALLET-PASSWORD",
        ] {
            assert!(!text.contains(secret), "{secret} leaked in {text}");
        }
        for key in ["private-key", "preshared-key", "psk", "secrets"] {
            assert!(text.contains(key), "{key} missing from {text}");
        }
        assert!(
            text.contains("PUBLIC-KEY-VALUE"),
            "non-secret value hidden: {text}"
        );
    }

    #[test]
    fn update_profile_debug_redacts_secret_values() {
        let command = Command::UpdateProfile {
            uuid: Uuid::nil(),
            map: secret_map(),
            wallet: WalletChange::Store(Secret::new("SECRET-WALLET-PASSWORD".to_owned())),
        };

        assert_map_is_redacted(&format!("{command:?}"));
    }

    #[test]
    fn add_profile_debug_redacts_secret_values() {
        let command = Command::AddProfile {
            map: secret_map(),
            wallet: WalletChange::Store(Secret::new("SECRET-WALLET-PASSWORD".to_owned())),
            connect: None,
        };

        assert_map_is_redacted(&format!("{command:?}"));
    }
}
