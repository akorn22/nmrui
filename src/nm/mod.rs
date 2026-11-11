//! Domain types and the backend abstraction used by the UI worker.

pub mod agent;
pub mod nmrs_backend;
pub mod profile;
pub mod secrets;
pub mod wgquick;
pub mod worker;

use std::{future::Future, path::Path, pin::Pin};

use futures::Stream;
use thiserror::Error;
use uuid::Uuid;

pub use profile::{NewProfileKind, ProfileSettings, RawSettings, ValidProfile};

/// Errors surfaced to the UI. They are intentionally small and human-readable:
/// the UI only needs enough information to pick a toast or a retry path.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum AppError {
    /// An unexpected NetworkManager / D-Bus error.
    #[error("{0}")]
    Backend(String),
    /// Wrong Wi-Fi password or rejected credentials.
    #[error("authentication failed")]
    AuthFailed,
    /// The requested network or profile does not exist.
    #[error("not found")]
    NotFound,
    /// The operation took longer than NetworkManager's timeout.
    #[error("operation timed out")]
    Timeout,
    /// Polkit denied the requested action.
    #[error("permission denied — check your NetworkManager polkit policy")]
    PermissionDenied,
    /// NetworkManager refused a scan because one just happened.
    #[error("scan requested too soon — wait a moment and try again")]
    ScanTooSoon,
    /// The operation was cancelled by the user.
    #[error("cancelled")]
    Cancelled,
    /// A UI-facing message for unsupported or invalid operations.
    #[error("{0}")]
    Message(String),
}

impl From<nmrs::ConnectionError> for AppError {
    fn from(error: nmrs::ConnectionError) -> Self {
        let text = error.to_string();
        let lower = text.to_ascii_lowercase();
        if lower.contains("not authorized")
            || lower.contains("access denied")
            || lower.contains("permission")
            || lower.contains("polkit")
        {
            return Self::PermissionDenied;
        }
        if lower.contains("scanning not allowed")
            || lower.contains("scan") && lower.contains("too soon")
        {
            return Self::ScanTooSoon;
        }
        match error {
            nmrs::ConnectionError::AuthFailed => Self::AuthFailed,
            nmrs::ConnectionError::NotFound => Self::NotFound,
            nmrs::ConnectionError::NoSavedConnection
            | nmrs::ConnectionError::SavedConnectionNotFound(_)
            | nmrs::ConnectionError::VpnNotFound(_)
            | nmrs::ConnectionError::NoVpnConnection => Self::NotFound,
            nmrs::ConnectionError::Timeout | nmrs::ConnectionError::SupplicantTimeout => {
                Self::Timeout
            }
            nmrs::ConnectionError::MissingPassword => {
                Self::Message("a password is required for this network".into())
            }
            other => Self::Backend(other.to_string()),
        }
    }
}

/// The security style advertised by an access point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityKind {
    Open,
    Wep,
    Wpa2,
    Wpa3,
    Wpa2Wpa3,
    Enterprise,
    /// Only WPA3-Enterprise 192-bit (Suite-B) is advertised; NM needs
    /// `wpa-eap-suite-b-192` and, in practice, EAP-TLS.
    Enterprise192,
    Owe,
    /// The AP advertises privacy but no mechanism we can classify.
    Unknown,
}

impl SecurityKind {
    /// Derive the closest user-facing security label from nmrs' capability flags.
    ///
    /// Personal (PSK/SAE) modes take precedence over enterprise ones: a
    /// transition network advertising both is still usable with a password.
    /// The bare privacy bit is not enough to call something WEP.
    #[must_use]
    pub fn from_features(features: &nmrs::SecurityFeatures) -> Self {
        if features.sae && features.psk {
            Self::Wpa2Wpa3
        } else if features.sae {
            Self::Wpa3
        } else if features.psk {
            Self::Wpa2
        } else if features.owe || features.owe_transition_mode {
            Self::Owe
        } else if features.eap_suite_b_192 && !features.eap {
            Self::Enterprise192
        } else if features.eap || features.eap_suite_b_192 {
            Self::Enterprise
        } else if features.wep40 || features.wep104 {
            Self::Wep
        } else if features.privacy {
            Self::Unknown
        } else {
            Self::Open
        }
    }

    /// Short label used in list rows.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wep => "WEP",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Wpa2Wpa3 => "WPA2/3",
            Self::Enterprise => "802.1X",
            Self::Enterprise192 => "802.1X-192",
            Self::Owe => "OWE",
            Self::Unknown => "unknown",
        }
    }

    /// Whether connecting may require a passphrase.
    #[must_use]
    pub fn needs_password(self) -> bool {
        matches!(self, Self::Wpa2 | Self::Wpa3 | Self::Wpa2Wpa3)
    }

    /// Whether v1 can connect to this security type.
    #[must_use]
    pub fn is_supported(self) -> bool {
        matches!(self, Self::Open | Self::Wpa2 | Self::Wpa3 | Self::Wpa2Wpa3)
    }

    /// Security modes that can be created for a hidden network.
    pub const SELECTABLE: [Self; 4] = [Self::Open, Self::Wpa2, Self::Wpa3, Self::Wpa2Wpa3];

    /// Cycle through [`Self::SELECTABLE`] by `delta`.
    #[must_use]
    pub fn cycle(self, delta: i32) -> Self {
        let index = Self::SELECTABLE
            .iter()
            .position(|kind| *kind == self)
            .unwrap_or(1) as i32;
        let next = (index + delta).rem_euclid(Self::SELECTABLE.len() as i32);
        Self::SELECTABLE[next as usize]
    }
}

/// A connection attempt target. Secrets are deliberately *not* part of a target:
/// they travel separately to the worker and can be zeroized independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Wifi {
        ssid: String,
        security: SecurityKind,
        interface: Option<String>,
        /// Whether the network does not broadcast its SSID.
        hidden: bool,
    },
    /// A hidden network whose SSID matched an existing saved Wi-Fi profile:
    /// activated through that profile, keeping its stored security.
    ///
    /// The UI resolves this by SSID and connection type, never by the
    /// profile's display name, so a renamed profile is found again and a
    /// wired/VPN profile with the same name is never modified.
    HiddenProfile {
        ssid: String,
        uuid: Uuid,
        interface: Option<String>,
    },
    Profile {
        uuid: Uuid,
        interface: Option<String>,
    },
    /// A saved Wi-Fi profile that may receive a fresh passphrase.
    ///
    /// Unlike [`Target::Wifi`], activation updates the existing profile in
    /// place, preserving its IP, DNS, MAC and autoconnect settings.
    WifiProfile {
        uuid: Uuid,
        interface: Option<String>,
    },
    Vpn {
        uuid: Uuid,
    },
}

impl Target {
    /// Human-readable name used in toasts and modal titles.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Wifi { ssid, .. } | Self::HiddenProfile { ssid, .. } => ssid.clone(),
            Self::Profile { uuid, .. } | Self::WifiProfile { uuid, .. } => {
                format!("profile {uuid}")
            }
            Self::Vpn { uuid } => format!("VPN {uuid}"),
        }
    }

    /// Whether activating this target requires a Wi-Fi passphrase.
    #[must_use]
    pub fn needs_password(&self) -> bool {
        match self {
            Self::Wifi { security, .. } => security.needs_password(),
            // An existing profile keeps its stored security settings; there is
            // no security choice to honour and no reason to prompt up front.
            Self::HiddenProfile { .. } => false,
            Self::WifiProfile { .. } => true,
            Self::Profile { .. } | Self::Vpn { .. } => false,
        }
    }

    /// The saved-profile UUID, when the target carries one.
    ///
    /// Used to delete a stored PSK when the profile is forgotten; a
    /// not-yet-saved Wi-Fi target has no UUID and therefore no stored item.
    #[must_use]
    pub fn uuid(&self) -> Option<Uuid> {
        match self {
            Self::Profile { uuid, .. }
            | Self::WifiProfile { uuid, .. }
            | Self::HiddenProfile { uuid, .. }
            | Self::Vpn { uuid } => Some(*uuid),
            Self::Wifi { .. } => None,
        }
    }
}

/// Coarse device classification used by the sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    Wifi,
    Ethernet,
    Vpn,
    Other,
}

/// A network device from NetworkManager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub interface: String,
    pub kind: DeviceKind,
    pub state: DeviceState,
    pub ip4: Option<String>,
    pub ip6: Option<String>,
    pub speed_mbps: Option<u32>,
    pub autoconnect: Option<bool>,
    pub active_connection: Option<String>,
    pub active_uuid: Option<Uuid>,
    pub mac: Option<String>,
}

/// Device link state, simplified for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceState {
    Unmanaged,
    Unavailable,
    Disconnected,
    Connecting,
    NeedAuth,
    IpConfig,
    Activated,
    Disconnecting,
    Failed,
    Unknown,
}

impl DeviceState {
    /// Short label for the sidebar.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unmanaged => "unmanaged",
            Self::Unavailable => "unavailable",
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::NeedAuth => "needs auth",
            Self::IpConfig => "ip config",
            Self::Activated => "connected",
            Self::Disconnecting => "disconnecting",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    /// Whether the device is in a transitional state.
    #[must_use]
    pub fn is_transitional(&self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::NeedAuth | Self::IpConfig | Self::Disconnecting
        )
    }

    /// Whether the device is currently connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Activated)
    }
}

/// A visible Wi-Fi network, grouped by interface and SSID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiNetwork {
    pub ssid: String,
    pub interface: String,
    pub security: SecurityKind,
    pub signal: u8,
    pub frequency_mhz: Option<u32>,
    pub active: bool,
    pub saved: bool,
    pub bssid: Option<String>,
}

impl WifiNetwork {
    /// Human-readable band label.
    #[must_use]
    pub fn band(&self) -> &'static str {
        match self.frequency_mhz {
            Some(freq) if freq < 3_000 => "2.4G",
            Some(freq) if freq < 6_000 => "5G",
            Some(_) => "6G",
            None => "—",
        }
    }
}

/// Type of a saved NetworkManager connection profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedKind {
    Wifi {
        ssid: String,
        /// Whether `802-11-wireless-security.psk-flags` is agent-owned: the
        /// stored PSK is ignored and NetworkManager asks a secret agent for it.
        agent_owned: bool,
        /// Whether `psk-flags` is "not saved": NetworkManager keeps asking
        /// instead of using a PSK stored in the profile.
        ask_every_time: bool,
    },
    Ethernet,
    Vpn {
        provider: String,
    },
    Other {
        kind: String,
    },
}

impl SavedKind {
    /// Short type label for the saved list and details modal.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Wifi { .. } => "Wi-Fi".into(),
            Self::Ethernet => "Ethernet".into(),
            Self::Vpn { provider } => provider.clone(),
            Self::Other { kind } => kind.clone(),
        }
    }

    /// Whether the profile is a VPN.
    #[must_use]
    pub fn is_vpn(&self) -> bool {
        matches!(self, Self::Vpn { .. })
    }

    /// Whether the profile is Wi-Fi.
    #[must_use]
    pub fn is_wifi(&self) -> bool {
        matches!(self, Self::Wifi { .. })
    }

    /// Whether the profile is Ethernet.
    #[must_use]
    pub fn is_ethernet(&self) -> bool {
        matches!(self, Self::Ethernet)
    }

    /// Whether the profile is a WireGuard tunnel.
    ///
    /// The backend reports a WireGuard connection as a VPN whose provider is
    /// `WireGuard`, matching the provider nmrs' settings summary produces.
    #[must_use]
    pub fn is_wireguard(&self) -> bool {
        matches!(self, Self::Vpn { provider } if provider == "WireGuard")
    }

    /// Whether the profile is an OpenVPN tunnel.
    ///
    /// Only OpenVPN profiles open the typed profile editor; other VPN plugins
    /// keep the simple rename editor.
    #[must_use]
    pub fn is_openvpn(&self) -> bool {
        matches!(self, Self::Vpn { provider } if provider == "OpenVPN")
    }

    /// Whether the profile's Wi-Fi PSK is agent-owned.
    ///
    /// NetworkManager ignores a stored agent-owned secret and asks a secret
    /// agent instead, so retrying such a profile must re-activate it rather
    /// than write a new PSK into the profile.
    #[must_use]
    pub fn wifi_psk_agent_owned(&self) -> bool {
        matches!(
            self,
            Self::Wifi {
                agent_owned: true,
                ..
            }
        )
    }

    /// Whether the profile does not keep a PSK of its own.
    ///
    /// Both an agent-owned (wallet) PSK and an "ask every time" PSK are not
    /// stored in the profile; NetworkManager asks a secret agent instead. A
    /// retry must re-activate such a profile without writing a PSK.
    #[must_use]
    pub fn wifi_psk_not_stored(&self) -> bool {
        self.wifi_psk_agent_owned()
            || matches!(
                self,
                Self::Wifi {
                    ask_every_time: true,
                    ..
                }
            )
    }
}

/// A saved NetworkManager connection profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedProfile {
    pub uuid: Uuid,
    pub id: String,
    pub kind: SavedKind,
    pub autoconnect: bool,
    pub active: bool,
    pub interface: Option<String>,
    pub timestamp_unix: u64,
}

impl SavedProfile {
    /// Target used to activate this profile.
    #[must_use]
    pub fn target(&self) -> Target {
        if self.kind.is_vpn() {
            Target::Vpn { uuid: self.uuid }
        } else {
            Target::Profile {
                uuid: self.uuid,
                interface: self.interface.clone(),
            }
        }
    }
}

/// A saved VPN profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnProfile {
    pub uuid: Uuid,
    pub id: String,
    pub provider: String,
    pub active: bool,
    pub interface: Option<String>,
}

impl VpnProfile {
    /// Target used to activate this VPN.
    #[must_use]
    pub fn target(&self) -> Target {
        Target::Vpn { uuid: self.uuid }
    }
}

/// Radio state for the sidebar "Radios" section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Radios {
    pub wifi_enabled: bool,
    pub wifi_hardware_enabled: bool,
    pub wifi_present: bool,
    pub wwan_enabled: bool,
    pub wwan_present: bool,
}

impl Default for Radios {
    fn default() -> Self {
        Self {
            wifi_enabled: true,
            wifi_hardware_enabled: true,
            wifi_present: true,
            wwan_enabled: false,
            wwan_present: false,
        }
    }
}

/// NM connectivity state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Connectivity {
    #[default]
    Unknown,
    None,
    Portal,
    Limited,
    Full,
}

impl Connectivity {
    /// Short statusline label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "checking",
            Self::None => "offline",
            Self::Portal => "captive portal",
            Self::Limited => "limited",
            Self::Full => "Internet",
        }
    }
}

/// Summary of the active network connection, used by the statusline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveLink {
    pub name: String,
    pub kind: DeviceKind,
    pub interface: Option<String>,
    pub ip4: Option<String>,
    pub ip6: Option<String>,
    pub speed_mbps: Option<u32>,
    pub signal: Option<u8>,
}

/// A complete point-in-time view of NetworkManager state.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub devices: Vec<Device>,
    pub networks: Vec<WifiNetwork>,
    pub saved: Vec<SavedProfile>,
    pub vpns: Vec<VpnProfile>,
    pub radios: Radios,
    pub connectivity: Connectivity,
    pub active: Option<ActiveLink>,
}

/// Stream of "something changed, refresh" notifications from the backend.
pub type BackendEvents = Pin<Box<dyn Stream<Item = ()> + Send>>;

/// The abstraction the worker and tests talk to.
///
/// Every returned future is explicitly `Send` because the worker runs on Tokio's
/// multi-threaded runtime and activation happens in a spawned child task.
pub trait NetworkBackend: Send + Sync + 'static {
    fn snapshot(&self) -> impl Future<Output = Result<Snapshot, AppError>> + Send + '_;

    fn scan(&self) -> impl Future<Output = Result<(), AppError>> + Send + '_;

    fn activate<'a>(
        &'a self,
        target: &'a Target,
        secret: Option<&'a str>,
    ) -> impl Future<Output = Result<(), AppError>> + Send + 'a;

    fn deactivate<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Future<Output = Result<(), AppError>> + Send + 'a;

    /// Tear down an activation that the UI just cancelled.
    ///
    /// Unlike [`deactivate`](Self::deactivate), this may wait briefly for
    /// NetworkManager to publish a connection whose activation request was
    /// already in flight when the attempt was aborted.
    fn cancel<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Future<Output = Result<(), AppError>> + Send + 'a {
        self.deactivate(target)
    }

    fn set_wifi_enabled(
        &self,
        enabled: bool,
    ) -> impl Future<Output = Result<(), AppError>> + Send + '_;

    fn set_autoconnect(
        &self,
        uuid: Uuid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), AppError>> + Send + '_;

    /// Change a saved connection's `connection.id`.
    fn rename<'a>(
        &'a self,
        uuid: Uuid,
        name: &'a str,
    ) -> impl Future<Output = Result<(), AppError>> + Send + 'a;

    fn forget<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Future<Output = Result<(), AppError>> + Send + 'a;

    /// Read a saved profile's raw `GetSettings` map.
    ///
    /// The map is the input to
    /// [`profile::parse`](profile::parse) and the base of the map handed back
    /// to [`update_profile`](Self::update_profile).
    fn profile_settings(
        &self,
        uuid: Uuid,
    ) -> impl Future<Output = Result<RawSettings, AppError>> + Send + '_;

    /// Import a `.ovpn` file through `nmcli` without activating or saving it.
    ///
    /// The profile is temporary in NetworkManager until the editor saves it.
    /// Returns the UUID of the new profile, or the command's error message
    /// when the import fails.
    fn import_openvpn<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<Uuid, AppError>> + Send + 'a;

    /// Replace a saved profile with a complete settings map.
    ///
    /// The map is expected to come from
    /// [`profile::edit_to_map`](profile::edit_to_map), which preserves every
    /// key it did not change.
    fn update_profile(
        &self,
        uuid: Uuid,
        settings: RawSettings,
    ) -> impl Future<Output = Result<(), AppError>> + Send + '_;

    /// Create a new saved profile from a complete settings map.
    ///
    /// The map comes whole cloth from
    /// [`profile::edit_to_map`](profile::edit_to_map) over a
    /// [`new_profile_template`](profile::new_profile_template) and is sent with
    /// NetworkManager's `Settings.AddConnection`.
    fn add_profile(
        &self,
        settings: RawSettings,
    ) -> impl Future<Output = Result<Uuid, AppError>> + Send + '_;

    fn events(&self) -> impl Future<Output = Result<BackendEvents, AppError>> + Send + '_;
}

#[cfg(test)]
mod tests {
    use super::{SecurityKind, Target};
    use nmrs::SecurityFeatures;
    use uuid::Uuid;

    fn features() -> SecurityFeatures {
        SecurityFeatures::default()
    }

    #[test]
    fn security_labels_and_capabilities() {
        assert_eq!(SecurityKind::Open.label(), "open");
        assert_eq!(SecurityKind::Wpa2.label(), "WPA2");
        assert_eq!(SecurityKind::Wpa2Wpa3.label(), "WPA2/3");
        assert_eq!(SecurityKind::Enterprise.label(), "802.1X");
        assert_eq!(SecurityKind::Enterprise192.label(), "802.1X-192");
        assert_eq!(SecurityKind::Unknown.label(), "unknown");

        assert!(!SecurityKind::Open.needs_password());
        assert!(SecurityKind::Wpa2.needs_password());
        assert!(SecurityKind::Wpa3.needs_password());

        assert!(SecurityKind::Open.is_supported());
        assert!(SecurityKind::Wpa3.is_supported());
        assert!(!SecurityKind::Enterprise.is_supported());
        assert!(!SecurityKind::Enterprise192.is_supported());
        assert!(!SecurityKind::Wep.is_supported());
        assert!(!SecurityKind::Owe.is_supported());
        assert!(!SecurityKind::Unknown.is_supported());
    }

    #[test]
    fn saved_wifi_profiles_accept_a_fresh_password() {
        let uuid = Uuid::from_u128(7);
        let target = Target::WifiProfile {
            uuid,
            interface: None,
        };
        assert!(target.needs_password());
        assert_eq!(target.label(), format!("profile {uuid}"));
        assert!(
            !Target::Profile {
                uuid,
                interface: None
            }
            .needs_password()
        );
    }

    #[test]
    fn hidden_profile_uses_stored_security_and_ssid_label() {
        let uuid = Uuid::from_u128(9);
        let target = Target::HiddenProfile {
            ssid: "office".into(),
            uuid,
            interface: Some("wlan0".into()),
        };
        assert!(!target.needs_password());
        assert_eq!(target.label(), "office");
    }

    #[test]
    fn hidden_security_choices_cycle() {
        assert_eq!(SecurityKind::Open.cycle(1), SecurityKind::Wpa2);
        assert_eq!(SecurityKind::Wpa2.cycle(1), SecurityKind::Wpa3);
        assert_eq!(SecurityKind::Wpa3.cycle(1), SecurityKind::Wpa2Wpa3);
        assert_eq!(SecurityKind::Wpa2Wpa3.cycle(1), SecurityKind::Open);
        assert_eq!(SecurityKind::Open.cycle(-1), SecurityKind::Wpa2Wpa3);
        // Unsupported kinds snap back to the first secure choice.
        assert_eq!(SecurityKind::Enterprise.cycle(0), SecurityKind::Wpa2);
    }

    #[test]
    fn from_features_prefers_personal_modes() {
        let mut mixed = features();
        mixed.psk = true;
        mixed.eap = true;
        assert_eq!(SecurityKind::from_features(&mixed), SecurityKind::Wpa2);

        let mut transition = features();
        transition.psk = true;
        transition.sae = true;
        transition.eap = true;
        assert_eq!(
            SecurityKind::from_features(&transition),
            SecurityKind::Wpa2Wpa3
        );

        let mut sae = features();
        sae.sae = true;
        sae.eap_suite_b_192 = true;
        assert_eq!(SecurityKind::from_features(&sae), SecurityKind::Wpa3);
    }

    #[test]
    fn from_features_classifies_capabilities() {
        let mut open = features();
        assert_eq!(SecurityKind::from_features(&open), SecurityKind::Open);

        open.privacy = true;
        assert_eq!(SecurityKind::from_features(&open), SecurityKind::Unknown);

        let mut wep = features();
        wep.privacy = true;
        wep.wep40 = true;
        assert_eq!(SecurityKind::from_features(&wep), SecurityKind::Wep);

        let mut eap = features();
        eap.privacy = true;
        eap.eap = true;
        assert_eq!(SecurityKind::from_features(&eap), SecurityKind::Enterprise);

        let mut suite_b = features();
        suite_b.privacy = true;
        suite_b.eap_suite_b_192 = true;
        assert_eq!(
            SecurityKind::from_features(&suite_b),
            SecurityKind::Enterprise192
        );

        let mut mixed_enterprise = features();
        mixed_enterprise.privacy = true;
        mixed_enterprise.eap = true;
        mixed_enterprise.eap_suite_b_192 = true;
        assert_eq!(
            SecurityKind::from_features(&mixed_enterprise),
            SecurityKind::Enterprise
        );

        let mut owe = features();
        owe.owe = true;
        assert_eq!(SecurityKind::from_features(&owe), SecurityKind::Owe);

        let mut owe_transition = features();
        owe_transition.owe_transition_mode = true;
        assert_eq!(
            SecurityKind::from_features(&owe_transition),
            SecurityKind::Owe
        );

        let mut psk = features();
        psk.psk = true;
        assert_eq!(SecurityKind::from_features(&psk), SecurityKind::Wpa2);

        let mut sae = features();
        sae.sae = true;
        assert_eq!(SecurityKind::from_features(&sae), SecurityKind::Wpa3);
    }
}
