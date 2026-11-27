//! Typed model of a saved NetworkManager profile's settings.
//!
//! The module is deliberately free of D-Bus: it turns the raw `GetSettings`
//! map (the `a{sa{sv}}` shape `nmrs` returns) into [`ProfileSettings`], checks
//! an edited model with [`validate`] and computes the map to write back with
//! [`edit_to_map`].
//!
//! Two NetworkManager behaviours shape the write path:
//!
//! 1. Several settings are returned twice: the current key and a deprecated
//!    twin. NetworkManager ignores the new value while the deprecated twin is
//!    still present, so writing a field also removes its twin. The twins are
//!    `addresses`/`address-data`, `dns`/`dns-data` and `routes`/`route-data`
//!    for `ipv4`/`ipv6`, and `cloned-mac-address`/`assigned-mac-address` for
//!    `802-3-ethernet`/`802-11-wireless`.
//! 2. `Update` replaces the whole profile, so [`edit_to_map`] starts from the
//!    original map and changes only the fields that differ. Unknown sections
//!    and keys, and secrets that `GetSettings` never returns, survive
//!    untouched.

use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nmrs::raw::zvariant::{OwnedValue, Str, Value};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::action::Secret;

/// The raw `GetSettings` map: section name → key → value.
pub type RawSettings = HashMap<String, HashMap<String, OwnedValue>>;

/// A `Debug` view of a [`RawSettings`] map with secret values hidden.
///
/// Section and key names stay visible so a log line still shows what was
/// written, but the values of secret keys are replaced by `***`. The whole
/// `vpn.secrets` dictionary is hidden, including its key names.
pub struct RedactedSettings<'a>(pub &'a RawSettings);

impl fmt::Debug for RedactedSettings<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(
                self.0
                    .iter()
                    .map(|(section, entries)| (section, RedactedSection { section, entries })),
            )
            .finish()
    }
}

struct RedactedSection<'a> {
    section: &'a str,
    entries: &'a HashMap<String, OwnedValue>,
}

impl fmt::Debug for RedactedSection<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(self.entries.iter().map(|(key, value)| {
                (
                    key,
                    RedactedValue {
                        section: self.section,
                        key,
                        value,
                    },
                )
            }))
            .finish()
    }
}

struct RedactedValue<'a> {
    section: &'a str,
    key: &'a str,
    value: &'a OwnedValue,
}

impl fmt::Debug for RedactedValue<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if is_secret_key(self.section, self.key) {
            return formatter.write_str("***");
        }
        // Peer dictionaries are `a{sv}` values; redact their keys like a
        // top-level section while leaving the rest of each peer readable. If
        // the value cannot be decoded, hide it rather than risk printing a
        // preshared key from a shape we do not understand.
        if self.section == WIREGUARD && self.key == "peers" {
            let Some(peers) = decode::<Vec<HashMap<String, OwnedValue>>>(self.value) else {
                return formatter.write_str("<unparseable peers>");
            };
            return formatter
                .debug_list()
                .entries(peers.iter().map(|peer| RedactedSection {
                    section: WIREGUARD,
                    entries: peer,
                }))
                .finish();
        }
        fmt::Debug::fmt(self.value, formatter)
    }
}

fn is_secret_key(section: &str, key: &str) -> bool {
    match section {
        WIREGUARD => matches!(key, "private-key" | "preshared-key"),
        WIRELESS_SECURITY => key == "psk",
        EAP_1X => EAP_SECRET_KEYS.contains(&key),
        VPN => key == "secrets",
        _ => false,
    }
}

/// Every secret the `802-1x` setting may carry, each with a `<key>-flags` twin.
const EAP_SECRET_KEYS: [&str; 9] = [
    "password",
    "password-raw",
    "pin",
    "private-key-password",
    "phase2-private-key-password",
    "ca-cert-password",
    "client-cert-password",
    "phase2-ca-cert-password",
    "phase2-client-cert-password",
];

const CONNECTION: &str = "connection";
const WIRELESS: &str = "802-11-wireless";
const WIRELESS_SECURITY: &str = "802-11-wireless-security";
/// The `802-11-wireless.security` key that points at the security setting.
const WIRELESS_SECURITY_REF: &str = "security";
const EAP_1X: &str = "802-1x";
const ETHERNET: &str = "802-3-ethernet";
const WIREGUARD: &str = "wireguard";
/// The `vpn` section; only the OpenVPN plugin's `data` is modelled.
const VPN: &str = "vpn";
/// The `vpn.service-type` of the NetworkManager-openvpn plugin.
const OPENVPN_SERVICE: &str = "org.freedesktop.NetworkManager.openvpn";
const IPV4: &str = "ipv4";
const IPV6: &str = "ipv6";

/// Deprecated twin of `assigned-mac-address` in both Ethernet and Wi-Fi.
const MAC_TWIN: &str = "cloned-mac-address";

// ---------------------------------------------------------------------------
// New profiles
// ---------------------------------------------------------------------------

/// The kind of profile the create flow builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewProfileKind {
    Wifi,
    Ethernet,
    Wireguard,
}

impl NewProfileKind {
    /// Every kind the chooser offers, in display order.
    pub const ALL: [Self; 3] = [Self::Wifi, Self::Ethernet, Self::Wireguard];

    /// The `connection.type` value for this kind.
    #[must_use]
    pub fn connection_type(self) -> &'static str {
        match self {
            Self::Wifi => WIRELESS,
            Self::Ethernet => ETHERNET,
            Self::Wireguard => WIREGUARD,
        }
    }

    /// Short label used in the chooser and the form title.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Ethernet => "Ethernet",
            Self::Wireguard => "WireGuard",
        }
    }

    /// Cycle through [`Self::ALL`] by `delta`.
    #[must_use]
    pub fn cycle(self, delta: i32) -> Self {
        let index = Self::ALL.iter().position(|kind| *kind == self).unwrap_or(0) as i32;
        let next = (index + delta).rem_euclid(Self::ALL.len() as i32);
        Self::ALL[next as usize]
    }
}

/// The minimal raw settings map for a new profile of `kind`.
///
/// It is the "original" map and the parsed "before" model for the create
/// editor: the form edits it and [`edit_to_map`] turns the result into the map
/// sent with `Settings.AddConnection`. `uuid` becomes the new profile's
/// `connection.uuid` and keys a wallet-stored password.
#[must_use]
pub fn new_profile_template(kind: NewProfileKind, uuid: Uuid) -> RawSettings {
    let mut connection = HashMap::new();
    connection.insert("id".to_owned(), owned_str(""));
    connection.insert("uuid".to_owned(), owned_str(&uuid.to_string()));
    connection.insert("type".to_owned(), owned_str(kind.connection_type()));
    if kind == NewProfileKind::Wireguard {
        // NetworkManager requires an interface name for WireGuard.
        connection.insert("interface-name".to_owned(), owned_str("wg0"));
        // WireGuard is brought up explicitly, not on every boot.
        connection.insert("autoconnect".to_owned(), OwnedValue::from(false));
    } else {
        // Autoconnect is on, which is also NetworkManager's default.
        connection.insert("autoconnect".to_owned(), OwnedValue::from(true));
    }

    let mut map = RawSettings::new();
    map.insert(CONNECTION.to_owned(), connection);
    match kind {
        NewProfileKind::Wifi => {
            let mut wireless = HashMap::new();
            wireless.insert("mode".to_owned(), owned_str("infrastructure"));
            wireless.insert("ssid".to_owned(), owned(Vec::<u8>::new()));
            map.insert(WIRELESS.to_owned(), wireless);
        }
        NewProfileKind::Ethernet => {
            map.insert(ETHERNET.to_owned(), HashMap::new());
        }
        NewProfileKind::Wireguard => {
            map.insert(WIREGUARD.to_owned(), HashMap::new());
        }
    }
    match kind {
        // WireGuard addresses its peers statically; a new profile starts
        // without one, on an IPv4-only manual configuration.
        NewProfileKind::Wireguard => {
            map.insert(IPV4.to_owned(), method("manual"));
            map.insert(IPV6.to_owned(), method("disabled"));
        }
        _ => {
            map.insert(IPV4.to_owned(), auto_method());
            map.insert(IPV6.to_owned(), auto_method());
        }
    }
    map
}

/// The `ipv4`/`ipv6` section of a new profile: automatic addressing.
fn auto_method() -> HashMap<String, OwnedValue> {
    method("auto")
}

fn method(value: &str) -> HashMap<String, OwnedValue> {
    HashMap::from([("method".to_owned(), owned_str(value))])
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// The parts of a saved profile the Wi-Fi and Ethernet editors work with.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileSettings {
    pub connection: ConnectionSettings,
    pub wireless: Option<WirelessSettings>,
    pub security: Option<WirelessSecurity>,
    pub eap: Option<EapSection>,
    pub ethernet: Option<EthernetSettings>,
    pub wireguard: Option<WireguardSettings>,
    /// The `vpn` section, only for the NetworkManager-openvpn plugin.
    pub vpn: Option<OpenVpnSettings>,
    pub ipv4: IpSettings<Ipv4Addr>,
    pub ipv6: IpSettings<Ipv6Addr>,
}

/// The `connection` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSettings {
    /// `connection.id`, the user-visible name.
    pub id: String,
    /// `connection.uuid`, read-only.
    pub uuid: Uuid,
    /// `connection.interface-name`; `None` means NetworkManager picks one.
    pub interface_name: Option<String>,
    /// `connection.autoconnect`; `None` means NetworkManager's default (`true`).
    pub autoconnect: Option<bool>,
    /// `connection.autoconnect-priority`; `None` means the default (`0`).
    pub autoconnect_priority: Option<i32>,
}

impl ConnectionSettings {
    /// Effective autoconnect value, applying NetworkManager's default.
    #[must_use]
    pub fn autoconnect(&self) -> bool {
        self.autoconnect.unwrap_or(true)
    }

    /// Effective autoconnect priority, applying NetworkManager's default.
    #[must_use]
    pub fn autoconnect_priority(&self) -> i32 {
        self.autoconnect_priority.unwrap_or(0)
    }
}

/// The `802-11-wireless` section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WirelessSettings {
    /// Raw SSID bytes; an SSID is not required to be UTF-8.
    pub ssid: Vec<u8>,
    /// `hidden`; `None` means the default (`false`).
    pub hidden: Option<bool>,
    /// `band`; `None` means NetworkManager picks the band.
    pub band: Band,
    /// `bssid`; an optional 6-byte access point address.
    pub bssid: Option<[u8; 6]>,
    /// `assigned-mac-address` (or the deprecated `cloned-mac-address`).
    pub assigned_mac: Option<MacSetting>,
    /// `mtu`; `None` means NetworkManager's default.
    pub mtu: Option<u32>,
}

/// The `802-11-wireless.band` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Band {
    /// No band restriction.
    #[default]
    None,
    /// 5 GHz (`a`).
    A,
    /// 2.4 GHz (`bg`).
    Bg,
}

impl Band {
    fn parse(value: &str) -> Self {
        match value {
            "a" => Self::A,
            "bg" => Self::Bg,
            _ => Self::None,
        }
    }

    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::A => Some("a"),
            Self::Bg => Some("bg"),
        }
    }
}

/// A `cloned-mac-address` / `assigned-mac-address` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacSetting {
    Preserve,
    Permanent,
    Random,
    Stable,
    /// A concrete 6-byte MAC address.
    Address([u8; 6]),
    /// A value that is neither a MAC nor a keyword; kept so validation can
    /// reject it without losing the user's input.
    Other(String),
}

impl MacSetting {
    /// Parse a MAC address or one of NetworkManager's keywords.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "preserve" => Self::Preserve,
            "permanent" => Self::Permanent,
            "random" => Self::Random,
            "stable" => Self::Stable,
            _ => match parse_mac(value) {
                Some(bytes) => Self::Address(bytes),
                None => Self::Other(value.to_owned()),
            },
        }
    }

    /// Render the value the way NetworkManager's `s` property expects it.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::Preserve => "preserve".into(),
            Self::Permanent => "permanent".into(),
            Self::Random => "random".into(),
            Self::Stable => "stable".into(),
            Self::Address(bytes) => format_mac(bytes),
            Self::Other(value) => value.clone(),
        }
    }

    /// Whether the value is a valid MAC or a known keyword.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

/// The `802-11-wireless-security` section (secrets excluded).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WirelessSecurity {
    /// `key-mgmt`; `None` means the key is absent.
    pub key_mgmt: Option<KeyMgmt>,
    /// `psk-flags`.
    pub psk_flags: PskFlags,
}

/// The `802-1x` section of an enterprise Wi-Fi profile.
///
/// A section whose `eap` value or inner method nmrui does not model is kept
/// whole as [`EapSection::ReadOnly`] and is never rewritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EapSection {
    Editable(EapSettings),
    ReadOnly { label: String },
}

impl EapSection {
    /// The editable settings, when the section can be edited.
    #[must_use]
    pub fn editable(&self) -> Option<&EapSettings> {
        match self {
            Self::Editable(settings) => Some(settings),
            Self::ReadOnly { .. } => None,
        }
    }

    /// The mutable editable settings, when the section can be edited.
    #[must_use]
    pub fn editable_mut(&mut self) -> Option<&mut EapSettings> {
        match self {
            Self::Editable(settings) => Some(settings),
            Self::ReadOnly { .. } => None,
        }
    }

    /// Whether the section can be edited.
    #[must_use]
    pub fn is_editable(&self) -> bool {
        matches!(self, Self::Editable(_))
    }

    /// The raw `eap` value shown for a read-only section.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Editable(settings) => settings.method.label(),
            Self::ReadOnly { label } => label,
        }
    }
}

/// The editable part of an `802-1x` section (secrets excluded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapSettings {
    /// `eap`; the outer EAP method and its inner method.
    pub method: EapMethod,
    /// `identity`; the user name.
    pub identity: String,
    /// `anonymous-identity`; the outer identity, if any.
    pub anonymous_identity: Option<String>,
    /// `domain-suffix-match`; the expected server-certificate domain.
    pub domain_suffix_match: Option<String>,
    /// `domain-match`; an exact-domain list. Shown read-only and preserved.
    pub domain_match: Option<String>,
    /// `altsubject-matches`; alternative certificate names. Preserved.
    pub altsubject_matches: Vec<String>,
    /// `ca-cert` / `system-ca-certs` / `ca-path` and the server check.
    pub ca: CaMode,
    /// `password-flags`; where NetworkManager keeps the password.
    pub password_flags: PskFlags,
}

impl Default for EapSettings {
    fn default() -> Self {
        Self {
            method: EapMethod::default(),
            identity: String::new(),
            anonymous_identity: None,
            domain_suffix_match: None,
            domain_match: None,
            altsubject_matches: Vec::new(),
            ca: CaMode::None,
            password_flags: PskFlags::default(),
        }
    }
}

/// The outer EAP method of an enterprise profile, with its inner method.
///
/// The variant carries the inner method so a profile can never be edited into
/// a combination NetworkManager rejects (for example PEAP with MSCHAPv1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EapMethod {
    Peap(PeapInner),
    Ttls(TtlsInner),
}

impl Default for EapMethod {
    fn default() -> Self {
        Self::Peap(PeapInner::Mschapv2)
    }
}

impl EapMethod {
    /// The method's `eap` string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Peap(_) => "peap",
            Self::Ttls(_) => "ttls",
        }
    }

    /// Short user-facing label.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Peap(_) => "PEAP",
            Self::Ttls(_) => "TTLS",
        }
    }

    /// The inner method used when the user switches to this outer method.
    #[must_use]
    pub fn default_inner(&self) -> Self {
        match self {
            Self::Peap(_) => Self::Peap(PeapInner::Mschapv2),
            Self::Ttls(_) => Self::Ttls(TtlsInner::NonEap(NonEapInner::Pap)),
        }
    }

    /// The inner methods the form offers, as labels and form values.
    #[must_use]
    pub fn inner_choices(&self) -> &'static [InnerChoice] {
        match self {
            Self::Peap(PeapInner::Unset) => &PEAP_CHOICES_UNSET,
            Self::Peap(_) => &PEAP_CHOICES,
            Self::Ttls(TtlsInner::Unset) => &TTLS_CHOICES_UNSET,
            Self::Ttls(_) => &TTLS_CHOICES,
        }
    }

    /// The form value of the current inner method.
    #[must_use]
    pub fn inner_value(&self) -> &'static str {
        match self {
            Self::Peap(PeapInner::Unset) | Self::Ttls(TtlsInner::Unset) => "",
            Self::Peap(PeapInner::Mschapv2) => "auth:mschapv2",
            Self::Peap(PeapInner::Gtc) => "auth:gtc",
            Self::Peap(PeapInner::Md5) => "auth:md5",
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Pap)) => "auth:pap",
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Chap)) => "auth:chap",
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Mschap)) => "auth:mschap",
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Mschapv2)) => "auth:mschapv2",
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Mschapv2)) => "autheap:mschapv2",
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Md5)) => "autheap:md5",
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Gtc)) => "autheap:gtc",
        }
    }

    /// A copy with the inner method named by a form value.
    #[must_use]
    pub fn with_inner_value(&self, value: &str) -> Self {
        match self {
            Self::Peap(_) => Self::Peap(match value {
                "auth:mschapv2" => PeapInner::Mschapv2,
                "auth:gtc" => PeapInner::Gtc,
                "auth:md5" => PeapInner::Md5,
                _ => PeapInner::Unset,
            }),
            Self::Ttls(_) => Self::Ttls(match value {
                "auth:pap" => TtlsInner::NonEap(NonEapInner::Pap),
                "auth:chap" => TtlsInner::NonEap(NonEapInner::Chap),
                "auth:mschap" => TtlsInner::NonEap(NonEapInner::Mschap),
                "auth:mschapv2" => TtlsInner::NonEap(NonEapInner::Mschapv2),
                "autheap:mschapv2" => TtlsInner::Eap(TtlsEapInner::Mschapv2),
                "autheap:md5" => TtlsInner::Eap(TtlsEapInner::Md5),
                "autheap:gtc" => TtlsInner::Eap(TtlsEapInner::Gtc),
                _ => TtlsInner::Unset,
            }),
        }
    }

    /// The inner setting this method writes, and its NetworkManager value.
    ///
    /// `None` for an unset inner method: it is then left unwritten.
    #[must_use]
    pub fn inner_setting(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Peap(PeapInner::Unset) | Self::Ttls(TtlsInner::Unset) => None,
            Self::Peap(PeapInner::Mschapv2) => Some(("phase2-auth", "mschapv2")),
            Self::Peap(PeapInner::Gtc) => Some(("phase2-auth", "gtc")),
            Self::Peap(PeapInner::Md5) => Some(("phase2-auth", "md5")),
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Pap)) => Some(("phase2-auth", "pap")),
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Chap)) => Some(("phase2-auth", "chap")),
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Mschap)) => Some(("phase2-auth", "mschap")),
            Self::Ttls(TtlsInner::NonEap(NonEapInner::Mschapv2)) => {
                Some(("phase2-auth", "mschapv2"))
            }
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Mschapv2)) => {
                Some(("phase2-autheap", "mschapv2"))
            }
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Md5)) => Some(("phase2-autheap", "md5")),
            Self::Ttls(TtlsInner::Eap(TtlsEapInner::Gtc)) => Some(("phase2-autheap", "gtc")),
        }
    }
}

/// The inner method of a PEAP profile (`phase2-auth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeapInner {
    /// No `phase2-auth` key: NM's default applies until the user picks one.
    Unset,
    Mschapv2,
    Gtc,
    Md5,
}

/// The inner method of a TTLS profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlsInner {
    /// Neither `phase2-auth` nor `phase2-autheap` is set.
    Unset,
    /// `phase2-auth`; a non-EAP inner method.
    NonEap(NonEapInner),
    /// `phase2-autheap`; an EAP inner method.
    Eap(TtlsEapInner),
}

/// A TTLS `phase2-auth` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonEapInner {
    Pap,
    Chap,
    Mschap,
    Mschapv2,
}

/// A TTLS `phase2-autheap` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlsEapInner {
    Mschapv2,
    Md5,
    Gtc,
}

/// One inner-method entry in the form: label and encoded form value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerChoice {
    pub label: &'static str,
    pub value: &'static str,
}

const PEAP_CHOICES: [InnerChoice; 3] = [
    InnerChoice {
        label: "MSCHAPv2",
        value: "auth:mschapv2",
    },
    InnerChoice {
        label: "GTC",
        value: "auth:gtc",
    },
    InnerChoice {
        label: "MD5",
        value: "auth:md5",
    },
];

const PEAP_CHOICES_UNSET: [InnerChoice; 4] = [
    InnerChoice {
        label: "(not set)",
        value: "",
    },
    InnerChoice {
        label: "MSCHAPv2",
        value: "auth:mschapv2",
    },
    InnerChoice {
        label: "GTC",
        value: "auth:gtc",
    },
    InnerChoice {
        label: "MD5",
        value: "auth:md5",
    },
];

const TTLS_CHOICES: [InnerChoice; 7] = [
    InnerChoice {
        label: "PAP",
        value: "auth:pap",
    },
    InnerChoice {
        label: "CHAP",
        value: "auth:chap",
    },
    InnerChoice {
        label: "MSCHAP",
        value: "auth:mschap",
    },
    InnerChoice {
        label: "MSCHAPv2 (no EAP)",
        value: "auth:mschapv2",
    },
    InnerChoice {
        label: "MSCHAPv2",
        value: "autheap:mschapv2",
    },
    InnerChoice {
        label: "MD5",
        value: "autheap:md5",
    },
    InnerChoice {
        label: "GTC",
        value: "autheap:gtc",
    },
];

const TTLS_CHOICES_UNSET: [InnerChoice; 8] = [
    InnerChoice {
        label: "(not set)",
        value: "",
    },
    InnerChoice {
        label: "PAP",
        value: "auth:pap",
    },
    InnerChoice {
        label: "CHAP",
        value: "auth:chap",
    },
    InnerChoice {
        label: "MSCHAP",
        value: "auth:mschap",
    },
    InnerChoice {
        label: "MSCHAPv2 (no EAP)",
        value: "auth:mschapv2",
    },
    InnerChoice {
        label: "MSCHAPv2",
        value: "autheap:mschapv2",
    },
    InnerChoice {
        label: "MD5",
        value: "autheap:md5",
    },
    InnerChoice {
        label: "GTC",
        value: "autheap:gtc",
    },
];

/// How the server certificate is verified.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CaMode {
    /// No `ca-cert` and `system-ca-certs` false: the server is not verified.
    #[default]
    None,
    /// `system-ca-certs` true: use NetworkManager's system CA store.
    System,
    /// `ca-cert` holds `file://<path>`.
    File(String),
    /// Any other `ca-cert` value, for example a `data:` blob; read-only.
    Stored,
    /// A CA combination nmrui does not model (`ca-path`, `system-ca-certs`
    /// together with `ca-cert`, or `phase2-ca-*`); kept byte for byte.
    Other,
}

/// The `802-11-wireless-security.key-mgmt` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMgmt {
    None,
    WpaPsk,
    Sae,
    WpaEap,
    /// Any other key-management mode, passed through unchanged.
    Other(String),
}

impl KeyMgmt {
    fn parse(value: &str) -> Self {
        match value {
            "none" => Self::None,
            "wpa-psk" => Self::WpaPsk,
            "sae" => Self::Sae,
            "wpa-eap" => Self::WpaEap,
            other => Self::Other(other.to_owned()),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::WpaPsk => "wpa-psk",
            Self::Sae => "sae",
            Self::WpaEap => "wpa-eap",
            Self::Other(value) => value,
        }
    }
}

/// `psk-flags` split into the storage choice and the remaining bits.
///
/// The low two bits select the storage: `0` system, `1` agent-owned (wallet)
/// and `2` not saved (ask every time). Bit `0x4` (not required) and any other
/// bits are kept in [`extra`](Self::extra) and written back unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PskFlags {
    pub storage: PskStorage,
    pub extra: u32,
}

/// Where the Wi-Fi passphrase is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PskStorage {
    /// Stored in the profile (value `0`).
    #[default]
    System,
    /// Agent-owned: asked of a secret agent, i.e. the wallet (value `1`).
    Wallet,
    /// Not saved: asked on every activation (value `2`).
    AskEveryTime,
}

impl PskStorage {
    /// Parse a `password-flags` / `psk-flags` digit; unknown values mean
    /// system storage.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "1" => Self::Wallet,
            "2" => Self::AskEveryTime,
            _ => Self::System,
        }
    }

    /// The digit NetworkManager stores for this storage choice.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "0",
            Self::Wallet => "1",
            Self::AskEveryTime => "2",
        }
    }
}

impl PskFlags {
    /// Split a raw `psk-flags` value into a storage choice and extra bits.
    #[must_use]
    pub fn from_bits(flags: u32) -> Self {
        let storage = match flags & 0b11 {
            0 => PskStorage::System,
            1 => PskStorage::Wallet,
            2 => PskStorage::AskEveryTime,
            // `3` sets both agent-owned and not-saved; treat agent-owned as
            // authoritative. NetworkManager never produces this in practice.
            _ => PskStorage::Wallet,
        };
        Self {
            storage,
            extra: flags & !0b11,
        }
    }

    /// Recombine the storage choice and the preserved bits.
    #[must_use]
    pub fn to_bits(self) -> u32 {
        let storage = match self.storage {
            PskStorage::System => 0,
            PskStorage::Wallet => 1,
            PskStorage::AskEveryTime => 2,
        };
        storage | self.extra
    }
}

/// The Wi-Fi security mode the profile editor offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    Open,
    Wpa2,
    Wpa3,
    Enterprise,
}

impl SecurityMode {
    /// The `802-11-wireless-security.key-mgmt` value for this mode; `None`
    /// means there is no security section at all (open).
    #[must_use]
    pub fn key_mgmt(self) -> Option<KeyMgmt> {
        match self {
            Self::Open => None,
            Self::Wpa2 => Some(KeyMgmt::WpaPsk),
            Self::Wpa3 => Some(KeyMgmt::Sae),
            Self::Enterprise => Some(KeyMgmt::WpaEap),
        }
    }

    /// Short user-facing label used in error messages.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Enterprise => "802.1X",
        }
    }

    /// The editor choice value for this mode.
    #[must_use]
    pub fn as_key(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2 => "wpa-psk",
            Self::Wpa3 => "sae",
            Self::Enterprise => "wpa-eap",
        }
    }

    /// Parse an editor choice value; `None` for an unknown value.
    #[must_use]
    pub fn from_key(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "wpa-psk" => Some(Self::Wpa2),
            "sae" => Some(Self::Wpa3),
            "wpa-eap" => Some(Self::Enterprise),
            _ => None,
        }
    }
}

/// An edit to a profile's Wi-Fi security: the mode, where the password is
/// stored and an optional new password.
///
/// A password is deliberately *not* part of [`ProfileSettings`]: `GetSettings`
/// never returns secrets, so a new password can only be an editor input.
#[derive(Debug, Clone)]
pub struct SecurityEdit {
    pub mode: SecurityMode,
    pub storage: PskStorage,
    /// A PSK typed in the editor; `None` means "keep the stored one".
    pub new_psk: Option<Secret>,
    /// An 802.1X password typed in the editor; `None` means "keep the stored
    /// one".
    pub new_eap_password: Option<Secret>,
}

impl SecurityEdit {
    /// The effective `802-11-wireless-security` section this edit produces.
    ///
    /// The extra `psk-flags` bits of the profile being edited are preserved.
    #[must_use]
    pub fn apply(&self, before: Option<&WirelessSecurity>) -> Option<WirelessSecurity> {
        match self.mode {
            SecurityMode::Open => None,
            SecurityMode::Wpa2 | SecurityMode::Wpa3 | SecurityMode::Enterprise => {
                Some(WirelessSecurity {
                    key_mgmt: self.mode.key_mgmt(),
                    psk_flags: PskFlags {
                        storage: self.storage,
                        extra: before.map_or(0, |security| security.psk_flags.extra),
                    },
                })
            }
        }
    }
}

/// The `802-3-ethernet` section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EthernetSettings {
    /// `mtu`; `None` means NetworkManager's default.
    pub mtu: Option<u32>,
    /// `assigned-mac-address` (or the deprecated `cloned-mac-address`).
    pub assigned_mac: Option<MacSetting>,
}

/// The `wireguard` section (secrets excluded).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WireguardSettings {
    /// `listen-port`; `None` means NetworkManager's default.
    pub listen_port: Option<u16>,
    /// `mtu`; `None` means NetworkManager's default.
    pub mtu: Option<u32>,
    /// `fwmark`; `None` means unset.
    pub fwmark: Option<u32>,
    /// `peer-routes`; `Some(false)` keeps NetworkManager from installing
    /// routes for the peers' allowed IPs.
    pub peer_routes: Option<bool>,
    /// `private-key-flags`; where the private key is stored.
    pub private_key_flags: PskFlags,
    /// `peers` (`aa{sv}`).
    pub peers: Vec<WireguardPeer>,
    /// Peer dicts whose `public-key` could not be parsed. They stay verbatim
    /// and are appended to `peers` again on every rewrite, so a peer nmrui
    /// cannot edit is never dropped.
    pub unparsed_peers: Vec<HashMap<String, OwnedValue>>,
}

/// One entry of `wireguard.peers`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireguardPeer {
    /// `public-key`; NetworkManager matches peers by this key.
    pub public_key: WireguardKey,
    /// `endpoint`, `host:port` (IPv6 hosts in brackets).
    pub endpoint: Option<String>,
    /// `allowed-ips`; v4 and v6 CIDRs.
    pub allowed_ips: Vec<IpNet>,
    /// `persistent-keepalive`; `None` means NetworkManager's default.
    pub persistent_keepalive: Option<u16>,
    /// `preshared-key-flags`; where the preshared key is stored.
    pub preshared_key_flags: PskFlags,
}

/// The `vpn.data` map of an OpenVPN profile (secrets excluded).
///
/// Every other `vpn.data` key, for example `challenge-response-flags`, is kept
/// in the raw map and restored untouched by [`edit_to_map`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenVpnSettings {
    /// `connection-type`.
    pub connection_type: OpenVpnConnectionType,
    /// `remote`, as stored (often `host:port`, possibly comma-separated).
    pub remote: String,
    /// `proto-tcp`; `true` writes `"yes"`, `false` removes the key.
    pub proto_tcp: bool,
    /// `dev`; absent means [`OpenVpnDev::Tun`].
    pub dev: OpenVpnDev,
    /// `username`.
    pub username: Option<String>,
    /// `password-flags` storage.
    pub password_flags: PskStorage,
    /// `ca`, a file path.
    pub ca: Option<String>,
    /// `cert`, a file path.
    pub cert: Option<String>,
    /// `key`, a file path.
    pub key: Option<String>,
    /// `ta`, the TLS auth key file path.
    pub ta: Option<String>,
    /// `ta-dir`; `None` means the key is absent, which the plugin reads as `0`.
    pub ta_dir: Option<OpenVpnTaDir>,
    /// `cipher`.
    pub cipher: Option<String>,
    /// `auth`.
    pub auth: Option<String>,
    /// `remote-cert-tls`; `None` means the key is absent.
    pub remote_cert_tls: Option<OpenVpnRemoteCertTls>,
}

/// The `vpn.data.connection-type` setting.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OpenVpnConnectionType {
    #[default]
    Tls,
    Password,
    PasswordTls,
    StaticKey,
    /// Any other value, passed through unchanged.
    Other(String),
}

impl OpenVpnConnectionType {
    /// Parse a raw `connection-type`; unknown values are kept.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "tls" => Self::Tls,
            "password" => Self::Password,
            "password-tls" => Self::PasswordTls,
            "static-key" => Self::StaticKey,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The value NetworkManager stores.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tls => "tls",
            Self::Password => "password",
            Self::PasswordTls => "password-tls",
            Self::StaticKey => "static-key",
            Self::Other(value) => value,
        }
    }

    /// Short user-facing label used in the editor's choice.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Tls => "TLS",
            Self::Password => "Password",
            Self::PasswordTls => "Password + TLS",
            Self::StaticKey => "Static key",
            Self::Other(value) => value,
        }
    }
}

/// The `vpn.data.dev` setting.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OpenVpnDev {
    #[default]
    Tun,
    Tap,
    /// Any other value, passed through unchanged.
    Other(String),
}

impl OpenVpnDev {
    /// Parse a raw `dev`; unknown values are kept.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "tap" => Self::Tap,
            "tun" => Self::Tun,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The value NetworkManager stores.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tun => "tun",
            Self::Tap => "tap",
            Self::Other(value) => value,
        }
    }

    /// Short user-facing label used in the editor's choice.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Tun => "Tun",
            Self::Tap => "Tap",
            Self::Other(value) => value,
        }
    }
}

/// The `vpn.data.ta-dir` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenVpnTaDir {
    /// Direction `0`.
    Zero,
    /// Direction `1`.
    One,
    /// Any other value, passed through unchanged.
    Other(String),
}

impl OpenVpnTaDir {
    /// Parse a raw `ta-dir`; unknown values are kept.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "0" => Self::Zero,
            "1" => Self::One,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The value NetworkManager stores.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::Other(value) => value,
        }
    }

    /// Short user-facing label used in the editor's choice.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Zero => "0 (client)",
            Self::One => "1 (server)",
            Self::Other(value) => value,
        }
    }
}

/// The `vpn.data.remote-cert-tls` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenVpnRemoteCertTls {
    Server,
    Client,
    /// Any other value, passed through unchanged.
    Other(String),
}

impl OpenVpnRemoteCertTls {
    /// Parse a raw `remote-cert-tls`; unknown values are kept.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "server" => Self::Server,
            "client" => Self::Client,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The value NetworkManager stores.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::Other(value) => value,
        }
    }

    /// Short user-facing label used in the editor's choice.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Server => "Server",
            Self::Client => "Client",
            Self::Other(value) => value,
        }
    }
}

/// An edit to a profile's OpenVPN secret: an optional new password.
///
/// A password is deliberately *not* part of [`OpenVpnSettings`]: `GetSettings`
/// never returns secrets, so a new password can only be an editor input.
#[derive(Debug, Clone, Default)]
pub struct OpenVpnSecretsEdit {
    /// A password typed in the editor; `None` means "keep the stored one".
    pub password: Option<Secret>,
}

/// An IPv4 or IPv6 CIDR, used for WireGuard's `allowed-ips`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpNet {
    /// Parse `ADDRESS/PREFIX`; the address decides the family.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.trim().split_once('/')?;
        let prefix: u8 = prefix.trim().parse().ok()?;
        if let Ok(address) = address.trim().parse::<Ipv4Addr>() {
            return (prefix <= 32).then_some(Self::V4(address, prefix));
        }
        if let Ok(address) = address.trim().parse::<Ipv6Addr>() {
            return (prefix <= 128).then_some(Self::V6(address, prefix));
        }
        None
    }

    /// Whether the prefix length fits its address family.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::V4(_, prefix) => *prefix <= 32,
            Self::V6(_, prefix) => *prefix <= 128,
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(address, prefix) => write!(formatter, "{address}/{prefix}"),
            Self::V6(address, prefix) => write!(formatter, "{address}/{prefix}"),
        }
    }
}

/// A WireGuard key: exactly 32 bytes, held as a base64 string on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireguardKey([u8; 32]);

impl WireguardKey {
    /// Every zero key; used as the peer default before a key is typed.
    pub const ZERO: Self = Self([0; 32]);

    /// Decode a base64 string that must be exactly 32 bytes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = STANDARD.decode(text.trim()).ok()?;
        let bytes: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(bytes))
    }

    /// Wrap raw key bytes (for tests and key derivation).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The base64 string NetworkManager expects.
    #[must_use]
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl Default for WireguardKey {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Display for WireguardKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_base64())
    }
}

/// A WireGuard private key: exactly 32 bytes, wiped on drop and never printed.
///
/// This is deliberately a different type from [`WireguardKey`]: a private key
/// must not be `Copy` (so it cannot be scattered around) nor `Display`, and
/// its [`Debug`](fmt::Debug) is redacted. Only this type can derive the public
/// key or hand out the base64 [`Secret`] written to the profile.
#[derive(Clone)]
pub struct WireguardPrivateKey(Zeroizing<[u8; 32]>);

impl WireguardPrivateKey {
    /// Wrap raw key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decode a base64 string that must be exactly 32 bytes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = STANDARD.decode(text.trim()).ok()?;
        let bytes: [u8; 32] = bytes.try_into().ok()?;
        Some(Self::from_bytes(bytes))
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the public key that belongs to this private key (RFC 7748).
    #[must_use]
    pub fn public_key(&self) -> WireguardKey {
        let secret = StaticSecret::from(*self.0);
        WireguardKey::from_bytes(*PublicKey::from(&secret).as_bytes())
    }

    /// The base64 form, for writing this key into a settings map.
    #[must_use]
    pub fn to_secret(&self) -> Secret {
        Secret::new(STANDARD.encode(self.0.as_slice()))
    }
}

impl fmt::Debug for WireguardPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WireguardPrivateKey(***)")
    }
}

/// Generate a fresh x25519 private key from the operating system's CSPRNG.
#[must_use]
pub fn generate_private_key() -> WireguardPrivateKey {
    WireguardPrivateKey::from_bytes(StaticSecret::random().to_bytes())
}

/// An edit to a WireGuard peer's preshared key.
#[derive(Debug, Clone)]
pub enum PskChange {
    /// Leave the stored key alone.
    Unchanged,
    /// Write a new preshared key.
    Set(Secret),
}

/// An edit to a profile's WireGuard secrets: the private key and the peers'
/// preshared keys.
///
/// Secrets are deliberately *not* part of [`WireguardSettings`]: `GetSettings`
/// never returns them, so a new secret can only be an editor input.
#[derive(Debug, Clone, Default)]
pub struct WireguardSecretsEdit {
    /// A private key typed or generated in the editor; `None` keeps the
    /// stored one.
    pub new_private_key: Option<WireguardPrivateKey>,
    /// Preshared-key changes, keyed by the peer's base64 public key.
    pub peer_psks: HashMap<String, PskChange>,
}

/// The `ipv4` or `ipv6` section. `A` is [`Ipv4Addr`] or [`Ipv6Addr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSettings<A> {
    pub method: IpMethod,
    pub addresses: Vec<IpAddress<A>>,
    /// The `gateway` key is a string on the wire; validation checks the family.
    pub gateway: Option<String>,
    /// `dns-data`, as NetworkManager reports it (strings).
    pub dns: Vec<String>,
    pub dns_search: Vec<String>,
    pub routes: Vec<IpRoute<A>>,
    /// `route-table`; `None` means NetworkManager's default.
    pub route_table: Option<u32>,
    /// `ignore-auto-dns`; `None` means the default (`false`).
    pub ignore_auto_dns: Option<bool>,
}

impl<A> Default for IpSettings<A> {
    fn default() -> Self {
        Self {
            method: IpMethod::Auto,
            addresses: Vec::new(),
            gateway: None,
            dns: Vec::new(),
            dns_search: Vec::new(),
            routes: Vec::new(),
            route_table: None,
            ignore_auto_dns: None,
        }
    }
}

/// An address with its prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpAddress<A> {
    pub address: A,
    pub prefix: u8,
}

/// A static route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRoute<A> {
    pub dest: A,
    pub prefix: u8,
    pub next_hop: Option<A>,
    pub metric: Option<u32>,
}

/// The `ipv4.method` / `ipv6.method` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpMethod {
    Auto,
    Manual,
    LinkLocal,
    Shared,
    Disabled,
    Ignore,
    Dhcp,
    /// Any other method, passed through unchanged.
    Other(String),
}

impl IpMethod {
    fn parse(value: &str) -> Self {
        match value {
            "auto" => Self::Auto,
            "manual" => Self::Manual,
            "link-local" => Self::LinkLocal,
            "shared" => Self::Shared,
            "disabled" => Self::Disabled,
            "ignore" => Self::Ignore,
            "dhcp" => Self::Dhcp,
            other => Self::Other(other.to_owned()),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
            Self::LinkLocal => "link-local",
            Self::Shared => "shared",
            Self::Disabled => "disabled",
            Self::Ignore => "ignore",
            Self::Dhcp => "dhcp",
            Self::Other(value) => value,
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// A key whose value had an unexpected D-Bus type. The field keeps its default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseWarning {
    pub section: String,
    pub key: String,
}

/// The result of [`parse`]: the typed settings plus any warnings.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedProfile {
    pub settings: ProfileSettings,
    pub warnings: Vec<ParseWarning>,
}

/// Parse a raw `GetSettings` map into the typed model.
///
/// Missing keys become NetworkManager's defaults. A key whose value has the
/// wrong D-Bus type is reported as a [`ParseWarning`] and treated as missing.
/// This function never panics on malformed input.
#[must_use]
pub fn parse(raw: &RawSettings) -> ParsedProfile {
    let mut warnings = Vec::new();
    let empty = HashMap::new();
    let connection_section = raw.get(CONNECTION).unwrap_or(&empty);
    let connection = parse_connection(connection_section, &mut warnings);
    let wireless = raw
        .get(WIRELESS)
        .map(|section| parse_wireless(section, &mut warnings));
    let security = raw
        .get(WIRELESS_SECURITY)
        .map(|section| parse_security(section, &mut warnings));
    let eap = raw
        .get(EAP_1X)
        .map(|section| parse_eap(section, &mut warnings));
    let ethernet = raw
        .get(ETHERNET)
        .map(|section| parse_ethernet(section, &mut warnings));
    let wireguard = raw
        .get(WIREGUARD)
        .map(|section| parse_wireguard(section, &mut warnings));
    let vpn = raw
        .get(VPN)
        .and_then(|section| parse_openvpn(section, &mut warnings));
    let ipv4 = parse_ip::<Ipv4Addr>(raw.get(IPV4), IPV4, &mut warnings);
    let ipv6 = parse_ip::<Ipv6Addr>(raw.get(IPV6), IPV6, &mut warnings);
    ParsedProfile {
        settings: ProfileSettings {
            connection,
            wireless,
            security,
            eap,
            ethernet,
            wireguard,
            vpn,
            ipv4,
            ipv6,
        },
        warnings,
    }
}

fn parse_connection(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> ConnectionSettings {
    let id = take::<String>(section, CONNECTION, "id", warnings).unwrap_or_default();
    let uuid = take::<String>(section, CONNECTION, "uuid", warnings)
        .and_then(|value| Uuid::parse_str(&value).ok())
        .unwrap_or_default();
    let interface_name =
        take::<String>(section, CONNECTION, "interface-name", warnings).filter(|v| !v.is_empty());
    let autoconnect = take::<bool>(section, CONNECTION, "autoconnect", warnings);
    let autoconnect_priority = take::<i32>(section, CONNECTION, "autoconnect-priority", warnings);
    ConnectionSettings {
        id,
        uuid,
        interface_name,
        autoconnect,
        autoconnect_priority,
    }
}

fn parse_wireless(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> WirelessSettings {
    let ssid = take::<Vec<u8>>(section, WIRELESS, "ssid", warnings).unwrap_or_default();
    let hidden = take::<bool>(section, WIRELESS, "hidden", warnings);
    let band = take::<String>(section, WIRELESS, "band", warnings)
        .map(|value| Band::parse(&value))
        .unwrap_or_default();
    let bssid = take::<Vec<u8>>(section, WIRELESS, "bssid", warnings)
        .and_then(|bytes| bytes.try_into().ok());
    let assigned_mac = parse_assigned_mac(section, WIRELESS, warnings);
    let mtu = take::<u32>(section, WIRELESS, "mtu", warnings);
    WirelessSettings {
        ssid,
        hidden,
        band,
        bssid,
        assigned_mac,
        mtu,
    }
}

fn parse_security(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> WirelessSecurity {
    let key_mgmt = take::<String>(section, WIRELESS_SECURITY, "key-mgmt", warnings)
        .map(|value| KeyMgmt::parse(&value));
    let psk_flags = take::<u32>(section, WIRELESS_SECURITY, "psk-flags", warnings)
        .map(PskFlags::from_bits)
        .unwrap_or_default();
    WirelessSecurity {
        key_mgmt,
        psk_flags,
    }
}

fn parse_eap(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> EapSection {
    let eap = take::<Vec<String>>(section, EAP_1X, "eap", warnings);
    let label = match eap.as_deref() {
        Some([value]) => value.clone(),
        Some(values) if !values.is_empty() => values.join(", "),
        _ => "(missing)".to_owned(),
    };
    let outer = match eap.as_deref() {
        Some([value]) if value == "peap" => EapMethod::Peap(PeapInner::Unset),
        Some([value]) if value == "ttls" => EapMethod::Ttls(TtlsInner::Unset),
        _ => return EapSection::ReadOnly { label },
    };

    let phase2_auth = take::<String>(section, EAP_1X, "phase2-auth", warnings);
    let phase2_autheap = take::<String>(section, EAP_1X, "phase2-autheap", warnings);
    let method = match &outer {
        // PEAP only has `phase2-auth`; both keys together are invalid for NM.
        EapMethod::Peap(_) => match (phase2_auth.as_deref(), phase2_autheap.as_deref()) {
            (None, None) => EapMethod::Peap(PeapInner::Unset),
            (Some("mschapv2"), None) => EapMethod::Peap(PeapInner::Mschapv2),
            (Some("gtc"), None) => EapMethod::Peap(PeapInner::Gtc),
            (Some("md5"), None) => EapMethod::Peap(PeapInner::Md5),
            _ => return EapSection::ReadOnly { label },
        },
        EapMethod::Ttls(_) => match (phase2_auth.as_deref(), phase2_autheap.as_deref()) {
            (None, None) => EapMethod::Ttls(TtlsInner::Unset),
            (Some("pap"), None) => EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Pap)),
            (Some("chap"), None) => EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Chap)),
            (Some("mschap"), None) => EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Mschap)),
            (Some("mschapv2"), None) => EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Mschapv2)),
            (None, Some("mschapv2")) => EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Mschapv2)),
            (None, Some("md5")) => EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Md5)),
            (None, Some("gtc")) => EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Gtc)),
            _ => return EapSection::ReadOnly { label },
        },
    };

    let identity = take::<String>(section, EAP_1X, "identity", warnings).unwrap_or_default();
    let anonymous_identity = take::<String>(section, EAP_1X, "anonymous-identity", warnings)
        .filter(|value| !value.is_empty());
    let domain_suffix_match = take::<String>(section, EAP_1X, "domain-suffix-match", warnings)
        .filter(|value| !value.is_empty());
    let domain_match =
        take::<String>(section, EAP_1X, "domain-match", warnings).filter(|value| !value.is_empty());
    let altsubject_matches =
        take::<Vec<String>>(section, EAP_1X, "altsubject-matches", warnings).unwrap_or_default();
    let password_flags = take::<u32>(section, EAP_1X, "password-flags", warnings)
        .map(PskFlags::from_bits)
        .unwrap_or_default();
    let ca = parse_ca_mode(section, warnings);
    EapSection::Editable(EapSettings {
        method,
        identity,
        anonymous_identity,
        domain_suffix_match,
        domain_match,
        altsubject_matches,
        ca,
        password_flags,
    })
}

/// Interpret the CA keys as one of the three editable modes, or [`CaMode::Other`].
///
/// `ca-path`, `phase2-ca-*`, and `system-ca-certs` together with `ca-cert` are
/// combinations the editor cannot represent without dropping a key.
fn parse_ca_mode(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> CaMode {
    let system_ca_certs =
        take::<bool>(section, EAP_1X, "system-ca-certs", warnings).unwrap_or(false);
    let ca_cert = take::<Vec<u8>>(section, EAP_1X, "ca-cert", warnings);
    let has_ca_path = section.contains_key("ca-path");
    let has_phase2_ca = section.keys().any(|key| key.starts_with("phase2-ca"));
    if has_ca_path || has_phase2_ca || (system_ca_certs && ca_cert.is_some()) {
        return CaMode::Other;
    }
    if system_ca_certs {
        return CaMode::System;
    }
    ca_cert.map_or_else(CaMode::default, |bytes| parse_ca(&bytes))
}

/// Interpret `802-1x.ca-cert`: a `file://` path, or any other blob.
fn parse_ca(bytes: &[u8]) -> CaMode {
    let bytes = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(&[][..], |last| &bytes[..=last]);
    let Some(path) = bytes.strip_prefix(b"file://") else {
        return CaMode::Stored;
    };
    let Ok(path) = std::str::from_utf8(path) else {
        return CaMode::Stored;
    };
    if path.is_empty() {
        CaMode::Stored
    } else {
        CaMode::File(path.to_owned())
    }
}

fn parse_ethernet(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> EthernetSettings {
    let mtu = take::<u32>(section, ETHERNET, "mtu", warnings);
    let assigned_mac = parse_assigned_mac(section, ETHERNET, warnings);
    EthernetSettings { mtu, assigned_mac }
}

fn parse_wireguard(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> WireguardSettings {
    let listen_port = take::<u32>(section, WIREGUARD, "listen-port", warnings)
        .and_then(|value| u16::try_from(value).ok());
    let mtu = take::<u32>(section, WIREGUARD, "mtu", warnings);
    let fwmark = take::<u32>(section, WIREGUARD, "fwmark", warnings);
    let peer_routes = take::<bool>(section, WIREGUARD, "peer-routes", warnings);
    let private_key_flags = take::<u32>(section, WIREGUARD, "private-key-flags", warnings)
        .map(PskFlags::from_bits)
        .unwrap_or_default();
    let (peers, unparsed_peers) = parse_peers(section, warnings);
    WireguardSettings {
        listen_port,
        mtu,
        fwmark,
        peer_routes,
        private_key_flags,
        peers,
        unparsed_peers,
    }
}

/// Whether the profile's `vpn.data` decodes as the `a{ss}` map the OpenVPN
/// editor rewrites.
///
/// When it does not, the editor keeps the OpenVPN fields read-only and
/// [`edit_to_map`] leaves the whole `vpn` section untouched instead of
/// replacing it with an empty map.
#[must_use]
pub fn vpn_data_is_readable(raw: &RawSettings) -> bool {
    raw.get(VPN)
        .and_then(|section| section.get("data"))
        .and_then(decode::<HashMap<String, String>>)
        .is_some()
}

/// Parse the `vpn` section when it is the NetworkManager-openvpn plugin.
fn parse_openvpn(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> Option<OpenVpnSettings> {
    let service_type = take::<String>(section, VPN, "service-type", warnings)?;
    if service_type != OPENVPN_SERVICE {
        return None;
    }
    let data = take::<HashMap<String, String>>(section, VPN, "data", warnings).unwrap_or_default();
    let value = |key: &str| data.get(key).map(String::as_str);
    Some(OpenVpnSettings {
        connection_type: value("connection-type")
            .map(OpenVpnConnectionType::parse)
            .unwrap_or_default(),
        remote: data.get("remote").cloned().unwrap_or_default(),
        proto_tcp: value("proto-tcp") == Some("yes"),
        dev: value("dev").map(OpenVpnDev::parse).unwrap_or_default(),
        username: data
            .get("username")
            .filter(|value| !value.is_empty())
            .cloned(),
        password_flags: value("password-flags")
            .map(PskStorage::parse)
            .unwrap_or_default(),
        ca: data.get("ca").filter(|value| !value.is_empty()).cloned(),
        cert: data.get("cert").filter(|value| !value.is_empty()).cloned(),
        key: data.get("key").filter(|value| !value.is_empty()).cloned(),
        ta: data.get("ta").filter(|value| !value.is_empty()).cloned(),
        ta_dir: value("ta-dir").map(OpenVpnTaDir::parse),
        cipher: data
            .get("cipher")
            .filter(|value| !value.is_empty())
            .cloned(),
        auth: data.get("auth").filter(|value| !value.is_empty()).cloned(),
        remote_cert_tls: value("remote-cert-tls").map(OpenVpnRemoteCertTls::parse),
    })
}

/// Decode the `peers` array (`aa{sv}`). A peer without a valid public key is
/// kept verbatim in `unparsed_peers` (and reported with a warning); unknown
/// dict keys are kept in the raw map and restored by [`edit_to_map`].
fn parse_peers(
    section: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> (Vec<WireguardPeer>, Vec<HashMap<String, OwnedValue>>) {
    let Some(value) = section.get("peers") else {
        return (Vec::new(), Vec::new());
    };
    let Some(rows) = decode::<Vec<HashMap<String, OwnedValue>>>(value) else {
        warnings.push(ParseWarning {
            section: WIREGUARD.to_owned(),
            key: "peers".to_owned(),
        });
        return (Vec::new(), Vec::new());
    };
    let mut peers = Vec::new();
    let mut unparsed = Vec::new();
    for row in rows {
        match parse_peer(&row, warnings) {
            Some(peer) => peers.push(peer),
            None => unparsed.push(row),
        }
    }
    (peers, unparsed)
}

fn parse_peer(
    row: &HashMap<String, OwnedValue>,
    warnings: &mut Vec<ParseWarning>,
) -> Option<WireguardPeer> {
    let public_key = row
        .get("public-key")
        .and_then(decode::<String>)
        .and_then(|value| {
            let key = WireguardKey::parse(&value);
            if key.is_none() {
                warnings.push(ParseWarning {
                    section: WIREGUARD.to_owned(),
                    key: "public-key".to_owned(),
                });
            }
            key
        })?;
    let endpoint = row
        .get("endpoint")
        .and_then(decode::<String>)
        .filter(|value| !value.is_empty());
    let allowed_ips = row
        .get("allowed-ips")
        .and_then(decode::<Vec<String>>)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    let net = IpNet::parse(entry);
                    if net.is_none() {
                        warnings.push(ParseWarning {
                            section: WIREGUARD.to_owned(),
                            key: "allowed-ips".to_owned(),
                        });
                    }
                    net
                })
                .collect()
        })
        .unwrap_or_default();
    let persistent_keepalive = row
        .get("persistent-keepalive")
        .and_then(decode::<u32>)
        .and_then(|value| u16::try_from(value).ok());
    let preshared_key_flags = row
        .get("preshared-key-flags")
        .and_then(decode::<u32>)
        .map(PskFlags::from_bits)
        .unwrap_or_default();
    Some(WireguardPeer {
        public_key,
        endpoint,
        allowed_ips,
        persistent_keepalive,
        preshared_key_flags,
    })
}

/// Read the assigned MAC, preferring `assigned-mac-address` and falling back to
/// the deprecated `cloned-mac-address` (`ay`) only when it is absent.
fn parse_assigned_mac(
    section: &HashMap<String, OwnedValue>,
    section_name: &str,
    warnings: &mut Vec<ParseWarning>,
) -> Option<MacSetting> {
    if section.contains_key("assigned-mac-address") {
        return take::<String>(section, section_name, "assigned-mac-address", warnings)
            .map(|value| MacSetting::parse(&value));
    }
    take::<Vec<u8>>(section, section_name, "cloned-mac-address", warnings)
        .and_then(|bytes| bytes.try_into().ok())
        .map(MacSetting::Address)
}

fn parse_ip<A: IpFamily>(
    section: Option<&HashMap<String, OwnedValue>>,
    name: &str,
    warnings: &mut Vec<ParseWarning>,
) -> IpSettings<A> {
    let Some(section) = section else {
        return IpSettings::default();
    };
    let method = take::<String>(section, name, "method", warnings)
        .map(|value| IpMethod::parse(&value))
        .unwrap_or(IpMethod::Auto);

    let addresses = if section.contains_key("address-data") {
        take_with(
            section,
            name,
            "address-data",
            warnings,
            current_addresses::<A>,
        )
        .unwrap_or_default()
    } else if section.contains_key("addresses") {
        take_with(section, name, "addresses", warnings, A::legacy_addresses).unwrap_or_default()
    } else {
        Vec::new()
    };

    let gateway = take::<String>(section, name, "gateway", warnings).filter(|v| !v.is_empty());

    let dns = if section.contains_key("dns-data") {
        take::<Vec<String>>(section, name, "dns-data", warnings).unwrap_or_default()
    } else if section.contains_key("dns") {
        take_with(section, name, "dns", warnings, A::legacy_dns).unwrap_or_default()
    } else {
        Vec::new()
    };

    let dns_search = take::<Vec<String>>(section, name, "dns-search", warnings).unwrap_or_default();

    let routes = if section.contains_key("route-data") {
        take_with(section, name, "route-data", warnings, current_routes::<A>).unwrap_or_default()
    } else if section.contains_key("routes") {
        take_with(section, name, "routes", warnings, A::legacy_routes).unwrap_or_default()
    } else {
        Vec::new()
    };

    let ignore_auto_dns = take::<bool>(section, name, "ignore-auto-dns", warnings);

    let route_table = take::<u32>(section, name, "route-table", warnings);

    IpSettings {
        method,
        addresses,
        gateway,
        dns,
        dns_search,
        routes,
        route_table,
        ignore_auto_dns,
    }
}

/// Decode `section[key]` as `T`, warning when the key is present but wrong.
fn take<T>(
    section: &HashMap<String, OwnedValue>,
    section_name: &str,
    key: &str,
    warnings: &mut Vec<ParseWarning>,
) -> Option<T>
where
    T: TryFrom<OwnedValue>,
{
    let value = section.get(key)?;
    match decode::<T>(value) {
        Some(value) => Some(value),
        None => {
            warnings.push(ParseWarning {
                section: section_name.to_owned(),
                key: key.to_owned(),
            });
            None
        }
    }
}

/// Like [`take`], but with a custom extractor for nested D-Bus structures.
fn take_with<T>(
    section: &HashMap<String, OwnedValue>,
    section_name: &str,
    key: &str,
    warnings: &mut Vec<ParseWarning>,
    extract: impl FnOnce(&OwnedValue) -> Option<T>,
) -> Option<T> {
    let value = section.get(key)?;
    match extract(value) {
        Some(value) => Some(value),
        None => {
            warnings.push(ParseWarning {
                section: section_name.to_owned(),
                key: key.to_owned(),
            });
            None
        }
    }
}

/// Decode a `Value`, stripping the `v` boxes NetworkManager wraps `a{sv}`
/// values in.
fn decode<T: TryFrom<OwnedValue>>(value: &OwnedValue) -> Option<T> {
    let owned = unbox(value)?;
    T::try_from(owned).ok()
}

fn unbox(value: &OwnedValue) -> Option<OwnedValue> {
    let mut inner: &Value = value;
    while let Value::Value(boxed) = inner {
        inner = boxed;
    }
    OwnedValue::try_from(inner).ok()
}

/// Decode `address-data` (`aa{sv}` with `address` and `prefix`).
fn current_addresses<A: IpFamily>(value: &OwnedValue) -> Option<Vec<IpAddress<A>>> {
    let rows: Vec<HashMap<String, OwnedValue>> = decode(value)?;
    rows.iter()
        .map(|row| {
            let address = decode::<String>(row.get("address")?)?;
            let prefix = decode::<u32>(row.get("prefix")?)?;
            Some(IpAddress {
                address: A::parse(&address)?,
                prefix: prefix as u8,
            })
        })
        .collect()
}

/// Decode `route-data` (`aa{sv}` with `dest`, `prefix`, `next-hop`, `metric`).
fn current_routes<A: IpFamily>(value: &OwnedValue) -> Option<Vec<IpRoute<A>>> {
    let rows: Vec<HashMap<String, OwnedValue>> = decode(value)?;
    rows.iter()
        .map(|row| {
            let dest = decode::<String>(row.get("dest")?)?;
            let prefix = decode::<u32>(row.get("prefix")?)?;
            let next_hop = match row.get("next-hop") {
                Some(value) => Some(A::parse(&decode::<String>(value)?)?),
                None => None,
            };
            let metric = match row.get("metric") {
                Some(value) => Some(decode::<u32>(value)?),
                None => None,
            };
            Some(IpRoute {
                dest: A::parse(&dest)?,
                prefix: prefix as u8,
                next_hop,
                metric,
            })
        })
        .collect()
}

/// Address-family helpers used while parsing and validating.
trait IpFamily: Copy + PartialEq + std::fmt::Display {
    const MAX_PREFIX: u8;

    fn parse(text: &str) -> Option<Self>;
    fn legacy_addresses(value: &OwnedValue) -> Option<Vec<IpAddress<Self>>>;
    fn legacy_dns(value: &OwnedValue) -> Option<Vec<String>>;
    fn legacy_routes(value: &OwnedValue) -> Option<Vec<IpRoute<Self>>>;
}

impl IpFamily for Ipv4Addr {
    const MAX_PREFIX: u8 = 32;

    fn parse(text: &str) -> Option<Self> {
        Self::from_str(text).ok()
    }

    /// The deprecated `addresses` (`aau`) stores each address as a `u32` whose
    /// bytes, in memory, are the address octets. `to_ne_bytes` recovers them;
    /// `Ipv4Addr::from` would byte-swap on a little-endian host.
    fn legacy_addresses(value: &OwnedValue) -> Option<Vec<IpAddress<Self>>> {
        let rows: Vec<Vec<u32>> = decode(value)?;
        rows.iter()
            .map(|row| {
                let address = *row.first()?;
                let prefix = *row.get(1)?;
                Some(IpAddress {
                    address: Self::from(address.to_ne_bytes()),
                    prefix: prefix as u8,
                })
            })
            .collect()
    }

    fn legacy_dns(value: &OwnedValue) -> Option<Vec<String>> {
        let servers: Vec<u32> = decode(value)?;
        Some(
            servers
                .into_iter()
                .map(|server| Self::from(server.to_ne_bytes()).to_string())
                .collect(),
        )
    }

    fn legacy_routes(value: &OwnedValue) -> Option<Vec<IpRoute<Self>>> {
        let rows: Vec<Vec<u32>> = decode(value)?;
        rows.iter()
            .map(|row| {
                let dest = *row.first()?;
                let prefix = *row.get(1)?;
                // A next-hop of 0 means the route is on-link.
                let next_hop = row
                    .get(2)
                    .copied()
                    .filter(|value| *value != 0)
                    .map(|value| Self::from(value.to_ne_bytes()));
                let metric = row.get(3).copied();
                Some(IpRoute {
                    dest: Self::from(dest.to_ne_bytes()),
                    prefix: prefix as u8,
                    next_hop,
                    metric,
                })
            })
            .collect()
    }
}

impl IpFamily for Ipv6Addr {
    const MAX_PREFIX: u8 = 128;

    fn parse(text: &str) -> Option<Self> {
        Self::from_str(text).ok()
    }

    fn legacy_addresses(value: &OwnedValue) -> Option<Vec<IpAddress<Self>>> {
        let rows: Vec<(Vec<u8>, u32, Vec<u8>)> = decode(value)?;
        rows.iter()
            .map(|(address, prefix, _gateway)| {
                let bytes: [u8; 16] = address.as_slice().try_into().ok()?;
                Some(IpAddress {
                    address: Self::from(bytes),
                    prefix: *prefix as u8,
                })
            })
            .collect()
    }

    fn legacy_dns(value: &OwnedValue) -> Option<Vec<String>> {
        let servers: Vec<Vec<u8>> = decode(value)?;
        servers
            .iter()
            .map(|server| {
                let bytes: [u8; 16] = server.as_slice().try_into().ok()?;
                Some(Self::from(bytes).to_string())
            })
            .collect()
    }

    fn legacy_routes(value: &OwnedValue) -> Option<Vec<IpRoute<Self>>> {
        let rows: Vec<(Vec<u8>, u32, Vec<u8>, u32)> = decode(value)?;
        rows.iter()
            .map(|(dest, prefix, gateway, metric)| {
                let bytes: [u8; 16] = dest.as_slice().try_into().ok()?;
                let next_hop = if gateway.is_empty() {
                    None
                } else {
                    let hop: [u8; 16] = gateway.as_slice().try_into().ok()?;
                    Some(Self::from(hop))
                };
                Some(IpRoute {
                    dest: Self::from(bytes),
                    prefix: *prefix as u8,
                    next_hop,
                    metric: Some(*metric),
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// A single validation failure, addressed by the settings key it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

impl FieldError {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// A [`ProfileSettings`] and its optional security edit that passed [`validate`].
///
/// Only a `ValidProfile` can be handed to [`edit_to_map`], so an invalid model
/// cannot reach the write path.
#[derive(Debug, Clone)]
pub struct ValidProfile {
    settings: ProfileSettings,
    security: Option<SecurityEdit>,
    wireguard: Option<WireguardSecretsEdit>,
    openvpn: Option<OpenVpnSecretsEdit>,
}

impl ValidProfile {
    /// The validated settings.
    #[must_use]
    pub fn settings(&self) -> &ProfileSettings {
        &self.settings
    }

    /// The validated security edit, when the editor changed one.
    #[must_use]
    pub fn security(&self) -> Option<&SecurityEdit> {
        self.security.as_ref()
    }

    /// The validated WireGuard secrets edit, when the editor changed one.
    #[must_use]
    pub fn wireguard(&self) -> Option<&WireguardSecretsEdit> {
        self.wireguard.as_ref()
    }

    /// The validated OpenVPN secrets edit, when the editor changed one.
    #[must_use]
    pub fn openvpn(&self) -> Option<&OpenVpnSecretsEdit> {
        self.openvpn.as_ref()
    }

    /// Consume the wrapper and return the settings.
    #[must_use]
    pub fn into_settings(self) -> ProfileSettings {
        self.settings
    }
}

/// Check the rules the editors must enforce. Returns every failure at once.
///
/// `before` is the profile as it was parsed; `after` is the edited model. The
/// optional `security` edit carries the new password, which `after` never
/// holds. On success the effective security section is folded into the
/// returned settings.
pub fn validate(
    before: &ProfileSettings,
    after: &ProfileSettings,
    security: Option<&SecurityEdit>,
    wireguard: Option<&WireguardSecretsEdit>,
    openvpn: Option<&OpenVpnSecretsEdit>,
) -> Result<ValidProfile, Vec<FieldError>> {
    let mut errors = Vec::new();

    if after.connection.id.trim().is_empty() {
        errors.push(FieldError::new(
            "connection.id",
            "connection name cannot be empty",
        ));
    }

    if let Some(wireless) = &after.wireless {
        if wireless.ssid.is_empty() || wireless.ssid.len() > 32 {
            errors.push(FieldError::new(
                "802-11-wireless.ssid",
                "SSID must be between 1 and 32 bytes",
            ));
        }
        validate_mtu(&mut errors, "802-11-wireless.mtu", wireless.mtu);
        validate_mac(
            &mut errors,
            "802-11-wireless.assigned-mac-address",
            wireless.assigned_mac.as_ref(),
        );
    }

    if let Some(ethernet) = &after.ethernet {
        validate_mtu(&mut errors, "802-3-ethernet.mtu", ethernet.mtu);
        validate_mac(
            &mut errors,
            "802-3-ethernet.assigned-mac-address",
            ethernet.assigned_mac.as_ref(),
        );
    }

    if after.wireguard.is_some() {
        validate_wireguard(&mut errors, after);
    }

    validate_ip(&mut errors, IPV4, &after.ipv4);
    validate_ip(&mut errors, IPV6, &after.ipv6);

    let mut settings = after.clone();
    if let Some(security) = security {
        validate_security(&mut errors, before.security.as_ref(), security);
        settings.security = security.apply(before.security.as_ref());
    }
    if settings.eap.is_some()
        && security_mode(settings.security.as_ref()) == SecurityMode::Enterprise
    {
        validate_eap(
            &mut errors,
            before.eap.as_ref(),
            settings.eap.as_ref(),
            security,
        );
    }
    if let Some(wireguard) = wireguard {
        validate_wireguard_secrets(&mut errors, after, wireguard);
    }

    if errors.is_empty() {
        Ok(ValidProfile {
            settings,
            security: security.cloned(),
            wireguard: wireguard.cloned(),
            openvpn: openvpn.cloned(),
        })
    } else {
        Err(errors)
    }
}

/// Check the rules the WireGuard editor enforces on the model.
fn validate_wireguard(errors: &mut Vec<FieldError>, after: &ProfileSettings) {
    // NetworkManager requires an interface name for WireGuard; it must fit
    // the kernel's `IFNAMSIZ` (15 bytes) and cannot contain `/` or
    // whitespace.
    match after.connection.interface_name.as_deref() {
        Some(name) if is_valid_interface_name(name) => {}
        _ => errors.push(FieldError::new(
            "connection.interface-name",
            "WireGuard needs an interface name of 1 to 15 bytes without '/' or whitespace",
        )),
    }

    let wireguard = after.wireguard.as_ref().expect("checked by the caller");
    if wireguard.listen_port == Some(0) {
        errors.push(FieldError::new(
            "wireguard.listen-port",
            "listen port must be between 1 and 65535",
        ));
    }

    for (index, peer) in wireguard.peers.iter().enumerate() {
        if let Some(endpoint) = &peer.endpoint
            && !is_valid_endpoint(endpoint)
        {
            errors.push(FieldError::new(
                format!("wireguard.peers.{index}.endpoint"),
                "endpoint must be host:port (IPv6 hosts in brackets) with port 1 to 65535",
            ));
        }
        if peer.allowed_ips.iter().any(|net| !net.is_valid()) {
            errors.push(FieldError::new(
                format!("wireguard.peers.{index}.allowed-ips"),
                "allowed IPs must be valid IPv4 or IPv6 CIDRs",
            ));
        }
        for (left, right) in wireguard.peers.iter().enumerate().skip(index + 1) {
            if peer.public_key == right.public_key {
                errors.push(FieldError::new(
                    format!("wireguard.peers.{left}.public-key"),
                    "two peers cannot use the same public key",
                ));
            }
        }
    }
}

/// Check the base64 key lengths of one secrets edit.
fn validate_wireguard_secrets(
    errors: &mut Vec<FieldError>,
    after: &ProfileSettings,
    edit: &WireguardSecretsEdit,
) {
    // `WireguardPrivateKey` already guarantees a 32-byte key, so only the peer
    // preshared keys, which arrive as raw editor input, need checking.
    for (public_key, change) in &edit.peer_psks {
        let Some(psk) = (match change {
            PskChange::Set(psk) => Some(psk),
            _ => None,
        }) else {
            continue;
        };
        if WireguardKey::parse(psk.expose()).is_some() {
            continue;
        }
        let index = after
            .wireguard
            .as_ref()
            .and_then(|wireguard| {
                wireguard
                    .peers
                    .iter()
                    .position(|peer| &peer.public_key.to_base64() == public_key)
            })
            .unwrap_or(0);
        errors.push(FieldError::new(
            format!("wireguard.peers.{index}.preshared-key"),
            "preshared key must be a base64-encoded 32-byte key",
        ));
    }
}

/// An interface name of 1–15 bytes without `/` or whitespace.
fn is_valid_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && !name.contains('/') && !name.chars().any(char::is_whitespace)
}

/// `host:port` with port 1–65535; IPv6 hosts are written `[addr]:port`.
fn is_valid_endpoint(text: &str) -> bool {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok() && is_valid_port(port);
    }
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && host.parse::<Ipv6Addr>().is_err() && is_valid_port(port)
}

fn is_valid_port(text: &str) -> bool {
    text.trim().parse::<u16>().is_ok_and(|port| port != 0)
}

/// Check the password rules for one security edit.
fn validate_security(
    errors: &mut Vec<FieldError>,
    before: Option<&WirelessSecurity>,
    edit: &SecurityEdit,
) {
    // 802.1X has its own password and validation.
    if edit.mode == SecurityMode::Enterprise {
        return;
    }

    if let Some(psk) = &edit.new_psk
        && !is_valid_psk(psk.expose())
    {
        errors.push(FieldError::new(
            "802-11-wireless-security.psk",
            "password must be 8 to 63 bytes, or 64 hexadecimal digits",
        ));
    }

    let before_mode = security_mode(before);
    let before_storage = before.map_or(PskStorage::System, |security| security.psk_flags.storage);
    let mode_from_open = before_mode == SecurityMode::Open && edit.mode != SecurityMode::Open;
    let storage_changed = edit.storage != before_storage;
    // A password has to be written when the profile gains security, or when the
    // storage changes to a kind that keeps one. "Ask every time" keeps nothing.
    let writes_password = edit.mode != SecurityMode::Open
        && edit.storage != PskStorage::AskEveryTime
        && (mode_from_open || storage_changed);
    if writes_password && edit.new_psk.is_none() {
        let message = if mode_from_open {
            format!("a password is required to enable {}", edit.mode.label())
        } else if edit.storage == PskStorage::System {
            "a password is required for system storage".to_owned()
        } else {
            "a password is required for wallet storage".to_owned()
        };
        errors.push(FieldError::new("802-11-wireless-security.psk", message));
    }
}

/// The mode a profile's security section represents.
fn security_mode(security: Option<&WirelessSecurity>) -> SecurityMode {
    match security.and_then(|security| security.key_mgmt.as_ref()) {
        Some(KeyMgmt::WpaPsk) => SecurityMode::Wpa2,
        Some(KeyMgmt::Sae) => SecurityMode::Wpa3,
        Some(KeyMgmt::WpaEap) => SecurityMode::Enterprise,
        _ => SecurityMode::Open,
    }
}

/// Validate the editable 802.1X settings.
///
/// The inner method is part of [`EapMethod`], so an invalid combination is
/// unrepresentable and needs no runtime check.
fn validate_eap(
    errors: &mut Vec<FieldError>,
    before: Option<&EapSection>,
    after: Option<&EapSection>,
    edit: Option<&SecurityEdit>,
) {
    let Some(EapSection::Editable(after)) = after else {
        return;
    };

    if after.identity.trim().is_empty() {
        errors.push(FieldError::new(
            "802-1x.identity",
            "identity cannot be empty",
        ));
    }

    if let CaMode::File(path) = &after.ca {
        let path = std::path::Path::new(path);
        if !path.is_absolute() {
            errors.push(FieldError::new(
                "802-1x.ca-cert",
                "CA file must be an absolute path",
            ));
        } else if !path.is_file() {
            errors.push(FieldError::new("802-1x.ca-cert", "CA file does not exist"));
        }
    }

    // A new profile must carry a password when NetworkManager will keep it.
    if before.is_none()
        && after.password_flags.storage == PskStorage::System
        && edit
            .and_then(|edit| edit.new_eap_password.as_ref())
            .is_none()
    {
        errors.push(FieldError::new(
            "802-1x.password",
            "a password is required for 802.1X",
        ));
    }
}

/// A PSK is 8–63 bytes, or exactly 64 hexadecimal digits.
fn is_valid_psk(psk: &str) -> bool {
    let length = psk.len();
    if (8..=63).contains(&length) {
        return true;
    }
    length == 64 && psk.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_mtu(errors: &mut Vec<FieldError>, field: &str, mtu: Option<u32>) {
    if let Some(mtu) = mtu
        && mtu < 68
    {
        errors.push(FieldError::new(field, "MTU must be at least 68"));
    }
}

fn validate_mac(errors: &mut Vec<FieldError>, field: &str, mac: Option<&MacSetting>) {
    if let Some(MacSetting::Other(value)) = mac {
        errors.push(FieldError::new(
            field,
            format!("'{value}' is not a MAC address or a known keyword"),
        ));
    }
}

fn validate_ip<A: IpFamily>(errors: &mut Vec<FieldError>, name: &str, ip: &IpSettings<A>) {
    let max = A::MAX_PREFIX;
    for address in &ip.addresses {
        if address.prefix > max {
            errors.push(FieldError::new(
                format!("{name}.addresses"),
                format!("prefix must be between 0 and {max}"),
            ));
        }
    }
    for route in &ip.routes {
        if route.prefix > max {
            errors.push(FieldError::new(
                format!("{name}.routes"),
                format!("prefix must be between 0 and {max}"),
            ));
        }
    }
    if matches!(ip.method, IpMethod::Manual) && ip.addresses.is_empty() {
        errors.push(FieldError::new(
            format!("{name}.addresses"),
            "manual configuration needs at least one address",
        ));
    }
    if let Some(gateway) = &ip.gateway
        && A::parse(gateway).is_none()
    {
        errors.push(FieldError::new(
            format!("{name}.gateway"),
            "gateway is not a valid address for this family",
        ));
    }
}

// ---------------------------------------------------------------------------
// Editing
// ---------------------------------------------------------------------------

/// Compute the map to write: `original` with only the fields that differ
/// between `before` and the validated `after` replaced.
///
/// Keys that did not change — including unknown sections and keys — are copied
/// byte for byte from `original`. Writing a field also removes its deprecated
/// twin. A field edited back to "unset" has its key removed.
#[must_use]
pub fn edit_to_map(
    original: &RawSettings,
    before: &ProfileSettings,
    after: &ValidProfile,
) -> RawSettings {
    let settings = after.settings();
    let mut map = original.clone();
    diff_connection(&mut map, &before.connection, &settings.connection);
    diff_wireless(
        &mut map,
        before.wireless.as_ref(),
        settings.wireless.as_ref(),
    );
    diff_security(
        &mut map,
        before.security.as_ref(),
        settings.security.as_ref(),
        after.security(),
    );
    // A read-only 802.1x section is never diffed: its raw keys stay in the
    // original map untouched.
    if !matches!(before.eap.as_ref(), Some(EapSection::ReadOnly { .. }))
        && !matches!(settings.eap.as_ref(), Some(EapSection::ReadOnly { .. }))
    {
        diff_eap(
            &mut map,
            before.eap.as_ref().and_then(EapSection::editable),
            settings.eap.as_ref().and_then(EapSection::editable),
            after
                .security()
                .and_then(|edit| edit.new_eap_password.as_ref()),
        );
    }
    diff_ethernet(
        &mut map,
        before.ethernet.as_ref(),
        settings.ethernet.as_ref(),
    );
    diff_wireguard(
        &mut map,
        original,
        before.wireguard.as_ref(),
        settings.wireguard.as_ref(),
        after.wireguard(),
    );
    diff_vpn(
        &mut map,
        original,
        before.vpn.as_ref(),
        settings.vpn.as_ref(),
        after.openvpn(),
    );
    diff_ip(&mut map, IPV4, &before.ipv4, &settings.ipv4);
    diff_ip(&mut map, IPV6, &before.ipv6, &settings.ipv6);
    map
}

fn diff_connection(map: &mut RawSettings, before: &ConnectionSettings, after: &ConnectionSettings) {
    if before.id != after.id {
        write_string(map, CONNECTION, "id", Some(after.id.as_str()));
    }
    if before.interface_name != after.interface_name {
        write_string(
            map,
            CONNECTION,
            "interface-name",
            after.interface_name.as_deref(),
        );
    }
    if before.autoconnect != after.autoconnect {
        write_scalar(
            map,
            CONNECTION,
            "autoconnect",
            after.autoconnect.map(OwnedValue::from),
        );
    }
    if before.autoconnect_priority != after.autoconnect_priority {
        write_scalar(
            map,
            CONNECTION,
            "autoconnect-priority",
            after.autoconnect_priority.map(OwnedValue::from),
        );
    }
}

fn diff_wireless(
    map: &mut RawSettings,
    before: Option<&WirelessSettings>,
    after: Option<&WirelessSettings>,
) {
    let Some(after) = after else {
        // The section was cleared: drop only the keys we model so unrelated
        // keys (and secrets) stay put.
        for key in [
            "ssid",
            "hidden",
            "band",
            "bssid",
            "assigned-mac-address",
            MAC_TWIN,
            "mtu",
        ] {
            remove_key(map, WIRELESS, key);
        }
        return;
    };

    if before.map(|value| value.ssid.as_slice()) != Some(after.ssid.as_slice()) {
        write_bytes(map, WIRELESS, "ssid", Some(&after.ssid));
    }
    if before.and_then(|value| value.hidden) != after.hidden {
        write_scalar(map, WIRELESS, "hidden", after.hidden.map(OwnedValue::from));
    }
    if before.map(|value| value.band).unwrap_or_default() != after.band {
        write_scalar(map, WIRELESS, "band", after.band.as_str().map(owned_str));
    }
    if before.and_then(|value| value.bssid) != after.bssid {
        write_bytes(
            map,
            WIRELESS,
            "bssid",
            after.bssid.as_ref().map(|bytes| bytes.as_slice()),
        );
    }
    if before.and_then(|value| value.assigned_mac.as_ref()) != after.assigned_mac.as_ref() {
        write_pair(
            map,
            WIRELESS,
            "assigned-mac-address",
            MAC_TWIN,
            after.assigned_mac.as_ref().map(mac_value),
        );
    }
    if before.and_then(|value| value.mtu) != after.mtu {
        write_scalar(map, WIRELESS, "mtu", after.mtu.map(OwnedValue::from));
    }
}

fn diff_security(
    map: &mut RawSettings,
    before: Option<&WirelessSecurity>,
    after: Option<&WirelessSecurity>,
    edit: Option<&SecurityEdit>,
) {
    let Some(edit) = edit else {
        // No editor change: keep the part-1 behaviour so programmatic callers
        // that only edit the parsed model still work.
        diff_security_model(map, before, after);
        return;
    };

    if edit.mode == SecurityMode::Open {
        // Open: the whole section and the reference key are removed.
        map.remove(WIRELESS_SECURITY);
        remove_key(map, WIRELESS, WIRELESS_SECURITY_REF);
        return;
    }

    let before_flags = before.map_or(PskFlags::default(), |security| security.psk_flags);
    let after_flags = PskFlags {
        storage: edit.storage,
        extra: before_flags.extra,
    };

    // A new section always gets its `key-mgmt`; an existing one only when the
    // mode actually changed (WPA2 <-> WPA3 leaves everything else alone).
    if before.is_none() || security_mode(before) != edit.mode {
        write_string(
            map,
            WIRELESS_SECURITY,
            "key-mgmt",
            edit.mode.key_mgmt().as_ref().map(KeyMgmt::as_str),
        );
    }
    // Enterprise profiles keep their secrets in `802-1x`, not in a PSK.
    if edit.mode != SecurityMode::Enterprise {
        if before.is_none() || before_flags != after_flags {
            write_scalar(
                map,
                WIRELESS_SECURITY,
                "psk-flags",
                Some(OwnedValue::from(after_flags.to_bits())),
            );
        }
        // A system-owned password lives in the profile; a wallet one is stored
        // by the worker and "ask every time" keeps none.
        if edit.storage == PskStorage::System
            && let Some(psk) = &edit.new_psk
        {
            write_string(map, WIRELESS_SECURITY, "psk", Some(psk.expose()));
        }
    }
    // Adding security also points `802-11-wireless` at the new section.
    if before.is_none() {
        write_string(
            map,
            WIRELESS,
            WIRELESS_SECURITY_REF,
            Some(WIRELESS_SECURITY),
        );
    }
}

/// Diff the `802-1x` section of an enterprise profile.
///
/// The caller passes only editable sections; a read-only one is never diffed.
fn diff_eap(
    map: &mut RawSettings,
    before: Option<&EapSettings>,
    after: Option<&EapSettings>,
    new_password: Option<&Secret>,
) {
    let Some(after) = after else {
        if before.is_some() {
            map.remove(EAP_1X);
        }
        return;
    };

    let is_new = before.is_none();
    let method_changed = is_new || before.map(|eap| &eap.method) != Some(&after.method);
    if is_new || before.map(|eap| eap.method.as_str()) != Some(after.method.as_str()) {
        write_scalar(
            map,
            EAP_1X,
            "eap",
            Some(owned_string_list(&[after.method.as_str()])),
        );
    }
    if method_changed {
        match after.method.inner_setting() {
            Some((key, value)) => {
                write_string(map, EAP_1X, key, Some(value));
                // NM rejects `phase2-auth` and `phase2-autheap` together.
                let other = if key == "phase2-auth" {
                    "phase2-autheap"
                } else {
                    "phase2-auth"
                };
                remove_key(map, EAP_1X, other);
            }
            None => {
                remove_key(map, EAP_1X, "phase2-auth");
                remove_key(map, EAP_1X, "phase2-autheap");
            }
        }
    }
    if is_new || before.map(|eap| eap.identity.as_str()) != Some(after.identity.as_str()) {
        write_string(map, EAP_1X, "identity", Some(after.identity.as_str()));
    }
    if is_new
        || before.and_then(|eap| eap.anonymous_identity.as_deref())
            != after.anonymous_identity.as_deref()
    {
        write_string(
            map,
            EAP_1X,
            "anonymous-identity",
            after.anonymous_identity.as_deref(),
        );
    }
    if is_new
        || before.and_then(|eap| eap.domain_suffix_match.as_deref())
            != after.domain_suffix_match.as_deref()
    {
        write_string(
            map,
            EAP_1X,
            "domain-suffix-match",
            after.domain_suffix_match.as_deref(),
        );
    }
    if is_new || before.map(|eap| &eap.ca) != Some(&after.ca) {
        write_ca(map, &after.ca);
    }
    if is_new || before.map(|eap| eap.password_flags) != Some(after.password_flags) {
        write_scalar(
            map,
            EAP_1X,
            "password-flags",
            Some(OwnedValue::from(after.password_flags.to_bits())),
        );
    }
    if after.password_flags.storage == PskStorage::System
        && let Some(password) = new_password
    {
        write_string(map, EAP_1X, "password", Some(password.expose()));
    }
}

/// Write `ca-cert`/`system-ca-certs` for a CA choice, clearing the other mode.
fn write_ca(map: &mut RawSettings, ca: &CaMode) {
    match ca {
        CaMode::None => {
            remove_key(map, EAP_1X, "ca-cert");
            remove_key(map, EAP_1X, "system-ca-certs");
        }
        CaMode::System => {
            remove_key(map, EAP_1X, "ca-cert");
            write_scalar(map, EAP_1X, "system-ca-certs", Some(OwnedValue::from(true)));
        }
        CaMode::File(path) => {
            let mut value = format!("file://{path}").into_bytes();
            // NetworkManager stores `ca-cert` as a NUL-terminated byte array.
            value.push(0);
            write_bytes(map, EAP_1X, "ca-cert", Some(&value));
            remove_key(map, EAP_1X, "system-ca-certs");
        }
        // Unknown blobs and CA combinations are never rewritten.
        CaMode::Stored | CaMode::Other => {}
    }
}

/// Diff the security section when there is no editor input (part-1 behaviour).
fn diff_security_model(
    map: &mut RawSettings,
    before: Option<&WirelessSecurity>,
    after: Option<&WirelessSecurity>,
) {
    let before = before.cloned().unwrap_or_default();
    let after = after.cloned().unwrap_or_default();

    if before.key_mgmt != after.key_mgmt {
        write_string(
            map,
            WIRELESS_SECURITY,
            "key-mgmt",
            after.key_mgmt.as_ref().map(KeyMgmt::as_str),
        );
    }
    if before.psk_flags != after.psk_flags {
        let value = if after.psk_flags == PskFlags::default() {
            None
        } else {
            Some(OwnedValue::from(after.psk_flags.to_bits()))
        };
        write_scalar(map, WIRELESS_SECURITY, "psk-flags", value);
    }
}

fn diff_ethernet(
    map: &mut RawSettings,
    before: Option<&EthernetSettings>,
    after: Option<&EthernetSettings>,
) {
    let Some(after) = after else {
        for key in ["mtu", "assigned-mac-address", MAC_TWIN] {
            remove_key(map, ETHERNET, key);
        }
        return;
    };

    if before.and_then(|value| value.mtu) != after.mtu {
        write_scalar(map, ETHERNET, "mtu", after.mtu.map(OwnedValue::from));
    }
    if before.and_then(|value| value.assigned_mac.as_ref()) != after.assigned_mac.as_ref() {
        write_pair(
            map,
            ETHERNET,
            "assigned-mac-address",
            MAC_TWIN,
            after.assigned_mac.as_ref().map(mac_value),
        );
    }
}

fn diff_wireguard(
    map: &mut RawSettings,
    original: &RawSettings,
    before: Option<&WireguardSettings>,
    after: Option<&WireguardSettings>,
    secrets: Option<&WireguardSecretsEdit>,
) {
    let Some(after) = after else {
        for key in [
            "listen-port",
            "mtu",
            "fwmark",
            "peer-routes",
            "private-key-flags",
            "peers",
        ] {
            remove_key(map, WIREGUARD, key);
        }
        return;
    };

    if before.and_then(|value| value.listen_port) != after.listen_port {
        write_scalar(
            map,
            WIREGUARD,
            "listen-port",
            after
                .listen_port
                .map(|value| OwnedValue::from(u32::from(value))),
        );
    }
    if before.and_then(|value| value.mtu) != after.mtu {
        write_scalar(map, WIREGUARD, "mtu", after.mtu.map(OwnedValue::from));
    }
    if before.and_then(|value| value.fwmark) != after.fwmark {
        write_scalar(map, WIREGUARD, "fwmark", after.fwmark.map(OwnedValue::from));
    }
    if before.and_then(|value| value.peer_routes) != after.peer_routes {
        write_scalar(
            map,
            WIREGUARD,
            "peer-routes",
            after.peer_routes.map(OwnedValue::from),
        );
    }

    let private_key_flags_changed = before
        .map_or(PskFlags::default(), |value| value.private_key_flags)
        != after.private_key_flags;
    let new_private_key = secrets.and_then(|secrets| secrets.new_private_key.as_ref());
    // A new secret is written together with its `-flags`; a storage-only change
    // rewrites the flags on its own.
    if private_key_flags_changed || new_private_key.is_some() {
        write_scalar(
            map,
            WIREGUARD,
            "private-key-flags",
            Some(OwnedValue::from(after.private_key_flags.to_bits())),
        );
    }
    if let Some(key) = new_private_key
        && after.private_key_flags.storage != PskStorage::AskEveryTime
    {
        // "Ask every time" keeps no key: NetworkManager asks the agent on
        // activation instead.
        let secret = key.to_secret();
        write_string(map, WIREGUARD, "private-key", Some(secret.expose()));
    }

    let peer_secrets_changed = secrets.is_some_and(|secrets| {
        secrets
            .peer_psks
            .values()
            .any(|change| !matches!(change, PskChange::Unchanged))
    });
    if before.map(|value| value.peers.as_slice()) != Some(after.peers.as_slice())
        || peer_secrets_changed
    {
        let peers = rebuild_peers(original, after, secrets);
        write_scalar(map, WIREGUARD, "peers", Some(peers));
    }
}

/// Rebuild the whole `peers` array: for each peer, start from the original
/// dict with the same `public-key` so unknown keys survive, then overwrite the
/// keys nmrui models and apply the peer's preshared-key change.
fn rebuild_peers(
    original: &RawSettings,
    after: &WireguardSettings,
    secrets: Option<&WireguardSecretsEdit>,
) -> OwnedValue {
    let originals = original
        .get(WIREGUARD)
        .and_then(|section| section.get("peers"))
        .and_then(decode::<Vec<HashMap<String, OwnedValue>>>)
        .unwrap_or_default();

    let mut rows: Vec<HashMap<String, Value<'static>>> = after
        .peers
        .iter()
        .map(|peer| {
            let public_key = peer.public_key.to_base64();
            let existing = originals.iter().find(|row| {
                row.get("public-key").and_then(decode::<String>) == Some(public_key.clone())
            });
            let mut row: HashMap<String, Value<'static>> = existing
                .map(|existing| {
                    existing
                        .iter()
                        .map(|(key, value)| (key.clone(), Value::from(value.clone())))
                        .collect()
                })
                .unwrap_or_default();
            row.insert("public-key".to_owned(), Value::from(public_key.clone()));
            row.insert(
                "allowed-ips".to_owned(),
                Value::from(
                    peer.allowed_ips
                        .iter()
                        .map(IpNet::to_string)
                        .collect::<Vec<_>>(),
                ),
            );
            match &peer.endpoint {
                Some(endpoint) => {
                    row.insert("endpoint".to_owned(), Value::from(endpoint.clone()));
                }
                None => {
                    row.remove("endpoint");
                }
            }
            match peer.persistent_keepalive {
                Some(keepalive) => {
                    row.insert(
                        "persistent-keepalive".to_owned(),
                        Value::from(u32::from(keepalive)),
                    );
                }
                None => {
                    row.remove("persistent-keepalive");
                }
            }
            let change = secrets.and_then(|secrets| secrets.peer_psks.get(&public_key));
            row.insert(
                "preshared-key-flags".to_owned(),
                Value::from(peer.preshared_key_flags.to_bits()),
            );
            match change {
                Some(PskChange::Set(psk))
                    if peer.preshared_key_flags.storage != PskStorage::AskEveryTime =>
                {
                    row.insert(
                        "preshared-key".to_owned(),
                        Value::from(psk.expose().to_owned()),
                    );
                }
                Some(PskChange::Set(_)) => {
                    // Ask every time: flags say so, no key in the profile.
                    row.remove("preshared-key");
                }
                Some(PskChange::Unchanged) | None => {}
            }
            row
        })
        .collect();

    // Peers nmrui could not parse are not editable, but they must survive a
    // rewrite of the whole array. Append their original dicts unchanged.
    rows.extend(after.unparsed_peers.iter().map(|row| {
        row.iter()
            .map(|(key, value)| (key.clone(), Value::from(value.clone())))
            .collect()
    }));

    owned(rows)
}

/// Rewrite the OpenVPN `vpn.data` map, preserving keys nmrui does not model.
fn diff_vpn(
    map: &mut RawSettings,
    original: &RawSettings,
    before: Option<&OpenVpnSettings>,
    after: Option<&OpenVpnSettings>,
    secrets: Option<&OpenVpnSecretsEdit>,
) {
    let (Some(before), Some(after)) = (before, after) else {
        return;
    };

    // Never replace a `vpn.data` map nmrui cannot decode: writing an empty map
    // over it would lose every plugin setting, including the fields this
    // editor does not model.
    let Some(mut data) = original
        .get(VPN)
        .and_then(|section| section.get("data"))
        .and_then(decode::<HashMap<String, String>>)
    else {
        return;
    };

    if before.connection_type != after.connection_type {
        data.insert(
            "connection-type".to_owned(),
            after.connection_type.as_str().to_owned(),
        );
    }
    if before.remote != after.remote {
        write_data(&mut data, "remote", &after.remote);
    }
    if before.proto_tcp != after.proto_tcp {
        write_data(
            &mut data,
            "proto-tcp",
            if after.proto_tcp { "yes" } else { "" },
        );
    }
    if before.dev != after.dev {
        data.insert("dev".to_owned(), after.dev.as_str().to_owned());
    }
    if before.username != after.username {
        write_data(
            &mut data,
            "username",
            after.username.as_deref().unwrap_or(""),
        );
    }
    let new_password = secrets.and_then(|secrets| secrets.password.as_ref());
    if before.password_flags != after.password_flags || new_password.is_some() {
        data.insert(
            "password-flags".to_owned(),
            after.password_flags.as_str().to_owned(),
        );
    }
    if before.ca != after.ca {
        write_data(&mut data, "ca", after.ca.as_deref().unwrap_or(""));
    }
    if before.cert != after.cert {
        write_data(&mut data, "cert", after.cert.as_deref().unwrap_or(""));
    }
    if before.key != after.key {
        write_data(&mut data, "key", after.key.as_deref().unwrap_or(""));
    }
    if before.ta != after.ta {
        write_data(&mut data, "ta", after.ta.as_deref().unwrap_or(""));
    }
    if after.ta.is_none() {
        // A profile without a TLS auth key has no meaningful direction.
        if before.ta_dir.is_some() {
            data.remove("ta-dir");
        }
    } else if before.ta_dir != after.ta_dir {
        write_data(
            &mut data,
            "ta-dir",
            after.ta_dir.as_ref().map(|dir| dir.as_str()).unwrap_or(""),
        );
    }
    if before.cipher != after.cipher {
        write_data(&mut data, "cipher", after.cipher.as_deref().unwrap_or(""));
    }
    if before.auth != after.auth {
        write_data(&mut data, "auth", after.auth.as_deref().unwrap_or(""));
    }
    if before.remote_cert_tls != after.remote_cert_tls {
        write_data(
            &mut data,
            "remote-cert-tls",
            after
                .remote_cert_tls
                .as_ref()
                .map(OpenVpnRemoteCertTls::as_str)
                .unwrap_or(""),
        );
    }

    map.entry(VPN.to_owned())
        .or_default()
        .insert("data".to_owned(), owned(data));

    // A system-owned password lives in the profile; wallet and "ask" only
    // change the flags and leave the secret to the agent.
    if let Some(password) = new_password
        && after.password_flags == PskStorage::System
    {
        let mut secrets_map = map
            .get(VPN)
            .and_then(|section| section.get("secrets"))
            .and_then(decode::<HashMap<String, String>>)
            .unwrap_or_default();
        secrets_map.insert("password".to_owned(), password.expose().to_owned());
        map.entry(VPN.to_owned())
            .or_default()
            .insert("secrets".to_owned(), owned(secrets_map));
    }
}

/// Write a `vpn.data` string, removing the key when the value is empty.
fn write_data(data: &mut HashMap<String, String>, key: &str, value: &str) {
    if value.trim().is_empty() {
        data.remove(key);
    } else {
        data.insert(key.to_owned(), value.to_owned());
    }
}

/// The settings in `map` that carry a secret and so may need
/// [`merge_current_secrets`] before an `Update`.
///
/// Usually a setting is listed only when the map actually writes one of its
/// secrets: NetworkManager replaces a setting's secrets only when the update
/// map contains one. The `802-1x` section is listed whenever it is present so
/// an edit that writes only `identity` (or another non-secret key) still brings
/// the stored password along.
#[must_use]
pub fn settings_with_secrets(map: &RawSettings) -> Vec<&'static str> {
    let mut settings = Vec::new();
    if let Some(section) = map.get(WIREGUARD)
        && (section.contains_key("private-key") || peers_carry_preshared_key(section))
    {
        settings.push(WIREGUARD);
    }
    if map
        .get(WIRELESS_SECURITY)
        .is_some_and(|section| section.contains_key("psk"))
    {
        settings.push(WIRELESS_SECURITY);
    }
    // Editing any `802-1x` field can carry a secret into `Update`, so always
    // merge the section's stored secrets before writing it.
    if map.contains_key(EAP_1X) {
        settings.push(EAP_1X);
    }
    if map.get(VPN).is_some_and(|section| {
        section
            .get("secrets")
            .and_then(decode::<HashMap<String, String>>)
            .is_some_and(|secrets| !secrets.is_empty())
    }) {
        settings.push(VPN);
    }
    settings
}

/// Merge the secrets NetworkManager currently holds for `setting` back into an
/// update `map`.
///
/// NetworkManager replaces *all* of a setting's secrets when an `Update` map
/// carries any secret for that setting. So when the editor writes a new secret
/// (a WireGuard private key or peer preshared key, a Wi-Fi PSK, or an OpenVPN
/// password), the other secrets of that setting have to be read with
/// `GetSecrets` and copied into the map here, unless the map already writes
/// them. `current` is the
/// [`GetSecrets`](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.Settings.Connection.html)
/// reply, keyed by setting name.
pub fn merge_current_secrets(map: &mut RawSettings, setting: &str, current: &RawSettings) {
    let Some(current_section) = current.get(setting) else {
        return;
    };
    let Some(map_section) = map.get_mut(setting) else {
        return;
    };
    match setting {
        WIREGUARD => {
            if !map_section.contains_key("private-key") && !peers_carry_preshared_key(map_section) {
                return;
            }
            if !map_section.contains_key("private-key")
                && let Some(private_key) = current_section.get("private-key")
            {
                map_section.insert("private-key".to_owned(), private_key.clone());
            }
            merge_peer_preshared_keys(map_section, current_section);
        }
        WIRELESS_SECURITY => {
            if !map_section.contains_key("psk") {
                return;
            }
            if let Some(psk) = current_section.get("psk") {
                map_section
                    .entry("psk".to_owned())
                    .or_insert_with(|| psk.clone());
            }
        }
        EAP_1X => {
            // `Update` replaces every secret of a setting. Keep a stored
            // secret only when its flag still says system-owned (0): an
            // agent-owned (1), not-saved (2) or not-required (4) secret must
            // not be written back, including one the map already carries.
            for key in EAP_SECRET_KEYS {
                let flags_key = format!("{key}-flags");
                let flags = map_section
                    .get(&flags_key)
                    .and_then(decode::<u32>)
                    .unwrap_or(0);
                if flags != 0 {
                    map_section.remove(key);
                    continue;
                }
                if !map_section.contains_key(key)
                    && let Some(value) = current_section.get(key)
                {
                    map_section.insert(key.to_owned(), value.clone());
                }
            }
        }
        VPN => {
            let Some(mut map_secrets) = map_section
                .get("secrets")
                .and_then(decode::<HashMap<String, String>>)
            else {
                return;
            };
            if map_secrets.is_empty() {
                return;
            }
            let Some(current_secrets) = current_section
                .get("secrets")
                .and_then(decode::<HashMap<String, String>>)
            else {
                return;
            };
            for (key, value) in current_secrets {
                map_secrets.entry(key).or_insert(value);
            }
            map_section.insert("secrets".to_owned(), owned(map_secrets));
        }
        _ => {}
    }
}

/// Whether any peer dict in a `wireguard` section carries a `preshared-key`.
fn peers_carry_preshared_key(section: &HashMap<String, OwnedValue>) -> bool {
    section
        .get("peers")
        .and_then(decode::<Vec<HashMap<String, OwnedValue>>>)
        .is_some_and(|peers| peers.iter().any(|peer| peer.contains_key("preshared-key")))
}

/// Copy the current preshared key into every map peer that lacks one, matching
/// peers by `public-key`.
fn merge_peer_preshared_keys(
    map_section: &mut HashMap<String, OwnedValue>,
    current_section: &HashMap<String, OwnedValue>,
) {
    let current_peers = current_section
        .get("peers")
        .and_then(decode::<Vec<HashMap<String, OwnedValue>>>)
        .unwrap_or_default();
    let Some(mut map_peers) = map_section
        .get("peers")
        .and_then(decode::<Vec<HashMap<String, OwnedValue>>>)
    else {
        return;
    };
    for peer in &mut map_peers {
        if peer.contains_key("preshared-key") {
            continue;
        }
        let Some(public_key) = peer.get("public-key").and_then(decode::<String>) else {
            continue;
        };
        let Some(current_peer) = current_peers.iter().find(|row| {
            row.get("public-key").and_then(decode::<String>).as_deref() == Some(public_key.as_str())
        }) else {
            continue;
        };
        if let Some(psk) = current_peer.get("preshared-key") {
            peer.insert("preshared-key".to_owned(), psk.clone());
        }
    }
    map_section.insert("peers".to_owned(), owned(map_peers));
}

fn diff_ip<A: IpFamily>(
    map: &mut RawSettings,
    name: &str,
    before: &IpSettings<A>,
    after: &IpSettings<A>,
) {
    if before.method != after.method {
        write_string(map, name, "method", Some(after.method.as_str()));
    }
    if before.addresses != after.addresses {
        let value = if after.addresses.is_empty() {
            None
        } else {
            Some(address_data(&after.addresses))
        };
        write_pair(map, name, "address-data", "addresses", value);
    }
    if before.gateway != after.gateway {
        write_string(map, name, "gateway", after.gateway.as_deref());
    }
    if before.dns != after.dns {
        let value = if after.dns.is_empty() {
            None
        } else {
            Some(owned(after.dns.clone()))
        };
        write_pair(map, name, "dns-data", "dns", value);
    }
    if before.dns_search != after.dns_search {
        let value = if after.dns_search.is_empty() {
            None
        } else {
            Some(owned(after.dns_search.clone()))
        };
        write_scalar(map, name, "dns-search", value);
    }
    if before.routes != after.routes {
        let value = if after.routes.is_empty() {
            None
        } else {
            Some(route_data(&after.routes))
        };
        write_pair(map, name, "route-data", "routes", value);
    }
    if before.route_table != after.route_table {
        write_scalar(
            map,
            name,
            "route-table",
            after.route_table.map(OwnedValue::from),
        );
    }
    if before.ignore_auto_dns != after.ignore_auto_dns {
        write_scalar(
            map,
            name,
            "ignore-auto-dns",
            after.ignore_auto_dns.map(OwnedValue::from),
        );
    }
}

fn write_scalar(map: &mut RawSettings, section: &str, key: &str, value: Option<OwnedValue>) {
    match value {
        Some(value) => {
            map.entry(section.to_owned())
                .or_default()
                .insert(key.to_owned(), value);
        }
        None => remove_key(map, section, key),
    }
}

fn remove_key(map: &mut RawSettings, section: &str, key: &str) {
    if let Some(section) = map.get_mut(section) {
        section.remove(key);
    }
}

/// Write the current key and drop its deprecated twin.
fn write_pair(
    map: &mut RawSettings,
    section: &str,
    key: &str,
    deprecated: &str,
    value: Option<OwnedValue>,
) {
    write_scalar(map, section, key, value);
    remove_key(map, section, deprecated);
}

fn write_string(map: &mut RawSettings, section: &str, key: &str, value: Option<&str>) {
    write_scalar(map, section, key, value.map(owned_str));
}

fn write_bytes(map: &mut RawSettings, section: &str, key: &str, value: Option<&[u8]>) {
    write_scalar(map, section, key, value.map(|bytes| owned(bytes.to_vec())));
}

fn owned_str(value: &str) -> OwnedValue {
    OwnedValue::from(Str::from(value))
}

fn owned_string_list(values: &[&str]) -> OwnedValue {
    let values: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
    OwnedValue::try_from(Value::from(values)).expect("string array")
}

fn owned<T>(value: T) -> OwnedValue
where
    Value<'static>: From<T>,
{
    OwnedValue::try_from(Value::from(value)).expect("value is representable as an owned value")
}

fn mac_value(mac: &MacSetting) -> OwnedValue {
    owned_str(&mac.as_str())
}

/// `address-data`: `aa{sv}` with `address` (`s`) and `prefix` (`u`).
fn address_data<A: IpFamily>(addresses: &[IpAddress<A>]) -> OwnedValue {
    let rows: Vec<HashMap<String, Value<'static>>> = addresses
        .iter()
        .map(|entry| {
            let mut row = HashMap::new();
            row.insert("address".to_owned(), Value::from(entry.address.to_string()));
            row.insert("prefix".to_owned(), Value::from(u32::from(entry.prefix)));
            row
        })
        .collect();
    owned(rows)
}

/// `route-data`: `aa{sv}` with `dest`, `prefix`, `next-hop` and `metric`.
fn route_data<A: IpFamily>(routes: &[IpRoute<A>]) -> OwnedValue {
    let rows: Vec<HashMap<String, Value<'static>>> = routes
        .iter()
        .map(|route| {
            let mut row = HashMap::new();
            row.insert("dest".to_owned(), Value::from(route.dest.to_string()));
            row.insert("prefix".to_owned(), Value::from(u32::from(route.prefix)));
            if let Some(next_hop) = route.next_hop {
                row.insert("next-hop".to_owned(), Value::from(next_hop.to_string()));
            }
            if let Some(metric) = route.metric {
                row.insert("metric".to_owned(), Value::from(metric));
            }
            row
        })
        .collect();
    owned(rows)
}

/// Parse a colon- or hyphen-separated MAC address.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let groups: Vec<&str> = text.split([':', '-']).collect();
    if groups.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (index, group) in groups.iter().enumerate() {
        if group.len() != 2 {
            return None;
        }
        bytes[index] = u8::from_str_radix(group, 16).ok()?;
    }
    Some(bytes)
}

fn format_mac(bytes: &[u8; 6]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::{Band, MacSetting, PskFlags, PskStorage, format_mac, parse_mac};

    #[test]
    fn mac_parsing_accepts_separators_and_rejects_garbage() {
        assert_eq!(parse_mac("02:00:00:00:00:01"), Some([2, 0, 0, 0, 0, 1]));
        assert_eq!(parse_mac("02-00-00-00-00-01"), Some([2, 0, 0, 0, 0, 1]));
        assert_eq!(parse_mac("02:00:00:00:00"), None);
        assert_eq!(parse_mac("02:00:00:00:00:0"), None);
        assert_eq!(parse_mac("zz:00:00:00:00:01"), None);
        assert_eq!(format_mac(&[2, 0, 0, 0, 0, 1]), "02:00:00:00:00:01");
    }

    #[test]
    fn mac_settings_round_trip() {
        for value in ["preserve", "permanent", "random", "stable"] {
            assert!(MacSetting::parse(value).is_valid());
            assert_eq!(MacSetting::parse(value).as_str(), value);
        }
        let address = MacSetting::parse("02:00:00:00:00:01");
        assert_eq!(address.as_str(), "02:00:00:00:00:01");
        assert!(!MacSetting::parse("nonsense").is_valid());
    }

    #[test]
    fn band_strings_round_trip() {
        assert_eq!(Band::parse("a"), Band::A);
        assert_eq!(Band::parse("bg"), Band::Bg);
        assert_eq!(Band::parse(""), Band::None);
        assert_eq!(Band::A.as_str(), Some("a"));
        assert_eq!(Band::None.as_str(), None);
    }

    #[test]
    fn psk_flags_preserve_extra_bits() {
        assert_eq!(PskFlags::from_bits(0).storage, PskStorage::System);
        assert_eq!(PskFlags::from_bits(1).storage, PskStorage::Wallet);
        assert_eq!(PskFlags::from_bits(2).storage, PskStorage::AskEveryTime);
        assert_eq!(PskFlags::from_bits(5).storage, PskStorage::Wallet);
        assert_eq!(PskFlags::from_bits(5).extra, 4);
        for bits in [0, 1, 2, 4, 5, 6] {
            assert_eq!(PskFlags::from_bits(bits).to_bits(), bits);
        }
    }
}
