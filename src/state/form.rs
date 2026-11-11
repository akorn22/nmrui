//! Typestate form backing the saved-profile editor.
//!
//! The form is either navigating between fields ([`Form<Navigate>`]) or editing
//! one text field ([`Form<EditField>`]).  The two states are distinct types, so
//! a text buffer can never exist without the field it belongs to, and every
//! transition that leaves edit mode consumes the buffer.
//!
//! A [`Form`] only carries display values.  [`Form::settings`] turns them back
//! into a [`ProfileSettings`] and reports per-field parse errors; the caller
//! then runs [`profile::validate`] before [`profile::edit_to_map`], so there is
//! no path from the form to a settings map that skips validation.

use std::{
    collections::HashMap,
    fmt::{self, Display},
    str::FromStr,
};

use tui_input::{Input, InputRequest};
use uuid::Uuid;

use crate::action::{ConnectAfterCreate, Secret, WalletChange};
use crate::nm::profile::{
    self, Band, CaMode, EapMethod, EapSection, EapSettings, IpAddress, IpMethod, IpNet, IpRoute,
    IpSettings, MacSetting, NewProfileKind, NonEapInner, OpenVpnConnectionType, OpenVpnDev,
    OpenVpnRemoteCertTls, OpenVpnSecretsEdit, OpenVpnTaDir, PeapInner, ProfileSettings, PskChange,
    PskFlags, PskStorage, RawSettings, RedactedSettings, SecurityEdit, SecurityMode, TtlsEapInner,
    TtlsInner, ValidProfile, WireguardKey, WireguardPeer, WireguardPrivateKey,
    WireguardSecretsEdit,
};
use crate::nm::wgquick::WgImport;
use crate::state::connect::SecretInput;
use crate::state::mode::{Browse, Mode};

/// Shown for the read-only public-key row until a new private key is entered.
pub const HIDDEN_PUBLIC_KEY: &str = "(hidden; set a new private key to see it)";

/// A section heading in the form.  Sections are only built for settings the
/// profile actually has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    General,
    OpenVpn,
    Wifi,
    Security,
    Eap,
    Ethernet,
    Wireguard,
    /// One WireGuard peer, numbered from zero.
    Peer(usize),
    Ipv4,
    Ipv6,
}

impl Section {
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::General => "General".to_owned(),
            Self::OpenVpn => "OpenVPN".to_owned(),
            Self::Wifi => "Wi-Fi".to_owned(),
            Self::Security => "Security".to_owned(),
            Self::Eap => "802.1X".to_owned(),
            Self::Ethernet => "Ethernet".to_owned(),
            Self::Wireguard => "WireGuard".to_owned(),
            Self::Peer(index) => format!("Peer {}", index + 1),
            Self::Ipv4 => "IPv4".to_owned(),
            Self::Ipv6 => "IPv6".to_owned(),
        }
    }
}

/// A field within one WireGuard peer section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerField {
    PublicKey,
    Endpoint,
    AllowedIps,
    Keepalive,
    PresharedKey,
}

impl PeerField {
    /// The settings key a validation error uses for this field.
    #[must_use]
    pub fn settings_key(self) -> &'static str {
        match self {
            Self::PublicKey => "public-key",
            Self::Endpoint => "endpoint",
            Self::AllowedIps => "allowed-ips",
            Self::Keepalive => "persistent-keepalive",
            Self::PresharedKey => "preshared-key",
        }
    }

    /// Map a settings key back to its peer field.
    #[must_use]
    pub fn from_settings_key(key: &str) -> Option<Self> {
        Some(match key {
            "public-key" => Self::PublicKey,
            "endpoint" => Self::Endpoint,
            "allowed-ips" => Self::AllowedIps,
            "persistent-keepalive" => Self::Keepalive,
            "preshared-key" => Self::PresharedKey,
            _ => return None,
        })
    }
}

/// One editable or read-only value in the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKey {
    ConnectionId,
    InterfaceName,
    Autoconnect,
    AutoconnectPriority,
    OpenVpnConnectionType,
    OpenVpnRemote,
    OpenVpnProtoTcp,
    OpenVpnDev,
    OpenVpnUsername,
    OpenVpnPassword,
    OpenVpnPasswordStorage,
    OpenVpnCa,
    OpenVpnCert,
    OpenVpnKey,
    OpenVpnTa,
    OpenVpnTaDir,
    OpenVpnCipher,
    OpenVpnAuth,
    OpenVpnRemoteCertTls,
    /// A note shown when `vpn.data` cannot be decoded.
    OpenVpnDataNote,
    WifiSsid,
    WifiHidden,
    WifiBand,
    WifiBssid,
    WifiMac,
    WifiMtu,
    SecurityKeyMgmt,
    SecurityPassword,
    SecurityStorage,
    SecurityEapMethod,
    SecurityPhase2,
    SecurityIdentity,
    SecurityAnonymousIdentity,
    SecurityCa,
    SecurityCaFile,
    SecurityDomainSuffixMatch,
    SecurityDomainMatch,
    SecurityAltSubjectMatches,
    SecurityNoCaWarning,
    SecuritySystemDomainWarning,
    SecurityEapStorage,
    SecurityEapStorageNote,
    SecurityEapNote,
    SecurityEapPassword,
    EthernetMtu,
    EthernetMac,
    WireguardPrivateKey,
    WireguardPublicKey,
    WireguardListenPort,
    WireguardMtu,
    WireguardFwmark,
    WireguardPeerRoutes,
    /// A field of the peer at this index.
    Peer(usize, PeerField),
    /// A read-only row for an unparsable peer at this index.
    UnparsedPeer(usize),
    Ipv4Method,
    Ipv4Addresses,
    Ipv4Gateway,
    Ipv4Dns,
    Ipv4Search,
    Ipv4Routes,
    Ipv4RouteTable,
    Ipv4IgnoreAutoDns,
    Ipv6Method,
    Ipv6Addresses,
    Ipv6Gateway,
    Ipv6Dns,
    Ipv6Search,
    Ipv6Routes,
    Ipv6RouteTable,
    Ipv6IgnoreAutoDns,
}

impl FieldKey {
    /// The settings key a validation error uses for this field.
    #[must_use]
    pub fn settings_key(self) -> String {
        match self {
            Self::ConnectionId => "connection.id".to_owned(),
            Self::InterfaceName => "connection.interface-name".to_owned(),
            Self::Autoconnect => "connection.autoconnect".to_owned(),
            Self::AutoconnectPriority => "connection.autoconnect-priority".to_owned(),
            Self::OpenVpnConnectionType => "vpn.data.connection-type".to_owned(),
            Self::OpenVpnRemote => "vpn.data.remote".to_owned(),
            Self::OpenVpnProtoTcp => "vpn.data.proto-tcp".to_owned(),
            Self::OpenVpnDev => "vpn.data.dev".to_owned(),
            Self::OpenVpnUsername => "vpn.data.username".to_owned(),
            Self::OpenVpnPassword => "vpn.data.password".to_owned(),
            Self::OpenVpnPasswordStorage => "vpn.data.password-flags".to_owned(),
            Self::OpenVpnCa => "vpn.data.ca".to_owned(),
            Self::OpenVpnCert => "vpn.data.cert".to_owned(),
            Self::OpenVpnKey => "vpn.data.key".to_owned(),
            Self::OpenVpnTa => "vpn.data.ta".to_owned(),
            Self::OpenVpnTaDir => "vpn.data.ta-dir".to_owned(),
            Self::OpenVpnCipher => "vpn.data.cipher".to_owned(),
            Self::OpenVpnAuth => "vpn.data.auth".to_owned(),
            Self::OpenVpnRemoteCertTls => "vpn.data.remote-cert-tls".to_owned(),
            Self::OpenVpnDataNote => "vpn.data".to_owned(),
            Self::WifiSsid => "802-11-wireless.ssid".to_owned(),
            Self::WifiHidden => "802-11-wireless.hidden".to_owned(),
            Self::WifiBand => "802-11-wireless.band".to_owned(),
            Self::WifiBssid => "802-11-wireless.bssid".to_owned(),
            Self::WifiMac => "802-11-wireless.assigned-mac-address".to_owned(),
            Self::WifiMtu => "802-11-wireless.mtu".to_owned(),
            Self::SecurityKeyMgmt => "802-11-wireless-security.key-mgmt".to_owned(),
            Self::SecurityPassword => "802-11-wireless-security.psk".to_owned(),
            Self::SecurityStorage => "802-11-wireless-security.psk-flags".to_owned(),
            Self::SecurityEapMethod => "802-1x.eap".to_owned(),
            Self::SecurityPhase2 => "802-1x.phase2-auth".to_owned(),
            Self::SecurityIdentity => "802-1x.identity".to_owned(),
            Self::SecurityAnonymousIdentity => "802-1x.anonymous-identity".to_owned(),
            Self::SecurityCa => "802-1x.ca-cert".to_owned(),
            Self::SecurityCaFile => "802-1x.ca-cert".to_owned(),
            Self::SecurityDomainSuffixMatch => "802-1x.domain-suffix-match".to_owned(),
            Self::SecurityDomainMatch => "802-1x.domain-match".to_owned(),
            Self::SecurityAltSubjectMatches => "802-1x.altsubject-matches".to_owned(),
            Self::SecurityNoCaWarning => "802-1x.ca-warning".to_owned(),
            Self::SecuritySystemDomainWarning => "802-1x.domain-warning".to_owned(),
            Self::SecurityEapStorage => "802-1x.password-flags".to_owned(),
            Self::SecurityEapStorageNote => "802-1x.password-flags-note".to_owned(),
            Self::SecurityEapNote => "802-1x.note".to_owned(),
            Self::SecurityEapPassword => "802-1x.password".to_owned(),
            Self::EthernetMtu => "802-3-ethernet.mtu".to_owned(),
            Self::EthernetMac => "802-3-ethernet.assigned-mac-address".to_owned(),
            Self::WireguardPrivateKey => "wireguard.private-key".to_owned(),
            Self::WireguardPublicKey => "wireguard.public-key".to_owned(),
            Self::WireguardListenPort => "wireguard.listen-port".to_owned(),
            Self::WireguardMtu => "wireguard.mtu".to_owned(),
            Self::WireguardFwmark => "wireguard.fwmark".to_owned(),
            Self::WireguardPeerRoutes => "wireguard.peer-routes".to_owned(),
            Self::Peer(index, field) => {
                format!("wireguard.peers.{index}.{}", field.settings_key())
            }
            Self::UnparsedPeer(index) => format!("wireguard.peers.{index}.unparsed"),
            Self::Ipv4Method => "ipv4.method".to_owned(),
            Self::Ipv4Addresses => "ipv4.addresses".to_owned(),
            Self::Ipv4Gateway => "ipv4.gateway".to_owned(),
            Self::Ipv4Dns => "ipv4.dns".to_owned(),
            Self::Ipv4Search => "ipv4.dns-search".to_owned(),
            Self::Ipv4Routes => "ipv4.routes".to_owned(),
            Self::Ipv4RouteTable => "ipv4.route-table".to_owned(),
            Self::Ipv4IgnoreAutoDns => "ipv4.ignore-auto-dns".to_owned(),
            Self::Ipv6Method => "ipv6.method".to_owned(),
            Self::Ipv6Addresses => "ipv6.addresses".to_owned(),
            Self::Ipv6Gateway => "ipv6.gateway".to_owned(),
            Self::Ipv6Dns => "ipv6.dns".to_owned(),
            Self::Ipv6Search => "ipv6.dns-search".to_owned(),
            Self::Ipv6Routes => "ipv6.routes".to_owned(),
            Self::Ipv6RouteTable => "ipv6.route-table".to_owned(),
            Self::Ipv6IgnoreAutoDns => "ipv6.ignore-auto-dns".to_owned(),
        }
    }

    /// Map a validation error's settings key back to its form field.
    #[must_use]
    pub fn from_settings_key(key: &str) -> Option<Self> {
        if let Some(rest) = key.strip_prefix("wireguard.peers.") {
            let (index, field) = rest.split_once('.')?;
            let index = index.parse().ok()?;
            let field = PeerField::from_settings_key(field)?;
            return Some(Self::Peer(index, field));
        }
        Some(match key {
            "connection.id" => Self::ConnectionId,
            "connection.interface-name" => Self::InterfaceName,
            "connection.autoconnect" => Self::Autoconnect,
            "connection.autoconnect-priority" => Self::AutoconnectPriority,
            "vpn.data.connection-type" => Self::OpenVpnConnectionType,
            "vpn.data.remote" => Self::OpenVpnRemote,
            "vpn.data.proto-tcp" => Self::OpenVpnProtoTcp,
            "vpn.data.dev" => Self::OpenVpnDev,
            "vpn.data.username" => Self::OpenVpnUsername,
            "vpn.data.password" => Self::OpenVpnPassword,
            "vpn.data.password-flags" => Self::OpenVpnPasswordStorage,
            "vpn.data.ca" => Self::OpenVpnCa,
            "vpn.data.cert" => Self::OpenVpnCert,
            "vpn.data.key" => Self::OpenVpnKey,
            "vpn.data.ta" => Self::OpenVpnTa,
            "vpn.data.ta-dir" => Self::OpenVpnTaDir,
            "vpn.data.cipher" => Self::OpenVpnCipher,
            "vpn.data.auth" => Self::OpenVpnAuth,
            "vpn.data.remote-cert-tls" => Self::OpenVpnRemoteCertTls,
            "802-11-wireless.ssid" => Self::WifiSsid,
            "802-11-wireless.hidden" => Self::WifiHidden,
            "802-11-wireless.band" => Self::WifiBand,
            "802-11-wireless.bssid" => Self::WifiBssid,
            "802-11-wireless.assigned-mac-address" => Self::WifiMac,
            "802-11-wireless.mtu" => Self::WifiMtu,
            "802-11-wireless-security.key-mgmt" => Self::SecurityKeyMgmt,
            "802-11-wireless-security.psk" => Self::SecurityPassword,
            "802-11-wireless-security.psk-flags" => Self::SecurityStorage,
            "802-1x.eap" => Self::SecurityEapMethod,
            "802-1x.phase2-auth" => Self::SecurityPhase2,
            "802-1x.identity" => Self::SecurityIdentity,
            "802-1x.anonymous-identity" => Self::SecurityAnonymousIdentity,
            "802-1x.domain-suffix-match" => Self::SecurityDomainSuffixMatch,
            "802-1x.ca-cert" => Self::SecurityCaFile,
            "802-1x.password" => Self::SecurityEapPassword,
            "802-3-ethernet.mtu" => Self::EthernetMtu,
            "802-3-ethernet.assigned-mac-address" => Self::EthernetMac,
            "wireguard.private-key" => Self::WireguardPrivateKey,
            "wireguard.public-key" => Self::WireguardPublicKey,
            "wireguard.listen-port" => Self::WireguardListenPort,
            "wireguard.mtu" => Self::WireguardMtu,
            "wireguard.fwmark" => Self::WireguardFwmark,
            "wireguard.peer-routes" => Self::WireguardPeerRoutes,
            "ipv4.method" => Self::Ipv4Method,
            "ipv4.addresses" => Self::Ipv4Addresses,
            "ipv4.gateway" => Self::Ipv4Gateway,
            "ipv4.dns" => Self::Ipv4Dns,
            "ipv4.dns-search" => Self::Ipv4Search,
            "ipv4.routes" => Self::Ipv4Routes,
            "ipv4.route-table" => Self::Ipv4RouteTable,
            "ipv4.ignore-auto-dns" => Self::Ipv4IgnoreAutoDns,
            "ipv6.method" => Self::Ipv6Method,
            "ipv6.addresses" => Self::Ipv6Addresses,
            "ipv6.gateway" => Self::Ipv6Gateway,
            "ipv6.dns" => Self::Ipv6Dns,
            "ipv6.dns-search" => Self::Ipv6Search,
            "ipv6.routes" => Self::Ipv6Routes,
            "ipv6.route-table" => Self::Ipv6RouteTable,
            "ipv6.ignore-auto-dns" => Self::Ipv6IgnoreAutoDns,
            _ => return None,
        })
    }
}

/// A per-field error produced while building or validating the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormError {
    pub key: FieldKey,
    pub message: String,
}

impl FormError {
    #[must_use]
    pub fn new(key: FieldKey, message: impl Into<String>) -> Self {
        Self {
            key,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Choice {
    label: String,
    value: String,
}

impl Choice {
    fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldKind {
    Text,
    Secret,
    Toggle,
    Choice(Vec<Choice>),
    ReadOnly,
}

#[derive(Debug, Clone)]
enum FieldValue {
    Text(String),
    Secret(Option<Secret>),
    Toggle(bool),
    Choice(usize),
    ReadOnly(String),
}

impl PartialEq for FieldValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Text(left), Self::Text(right))
            | (Self::ReadOnly(left), Self::ReadOnly(right)) => left == right,
            // A secret is only compared by presence: two secrets never compare
            // equal by content, and the initial value is always `None`.
            (Self::Secret(left), Self::Secret(right)) => left.is_some() == right.is_some(),
            (Self::Toggle(left), Self::Toggle(right)) => left == right,
            (Self::Choice(left), Self::Choice(right)) => left == right,
            _ => false,
        }
    }
}

/// One row in the form.
#[derive(Debug, Clone)]
pub struct Field {
    key: FieldKey,
    label: String,
    section: Section,
    kind: FieldKind,
    value: FieldValue,
    initial: FieldValue,
    error: Option<String>,
    /// Placeholder shown while an empty value would be blank.
    hint: Option<String>,
}

impl Field {
    fn text(key: FieldKey, label: &str, section: Section, value: String) -> Self {
        Self {
            key,
            label: label.to_owned(),
            section,
            kind: FieldKind::Text,
            initial: FieldValue::Text(value.clone()),
            value: FieldValue::Text(value),
            error: None,
            hint: None,
        }
    }

    fn toggle(key: FieldKey, label: &str, section: Section, value: bool) -> Self {
        Self {
            key,
            label: label.to_owned(),
            section,
            kind: FieldKind::Toggle,
            initial: FieldValue::Toggle(value),
            value: FieldValue::Toggle(value),
            error: None,
            hint: None,
        }
    }

    fn choice(
        key: FieldKey,
        label: &str,
        section: Section,
        choices: Vec<Choice>,
        selected: usize,
    ) -> Self {
        let selected = selected.min(choices.len().saturating_sub(1));
        Self {
            key,
            label: label.to_owned(),
            section,
            kind: FieldKind::Choice(choices),
            initial: FieldValue::Choice(selected),
            value: FieldValue::Choice(selected),
            error: None,
            hint: None,
        }
    }

    fn read_only(key: FieldKey, label: &str, section: Section, value: String) -> Self {
        Self {
            key,
            label: label.to_owned(),
            section,
            kind: FieldKind::ReadOnly,
            initial: FieldValue::ReadOnly(value.clone()),
            value: FieldValue::ReadOnly(value),
            error: None,
            hint: None,
        }
    }

    /// A masked password field that always starts empty.
    fn secret(key: FieldKey, label: &str, section: Section) -> Self {
        Self {
            key,
            label: label.to_owned(),
            section,
            kind: FieldKind::Secret,
            initial: FieldValue::Secret(None),
            value: FieldValue::Secret(None),
            error: None,
            hint: None,
        }
    }

    /// Replace a read-only field's value (the derived public key).
    fn set_read_only(&mut self, value: String) {
        if self.kind == FieldKind::ReadOnly {
            self.value = FieldValue::ReadOnly(value);
        }
    }

    /// Turn any field into a read-only row showing its current value.
    fn make_read_only(&mut self) {
        let value = self.display_value(false);
        self.kind = FieldKind::ReadOnly;
        self.initial = FieldValue::ReadOnly(value.clone());
        self.value = FieldValue::ReadOnly(value);
        self.error = None;
    }

    #[must_use]
    pub fn key(&self) -> FieldKey {
        self.key
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn section(&self) -> Section {
        self.section
    }

    #[must_use]
    pub fn is_read_only(&self) -> bool {
        matches!(self.kind, FieldKind::ReadOnly)
    }

    #[must_use]
    pub fn is_text(&self) -> bool {
        matches!(self.kind, FieldKind::Text)
    }

    #[must_use]
    pub fn is_secret(&self) -> bool {
        matches!(self.kind, FieldKind::Secret)
    }

    #[must_use]
    pub fn is_toggle(&self) -> bool {
        matches!(self.kind, FieldKind::Toggle)
    }

    #[must_use]
    pub fn is_choice(&self) -> bool {
        matches!(self.kind, FieldKind::Choice(_))
    }

    /// The value as it is displayed, already formatted for its kind.
    ///
    /// A secret is never returned: it is shown as a run of mask characters.
    #[must_use]
    pub fn value(&self) -> String {
        self.display_value(false)
    }

    /// Like [`value`](Self::value), choosing the mask character for the theme.
    #[must_use]
    pub fn display_value(&self, ascii: bool) -> String {
        match &self.value {
            FieldValue::Text(value) | FieldValue::ReadOnly(value) => value.clone(),
            FieldValue::Secret(Some(secret)) => {
                let mask = if ascii { '*' } else { '•' };
                std::iter::repeat_n(mask, secret.expose().chars().count()).collect()
            }
            FieldValue::Secret(None) => self.hint.clone().unwrap_or_default(),
            FieldValue::Toggle(value) => if *value { "on" } else { "off" }.to_owned(),
            FieldValue::Choice(index) => self
                .kind
                .choice_at(*index)
                .map_or_else(String::new, |choice| choice.label.clone()),
        }
    }

    /// Whether the value differs from the one the form opened with.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.value != self.initial
    }

    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    fn text_value(&self) -> Option<&str> {
        match &self.value {
            FieldValue::Text(value) => Some(value),
            _ => None,
        }
    }

    fn toggle_value(&self) -> Option<bool> {
        match self.value {
            FieldValue::Toggle(value) => Some(value),
            _ => None,
        }
    }

    fn choice_value(&self) -> Option<&str> {
        match &self.value {
            FieldValue::Choice(index) => self
                .kind
                .choice_at(*index)
                .map(|choice| choice.value.as_str()),
            _ => None,
        }
    }

    fn choice_next(&mut self, delta: i32) {
        let FieldKind::Choice(choices) = &self.kind else {
            return;
        };
        if choices.is_empty() {
            return;
        }
        let FieldValue::Choice(index) = self.value else {
            return;
        };
        let len = choices.len() as i32;
        self.value = FieldValue::Choice((index as i32 + delta).rem_euclid(len) as usize);
    }

    fn set_text(&mut self, value: String) {
        match self.kind {
            FieldKind::Text => {
                self.value = FieldValue::Text(value);
                self.error = None;
            }
            FieldKind::Secret => self.set_secret((!value.is_empty()).then(|| Secret::new(value))),
            _ => {}
        }
    }

    /// Set the secret held by a secret field; `None` clears it.
    fn set_secret(&mut self, secret: Option<Secret>) {
        if self.kind == FieldKind::Secret {
            self.value = FieldValue::Secret(secret);
            self.error = None;
        }
    }

    fn secret_value(&self) -> Option<&Secret> {
        match &self.value {
            FieldValue::Secret(secret) => secret.as_ref(),
            _ => None,
        }
    }

    fn set_error(&mut self, message: Option<String>) {
        self.error = message;
    }
}

impl FieldKind {
    fn choice_at(&self, index: usize) -> Option<&Choice> {
        match self {
            Self::Choice(choices) => choices.get(index),
            _ => None,
        }
    }
}

/// The cursor is on a field, not in a text buffer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Navigate;

/// The buffer open for the field being edited.
#[derive(Debug, Clone)]
enum Buffer {
    Text(Input),
    Secret(SecretInput),
}

impl Buffer {
    fn handle(&mut self, request: InputRequest) {
        match self {
            Self::Text(input) => {
                let _ = input.handle(request);
            }
            Self::Secret(input) => input.handle(request),
        }
    }
}

/// Borrowed view of the open edit buffer, used by the renderer.
#[derive(Debug, Clone, Copy)]
pub enum EditBuffer<'a> {
    Text(&'a Input),
    Secret(&'a SecretInput),
}

/// A field is open in a buffer at `index`.
#[derive(Debug, Clone)]
pub struct EditField {
    index: usize,
    buffer: Buffer,
}

/// A form with its current interaction state.
#[derive(Debug, Clone)]
pub struct Form<S> {
    fields: Vec<Field>,
    cursor: usize,
    state: S,
    /// Set by [`Form::add_peer`]/[`Form::remove_peer`], whose effect is not
    /// captured by any field's value and so would not mark the form dirty.
    peers_changed: bool,
}

impl Form<Navigate> {
    /// Build the form for a parsed profile.  Sections absent from the raw map
    /// are omitted.
    #[must_use]
    pub fn from_profile(settings: &ProfileSettings, raw: &RawSettings) -> Self {
        let mut fields = Vec::new();
        let connection = &settings.connection;
        fields.push(Field::text(
            FieldKey::ConnectionId,
            "Name",
            Section::General,
            connection.id.clone(),
        ));
        fields.push(Field::text(
            FieldKey::InterfaceName,
            "Interface",
            Section::General,
            connection.interface_name.clone().unwrap_or_default(),
        ));
        fields.push(Field::toggle(
            FieldKey::Autoconnect,
            "Autoconnect",
            Section::General,
            connection.autoconnect(),
        ));
        fields.push(Field::text(
            FieldKey::AutoconnectPriority,
            "Priority",
            Section::General,
            connection.autoconnect_priority().to_string(),
        ));

        if let Some(vpn) = &settings.vpn {
            let vpn_start = fields.len();
            let vpn_readable = profile::vpn_data_is_readable(raw);
            if !vpn_readable {
                fields.push(Field::read_only(
                    FieldKey::OpenVpnDataNote,
                    "vpn.data",
                    Section::OpenVpn,
                    "unreadable; fields are read-only to avoid losing them".to_owned(),
                ));
            }
            fields.push(Field::text(
                FieldKey::OpenVpnRemote,
                "Gateway",
                Section::OpenVpn,
                vpn.remote.clone(),
            ));
            fields.push(Field::toggle(
                FieldKey::OpenVpnProtoTcp,
                "TCP",
                Section::OpenVpn,
                vpn.proto_tcp,
            ));
            let (devices, selected) = openvpn_dev_choices(&vpn.dev);
            fields.push(Field::choice(
                FieldKey::OpenVpnDev,
                "Device",
                Section::OpenVpn,
                devices,
                selected,
            ));
            let (types, selected) = openvpn_type_choices(&vpn.connection_type);
            fields.push(Field::choice(
                FieldKey::OpenVpnConnectionType,
                "Type",
                Section::OpenVpn,
                types,
                selected,
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnUsername,
                "Username",
                Section::OpenVpn,
                vpn.username.clone().unwrap_or_default(),
            ));
            let mut password =
                Field::secret(FieldKey::OpenVpnPassword, "Password", Section::OpenVpn);
            password.hint = Some("unchanged".to_owned());
            fields.push(password);
            let (storages, selected) = storage_choices(vpn.password_flags);
            fields.push(Field::choice(
                FieldKey::OpenVpnPasswordStorage,
                "Password storage",
                Section::OpenVpn,
                storages,
                selected,
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnCa,
                "CA",
                Section::OpenVpn,
                vpn.ca.clone().unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnCert,
                "Certificate",
                Section::OpenVpn,
                vpn.cert.clone().unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnKey,
                "Key",
                Section::OpenVpn,
                vpn.key.clone().unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnTa,
                "TLS auth key",
                Section::OpenVpn,
                vpn.ta.clone().unwrap_or_default(),
            ));
            let (directions, selected) = openvpn_ta_dir_choices(vpn.ta_dir.as_ref());
            fields.push(Field::choice(
                FieldKey::OpenVpnTaDir,
                "TLS auth direction",
                Section::OpenVpn,
                directions,
                selected,
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnCipher,
                "Cipher",
                Section::OpenVpn,
                vpn.cipher.clone().unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::OpenVpnAuth,
                "HMAC auth",
                Section::OpenVpn,
                vpn.auth.clone().unwrap_or_default(),
            ));
            let (certs, selected) = openvpn_remote_cert_tls_choices(vpn.remote_cert_tls.as_ref());
            fields.push(Field::choice(
                FieldKey::OpenVpnRemoteCertTls,
                "Remote cert TLS",
                Section::OpenVpn,
                certs,
                selected,
            ));
            if !vpn_readable {
                for field in &mut fields[vpn_start..] {
                    field.make_read_only();
                }
            }
        }

        if let Some(wireless) = &settings.wireless {
            fields.push(match std::str::from_utf8(&wireless.ssid) {
                Ok(ssid) => Field::text(FieldKey::WifiSsid, "SSID", Section::Wifi, ssid.to_owned()),
                Err(_) => Field::read_only(
                    FieldKey::WifiSsid,
                    "SSID",
                    Section::Wifi,
                    String::from_utf8_lossy(&wireless.ssid).into_owned(),
                ),
            });
            fields.push(Field::toggle(
                FieldKey::WifiHidden,
                "Hidden",
                Section::Wifi,
                wireless.hidden.unwrap_or(false),
            ));
            let (band_choices, band_selected) = band_choices(wireless.band);
            fields.push(Field::choice(
                FieldKey::WifiBand,
                "Band",
                Section::Wifi,
                band_choices,
                band_selected,
            ));
            fields.push(Field::text(
                FieldKey::WifiBssid,
                "BSSID",
                Section::Wifi,
                wireless
                    .bssid
                    .map(|bytes| MacSetting::Address(bytes).as_str())
                    .unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::WifiMac,
                "MAC",
                Section::Wifi,
                wireless
                    .assigned_mac
                    .as_ref()
                    .map(MacSetting::as_str)
                    .unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::WifiMtu,
                "MTU",
                Section::Wifi,
                wireless
                    .mtu
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ));
        }

        if settings.wireless.is_some() {
            let security = settings.security.as_ref();
            if is_read_only_security(security, settings.eap.as_ref()) {
                fields.push(Field::read_only(
                    FieldKey::SecurityKeyMgmt,
                    "Key management",
                    Section::Security,
                    security
                        .and_then(|security| security.key_mgmt.as_ref())
                        .map_or_else(|| "none".to_owned(), key_mgmt_label),
                ));
                let storage =
                    security.map_or(PskStorage::System, |security| security.psk_flags.storage);
                fields.push(Field::read_only(
                    FieldKey::SecurityStorage,
                    "Password storage",
                    Section::Security,
                    storage_label(storage).to_owned(),
                ));
                if matches!(
                    security.and_then(|security| security.key_mgmt.as_ref()),
                    Some(profile::KeyMgmt::WpaEap)
                ) {
                    fields.push(Field::read_only(
                        FieldKey::SecurityEapNote,
                        "EAP",
                        Section::Eap,
                        "method is not editable; the 802-1x section is kept unchanged".to_owned(),
                    ));
                    let start = fields.len();
                    push_eap_fields(&mut fields, settings.eap.as_ref(), false);
                    for field in &mut fields[start..] {
                        field.make_read_only();
                    }
                }
            } else {
                let mode = security_mode_of(security);
                let storage =
                    security.map_or(PskStorage::System, |security| security.psk_flags.storage);
                let (modes, selected) = security_mode_choices(mode);
                fields.push(Field::choice(
                    FieldKey::SecurityKeyMgmt,
                    "Mode",
                    Section::Security,
                    modes,
                    selected,
                ));
                fields.push(Field::secret(
                    FieldKey::SecurityPassword,
                    "Password",
                    Section::Security,
                ));
                let (storages, selected) = storage_choices(storage);
                fields.push(Field::choice(
                    FieldKey::SecurityStorage,
                    "Password storage",
                    Section::Security,
                    storages,
                    selected,
                ));
                push_eap_fields(&mut fields, settings.eap.as_ref(), true);
            }
        }

        if let Some(ethernet) = &settings.ethernet {
            fields.push(Field::text(
                FieldKey::EthernetMtu,
                "MTU",
                Section::Ethernet,
                ethernet
                    .mtu
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::EthernetMac,
                "MAC",
                Section::Ethernet,
                ethernet
                    .assigned_mac
                    .as_ref()
                    .map(MacSetting::as_str)
                    .unwrap_or_default(),
            ));
        }

        if let Some(wireguard) = &settings.wireguard {
            fields.push(Field::secret(
                FieldKey::WireguardPrivateKey,
                "Private key",
                Section::Wireguard,
            ));
            fields.push(Field::read_only(
                FieldKey::WireguardPublicKey,
                "Public key",
                Section::Wireguard,
                HIDDEN_PUBLIC_KEY.to_owned(),
            ));
            fields.push(Field::text(
                FieldKey::WireguardListenPort,
                "Listen port",
                Section::Wireguard,
                wireguard
                    .listen_port
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::WireguardMtu,
                "MTU",
                Section::Wireguard,
                wireguard
                    .mtu
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ));
            fields.push(Field::text(
                FieldKey::WireguardFwmark,
                "Fwmark",
                Section::Wireguard,
                wireguard
                    .fwmark
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ));
            fields.push(Field::toggle(
                FieldKey::WireguardPeerRoutes,
                "Peer routes",
                Section::Wireguard,
                wireguard.peer_routes.unwrap_or(true),
            ));
            for (index, peer) in wireguard.peers.iter().enumerate() {
                fields.extend(peer_fields(index, peer));
            }
            for (index, _) in wireguard.unparsed_peers.iter().enumerate() {
                fields.push(Field::read_only(
                    FieldKey::UnparsedPeer(index),
                    "Peer (invalid public key)",
                    Section::Wireguard,
                    "kept unchanged".to_owned(),
                ));
            }
        }

        if raw.contains_key("ipv4") {
            push_ip_fields(
                &mut fields,
                IpKeys {
                    section: Section::Ipv4,
                    method: FieldKey::Ipv4Method,
                    addresses: FieldKey::Ipv4Addresses,
                    gateway: FieldKey::Ipv4Gateway,
                    dns: FieldKey::Ipv4Dns,
                    search: FieldKey::Ipv4Search,
                    routes: FieldKey::Ipv4Routes,
                    route_table: FieldKey::Ipv4RouteTable,
                    ignore_auto_dns: FieldKey::Ipv4IgnoreAutoDns,
                },
                &settings.ipv4,
            );
        }
        if raw.contains_key("ipv6") {
            push_ip_fields(
                &mut fields,
                IpKeys {
                    section: Section::Ipv6,
                    method: FieldKey::Ipv6Method,
                    addresses: FieldKey::Ipv6Addresses,
                    gateway: FieldKey::Ipv6Gateway,
                    dns: FieldKey::Ipv6Dns,
                    search: FieldKey::Ipv6Search,
                    routes: FieldKey::Ipv6Routes,
                    route_table: FieldKey::Ipv6RouteTable,
                    ignore_auto_dns: FieldKey::Ipv6IgnoreAutoDns,
                },
                &settings.ipv6,
            );
        }

        let cursor = fields
            .iter()
            .position(|field| !field.is_read_only())
            .unwrap_or(0);
        Self {
            fields,
            cursor,
            state: Navigate,
            peers_changed: false,
        }
    }

    /// Move to the next editable field, skipping read-only and hidden rows.
    pub fn next_field(&mut self) {
        self.step(1);
    }

    /// Move to the previous editable field, skipping read-only and hidden rows.
    pub fn prev_field(&mut self) {
        self.step(-1);
    }

    pub fn top(&mut self) {
        if let Some(index) = (0..self.fields.len()).find(|index| self.is_visible(*index)) {
            self.cursor = index;
        }
    }

    pub fn bottom(&mut self) {
        if let Some(index) = (0..self.fields.len()).rfind(|index| self.is_visible(*index)) {
            self.cursor = index;
        }
    }

    fn step(&mut self, delta: i32) {
        if self.fields.is_empty() {
            return;
        }
        let len = self.fields.len() as i32;
        let mut index = self.cursor as i32;
        for _ in 0..len {
            index = (index + delta).rem_euclid(len);
            if self.is_visible(index as usize) {
                self.cursor = index as usize;
                return;
            }
        }
    }

    /// Enter edit mode when the cursor is on a text or secret field.
    ///
    /// Returns the form back unchanged when the cursor is not on an editable
    /// text field, so a non-text field can never open a buffer.
    pub fn begin_edit(self) -> Result<Form<EditField>, Self> {
        if !self.is_visible(self.cursor) {
            return Err(self);
        }
        let Some(field) = self.fields.get(self.cursor) else {
            return Err(self);
        };
        let buffer = if field.is_text() {
            let Some(value) = field.text_value() else {
                return Err(self);
            };
            Buffer::Text(Input::new(value.to_owned()))
        } else if field.is_secret() {
            Buffer::Secret(SecretInput::new())
        } else {
            return Err(self);
        };
        Ok(Form {
            fields: self.fields,
            cursor: self.cursor,
            state: EditField {
                index: self.cursor,
                buffer,
            },
            peers_changed: self.peers_changed,
        })
    }

    /// Flip a toggle or advance a choice.
    pub fn toggle(&mut self) {
        let key = self.current().map(Field::key);
        let Some(field) = self.fields.get_mut(self.cursor) else {
            return;
        };
        match &mut field.value {
            FieldValue::Toggle(value) => *value = !*value,
            FieldValue::Choice(_) => field.choice_next(1),
            _ => {}
        }
        if key == Some(FieldKey::SecurityEapMethod) {
            self.refresh_eap_choices();
        } else if key == Some(FieldKey::SecurityPhase2) {
            self.refresh_eap_warning_from_fields();
        }
    }

    /// Cycle the choice under the cursor.
    pub fn cycle(&mut self, delta: i32) {
        let key = self.current().map(Field::key);
        let Some(field) = self.fields.get_mut(self.cursor) else {
            return;
        };
        field.choice_next(delta);
        if key == Some(FieldKey::SecurityEapMethod) {
            self.refresh_eap_choices();
        } else if key == Some(FieldKey::SecurityPhase2) {
            self.refresh_eap_warning_from_fields();
        }
    }

    /// Rebuild the Phase 2 choices after the EAP method changed.
    fn refresh_eap_choices(&mut self) {
        let Some(outer) = self
            .fields
            .iter()
            .find(|field| field.key == FieldKey::SecurityEapMethod)
            .and_then(Field::choice_value)
            .map(eap_method_from_key)
        else {
            return;
        };
        let Some(index) = self
            .fields
            .iter()
            .position(|field| field.key == FieldKey::SecurityPhase2)
        else {
            return;
        };
        let current = self.fields[index]
            .choice_value()
            .unwrap_or_default()
            .to_owned();
        let method = outer.with_inner_value(&current);
        // A value from the previous outer method does not apply; fall back to
        // the new method's usual inner authentication.
        let method = if method.inner_value().is_empty() {
            outer.default_inner()
        } else {
            method
        };
        let (choices, selected) = phase2_choices(&method, method.inner_value());
        self.fields[index] = Field::choice(
            FieldKey::SecurityPhase2,
            "Phase 2",
            Section::Eap,
            choices,
            selected,
        );
        self.refresh_eap_warning(&method);
    }

    /// Keep the per-method no-CA warning in step with the chosen inner method.
    fn refresh_eap_warning(&mut self, method: &EapMethod) {
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.key == FieldKey::SecurityNoCaWarning)
        {
            let text = no_ca_warning(method).to_owned();
            field.value = FieldValue::ReadOnly(text.clone());
            field.initial = FieldValue::ReadOnly(text);
        }
    }

    /// Rebuild the warning from the current method and phase-2 choices.
    fn refresh_eap_warning_from_fields(&mut self) {
        let Some(outer) = self
            .fields
            .iter()
            .find(|field| field.key == FieldKey::SecurityEapMethod)
            .and_then(Field::choice_value)
            .map(eap_method_from_key)
        else {
            return;
        };
        let current = self
            .field(FieldKey::SecurityPhase2)
            .and_then(Field::choice_value)
            .unwrap_or_default();
        let method = outer.with_inner_value(current);
        let method = if method.inner_value().is_empty() {
            outer.default_inner()
        } else {
            method
        };
        self.refresh_eap_warning(&method);
    }

    /// Change a text field's value directly (used by tests and focused edits).
    pub fn set_text(&mut self, key: FieldKey, value: impl Into<String>) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key) {
            field.set_text(value.into());
        }
        if key == FieldKey::WireguardPrivateKey {
            self.refresh_public_key();
        }
    }

    /// Change a toggle field's value directly.
    pub fn set_toggle(&mut self, key: FieldKey, value: bool) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key)
            && let FieldValue::Toggle(current) = &mut field.value
        {
            *current = value;
        }
    }

    /// Change a choice field's selection directly.
    pub fn set_choice(&mut self, key: FieldKey, index: usize) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key) {
            let len = match &field.kind {
                FieldKind::Choice(choices) => choices.len(),
                _ => return,
            };
            if index < len {
                field.value = FieldValue::Choice(index);
            }
        }
        if key == FieldKey::SecurityEapMethod {
            self.refresh_eap_choices();
        } else if key == FieldKey::SecurityPhase2 {
            self.refresh_eap_warning_from_fields();
        }
    }

    /// Set the placeholder shown while a field's value is blank.
    pub fn set_hint(&mut self, key: FieldKey, hint: &str) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key) {
            field.hint = Some(hint.to_owned());
        }
    }

    /// Select a choice and make it the form's initial value too, so an
    /// untouched form is not considered changed. Used for the create form's
    /// security defaults, which are not in the template.
    pub fn set_choice_initial(&mut self, key: FieldKey, index: usize) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key) {
            let len = match &field.kind {
                FieldKind::Choice(choices) => choices.len(),
                _ => return,
            };
            if index < len {
                field.initial = FieldValue::Choice(index);
                field.value = FieldValue::Choice(index);
            }
        }
    }

    /// Build the security edit from the form, when the section is editable.
    ///
    /// Returns `None` for profiles whose `key-mgmt` is not modelled (the
    /// section stays read-only) and when the profile has no security section.
    #[must_use]
    pub fn security_edit(&self) -> Option<SecurityEdit> {
        let mode = self.security_mode()?;
        let storage = if mode == SecurityMode::Enterprise {
            PskStorage::System
        } else {
            self.choice_value(FieldKey::SecurityStorage)
                .map(storage_from_key)
                .unwrap_or(PskStorage::System)
        };
        // An open, enterprise or "ask every time" profile keeps no PSK, even
        // if one was typed before the choice changed.
        let new_psk = if matches!(mode, SecurityMode::Open | SecurityMode::Enterprise)
            || storage == PskStorage::AskEveryTime
        {
            None
        } else {
            self.field(FieldKey::SecurityPassword)
                .and_then(Field::secret_value)
                .cloned()
        };
        // Agent-owned 802.1X passwords are part 2; the storage row then says
        // so and the password field is hidden.
        let new_eap_password = if mode == SecurityMode::Enterprise
            && self.field(FieldKey::SecurityEapStorageNote).is_none()
        {
            self.field(FieldKey::SecurityEapPassword)
                .and_then(Field::secret_value)
                .cloned()
        } else {
            None
        };
        Some(SecurityEdit {
            mode,
            storage,
            new_psk,
            new_eap_password,
        })
    }

    /// Build the 802.1X model from the form, keeping read-only values.
    fn eap_section(&self, before: Option<&EapSection>) -> EapSection {
        if let Some(section @ EapSection::ReadOnly { .. }) = before {
            return section.clone();
        }
        let mut eap = before
            .and_then(EapSection::editable)
            .cloned()
            .unwrap_or_default();
        if let Some(value) = self.choice_value(FieldKey::SecurityEapMethod) {
            eap.method = eap_method_from_key(value);
        }
        if let Some(value) = self.choice_value(FieldKey::SecurityPhase2) {
            eap.method = eap.method.with_inner_value(value);
        }
        if let Some(text) = self.text(FieldKey::SecurityIdentity) {
            eap.identity = text.to_owned();
        }
        if let Some(text) = self.text(FieldKey::SecurityAnonymousIdentity) {
            eap.anonymous_identity = non_empty(text);
        }
        if let Some(text) = self.text(FieldKey::SecurityDomainSuffixMatch) {
            eap.domain_suffix_match = non_empty(text);
        }
        if let Some(value) = self.choice_value(FieldKey::SecurityCa) {
            eap.ca = if value == "file" {
                CaMode::File(
                    self.text(FieldKey::SecurityCaFile)
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                )
            } else {
                ca_from_key(value)
            };
        }
        EapSection::Editable(eap)
    }

    /// Whether this form edits a WireGuard profile.
    #[must_use]
    pub fn has_wireguard(&self) -> bool {
        self.field(FieldKey::WireguardPrivateKey).is_some()
    }

    /// Whether this form edits an OpenVPN profile.
    #[must_use]
    pub fn has_openvpn(&self) -> bool {
        self.field(FieldKey::OpenVpnConnectionType).is_some()
    }

    /// The connection type selected in the OpenVPN section.
    fn openvpn_connection_type(&self) -> OpenVpnConnectionType {
        self.choice_value(FieldKey::OpenVpnConnectionType)
            .map(OpenVpnConnectionType::parse)
            .unwrap_or_default()
    }

    /// The number of peer sections, derived from their field keys.
    fn peer_count(&self) -> usize {
        self.fields
            .iter()
            .filter_map(|field| match field.key {
                FieldKey::Peer(index, _) => Some(index),
                _ => None,
            })
            .max()
            .map_or(0, |index| index + 1)
    }

    /// Append an empty peer section after the last one.
    pub fn add_peer(&mut self) {
        if !self.has_wireguard() {
            return;
        }
        let index = self.peer_count();
        let fields = peer_fields(index, &WireguardPeer::default());
        let insert_at = self
            .fields
            .iter()
            .position(|field| matches!(field.section, Section::Ipv4 | Section::Ipv6))
            .unwrap_or(self.fields.len());
        self.fields.splice(insert_at..insert_at, fields);
        self.peers_changed = true;
    }

    /// Remove the peer section the cursor is in, renumbering the rest.
    ///
    /// Returns the removed peer's index, or `None` when the cursor is not in
    /// a peer section.
    pub fn remove_peer(&mut self) -> Option<usize> {
        let index = match self.current().map(Field::key) {
            Some(FieldKey::Peer(index, _)) => index,
            _ => return None,
        };
        let start = self
            .fields
            .iter()
            .position(|field| field.key == FieldKey::Peer(index, PeerField::PublicKey))?;
        let count = self
            .fields
            .iter()
            .filter(|field| matches!(field.key, FieldKey::Peer(other, _) if other == index))
            .count();
        self.fields.drain(start..start + count);
        for field in &mut self.fields {
            if let FieldKey::Peer(other, peer_field) = field.key
                && other > index
            {
                field.key = FieldKey::Peer(other - 1, peer_field);
                if let Section::Peer(section) = field.section {
                    field.section = Section::Peer(section - 1);
                }
            }
        }
        self.peers_changed = true;
        self.cursor = start.min(self.fields.len().saturating_sub(1));
        Some(index)
    }

    /// Generate a new private key into the Private key field.
    ///
    /// Only acts when the cursor is on that field.
    pub fn generate_key(&mut self) {
        if self.current().map(Field::key) != Some(FieldKey::WireguardPrivateKey) {
            return;
        }
        let key = profile::generate_private_key();
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.key == FieldKey::WireguardPrivateKey)
        {
            field.set_secret(Some(key.to_secret()));
        }
        self.refresh_public_key();
    }

    /// Refresh the read-only Public key row from the current private key.
    fn refresh_public_key(&mut self) {
        let public_key = self
            .field(FieldKey::WireguardPrivateKey)
            .and_then(Field::secret_value)
            .and_then(|secret| WireguardPrivateKey::parse(secret.expose()))
            .map(|private| private.public_key().to_base64())
            .unwrap_or_else(|| HIDDEN_PUBLIC_KEY.to_owned());
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.key == FieldKey::WireguardPublicKey)
        {
            field.set_read_only(public_key);
        }
    }

    /// Build the WireGuard secrets edit from the form, when it has a WireGuard
    /// section.
    ///
    /// Peer preshared keys are keyed by the peer's public-key text as typed;
    /// an invalid key is reported by [`settings`](Self::settings) first.
    #[must_use]
    pub fn wireguard_secrets(&self) -> Option<WireguardSecretsEdit> {
        if !self.has_wireguard() {
            return None;
        }
        let new_private_key = self
            .field(FieldKey::WireguardPrivateKey)
            .and_then(Field::secret_value)
            .and_then(|secret| WireguardPrivateKey::parse(secret.expose()));
        let mut peer_psks = HashMap::new();
        for index in 0..self.peer_count() {
            let public_key = self
                .text(FieldKey::Peer(index, PeerField::PublicKey))
                .unwrap_or_default()
                .trim()
                .to_owned();
            if let Some(psk) = self
                .field(FieldKey::Peer(index, PeerField::PresharedKey))
                .and_then(Field::secret_value)
                .cloned()
            {
                peer_psks.insert(public_key, PskChange::Set(psk));
            }
        }
        Some(WireguardSecretsEdit {
            new_private_key,
            peer_psks,
        })
    }

    /// Build the OpenVPN secrets edit from the form, when it has an OpenVPN
    /// section.
    #[must_use]
    pub fn openvpn_secrets(&self) -> Option<OpenVpnSecretsEdit> {
        if !self.has_openvpn() {
            return None;
        }
        // A password typed before switching to TLS or static-key must not be
        // written for the new type.
        let password_mode = matches!(
            self.openvpn_connection_type(),
            OpenVpnConnectionType::Password | OpenVpnConnectionType::PasswordTls
        );
        let password = password_mode
            .then(|| {
                self.field(FieldKey::OpenVpnPassword)
                    .and_then(Field::secret_value)
                    .cloned()
            })
            .flatten();
        Some(OpenVpnSecretsEdit { password })
    }

    /// Turn the display values back into a settings model.
    ///
    /// Values equal to the profile's effective defaults keep their original
    /// `Option`, so an untouched form produces exactly the "before" model.
    pub fn settings(&self, before: &ProfileSettings) -> Result<ProfileSettings, Vec<FormError>> {
        let mut errors = Vec::new();
        let mut after = before.clone();

        if let Some(value) = self.text(FieldKey::ConnectionId) {
            after.connection.id = value.to_owned();
        }
        if let Some(value) = self.text(FieldKey::InterfaceName) {
            after.connection.interface_name = non_empty(value);
        }
        if let Some(value) = self.toggle_value(FieldKey::Autoconnect) {
            after.connection.autoconnect =
                preserved_bool(before.connection.autoconnect, value, true);
        }
        if let Some(text) = self.text(FieldKey::AutoconnectPriority)
            && let Some(value) = parse_integer::<i32>(
                text,
                FieldKey::AutoconnectPriority,
                "priority must be a whole number",
                &mut errors,
            )
        {
            after.connection.autoconnect_priority =
                if value == before.connection.autoconnect_priority() {
                    before.connection.autoconnect_priority
                } else {
                    Some(value)
                };
        }

        if let Some(before_wireless) = &before.wireless {
            let mut wireless = before_wireless.clone();
            if let Some(field) = self.field(FieldKey::WifiSsid)
                && let Some(text) = field.text_value()
            {
                wireless.ssid = text.as_bytes().to_vec();
            }
            if let Some(value) = self.toggle_value(FieldKey::WifiHidden) {
                wireless.hidden = preserved_bool(before_wireless.hidden, value, false);
            }
            if let Some(value) = self.choice_value(FieldKey::WifiBand) {
                wireless.band = band_from_key(value);
            }
            if let Some(text) = self.text(FieldKey::WifiBssid) {
                wireless.bssid = parse_bssid(text, &mut errors);
            }
            if let Some(text) = self.text(FieldKey::WifiMac) {
                wireless.assigned_mac = parse_mac(text);
            }
            if let Some(text) = self.text(FieldKey::WifiMtu) {
                wireless.mtu = parse_optional_u32(
                    text,
                    FieldKey::WifiMtu,
                    "MTU must be a whole number",
                    &mut errors,
                );
            }
            after.wireless = Some(wireless);
        }

        if let Some(security) = self.security_edit() {
            after.security = security.apply(before.security.as_ref());
            if security.mode == SecurityMode::Enterprise {
                after.eap = Some(self.eap_section(before.eap.as_ref()));
            } else {
                after.eap = None;
            }
        }

        if let Some(before_ethernet) = &before.ethernet {
            let mut ethernet = before_ethernet.clone();
            if let Some(text) = self.text(FieldKey::EthernetMtu) {
                ethernet.mtu = parse_optional_u32(
                    text,
                    FieldKey::EthernetMtu,
                    "MTU must be a whole number",
                    &mut errors,
                );
            }
            if let Some(text) = self.text(FieldKey::EthernetMac) {
                ethernet.assigned_mac = parse_mac(text);
            }
            after.ethernet = Some(ethernet);
        }

        if let Some(before_vpn) = &before.vpn {
            let mut vpn = before_vpn.clone();
            if let Some(value) = self.choice_value(FieldKey::OpenVpnConnectionType) {
                vpn.connection_type = OpenVpnConnectionType::parse(value);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnRemote) {
                vpn.remote = text.to_owned();
            }
            if let Some(value) = self.toggle_value(FieldKey::OpenVpnProtoTcp) {
                vpn.proto_tcp = value;
            }
            if let Some(value) = self.choice_value(FieldKey::OpenVpnDev) {
                vpn.dev = OpenVpnDev::parse(value);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnUsername) {
                vpn.username = non_empty(text);
            }
            if let Some(value) = self.choice_value(FieldKey::OpenVpnPasswordStorage) {
                vpn.password_flags = storage_from_key(value);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnCa) {
                vpn.ca = non_empty(text);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnCert) {
                vpn.cert = non_empty(text);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnKey) {
                vpn.key = non_empty(text);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnTa) {
                vpn.ta = non_empty(text);
            }
            if let Some(value) = self.choice_value(FieldKey::OpenVpnTaDir) {
                vpn.ta_dir = openvpn_ta_dir_from_key(value);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnCipher) {
                vpn.cipher = non_empty(text);
            }
            if let Some(text) = self.text(FieldKey::OpenVpnAuth) {
                vpn.auth = non_empty(text);
            }
            if let Some(value) = self.choice_value(FieldKey::OpenVpnRemoteCertTls) {
                vpn.remote_cert_tls = openvpn_remote_cert_tls_from_key(value);
            }
            after.vpn = Some(vpn);
        }

        if let Some(before_wireguard) = &before.wireguard {
            let mut wireguard = before_wireguard.clone();
            if let Some(text) = self.text(FieldKey::WireguardListenPort) {
                wireguard.listen_port = parse_optional_u16(
                    text,
                    FieldKey::WireguardListenPort,
                    "listen port must be between 1 and 65535",
                    &mut errors,
                );
            }
            if let Some(text) = self.text(FieldKey::WireguardMtu) {
                wireguard.mtu = parse_optional_u32(
                    text,
                    FieldKey::WireguardMtu,
                    "MTU must be a whole number",
                    &mut errors,
                );
            }
            if let Some(text) = self.text(FieldKey::WireguardFwmark) {
                wireguard.fwmark = parse_optional_u32(
                    text,
                    FieldKey::WireguardFwmark,
                    "fwmark must be a whole number",
                    &mut errors,
                );
            }
            if let Some(value) = self.toggle_value(FieldKey::WireguardPeerRoutes) {
                wireguard.peer_routes = preserved_bool(before_wireguard.peer_routes, value, true);
            }

            let mut peers = Vec::new();
            for index in 0..self.peer_count() {
                let public_key = WireguardKey::parse(
                    self.text(FieldKey::Peer(index, PeerField::PublicKey))
                        .unwrap_or_default(),
                );
                let Some(public_key) = public_key else {
                    errors.push(FormError::new(
                        FieldKey::Peer(index, PeerField::PublicKey),
                        "public key must be a base64-encoded 32-byte key",
                    ));
                    continue;
                };
                let endpoint = self
                    .text(FieldKey::Peer(index, PeerField::Endpoint))
                    .and_then(non_empty);
                let allowed_ips = match parse_allowed_ips(
                    self.text(FieldKey::Peer(index, PeerField::AllowedIps))
                        .unwrap_or_default(),
                ) {
                    Ok(allowed_ips) => allowed_ips,
                    Err(message) => {
                        errors.push(FormError::new(
                            FieldKey::Peer(index, PeerField::AllowedIps),
                            message,
                        ));
                        Vec::new()
                    }
                };
                let keepalive = self
                    .text(FieldKey::Peer(index, PeerField::Keepalive))
                    .map(|text| {
                        parse_optional_u16(
                            text,
                            FieldKey::Peer(index, PeerField::Keepalive),
                            "keepalive must be between 0 and 65535",
                            &mut errors,
                        )
                    })
                    .unwrap_or_default();
                if let Some(secret) = self
                    .field(FieldKey::Peer(index, PeerField::PresharedKey))
                    .and_then(Field::secret_value)
                    && WireguardKey::parse(secret.expose()).is_none()
                {
                    errors.push(FormError::new(
                        FieldKey::Peer(index, PeerField::PresharedKey),
                        "preshared key must be a base64-encoded 32-byte key",
                    ));
                }
                let preshared_key_flags = before_wireguard
                    .peers
                    .get(index)
                    .map_or(PskFlags::default(), |peer| peer.preshared_key_flags);
                peers.push(WireguardPeer {
                    public_key,
                    endpoint,
                    allowed_ips,
                    persistent_keepalive: keepalive,
                    preshared_key_flags,
                });
            }
            wireguard.peers = peers;
            if let Some(secret) = self
                .field(FieldKey::WireguardPrivateKey)
                .and_then(Field::secret_value)
                && WireguardPrivateKey::parse(secret.expose()).is_none()
            {
                errors.push(FormError::new(
                    FieldKey::WireguardPrivateKey,
                    "private key must be a base64-encoded 32-byte key",
                ));
            }
            after.wireguard = Some(wireguard);
        }

        self.build_ip(
            &mut after.ipv4,
            &before.ipv4,
            IpKeys {
                section: Section::Ipv4,
                method: FieldKey::Ipv4Method,
                addresses: FieldKey::Ipv4Addresses,
                gateway: FieldKey::Ipv4Gateway,
                dns: FieldKey::Ipv4Dns,
                search: FieldKey::Ipv4Search,
                routes: FieldKey::Ipv4Routes,
                route_table: FieldKey::Ipv4RouteTable,
                ignore_auto_dns: FieldKey::Ipv4IgnoreAutoDns,
            },
            &mut errors,
        );
        self.build_ip(
            &mut after.ipv6,
            &before.ipv6,
            IpKeys {
                section: Section::Ipv6,
                method: FieldKey::Ipv6Method,
                addresses: FieldKey::Ipv6Addresses,
                gateway: FieldKey::Ipv6Gateway,
                dns: FieldKey::Ipv6Dns,
                search: FieldKey::Ipv6Search,
                routes: FieldKey::Ipv6Routes,
                route_table: FieldKey::Ipv6RouteTable,
                ignore_auto_dns: FieldKey::Ipv6IgnoreAutoDns,
            },
            &mut errors,
        );

        if errors.is_empty() {
            Ok(after)
        } else {
            Err(errors)
        }
    }

    fn build_ip<A: FromStr + Display>(
        &self,
        after: &mut IpSettings<A>,
        before: &IpSettings<A>,
        keys: IpKeys,
        errors: &mut Vec<FormError>,
    ) {
        if let Some(value) = self.choice_value(keys.method) {
            after.method = ip_method_from_key(value, &before.method);
        }
        if let Some(text) = self.text(keys.addresses) {
            match parse_addresses::<A>(text) {
                Ok(addresses) => after.addresses = addresses,
                Err(message) => errors.push(FormError::new(keys.addresses, message)),
            }
        }
        if let Some(text) = self.text(keys.gateway) {
            after.gateway = non_empty(text);
        }
        if let Some(text) = self.text(keys.dns) {
            after.dns = parse_list(text);
        }
        if let Some(text) = self.text(keys.search) {
            after.dns_search = parse_list(text);
        }
        if let Some(text) = self.text(keys.routes) {
            match parse_routes::<A>(text) {
                Ok(routes) => after.routes = routes,
                Err(message) => errors.push(FormError::new(keys.routes, message)),
            }
        }
        if let Some(text) = self.text(keys.route_table) {
            after.route_table = parse_optional_u32(
                text,
                keys.route_table,
                "route table must be a whole number",
                errors,
            );
        }
        if let Some(value) = self.toggle_value(keys.ignore_auto_dns) {
            after.ignore_auto_dns = preserved_bool(before.ignore_auto_dns, value, false);
        }
    }

    #[must_use]
    pub fn field(&self, key: FieldKey) -> Option<&Field> {
        self.fields.iter().find(|field| field.key == key)
    }

    fn text(&self, key: FieldKey) -> Option<&str> {
        self.field(key)?.text_value()
    }

    fn toggle_value(&self, key: FieldKey) -> Option<bool> {
        self.field(key)?.toggle_value()
    }

    fn choice_value(&self, key: FieldKey) -> Option<&str> {
        self.field(key)?.choice_value()
    }
}

impl Form<EditField> {
    #[must_use]
    pub fn buffer(&self) -> EditBuffer<'_> {
        match &self.state.buffer {
            Buffer::Text(input) => EditBuffer::Text(input),
            Buffer::Secret(input) => EditBuffer::Secret(input),
        }
    }

    fn buffer_mut(&mut self) -> &mut Buffer {
        &mut self.state.buffer
    }

    #[must_use]
    pub fn field_index(&self) -> usize {
        self.state.index
    }

    /// Commit the buffer to its field and return to navigation.
    #[must_use]
    pub fn commit(self) -> Form<Navigate> {
        let EditField { index, buffer } = self.state;
        let mut fields = self.fields;
        if let Some(field) = fields.get_mut(index) {
            match buffer {
                Buffer::Text(input) => field.set_text(input.value().to_owned()),
                // An empty buffer means "unchanged": keep any password already
                // typed in this edit session.
                Buffer::Secret(input) => {
                    if let Some(secret) = input.into_secret() {
                        field.set_secret(Some(secret));
                    }
                }
            }
        }
        let mut form = Form {
            fields,
            cursor: self.cursor,
            state: Navigate,
            peers_changed: self.peers_changed,
        };
        // A private key typed into the buffer changes the derived public key.
        form.refresh_public_key();
        form
    }

    /// Drop the buffer and return to navigation with the old value.
    #[must_use]
    pub fn cancel(self) -> Form<Navigate> {
        Form {
            fields: self.fields,
            cursor: self.cursor,
            state: Navigate,
            peers_changed: self.peers_changed,
        }
    }
}

impl<S> Form<S> {
    #[must_use]
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    #[must_use]
    pub fn current(&self) -> Option<&Field> {
        self.fields.get(self.cursor)
    }

    /// The security mode currently selected, if the section is editable.
    fn security_mode(&self) -> Option<SecurityMode> {
        self.fields
            .iter()
            .find(|field| field.key == FieldKey::SecurityKeyMgmt)
            .and_then(Field::choice_value)
            .map(security_mode_from_key)
    }

    /// The CA mode currently selected, if the CA row is present.
    fn eap_ca_mode(&self) -> Option<CaMode> {
        let field = self
            .fields
            .iter()
            .find(|field| field.key == FieldKey::SecurityCa)?;
        if let Some(value) = field.choice_value() {
            Some(ca_from_key(value))
        } else if field.is_read_only() {
            if field.value() == "certificate stored in the profile" {
                Some(CaMode::Stored)
            } else {
                Some(CaMode::Other)
            }
        } else {
            None
        }
    }

    /// Whether the editable domain-suffix row is blank.
    fn domain_suffix_empty(&self) -> bool {
        self.fields
            .iter()
            .find(|field| field.key == FieldKey::SecurityDomainSuffixMatch)
            .and_then(Field::text_value)
            .is_none_or(|value| value.trim().is_empty())
    }

    /// Whether `index` is hidden by the selected security or OpenVPN type.
    #[must_use]
    pub fn is_hidden(&self, index: usize) -> bool {
        let Some(field) = self.fields.get(index) else {
            return false;
        };
        if let Some(mode) = self.security_mode() {
            match field.key {
                FieldKey::SecurityPassword | FieldKey::SecurityStorage => {
                    if !matches!(mode, SecurityMode::Wpa2 | SecurityMode::Wpa3) {
                        return true;
                    }
                }
                _ if field.section() == Section::Eap && mode != SecurityMode::Enterprise => {
                    return true;
                }
                _ => {}
            }
            if mode == SecurityMode::Enterprise {
                let ca = self.eap_ca_mode();
                match field.key {
                    FieldKey::SecurityCaFile => {
                        return !matches!(ca, Some(CaMode::File(_)));
                    }
                    FieldKey::SecurityNoCaWarning => return ca != Some(CaMode::None),
                    FieldKey::SecuritySystemDomainWarning => {
                        return !matches!(ca, Some(CaMode::System)) || !self.domain_suffix_empty();
                    }
                    FieldKey::SecurityDomainSuffixMatch => return ca == Some(CaMode::None),
                    FieldKey::SecurityEapPassword => {
                        return self
                            .fields
                            .iter()
                            .any(|field| field.key == FieldKey::SecurityEapStorageNote);
                    }
                    _ => {}
                }
            }
        }

        let Some(connection_type) = self
            .fields
            .iter()
            .find(|field| field.key == FieldKey::OpenVpnConnectionType)
            .and_then(Field::choice_value)
            .map(OpenVpnConnectionType::parse)
        else {
            return false;
        };
        let password_mode = matches!(
            connection_type,
            OpenVpnConnectionType::Password | OpenVpnConnectionType::PasswordTls
        );
        match field.key {
            // The TLS mode has no username/password to ask for.
            FieldKey::OpenVpnUsername if connection_type == OpenVpnConnectionType::Tls => true,
            FieldKey::OpenVpnPassword | FieldKey::OpenVpnPasswordStorage if !password_mode => true,
            // A pure password mode has no client certificate.
            FieldKey::OpenVpnCert | FieldKey::OpenVpnKey
                if connection_type == OpenVpnConnectionType::Password =>
            {
                true
            }
            _ => false,
        }
    }

    /// Whether `index` can be focused and shown: not read-only and not hidden.
    #[must_use]
    pub fn is_visible(&self, index: usize) -> bool {
        self.fields
            .get(index)
            .is_some_and(|field| !field.is_read_only() && !self.is_hidden(index))
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.peers_changed || self.fields.iter().any(Field::changed)
    }

    pub fn clear_errors(&mut self) {
        for field in &mut self.fields {
            field.set_error(None);
        }
    }

    pub fn set_errors(&mut self, errors: &[FormError]) {
        self.clear_errors();
        let mut first = None;
        for error in errors {
            if let Some(index) = self.fields.iter().position(|field| field.key == error.key) {
                let field = &mut self.fields[index];
                if field.error.is_none() {
                    field.set_error(Some(error.message.clone()));
                }
                first.get_or_insert(index);
            }
        }
        if let Some(index) = first {
            self.cursor = index;
        }
    }
}

/// Runtime union of the form's typestate, used only for storage and matching.
#[derive(Debug, Clone)]
pub enum FormState {
    Navigate(Form<Navigate>),
    Edit(Form<EditField>),
}

impl FormState {
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        match self {
            Self::Navigate(form) => form.fields(),
            Self::Edit(form) => form.fields(),
        }
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        match self {
            Self::Navigate(form) => form.cursor(),
            Self::Edit(form) => form.cursor(),
        }
    }

    #[must_use]
    pub fn current(&self) -> Option<&Field> {
        self.fields().get(self.cursor())
    }

    #[must_use]
    pub fn field(&self, key: FieldKey) -> Option<&Field> {
        self.fields().iter().find(|field| field.key == key)
    }

    #[must_use]
    pub fn is_editing(&self) -> bool {
        matches!(self, Self::Edit(_))
    }

    /// The open buffer and its field index, when a field is being edited.
    #[must_use]
    pub fn editing(&self) -> Option<(usize, EditBuffer<'_>)> {
        match self {
            Self::Edit(form) => Some((form.field_index(), form.buffer())),
            Self::Navigate(_) => None,
        }
    }

    /// Whether the field at `index` is shown and focusable.
    #[must_use]
    pub fn is_visible(&self, index: usize) -> bool {
        match self {
            Self::Navigate(form) => form.is_visible(index),
            Self::Edit(form) => form.is_visible(index),
        }
    }

    /// Whether the field at `index` is hidden (the security mode is Open).
    #[must_use]
    pub fn is_hidden(&self, index: usize) -> bool {
        match self {
            Self::Navigate(form) => form.is_hidden(index),
            Self::Edit(form) => form.is_hidden(index),
        }
    }

    /// Send an editing request to the open buffer (text or secret).
    pub fn handle_input(&mut self, request: InputRequest) {
        if let Self::Edit(form) = self {
            form.buffer_mut().handle(request);
        }
    }

    /// Enter edit mode when the cursor is on a text field.
    pub fn begin_edit(&mut self) {
        let state = std::mem::replace(self, Self::Navigate(empty_form()));
        *self = match state {
            Self::Navigate(form) => match form.begin_edit() {
                Ok(form) => Self::Edit(form),
                Err(form) => Self::Navigate(form),
            },
            other => other,
        };
    }

    pub fn commit_edit(&mut self) {
        let state = std::mem::replace(self, Self::Navigate(empty_form()));
        *self = match state {
            Self::Edit(form) => Self::Navigate(form.commit()),
            other => other,
        };
    }

    pub fn cancel_edit(&mut self) {
        let state = std::mem::replace(self, Self::Navigate(empty_form()));
        *self = match state {
            Self::Edit(form) => Self::Navigate(form.cancel()),
            other => other,
        };
    }

    /// Move the cursor to a field by key.
    pub fn set_cursor(&mut self, key: FieldKey) {
        if let Self::Navigate(form) = self
            && let Some(index) = form.fields.iter().position(|field| field.key == key)
        {
            form.cursor = index;
        }
    }

    /// Change a text field's value directly.
    pub fn set_text(&mut self, key: FieldKey, value: impl Into<String>) {
        if let Self::Navigate(form) = self {
            form.set_text(key, value);
        }
    }

    /// Change a toggle field's value directly.
    pub fn set_toggle(&mut self, key: FieldKey, value: bool) {
        if let Self::Navigate(form) = self {
            form.set_toggle(key, value);
        }
    }

    /// Change a choice field's selection directly.
    pub fn set_choice(&mut self, key: FieldKey, index: usize) {
        if let Self::Navigate(form) = self {
            form.set_choice(key, index);
        }
    }

    /// Select a choice and make it the form's initial value too.
    pub fn set_choice_initial(&mut self, key: FieldKey, index: usize) {
        if let Self::Navigate(form) = self {
            form.set_choice_initial(key, index);
        }
    }

    pub fn next_field(&mut self) {
        if let Self::Navigate(form) = self {
            form.next_field();
        }
    }

    pub fn prev_field(&mut self) {
        if let Self::Navigate(form) = self {
            form.prev_field();
        }
    }

    pub fn top(&mut self) {
        if let Self::Navigate(form) = self {
            form.top();
        }
    }

    pub fn bottom(&mut self) {
        if let Self::Navigate(form) = self {
            form.bottom();
        }
    }

    pub fn toggle(&mut self) {
        if let Self::Navigate(form) = self {
            form.toggle();
        }
    }

    pub fn cycle(&mut self, delta: i32) {
        if let Self::Navigate(form) = self {
            form.cycle(delta);
        }
    }

    pub fn settings(&self, before: &ProfileSettings) -> Result<ProfileSettings, Vec<FormError>> {
        match self {
            Self::Navigate(form) => form.settings(before),
            Self::Edit(_) => Err(vec![FormError::new(
                FieldKey::ConnectionId,
                "finish editing the field before saving",
            )]),
        }
    }

    /// The editable security section, if the profile has one.
    #[must_use]
    pub fn security_edit(&self) -> Option<SecurityEdit> {
        match self {
            Self::Navigate(form) => form.security_edit(),
            Self::Edit(_) => None,
        }
    }

    /// The WireGuard secrets edit, if the profile has a WireGuard section.
    #[must_use]
    pub fn wireguard_secrets(&self) -> Option<WireguardSecretsEdit> {
        match self {
            Self::Navigate(form) => form.wireguard_secrets(),
            Self::Edit(_) => None,
        }
    }

    /// The OpenVPN secrets edit, if the profile has an OpenVPN section.
    #[must_use]
    pub fn openvpn_secrets(&self) -> Option<OpenVpnSecretsEdit> {
        match self {
            Self::Navigate(form) => form.openvpn_secrets(),
            Self::Edit(_) => None,
        }
    }

    /// Whether this form edits an OpenVPN profile.
    #[must_use]
    pub fn has_openvpn(&self) -> bool {
        self.fields()
            .iter()
            .any(|field| matches!(field.key, FieldKey::OpenVpnConnectionType))
    }

    /// Whether this form edits a WireGuard profile.
    #[must_use]
    pub fn has_wireguard(&self) -> bool {
        self.fields()
            .iter()
            .any(|field| matches!(field.key, FieldKey::WireguardPrivateKey))
    }

    /// Append an empty peer section (WireGuard profiles only).
    pub fn add_peer(&mut self) {
        if let Self::Navigate(form) = self {
            form.add_peer();
        }
    }

    /// Remove the peer under the cursor; returns its index.
    pub fn remove_peer(&mut self) -> Option<usize> {
        match self {
            Self::Navigate(form) => form.remove_peer(),
            Self::Edit(_) => None,
        }
    }

    /// Generate a private key into the Private key field.
    pub fn generate_key(&mut self) {
        if let Self::Navigate(form) = self {
            form.generate_key();
        }
    }

    pub fn changed(&self) -> bool {
        match self {
            Self::Navigate(form) => form.changed(),
            Self::Edit(form) => form.changed(),
        }
    }

    pub fn set_errors(&mut self, errors: &[FormError]) {
        match self {
            Self::Navigate(form) => form.set_errors(errors),
            Self::Edit(form) => form.set_errors(errors),
        }
    }
}

fn empty_form() -> Form<Navigate> {
    Form {
        fields: Vec::new(),
        cursor: 0,
        state: Navigate,
        peers_changed: false,
    }
}

/// A save failed; the errors are attached to the form's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveError;

/// A save that passed parsing and validation, ready for [`profile::edit_to_map`].
#[derive(Clone)]
pub struct PreparedSave {
    pub uuid: Uuid,
    pub map: RawSettings,
    pub name: String,
    /// The wallet change to apply after the profile update succeeds.
    pub wallet: WalletChange,
    /// Activate the new profile when the form came from an unsaved network.
    pub connect: Option<ConnectAfterCreate>,
}

impl fmt::Debug for PreparedSave {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSave")
            .field("uuid", &self.uuid)
            .field("map", &RedactedSettings(&self.map))
            .field("name", &self.name)
            .field("wallet", &self.wallet)
            .field("connect", &self.connect)
            .finish()
    }
}

/// What a successful save must do with the wallet.
///
/// A new wallet password is stored; leaving the wallet (out of it, or to open)
/// deletes it; anything else leaves the wallet alone.
fn wallet_change(before: &ProfileSettings, edit: Option<&SecurityEdit>) -> WalletChange {
    let Some(edit) = edit else {
        return WalletChange::None;
    };
    let before_security = before.security.as_ref();
    let before_mode = security_mode_of(before_security);
    let before_storage =
        before_security.map_or(PskStorage::System, |security| security.psk_flags.storage);

    if edit.mode == SecurityMode::Open {
        return if before_mode == SecurityMode::Open {
            WalletChange::None
        } else {
            WalletChange::Delete
        };
    }
    if before_storage == PskStorage::Wallet && edit.storage != PskStorage::Wallet {
        return WalletChange::Delete;
    }
    if edit.storage == PskStorage::Wallet
        && let Some(psk) = &edit.new_psk
    {
        return WalletChange::Store(psk.clone());
    }
    WalletChange::None
}

/// Marker for an editor over a profile that already exists in NetworkManager.
///
/// It keeps the UUID and the map `GetSettings` returned, which is the base of
/// the map written back with `Update`.
pub struct Existing {
    uuid: Uuid,
    original: RawSettings,
    /// Whether NetworkManager created this profile for a fresh import. Such a
    /// profile is temporary until the editor saves it, so closing the editor
    /// without saving must delete it.
    imported: bool,
}

impl fmt::Debug for Existing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Existing")
            .field("uuid", &self.uuid)
            .field("original", &RedactedSettings(&self.original))
            .field("imported", &self.imported)
            .finish()
    }
}

/// Marker for an editor that creates a new profile.
///
/// It keeps the template map (the base of the map sent to `AddConnection`), the
/// kind chosen in the picker and its fresh UUID.
pub struct New {
    kind: NewProfileKind,
    template: RawSettings,
    uuid: Uuid,
    /// Set only when the form came from an unsaved network row.
    connect: Option<ConnectAfterCreate>,
}

impl fmt::Debug for New {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("New")
            .field("kind", &self.kind)
            .field("template", &RedactedSettings(&self.template))
            .field("uuid", &self.uuid)
            .field("connect", &self.connect)
            .finish()
    }
}

/// The saved-profile editor: the base map, the parsed "before" model and the
/// active form.
///
/// The `S` typestate separates editing an existing profile ([`Existing`]) from
/// creating one ([`New`]). Only `Existing` can delete, and only `New` is
/// written with `AddConnection`, so "delete a profile that does not exist yet"
/// and "update a profile that has no UUID" are unrepresentable.
#[derive(Debug)]
pub struct ProfileEditor<S> {
    state: S,
    before: ProfileSettings,
    form: FormState,
    return_to: Browse,
    close_armed: bool,
    /// The peer index a second `remove_peer` would delete.
    remove_armed: Option<usize>,
}

impl ProfileEditor<Existing> {
    #[must_use]
    pub fn new(
        uuid: Uuid,
        original: RawSettings,
        before: ProfileSettings,
        return_to: Browse,
    ) -> Self {
        Self::build(uuid, original, before, return_to, false)
    }

    /// Open the editor for a profile created by a fresh import.
    #[must_use]
    pub fn new_import(
        uuid: Uuid,
        original: RawSettings,
        before: ProfileSettings,
        return_to: Browse,
    ) -> Self {
        Self::build(uuid, original, before, return_to, true)
    }

    fn build(
        uuid: Uuid,
        original: RawSettings,
        before: ProfileSettings,
        return_to: Browse,
        imported: bool,
    ) -> Self {
        let form = FormState::Navigate(Form::from_profile(&before, &original));
        Self {
            state: Existing {
                uuid,
                original,
                imported,
            },
            before,
            form,
            return_to,
            close_armed: false,
            remove_armed: None,
        }
    }

    #[must_use]
    pub fn uuid(&self) -> Uuid {
        self.state.uuid
    }

    /// Whether this profile came from a fresh import.
    #[must_use]
    pub fn is_imported(&self) -> bool {
        self.state.imported
    }

    #[must_use]
    pub fn original(&self) -> &RawSettings {
        &self.state.original
    }

    /// Build, validate and turn the form into the map to write over the
    /// original.
    ///
    /// On failure the errors are attached to their fields and the cursor is
    /// moved to the first one; the caller stays in the editor.
    pub fn prepare_save(&mut self) -> Result<PreparedSave, SaveError> {
        let uuid = self.state.uuid;
        let original = self.state.original.clone();
        self.finish_save(&original, uuid, false, |_| {})
    }
}

impl ProfileEditor<New> {
    /// Start the create form for `kind`, prefilled with the template.
    #[must_use]
    pub fn new_profile(kind: NewProfileKind, return_to: Browse) -> Self {
        let uuid = Uuid::new_v4();
        let template = profile::new_profile_template(kind, uuid);
        let before = profile::parse(&template).settings;
        let mut form = Form::from_profile(&before, &template);
        // A new Wi-Fi profile defaults to WPA2 with system storage; the
        // template itself is open, so these are the form's initial values.
        form.set_choice_initial(FieldKey::SecurityKeyMgmt, 1);
        form.set_choice_initial(FieldKey::SecurityStorage, 0);
        if kind == NewProfileKind::Wireguard {
            form.set_hint(FieldKey::WireguardPrivateKey, "ctrl+g to generate");
        }
        Self {
            state: New {
                kind,
                template,
                uuid,
                connect: None,
            },
            before,
            form: FormState::Navigate(form),
            return_to,
            close_armed: false,
            remove_armed: None,
        }
    }

    /// Start the Wi-Fi create form for an unsaved 802.1X network.
    ///
    /// The SSID is prefilled, the security mode is 802.1X and the cursor
    /// starts on Identity, the first value a user has to supply. A successful
    /// save activates the new profile on `interface`.
    #[must_use]
    pub fn new_profile_enterprise(
        ssid: &str,
        interface: Option<String>,
        return_to: Browse,
    ) -> Self {
        let mut editor = Self::new_profile(NewProfileKind::Wifi, return_to);
        editor.form.set_text(FieldKey::WifiSsid, ssid);
        editor.form.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
        editor.form.set_choice_initial(FieldKey::SecurityKeyMgmt, 3);
        editor.form.set_cursor(FieldKey::SecurityIdentity);
        editor.state.connect = Some(ConnectAfterCreate { interface });
        editor
    }

    #[must_use]
    pub fn kind(&self) -> NewProfileKind {
        self.state.kind
    }

    /// Start the create form for an imported wg-quick file.
    ///
    /// The import's settings are the form's initial values and the normal
    /// WireGuard template is the map they are diffed against, so saving goes
    /// through exactly the same create path as a hand-filled form. The private
    /// key and peer preshared keys are copied into their masked fields.
    #[must_use]
    pub fn from_wg_import(import: WgImport, return_to: Browse) -> Self {
        let uuid = Uuid::new_v4();
        let template = profile::new_profile_template(NewProfileKind::Wireguard, uuid);
        let before = profile::parse(&template).settings;
        let mut form = Form::from_profile(&import.settings, &template);
        if let Some(field) = form
            .fields
            .iter_mut()
            .find(|field| field.key == FieldKey::WireguardPrivateKey)
        {
            field.set_secret(Some(import.private_key.to_secret()));
        }
        for (index, psk) in import.peer_preshared_keys.iter().enumerate() {
            if let Some(psk) = psk
                && let Some(field) = form
                    .fields
                    .iter_mut()
                    .find(|field| field.key == FieldKey::Peer(index, PeerField::PresharedKey))
            {
                field.set_secret(Some(psk.clone()));
            }
        }
        form.refresh_public_key();
        Self {
            state: New {
                kind: NewProfileKind::Wireguard,
                template,
                uuid,
                connect: None,
            },
            before,
            form: FormState::Navigate(form),
            return_to,
            close_armed: false,
            remove_armed: None,
        }
    }

    /// Build, validate and turn the form into the map to create.
    ///
    /// An empty name falls back to the Wi-Fi SSID (or the interface name for a
    /// WireGuard profile); anything else is a field error, reported the same
    /// way as in edit mode. A new WireGuard profile must carry a private key.
    pub fn prepare_save(&mut self) -> Result<PreparedSave, SaveError> {
        let uuid = self.state.uuid;
        let template = self.state.template.clone();
        let require_private_key = self.kind() == NewProfileKind::Wireguard;
        self.finish_save(&template, uuid, require_private_key, |settings| {
            if settings.connection.id.trim().is_empty() {
                if let Some(wireless) = &settings.wireless
                    && !wireless.ssid.is_empty()
                {
                    settings.connection.id = String::from_utf8_lossy(&wireless.ssid).into_owned();
                } else if let Some(interface) = &settings.connection.interface_name {
                    settings.connection.id = interface.clone();
                }
            }
        })
    }
}

/// Per-state presentation the shared form renderer needs.
///
/// The [`Existing`] and [`New`] states differ only in the modal title and in
/// whether an open password buffer shows an "unchanged" hint.
pub trait EditorStyle {
    /// Modal title, given the connection name currently in the form.
    fn title(&self, connection_name: &str) -> String;

    /// Placeholder shown while a secret buffer is open.
    fn secret_hint(&self) -> &'static str;

    /// Whether a successful save should activate the new profile.
    fn connect_after_create(&self) -> Option<ConnectAfterCreate>;
}

impl EditorStyle for Existing {
    fn title(&self, connection_name: &str) -> String {
        format!(" Profile · {connection_name} ")
    }

    fn secret_hint(&self) -> &'static str {
        "unchanged"
    }

    fn connect_after_create(&self) -> Option<ConnectAfterCreate> {
        None
    }
}

impl EditorStyle for New {
    fn title(&self, _connection_name: &str) -> String {
        format!(" New {} profile ", self.kind.label())
    }

    fn secret_hint(&self) -> &'static str {
        ""
    }

    fn connect_after_create(&self) -> Option<ConnectAfterCreate> {
        self.connect.clone()
    }
}

impl<S: EditorStyle> ProfileEditor<S> {
    /// Modal title for the form.
    #[must_use]
    pub fn title(&self) -> String {
        self.state.title(&self.connection_name())
    }

    /// Placeholder for an open secret buffer.
    #[must_use]
    pub fn secret_hint(&self) -> &'static str {
        self.state.secret_hint()
    }
}

impl<S: EditorStyle> ProfileEditor<S> {
    #[must_use]
    pub fn form(&self) -> &FormState {
        &self.form
    }

    pub fn form_mut(&mut self) -> &mut FormState {
        &mut self.form
    }

    /// The filter inherited from the list the editor was opened over.
    #[must_use]
    pub fn filter(&self) -> Option<&str> {
        self.return_to.filter()
    }

    /// The profile's `connection.interface-name`, when it has one.
    #[must_use]
    pub fn interface_name(&self) -> Option<&str> {
        self.before.connection.interface_name.as_deref()
    }

    /// The connection name currently in the form.
    #[must_use]
    pub fn connection_name(&self) -> String {
        self.form
            .field(FieldKey::ConnectionId)
            .map_or_else(|| self.before.connection.id.clone(), Field::value)
    }

    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.form.changed()
    }

    #[must_use]
    pub fn is_editing(&self) -> bool {
        self.form.is_editing()
    }

    #[must_use]
    pub fn close_armed(&self) -> bool {
        self.close_armed
    }

    pub fn arm_close(&mut self) {
        self.close_armed = true;
    }

    pub fn disarm_close(&mut self) {
        self.close_armed = false;
    }

    /// Whether the form edits a WireGuard profile.
    #[must_use]
    pub fn has_wireguard(&self) -> bool {
        self.form.has_wireguard()
    }

    /// The peer index a second `remove_peer` would delete.
    #[must_use]
    pub fn remove_armed(&self) -> Option<usize> {
        self.remove_armed
    }

    pub fn arm_remove(&mut self, index: usize) {
        self.remove_armed = Some(index);
    }

    pub fn disarm_remove(&mut self) {
        self.remove_armed = None;
    }

    /// Append an empty peer section (WireGuard profiles only).
    pub fn add_peer(&mut self) {
        self.disarm_close();
        self.disarm_remove();
        self.form.add_peer();
    }

    /// Remove the peer under the cursor; returns its index.
    pub fn remove_peer(&mut self) -> Option<usize> {
        self.disarm_close();
        self.disarm_remove();
        self.form.remove_peer()
    }

    /// Generate a private key into the Private key field.
    pub fn generate_key(&mut self) {
        self.disarm_close();
        self.disarm_remove();
        self.form.generate_key();
    }

    /// Move the cursor to a field by key.
    pub fn set_cursor(&mut self, key: FieldKey) {
        self.disarm_close();
        self.form.set_cursor(key);
    }

    /// Change a text field's value directly.
    pub fn set_text(&mut self, key: FieldKey, value: impl Into<String>) {
        self.disarm_close();
        self.form.set_text(key, value);
    }

    /// Change a choice field's selection directly.
    pub fn set_choice(&mut self, key: FieldKey, index: usize) {
        self.disarm_close();
        self.form.set_choice(key, index);
    }

    pub fn next_field(&mut self) {
        self.disarm_close();
        self.form.next_field();
    }

    pub fn prev_field(&mut self) {
        self.disarm_close();
        self.form.prev_field();
    }

    pub fn top(&mut self) {
        self.disarm_close();
        self.form.top();
    }

    pub fn bottom(&mut self) {
        self.disarm_close();
        self.form.bottom();
    }

    pub fn begin_edit(&mut self) {
        self.disarm_close();
        self.form.begin_edit();
    }

    pub fn commit_edit(&mut self) {
        self.form.commit_edit();
    }

    pub fn cancel_edit(&mut self) {
        self.form.cancel_edit();
    }

    /// Send an editing request to the open text or secret buffer.
    pub fn handle_input(&mut self, request: InputRequest) {
        self.form.handle_input(request);
    }

    pub fn toggle(&mut self) {
        self.disarm_close();
        self.form.toggle();
    }

    pub fn cycle(&mut self, delta: i32) {
        self.disarm_close();
        self.form.cycle(delta);
    }

    #[must_use]
    pub fn into_mode(self) -> Mode {
        Mode::Browse(self.return_to)
    }

    /// Shared tail of both save paths: build the settings, let `adjust` tweak
    /// them, validate and compute the map.
    fn finish_save(
        &mut self,
        original: &RawSettings,
        uuid: Uuid,
        require_private_key: bool,
        adjust: impl FnOnce(&mut ProfileSettings),
    ) -> Result<PreparedSave, SaveError> {
        self.disarm_close();
        let mut settings = match self.form.settings(&self.before) {
            Ok(settings) => settings,
            Err(errors) => {
                self.form.set_errors(&errors);
                return Err(SaveError);
            }
        };
        adjust(&mut settings);
        let security = self.form.security_edit();
        let wireguard = self.form.wireguard_secrets();
        let openvpn = self.form.openvpn_secrets();
        if require_private_key
            && wireguard
                .as_ref()
                .is_none_or(|edit| edit.new_private_key.is_none())
        {
            self.form.set_errors(&[FormError::new(
                FieldKey::WireguardPrivateKey,
                "a private key is required (ctrl+g to generate one)",
            )]);
            return Err(SaveError);
        }
        let valid: ValidProfile = match profile::validate(
            &self.before,
            &settings,
            security.as_ref(),
            wireguard.as_ref(),
            openvpn.as_ref(),
        ) {
            Ok(valid) => valid,
            Err(errors) => {
                let errors = errors
                    .into_iter()
                    .filter_map(|error| {
                        FieldKey::from_settings_key(&error.field)
                            .map(|key| FormError::new(key, error.message))
                    })
                    .collect::<Vec<_>>();
                self.form.set_errors(&errors);
                return Err(SaveError);
            }
        };
        let map = profile::edit_to_map(original, &self.before, &valid);
        let wallet = wallet_change(&self.before, security.as_ref());
        Ok(PreparedSave {
            uuid,
            map,
            name: valid.settings().connection.id.clone(),
            wallet,
            connect: self.state.connect_after_create(),
        })
    }
}

/// Convert a settings key for a field-like value.
#[must_use]
pub fn format_list(items: &[String]) -> String {
    items.join(", ")
}

/// Parse a comma-separated list in nmcli syntax.  Blank entries are ignored.
#[must_use]
pub fn parse_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Format addresses as `addr/prefix, addr/prefix`.
#[must_use]
pub fn format_addresses<A: Display>(addresses: &[IpAddress<A>]) -> String {
    addresses
        .iter()
        .map(|entry| format!("{}/{}", entry.address, entry.prefix))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `addr/prefix, addr/prefix`, ignoring whitespace around entries.
pub fn parse_addresses<A: FromStr>(text: &str) -> Result<Vec<IpAddress<A>>, String> {
    let mut addresses = Vec::new();
    for entry in text.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (address, prefix) = entry
            .rsplit_once('/')
            .ok_or_else(|| format!("'{entry}' must be ADDRESS/PREFIX"))?;
        let address = address
            .trim()
            .parse::<A>()
            .map_err(|_| format!("'{address}' is not a valid address"))?;
        let prefix = prefix
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("'{prefix}' is not a valid prefix"))?;
        addresses.push(IpAddress { address, prefix });
    }
    Ok(addresses)
}

/// Format routes as `dest/prefix [next-hop] [metric]`.
#[must_use]
pub fn format_routes<A: Copy + Display>(routes: &[IpRoute<A>]) -> String {
    routes
        .iter()
        .map(|route| {
            let mut parts = vec![format!("{}/{}", route.dest, route.prefix)];
            if let Some(next_hop) = route.next_hop {
                parts.push(next_hop.to_string());
            }
            if let Some(metric) = route.metric {
                parts.push(metric.to_string());
            }
            parts.join(" ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `dest/prefix [next-hop] [metric]`, ignoring whitespace around entries.
pub fn parse_routes<A: FromStr>(text: &str) -> Result<Vec<IpRoute<A>>, String> {
    let mut routes = Vec::new();
    for entry in text.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let parts = entry.split_whitespace().collect::<Vec<_>>();
        let (dest, prefix) = parts
            .first()
            .ok_or_else(|| format!("'{entry}' must be DEST/PREFIX [NEXT-HOP] [METRIC]"))?
            .rsplit_once('/')
            .ok_or_else(|| format!("'{entry}' must be DEST/PREFIX [NEXT-HOP] [METRIC]"))?;
        let dest = dest
            .trim()
            .parse::<A>()
            .map_err(|_| format!("'{dest}' is not a valid route destination"))?;
        let prefix = prefix
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("'{prefix}' is not a valid prefix"))?;
        if parts.len() > 3 {
            return Err(format!("'{entry}' must be DEST/PREFIX [NEXT-HOP] [METRIC]"));
        }
        let (next_hop, metric) = match parts.as_slice() {
            [_] => (None, None),
            [_, second] => match second.parse::<A>() {
                Ok(next_hop) => (Some(next_hop), None),
                Err(_) => (
                    None,
                    Some(
                        second
                            .parse::<u32>()
                            .map_err(|_| format!("'{second}' must be a next-hop or a metric"))?,
                    ),
                ),
            },
            [_, next_hop, metric] => (
                Some(
                    next_hop
                        .parse::<A>()
                        .map_err(|_| format!("'{next_hop}' is not a valid next-hop"))?,
                ),
                Some(
                    metric
                        .parse::<u32>()
                        .map_err(|_| format!("'{metric}' is not a valid metric"))?,
                ),
            ),
            _ => unreachable!("length checked above"),
        };
        routes.push(IpRoute {
            dest,
            prefix,
            next_hop,
            metric,
        });
    }
    Ok(routes)
}

struct IpKeys {
    section: Section,
    method: FieldKey,
    addresses: FieldKey,
    gateway: FieldKey,
    dns: FieldKey,
    search: FieldKey,
    routes: FieldKey,
    route_table: FieldKey,
    ignore_auto_dns: FieldKey,
}

/// The five fields of one WireGuard peer section.
fn peer_fields(index: usize, peer: &WireguardPeer) -> Vec<Field> {
    let section = Section::Peer(index);
    vec![
        Field::text(
            FieldKey::Peer(index, PeerField::PublicKey),
            "Public key",
            section,
            peer.public_key.to_base64(),
        ),
        Field::text(
            FieldKey::Peer(index, PeerField::Endpoint),
            "Endpoint",
            section,
            peer.endpoint.clone().unwrap_or_default(),
        ),
        Field::text(
            FieldKey::Peer(index, PeerField::AllowedIps),
            "Allowed IPs",
            section,
            format_allowed_ips(&peer.allowed_ips),
        ),
        Field::text(
            FieldKey::Peer(index, PeerField::Keepalive),
            "Keepalive",
            section,
            peer.persistent_keepalive
                .map(|value| value.to_string())
                .unwrap_or_default(),
        ),
        Field::secret(
            FieldKey::Peer(index, PeerField::PresharedKey),
            "Preshared key",
            section,
        ),
    ]
}

/// Format allowed IPs as `10.99.0.0/24, fd99::/64`.
#[must_use]
pub fn format_allowed_ips(allowed_ips: &[IpNet]) -> String {
    allowed_ips
        .iter()
        .map(IpNet::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `10.99.0.0/24, fd99::/64`, ignoring whitespace around entries.
pub fn parse_allowed_ips(text: &str) -> Result<Vec<IpNet>, String> {
    let mut allowed_ips = Vec::new();
    for entry in text.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let net =
            IpNet::parse(entry).ok_or_else(|| format!("'{entry}' must be an IPv4 or IPv6 CIDR"))?;
        allowed_ips.push(net);
    }
    Ok(allowed_ips)
}

fn push_ip_fields<A: Copy + Display>(
    fields: &mut Vec<Field>,
    keys: IpKeys,
    settings: &IpSettings<A>,
) {
    let (methods, selected) = method_choices(&settings.method);
    fields.push(Field::choice(
        keys.method,
        "Method",
        keys.section,
        methods,
        selected,
    ));
    fields.push(Field::text(
        keys.addresses,
        "Addresses",
        keys.section,
        format_addresses(&settings.addresses),
    ));
    fields.push(Field::text(
        keys.gateway,
        "Gateway",
        keys.section,
        settings.gateway.clone().unwrap_or_default(),
    ));
    fields.push(Field::text(
        keys.dns,
        "DNS",
        keys.section,
        format_list(&settings.dns),
    ));
    fields.push(Field::text(
        keys.search,
        "Search domains",
        keys.section,
        format_list(&settings.dns_search),
    ));
    fields.push(Field::text(
        keys.routes,
        "Routes",
        keys.section,
        format_routes(&settings.routes),
    ));
    fields.push(Field::text(
        keys.route_table,
        "Route table",
        keys.section,
        settings
            .route_table
            .map(|value| value.to_string())
            .unwrap_or_default(),
    ));
    fields.push(Field::toggle(
        keys.ignore_auto_dns,
        "Ignore automatic DNS",
        keys.section,
        settings.ignore_auto_dns.unwrap_or(false),
    ));
}

fn band_choices(current: Band) -> (Vec<Choice>, usize) {
    let choices = vec![
        Choice::new("auto", "auto"),
        Choice::new("5 GHz (a)", "a"),
        Choice::new("2.4 GHz (bg)", "bg"),
    ];
    let selected = match current {
        Band::None => 0,
        Band::A => 1,
        Band::Bg => 2,
    };
    (choices, selected)
}

fn band_from_key(value: &str) -> Band {
    match value {
        "a" => Band::A,
        "bg" => Band::Bg,
        _ => Band::None,
    }
}

fn method_choices(current: &IpMethod) -> (Vec<Choice>, usize) {
    let mut choices = vec![
        Choice::new("auto", "auto"),
        Choice::new("manual", "manual"),
        Choice::new("link-local", "link-local"),
        Choice::new("shared", "shared"),
        Choice::new("disabled", "disabled"),
        Choice::new("ignore", "ignore"),
        Choice::new("dhcp", "dhcp"),
    ];
    if let IpMethod::Other(value) = current {
        let index = choices.len();
        choices.push(Choice::new(value.clone(), value.clone()));
        return (choices, index);
    }
    let key = ip_method_key(current);
    let selected = choices
        .iter()
        .position(|choice| choice.value == key)
        .unwrap_or(0);
    (choices, selected)
}

fn ip_method_key(method: &IpMethod) -> &str {
    match method {
        IpMethod::Auto => "auto",
        IpMethod::Manual => "manual",
        IpMethod::LinkLocal => "link-local",
        IpMethod::Shared => "shared",
        IpMethod::Disabled => "disabled",
        IpMethod::Ignore => "ignore",
        IpMethod::Dhcp => "dhcp",
        IpMethod::Other(value) => value,
    }
}

fn ip_method_from_key(value: &str, previous: &IpMethod) -> IpMethod {
    if ip_method_key(previous) == value {
        return previous.clone();
    }
    match value {
        "auto" => IpMethod::Auto,
        "manual" => IpMethod::Manual,
        "link-local" => IpMethod::LinkLocal,
        "shared" => IpMethod::Shared,
        "disabled" => IpMethod::Disabled,
        "ignore" => IpMethod::Ignore,
        "dhcp" => IpMethod::Dhcp,
        other => IpMethod::Other(other.to_owned()),
    }
}

fn key_mgmt_label(key_mgmt: &profile::KeyMgmt) -> String {
    match key_mgmt {
        profile::KeyMgmt::None => "none".to_owned(),
        profile::KeyMgmt::WpaPsk => "wpa-psk".to_owned(),
        profile::KeyMgmt::Sae => "sae".to_owned(),
        profile::KeyMgmt::WpaEap => "wpa-eap".to_owned(),
        profile::KeyMgmt::Other(value) => value.clone(),
    }
}

fn storage_label(storage: PskStorage) -> &'static str {
    match storage {
        PskStorage::System => "System",
        PskStorage::Wallet => "Wallet",
        PskStorage::AskEveryTime => "Ask every time",
    }
}

/// Whether the profile's security section must stay read-only (`key-mgmt` is
/// something the editor does not model, e.g. WEP, or an unparsable 802.1X
/// method).
fn is_read_only_security(
    security: Option<&profile::WirelessSecurity>,
    eap: Option<&EapSection>,
) -> bool {
    match security.and_then(|security| security.key_mgmt.as_ref()) {
        Some(profile::KeyMgmt::Other(_)) => true,
        Some(profile::KeyMgmt::WpaEap) => !eap.is_some_and(EapSection::is_editable),
        _ => false,
    }
}

/// The mode a profile's security section represents.
fn security_mode_of(security: Option<&profile::WirelessSecurity>) -> SecurityMode {
    match security.and_then(|security| security.key_mgmt.as_ref()) {
        Some(profile::KeyMgmt::WpaPsk) => SecurityMode::Wpa2,
        Some(profile::KeyMgmt::Sae) => SecurityMode::Wpa3,
        Some(profile::KeyMgmt::WpaEap) => SecurityMode::Enterprise,
        _ => SecurityMode::Open,
    }
}

fn security_mode_choices(current: SecurityMode) -> (Vec<Choice>, usize) {
    let choices = vec![
        Choice::new("Open", SecurityMode::Open.as_key()),
        Choice::new("WPA2", SecurityMode::Wpa2.as_key()),
        Choice::new("WPA3", SecurityMode::Wpa3.as_key()),
        Choice::new("WPA & WPA2 Enterprise", SecurityMode::Enterprise.as_key()),
    ];
    let selected = choices
        .iter()
        .position(|choice| choice.value == current.as_key())
        .unwrap_or(0);
    (choices, selected)
}

/// Append the editable 802.1X rows.  They are hidden unless the security mode
/// is Enterprise, except in the read-only path where they are converted
/// afterwards.
fn push_eap_fields(fields: &mut Vec<Field>, section: Option<&EapSection>, editable: bool) {
    let default;
    let eap = match section {
        Some(EapSection::ReadOnly { label }) => {
            fields.push(Field::read_only(
                FieldKey::SecurityEapMethod,
                "EAP method",
                Section::Eap,
                label.clone(),
            ));
            return;
        }
        Some(EapSection::Editable(eap)) => eap,
        None => {
            default = EapSettings::default();
            &default
        }
    };
    let (methods, selected) = eap_method_choices(&eap.method);
    fields.push(Field::choice(
        FieldKey::SecurityEapMethod,
        "EAP method",
        Section::Eap,
        methods,
        selected,
    ));
    let (choices, selected) = phase2_choices(&eap.method, eap.method.inner_value());
    fields.push(Field::choice(
        FieldKey::SecurityPhase2,
        "Phase 2",
        Section::Eap,
        choices,
        selected,
    ));
    fields.push(Field::text(
        FieldKey::SecurityIdentity,
        "Identity",
        Section::Eap,
        eap.identity.clone(),
    ));
    fields.push(Field::text(
        FieldKey::SecurityAnonymousIdentity,
        "Anonymous identity",
        Section::Eap,
        eap.anonymous_identity.clone().unwrap_or_default(),
    ));
    fields.push(Field::text(
        FieldKey::SecurityDomainSuffixMatch,
        "Domain suffix",
        Section::Eap,
        eap.domain_suffix_match.clone().unwrap_or_default(),
    ));
    if let Some(domain_match) = &eap.domain_match {
        fields.push(Field::read_only(
            FieldKey::SecurityDomainMatch,
            "Domain match",
            Section::Eap,
            domain_match.clone(),
        ));
    }
    if !eap.altsubject_matches.is_empty() {
        fields.push(Field::read_only(
            FieldKey::SecurityAltSubjectMatches,
            "Alt subject matches",
            Section::Eap,
            eap.altsubject_matches.join("; "),
        ));
    }
    match &eap.ca {
        CaMode::Stored => fields.push(Field::read_only(
            FieldKey::SecurityCa,
            "CA",
            Section::Eap,
            "certificate stored in the profile".to_owned(),
        )),
        CaMode::Other => fields.push(Field::read_only(
            FieldKey::SecurityCa,
            "CA",
            Section::Eap,
            "other CA configuration (kept unchanged)".to_owned(),
        )),
        ca => {
            let (choices, selected) = ca_choices(ca);
            fields.push(Field::choice(
                FieldKey::SecurityCa,
                "CA",
                Section::Eap,
                choices,
                selected,
            ));
        }
    }
    fields.push(Field::text(
        FieldKey::SecurityCaFile,
        "CA file",
        Section::Eap,
        match &eap.ca {
            CaMode::File(path) => path.clone(),
            _ => String::new(),
        },
    ));
    fields.push(Field::read_only(
        FieldKey::SecurityNoCaWarning,
        "Warn",
        Section::Eap,
        no_ca_warning(&eap.method).to_owned(),
    ));
    fields.push(Field::read_only(
        FieldKey::SecuritySystemDomainWarning,
        "Warn",
        Section::Eap,
        "any public CA's certificate is accepted: set the server domain".to_owned(),
    ));
    fields.push(Field::read_only(
        FieldKey::SecurityEapStorage,
        "Password storage",
        Section::Eap,
        storage_label(eap.password_flags.storage).to_owned(),
    ));
    if eap.password_flags.storage != PskStorage::System {
        fields.push(Field::read_only(
            FieldKey::SecurityEapStorageNote,
            "Note",
            Section::Eap,
            "agent-owned: editing needs the next version".to_owned(),
        ));
    }
    if editable {
        fields.push(Field::secret(
            FieldKey::SecurityEapPassword,
            "Password",
            Section::Eap,
        ));
    }
}

/// Why checking the server name matters, by inner method, when no CA is set.
fn no_ca_warning(method: &EapMethod) -> &'static str {
    let cleartext = matches!(
        method,
        EapMethod::Peap(PeapInner::Gtc)
            | EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Pap | NonEapInner::Chap))
            | EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Gtc))
    );
    if cleartext {
        "no CA: an imitating network gets your password in clear"
    } else {
        "no CA: an imitating network can capture a crackable password hash"
    }
}

fn eap_method_choices(current: &EapMethod) -> (Vec<Choice>, usize) {
    let choices = vec![
        Choice::new("Protected EAP (PEAP)", "peap"),
        Choice::new("Tunneled TLS", "ttls"),
    ];
    let key = current.as_str();
    let selected = choices
        .iter()
        .position(|choice| choice.value == key)
        .unwrap_or(0);
    (choices, selected)
}

fn eap_method_from_key(value: &str) -> EapMethod {
    match value {
        "ttls" => EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Pap)),
        _ => EapMethod::Peap(PeapInner::Mschapv2),
    }
}

fn phase2_choices(method: &EapMethod, current: &str) -> (Vec<Choice>, usize) {
    let choices: Vec<Choice> = method
        .inner_choices()
        .iter()
        .map(|choice| Choice::new(choice.label, choice.value))
        .collect();
    let selected = choices
        .iter()
        .position(|choice| choice.value == current)
        .unwrap_or(0);
    (choices, selected)
}

fn ca_choices(current: &CaMode) -> (Vec<Choice>, usize) {
    let choices = vec![
        Choice::new("None (do not verify)", "none"),
        Choice::new("System CA store", "system"),
        Choice::new("File", "file"),
    ];
    let key = match current {
        CaMode::None => "none",
        CaMode::System => "system",
        CaMode::File(_) => "file",
        CaMode::Stored => "stored",
        CaMode::Other => "other",
    };
    let selected = choices
        .iter()
        .position(|choice| choice.value == key)
        .unwrap_or(0);
    (choices, selected)
}

fn ca_from_key(value: &str) -> CaMode {
    match value {
        "system" => CaMode::System,
        // The file path is filled in from the next field.
        "file" => CaMode::File(String::new()),
        _ => CaMode::None,
    }
}

fn security_mode_from_key(value: &str) -> SecurityMode {
    SecurityMode::from_key(value).unwrap_or(SecurityMode::Open)
}

fn storage_choices(current: PskStorage) -> (Vec<Choice>, usize) {
    let choices = vec![
        Choice::new("System", storage_key(PskStorage::System)),
        Choice::new("Wallet", storage_key(PskStorage::Wallet)),
        Choice::new("Ask every time", storage_key(PskStorage::AskEveryTime)),
    ];
    let selected = choices
        .iter()
        .position(|choice| choice.value == storage_key(current))
        .unwrap_or(0);
    (choices, selected)
}

fn storage_key(storage: PskStorage) -> &'static str {
    match storage {
        PskStorage::System => "system",
        PskStorage::Wallet => "wallet",
        PskStorage::AskEveryTime => "ask",
    }
}

fn storage_from_key(value: &str) -> PskStorage {
    match value {
        "wallet" => PskStorage::Wallet,
        "ask" => PskStorage::AskEveryTime,
        _ => PskStorage::System,
    }
}

fn openvpn_type_choices(current: &OpenVpnConnectionType) -> (Vec<Choice>, usize) {
    let mut choices = vec![
        Choice::new(
            OpenVpnConnectionType::Tls.label(),
            OpenVpnConnectionType::Tls.as_str(),
        ),
        Choice::new(
            OpenVpnConnectionType::Password.label(),
            OpenVpnConnectionType::Password.as_str(),
        ),
        Choice::new(
            OpenVpnConnectionType::PasswordTls.label(),
            OpenVpnConnectionType::PasswordTls.as_str(),
        ),
        Choice::new(
            OpenVpnConnectionType::StaticKey.label(),
            OpenVpnConnectionType::StaticKey.as_str(),
        ),
    ];
    let key = current.as_str();
    if let Some(index) = choices.iter().position(|choice| choice.value == key) {
        return (choices, index);
    }
    let index = choices.len();
    choices.push(Choice::new(current.label(), key));
    (choices, index)
}

fn openvpn_dev_choices(current: &OpenVpnDev) -> (Vec<Choice>, usize) {
    let mut choices = vec![
        Choice::new(OpenVpnDev::Tun.label(), OpenVpnDev::Tun.as_str()),
        Choice::new(OpenVpnDev::Tap.label(), OpenVpnDev::Tap.as_str()),
    ];
    let key = current.as_str();
    if let Some(index) = choices.iter().position(|choice| choice.value == key) {
        return (choices, index);
    }
    let index = choices.len();
    choices.push(Choice::new(current.label(), key));
    (choices, index)
}

fn openvpn_ta_dir_choices(current: Option<&OpenVpnTaDir>) -> (Vec<Choice>, usize) {
    let mut choices = vec![
        Choice::new("None", "none"),
        Choice::new(OpenVpnTaDir::Zero.label(), OpenVpnTaDir::Zero.as_str()),
        Choice::new(OpenVpnTaDir::One.label(), OpenVpnTaDir::One.as_str()),
    ];
    let key = current.map(OpenVpnTaDir::as_str).unwrap_or("none");
    if let Some(index) = choices.iter().position(|choice| choice.value == key) {
        return (choices, index);
    }
    let index = choices.len();
    let label = current.map(OpenVpnTaDir::label).unwrap_or(key);
    choices.push(Choice::new(label, key));
    (choices, index)
}

fn openvpn_ta_dir_from_key(value: &str) -> Option<OpenVpnTaDir> {
    match value {
        "none" => None,
        "0" => Some(OpenVpnTaDir::Zero),
        "1" => Some(OpenVpnTaDir::One),
        other => Some(OpenVpnTaDir::Other(other.to_owned())),
    }
}

fn openvpn_remote_cert_tls_choices(current: Option<&OpenVpnRemoteCertTls>) -> (Vec<Choice>, usize) {
    let mut choices = vec![
        Choice::new("None", "none"),
        Choice::new(
            OpenVpnRemoteCertTls::Server.label(),
            OpenVpnRemoteCertTls::Server.as_str(),
        ),
        Choice::new(
            OpenVpnRemoteCertTls::Client.label(),
            OpenVpnRemoteCertTls::Client.as_str(),
        ),
    ];
    let key = current.map(OpenVpnRemoteCertTls::as_str).unwrap_or("none");
    if let Some(index) = choices.iter().position(|choice| choice.value == key) {
        return (choices, index);
    }
    let index = choices.len();
    let label = current.map(OpenVpnRemoteCertTls::label).unwrap_or(key);
    choices.push(Choice::new(label, key));
    (choices, index)
}

fn openvpn_remote_cert_tls_from_key(value: &str) -> Option<OpenVpnRemoteCertTls> {
    match value {
        "none" => None,
        "server" => Some(OpenVpnRemoteCertTls::Server),
        "client" => Some(OpenVpnRemoteCertTls::Client),
        other => Some(OpenVpnRemoteCertTls::Other(other.to_owned())),
    }
}

fn non_empty(value: &str) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.to_owned())
}

fn preserved_bool(original: Option<bool>, value: bool, default: bool) -> Option<bool> {
    if value == original.unwrap_or(default) {
        original
    } else {
        Some(value)
    }
}

fn parse_mac(text: &str) -> Option<MacSetting> {
    let text = text.trim();
    (!text.is_empty()).then(|| MacSetting::parse(text))
}

fn parse_bssid(text: &str, errors: &mut Vec<FormError>) -> Option<[u8; 6]> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match MacSetting::parse(text) {
        MacSetting::Address(bytes) => Some(bytes),
        _ => {
            errors.push(FormError::new(
                FieldKey::WifiBssid,
                "BSSID must be a MAC address",
            ));
            None
        }
    }
}

fn parse_optional_u32(
    text: &str,
    key: FieldKey,
    message: &str,
    errors: &mut Vec<FormError>,
) -> Option<u32> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match text.parse::<u32>() {
        Ok(value) => Some(value),
        Err(_) => {
            errors.push(FormError::new(key, message));
            None
        }
    }
}

fn parse_optional_u16(
    text: &str,
    key: FieldKey,
    message: &str,
    errors: &mut Vec<FormError>,
) -> Option<u16> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match text.parse::<u16>() {
        Ok(value) => Some(value),
        Err(_) => {
            errors.push(FormError::new(key, message));
            None
        }
    }
}

fn parse_integer<T: FromStr>(
    text: &str,
    key: FieldKey,
    message: &str,
    errors: &mut Vec<FormError>,
) -> Option<T> {
    match text.trim().parse::<T>() {
        Ok(value) => Some(value),
        Err(_) => {
            errors.push(FormError::new(key, message));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        format_addresses, format_list, format_routes, parse_addresses, parse_list, parse_routes,
    };
    use crate::nm::profile::{IpAddress, IpRoute};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn list_round_trips_with_whitespace_and_empty_entries() {
        assert_eq!(
            format_list(&["example.org".into(), "lan".into()]),
            "example.org, lan"
        );
        assert_eq!(
            parse_list(" example.org ,  lan , "),
            vec!["example.org", "lan"]
        );
        assert!(parse_list("   ").is_empty());
    }

    #[test]
    fn ipv4_addresses_round_trip() {
        let addresses = vec![
            IpAddress {
                address: Ipv4Addr::new(192, 168, 1, 10),
                prefix: 24,
            },
            IpAddress {
                address: Ipv4Addr::new(10, 0, 0, 5),
                prefix: 8,
            },
        ];
        let text = "192.168.1.10/24, 10.0.0.5/8";
        assert_eq!(format_addresses(&addresses), text);
        assert_eq!(
            parse_addresses::<Ipv4Addr>(" 192.168.1.10/24 , 10.0.0.5/8 ").unwrap(),
            addresses
        );
        assert!(parse_addresses::<Ipv4Addr>("").unwrap().is_empty());
        assert!(parse_addresses::<Ipv4Addr>("192.168.1.10").is_err());
        assert!(parse_addresses::<Ipv4Addr>("nope/24").is_err());
        assert!(parse_addresses::<Ipv4Addr>("192.168.1.10/nope").is_err());
    }

    #[test]
    fn ipv6_addresses_round_trip() {
        let addresses = vec![IpAddress {
            address: "fd00::10".parse::<Ipv6Addr>().unwrap(),
            prefix: 64,
        }];
        assert_eq!(format_addresses(&addresses), "fd00::10/64");
        assert_eq!(
            parse_addresses::<Ipv6Addr>("fd00::10/64").unwrap(),
            addresses
        );
    }

    #[test]
    fn routes_round_trip_with_optional_parts() {
        let routes = vec![
            IpRoute {
                dest: Ipv4Addr::new(172, 16, 0, 0),
                prefix: 12,
                next_hop: Some(Ipv4Addr::new(192, 168, 1, 254)),
                metric: Some(100),
            },
            IpRoute {
                dest: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8,
                next_hop: None,
                metric: Some(5),
            },
            IpRoute {
                dest: Ipv4Addr::new(192, 168, 0, 0),
                prefix: 16,
                next_hop: None,
                metric: None,
            },
        ];
        assert_eq!(
            format_routes(&routes),
            "172.16.0.0/12 192.168.1.254 100, 10.0.0.0/8 5, 192.168.0.0/16"
        );
        assert_eq!(
            parse_routes::<Ipv4Addr>(
                " 172.16.0.0/12 192.168.1.254 100 , 10.0.0.0/8 5 , 192.168.0.0/16 "
            )
            .unwrap(),
            routes
        );
        assert!(parse_routes::<Ipv4Addr>("").unwrap().is_empty());
        assert!(parse_routes::<Ipv4Addr>("172.16.0.0").is_err());
        assert!(parse_routes::<Ipv4Addr>("172.16.0.0/12 nope 100").is_err());
        assert!(parse_routes::<Ipv4Addr>("172.16.0.0/12 192.168.1.254 100 extra").is_err());
    }
}
