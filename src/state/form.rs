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

use std::{fmt::Display, str::FromStr};

use tui_input::Input;
use uuid::Uuid;

use crate::nm::profile::{
    self, Band, IpAddress, IpMethod, IpRoute, IpSettings, MacSetting, ProfileSettings, PskStorage,
    RawSettings, ValidProfile,
};
use crate::state::mode::{Browse, Mode};

/// A section heading in the form.  Sections are only built for settings the
/// profile actually has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    General,
    Wifi,
    Security,
    Ethernet,
    Ipv4,
    Ipv6,
}

impl Section {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Wifi => "Wi-Fi",
            Self::Security => "Security",
            Self::Ethernet => "Ethernet",
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }
}

/// One editable or read-only value in the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKey {
    ConnectionId,
    InterfaceName,
    Autoconnect,
    AutoconnectPriority,
    WifiSsid,
    WifiHidden,
    WifiBand,
    WifiBssid,
    WifiMac,
    WifiMtu,
    SecurityKeyMgmt,
    SecurityStorage,
    EthernetMtu,
    EthernetMac,
    Ipv4Method,
    Ipv4Addresses,
    Ipv4Gateway,
    Ipv4Dns,
    Ipv4Search,
    Ipv4Routes,
    Ipv4IgnoreAutoDns,
    Ipv6Method,
    Ipv6Addresses,
    Ipv6Gateway,
    Ipv6Dns,
    Ipv6Search,
    Ipv6Routes,
    Ipv6IgnoreAutoDns,
}

impl FieldKey {
    /// The settings key a validation error uses for this field.
    #[must_use]
    pub fn settings_key(self) -> &'static str {
        match self {
            Self::ConnectionId => "connection.id",
            Self::InterfaceName => "connection.interface-name",
            Self::Autoconnect => "connection.autoconnect",
            Self::AutoconnectPriority => "connection.autoconnect-priority",
            Self::WifiSsid => "802-11-wireless.ssid",
            Self::WifiHidden => "802-11-wireless.hidden",
            Self::WifiBand => "802-11-wireless.band",
            Self::WifiBssid => "802-11-wireless.bssid",
            Self::WifiMac => "802-11-wireless.assigned-mac-address",
            Self::WifiMtu => "802-11-wireless.mtu",
            Self::SecurityKeyMgmt => "802-11-wireless-security.key-mgmt",
            Self::SecurityStorage => "802-11-wireless-security.psk-flags",
            Self::EthernetMtu => "802-3-ethernet.mtu",
            Self::EthernetMac => "802-3-ethernet.assigned-mac-address",
            Self::Ipv4Method => "ipv4.method",
            Self::Ipv4Addresses => "ipv4.addresses",
            Self::Ipv4Gateway => "ipv4.gateway",
            Self::Ipv4Dns => "ipv4.dns",
            Self::Ipv4Search => "ipv4.dns-search",
            Self::Ipv4Routes => "ipv4.routes",
            Self::Ipv4IgnoreAutoDns => "ipv4.ignore-auto-dns",
            Self::Ipv6Method => "ipv6.method",
            Self::Ipv6Addresses => "ipv6.addresses",
            Self::Ipv6Gateway => "ipv6.gateway",
            Self::Ipv6Dns => "ipv6.dns",
            Self::Ipv6Search => "ipv6.dns-search",
            Self::Ipv6Routes => "ipv6.routes",
            Self::Ipv6IgnoreAutoDns => "ipv6.ignore-auto-dns",
        }
    }

    /// Map a validation error's settings key back to its form field.
    #[must_use]
    pub fn from_settings_key(key: &str) -> Option<Self> {
        Some(match key {
            "connection.id" => Self::ConnectionId,
            "connection.interface-name" => Self::InterfaceName,
            "connection.autoconnect" => Self::Autoconnect,
            "connection.autoconnect-priority" => Self::AutoconnectPriority,
            "802-11-wireless.ssid" => Self::WifiSsid,
            "802-11-wireless.hidden" => Self::WifiHidden,
            "802-11-wireless.band" => Self::WifiBand,
            "802-11-wireless.bssid" => Self::WifiBssid,
            "802-11-wireless.assigned-mac-address" => Self::WifiMac,
            "802-11-wireless.mtu" => Self::WifiMtu,
            "802-11-wireless-security.key-mgmt" => Self::SecurityKeyMgmt,
            "802-11-wireless-security.psk-flags" => Self::SecurityStorage,
            "802-3-ethernet.mtu" => Self::EthernetMtu,
            "802-3-ethernet.assigned-mac-address" => Self::EthernetMac,
            "ipv4.method" => Self::Ipv4Method,
            "ipv4.addresses" => Self::Ipv4Addresses,
            "ipv4.gateway" => Self::Ipv4Gateway,
            "ipv4.dns" => Self::Ipv4Dns,
            "ipv4.dns-search" => Self::Ipv4Search,
            "ipv4.routes" => Self::Ipv4Routes,
            "ipv4.ignore-auto-dns" => Self::Ipv4IgnoreAutoDns,
            "ipv6.method" => Self::Ipv6Method,
            "ipv6.addresses" => Self::Ipv6Addresses,
            "ipv6.gateway" => Self::Ipv6Gateway,
            "ipv6.dns" => Self::Ipv6Dns,
            "ipv6.dns-search" => Self::Ipv6Search,
            "ipv6.routes" => Self::Ipv6Routes,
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
    Toggle,
    Choice(Vec<Choice>),
    ReadOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldValue {
    Text(String),
    Toggle(bool),
    Choice(usize),
    ReadOnly(String),
}

/// One row in the form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    key: FieldKey,
    label: String,
    section: Section,
    kind: FieldKind,
    value: FieldValue,
    initial: FieldValue,
    error: Option<String>,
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
        }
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
    pub fn is_toggle(&self) -> bool {
        matches!(self.kind, FieldKind::Toggle)
    }

    #[must_use]
    pub fn is_choice(&self) -> bool {
        matches!(self.kind, FieldKind::Choice(_))
    }

    /// The value as it is displayed, already formatted for its kind.
    #[must_use]
    pub fn value(&self) -> String {
        match &self.value {
            FieldValue::Text(value) | FieldValue::ReadOnly(value) => value.clone(),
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
        if self.kind == FieldKind::Text {
            self.value = FieldValue::Text(value);
            self.error = None;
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

/// A text field is open in an [`Input`] buffer at `index`.
#[derive(Debug, Clone)]
pub struct EditField {
    index: usize,
    input: Input,
}

/// A form with its current interaction state.
#[derive(Debug, Clone)]
pub struct Form<S> {
    fields: Vec<Field>,
    cursor: usize,
    state: S,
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

        if let Some(security) = &settings.security {
            fields.push(Field::read_only(
                FieldKey::SecurityKeyMgmt,
                "Key management",
                Section::Security,
                security
                    .key_mgmt
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), key_mgmt_label),
            ));
            fields.push(Field::read_only(
                FieldKey::SecurityStorage,
                "Password storage",
                Section::Security,
                storage_label(security.psk_flags.storage).to_owned(),
            ));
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
        }
    }

    /// Move to the next editable field, skipping read-only rows.
    pub fn next_field(&mut self) {
        self.step(1);
    }

    /// Move to the previous editable field, skipping read-only rows.
    pub fn prev_field(&mut self) {
        self.step(-1);
    }

    pub fn top(&mut self) {
        if let Some(index) = self.fields.iter().position(|field| !field.is_read_only()) {
            self.cursor = index;
        }
    }

    pub fn bottom(&mut self) {
        if let Some(index) = self.fields.iter().rposition(|field| !field.is_read_only()) {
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
            if !self.fields[index as usize].is_read_only() {
                self.cursor = index as usize;
                return;
            }
        }
    }

    /// Enter edit mode when the cursor is on a text field.
    ///
    /// Returns the form back unchanged when the cursor is not on a text field,
    /// so a non-text field can never open a buffer.
    pub fn begin_edit(self) -> Result<Form<EditField>, Self> {
        let Some(field) = self.fields.get(self.cursor) else {
            return Err(self);
        };
        if !field.is_text() {
            return Err(self);
        }
        let Some(value) = field.text_value() else {
            return Err(self);
        };
        let input = Input::new(value.to_owned());
        Ok(Form {
            fields: self.fields,
            cursor: self.cursor,
            state: EditField {
                index: self.cursor,
                input,
            },
        })
    }

    /// Flip a toggle or advance a choice.
    pub fn toggle(&mut self) {
        let Some(field) = self.fields.get_mut(self.cursor) else {
            return;
        };
        match &mut field.value {
            FieldValue::Toggle(value) => *value = !*value,
            FieldValue::Choice(_) => field.choice_next(1),
            _ => {}
        }
    }

    /// Cycle the choice under the cursor.
    pub fn cycle(&mut self, delta: i32) {
        let Some(field) = self.fields.get_mut(self.cursor) else {
            return;
        };
        field.choice_next(delta);
    }

    /// Change a text field's value directly (used by tests and focused edits).
    pub fn set_text(&mut self, key: FieldKey, value: impl Into<String>) {
        if let Some(field) = self.fields.iter_mut().find(|field| field.key == key) {
            field.set_text(value.into());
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
        if let Some(value) = self.toggle_value(keys.ignore_auto_dns) {
            after.ignore_auto_dns = preserved_bool(before.ignore_auto_dns, value, false);
        }
    }

    fn field(&self, key: FieldKey) -> Option<&Field> {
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
    pub fn input(&self) -> &Input {
        &self.state.input
    }

    pub fn input_mut(&mut self) -> &mut Input {
        &mut self.state.input
    }

    #[must_use]
    pub fn field_index(&self) -> usize {
        self.state.index
    }

    /// Commit the buffer to its field and return to navigation.
    #[must_use]
    pub fn commit(mut self) -> Form<Navigate> {
        let value = self.state.input.value().to_owned();
        if let Some(field) = self.fields.get_mut(self.state.index) {
            field.set_text(value);
        }
        Form {
            fields: self.fields,
            cursor: self.cursor,
            state: Navigate,
        }
    }

    /// Drop the buffer and return to navigation with the old value.
    #[must_use]
    pub fn cancel(self) -> Form<Navigate> {
        Form {
            fields: self.fields,
            cursor: self.cursor,
            state: Navigate,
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

    #[must_use]
    pub fn changed(&self) -> bool {
        self.fields.iter().any(Field::changed)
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

    /// The open input and its field index, when a text field is being edited.
    #[must_use]
    pub fn editing(&self) -> Option<(usize, &Input)> {
        match self {
            Self::Edit(form) => Some((form.field_index(), form.input())),
            Self::Navigate(_) => None,
        }
    }

    pub fn input_mut(&mut self) -> Option<&mut Input> {
        match self {
            Self::Edit(form) => Some(form.input_mut()),
            Self::Navigate(_) => None,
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
    }
}

/// A save failed; the errors are attached to the form's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveError;

/// A save that passed parsing and validation, ready for [`profile::edit_to_map`].
#[derive(Debug, Clone)]
pub struct PreparedSave {
    pub uuid: Uuid,
    pub map: RawSettings,
    pub name: String,
}

/// The saved-profile editor: the original map, the parsed "before" model and
/// the active form.
#[derive(Debug)]
pub struct ProfileEditor {
    uuid: Uuid,
    original: RawSettings,
    before: ProfileSettings,
    form: FormState,
    return_to: Browse,
    close_armed: bool,
}

impl ProfileEditor {
    #[must_use]
    pub fn new(
        uuid: Uuid,
        original: RawSettings,
        before: ProfileSettings,
        return_to: Browse,
    ) -> Self {
        let form = FormState::Navigate(Form::from_profile(&before, &original));
        Self {
            uuid,
            original,
            before,
            form,
            return_to,
            close_armed: false,
        }
    }

    #[must_use]
    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    #[must_use]
    pub fn original(&self) -> &RawSettings {
        &self.original
    }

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

    pub fn input_mut(&mut self) -> Option<&mut Input> {
        self.form.input_mut()
    }

    pub fn toggle(&mut self) {
        self.disarm_close();
        self.form.toggle();
    }

    pub fn cycle(&mut self, delta: i32) {
        self.disarm_close();
        self.form.cycle(delta);
    }

    /// Build, validate and turn the form into the map to write.
    ///
    /// On failure the errors are attached to their fields and the cursor is
    /// moved to the first one; the caller stays in the editor.
    pub fn prepare_save(&mut self) -> Result<PreparedSave, SaveError> {
        self.disarm_close();
        let settings = match self.form.settings(&self.before) {
            Ok(settings) => settings,
            Err(errors) => {
                self.form.set_errors(&errors);
                return Err(SaveError);
            }
        };
        let valid: ValidProfile = match profile::validate(&settings) {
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
        let map = profile::edit_to_map(&self.original, &self.before, &valid);
        Ok(PreparedSave {
            uuid: self.uuid,
            map,
            name: valid.settings().connection.id.clone(),
        })
    }

    #[must_use]
    pub fn into_mode(self) -> Mode {
        Mode::Browse(self.return_to)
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
    ignore_auto_dns: FieldKey,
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
