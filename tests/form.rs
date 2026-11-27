//! Profile editor form and reducer tests.

mod common;

#[path = "support/settings.rs"]
mod settings;

use std::collections::HashMap;
use std::time::Instant;

use nmrs::raw::zvariant::{OwnedValue, Str, Value};
use nmrui::{
    action::{Action, BackendEvent, Command, Operation, Secret, WalletChange},
    app::App,
    nm::{
        NewProfileKind, RawSettings, SecurityKind, Target, WifiNetwork,
        profile::{self, ProfileSettings},
    },
    state::form::{Existing, FieldKey, Form, New, PeerField, ProfileEditor},
    state::mode::{Browse, Mode},
};
use pretty_assertions::assert_eq;
use uuid::Uuid;

use common::{WIRED, select_saved};

fn now() -> Instant {
    Instant::now()
}

fn open_editor(app: &mut App, uuid: Uuid, fixture: &str) -> RawSettings {
    let raw = settings::load(fixture);
    open_editor_raw(app, uuid, raw.clone());
    raw
}

fn open_editor_raw(app: &mut App, uuid: Uuid, raw: RawSettings) {
    let dispatch = app.dispatch(Action::EditConnection, now());
    assert_eq!(dispatch.commands.len(), 1);
    assert!(matches!(dispatch.commands[0], Command::LoadProfile { .. }));
    assert!(matches!(app.mode(), Mode::Browse(_)));

    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid,
            result: Ok(raw),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
}

/// Import an OpenVPN file and open the editor for the temporary profile.
fn open_imported_editor(app: &mut App, fixture: &str) {
    let raw = settings::load(fixture);
    let _ = app.dispatch(Action::NewProfile, now());
    let _ = app.dispatch(Action::ImportFile, now());
    for character in "/tmp/ovpnfx.ovpn".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let _ = app.dispatch(Action::Enter, now());

    app.handle_backend_event(
        BackendEvent::ImportResult {
            result: Ok(common::OPENVPN),
        },
        now(),
    );
    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid: common::OPENVPN,
            result: Ok(raw),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
}

/// The Wi-Fi fixture switched to WPA2 with a system-owned password.
fn wpa2_system_raw() -> RawSettings {
    let mut raw = settings::load("wifi-hidden-sae.json");
    let security = raw
        .get_mut("802-11-wireless-security")
        .expect("security section");
    security.insert(
        "key-mgmt".to_owned(),
        OwnedValue::from(Str::from("wpa-psk")),
    );
    security.remove("psk-flags");
    raw
}

/// A saved PEAP profile with the literal settings a real NetworkManager
/// returns for the task's `nmcli` example.
fn enterprise_raw() -> RawSettings {
    let mut connection = HashMap::new();
    connection.insert("id".to_owned(), OwnedValue::from(Str::from("uni")));
    connection.insert(
        "uuid".to_owned(),
        OwnedValue::from(Str::from("8d3f1f40-2e3a-4e52-9a32-3f2c1b0e6a44")),
    );
    connection.insert(
        "type".to_owned(),
        OwnedValue::from(Str::from("802-11-wireless")),
    );
    let mut wireless = HashMap::new();
    wireless.insert(
        "ssid".to_owned(),
        OwnedValue::try_from(Value::from(b"Uni".to_vec())).expect("ssid"),
    );
    wireless.insert(
        "security".to_owned(),
        OwnedValue::from(Str::from("802-11-wireless-security")),
    );
    let mut security = HashMap::new();
    security.insert(
        "key-mgmt".to_owned(),
        OwnedValue::from(Str::from("wpa-eap")),
    );
    let mut eap = HashMap::new();
    eap.insert(
        "eap".to_owned(),
        OwnedValue::try_from(Value::from(vec!["peap".to_owned()])).expect("eap"),
    );
    eap.insert(
        "phase2-auth".to_owned(),
        OwnedValue::from(Str::from("mschapv2")),
    );
    eap.insert(
        "identity".to_owned(),
        OwnedValue::from(Str::from("probe-user")),
    );
    RawSettings::from([
        ("connection".to_owned(), connection),
        ("802-11-wireless".to_owned(), wireless),
        ("802-11-wireless-security".to_owned(), security),
        ("802-1x".to_owned(), eap),
    ])
}

fn map_text(map: &RawSettings, section: &str, key: &str) -> String {
    String::try_from(map[section][key].try_clone().expect("clone")).expect("string")
}

fn map_bytes(map: &RawSettings, section: &str, key: &str) -> Vec<u8> {
    Vec::<u8>::try_from(map[section][key].try_clone().expect("clone")).expect("bytes")
}

fn map_u32(map: &RawSettings, section: &str, key: &str) -> u32 {
    u32::try_from(map[section][key].try_clone().expect("clone")).expect("u32")
}

fn editor(app: &mut App) -> &mut ProfileEditor<Existing> {
    match app.mode_mut() {
        Mode::ProfileEditor(editor) => editor,
        _ => panic!("expected profile editor"),
    }
}

fn create_editor(app: &mut App) -> &mut ProfileEditor<New> {
    match app.mode_mut() {
        Mode::NewProfileEditor(editor) => editor,
        _ => panic!("expected new profile editor"),
    }
}

/// Open the create form for `kind` from the browse mode.
fn open_create(app: &mut App, kind: NewProfileKind) {
    app.dispatch(Action::NewProfile, now());
    app.dispatch(Action::SelectNewProfile(kind), now());
    assert!(matches!(app.mode(), Mode::NewProfileEditor(_)));
}

#[test]
fn ethernet_fixture_loads_into_the_editor_with_its_values() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    let _ = open_editor(&mut app, WIRED, "ethernet-static.json");

    let editor = editor(&mut app);
    let form = editor.form();
    assert_eq!(
        form.field(FieldKey::ConnectionId).unwrap().value(),
        "nmrui-fixture-eth"
    );
    assert_eq!(
        form.field(FieldKey::InterfaceName).unwrap().value(),
        "nmruifx0"
    );
    assert_eq!(form.field(FieldKey::Autoconnect).unwrap().value(), "off");
    assert_eq!(
        form.field(FieldKey::AutoconnectPriority).unwrap().value(),
        "5"
    );
    assert_eq!(form.field(FieldKey::EthernetMtu).unwrap().value(), "1400");
    assert_eq!(
        form.field(FieldKey::EthernetMac).unwrap().value(),
        "02:00:00:00:00:01"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Addresses).unwrap().value(),
        "192.168.50.10/24, 10.0.0.5/8"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Gateway).unwrap().value(),
        "192.168.50.1"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Dns).unwrap().value(),
        "1.1.1.1, 9.9.9.9"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Search).unwrap().value(),
        "example.org"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Routes).unwrap().value(),
        "172.16.0.0/12 192.168.50.254 100"
    );
    assert_eq!(
        form.field(FieldKey::Ipv4IgnoreAutoDns).unwrap().value(),
        "on"
    );
    assert_eq!(
        form.field(FieldKey::Ipv6Addresses).unwrap().value(),
        "fd00::10/64"
    );
    assert_eq!(form.field(FieldKey::Ipv6Dns).unwrap().value(), "fd00::53");
}

#[test]
fn wifi_fixture_loads_into_the_editor_with_its_values() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    let _ = open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    let editor = editor(&mut app);
    let form = editor.form();
    assert_eq!(
        form.field(FieldKey::WifiSsid).unwrap().value(),
        "Fixture Net"
    );
    assert_eq!(form.field(FieldKey::WifiHidden).unwrap().value(), "on");
    assert_eq!(form.field(FieldKey::WifiBand).unwrap().value(), "5 GHz (a)");
    assert_eq!(
        form.field(FieldKey::WifiBssid).unwrap().value(),
        "02:00:00:00:00:02"
    );
    assert_eq!(form.field(FieldKey::WifiMac).unwrap().value(), "random");
    assert_eq!(
        form.field(FieldKey::SecurityKeyMgmt).unwrap().value(),
        "WPA3"
    );
    assert_eq!(
        form.field(FieldKey::SecurityStorage).unwrap().value(),
        "Wallet"
    );
    assert_eq!(form.field(FieldKey::Ipv4Method).unwrap().value(), "auto");
    assert_eq!(
        form.field(FieldKey::Ipv4Dns).unwrap().value(),
        "192.168.1.53"
    );
    assert_eq!(
        form.field(FieldKey::Ipv6Method).unwrap().value(),
        "disabled"
    );
}

#[test]
fn navigation_skips_read_only_fields() {
    let raw = settings::load("wifi-hidden-sae.json");
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    assert!(!form.fields()[form.cursor()].is_read_only());
    form.top();
    assert!(!form.fields()[form.cursor()].is_read_only());
    form.bottom();
    assert!(!form.fields()[form.cursor()].is_read_only());

    for _ in 0..form.fields().len() + 2 {
        form.next_field();
        assert!(
            !form.fields()[form.cursor()].is_read_only(),
            "next_field landed on a read-only field"
        );
    }
}

fn field_index(editor: &ProfileEditor<Existing>, key: FieldKey) -> usize {
    editor
        .form()
        .fields()
        .iter()
        .position(|field| field.key() == key)
        .expect("field exists")
}

fn password_value<S>(form: &Form<S>) -> String {
    form.fields()
        .iter()
        .find(|field| field.key() == FieldKey::SecurityPassword)
        .map(|field| field.value())
        .expect("password field")
}

#[test]
fn the_security_password_starts_empty_and_is_masked() {
    let raw = settings::load("wifi-hidden-sae.json");
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    assert_eq!(
        password_value(&form),
        "",
        "the password is never pre-filled"
    );
    form.set_text(FieldKey::SecurityPassword, "hunter2!!");
    assert_eq!(password_value(&form), "•••••••••");
    assert!(!password_value(&form).contains("hunter"));
}

#[test]
fn typing_a_wallet_password_saves_it_through_the_worker() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    let raw = open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    editor(&mut app).set_cursor(FieldKey::SecurityPassword);
    app.dispatch(Action::EditField, now());
    for character in "hunter2!!".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now());
    let dispatch = app.dispatch(Action::SaveProfile, now());

    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::UpdateProfile { uuid, map, wallet } = &dispatch.commands[0] else {
        panic!("expected UpdateProfile");
    };
    assert_eq!(*uuid, common::OFFICE);
    // A wallet password never reaches the profile map: the worker stores it.
    assert_eq!(map, &raw);
    assert!(matches!(wallet, WalletChange::Store(psk) if psk.expose() == "hunter2!!"));
}

#[test]
fn switching_to_system_writes_the_password_and_deletes_the_wallet_entry() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    let editor = editor(&mut app);
    editor.set_choice(FieldKey::SecurityStorage, 0); // System
    editor.set_text(FieldKey::SecurityPassword, "hunter2!!");
    let dispatch = app.dispatch(Action::SaveProfile, now());

    let Command::UpdateProfile { uuid, map, wallet } = &dispatch.commands[0] else {
        panic!("expected UpdateProfile");
    };
    assert_eq!(*uuid, common::OFFICE);
    assert_eq!(map_u32(map, "802-11-wireless-security", "psk-flags"), 0);
    assert_eq!(
        map_text(map, "802-11-wireless-security", "psk"),
        "hunter2!!"
    );
    assert_eq!(map_text(map, "802-11-wireless-security", "key-mgmt"), "sae");
    assert!(matches!(wallet, WalletChange::Delete));
}

#[test]
fn switching_to_open_hides_the_password_and_storage_fields() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    let editor = editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 0); // Open
    let form = editor.form();

    let password = field_index(editor, FieldKey::SecurityPassword);
    let storage = field_index(editor, FieldKey::SecurityStorage);
    let mode = field_index(editor, FieldKey::SecurityKeyMgmt);
    assert!(form.is_hidden(password));
    assert!(form.is_hidden(storage));
    assert!(!form.is_visible(password));
    assert!(!form.is_visible(storage));
    assert!(form.is_visible(mode));
}

fn form_field_index<S>(form: &Form<S>, key: FieldKey) -> usize {
    form.fields()
        .iter()
        .position(|field| field.key() == key)
        .expect("field exists")
}

#[test]
fn enterprise_fields_are_shown_only_in_802_1x_mode() {
    let raw = enterprise_raw();
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    assert_eq!(
        form.field(FieldKey::SecurityKeyMgmt).unwrap().value(),
        "WPA & WPA2 Enterprise"
    );
    assert_eq!(
        form.field(FieldKey::SecurityEapMethod).unwrap().value(),
        "Protected EAP (PEAP)"
    );
    assert_eq!(
        form.field(FieldKey::SecurityPhase2).unwrap().value(),
        "MSCHAPv2"
    );
    assert_eq!(
        form.field(FieldKey::SecurityIdentity).unwrap().value(),
        "probe-user"
    );
    let identity = form_field_index(&form, FieldKey::SecurityIdentity);
    let password = form_field_index(&form, FieldKey::SecurityPassword);
    assert!(!form.is_hidden(identity));
    assert!(form.is_hidden(password));

    form.set_choice(FieldKey::SecurityKeyMgmt, 1); // WPA2
    assert!(form.is_hidden(identity));
    assert!(!form.is_hidden(password));

    form.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    assert!(!form.is_hidden(identity));
    assert!(form.is_hidden(password));
}

#[test]
fn an_unknown_eap_method_keeps_the_group_read_only() {
    let mut raw = enterprise_raw();
    raw.get_mut("802-1x").expect("802-1x section").insert(
        "eap".to_owned(),
        OwnedValue::try_from(Value::from(vec!["tls".to_owned()])).expect("eap"),
    );
    let model = profile::parse(&raw).settings;
    let form = Form::from_profile(&model, &raw);

    assert!(
        form.field(FieldKey::SecurityKeyMgmt)
            .unwrap()
            .is_read_only()
    );
    assert!(form.field(FieldKey::SecurityEapNote).is_some());
    assert!(
        form.field(FieldKey::SecurityEapMethod)
            .unwrap()
            .is_read_only()
    );
    // A read-only section carries only the raw method label: none of its
    // other keys are modelled, so there is nothing else to show.
    assert!(form.field(FieldKey::SecurityIdentity).is_none());
    assert!(form.field(FieldKey::SecurityEapPassword).is_none());
    assert_eq!(
        form.field(FieldKey::SecurityEapMethod).unwrap().value(),
        "tls"
    );
}

#[test]
fn phase2_choices_follow_the_eap_method() {
    let raw = enterprise_raw();
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    form.set_choice(FieldKey::SecurityPhase2, 0);
    assert_eq!(
        form.field(FieldKey::SecurityPhase2).unwrap().value(),
        "MSCHAPv2"
    );

    form.set_choice(FieldKey::SecurityEapMethod, 1); // TTLS
    form.set_choice(FieldKey::SecurityPhase2, 0);
    assert_eq!(form.field(FieldKey::SecurityPhase2).unwrap().value(), "PAP");

    form.set_choice(FieldKey::SecurityEapMethod, 0); // PEAP
    form.set_choice(FieldKey::SecurityPhase2, 0);
    assert_eq!(
        form.field(FieldKey::SecurityPhase2).unwrap().value(),
        "MSCHAPv2"
    );
}

#[test]
fn ca_file_domain_and_warning_rows_follow_the_ca_choice() {
    let raw = enterprise_raw();
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    let ca_file = form_field_index(&form, FieldKey::SecurityCaFile);
    let no_ca = form_field_index(&form, FieldKey::SecurityNoCaWarning);
    let system_domain = form_field_index(&form, FieldKey::SecuritySystemDomainWarning);
    let domain = form_field_index(&form, FieldKey::SecurityDomainSuffixMatch);
    assert!(form.is_hidden(ca_file));
    assert!(!form.is_hidden(no_ca));
    assert!(form.is_hidden(system_domain));
    assert!(form.is_hidden(domain));

    form.set_choice(FieldKey::SecurityCa, 1); // System
    assert!(form.is_hidden(ca_file));
    assert!(form.is_hidden(no_ca));
    assert!(!form.is_hidden(system_domain));
    assert!(!form.is_hidden(domain));

    form.set_text(FieldKey::SecurityDomainSuffixMatch, "radius.example.edu");
    assert!(form.is_hidden(system_domain));

    form.set_choice(FieldKey::SecurityCa, 2); // File
    assert!(!form.is_hidden(ca_file));
    assert!(form.is_hidden(no_ca));
    assert!(form.is_hidden(system_domain));
    assert!(!form.is_hidden(domain));

    form.set_choice(FieldKey::SecurityCa, 0); // None
    assert!(form.is_hidden(ca_file));
    assert!(!form.is_hidden(no_ca));
    assert!(form.is_hidden(system_domain));
    assert!(form.is_hidden(domain));
}

#[test]
fn peap_and_ttls_offer_nm_s_inner_methods_in_order() {
    let raw = enterprise_raw();
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    // PEAP: exactly MSCHAPv2, GTC, MD5.
    let mut peap = Vec::new();
    for index in 0..4 {
        form.set_choice(FieldKey::SecurityPhase2, index);
        let value = form.field(FieldKey::SecurityPhase2).unwrap().value();
        if peap.last() != Some(&value) {
            peap.push(value);
        }
    }
    assert_eq!(peap, ["MSCHAPv2", "GTC", "MD5"]);

    form.set_choice(FieldKey::SecurityEapMethod, 1); // TTLS
    let mut ttls = Vec::new();
    for index in 0..8 {
        form.set_choice(FieldKey::SecurityPhase2, index);
        let value = form.field(FieldKey::SecurityPhase2).unwrap().value();
        if ttls.last() != Some(&value) {
            ttls.push(value);
        }
    }
    assert_eq!(
        ttls,
        [
            "PAP",
            "CHAP",
            "MSCHAP",
            "MSCHAPv2 (no EAP)",
            "MSCHAPv2",
            "MD5",
            "GTC",
        ]
    );
}

#[test]
fn no_ca_warning_depends_on_the_inner_method() {
    let raw = enterprise_raw();
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    assert_eq!(
        form.field(FieldKey::SecurityNoCaWarning).unwrap().value(),
        "no CA: an imitating network can capture a crackable password hash"
    );

    form.set_choice(FieldKey::SecurityEapMethod, 1); // TTLS, inner PAP
    form.set_choice(FieldKey::SecurityPhase2, 0); // PAP
    assert_eq!(
        form.field(FieldKey::SecurityNoCaWarning).unwrap().value(),
        "no CA: an imitating network gets your password in clear"
    );

    form.set_choice(FieldKey::SecurityPhase2, 2); // MSCHAP
    assert_eq!(
        form.field(FieldKey::SecurityNoCaWarning).unwrap().value(),
        "no CA: an imitating network can capture a crackable password hash"
    );
}

#[test]
fn ca_path_other_mode_shows_no_warning_and_keeps_the_value() {
    let mut raw = enterprise_raw();
    raw.get_mut("802-1x").expect("802-1x section").insert(
        "ca-path".to_owned(),
        OwnedValue::from(Str::from("/etc/ssl/certs")),
    );
    let model = profile::parse(&raw).settings;
    let form = Form::from_profile(&model, &raw);

    assert_eq!(
        form.field(FieldKey::SecurityCa).unwrap().value(),
        "other CA configuration (kept unchanged)"
    );
    assert!(form.field(FieldKey::SecurityCa).unwrap().is_read_only());
    assert!(
        form.is_hidden(form_field_index(&form, FieldKey::SecurityNoCaWarning)),
        "a ca-path verifies the server, so there is no no-CA warning"
    );
}

#[test]
fn domain_match_and_alt_subject_rows_are_read_only() {
    let mut raw = enterprise_raw();
    let section = raw.get_mut("802-1x").expect("802-1x section");
    section.insert(
        "domain-match".to_owned(),
        OwnedValue::from(Str::from("radius.example.edu")),
    );
    section.insert(
        "altsubject-matches".to_owned(),
        OwnedValue::try_from(Value::from(vec!["DNS:radius.example.edu".to_owned()]))
            .expect("altsubject array"),
    );
    let model = profile::parse(&raw).settings;
    let form = Form::from_profile(&model, &raw);

    let domain = form.field(FieldKey::SecurityDomainMatch).unwrap();
    assert!(domain.is_read_only());
    assert_eq!(domain.value(), "radius.example.edu");
    let alt = form.field(FieldKey::SecurityAltSubjectMatches).unwrap();
    assert!(alt.is_read_only());
    assert_eq!(alt.value(), "DNS:radius.example.edu");
}

#[test]
fn selecting_an_unsaved_enterprise_network_opens_the_create_form() {
    let mut app = common::app();
    common::select_wifi(&mut app, "Corp");
    let dispatch = app.dispatch(Action::Enter, now());

    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::NewProfileEditor(_)));
    let editor = create_editor(&mut app);
    let form = editor.form();
    assert_eq!(form.field(FieldKey::WifiSsid).unwrap().value(), "Corp");
    assert_eq!(
        form.field(FieldKey::SecurityKeyMgmt).unwrap().value(),
        "WPA & WPA2 Enterprise"
    );
    assert_eq!(
        form.current().map(nmrui::state::form::Field::key),
        Some(FieldKey::SecurityIdentity)
    );
}

#[test]
fn saving_from_an_unsaved_enterprise_row_connects_after_create() {
    let mut app = common::app();
    common::select_wifi(&mut app, "Corp");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());

    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_text(FieldKey::SecurityEapPassword, "probe-pass-123");
    let dispatch = app.dispatch(Action::SaveProfile, now());

    let Command::AddProfile { map, connect, .. } = &dispatch.commands[0] else {
        panic!("expected AddProfile");
    };
    assert_eq!(
        connect
            .as_ref()
            .and_then(|connect| connect.interface.as_deref()),
        Some("wlan0")
    );
    let uuid = Uuid::parse_str(&map_text(map, "connection", "uuid")).expect("uuid");

    let commands = app.handle_backend_event(
        BackendEvent::OperationResult {
            operation: Operation::AddProfile {
                name: "Corp".into(),
                uuid,
                connect: connect.clone(),
            },
            result: Ok(()),
        },
        now(),
    );
    assert_eq!(commands.len(), 1);
    match &commands[0] {
        Command::Activate {
            target:
                Target::WifiProfile {
                    uuid: activated,
                    interface,
                },
            secret: None,
            ..
        } => {
            assert_eq!(*activated, uuid);
            assert_eq!(interface.as_deref(), Some("wlan0"));
        }
        other => panic!("expected activation by the created UUID: {other:?}"),
    }
    assert!(matches!(app.mode(), Mode::Connect(_)));
}

#[test]
fn selecting_a_suite_b_only_network_toasts_without_opening_a_form() {
    let mut app = common::app();
    let mut snapshot = common::snapshot();
    snapshot.networks.push(WifiNetwork {
        ssid: "Suite".into(),
        interface: "wlan0".into(),
        security: SecurityKind::Enterprise192,
        signal: 70,
        frequency_mhz: Some(5180),
        active: false,
        saved: false,
        bssid: Some("aa:bb:cc:dd:ee:07".into()),
    });
    app.handle_backend_event(BackendEvent::Snapshot(Box::new(snapshot)), now());
    common::select_wifi(&mut app, "Suite");

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(
        app.toasts()
            .iter()
            .any(|toast| toast.text() == "WPA3-Enterprise 192-bit (EAP-TLS) is not supported"),
        "missing Suite-B toast: {:?}",
        app.toasts()
            .iter()
            .map(|toast| toast.text())
            .collect::<Vec<_>>()
    );
}

#[test]
fn creating_an_enterprise_profile_emits_the_literal_map() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::WifiSsid, "Campus");
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_text(FieldKey::SecurityEapPassword, "probe-pass-123");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::AddProfile { map, wallet, .. } = &dispatch.commands[0] else {
        panic!("expected AddProfile");
    };
    assert_eq!(map_text(map, "connection", "type"), "802-11-wireless");
    assert_eq!(map_text(map, "connection", "id"), "Campus");
    assert_eq!(map_bytes(map, "802-11-wireless", "ssid"), b"Campus");
    assert_eq!(
        map_text(map, "802-11-wireless", "security"),
        "802-11-wireless-security"
    );
    assert_eq!(
        map_text(map, "802-11-wireless-security", "key-mgmt"),
        "wpa-eap"
    );
    assert!(!map["802-11-wireless-security"].contains_key("psk-flags"));
    assert_eq!(
        Vec::<String>::try_from(map["802-1x"]["eap"].try_clone().unwrap()).unwrap(),
        vec!["peap".to_owned()]
    );
    assert_eq!(map_text(map, "802-1x", "phase2-auth"), "mschapv2");
    assert_eq!(map_text(map, "802-1x", "identity"), "probe-user");
    assert_eq!(map_u32(map, "802-1x", "password-flags"), 0);
    assert_eq!(map_text(map, "802-1x", "password"), "probe-pass-123");
    assert!(!map["802-1x"].contains_key("ca-cert"));
    assert!(!map["802-1x"].contains_key("system-ca-certs"));
    assert!(matches!(wallet, WalletChange::None));
}

#[test]
fn enterprise_validation_errors_land_on_their_fields() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::WifiSsid, "Campus");
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_choice(FieldKey::SecurityCa, 2); // File
    editor.set_text(FieldKey::SecurityCaFile, "relative/ca.pem");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(dispatch.commands.is_empty());
    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the create form");
    };
    assert_eq!(
        editor
            .form()
            .field(FieldKey::SecurityIdentity)
            .and_then(|field| field.error()),
        Some("identity cannot be empty")
    );
    assert_eq!(
        editor
            .form()
            .field(FieldKey::SecurityCaFile)
            .and_then(|field| field.error()),
        Some("CA file must be an absolute path")
    );
    assert_eq!(
        editor
            .form()
            .field(FieldKey::SecurityEapPassword)
            .and_then(|field| field.error()),
        Some("a password is required for 802.1X")
    );
}

#[test]
fn openvpn_type_hides_rows_that_do_not_apply() {
    let mut app = common::openvpn_app();
    select_saved(&mut app, "ovpn-home");
    open_editor(&mut app, common::OPENVPN, "openvpn.json");
    let editor = editor(&mut app);

    // Password + TLS: username, password and certificates are all relevant.
    for key in [
        FieldKey::OpenVpnUsername,
        FieldKey::OpenVpnPassword,
        FieldKey::OpenVpnPasswordStorage,
        FieldKey::OpenVpnCert,
        FieldKey::OpenVpnKey,
    ] {
        assert!(editor.form().is_visible(field_index(editor, key)));
    }

    editor.set_choice(FieldKey::OpenVpnConnectionType, 0); // TLS
    for key in [
        FieldKey::OpenVpnUsername,
        FieldKey::OpenVpnPassword,
        FieldKey::OpenVpnPasswordStorage,
    ] {
        assert!(!editor.form().is_visible(field_index(editor, key)));
    }
    assert!(
        editor
            .form()
            .is_visible(field_index(editor, FieldKey::OpenVpnCert))
    );

    editor.set_choice(FieldKey::OpenVpnConnectionType, 1); // Password
    assert!(
        editor
            .form()
            .is_visible(field_index(editor, FieldKey::OpenVpnUsername))
    );
    assert!(
        editor
            .form()
            .is_visible(field_index(editor, FieldKey::OpenVpnPassword))
    );
    assert!(
        !editor
            .form()
            .is_visible(field_index(editor, FieldKey::OpenVpnCert))
    );
    assert!(
        !editor
            .form()
            .is_visible(field_index(editor, FieldKey::OpenVpnKey))
    );
}

#[test]
fn switching_to_wallet_without_a_password_is_a_field_error() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor_raw(&mut app, common::OFFICE, wpa2_system_raw());

    let editor = editor(&mut app);
    editor.set_choice(FieldKey::SecurityStorage, 1); // Wallet
    let dispatch = app.dispatch(Action::SaveProfile, now());

    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
    let Mode::ProfileEditor(editor) = app.mode() else {
        panic!("expected profile editor");
    };
    assert_eq!(
        editor
            .form()
            .field(FieldKey::SecurityPassword)
            .and_then(|field| field.error()),
        Some("a password is required for wallet storage")
    );
}

#[test]
fn form_values_build_the_edited_settings() {
    let raw = settings::load("ethernet-static.json");
    let model = profile::parse(&raw).settings;
    let mut form = Form::from_profile(&model, &raw);

    form.set_text(FieldKey::Ipv4Dns, "9.9.9.9");
    form.set_text(FieldKey::ConnectionId, "renamed");
    let after: ProfileSettings = form.settings(&model).expect("form values are valid");

    assert_eq!(after.connection.id, "renamed");
    assert_eq!(after.ipv4.dns, vec!["9.9.9.9".to_owned()]);
    assert_eq!(
        after.ipv4.addresses,
        vec![
            nmrui::nm::profile::IpAddress {
                address: std::net::Ipv4Addr::new(192, 168, 50, 10),
                prefix: 24,
            },
            nmrui::nm::profile::IpAddress {
                address: std::net::Ipv4Addr::new(10, 0, 0, 5),
                prefix: 8,
            },
        ]
    );
    assert_eq!(after.ethernet.as_ref().unwrap().mtu, Some(1400));
}

#[test]
fn editing_dns_emits_only_the_changed_keys() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    let raw = open_editor(&mut app, WIRED, "ethernet-static.json");

    editor(&mut app).set_text(FieldKey::Ipv4Dns, "9.9.9.9");
    let dispatch = app.dispatch(Action::SaveProfile, now());

    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::UpdateProfile { uuid, map, .. } = &dispatch.commands[0] else {
        panic!("expected UpdateProfile");
    };
    assert_eq!(*uuid, WIRED);
    assert_eq!(
        Vec::<String>::try_from(map["ipv4"]["dns-data"].try_clone().expect("clone dns-data"))
            .unwrap(),
        vec!["9.9.9.9".to_owned()]
    );
    assert!(!map["ipv4"].contains_key("dns"));
    // Everything else is the original map, byte for byte.
    assert_eq!(map["ipv4"]["address-data"], raw["ipv4"]["address-data"]);
}

#[test]
fn invalid_input_shows_a_field_error_and_emits_nothing() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    open_editor(&mut app, WIRED, "ethernet-static.json");

    editor(&mut app).set_text(FieldKey::Ipv4Addresses, "not-an-address");
    let dispatch = app.dispatch(Action::SaveProfile, now());

    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
    assert!(dispatch.commands.is_empty());
    let Mode::ProfileEditor(editor) = app.mode() else {
        panic!("expected profile editor");
    };
    assert_eq!(editor.form().cursor(), 7);
    assert!(
        editor
            .form()
            .field(FieldKey::Ipv4Addresses)
            .unwrap()
            .error()
            .is_some()
    );
}

#[test]
fn saving_without_changes_emits_nothing_and_closes() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    open_editor(&mut app, WIRED, "ethernet-static.json");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("No changes")
    );
}

#[test]
fn closing_a_dirty_editor_needs_a_second_press() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    open_editor(&mut app, WIRED, "ethernet-static.json");

    editor(&mut app).set_text(FieldKey::ConnectionId, "changed");
    app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("unsaved changes — press again to discard")
    );

    app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn escape_in_a_text_field_reverts_the_buffer() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    open_editor(&mut app, WIRED, "ethernet-static.json");

    editor(&mut app).set_cursor(FieldKey::ConnectionId);
    app.dispatch(Action::EditField, now());
    for character in "x".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Escape, now());

    let Mode::ProfileEditor(editor) = app.mode() else {
        panic!("expected profile editor");
    };
    assert_eq!(
        editor.form().field(FieldKey::ConnectionId).unwrap().value(),
        "nmrui-fixture-eth"
    );
    assert!(!editor.is_dirty());
}

#[test]
fn loading_toast_is_dismissed_when_the_editor_opens() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    let dispatch = app.dispatch(Action::EditConnection, now());
    assert!(matches!(dispatch.commands[0], Command::LoadProfile { .. }));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Loading Wired connection 1…")
    );

    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid: WIRED,
            result: Ok(settings::load("ethernet-static.json")),
        },
        now(),
    );

    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));
    assert!(app.toasts().is_empty());
}

#[test]
fn load_error_stays_in_browse_and_toasts() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    app.dispatch(Action::EditConnection, now());
    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid: WIRED,
            result: Err(nmrui::nm::AppError::Message("nope".into())),
        },
        now(),
    );

    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(app.toasts().len(), 1);
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Could not load profile: nope")
    );
}

// ---------------------------------------------------------------------------
// Creating a new profile
// ---------------------------------------------------------------------------

#[test]
fn new_profile_opens_the_chooser_then_the_create_form() {
    let mut app = common::app();
    let dispatch = app.dispatch(Action::NewProfile, now());
    assert!(dispatch.commands.is_empty());
    let Mode::Chooser(chooser) = app.mode() else {
        panic!("expected the chooser");
    };
    assert_eq!(chooser.selected(), NewProfileKind::Wifi);

    app.dispatch(Action::Move(1), now());
    let Mode::Chooser(chooser) = app.mode() else {
        panic!("expected the chooser");
    };
    assert_eq!(chooser.selected(), NewProfileKind::Ethernet);

    let dispatch = app.dispatch(Action::SelectNewProfile(NewProfileKind::Wifi), now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::NewProfileEditor(_)));
}

#[test]
fn chooser_cancel_returns_to_browse() {
    let mut app = common::app();
    app.dispatch(Action::NewProfile, now());
    let dispatch = app.dispatch(Action::Escape, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn creating_a_wifi_profile_without_a_password_is_a_field_error() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    create_editor(&mut app).set_text(FieldKey::WifiSsid, "Home");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(dispatch.commands.is_empty());
    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the create form");
    };
    assert_eq!(
        editor
            .form()
            .field(FieldKey::SecurityPassword)
            .and_then(|field| field.error()),
        Some("a password is required to enable WPA2")
    );
}

#[test]
fn creating_a_wifi_profile_emits_add_profile() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::WifiSsid, "Home");
    editor.set_text(FieldKey::SecurityPassword, "correct horse");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::AddProfile {
        map,
        wallet,
        connect,
    } = &dispatch.commands[0]
    else {
        panic!("expected AddProfile");
    };
    assert_eq!(map_text(map, "connection", "id"), "Home");
    assert_eq!(map_bytes(map, "802-11-wireless", "ssid"), b"Home");
    assert!(matches!(wallet, WalletChange::None));
    assert!(connect.is_none(), "the n chooser must not connect");
}

#[test]
fn a_duplicate_ssid_warns_but_still_creates() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::WifiSsid, "office");
    editor.set_text(FieldKey::SecurityPassword, "correct horse");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(dispatch.commands[0], Command::AddProfile { .. }));
    assert!(
        app.toasts()
            .iter()
            .any(|toast| toast.text() == "another saved profile, office, uses this SSID"),
        "missing duplicate-SSID warning: {:?}",
        app.toasts()
            .iter()
            .map(|toast| toast.text())
            .collect::<Vec<_>>()
    );
}

#[test]
fn create_mode_has_no_delete() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wifi);
    let dispatch = app.dispatch(Action::DeleteProfile, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::NewProfileEditor(_)));
}

#[test]
fn creating_an_ethernet_profile_with_a_name_emits_add_profile() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Ethernet);
    let editor = create_editor(&mut app);
    editor.set_text(FieldKey::ConnectionId, "Wired new");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match &dispatch.commands[0] {
        Command::AddProfile { map, .. } => {
            assert_eq!(map_text(map, "connection", "type"), "802-3-ethernet");
            assert_eq!(map_text(map, "connection", "id"), "Wired new");
        }
        _ => panic!("expected AddProfile"),
    }
}

// ---------------------------------------------------------------------------
// Creating the map
// ---------------------------------------------------------------------------

#[test]
fn a_new_wifi_map_matches_the_literal_expectation() {
    let mut editor = ProfileEditor::new_profile(NewProfileKind::Wifi, Browse::new());
    editor.set_text(FieldKey::WifiSsid, "Home");
    editor.set_text(FieldKey::SecurityPassword, "correct horse");
    let save = editor.prepare_save().expect("a valid new profile");

    assert_eq!(map_text(&save.map, "connection", "id"), "Home");
    assert_eq!(map_text(&save.map, "connection", "type"), "802-11-wireless");
    assert_eq!(map_bytes(&save.map, "802-11-wireless", "ssid"), b"Home");
    assert_eq!(
        map_text(&save.map, "802-11-wireless", "security"),
        "802-11-wireless-security"
    );
    assert_eq!(
        map_text(&save.map, "802-11-wireless-security", "key-mgmt"),
        "wpa-psk"
    );
    assert_eq!(
        map_u32(&save.map, "802-11-wireless-security", "psk-flags"),
        0
    );
    assert_eq!(
        map_text(&save.map, "802-11-wireless-security", "psk"),
        "correct horse"
    );
    assert_eq!(map_text(&save.map, "ipv4", "method"), "auto");
    assert_eq!(map_text(&save.map, "ipv6", "method"), "auto");
    assert!(matches!(save.wallet, WalletChange::None));
}

#[test]
fn a_new_wallet_password_is_stored_not_written_to_the_map() {
    let mut editor = ProfileEditor::new_profile(NewProfileKind::Wifi, Browse::new());
    editor.set_text(FieldKey::WifiSsid, "Home");
    editor.set_choice(FieldKey::SecurityStorage, 1); // Wallet
    editor.set_text(FieldKey::SecurityPassword, "correct horse");
    let save = editor.prepare_save().expect("a valid new profile");

    assert!(!save.map["802-11-wireless-security"].contains_key("psk"));
    assert_eq!(
        map_u32(&save.map, "802-11-wireless-security", "psk-flags"),
        1
    );
    assert!(matches!(&save.wallet, WalletChange::Store(psk) if psk.expose() == "correct horse"));
}

#[test]
fn a_new_ethernet_map_carries_the_manual_address_and_gateway() {
    let mut editor = ProfileEditor::new_profile(NewProfileKind::Ethernet, Browse::new());
    editor.set_text(FieldKey::ConnectionId, "Wired new");
    editor.set_choice(FieldKey::Ipv4Method, 1); // manual
    editor.set_text(FieldKey::Ipv4Addresses, "192.168.90.10/24");
    editor.set_text(FieldKey::Ipv4Gateway, "192.168.90.1");
    let save = editor.prepare_save().expect("a valid new profile");

    assert_eq!(map_text(&save.map, "ipv4", "method"), "manual");
    assert_eq!(map_text(&save.map, "ipv4", "gateway"), "192.168.90.1");
    assert!(!save.map["ipv4"].contains_key("addresses"));
    let rows = Vec::<HashMap<String, OwnedValue>>::try_from(
        save.map["ipv4"]["address-data"]
            .try_clone()
            .expect("clone address-data"),
    )
    .expect("address rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        String::try_from(rows[0]["address"].try_clone().unwrap()).unwrap(),
        "192.168.90.10"
    );
    assert_eq!(
        u32::try_from(rows[0]["prefix"].try_clone().unwrap()).unwrap(),
        24
    );
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

fn is_base64_key(value: &str) -> bool {
    value.len() == 44
        && value.ends_with('=')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "+/=".contains(character))
}

#[test]
fn wireguard_fixture_loads_into_the_editor() {
    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    let _ = open_editor(&mut app, common::VPN, "wireguard.json");

    let editor = editor(&mut app);
    let form = editor.form();
    assert_eq!(
        form.field(FieldKey::InterfaceName).unwrap().value(),
        "nmruifxwg0"
    );
    assert_eq!(form.field(FieldKey::Autoconnect).unwrap().value(), "off");
    assert_eq!(
        form.field(FieldKey::WireguardListenPort).unwrap().value(),
        "51820"
    );
    assert_eq!(form.field(FieldKey::WireguardMtu).unwrap().value(), "1380");
    assert_eq!(form.field(FieldKey::WireguardFwmark).unwrap().value(), "");
    // Secrets are never pre-filled.
    assert_eq!(
        form.field(FieldKey::WireguardPrivateKey).unwrap().value(),
        ""
    );
    assert_eq!(
        form.field(FieldKey::WireguardPublicKey).unwrap().value(),
        "(hidden; set a new private key to see it)"
    );
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::PublicKey))
            .unwrap()
            .value(),
        "p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk="
    );
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::Endpoint))
            .unwrap()
            .value(),
        "192.0.2.10:51820"
    );
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::AllowedIps))
            .unwrap()
            .value(),
        "10.99.0.0/24, fd99::/64"
    );
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::Keepalive))
            .unwrap()
            .value(),
        "25"
    );
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::PresharedKey))
            .unwrap()
            .value(),
        ""
    );
}

#[test]
fn unparsable_wireguard_peer_is_shown_read_only() {
    let mut raw = settings::load("wireguard.json");
    let peers = raw
        .get_mut("wireguard")
        .expect("wireguard section")
        .get_mut("peers")
        .expect("peers value");
    let mut rows = Vec::<HashMap<String, Value<'static>>>::try_from(peers.try_clone().unwrap())
        .expect("peer rows");
    rows.push(HashMap::from([(
        "public-key".to_owned(),
        Value::from("not-a-wireguard-key".to_owned()),
    )]));
    *peers = OwnedValue::try_from(Value::from(rows)).expect("peers array");

    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    open_editor_raw(&mut app, common::VPN, raw);

    let form = editor(&mut app).form();
    let field = form
        .field(FieldKey::UnparsedPeer(0))
        .expect("unparsed peer row");
    assert!(field.is_read_only());
    assert_eq!(field.label(), "Peer (invalid public key)");
    assert_eq!(field.value(), "kept unchanged");
}

#[test]
fn unreadable_vpn_data_makes_openvpn_fields_read_only() {
    let mut raw = settings::load("openvpn.json");
    raw.get_mut("vpn").expect("vpn section").insert(
        "data".to_owned(),
        OwnedValue::from(Str::from("not-a-string-map")),
    );

    let mut app = common::openvpn_app();
    select_saved(&mut app, "ovpn-home");
    open_editor_raw(&mut app, common::OPENVPN, raw);

    let form = editor(&mut app).form();
    let note = form
        .field(FieldKey::OpenVpnDataNote)
        .expect("vpn.data note");
    assert_eq!(
        note.value(),
        "unreadable; fields are read-only to avoid losing them"
    );
    for key in [
        FieldKey::OpenVpnRemote,
        FieldKey::OpenVpnPasswordStorage,
        FieldKey::OpenVpnCipher,
        FieldKey::OpenVpnRemoteCertTls,
    ] {
        assert!(
            form.field(key).expect("openvpn field").is_read_only(),
            "{key:?} should be read-only"
        );
    }
}

#[test]
fn typing_a_private_key_shows_the_derived_public_key() {
    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    open_editor(&mut app, common::VPN, "wireguard.json");

    // RFC 7748 section 6.1, Alice's key pair (base64).
    editor(&mut app).set_text(
        FieldKey::WireguardPrivateKey,
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=",
    );
    let editor = editor(&mut app);
    assert_eq!(
        editor
            .form()
            .field(FieldKey::WireguardPublicKey)
            .unwrap()
            .value(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
}

#[test]
fn ctrl_g_generates_a_private_key_and_its_public_key() {
    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    open_editor(&mut app, common::VPN, "wireguard.json");

    editor(&mut app).set_cursor(FieldKey::WireguardPrivateKey);
    let dispatch = app.dispatch(Action::GenerateKey, now());
    assert!(dispatch.commands.is_empty());

    let editor = editor(&mut app);
    // The secret field masks the key; 44 mask characters for 44 base64 bytes.
    let private = editor
        .form()
        .field(FieldKey::WireguardPrivateKey)
        .unwrap()
        .value();
    assert_eq!(private.chars().count(), 44);
    assert!(!private.contains('A'), "the key must not be shown");
    let public = editor
        .form()
        .field(FieldKey::WireguardPublicKey)
        .unwrap()
        .value();
    assert!(is_base64_key(&public), "unexpected public key: {public}");
}

#[test]
fn add_peer_then_remove_peer_needs_two_presses() {
    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    open_editor(&mut app, common::VPN, "wireguard.json");

    app.dispatch(Action::AddPeer, now());
    {
        let editor = editor(&mut app);
        assert!(
            editor
                .form()
                .field(FieldKey::Peer(1, PeerField::PublicKey))
                .is_some()
        );
        assert!(editor.is_dirty(), "adding a peer dirties the form");
        editor.set_cursor(FieldKey::Peer(1, PeerField::PublicKey));
    }

    app.dispatch(Action::RemovePeer, now());
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("press again to remove")
    );
    {
        let editor = editor(&mut app);
        assert!(
            editor
                .form()
                .field(FieldKey::Peer(1, PeerField::PublicKey))
                .is_some(),
            "the first press only arms the removal"
        );
    }

    app.dispatch(Action::RemovePeer, now());
    let editor = editor(&mut app);
    assert!(
        editor
            .form()
            .field(FieldKey::Peer(1, PeerField::PublicKey))
            .is_none(),
        "the second press removes the peer"
    );
}

#[test]
fn generating_a_wireguard_key_needs_the_private_key_field() {
    let mut app = common::app();
    select_saved(&mut app, "wg-home");
    open_editor(&mut app, common::VPN, "wireguard.json");

    editor(&mut app).set_cursor(FieldKey::WireguardListenPort);
    app.dispatch(Action::GenerateKey, now());
    let Mode::ProfileEditor(editor) = app.mode() else {
        panic!("expected profile editor");
    };
    assert_eq!(
        editor
            .form()
            .field(FieldKey::WireguardPrivateKey)
            .unwrap()
            .value(),
        "",
        "generate_key only acts on the Private key field"
    );
}

#[test]
fn creating_a_wireguard_profile_emits_add_profile() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wireguard);
    create_editor(&mut app).set_text(FieldKey::Ipv4Addresses, "10.99.0.2/24");
    create_editor(&mut app).set_cursor(FieldKey::WireguardPrivateKey);

    let dispatch = app.dispatch(Action::GenerateKey, now());
    assert!(dispatch.commands.is_empty());

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::AddProfile { map, wallet, .. } = &dispatch.commands[0] else {
        panic!("expected AddProfile");
    };
    assert!(matches!(wallet, WalletChange::None));
    assert_eq!(map_text(map, "connection", "type"), "wireguard");
    assert_eq!(map_text(map, "connection", "interface-name"), "wg0");
    // The name falls back to the interface name.
    assert_eq!(map_text(map, "connection", "id"), "wg0");
    assert!(!bool::try_from(map["connection"]["autoconnect"].try_clone().unwrap()).unwrap());
    let uuid = Uuid::parse_str(&map_text(map, "connection", "uuid")).expect("uuid");
    assert_eq!(uuid.get_version(), Some(uuid::Version::Random));

    let private = map_text(map, "wireguard", "private-key");
    assert!(is_base64_key(&private), "unexpected private key: {private}");
    assert_eq!(map_u32(map, "wireguard", "private-key-flags"), 0);
    // No peer was added.
    assert!(!map["wireguard"].contains_key("peers"));

    assert_eq!(map_text(map, "ipv4", "method"), "manual");
    let rows = Vec::<HashMap<String, OwnedValue>>::try_from(
        map["ipv4"]["address-data"].try_clone().expect("clone"),
    )
    .expect("address rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        String::try_from(rows[0]["address"].try_clone().unwrap()).unwrap(),
        "10.99.0.2"
    );
    assert_eq!(
        u32::try_from(rows[0]["prefix"].try_clone().unwrap()).unwrap(),
        24
    );
    assert_eq!(map_text(map, "ipv6", "method"), "disabled");
}

#[test]
fn an_imported_wg0_builds_the_create_map_with_literal_values() {
    let mut app = common::app();
    app.dispatch(Action::NewProfile, now());
    app.dispatch(Action::ImportFile, now());
    for character in "/tmp/wg0.conf".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now());
    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg0.conf".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg0.conf").into(),
            )),
        },
        now(),
    );

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    let Command::AddProfile { map, wallet, .. } = &dispatch.commands[0] else {
        panic!("expected AddProfile");
    };
    assert!(matches!(wallet, WalletChange::None));

    assert_eq!(map_text(map, "connection", "id"), "wg0");
    assert_eq!(map_text(map, "connection", "type"), "wireguard");
    assert_eq!(map_text(map, "connection", "interface-name"), "wg0");
    assert!(!bool::try_from(map["connection"]["autoconnect"].try_clone().unwrap()).unwrap());

    // The private key is written verbatim; the peer has no PSK in this file.
    assert_eq!(
        map_text(map, "wireguard", "private-key"),
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
    );
    assert_eq!(map_u32(map, "wireguard", "private-key-flags"), 0);
    assert_eq!(map_u32(map, "wireguard", "listen-port"), 51820);
    assert_eq!(map_u32(map, "wireguard", "fwmark"), 16);
    assert_eq!(map_u32(map, "wireguard", "mtu"), 1380);
    assert!(!map["wireguard"].contains_key("peer-routes"));

    let rows = Vec::<HashMap<String, OwnedValue>>::try_from(
        map["wireguard"]["peers"].try_clone().expect("clone peers"),
    )
    .expect("peer rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        String::try_from(rows[0]["public-key"].try_clone().unwrap()).unwrap(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
    assert_eq!(
        String::try_from(rows[0]["endpoint"].try_clone().unwrap()).unwrap(),
        "192.0.2.10:51820"
    );
    assert_eq!(
        Vec::<String>::try_from(rows[0]["allowed-ips"].try_clone().unwrap()).unwrap(),
        vec!["10.99.0.0/24".to_owned(), "fd99::/64".to_owned()]
    );
    assert_eq!(
        u32::try_from(rows[0]["persistent-keepalive"].try_clone().unwrap()).unwrap(),
        25
    );
    assert!(!rows[0].contains_key("preshared-key"));

    assert_eq!(map_text(map, "ipv4", "method"), "manual");
    assert!(!map["ipv4"].contains_key("route-table"));
    assert_eq!(
        Vec::<String>::try_from(map["ipv4"]["dns-data"].try_clone().unwrap()).unwrap(),
        vec!["10.99.0.1".to_owned()]
    );
    assert_eq!(
        Vec::<String>::try_from(map["ipv4"]["dns-search"].try_clone().unwrap()).unwrap(),
        vec!["example.org".to_owned()]
    );
    assert_eq!(map_text(map, "ipv6", "method"), "manual");
    assert!(!map["ipv6"].contains_key("route-table"));
    assert_eq!(
        Vec::<String>::try_from(map["ipv6"]["dns-data"].try_clone().unwrap()).unwrap(),
        vec!["fd99::1".to_owned()]
    );

    // The fixture already has a profile on wg0; the user is warned but the
    // create still goes ahead.
    assert!(
        app.toasts()
            .iter()
            .any(|toast| toast.text().contains("uses interface wg0")),
        "expected a duplicate-interface warning: {:?}",
        app.toasts()
            .iter()
            .map(|toast| toast.text())
            .collect::<Vec<_>>()
    );
}

#[test]
fn creating_a_wireguard_profile_without_a_key_is_a_field_error() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wireguard);
    create_editor(&mut app).set_text(FieldKey::Ipv4Addresses, "10.99.0.2/24");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(dispatch.commands.is_empty());
    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the create form");
    };
    assert!(
        editor
            .form()
            .field(FieldKey::WireguardPrivateKey)
            .and_then(|field| field.error())
            .is_some()
    );
}

#[test]
fn a_wireguard_profile_without_an_address_is_a_field_error() {
    let mut app = common::app();
    open_create(&mut app, NewProfileKind::Wireguard);
    create_editor(&mut app).set_cursor(FieldKey::WireguardPrivateKey);
    app.dispatch(Action::GenerateKey, now());

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(dispatch.commands.is_empty());
    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the create form");
    };
    assert!(
        editor
            .form()
            .field(FieldKey::Ipv4Addresses)
            .and_then(|field| field.error())
            .is_some(),
        "manual IPv4 without an address must be rejected"
    );
}

// ---------------------------------------------------------------------------
// Discarding an imported profile
// ---------------------------------------------------------------------------

#[test]
fn only_an_imported_editor_is_marked_imported() {
    let mut app = common::openvpn_app();
    select_saved(&mut app, "ovpn-home");
    open_editor(&mut app, common::OPENVPN, "openvpn.json");
    assert!(!editor(&mut app).is_imported());

    let mut app = common::app();
    open_imported_editor(&mut app, "openvpn.json");
    assert!(editor(&mut app).is_imported());
}

#[test]
fn discarding_an_imported_editor_deletes_the_temporary_profile() {
    let mut app = common::app();
    open_imported_editor(&mut app, "openvpn.json");

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match dispatch.commands.as_slice() {
        [Command::Forget { target }] => assert!(matches!(
            target,
            Target::Profile { uuid, .. } if *uuid == common::OPENVPN
        )),
        other => panic!("expected Forget, got {other:?}"),
    }
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Import discarded")
    );
}

#[test]
fn confirming_discard_of_a_changed_imported_editor_deletes_the_profile() {
    let mut app = common::app();
    open_imported_editor(&mut app, "openvpn.json");
    editor(&mut app).set_text(FieldKey::ConnectionId, "changed");

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(matches!(
        dispatch.commands.as_slice(),
        [Command::Forget { target }]
            if matches!(target, Target::Profile { uuid, .. } if *uuid == common::OPENVPN)
    ));
}

#[test]
fn discarding_a_normal_editor_does_not_delete_the_profile() {
    let mut app = common::app();
    select_saved(&mut app, "Wired connection 1");
    open_editor(&mut app, WIRED, "ethernet-static.json");
    editor(&mut app).set_text(FieldKey::ConnectionId, "changed");

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::ProfileEditor(_)));

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(dispatch.commands.is_empty());
}

#[test]
fn saving_an_imported_editor_does_not_delete_the_profile() {
    let mut app = common::app();
    open_imported_editor(&mut app, "openvpn.json");
    editor(&mut app).set_text(FieldKey::ConnectionId, "imported-renamed");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(matches!(
        dispatch.commands.as_slice(),
        [Command::UpdateProfile { uuid, .. }] if *uuid == common::OPENVPN
    ));
    assert!(
        !dispatch
            .commands
            .iter()
            .any(|command| matches!(command, Command::Forget { .. }))
    );
}

#[test]
fn saving_an_untouched_imported_editor_still_persists_it() {
    let mut app = common::app();
    open_imported_editor(&mut app, "openvpn.json");

    let dispatch = app.dispatch(Action::SaveProfile, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(matches!(
        dispatch.commands.as_slice(),
        [Command::UpdateProfile { uuid, .. }] if *uuid == common::OPENVPN
    ));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Saving ovpnfx…")
    );
}

// ---------------------------------------------------------------------------
// Deleting from the editor
// ---------------------------------------------------------------------------

#[test]
fn deleting_from_the_editor_confirms_then_forgets() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    let dispatch = app.dispatch(Action::DeleteProfile, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::ConfirmForget(_)));

    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Forget { target } => {
            assert!(matches!(target, Target::Profile { uuid, .. } if *uuid == common::OFFICE));
        }
        _ => panic!("expected Forget"),
    }
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn cancelling_delete_returns_to_the_editor_with_edits() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");
    editor(&mut app).set_text(FieldKey::ConnectionId, "renamed");

    app.dispatch(Action::DeleteProfile, now());
    assert!(matches!(app.mode(), Mode::ConfirmForget(_)));
    let dispatch = app.dispatch(Action::Escape, now());
    assert!(dispatch.commands.is_empty());

    let editor = editor(&mut app);
    assert_eq!(
        editor.form().field(FieldKey::ConnectionId).unwrap().value(),
        "renamed"
    );
}

#[test]
fn the_delete_target_keeps_the_profiles_interface() {
    let mut app = common::app();
    select_saved(&mut app, "office");
    open_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");

    app.dispatch(Action::DeleteProfile, now());
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Forget { target } => {
            assert!(matches!(
                target,
                Target::Profile {
                    interface: Some(interface),
                    ..
                } if interface == "nmruifx1"
            ));
        }
        _ => panic!("expected Forget"),
    }
}
