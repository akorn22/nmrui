//! Profile editor form and reducer tests.

mod common;

#[path = "support/settings.rs"]
mod settings;

use std::time::Instant;

use nmrs::raw::zvariant::{OwnedValue, Str};
use nmru::{
    action::{Action, BackendEvent, Command, WalletChange},
    app::App,
    nm::{
        RawSettings,
        profile::{self, ProfileSettings},
    },
    state::form::{FieldKey, Form, ProfileEditor},
    state::mode::Mode,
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

fn map_text(map: &RawSettings, section: &str, key: &str) -> String {
    String::try_from(map[section][key].try_clone().expect("clone")).expect("string")
}

fn map_u32(map: &RawSettings, section: &str, key: &str) -> u32 {
    u32::try_from(map[section][key].try_clone().expect("clone")).expect("u32")
}

fn editor(app: &mut App) -> &mut ProfileEditor {
    match app.mode_mut() {
        Mode::ProfileEditor(editor) => editor,
        _ => panic!("expected profile editor"),
    }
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
        "nmru-fixture-eth"
    );
    assert_eq!(
        form.field(FieldKey::InterfaceName).unwrap().value(),
        "nmrufx0"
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

fn field_index(editor: &ProfileEditor, key: FieldKey) -> usize {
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
            nmru::nm::profile::IpAddress {
                address: std::net::Ipv4Addr::new(192, 168, 50, 10),
                prefix: 24,
            },
            nmru::nm::profile::IpAddress {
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
        "nmru-fixture-eth"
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
            result: Err(nmru::nm::AppError::Message("nope".into())),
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
