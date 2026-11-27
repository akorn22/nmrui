//! Deterministic rendering snapshots using `TestBackend`.

mod common;

#[path = "support/settings.rs"]
mod settings;

use std::time::Instant;

use insta::assert_snapshot;
use nmrui::{
    action::{Action, BackendEvent, Secret, SecretKind, SecretRequestId},
    app::App,
    nm::{NewProfileKind, RawSettings},
    state::form::{Existing, FieldKey, New},
    theme::{self, Theme},
    ui::Ui,
};
use ratatui::{Terminal, backend::TestBackend, buffer::Buffer};
use uuid::Uuid;

use common::{VPN, app, openvpn_app, select_saved, select_wifi};

const WIDTH: u16 = 100;
const HEIGHT: u16 = 28;

fn render(app: &App, width: u16, height: u16, ascii: bool) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    let ui = Ui::new(Theme::new(false, false, ascii));
    terminal
        .draw(|frame| ui.draw(frame, app))
        .expect("draw frame");
    buffer_to_string(terminal.backend().buffer())
}

fn buffer_to_string(buffer: &Buffer) -> String {
    let width = buffer.area.width as usize;
    let mut output = String::new();
    for line in buffer.content().chunks(width) {
        let mut text = line
            .iter()
            .map(|cell| {
                if cell.symbol().is_empty() {
                    " "
                } else {
                    cell.symbol()
                }
            })
            .collect::<String>();
        while text.ends_with(' ') {
            text.pop();
        }
        output.push_str(&text);
        output.push('\n');
    }
    output
}

fn dispatch(app: &mut App, action: Action) {
    app.dispatch(action, Instant::now());
}

fn open_profile_editor(app: &mut App, uuid: Uuid, fixture: &str) -> RawSettings {
    let raw = settings::load(fixture);
    dispatch(app, Action::EditConnection);
    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid,
            result: Ok(raw.clone()),
        },
        Instant::now(),
    );
    raw
}

fn form_editor(app: &mut App) -> &mut nmrui::state::form::ProfileEditor<Existing> {
    match app.mode_mut() {
        nmrui::state::mode::Mode::ProfileEditor(editor) => editor,
        _ => panic!("expected profile editor"),
    }
}

fn new_form_editor(app: &mut App) -> &mut nmrui::state::form::ProfileEditor<New> {
    match app.mode_mut() {
        nmrui::state::mode::Mode::NewProfileEditor(editor) => editor,
        _ => panic!("expected new profile editor"),
    }
}

#[test]
fn normal_layout() {
    let app = app();
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn filtered_list() {
    let mut app = app();
    dispatch(&mut app, Action::Filter);
    for character in "of".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    dispatch(&mut app, Action::Enter);
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn password_modal() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    dispatch(&mut app, Action::Enter);
    for character in "hunter2".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn agent_password_modal() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    dispatch(&mut app, Action::Enter);
    for character in "secret".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    dispatch(&mut app, Action::Enter);
    app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(1),
            connection: Uuid::from_u128(1),
            kind: SecretKind::WifiPsk {
                ssid: "neighbours".into(),
            },
        },
        Instant::now(),
    );
    for character in "hunter2".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn vpn_agent_password_modal() {
    let mut app = app();
    select_saved(&mut app, "wg-home");
    dispatch(&mut app, Action::Enter);
    app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(2),
            connection: VPN,
            kind: SecretKind::Vpn {
                name: "wg-home".into(),
                key: "challenge".into(),
                message: Some("Enter your OTP".into()),
            },
        },
        Instant::now(),
    );
    for character in "123456".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn hidden_wifi_modal() {
    let mut app = app();
    dispatch(&mut app, Action::AddConnection);
    for character in "my-hidden".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    let rendered = render(&app, WIDTH, HEIGHT, false);
    assert!(rendered.contains("New hidden Wi-Fi"));
    assert!(rendered.contains("my-hidden"));
    assert!(rendered.contains("Security: open"));
}

#[test]
fn hidden_wifi_existing_profile_hides_security_choice() {
    let mut app = app();
    dispatch(&mut app, Action::AddConnection);
    for character in "office".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    let rendered = render(&app, WIDTH, HEIGHT, false);
    assert!(rendered.contains("Existing saved profile will be reused"));
    assert!(!rendered.contains("Security:"));
}

#[test]
fn rename_modal() {
    // A WireGuard profile now opens the profile editor; other VPN kinds keep
    // the rename editor, which this checks.
    let mut data = common::data();
    for profile in &mut data.saved {
        if profile.uuid == common::VPN {
            profile.kind = nmrui::nm::SavedKind::Other { kind: "VPN".into() };
        }
    }
    let mut app = App::with_data(data, &nmrui::config::Config::default());
    select_saved(&mut app, "wg-home");
    dispatch(&mut app, Action::EditConnection);
    let rendered = render(&app, WIDTH, HEIGHT, false);
    assert!(rendered.contains("Edit saved profile"));
    assert!(rendered.contains("wg-home"));
}

#[test]
fn new_profile_chooser() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn import_path_prompt() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::ImportFile);
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn imported_wireguard_form() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::ImportFile);
    for character in "~/wg0.conf".chars() {
        dispatch(&mut app, Action::Char(character));
    }
    dispatch(&mut app, Action::Enter);
    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg0.conf".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg0.conf").into(),
            )),
        },
        Instant::now(),
    );
    assert_snapshot!(render(&app, 100, 42, false));
}

#[test]
fn new_wifi_profile_form() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    assert_snapshot!(render(&app, 100, 34, false));
}

#[test]
fn new_wifi_password_field_has_no_unchanged_hint() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    new_form_editor(&mut app).set_cursor(FieldKey::SecurityPassword);
    dispatch(&mut app, Action::EditField);

    let rendered = render(&app, 100, 34, false);
    assert!(
        !rendered.contains("unchanged"),
        "a new password must not offer an 'unchanged' hint:\n{rendered}"
    );
}

#[test]
fn new_enterprise_profile_form() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    let editor = new_form_editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_cursor(FieldKey::SecurityIdentity);
    assert_snapshot!(render(&app, 100, 50, false));
}

#[test]
fn new_enterprise_profile_form_fits_narrow_width() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    let editor = new_form_editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_cursor(FieldKey::SecurityNoCaWarning);
    let rendered = render(&app, 80, 24, false);
    for expected in ["802.1X", "EAP method", "Identity", "Warn"] {
        assert!(
            rendered.contains(expected),
            "missing {expected:?} at 80x24:\n{rendered}"
        );
    }
    assert!(rendered.contains("no CA: an imitating network can capture a crackable password hash"));
}

#[test]
fn enterprise_no_ca_password_warning_at_80x24() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    let editor = new_form_editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_choice(FieldKey::SecurityEapMethod, 1); // TTLS
    editor.set_choice(FieldKey::SecurityPhase2, 0); // PAP
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_cursor(FieldKey::SecurityNoCaWarning);
    assert_snapshot!(render(&app, 80, 24, false));
}

#[test]
fn enterprise_no_ca_hash_warning_at_80x24() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    let editor = new_form_editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_cursor(FieldKey::SecurityNoCaWarning);
    assert_snapshot!(render(&app, 80, 24, false));
}

#[test]
fn enterprise_system_without_domain_warning_at_80x24() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(&mut app, Action::SelectNewProfile(NewProfileKind::Wifi));
    let editor = new_form_editor(&mut app);
    editor.set_choice(FieldKey::SecurityKeyMgmt, 3); // 802.1X
    editor.set_choice(FieldKey::SecurityCa, 1); // System
    editor.set_text(FieldKey::SecurityIdentity, "probe-user");
    editor.set_cursor(FieldKey::SecuritySystemDomainWarning);
    assert_snapshot!(render(&app, 80, 24, false));
}

#[test]
fn profile_editor_ethernet() {
    let mut app = app();
    select_saved(&mut app, "Wired connection 1");
    open_profile_editor(&mut app, common::WIRED, "ethernet-static.json");
    assert_snapshot!(render(&app, 100, 30, false));
}

#[test]
fn profile_editor_wifi_edit_field() {
    let mut app = app();
    select_saved(&mut app, "office");
    open_profile_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");
    form_editor(&mut app).set_cursor(FieldKey::WifiSsid);
    dispatch(&mut app, Action::EditField);
    assert_snapshot!(render(&app, 100, 30, false));
}

#[test]
fn profile_editor_wifi_error() {
    let mut app = app();
    select_saved(&mut app, "office");
    open_profile_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");
    form_editor(&mut app).set_text(FieldKey::WifiMtu, "not-a-number");
    dispatch(&mut app, Action::SaveProfile);
    assert_snapshot!(render(&app, 100, 30, false));
}

#[test]
fn profile_editor_security_editable() {
    let mut app = app();
    select_saved(&mut app, "office");
    open_profile_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");
    form_editor(&mut app).set_text(FieldKey::SecurityPassword, "hunter2!!");
    form_editor(&mut app).set_cursor(FieldKey::SecurityPassword);
    assert_snapshot!(render(&app, 100, 34, false));
}

#[test]
fn profile_editor_security_open() {
    let mut app = app();
    select_saved(&mut app, "office");
    open_profile_editor(&mut app, common::OFFICE, "wifi-hidden-sae.json");
    form_editor(&mut app).set_choice(FieldKey::SecurityKeyMgmt, 0);
    form_editor(&mut app).set_cursor(FieldKey::SecurityKeyMgmt);
    assert_snapshot!(render(&app, 100, 34, false));
}

#[test]
fn profile_editor_wireguard() {
    let mut app = app();
    select_saved(&mut app, "wg-home");
    open_profile_editor(&mut app, common::VPN, "wireguard.json");
    assert_snapshot!(render(&app, 100, 40, false));
}

#[test]
fn profile_editor_openvpn() {
    let mut app = openvpn_app();
    select_saved(&mut app, "ovpn-home");
    open_profile_editor(&mut app, common::OPENVPN, "openvpn.json");
    assert_snapshot!(render(&app, 100, 40, false));
}

#[test]
fn new_wireguard_profile_form() {
    let mut app = app();
    dispatch(&mut app, Action::NewProfile);
    dispatch(
        &mut app,
        Action::SelectNewProfile(NewProfileKind::Wireguard),
    );
    assert_snapshot!(render(&app, 100, 34, false));
}

#[test]
fn profile_editor_hint_bar_keeps_save_and_close() {
    let mut app = app();
    select_saved(&mut app, "Wired connection 1");
    open_profile_editor(&mut app, common::WIRED, "ethernet-static.json");
    assert_snapshot!(render(&app, 80, 24, false));
}

#[test]
fn details_modal() {
    let mut app = app();
    select_wifi(&mut app, "home-5G");
    // No viewport: the inline panel is hidden, so Details opens the modal.
    dispatch(&mut app, Action::Details);
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn help_modal() {
    let mut app = app();
    dispatch(&mut app, Action::Help);
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

#[test]
fn eighty_by_twenty_four() {
    let app = app();
    assert_snapshot!(render(&app, 80, 24, false));
}

#[test]
fn too_small() {
    let app = app();
    assert_snapshot!(render(&app, 50, 12, false));
}

#[test]
fn ascii_fallback() {
    let app = app();
    assert_snapshot!(render(&app, WIDTH, HEIGHT, true));
}

#[test]
fn wide_layout() {
    let app = app();
    assert_snapshot!(render(&app, 160, 45, false));
}

#[test]
fn stacked_details() {
    let mut app = app();
    select_wifi(&mut app, "home-5G");
    assert_snapshot!(render(&app, 100, 40, false));
}

#[test]
fn side_details() {
    let mut app = app();
    select_wifi(&mut app, "home-5G");
    assert_snapshot!(render(&app, 160, 45, false));
}

#[test]
fn ethernet_tab() {
    let mut app = app();
    dispatch(&mut app, Action::SetTab(1));
    assert_snapshot!(render(&app, WIDTH, HEIGHT, false));
}

/// Text snapshots cannot see colors, so true-color rendering is checked
/// directly: every built-in theme must paint its own `bg` and `selection`.
#[test]
fn built_in_themes_color_background_and_selection() {
    for name in theme::theme_names() {
        let palette = theme::palette_for(name).expect("built-in theme");
        let theme = Theme::with_palette(true, false, false, palette);
        let bg = theme.bg();
        let selection = theme.selection();
        assert_ne!(bg, selection, "{name}: bg and selection are identical");

        let backend = TestBackend::new(WIDTH, HEIGHT);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let ui = Ui::new(theme);
        terminal
            .draw(|frame| ui.draw(frame, &app()))
            .expect("draw frame");

        let cells = terminal.backend().buffer().content();
        assert!(
            cells.iter().any(|cell| cell.bg == bg),
            "{name}: no cell uses the theme background {bg:?}"
        );
        assert!(
            cells.iter().any(|cell| cell.bg == selection),
            "{name}: no selected row uses the theme selection {selection:?}"
        );
    }
}
