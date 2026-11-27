//! Reducer and typestate transition tests.

mod common;

#[path = "support/settings.rs"]
mod settings;

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use nmrui::{
    action::{
        Action, BackendEvent, Command, ControlFlow, Operation, Secret, SecretAnswer, SecretKind,
        SecretRequestId,
    },
    app::App,
    nm::{AppError, Target},
    state::connect::{AttemptId, ConnectFlow, Remember},
    state::form::{FieldKey, PeerField},
    state::mode::Mode,
    state::scan::{SCAN_COOLDOWN, ScanState},
};
use pretty_assertions::assert_eq;
use uuid::Uuid;

use common::{
    HOME, OFFICE, VPN, app, app_with_agent_owned_office, app_with_ask_every_time_office,
    select_saved, select_wifi,
};
use nmrui::state::nav::Tab;

fn now() -> Instant {
    Instant::now()
}

#[test]
fn secured_unknown_wifi_prompts_for_password() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::NeedPassword(_))
    ));
}

#[test]
fn password_submit_moves_to_in_flight_and_sends_secret() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    assert_eq!(dispatch.commands.len(), 1);
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(matches!(
                target,
                Target::Wifi { ssid, .. } if ssid == "neighbours"
            ));
            assert_eq!(
                secret.as_ref().map(nmrui::action::Secret::expose),
                Some("secret")
            );
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn open_network_connects_without_password() {
    let mut app = app();
    select_wifi(&mut app, "Cafe_Free");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    assert!(matches!(dispatch.commands[0], Command::Activate { .. }));
}

#[test]
fn saved_network_activates_profile_instead_of_prompting() {
    let mut app = app();
    select_wifi(&mut app, "office");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate { target, .. } => {
            assert!(matches!(target, Target::Profile { uuid, .. } if *uuid == OFFICE));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn enterprise_network_opens_the_prefilled_create_form() {
    let mut app = app();
    select_wifi(&mut app, "Corp");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::NewProfileEditor(_)));
    assert!(app.toasts().is_empty());
}

#[test]
fn activation_success_returns_to_browse_and_refreshes() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    let commands = app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Ok(()),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::RefreshAll))
    );
    assert!(!app.toasts().is_empty());
}

#[test]
fn stale_activation_result_is_dropped() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt + 100),
            target,
            result: Ok(()),
        },
        now(),
    );
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
}

#[test]
fn auth_failure_prompts_for_password_again() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "wrong".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );

    // A wrong password immediately asks for a new one instead of retrying the
    // same target without a secret.
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::NeedPassword(_))
    ));
}

#[test]
fn saved_wifi_auth_failure_updates_only_the_psk() {
    let mut app = app();
    select_wifi(&mut app, "office");
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(target, Target::Profile { uuid, .. } if uuid == OFFICE));

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );

    let Mode::Connect(ConnectFlow::NeedPassword(flow)) = app.mode() else {
        panic!("expected a password prompt for the saved Wi-Fi profile");
    };
    assert!(matches!(
        flow.target(),
        Target::WifiProfile { uuid, .. } if *uuid == OFFICE
    ));

    for character in "newpass".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            // The retry updates the existing profile in place, so static IP,
            // DNS, MAC randomisation and autoconnect settings are preserved.
            assert!(matches!(
                target,
                Target::WifiProfile { uuid, .. } if *uuid == OFFICE
            ));
            assert_eq!(
                secret.as_ref().map(nmrui::action::Secret::expose),
                Some("newpass")
            );
        }
        _ => panic!("expected Activate"),
    }

    // A second rejection must prompt again rather than silently reusing the
    // same bad secret.
    let (attempt, target) = common::activate_command(&dispatch.commands);
    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::NeedPassword(flow))
            if matches!(flow.target(), Target::WifiProfile { uuid, .. } if *uuid == OFFICE)
    ));
}

#[test]
fn non_auth_failure_stays_in_failed_mode() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::Timeout),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::Connect(ConnectFlow::Failed(_))));
}

#[test]
fn cancel_in_flight_emits_cancel_activation() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match &dispatch.commands[0] {
        Command::CancelActivation {
            attempt: cancel_attempt,
            target: cancel_target,
        } => {
            assert_eq!(cancel_attempt.get(), attempt);
            assert_eq!(cancel_target, &target);
        }
        _ => panic!("expected CancelActivation"),
    }
}

#[test]
fn late_result_after_cancel_does_not_reopen_connect_modal() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    app.dispatch(Action::Escape, now());

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Ok(()),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn filter_is_live_and_persists_after_accept() {
    let mut app = app();
    app.dispatch(Action::Filter, now());
    assert!(matches!(app.mode(), Mode::Filter(_)));
    for character in "home".chars() {
        app.dispatch(Action::Char(character), now());
    }
    assert_eq!(app.visible_networks().len(), 1);
    app.dispatch(Action::Enter, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(app.active_filter(), Some("home"));
    assert_eq!(app.visible_networks().len(), 1);
}

#[test]
fn escape_clears_filter() {
    let mut app = app();
    app.dispatch(Action::Filter, now());
    app.dispatch(Action::Char('h'), now());
    app.dispatch(Action::Enter, now());
    assert_eq!(app.active_filter(), Some("h"));
    app.dispatch(Action::Escape, now());
    assert_eq!(app.active_filter(), None);
}

#[test]
fn forgetting_asks_for_confirmation_then_emits_forget() {
    let mut app = app();
    select_saved(&mut app, "home-5G");
    app.dispatch(Action::Forget, now());
    assert!(matches!(app.mode(), Mode::ConfirmForget(_)));
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match &dispatch.commands[0] {
        Command::Forget { target } => {
            assert!(matches!(target, Target::Profile { uuid, .. } if *uuid == HOME));
        }
        _ => panic!("expected Forget"),
    }
}

#[test]
fn autoconnect_toggle_targets_saved_uuid() {
    let mut app = app();
    select_saved(&mut app, "office");
    let dispatch = app.dispatch(Action::ToggleAutoconnect, now());
    match &dispatch.commands[0] {
        Command::ToggleAutoconnect { uuid, enabled } => {
            assert_eq!(*uuid, OFFICE);
            assert!(!*enabled);
        }
        _ => panic!("expected ToggleAutoconnect"),
    }
}

#[test]
fn scan_enters_cooldown_and_recovers() {
    let mut app = app();
    let dispatch = app.dispatch(Action::Rescan, now());
    assert!(matches!(app.scan(), ScanState::InFlight { .. }));
    assert!(matches!(dispatch.commands[0], Command::Scan));

    app.handle_backend_event(
        BackendEvent::OperationResult {
            operation: Operation::Scan,
            result: Ok(()),
        },
        now(),
    );
    assert!(matches!(app.scan(), ScanState::Cooldown { .. }));

    let dispatch = app.dispatch(Action::Rescan, now());
    assert!(dispatch.commands.is_empty());
    assert!(!app.toasts().is_empty());

    app.tick(now() + SCAN_COOLDOWN + Duration::from_secs(1));
    assert!(matches!(app.scan(), ScanState::Idle { .. }));

    let dispatch = app.dispatch(Action::Rescan, now());
    assert!(matches!(dispatch.commands[0], Command::Scan));
}

#[test]
fn networks_sort_active_then_saved_then_signal() {
    let app = app();
    let order = app
        .data()
        .networks
        .iter()
        .map(|network| network.ssid.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        order,
        vec![
            "home-5G",
            "office",
            "Corp",
            "neighbours",
            "Campus-Guest-WiFi-Visitors-5GHz!",
            "Cafe_Free"
        ]
    );
}

#[test]
fn wifi_toggle_sends_opposite_state() {
    let mut app = app();
    let dispatch = app.dispatch(Action::ToggleWifi, now());
    match &dispatch.commands[0] {
        Command::ToggleWifi { enabled } => assert!(!*enabled),
        _ => panic!("expected ToggleWifi"),
    }
}

#[test]
fn quit_is_a_returned_value() {
    let mut app = app();
    let dispatch = app.dispatch(Action::Quit, now());
    assert_eq!(dispatch.control, ControlFlow::Quit);
}

#[test]
fn tab_switch_clears_filter_and_clamps() {
    let mut app = app();
    app.dispatch(Action::Filter, now());
    app.dispatch(Action::Char('h'), now());
    app.dispatch(Action::Enter, now());
    assert!(app.active_filter().is_some());
    app.dispatch(Action::SetTab(3), now());
    assert!(app.active_filter().is_none());
    assert_eq!(app.nav().tab(), nmrui::state::nav::Tab::Saved);
}

#[test]
fn devices_pane_selection_does_not_move_the_list() {
    use nmrui::state::nav::{Pane, Tab};

    let mut app = app();
    app.dispatch(Action::Move(1), now());
    assert_eq!(app.nav().selected(Tab::Wifi, Pane::List), 1);

    app.dispatch(Action::SwitchPane, now());
    assert_eq!(app.nav().pane(), Pane::Devices);
    app.dispatch(Action::Move(1), now());

    // Moving through devices only changes the device selection; the main list
    // keeps its own row, so it no longer scrolls in lockstep.
    assert_eq!(app.nav().selected(Tab::Wifi, Pane::Devices), 1);
    assert_eq!(app.nav().selected(Tab::Wifi, Pane::List), 1);
}

#[test]
fn hidden_wifi_uses_the_chosen_security_and_hidden_flag() {
    use nmrui::nm::SecurityKind;

    let mut app = app();
    let dispatch = app.dispatch(Action::AddConnection, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Editor(_)));

    for character in "secret-net".chars() {
        app.dispatch(Action::Char(character), now());
    }
    // Open -> WPA2 -> WPA3.
    app.dispatch(Action::CycleSecurity(1), now());
    app.dispatch(Action::CycleSecurity(1), now());

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::NeedPassword(_))
    ));

    for character in "hunter2!".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(matches!(
                target,
                Target::Wifi {
                    ssid,
                    security: SecurityKind::Wpa3,
                    interface: Some(interface),
                    hidden: true,
                } if ssid == "secret-net" && interface == "wlan0"
            ));
            assert_eq!(
                secret.as_ref().map(nmrui::action::Secret::expose),
                Some("hunter2!")
            );
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn hidden_open_network_connects_without_a_password() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "hidden-open".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(secret.is_none());
            assert!(matches!(
                target,
                Target::Wifi {
                    ssid,
                    hidden: true,
                    security: nmrui::nm::SecurityKind::Open,
                    ..
                } if ssid == "hidden-open"
            ));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn rename_vpn_profile_prefills_and_emits_command() {
    // WireGuard profiles now open the profile editor; other VPN kinds keep the
    // rename overlay, which this checks.
    let mut data = common::data();
    for profile in &mut data.saved {
        if profile.uuid == VPN {
            profile.kind = nmrui::nm::SavedKind::Other { kind: "VPN".into() };
        }
    }
    let mut app = App::with_data(data, &nmrui::config::Config::default());
    select_saved(&mut app, "wg-home");
    let dispatch = app.dispatch(Action::EditConnection, now());
    assert!(dispatch.commands.is_empty());

    let Mode::Editor(editor) = app.mode() else {
        panic!("expected edit overlay");
    };
    assert_eq!(editor.name(), "wg-home");

    for _ in 0.."wg-home".len() {
        app.dispatch(Action::Backspace, now());
    }
    for character in " work ".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match &dispatch.commands[0] {
        Command::Rename { uuid, name } => {
            assert_eq!(*uuid, VPN);
            assert_eq!(name, "work");
        }
        _ => panic!("expected Rename"),
    }
}

#[test]
fn hidden_wifi_reuses_the_saved_wifi_profile_found_by_ssid() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "office".chars() {
        app.dispatch(Action::Char(character), now());
    }

    let Mode::Editor(editor) = app.mode() else {
        panic!("expected add overlay");
    };
    assert_eq!(editor.existing_profile(), Some(OFFICE));
    assert!(!editor.can_cycle_security());

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(secret.is_none());
            assert!(matches!(
                target,
                Target::HiddenProfile {
                    ssid,
                    uuid,
                    ..
                } if ssid == "office" && *uuid == OFFICE
            ));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn hidden_profile_auth_failure_retries_as_wifi_profile() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "office".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(
        &target,
        Target::HiddenProfile {
            ssid,
            uuid,
            ..
        } if ssid == "office" && *uuid == OFFICE
    ));

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );

    // The stored profile keeps its security, so a reject must retry by UUID
    // and update only that profile's PSK.
    let Mode::Connect(ConnectFlow::NeedPassword(flow)) = app.mode() else {
        panic!("expected a password prompt for the hidden profile");
    };
    assert!(matches!(
        flow.target(),
        Target::WifiProfile { uuid, .. } if *uuid == OFFICE
    ));
}

#[test]
fn hidden_profile_non_auth_failure_retries_silently() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "office".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(
        &target,
        Target::HiddenProfile {
            ssid,
            uuid,
            ..
        } if ssid == "office" && *uuid == OFFICE
    ));

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target: target.clone(),
            result: Err(AppError::Timeout),
        },
        now(),
    );

    // A timeout says nothing about the stored secret, so the flow must not
    // ask for a password.
    assert!(matches!(app.mode(), Mode::Connect(ConnectFlow::Failed(_))));

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate {
            target: retried,
            secret,
            ..
        } => {
            assert!(matches!(
                retried,
                Target::HiddenProfile {
                    ssid,
                    uuid,
                    ..
                } if ssid == "office" && *uuid == OFFICE
            ));
            assert!(secret.is_none());
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn hidden_wifi_does_not_reuse_a_non_wifi_profile_with_the_same_name() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    // Fixture VPN display id; the old backend looked this up by connection.id.
    for character in "wg-home".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(secret.is_none());
            assert!(matches!(
                target,
                Target::Wifi {
                    ssid,
                    hidden: true,
                    ..
                } if ssid == "wg-home"
            ));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn hidden_ssid_preserves_leading_and_trailing_spaces() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "  spaced  ".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::Activate { target, .. } => {
            assert!(matches!(
                target,
                Target::Wifi { ssid, .. } if ssid == "  spaced  "
            ));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn hidden_ssid_longer_than_32_bytes_is_rejected() {
    let mut app = app();
    app.dispatch(Action::AddConnection, now());
    for character in "a".repeat(33).chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Editor(_)));
    let toast = app.toasts().iter().last().expect("validation toast");
    assert_eq!(toast.text(), "SSID cannot be longer than 32 bytes");
}

/// Connect to `neighbours` and feed it a matching secret request, leaving the
/// app in `AgentPassword`. Returns the attempt and target of the activation.
fn open_agent_prompt(app: &mut App, request: u64) -> (AttemptId, Target) {
    select_wifi(app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(request),
            connection: Uuid::from_u128(99),
            kind: SecretKind::WifiPsk {
                ssid: "neighbours".into(),
            },
        },
        now(),
    );
    assert!(
        commands.is_empty(),
        "a matching request must not be refused"
    );
    (AttemptId::new(attempt), target)
}

/// Connect to the `wg-home` VPN and feed it a matching VPN secret request,
/// leaving the app in `AgentPassword`. Returns the attempt and target.
fn open_vpn_agent_prompt(
    app: &mut App,
    request: u64,
    key: &str,
    message: Option<&str>,
) -> (AttemptId, Target) {
    select_saved(app, "wg-home");
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(target, Target::Vpn { uuid } if uuid == VPN));

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(request),
            connection: VPN,
            kind: SecretKind::Vpn {
                name: "wg-home".into(),
                key: key.into(),
                message: message.map(str::to_owned),
            },
        },
        now(),
    );
    assert!(
        commands.is_empty(),
        "a matching VPN request must not be refused"
    );
    (AttemptId::new(attempt), target)
}

#[test]
fn secret_request_for_current_attempt_opens_agent_prompt() {
    let mut app = app();
    let (attempt, _) = open_agent_prompt(&mut app, 7);

    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.attempt(), attempt);
    assert_eq!(flow.ssid(), Some("neighbours"));
    assert_eq!(flow.request(), SecretRequestId::new(7));
}

#[test]
fn vpn_secret_request_for_current_attempt_opens_agent_prompt() {
    let mut app = app();
    let (attempt, _) = open_vpn_agent_prompt(&mut app, 7, "password", None);

    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.attempt(), attempt);
    assert_eq!(flow.request(), SecretRequestId::new(7));
    assert_eq!(
        flow.kind(),
        &SecretKind::Vpn {
            name: "wg-home".into(),
            key: "password".into(),
            message: None,
        }
    );
}

#[test]
fn vpn_agent_prompt_has_no_remember_toggle() {
    let mut app = app();
    let _ = open_vpn_agent_prompt(&mut app, 7, "password", None);

    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), None);

    app.dispatch(Action::ToggleRemember, now());
    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), None, "VPN prompts are never remembered");
}

#[test]
fn vpn_agent_prompt_submit_sends_the_secret() {
    let mut app = app();
    let (attempt, _) = open_vpn_agent_prompt(&mut app, 9, "password", Some("Enter your OTP"));

    for character in "s3cret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());

    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(flow)) if flow.attempt() == attempt
    ));
    match &dispatch.commands[0] {
        Command::AnswerSecret { request, answer } => {
            assert_eq!(*request, SecretRequestId::new(9));
            match answer {
                SecretAnswer::Vpn(key, secret) => {
                    assert_eq!(key, "password");
                    assert_eq!(secret.expose(), "s3cret");
                }
                _ => panic!("expected a VPN answer"),
            }
        }
        _ => panic!("expected AnswerSecret"),
    }
}

#[test]
fn vpn_request_for_a_different_uuid_is_refused() {
    let mut app = app();
    select_saved(&mut app, "wg-home");
    app.dispatch(Action::Enter, now());

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(2),
            connection: Uuid::from_u128(123),
            kind: SecretKind::Vpn {
                name: "other-vpn".into(),
                key: "password".into(),
                message: None,
            },
        },
        now(),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::AnswerSecret {
            answer: SecretAnswer::NoSecrets,
            ..
        }]
    ));
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
}

#[test]
fn wifi_request_during_a_vpn_attempt_is_refused() {
    let mut app = app();
    select_saved(&mut app, "wg-home");
    app.dispatch(Action::Enter, now());

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(3),
            connection: VPN,
            kind: SecretKind::WifiPsk {
                ssid: "wg-home".into(),
            },
        },
        now(),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::AnswerSecret {
            answer: SecretAnswer::NoSecrets,
            ..
        }]
    ));
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
}

#[test]
fn vpn_request_without_a_flow_is_refused() {
    let mut app = app();

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(4),
            connection: VPN,
            kind: SecretKind::Vpn {
                name: "wg-home".into(),
                key: "password".into(),
                message: None,
            },
        },
        now(),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::AnswerSecret {
            answer: SecretAnswer::NoSecrets,
            ..
        }]
    ));
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn agent_prompt_submit_sends_psk_and_resumes_the_attempt() {
    let mut app = app();
    let (attempt, _) = open_agent_prompt(&mut app, 7);

    for character in "hunter2".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());

    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(flow)) if flow.attempt() == attempt
    ));
    match &dispatch.commands[0] {
        Command::AnswerSecret { request, answer } => {
            assert_eq!(*request, SecretRequestId::new(7));
            match answer {
                SecretAnswer::Psk(secret, remember) => {
                    assert_eq!(secret.expose(), "hunter2");
                    assert!(*remember, "remember is on by default");
                }
                _ => panic!("expected a PSK answer"),
            }
        }
        _ => panic!("expected AnswerSecret"),
    }
}

/// Type "hunter2" into the open agent prompt and submit it, optionally after
/// switching "remember" off. Returns the commands of the submit.
fn submit_agent_password(app: &mut App, remember: bool) -> Vec<Command> {
    for character in "hunter2".chars() {
        app.dispatch(Action::Char(character), now());
    }
    if !remember {
        app.dispatch(Action::ToggleRemember, now());
    }
    app.dispatch(Action::Enter, now()).commands
}

fn activation_result(
    app: &mut App,
    attempt: AttemptId,
    target: Target,
    result: Result<(), AppError>,
) -> Vec<Command> {
    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt,
            target,
            result,
        },
        now(),
    )
}

#[test]
fn remembered_agent_password_is_committed_on_success() {
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);
    submit_agent_password(&mut app, true);

    let commands = activation_result(&mut app, attempt, target, Ok(()));
    assert!(commands.iter().any(|command| matches!(
        command,
        Command::CommitSecret { request } if *request == SecretRequestId::new(7)
    )));
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::DiscardSecret { .. }))
    );
}

#[test]
fn remembered_agent_password_is_discarded_on_failure() {
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);
    submit_agent_password(&mut app, true);

    let commands = activation_result(&mut app, attempt, target, Err(AppError::AuthFailed));
    assert!(commands.iter().any(|command| matches!(
        command,
        Command::DiscardSecret { request } if *request == SecretRequestId::new(7)
    )));
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::CommitSecret { .. }))
    );
}

#[test]
fn remembered_agent_password_is_discarded_when_the_attempt_is_cancelled() {
    let mut app = app();
    let _ = open_agent_prompt(&mut app, 7);
    submit_agent_password(&mut app, true);

    let commands = app.dispatch(Action::Escape, now()).commands;
    assert!(commands.iter().any(|command| matches!(
        command,
        Command::DiscardSecret { request } if *request == SecretRequestId::new(7)
    )));
}

#[test]
fn agent_password_without_remember_is_neither_committed_nor_discarded() {
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);
    submit_agent_password(&mut app, false);

    let commands = activation_result(&mut app, attempt, target, Ok(()));
    assert!(!commands.iter().any(|command| matches!(
        command,
        Command::CommitSecret { .. } | Command::DiscardSecret { .. }
    )));
}

#[test]
fn only_the_latest_agent_answer_is_committed() {
    // NetworkManager asked again (request 8) after the first answer (request 7)
    // was rejected: only the second password may be saved.
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);
    submit_agent_password(&mut app, true);
    app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(8),
            connection: Uuid::from_u128(99),
            kind: SecretKind::WifiPsk {
                ssid: "neighbours".into(),
            },
        },
        now(),
    );
    submit_agent_password(&mut app, true);

    let commands = activation_result(&mut app, attempt, target, Ok(()));
    let committed = commands
        .iter()
        .filter_map(|command| match command {
            Command::CommitSecret { request } => Some(request.get()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(committed, vec![8]);
}

#[test]
fn agent_prompt_remember_toggle_is_on_and_toggleable() {
    let mut app = app();
    let _ = open_agent_prompt(&mut app, 7);

    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), Some(Remember::Available(true)));

    app.dispatch(Action::ToggleRemember, now());
    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), Some(Remember::Available(false)));

    app.dispatch(Action::ToggleRemember, now());
    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), Some(Remember::Available(true)));
}

#[test]
fn unavailable_wallet_disables_the_remember_toggle() {
    let mut app = app();
    app.handle_backend_event(
        BackendEvent::WalletProblem {
            message: "wallet locked or unavailable; asking for passwords".into(),
            unavailable: true,
        },
        now(),
    );
    let _ = open_agent_prompt(&mut app, 7);

    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), Some(Remember::Unavailable));

    // Toggling is a no-op while the wallet is unavailable.
    app.dispatch(Action::ToggleRemember, now());
    let Mode::Connect(ConnectFlow::AgentPassword(flow)) = app.mode() else {
        panic!("expected the agent prompt");
    };
    assert_eq!(flow.remember(), Some(Remember::Unavailable));

    for character in "hunter2".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    match &dispatch.commands[0] {
        Command::AnswerSecret { answer, .. } => {
            assert!(
                matches!(answer, SecretAnswer::Psk(_, false)),
                "an unavailable wallet must not remember"
            );
        }
        _ => panic!("expected AnswerSecret"),
    }
}

#[test]
fn agent_prompt_escape_cancels_the_request() {
    let mut app = app();
    let (attempt, _) = open_agent_prompt(&mut app, 7);

    let dispatch = app.dispatch(Action::Escape, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(flow)) if flow.attempt() == attempt
    ));
    match &dispatch.commands[0] {
        Command::AnswerSecret { request, answer } => {
            assert_eq!(*request, SecretRequestId::new(7));
            assert!(matches!(answer, SecretAnswer::Cancel));
        }
        _ => panic!("expected AnswerSecret"),
    }
}

#[test]
fn secret_request_cancellation_closes_the_prompt() {
    let mut app = app();
    let (attempt, _) = open_agent_prompt(&mut app, 7);

    let commands = app.handle_backend_event(
        BackendEvent::SecretRequestCancelled {
            request: SecretRequestId::new(7),
        },
        now(),
    );
    assert!(commands.is_empty());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(flow)) if flow.attempt() == attempt
    ));
}

#[test]
fn activation_result_while_prompting_closes_the_prompt() {
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);

    let commands = app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt,
            target,
            result: Err(AppError::Timeout),
        },
        now(),
    );
    // The prompt closes and the attempt follows the normal failure path.
    assert!(matches!(app.mode(), Mode::Connect(ConnectFlow::Failed(_))));
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::RefreshAll))
    );
}

#[test]
fn activation_success_while_prompting_returns_to_browse() {
    let mut app = app();
    let (attempt, target) = open_agent_prompt(&mut app, 7);

    let commands = app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt,
            target,
            result: Ok(()),
        },
        now(),
    );
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(
        commands
            .iter()
            .any(|command| matches!(command, Command::RefreshAll))
    );
}

#[test]
fn secret_requests_outside_the_current_attempt_are_refused() {
    let mut app = app();

    // No connect flow at all.
    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(1),
            connection: Uuid::from_u128(1),
            kind: SecretKind::WifiPsk {
                ssid: "elsewhere".into(),
            },
        },
        now(),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::AnswerSecret {
            answer: SecretAnswer::NoSecrets,
            ..
        }]
    ));
    assert!(matches!(app.mode(), Mode::Browse(_)));

    // In flight, but the request belongs to a different network.
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now());
    let commands = app.handle_backend_event(
        BackendEvent::SecretRequested {
            request: SecretRequestId::new(2),
            connection: Uuid::from_u128(1),
            kind: SecretKind::WifiPsk {
                ssid: "elsewhere".into(),
            },
        },
        now(),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::AnswerSecret {
            answer: SecretAnswer::NoSecrets,
            ..
        }]
    ));
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
}

#[test]
fn agent_owned_profile_auth_failure_retries_silently() {
    let mut app = app_with_agent_owned_office();
    select_wifi(&mut app, "office");
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(target, Target::Profile { uuid, .. } if uuid == OFFICE));

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );

    // No automatic password prompt: NetworkManager will ask the agent again.
    assert!(matches!(app.mode(), Mode::Connect(ConnectFlow::Failed(_))));

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(matches!(target, Target::Profile { uuid, .. } if *uuid == OFFICE));
            assert!(secret.is_none());
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn ask_every_time_profile_auth_failure_retries_without_writing_a_psk() {
    let mut app = app_with_ask_every_time_office();
    select_wifi(&mut app, "office");
    let dispatch = app.dispatch(Action::Enter, now());
    let (attempt, target) = common::activate_command(&dispatch.commands);
    assert!(matches!(target, Target::Profile { uuid, .. } if uuid == OFFICE));

    app.handle_backend_event(
        BackendEvent::ActivationResult {
            attempt: AttemptId::new(attempt),
            target,
            result: Err(AppError::AuthFailed),
        },
        now(),
    );

    // No automatic password prompt: NetworkManager will ask the agent again.
    assert!(matches!(app.mode(), Mode::Connect(ConnectFlow::Failed(_))));

    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));
    match &dispatch.commands[0] {
        Command::Activate { target, secret, .. } => {
            assert!(matches!(target, Target::Profile { uuid, .. } if *uuid == OFFICE));
            assert!(secret.is_none());
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn details_action_falls_back_to_a_toast_when_the_panel_is_visible() {
    let mut app = app();
    app.dispatch(
        Action::Resize {
            width: 100,
            height: 28,
        },
        now(),
    );
    select_wifi(&mut app, "home-5G");
    app.dispatch(Action::Details, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert!(
        app.toasts()
            .iter()
            .last()
            .is_some_and(|toast| toast.text() == "Details are already shown")
    );
}

#[test]
fn details_action_opens_the_modal_without_a_visible_panel() {
    let mut app = app();
    // Too short for the stacked panel, so details fall back to the modal.
    app.dispatch(
        Action::Resize {
            width: 100,
            height: 14,
        },
        now(),
    );
    select_wifi(&mut app, "home-5G");
    app.dispatch(Action::Details, now());
    assert!(matches!(app.mode(), Mode::Details(_)));
}

#[test]
fn startup_warnings_become_toasts_and_overflow_points_at_the_log() {
    let mut app = app();
    let warnings: Vec<String> = (0..6).map(|index| format!("warning {index}")).collect();
    app.show_startup_warnings(&warnings, now());
    let texts: Vec<&str> = app.toasts().iter().map(|toast| toast.text()).collect();
    assert_eq!(
        texts,
        ["warning 0", "warning 1", "warning 2", "… more in the log"]
    );
}

#[test]
fn startup_warnings_within_the_limit_all_show() {
    let mut app = app();
    let warnings = vec!["first".to_string(), "second".to_string()];
    app.show_startup_warnings(&warnings, now());
    let texts: Vec<&str> = app.toasts().iter().map(|toast| toast.text()).collect();
    assert_eq!(texts, ["first", "second"]);
}

/// Walk the `n` chooser's import item and submit `path`.
fn open_import_path(app: &mut App, path: &str) -> Vec<Command> {
    app.dispatch(Action::NewProfile, now());
    app.dispatch(Action::ImportFile, now());
    assert!(matches!(app.mode(), Mode::ImportPath(_)));
    for character in path.chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now()).commands
}

#[test]
fn importing_a_wireguard_file_opens_the_prefilled_form() {
    let mut app = app();
    let commands = open_import_path(&mut app, "/tmp/wg0.conf");
    assert!(matches!(
        commands.as_slice(),
        [Command::LoadImport { path }] if path == &PathBuf::from("/tmp/wg0.conf")
    ));
    assert!(matches!(app.mode(), Mode::Browse(_)));

    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg0.conf".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg0.conf").into(),
            )),
        },
        now(),
    );

    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the prefilled new WireGuard form");
    };
    let form = editor.form();
    assert_eq!(form.field(FieldKey::ConnectionId).unwrap().value(), "wg0");
    assert_eq!(form.field(FieldKey::InterfaceName).unwrap().value(), "wg0");
    assert_eq!(form.field(FieldKey::Autoconnect).unwrap().value(), "off");
    assert_eq!(
        form.field(FieldKey::WireguardListenPort).unwrap().value(),
        "51820"
    );
    assert_eq!(form.field(FieldKey::WireguardFwmark).unwrap().value(), "16");
    assert_eq!(form.field(FieldKey::WireguardMtu).unwrap().value(), "1380");
    assert_eq!(
        form.field(FieldKey::WireguardPeerRoutes).unwrap().value(),
        "on"
    );
    // The secret is masked; only its length reveals the key.
    let private = form.field(FieldKey::WireguardPrivateKey).unwrap().value();
    assert_eq!(private.chars().count(), 44);
    assert!(!private.contains('A'), "the private key must stay hidden");
    // Alice's private key derives Alice's public key, which is also the peer's.
    assert_eq!(
        form.field(FieldKey::WireguardPublicKey).unwrap().value(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
    assert_eq!(
        form.field(FieldKey::Ipv4Addresses).unwrap().value(),
        "10.99.0.2/24"
    );
    assert_eq!(form.field(FieldKey::Ipv4Dns).unwrap().value(), "10.99.0.1");
    assert_eq!(
        form.field(FieldKey::Ipv4Search).unwrap().value(),
        "example.org"
    );
    assert_eq!(form.field(FieldKey::Ipv4RouteTable).unwrap().value(), "");
    assert_eq!(
        form.field(FieldKey::Ipv6Addresses).unwrap().value(),
        "fd99::2/64"
    );
    assert_eq!(form.field(FieldKey::Ipv6Dns).unwrap().value(), "fd99::1");
    assert_eq!(
        form.field(FieldKey::Peer(0, PeerField::PublicKey))
            .unwrap()
            .value(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
}

#[test]
fn importing_wg2_prefills_the_masked_peer_psk_and_route_tables() {
    let mut app = app();
    open_import_path(&mut app, "/tmp/wg2.conf");
    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg2.conf".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg2.conf").into(),
            )),
        },
        now(),
    );

    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the prefilled new WireGuard form");
    };
    let form = editor.form();
    assert_eq!(
        form.field(FieldKey::Ipv4RouteTable).unwrap().value(),
        "1234"
    );
    assert_eq!(
        form.field(FieldKey::Ipv6RouteTable).unwrap().value(),
        "1234"
    );
    let psk = form
        .field(FieldKey::Peer(0, PeerField::PresharedKey))
        .unwrap()
        .value();
    assert_eq!(psk.chars().count(), 44);
    assert!(!psk.contains('q'), "the peer PSK must stay hidden");
}

#[test]
fn a_failed_import_shows_the_error_and_stays_in_browse_mode() {
    let mut app = app();
    open_import_path(&mut app, "/tmp/bad.conf");
    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "bad.conf".into(),
            result: Err(AppError::Message("unrecognized line at 2".into())),
        },
        now(),
    );

    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Import failed: unrecognized line at 2")
    );
}

#[test]
fn an_unsupported_extension_is_rejected_before_parsing() {
    let mut app = app();
    open_import_path(&mut app, "/tmp/wg0.txt");
    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg0.txt".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg0.conf").into(),
            )),
        },
        now(),
    );

    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Import failed: unsupported file type (expected .conf)")
    );
}

#[test]
fn import_path_escape_returns_to_browse() {
    let mut app = app();
    app.dispatch(Action::NewProfile, now());
    app.dispatch(Action::ImportFile, now());
    app.dispatch(Action::Char('x'), now());
    app.dispatch(Action::Escape, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
}

#[test]
fn an_uppercase_openvpn_extension_still_starts_an_import() {
    let mut app = app();
    let commands = open_import_path(&mut app, "/tmp/ovpnfx.OVPN");
    assert!(matches!(
        commands.as_slice(),
        [Command::ImportOpenVpn { path }] if path == &PathBuf::from("/tmp/ovpnfx.OVPN")
    ));
}

#[test]
fn a_mixed_case_conf_extension_still_opens_the_wireguard_form() {
    let mut app = app();
    let commands = open_import_path(&mut app, "/tmp/wg0.Conf");
    assert!(matches!(
        commands.as_slice(),
        [Command::LoadImport { path }] if path == &PathBuf::from("/tmp/wg0.Conf")
    ));

    app.handle_backend_event(
        BackendEvent::ImportLoaded {
            file_name: "wg0.Conf".into(),
            result: Ok(Secret::new(
                include_str!("fixtures/wgquick/wg0.conf").into(),
            )),
        },
        now(),
    );

    let Mode::NewProfileEditor(editor) = app.mode() else {
        panic!("expected the prefilled new WireGuard form");
    };
    let form = editor.form();
    assert_eq!(form.field(FieldKey::ConnectionId).unwrap().value(), "wg0");
    assert_eq!(form.field(FieldKey::InterfaceName).unwrap().value(), "wg0");
}

#[test]
fn importing_an_openvpn_file_loads_it_into_the_editor() {
    let mut app = app();
    let commands = open_import_path(&mut app, "/tmp/ovpnfx.ovpn");
    assert!(matches!(
        commands.as_slice(),
        [Command::ImportOpenVpn { path }] if path == &PathBuf::from("/tmp/ovpnfx.ovpn")
    ));
    assert!(matches!(app.mode(), Mode::Browse(_)));

    let uuid = Uuid::from_u128(0x40d495b3_72b5_4cb8_8cd6_4004f9b95c21);
    let commands = app.handle_backend_event(BackendEvent::ImportResult { result: Ok(uuid) }, now());
    assert!(matches!(
        commands.as_slice(),
        [Command::LoadProfile { uuid: loaded }] if *loaded == uuid
    ));

    app.handle_backend_event(
        BackendEvent::ProfileLoaded {
            uuid,
            result: Ok(settings::load("openvpn.json")),
        },
        now(),
    );

    let Mode::ProfileEditor(editor) = app.mode() else {
        panic!("expected the imported profile editor");
    };
    assert_eq!(editor.uuid(), uuid);
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Imported ovpnfx")
    );
}

#[test]
fn a_failed_openvpn_import_shows_the_error() {
    let mut app = app();
    open_import_path(&mut app, "/tmp/bad.ovpn");
    app.handle_backend_event(
        BackendEvent::ImportResult {
            result: Err(AppError::Message("nmcli said no".into())),
        },
        now(),
    );

    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(
        app.toasts().iter().last().map(|toast| toast.text()),
        Some("Import failed: nmcli said no")
    );
}

/// The old per-call filtering, kept independent of the cache under test.
fn naive_labels(app: &App, tab: Tab) -> Vec<String> {
    let query = app.active_filter().map(str::to_lowercase);
    let matches = |text: String| {
        query
            .as_ref()
            .is_none_or(|query| text.to_lowercase().contains(query))
    };
    match tab {
        Tab::Wifi => app
            .data()
            .networks
            .iter()
            .filter(|network| {
                matches(format!(
                    "{} {} {}",
                    network.ssid,
                    network.security.label(),
                    network.interface
                ))
            })
            .map(|network| network.ssid.clone())
            .collect(),
        Tab::Ethernet => app
            .data()
            .ethernet_devices()
            .into_iter()
            .filter(|device| matches(format!("{} {}", device.interface, device.state.label())))
            .map(|device| device.interface.clone())
            .collect(),
        Tab::Vpn => app
            .data()
            .vpns
            .iter()
            .filter(|vpn| matches(format!("{} {}", vpn.id, vpn.provider)))
            .map(|vpn| vpn.id.clone())
            .collect(),
        Tab::Saved => app
            .data()
            .saved
            .iter()
            .filter(|profile| {
                matches(format!(
                    "{} {} {}",
                    profile.id,
                    profile.kind.label(),
                    profile.uuid
                ))
            })
            .map(|profile| profile.id.clone())
            .collect(),
    }
}

fn cached_labels(app: &App, tab: Tab) -> Vec<String> {
    match tab {
        Tab::Wifi => app
            .visible_networks()
            .into_iter()
            .map(|network| network.ssid.clone())
            .collect(),
        Tab::Ethernet => app
            .visible_ethernet()
            .into_iter()
            .map(|device| device.interface.clone())
            .collect(),
        Tab::Vpn => app
            .visible_vpns()
            .into_iter()
            .map(|vpn| vpn.id.clone())
            .collect(),
        Tab::Saved => app
            .visible_saved()
            .into_iter()
            .map(|profile| profile.id.clone())
            .collect(),
    }
}

fn assert_visible_matches_naive(app: &App, context: &str) {
    for tab in Tab::ALL {
        assert_eq!(
            cached_labels(app, tab),
            naive_labels(app, tab),
            "{context}: {tab:?}"
        );
    }
}

#[test]
fn visible_lists_match_naive_filtering_across_updates_filters_and_tabs() {
    let mut app = app();
    assert_visible_matches_naive(&app, "initial");

    app.handle_backend_event(BackendEvent::Snapshot(Box::new(common::snapshot())), now());
    assert_visible_matches_naive(&app, "after snapshot");

    app.dispatch(Action::Filter, now());
    for character in "HoMe".chars() {
        app.dispatch(Action::Char(character), now());
    }
    assert_visible_matches_naive(&app, "mixed-case filter");
    app.dispatch(Action::Enter, now());
    assert_visible_matches_naive(&app, "accepted filter");

    for tab in Tab::ALL {
        app.dispatch(Action::SetTab(tab.index()), now());
        assert_visible_matches_naive(&app, "after tab change");
    }

    app.dispatch(Action::Escape, now());
    assert_visible_matches_naive(&app, "empty filter");

    app.dispatch(Action::Filter, now());
    for character in "zzz-no-match".chars() {
        app.dispatch(Action::Char(character), now());
    }
    assert_visible_matches_naive(&app, "no match");
}

#[test]
fn visible_cache_rebuilds_when_data_changes_under_the_same_filter() {
    let mut app = app();
    app.dispatch(Action::Filter, now());
    for character in "wlan0".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now());

    let before = app.visible_networks().len();
    assert!(before > 2, "fixture should have several matching networks");

    let mut snapshot = common::snapshot();
    snapshot.networks.truncate(2);
    app.handle_backend_event(BackendEvent::Snapshot(Box::new(snapshot)), now());

    assert_eq!(app.visible_networks().len(), 2);
    assert_visible_matches_naive(&app, "after snapshot under unchanged filter");
}

#[test]
fn idle_tick_does_not_request_a_redraw() {
    let mut app = app();
    let tick = app.tick(now());
    assert!(!tick.redraw);
}

#[test]
fn tick_with_a_live_toast_requests_a_redraw() {
    let mut app = app();
    let start = now();
    app.show_startup_warnings(&["heads up".into()], start);

    let tick = app.tick(start + Duration::from_millis(250));
    assert!(tick.redraw);
}

#[test]
fn tick_during_a_connect_requests_a_redraw() {
    let mut app = app();
    select_wifi(&mut app, "neighbours");
    app.dispatch(Action::Enter, now());
    for character in "secret".chars() {
        app.dispatch(Action::Char(character), now());
    }
    app.dispatch(Action::Enter, now());
    assert!(matches!(
        app.mode(),
        Mode::Connect(ConnectFlow::InFlight(_))
    ));

    let tick = app.tick(now() + Duration::from_millis(250));
    assert!(tick.redraw);
}
