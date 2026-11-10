//! Reducer and typestate transition tests.

mod common;

use std::time::{Duration, Instant};

use nmru::{
    action::{Action, BackendEvent, Command, ControlFlow, Operation},
    nm::{AppError, Target},
    state::connect::{AttemptId, ConnectFlow},
    state::mode::Mode,
    state::scan::{SCAN_COOLDOWN, ScanState},
};
use pretty_assertions::assert_eq;

use common::{HOME, OFFICE, app, select_saved, select_wifi};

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
                secret.as_ref().map(nmru::action::Secret::expose),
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
fn enterprise_network_is_rejected_in_v1() {
    let mut app = app();
    select_wifi(&mut app, "Corp");
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(dispatch.commands.is_empty());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    assert_eq!(app.toasts().len(), 1);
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
                secret.as_ref().map(nmru::action::Secret::expose),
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
        vec!["home-5G", "office", "Corp", "neighbours", "Cafe_Free"]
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
    assert_eq!(app.nav().tab(), nmru::state::nav::Tab::Saved);
}

#[test]
fn devices_pane_selection_does_not_move_the_list() {
    use nmru::state::nav::{Pane, Tab};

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
    use nmru::nm::SecurityKind;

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
                secret.as_ref().map(nmru::action::Secret::expose),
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
                    security: nmru::nm::SecurityKind::Open,
                    ..
                } if ssid == "hidden-open"
            ));
        }
        _ => panic!("expected Activate"),
    }
}

#[test]
fn rename_saved_profile_prefills_and_emits_command() {
    let mut app = app();
    select_saved(&mut app, "office");
    let dispatch = app.dispatch(Action::EditConnection, now());
    assert!(dispatch.commands.is_empty());

    let Mode::Editor(editor) = app.mode() else {
        panic!("expected edit overlay");
    };
    assert_eq!(editor.name(), "office");

    for _ in 0.."office".len() {
        app.dispatch(Action::Backspace, now());
    }
    for character in " work ".chars() {
        app.dispatch(Action::Char(character), now());
    }
    let dispatch = app.dispatch(Action::Enter, now());
    assert!(matches!(app.mode(), Mode::Browse(_)));
    match &dispatch.commands[0] {
        Command::Rename { uuid, name } => {
            assert_eq!(*uuid, OFFICE);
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
