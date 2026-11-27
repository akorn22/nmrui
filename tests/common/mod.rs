//! Shared fixtures for reducer and render tests.

use uuid::Uuid;

use nmrui::{
    action::{Action, Command},
    app::App,
    config::Config,
    nm::{
        ActiveLink, Connectivity, Device, DeviceKind, DeviceState, Radios, SavedKind, SavedProfile,
        Snapshot, Target, VpnProfile, WifiNetwork,
    },
    state::data::NetworkData,
};

pub const HOME: Uuid = Uuid::from_u128(1);
pub const OFFICE: Uuid = Uuid::from_u128(2);
pub const WIRED: Uuid = Uuid::from_u128(3);
pub const VPN: Uuid = Uuid::from_u128(4);
pub const OPENVPN: Uuid = Uuid::from_u128(5);

pub fn snapshot() -> Snapshot {
    Snapshot {
        devices: vec![
            Device {
                interface: "wlan0".into(),
                kind: DeviceKind::Wifi,
                state: DeviceState::Activated,
                ip4: Some("192.168.1.42/24".into()),
                ip6: None,
                speed_mbps: None,
                autoconnect: Some(true),
                active_connection: Some("home-5G".into()),
                active_uuid: Some(HOME),
                mac: Some("aa:bb:cc:dd:ee:ff".into()),
            },
            Device {
                interface: "eth0".into(),
                kind: DeviceKind::Ethernet,
                state: DeviceState::Disconnected,
                ip4: None,
                ip6: None,
                speed_mbps: Some(1000),
                autoconnect: Some(true),
                active_connection: None,
                active_uuid: None,
                mac: Some("11:22:33:44:55:66".into()),
            },
        ],
        networks: vec![
            WifiNetwork {
                ssid: "home-5G".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Wpa2,
                signal: 92,
                frequency_mhz: Some(5180),
                active: true,
                saved: true,
                bssid: Some("aa:bb:cc:dd:ee:01".into()),
            },
            WifiNetwork {
                ssid: "office".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Wpa3,
                signal: 70,
                frequency_mhz: Some(2437),
                active: false,
                saved: true,
                bssid: Some("aa:bb:cc:dd:ee:02".into()),
            },
            WifiNetwork {
                ssid: "neighbours".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Wpa2,
                signal: 61,
                frequency_mhz: Some(2437),
                active: false,
                saved: false,
                bssid: Some("aa:bb:cc:dd:ee:03".into()),
            },
            WifiNetwork {
                ssid: "Corp".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Enterprise,
                signal: 80,
                frequency_mhz: Some(5180),
                active: false,
                saved: false,
                bssid: Some("aa:bb:cc:dd:ee:04".into()),
            },
            WifiNetwork {
                ssid: "Cafe_Free".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Open,
                signal: 34,
                frequency_mhz: Some(2437),
                active: false,
                saved: false,
                bssid: Some("aa:bb:cc:dd:ee:05".into()),
            },
            WifiNetwork {
                ssid: "Campus-Guest-WiFi-Visitors-5GHz!".into(),
                interface: "wlan0".into(),
                security: nmrui::nm::SecurityKind::Wpa2,
                signal: 55,
                frequency_mhz: Some(5180),
                active: false,
                saved: false,
                bssid: Some("aa:bb:cc:dd:ee:06".into()),
            },
        ],
        saved: vec![
            SavedProfile {
                uuid: HOME,
                id: "home-5G".into(),
                kind: SavedKind::Wifi {
                    ssid: "home-5G".into(),
                    agent_owned: false,
                    ask_every_time: false,
                },
                autoconnect: true,
                active: true,
                interface: Some("wlan0".into()),
                timestamp_unix: 1_700_000_000,
            },
            SavedProfile {
                uuid: OFFICE,
                id: "office".into(),
                kind: SavedKind::Wifi {
                    ssid: "office".into(),
                    agent_owned: false,
                    ask_every_time: false,
                },
                autoconnect: true,
                active: false,
                interface: Some("wlan0".into()),
                timestamp_unix: 1_700_000_100,
            },
            SavedProfile {
                uuid: WIRED,
                id: "Wired connection 1".into(),
                kind: SavedKind::Ethernet,
                autoconnect: false,
                active: false,
                interface: Some("eth0".into()),
                timestamp_unix: 0,
            },
            SavedProfile {
                uuid: VPN,
                id: "wg-home".into(),
                kind: SavedKind::Vpn {
                    provider: "WireGuard".into(),
                },
                autoconnect: true,
                active: false,
                interface: Some("wg0".into()),
                timestamp_unix: 1_700_000_200,
            },
        ],
        vpns: vec![VpnProfile {
            uuid: VPN,
            id: "wg-home".into(),
            provider: "WireGuard".into(),
            active: false,
            interface: Some("wg0".into()),
        }],
        radios: Radios {
            wifi_enabled: true,
            wifi_hardware_enabled: true,
            wifi_present: true,
            wwan_enabled: false,
            wwan_present: false,
        },
        connectivity: Connectivity::Full,
        active: Some(ActiveLink {
            name: "home-5G".into(),
            kind: DeviceKind::Wifi,
            interface: Some("wlan0".into()),
            ip4: Some("192.168.1.42/24".into()),
            ip6: None,
            speed_mbps: None,
            signal: Some(92),
        }),
    }
}

pub fn data() -> NetworkData {
    NetworkData::from_snapshot(snapshot())
}

pub fn app() -> App {
    App::with_data(data(), &Config::default())
}

/// A snapshot with one saved OpenVPN profile, for the OpenVPN editor tests.
#[allow(dead_code)]
pub fn openvpn_snapshot() -> Snapshot {
    Snapshot {
        saved: vec![SavedProfile {
            uuid: OPENVPN,
            id: "ovpn-home".into(),
            kind: SavedKind::Vpn {
                provider: "OpenVPN".into(),
            },
            autoconnect: true,
            active: false,
            interface: Some("tun0".into()),
            timestamp_unix: 1_700_000_300,
        }],
        vpns: vec![VpnProfile {
            uuid: OPENVPN,
            id: "ovpn-home".into(),
            provider: "OpenVPN".into(),
            active: false,
            interface: Some("tun0".into()),
        }],
        ..Snapshot::default()
    }
}

#[allow(dead_code)]
pub fn openvpn_app() -> App {
    App::with_data(
        NetworkData::from_snapshot(openvpn_snapshot()),
        &Config::default(),
    )
}

/// Like [`app`], but the `office` saved Wi-Fi profile has an agent-owned PSK.
#[allow(dead_code)]
pub fn app_with_agent_owned_office() -> App {
    let mut data = data();
    for profile in &mut data.saved {
        if profile.uuid == OFFICE {
            profile.kind = SavedKind::Wifi {
                ssid: "office".into(),
                agent_owned: true,
                ask_every_time: false,
            };
        }
    }
    App::with_data(data, &Config::default())
}

/// Like [`app`], but the `office` saved Wi-Fi profile has an "ask every time"
/// PSK (`psk-flags` 2).
#[allow(dead_code)]
pub fn app_with_ask_every_time_office() -> App {
    let mut data = data();
    for profile in &mut data.saved {
        if profile.uuid == OFFICE {
            profile.kind = SavedKind::Wifi {
                ssid: "office".into(),
                agent_owned: false,
                ask_every_time: true,
            };
        }
    }
    App::with_data(data, &Config::default())
}

#[allow(dead_code)]
pub fn select_wifi(app: &mut App, ssid: &str) {
    let networks = app.visible_networks();
    let index = networks
        .iter()
        .position(|network| network.ssid == ssid)
        .expect("fixture network");
    move_to(app, index);
}

#[allow(dead_code)]
pub fn select_saved(app: &mut App, id: &str) {
    use nmrui::action::Action;
    use std::time::Instant;
    app.dispatch(Action::SetTab(3), Instant::now());
    let index = app
        .visible_saved()
        .iter()
        .position(|profile| profile.id == id)
        .expect("fixture profile");
    move_to(app, index);
}

fn move_to(app: &mut App, index: usize) {
    use std::time::Instant;
    while app.nav().current() < index {
        app.dispatch(Action::Move(1), Instant::now());
    }
    while app.nav().current() > index {
        app.dispatch(Action::Move(-1), Instant::now());
    }
}

#[allow(dead_code)]
pub fn activate_command(commands: &[Command]) -> (u64, Target) {
    for command in commands {
        if let Command::Activate {
            attempt, target, ..
        } = command
        {
            return (attempt.get(), target.clone());
        }
    }
    panic!(
        "expected an Activate command, got {} commands",
        commands.len()
    );
}

#[allow(dead_code)]
pub fn assert_activate(command: &Command) -> (u64, Target) {
    match command {
        Command::Activate {
            attempt, target, ..
        } => (attempt.get(), target.clone()),
        _ => panic!("expected Activate"),
    }
}
