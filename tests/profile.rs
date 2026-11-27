//! Profile settings model, edit-to-map and write-path tests.
//!
//! The fixtures under `tests/fixtures/settings/` and hand-written literals are
//! the oracle: no expected value is produced by `profile.rs`.

#[path = "support/settings.rs"]
mod settings;

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Mutex,
};

use nmrs::raw::zvariant::{OwnedValue, Str, Value};
use nmrui::action::Secret;
use nmrui::nm::{
    AppError, BackendEvents, NetworkBackend, NewProfileKind, RawSettings, Snapshot, Target,
    nmrs_backend::parse_nmcli_import_uuid,
    profile::{
        self, Band, CaMode, EapMethod, EapSection, IpAddress, IpMethod, IpNet, IpRoute, KeyMgmt,
        MacSetting, NonEapInner, OpenVpnConnectionType, OpenVpnDev, OpenVpnRemoteCertTls,
        OpenVpnSecretsEdit, OpenVpnTaDir, ParseWarning, PeapInner, ProfileSettings, PskChange,
        PskFlags, PskStorage, RedactedSettings, SecurityEdit, SecurityMode, TtlsEapInner,
        TtlsInner, WireguardKey, WireguardPeer, WireguardPrivateKey, WireguardSecretsEdit,
    },
};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ethernet_fixture() -> (RawSettings, ProfileSettings) {
    let raw = settings::load("ethernet-static.json");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

fn wireguard_fixture() -> (RawSettings, ProfileSettings) {
    let raw = settings::load("wireguard.json");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

fn openvpn_fixture() -> (RawSettings, ProfileSettings) {
    let raw = settings::load("openvpn.json");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

/// The `vpn.data` string map of a written map.
fn vpn_data(map: &RawSettings) -> HashMap<String, String> {
    map.get("vpn")
        .and_then(|section| section.get("data"))
        .and_then(|value| HashMap::<String, String>::try_from(value.try_clone().ok()?).ok())
        .expect("vpn.data is a string map")
}

/// The `vpn.secrets` string map of a written map.
fn vpn_secrets(map: &RawSettings) -> HashMap<String, String> {
    map.get("vpn")
        .and_then(|section| section.get("secrets"))
        .and_then(|value| HashMap::<String, String>::try_from(value.try_clone().ok()?).ok())
        .expect("vpn.secrets is a string map")
}

fn string_map(entries: &[(&str, &str)]) -> OwnedValue {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    OwnedValue::try_from(Value::from(map)).expect("string map")
}

fn write(raw: &RawSettings, before: &ProfileSettings, after: &ProfileSettings) -> RawSettings {
    let valid = profile::validate(before, after, None, None, None).expect("edited model is valid");
    profile::edit_to_map(raw, before, &valid)
}

/// Validate a model as both the "before" and "after" state.
fn validate(settings: &ProfileSettings) -> Result<profile::ValidProfile, Vec<profile::FieldError>> {
    profile::validate(settings, settings, None, None, None)
}

fn flags(value: &OwnedValue) -> u32 {
    u32::try_from(value.try_clone().expect("clone")).expect("u32")
}

fn wifi_fixture() -> (RawSettings, ProfileSettings) {
    let raw = settings::load("wifi-hidden-sae.json");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

/// The Wi-Fi fixture switched to WPA2 with a system-owned password.
fn wpa2_system_fixture() -> (RawSettings, ProfileSettings) {
    let mut raw = settings::load("wifi-hidden-sae.json");
    let security = raw
        .get_mut("802-11-wireless-security")
        .expect("security section");
    security.insert(
        "key-mgmt".to_owned(),
        OwnedValue::from(Str::from("wpa-psk")),
    );
    security.remove("psk-flags");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

/// The Wi-Fi fixture with its security section and reference key removed.
fn open_fixture() -> (RawSettings, ProfileSettings) {
    let mut raw = settings::load("wifi-hidden-sae.json");
    raw.remove("802-11-wireless-security");
    raw.get_mut("802-11-wireless")
        .expect("wireless section")
        .remove("security");
    let model = profile::parse(&raw).settings;
    (raw, model)
}

/// Validate `edit` against `before` and write the result over `raw`.
fn edit_security(raw: &RawSettings, before: &ProfileSettings, edit: &SecurityEdit) -> RawSettings {
    let valid =
        profile::validate(before, before, Some(edit), None, None).expect("security edit is valid");
    profile::edit_to_map(raw, before, &valid)
}

/// Validate `edit` against `before` and write the result over `raw`.
fn edit_wireguard(
    raw: &RawSettings,
    before: &ProfileSettings,
    edit: &WireguardSecretsEdit,
) -> RawSettings {
    let valid =
        profile::validate(before, before, None, Some(edit), None).expect("wireguard edit is valid");
    profile::edit_to_map(raw, before, &valid)
}

fn peer_rows(map: &RawSettings) -> Vec<HashMap<String, OwnedValue>> {
    Vec::<HashMap<String, OwnedValue>>::try_from(
        map["wireguard"]["peers"].try_clone().expect("clone peers"),
    )
    .expect("peer rows")
}

fn text(value: &OwnedValue) -> String {
    String::try_from(value.try_clone().expect("clone")).expect("string")
}

fn string_list(value: &OwnedValue) -> Vec<String> {
    Vec::<String>::try_from(value.try_clone().expect("clone")).expect("string list")
}

fn address_rows(value: &OwnedValue) -> Vec<(String, u32)> {
    let rows = Vec::<HashMap<String, OwnedValue>>::try_from(value.try_clone().expect("clone"))
        .expect("address rows");
    rows.iter()
        .map(|row| {
            (
                text(&row["address"]),
                u32::try_from(row["prefix"].try_clone().expect("clone")).expect("prefix"),
            )
        })
        .collect()
}

/// A `wireguard` section from `(key, value)` pairs, wrapped in a raw map.
fn wireguard_map(entries: Vec<(&str, OwnedValue)>) -> RawSettings {
    let section = entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect::<HashMap<_, _>>();
    RawSettings::from([("wireguard".to_owned(), section)])
}

/// A `wireguard` section with an optional `private-key` and the given peer
/// `(public-key, preshared-key)` rows.
fn wireguard_with_secrets(
    private_key: Option<&str>,
    peers: &[(&str, Option<&str>)],
) -> RawSettings {
    let mut entries = vec![("peers".to_owned(), peers_value(peers))];
    if let Some(private_key) = private_key {
        entries.push(("private-key".to_owned(), owned_str(private_key)));
    }
    RawSettings::from([("wireguard".to_owned(), entries.into_iter().collect())])
}

/// A `wireguard.peers` value from `(public-key, preshared-key)` rows.
fn peers_value(peers: &[(&str, Option<&str>)]) -> OwnedValue {
    let rows: Vec<HashMap<String, Value<'static>>> = peers
        .iter()
        .map(|(public_key, psk)| {
            let mut row = HashMap::new();
            row.insert(
                "public-key".to_owned(),
                Value::from((*public_key).to_owned()),
            );
            if let Some(psk) = psk {
                row.insert("preshared-key".to_owned(), Value::from((*psk).to_owned()));
            }
            row
        })
        .collect();
    OwnedValue::try_from(Value::from(rows)).expect("peers value")
}

fn owned_str(value: &str) -> OwnedValue {
    OwnedValue::from(Str::from(value))
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn parses_ethernet_static_profile() {
    let (_, model) = ethernet_fixture();

    assert_eq!(model.connection.id, "nmrui-fixture-eth");
    assert_eq!(model.connection.autoconnect, Some(false));
    assert_eq!(model.connection.autoconnect_priority, Some(5));
    assert_eq!(model.connection.interface_name.as_deref(), Some("nmruifx0"));

    let ethernet = model.ethernet.as_ref().expect("ethernet section");
    assert_eq!(ethernet.mtu, Some(1400));
    assert_eq!(
        ethernet.assigned_mac,
        Some(MacSetting::Address([2, 0, 0, 0, 0, 1]))
    );

    assert_eq!(model.ipv4.method, IpMethod::Manual);
    assert_eq!(
        model.ipv4.addresses,
        vec![
            IpAddress {
                address: Ipv4Addr::new(192, 168, 50, 10),
                prefix: 24,
            },
            IpAddress {
                address: Ipv4Addr::new(10, 0, 0, 5),
                prefix: 8,
            },
        ]
    );
    assert_eq!(model.ipv4.gateway.as_deref(), Some("192.168.50.1"));
    assert_eq!(
        model.ipv4.dns,
        vec!["1.1.1.1".to_owned(), "9.9.9.9".to_owned()]
    );
    assert_eq!(model.ipv4.dns_search, vec!["example.org".to_owned()]);
    assert_eq!(
        model.ipv4.routes,
        vec![IpRoute {
            dest: Ipv4Addr::new(172, 16, 0, 0),
            prefix: 12,
            next_hop: Some(Ipv4Addr::new(192, 168, 50, 254)),
            metric: Some(100),
        }]
    );
    assert_eq!(model.ipv4.ignore_auto_dns, Some(true));

    assert_eq!(model.ipv6.method, IpMethod::Manual);
    assert_eq!(
        model.ipv6.addresses,
        vec![IpAddress {
            address: "fd00::10".parse::<Ipv6Addr>().unwrap(),
            prefix: 64,
        }]
    );
    assert_eq!(model.ipv6.gateway.as_deref(), Some("fd00::1"));
    assert_eq!(model.ipv6.dns, vec!["fd00::53".to_owned()]);
    assert!(model.wireless.is_none());
}

#[test]
fn parses_wifi_hidden_sae_profile() {
    let raw = settings::load("wifi-hidden-sae.json");
    let model = profile::parse(&raw).settings;

    let wireless = model.wireless.as_ref().expect("wireless section");
    assert_eq!(wireless.ssid, b"Fixture Net".to_vec());
    assert_eq!(wireless.hidden, Some(true));
    assert_eq!(wireless.band, Band::A);
    assert_eq!(wireless.bssid, Some([2, 0, 0, 0, 0, 2]));
    assert_eq!(wireless.assigned_mac, Some(MacSetting::Random));

    let security = model.security.as_ref().expect("security section");
    assert_eq!(security.key_mgmt, Some(KeyMgmt::Sae));
    assert_eq!(security.psk_flags.storage, PskStorage::Wallet);

    assert_eq!(model.ipv4.method, IpMethod::Auto);
    assert_eq!(model.ipv4.dns, vec!["192.168.1.53".to_owned()]);
    assert_eq!(model.ipv6.method, IpMethod::Disabled);
}

#[test]
fn parses_wireguard_profile() {
    let (_, model) = wireguard_fixture();

    assert_eq!(model.connection.id, "nmrui-fixture-wg");
    assert_eq!(
        model.connection.interface_name.as_deref(),
        Some("nmruifxwg0")
    );
    assert_eq!(model.connection.autoconnect, Some(false));

    let wireguard = model.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.listen_port, Some(51820));
    assert_eq!(wireguard.mtu, Some(1380));
    assert_eq!(wireguard.fwmark, None);
    assert_eq!(wireguard.private_key_flags.storage, PskStorage::System);

    assert_eq!(wireguard.peers.len(), 1);
    let peer = &wireguard.peers[0];
    assert_eq!(
        peer.public_key.to_base64(),
        "p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk="
    );
    assert_eq!(peer.endpoint.as_deref(), Some("192.0.2.10:51820"));
    assert_eq!(
        peer.allowed_ips,
        vec![
            IpNet::V4(Ipv4Addr::new(10, 99, 0, 0), 24),
            IpNet::V6("fd99::".parse().unwrap(), 64),
        ]
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.preshared_key_flags.storage, PskStorage::System);

    assert_eq!(model.ipv4.method, IpMethod::Manual);
    assert_eq!(
        model.ipv4.addresses,
        vec![IpAddress {
            address: Ipv4Addr::new(10, 99, 0, 2),
            prefix: 24,
        }]
    );
    assert_eq!(model.ipv4.dns, vec!["10.99.0.1".to_owned()]);
    assert_eq!(model.ipv6.method, IpMethod::Manual);
    assert_eq!(
        model.ipv6.addresses,
        vec![IpAddress {
            address: "fd99::2".parse::<Ipv6Addr>().unwrap(),
            prefix: 64,
        }]
    );
}

#[test]
fn parses_peer_routes_and_route_tables() {
    let mut raw = wireguard_map(vec![("peer-routes", OwnedValue::from(false))]);
    raw.insert(
        "ipv4".to_owned(),
        HashMap::from([
            ("method".to_owned(), owned_str("manual")),
            ("route-table".to_owned(), OwnedValue::from(1234u32)),
        ]),
    );
    raw.insert(
        "ipv6".to_owned(),
        HashMap::from([
            ("method".to_owned(), owned_str("disabled")),
            ("route-table".to_owned(), OwnedValue::from(5678u32)),
        ]),
    );

    let model = profile::parse(&raw).settings;

    assert_eq!(
        model
            .wireguard
            .as_ref()
            .expect("wireguard section")
            .peer_routes,
        Some(false)
    );
    assert_eq!(model.ipv4.route_table, Some(1234));
    assert_eq!(model.ipv6.route_table, Some(5678));
}

#[test]
fn peer_routes_and_route_tables_are_written_literally() {
    let (raw, model) = wireguard_fixture();
    let mut edited = model.clone();
    edited.wireguard.as_mut().unwrap().peer_routes = Some(false);
    edited.ipv4.route_table = Some(1234);
    edited.ipv6.route_table = Some(5678);

    let out = write(&raw, &model, &edited);

    assert!(!bool::try_from(out["wireguard"]["peer-routes"].try_clone().unwrap()).unwrap());
    assert_eq!(
        u32::try_from(out["ipv4"]["route-table"].try_clone().unwrap()).unwrap(),
        1234
    );
    assert_eq!(
        u32::try_from(out["ipv6"]["route-table"].try_clone().unwrap()).unwrap(),
        5678
    );
}

#[test]
fn parses_deprecated_ip_twins_when_current_keys_are_absent() {
    let mut raw = settings::load("ethernet-static.json");
    for section in ["ipv4", "ipv6"] {
        let entries = raw.get_mut(section).expect("ip section");
        entries.remove("address-data");
        entries.remove("dns-data");
        entries.remove("route-data");
    }

    let model = profile::parse(&raw).settings;

    assert_eq!(
        model.ipv4.addresses,
        vec![
            IpAddress {
                address: Ipv4Addr::new(192, 168, 50, 10),
                prefix: 24,
            },
            IpAddress {
                address: Ipv4Addr::new(10, 0, 0, 5),
                prefix: 8,
            },
        ]
    );
    assert_eq!(
        model.ipv4.dns,
        vec!["1.1.1.1".to_owned(), "9.9.9.9".to_owned()]
    );
    assert_eq!(
        model.ipv4.routes,
        vec![IpRoute {
            dest: Ipv4Addr::new(172, 16, 0, 0),
            prefix: 12,
            next_hop: Some(Ipv4Addr::new(192, 168, 50, 254)),
            metric: Some(100),
        }]
    );
    assert_eq!(
        model.ipv6.addresses,
        vec![IpAddress {
            address: "fd00::10".parse::<Ipv6Addr>().unwrap(),
            prefix: 64,
        }]
    );
    assert_eq!(model.ipv6.dns, vec!["fd00::53".to_owned()]);
}

#[test]
fn parses_deprecated_mac_twin_when_assigned_is_absent() {
    let mut raw = settings::load("ethernet-static.json");
    raw.get_mut("802-3-ethernet")
        .expect("ethernet section")
        .remove("assigned-mac-address");

    let model = profile::parse(&raw).settings;

    assert_eq!(
        model.ethernet.expect("ethernet section").assigned_mac,
        Some(MacSetting::Address([2, 0, 0, 0, 0, 1]))
    );
}

#[test]
fn unexpected_type_warns_and_keeps_the_default() {
    let mut raw = RawSettings::new();
    raw.insert(
        "connection".to_owned(),
        HashMap::from([
            ("id".to_owned(), OwnedValue::from(Str::from("x"))),
            (
                "autoconnect".to_owned(),
                OwnedValue::from(Str::from("not a bool")),
            ),
        ]),
    );

    let parsed = profile::parse(&raw);

    assert_eq!(parsed.settings.connection.autoconnect, None);
    assert!(parsed.warnings.contains(&ParseWarning {
        section: "connection".to_owned(),
        key: "autoconnect".to_owned(),
    }));
}

// ---------------------------------------------------------------------------
// New profile templates
// ---------------------------------------------------------------------------

fn section_keys(section: &HashMap<String, OwnedValue>) -> Vec<&str> {
    let mut keys: Vec<&str> = section.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

fn bytes(value: &OwnedValue) -> Vec<u8> {
    Vec::<u8>::try_from(value.try_clone().expect("clone")).expect("byte string")
}

#[test]
fn new_profile_templates_have_exactly_the_expected_keys() {
    let wifi = profile::new_profile_template(NewProfileKind::Wifi, Uuid::new_v4());
    let mut sections: Vec<&str> = wifi.keys().map(String::as_str).collect();
    sections.sort_unstable();
    assert_eq!(sections, ["802-11-wireless", "connection", "ipv4", "ipv6"]);
    assert_eq!(
        section_keys(&wifi["connection"]),
        ["autoconnect", "id", "type", "uuid"]
    );
    assert_eq!(section_keys(&wifi["802-11-wireless"]), ["mode", "ssid"]);
    assert_eq!(section_keys(&wifi["ipv4"]), ["method"]);
    assert_eq!(section_keys(&wifi["ipv6"]), ["method"]);
    assert_eq!(text(&wifi["connection"]["id"]), "");
    assert_eq!(text(&wifi["connection"]["type"]), "802-11-wireless");
    assert!(bool::try_from(wifi["connection"]["autoconnect"].try_clone().unwrap()).unwrap());
    assert_eq!(text(&wifi["802-11-wireless"]["mode"]), "infrastructure");
    assert!(bytes(&wifi["802-11-wireless"]["ssid"]).is_empty());
    assert_eq!(text(&wifi["ipv4"]["method"]), "auto");
    assert_eq!(text(&wifi["ipv6"]["method"]), "auto");
    // `uuid` is a fresh v4.
    let uuid = Uuid::parse_str(&text(&wifi["connection"]["uuid"])).expect("template uuid");
    assert_eq!(uuid.get_version(), Some(uuid::Version::Random));

    let ethernet = profile::new_profile_template(NewProfileKind::Ethernet, Uuid::new_v4());
    let mut sections: Vec<&str> = ethernet.keys().map(String::as_str).collect();
    sections.sort_unstable();
    assert_eq!(sections, ["802-3-ethernet", "connection", "ipv4", "ipv6"]);
    assert_eq!(
        section_keys(&ethernet["connection"]),
        ["autoconnect", "id", "type", "uuid"]
    );
    assert!(section_keys(&ethernet["802-3-ethernet"]).is_empty());
    assert_eq!(text(&ethernet["connection"]["type"]), "802-3-ethernet");
    assert_eq!(text(&ethernet["connection"]["id"]), "");
    assert!(bool::try_from(ethernet["connection"]["autoconnect"].try_clone().unwrap()).unwrap());
    assert_eq!(text(&ethernet["ipv4"]["method"]), "auto");
    assert_eq!(text(&ethernet["ipv6"]["method"]), "auto");
    let uuid = Uuid::parse_str(&text(&ethernet["connection"]["uuid"])).expect("template uuid");
    assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
}

#[test]
fn new_wireguard_template_has_exactly_the_expected_keys() {
    let wireguard = profile::new_profile_template(NewProfileKind::Wireguard, Uuid::new_v4());
    let mut sections: Vec<&str> = wireguard.keys().map(String::as_str).collect();
    sections.sort_unstable();
    assert_eq!(sections, ["connection", "ipv4", "ipv6", "wireguard"]);
    assert_eq!(
        section_keys(&wireguard["connection"]),
        ["autoconnect", "id", "interface-name", "type", "uuid"]
    );
    assert!(section_keys(&wireguard["wireguard"]).is_empty());
    assert_eq!(text(&wireguard["connection"]["type"]), "wireguard");
    assert_eq!(text(&wireguard["connection"]["id"]), "");
    assert_eq!(text(&wireguard["connection"]["interface-name"]), "wg0");
    assert!(!bool::try_from(wireguard["connection"]["autoconnect"].try_clone().unwrap()).unwrap());
    assert_eq!(text(&wireguard["ipv4"]["method"]), "manual");
    assert_eq!(text(&wireguard["ipv6"]["method"]), "disabled");
    let uuid = Uuid::parse_str(&text(&wireguard["connection"]["uuid"])).expect("template uuid");
    assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[test]
fn validate_accepts_the_fixtures() {
    for name in [
        "ethernet-static.json",
        "wifi-hidden-sae.json",
        "wireguard.json",
    ] {
        let raw = settings::load(name);
        let model = profile::parse(&raw).settings;
        assert!(validate(&model).is_ok(), "fixture {name} should validate");
    }
}

fn fields(errors: &[profile::FieldError]) -> Vec<&str> {
    errors.iter().map(|error| error.field.as_str()).collect()
}

#[test]
fn validate_rejects_each_broken_rule() {
    // Empty id.
    let (_, model) = ethernet_fixture();
    let mut broken = model.clone();
    broken.connection.id = "   ".to_owned();
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"connection.id"));

    // SSID length.
    let mut broken = model.clone();
    broken.wireless = Some(profile::WirelessSettings {
        ssid: Vec::new(),
        ..Default::default()
    });
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-11-wireless.ssid"));

    let mut broken = model.clone();
    broken.wireless = Some(profile::WirelessSettings {
        ssid: vec![0u8; 33],
        ..Default::default()
    });
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-11-wireless.ssid"));

    // IPv4 prefix out of range.
    let mut broken = model.clone();
    broken.ipv4.addresses = vec![IpAddress {
        address: Ipv4Addr::new(10, 0, 0, 1),
        prefix: 33,
    }];
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.addresses"));

    // IPv6 prefix out of range.
    let mut broken = model.clone();
    broken.ipv6.addresses = vec![IpAddress {
        address: "fd00::1".parse().unwrap(),
        prefix: 129,
    }];
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv6.addresses"));

    // Manual method with no addresses.
    let mut broken = model.clone();
    broken.ipv4.method = IpMethod::Manual;
    broken.ipv4.addresses = Vec::new();
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.addresses"));

    // Gateway of the wrong family.
    let mut broken = model.clone();
    broken.ipv4.gateway = Some("fd00::1".to_owned());
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.gateway"));

    // MAC syntax.
    let mut broken = model.clone();
    broken.ethernet.as_mut().unwrap().assigned_mac = Some(MacSetting::Other("nope".to_owned()));
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-3-ethernet.assigned-mac-address"));

    // MTU too small.
    let mut broken = model.clone();
    broken.ethernet.as_mut().unwrap().mtu = Some(67);
    let errors = validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-3-ethernet.mtu"));
}

#[test]
fn validate_accepts_boundary_values() {
    let (_, mut model) = ethernet_fixture();
    model.ethernet.as_mut().unwrap().mtu = Some(68);
    model.wireless = Some(profile::WirelessSettings {
        ssid: vec![0u8; 32],
        assigned_mac: Some(MacSetting::Stable),
        ..Default::default()
    });
    model.ipv4.addresses = vec![IpAddress {
        address: Ipv4Addr::new(10, 0, 0, 1),
        prefix: 32,
    }];
    model.ipv6.addresses = vec![IpAddress {
        address: "fd00::1".parse().unwrap(),
        prefix: 128,
    }];
    assert!(validate(&model).is_ok());
}

// ---------------------------------------------------------------------------
// Edit to map
// ---------------------------------------------------------------------------

#[test]
fn editing_dns_writes_dns_data_and_drops_dns() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ipv4.dns = vec!["9.9.9.9".to_owned()];

    let out = write(&raw, &model, &edited);
    let ipv4 = &out["ipv4"];

    assert_eq!(string_list(&ipv4["dns-data"]), vec!["9.9.9.9".to_owned()]);
    assert!(!ipv4.contains_key("dns"));
    // The address and route keys, current and deprecated, are untouched.
    assert_eq!(ipv4["address-data"], raw["ipv4"]["address-data"]);
    assert_eq!(ipv4["addresses"], raw["ipv4"]["addresses"]);
    assert_eq!(ipv4["route-data"], raw["ipv4"]["route-data"]);
    assert_eq!(ipv4["routes"], raw["ipv4"]["routes"]);
}

#[test]
fn editing_addresses_writes_address_data_and_drops_addresses() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ipv4.addresses = vec![IpAddress {
        address: Ipv4Addr::new(10, 1, 2, 3),
        prefix: 16,
    }];

    let out = write(&raw, &model, &edited);
    let ipv4 = &out["ipv4"];

    assert_eq!(
        address_rows(&ipv4["address-data"]),
        vec![("10.1.2.3".to_owned(), 16)]
    );
    assert!(!ipv4.contains_key("addresses"));
    assert_eq!(ipv4["dns-data"], raw["ipv4"]["dns-data"]);
}

#[test]
fn editing_mac_writes_assigned_and_drops_cloned() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ethernet.as_mut().unwrap().assigned_mac = Some(MacSetting::Random);

    let out = write(&raw, &model, &edited);
    let ethernet = &out["802-3-ethernet"];

    assert_eq!(text(&ethernet["assigned-mac-address"]), "random");
    assert!(!ethernet.contains_key("cloned-mac-address"));
    assert_eq!(
        ethernet["auto-negotiate"],
        raw["802-3-ethernet"]["auto-negotiate"]
    );
    assert_eq!(
        ethernet["s390-options"],
        raw["802-3-ethernet"]["s390-options"]
    );
}

#[test]
fn editing_only_the_id_leaves_everything_else_identical() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.connection.id = "renamed".to_owned();

    let out = write(&raw, &model, &edited);

    let mut expected = raw.clone();
    expected
        .get_mut("connection")
        .unwrap()
        .insert("id".to_owned(), OwnedValue::from(Str::from("renamed")));
    assert_eq!(out, expected);
}

#[test]
fn unchanged_model_produces_the_original_map() {
    let (raw, model) = ethernet_fixture();
    let out = write(&raw, &model, &model);
    assert_eq!(out, raw);
}

#[test]
fn clearing_the_gateway_removes_the_key() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ipv4.gateway = None;

    let out = write(&raw, &model, &edited);

    assert!(!out["ipv4"].contains_key("gateway"));
    assert_eq!(out["ipv4"]["dns-data"], raw["ipv4"]["dns-data"]);
}

#[test]
fn unknown_sections_and_keys_are_preserved() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ipv4.dns = vec!["8.8.8.8".to_owned()];

    let out = write(&raw, &model, &edited);

    assert_eq!(out["proxy"], raw["proxy"]);
    assert_eq!(
        out["connection"]["permissions"],
        raw["connection"]["permissions"]
    );
    assert_eq!(
        out["802-3-ethernet"]["s390-options"],
        raw["802-3-ethernet"]["s390-options"]
    );
    assert_eq!(
        out["802-3-ethernet"]["auto-negotiate"],
        raw["802-3-ethernet"]["auto-negotiate"]
    );
}

#[test]
fn editing_never_touches_secrets() {
    let mut raw = settings::load("wifi-hidden-sae.json");
    raw.get_mut("802-11-wireless-security").unwrap().insert(
        "psk".to_owned(),
        OwnedValue::from(Str::from("super-secret")),
    );
    let model = profile::parse(&raw).settings;

    let mut edited = model.clone();
    edited.wireless.as_mut().unwrap().hidden = Some(false);

    let out = write(&raw, &model, &edited);

    assert_eq!(
        text(&out["802-11-wireless-security"]["psk"]),
        "super-secret"
    );
}

// ---------------------------------------------------------------------------
// Security edit to map
// ---------------------------------------------------------------------------

#[test]
fn open_to_wpa2_system_adds_the_section_and_reference() {
    let (raw, model) = open_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa2,
        storage: PskStorage::System,
        new_psk: Some(Secret::new("correct horse".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);
    let security = &out["802-11-wireless-security"];

    assert_eq!(text(&security["key-mgmt"]), "wpa-psk");
    assert_eq!(flags(&security["psk-flags"]), 0);
    assert_eq!(text(&security["psk"]), "correct horse");
    assert_eq!(
        text(&out["802-11-wireless"]["security"]),
        "802-11-wireless-security"
    );
    // The original had no security section at all.
    assert!(!raw.contains_key("802-11-wireless-security"));
    assert!(!raw["802-11-wireless"].contains_key("security"));
}

#[test]
fn open_to_wpa3_wallet_adds_the_section_without_a_psk() {
    let (raw, model) = open_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::Wallet,
        new_psk: Some(Secret::new("hunter2!".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);
    let security = &out["802-11-wireless-security"];

    assert_eq!(text(&security["key-mgmt"]), "sae");
    assert_eq!(flags(&security["psk-flags"]), 1);
    assert!(!security.contains_key("psk"));
    assert_eq!(
        text(&out["802-11-wireless"]["security"]),
        "802-11-wireless-security"
    );
}

#[test]
fn wpa2_to_wpa3_changes_only_the_key_management() {
    let (raw, model) = wpa2_system_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::System,
        new_psk: None,
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);

    let mut expected = raw.clone();
    expected
        .get_mut("802-11-wireless-security")
        .expect("security section")
        .insert("key-mgmt".to_owned(), OwnedValue::from(Str::from("sae")));
    assert_eq!(out, expected);
    assert_eq!(text(&out["802-11-wireless-security"]["key-mgmt"]), "sae");
}

#[test]
fn changing_storage_to_system_writes_psk_flags_and_the_password() {
    let (raw, model) = wifi_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::System,
        new_psk: Some(Secret::new("newpass1".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);
    let security = &out["802-11-wireless-security"];

    assert_eq!(flags(&security["psk-flags"]), 0);
    assert_eq!(text(&security["psk"]), "newpass1");
    // The mode is unchanged, so key-mgmt stays the fixture's SAE.
    assert_eq!(text(&security["key-mgmt"]), "sae");

    let mut expected = raw.clone();
    let expected_security = expected
        .get_mut("802-11-wireless-security")
        .expect("security section");
    expected_security.insert("psk-flags".to_owned(), OwnedValue::from(0u32));
    expected_security.insert("psk".to_owned(), OwnedValue::from(Str::from("newpass1")));
    assert_eq!(out, expected);
}

#[test]
fn a_new_wallet_password_is_not_written_to_the_map() {
    let (raw, model) = wifi_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::Wallet,
        new_psk: Some(Secret::new("newpass1".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);

    // Wallet storage and the mode are unchanged, so the map is byte-identical:
    // the worker stores the password instead.
    assert_eq!(out, raw);
    assert!(!out["802-11-wireless-security"].contains_key("psk"));
}

#[test]
fn changing_storage_to_wallet_or_ask_never_writes_a_psk() {
    let (raw, model) = wpa2_system_fixture();
    for (storage, expected_flags) in [(PskStorage::Wallet, 1), (PskStorage::AskEveryTime, 2)] {
        let edit = SecurityEdit {
            mode: SecurityMode::Wpa2,
            storage,
            new_psk: Some(Secret::new("newpass1".into())),
            new_eap_password: None,
        };

        let out = edit_security(&raw, &model, &edit);
        let security = &out["802-11-wireless-security"];

        assert_eq!(flags(&security["psk-flags"]), expected_flags);
        assert!(
            !security.contains_key("psk"),
            "{storage:?} must not write a psk"
        );
        assert_eq!(text(&security["key-mgmt"]), "wpa-psk");
    }
}

#[test]
fn a_new_system_password_writes_only_the_psk() {
    let (raw, model) = wpa2_system_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa2,
        storage: PskStorage::System,
        new_psk: Some(Secret::new("newpass1".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);

    let mut expected = raw.clone();
    expected
        .get_mut("802-11-wireless-security")
        .expect("security section")
        .insert("psk".to_owned(), OwnedValue::from(Str::from("newpass1")));
    assert_eq!(out, expected);
}

#[test]
fn setting_open_removes_the_section_and_the_reference() {
    let (raw, model) = wifi_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Open,
        storage: PskStorage::System,
        new_psk: None,
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);

    assert!(!out.contains_key("802-11-wireless-security"));
    assert!(!out["802-11-wireless"].contains_key("security"));

    let mut expected = raw.clone();
    expected.remove("802-11-wireless-security");
    expected
        .get_mut("802-11-wireless")
        .expect("wireless section")
        .remove("security");
    assert_eq!(out, expected);
}

#[test]
fn changing_storage_preserves_the_extra_psk_flag_bits() {
    let mut raw = settings::load("wifi-hidden-sae.json");
    raw.get_mut("802-11-wireless-security")
        .expect("security section")
        .insert("psk-flags".to_owned(), OwnedValue::from(5u32));
    let model = profile::parse(&raw).settings;
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::System,
        new_psk: Some(Secret::new("newpass1".into())),
        new_eap_password: None,
    };

    let out = edit_security(&raw, &model, &edit);
    let security = &out["802-11-wireless-security"];

    // System storage (0) keeps the extra `0x4` bit from the fixture.
    assert_eq!(flags(&security["psk-flags"]), 4);
    assert_eq!(text(&security["psk"]), "newpass1");
}

// ---------------------------------------------------------------------------
// Security validation
// ---------------------------------------------------------------------------

fn security_errors(model: &ProfileSettings, edit: &SecurityEdit) -> Vec<profile::FieldError> {
    profile::validate(model, model, Some(edit), None, None)
        .expect_err("the edit should be rejected")
}

#[test]
fn leaving_open_requires_a_password() {
    let (_, model) = open_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa2,
        storage: PskStorage::System,
        new_psk: None,
        new_eap_password: None,
    };

    let errors = security_errors(&model, &edit);
    assert_eq!(fields(&errors), vec!["802-11-wireless-security.psk"]);
    assert_eq!(errors[0].message, "a password is required to enable WPA2");
}

#[test]
fn changing_storage_to_system_requires_a_password() {
    let (_, model) = wifi_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::System,
        new_psk: None,
        new_eap_password: None,
    };

    let errors = security_errors(&model, &edit);
    assert_eq!(
        errors[0].message,
        "a password is required for system storage"
    );
}

#[test]
fn changing_storage_to_wallet_requires_a_password() {
    let (_, model) = wpa2_system_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa2,
        storage: PskStorage::Wallet,
        new_psk: None,
        new_eap_password: None,
    };

    let errors = security_errors(&model, &edit);
    assert_eq!(
        errors[0].message,
        "a password is required for wallet storage"
    );
}

#[test]
fn switching_to_ask_or_open_needs_no_password() {
    let (_, model) = wifi_fixture();
    for mode in [SecurityMode::Wpa3, SecurityMode::Open] {
        let edit = SecurityEdit {
            mode,
            storage: PskStorage::AskEveryTime,
            new_psk: None,
            new_eap_password: None,
        };
        assert!(
            profile::validate(&model, &model, Some(&edit), None, None).is_ok(),
            "{mode:?} with ask-every-time should not need a password"
        );
    }
}

#[test]
fn an_unchanged_mode_and_storage_needs_no_password() {
    let (_, model) = wifi_fixture();
    let edit = SecurityEdit {
        mode: SecurityMode::Wpa3,
        storage: PskStorage::Wallet,
        new_psk: None,
        new_eap_password: None,
    };

    assert!(profile::validate(&model, &model, Some(&edit), None, None).is_ok());
}

#[test]
fn a_new_password_must_be_8_to_63_bytes_or_64_hex_digits() {
    let (_, model) = wifi_fixture();
    let check = |psk: &str| {
        let edit = SecurityEdit {
            mode: SecurityMode::Wpa3,
            storage: PskStorage::Wallet,
            new_psk: Some(Secret::new(psk.to_owned())),
            new_eap_password: None,
        };
        profile::validate(&model, &model, Some(&edit), None, None)
    };

    assert!(check("1234567").is_err(), "seven characters is too short");
    assert!(check("12345678").is_ok(), "eight characters is the minimum");
    assert!(
        check(&"a".repeat(63)).is_ok(),
        "63 characters is the maximum"
    );
    assert!(check(&"a".repeat(64)).is_ok(), "64 hex digits are accepted");
    assert!(
        check(&"g".repeat(64)).is_err(),
        "64 non-hex digits are too long"
    );
    assert!(check(&"a".repeat(65)).is_err(), "65 characters is too long");
}

#[test]
fn psk_and_interface_limits_are_counted_in_bytes() {
    let (_, model) = wifi_fixture();
    let check_psk = |psk: &str| {
        let edit = SecurityEdit {
            mode: SecurityMode::Wpa3,
            storage: PskStorage::Wallet,
            new_psk: Some(Secret::new(psk.to_owned())),
            new_eap_password: None,
        };
        profile::validate(&model, &model, Some(&edit), None, None)
    };
    // Eight characters, sixteen UTF-8 bytes: inside the 8..=63 byte range.
    assert!(check_psk("ääääääää").is_ok());
    // Thirty-two characters, sixty-four bytes, and not hexadecimal.
    assert!(check_psk(&"ä".repeat(32)).is_err());

    let (_, model) = wireguard_fixture();
    let mut broken = model.clone();
    // Nine characters, sixteen UTF-8 bytes: too long for the kernel.
    broken.connection.interface_name = Some("wgäääääää".to_owned());
    assert_eq!(
        broken
            .connection
            .interface_name
            .as_deref()
            .expect("interface name")
            .chars()
            .count(),
        9
    );
    assert!(validate(&broken).is_err());
}

// ---------------------------------------------------------------------------
// 802.1X (enterprise Wi-Fi)
// ---------------------------------------------------------------------------

fn bytes_value(bytes: &[u8]) -> OwnedValue {
    OwnedValue::try_from(Value::from(bytes.to_vec())).expect("byte array")
}

fn string_array(values: &[&str]) -> OwnedValue {
    let values = values
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    OwnedValue::try_from(Value::from(values)).expect("string array")
}

/// A Wi-Fi profile with the given `802-1x` section entries.
fn eap_map(entries: Vec<(&str, OwnedValue)>) -> RawSettings {
    let mut wireless = HashMap::new();
    wireless.insert("ssid".to_owned(), bytes_value(b"Uni"));
    wireless.insert("security".to_owned(), owned_str("802-11-wireless-security"));
    let mut security = HashMap::new();
    security.insert("key-mgmt".to_owned(), owned_str("wpa-eap"));
    let section = entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect::<HashMap<_, _>>();
    let mut connection = HashMap::new();
    connection.insert("id".to_owned(), owned_str("nmrui-fixture-eap"));
    connection.insert("type".to_owned(), owned_str("802-11-wireless"));
    connection.insert(
        "uuid".to_owned(),
        owned_str("2f6d2c3d-1e06-4ba5-9c71-4a7f6a1f0c11"),
    );
    RawSettings::from([
        ("connection".to_owned(), connection),
        ("802-11-wireless".to_owned(), wireless),
        ("802-11-wireless-security".to_owned(), security),
        ("802-1x".to_owned(), section),
    ])
}

fn peap_map() -> RawSettings {
    eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("phase2-auth", owned_str("mschapv2")),
        ("identity", owned_str("probe-user")),
    ])
}

fn editable_eap(settings: &ProfileSettings) -> &profile::EapSettings {
    settings
        .eap
        .as_ref()
        .and_then(EapSection::editable)
        .expect("editable 802-1x section")
}

#[test]
fn parses_the_real_networkmanager_peap_map() {
    let raw = peap_map();
    let model = profile::parse(&raw).settings;

    assert_eq!(
        model
            .security
            .as_ref()
            .and_then(|security| security.key_mgmt.as_ref()),
        Some(&KeyMgmt::WpaEap)
    );
    let eap = editable_eap(&model);
    assert_eq!(eap.method, EapMethod::Peap(PeapInner::Mschapv2));
    assert_eq!(eap.identity, "probe-user");
    assert_eq!(eap.ca, CaMode::None);
    assert_eq!(eap.password_flags, PskFlags::default());
}

#[test]
fn parses_ttls_inner_methods_and_keeps_an_unset_inner_uninvented() {
    let autheap = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("phase2-autheap", owned_str("mschapv2")),
        ("identity", owned_str("probe-user")),
    ]);
    let model = profile::parse(&autheap).settings;
    assert_eq!(
        editable_eap(&model).method,
        EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Mschapv2))
    );

    let neither = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("identity", owned_str("probe-user")),
    ]);
    let model = profile::parse(&neither).settings;
    assert_eq!(
        editable_eap(&model).method,
        EapMethod::Ttls(TtlsInner::Unset)
    );
}

#[test]
fn unsupported_or_conflicting_eap_sections_stay_read_only() {
    let both = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("phase2-auth", owned_str("pap")),
        ("phase2-autheap", owned_str("mschapv2")),
        ("identity", owned_str("probe-user")),
    ]);
    assert!(matches!(
        profile::parse(&both).settings.eap,
        Some(EapSection::ReadOnly { label }) if label == "ttls"
    ));

    let otp = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("phase2-auth", owned_str("otp")),
        ("identity", owned_str("probe-user")),
    ]);
    assert!(matches!(
        profile::parse(&otp).settings.eap,
        Some(EapSection::ReadOnly { .. })
    ));

    let tls = eap_map(vec![
        ("eap", string_array(&["tls"])),
        ("identity", owned_str("probe-user")),
    ]);
    assert!(matches!(
        profile::parse(&tls).settings.eap,
        Some(EapSection::ReadOnly { label }) if label == "tls"
    ));
}

#[test]
fn parses_system_file_stored_and_other_ca_modes() {
    let system = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("system-ca-certs", OwnedValue::from(true)),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&system).settings).ca,
        CaMode::System
    );

    let file = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("ca-cert", bytes_value(b"file:///etc/ssl/uni.pem\0")),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&file).settings).ca,
        CaMode::File("/etc/ssl/uni.pem".to_owned())
    );

    let stored = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("ca-cert", bytes_value(b"data:;base64,AAAA\0")),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&stored).settings).ca,
        CaMode::Stored
    );

    let path = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("ca-path", owned_str("/etc/ssl/certs")),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&path).settings).ca,
        CaMode::Other
    );

    let both = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("system-ca-certs", OwnedValue::from(true)),
        ("ca-cert", bytes_value(b"file:///etc/ssl/uni.pem\0")),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&both).settings).ca,
        CaMode::Other
    );

    let phase2 = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("phase2-auth", owned_str("pap")),
        ("identity", owned_str("probe-user")),
        (
            "phase2-ca-cert",
            bytes_value(b"file:///etc/ssl/inner.pem\0"),
        ),
    ]);
    assert_eq!(
        editable_eap(&profile::parse(&phase2).settings).ca,
        CaMode::Other
    );
}

#[test]
fn enterprise_fixtures_round_trip_without_changes() {
    let fixtures = [
        peap_map(),
        eap_map(vec![
            ("eap", string_array(&["ttls"])),
            ("phase2-autheap", owned_str("mschapv2")),
            ("identity", owned_str("probe-user")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["ttls"])),
            ("identity", owned_str("probe-user")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["ttls"])),
            ("phase2-auth", owned_str("pap")),
            ("phase2-autheap", owned_str("mschapv2")),
            ("identity", owned_str("probe-user")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["peap"])),
            ("phase2-auth", owned_str("otp")),
            ("identity", owned_str("probe-user")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["peap"])),
            ("identity", owned_str("probe-user")),
            ("ca-path", owned_str("/etc/ssl/certs")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["peap"])),
            ("identity", owned_str("probe-user")),
            ("system-ca-certs", OwnedValue::from(true)),
            ("ca-cert", bytes_value(b"file:///etc/ssl/uni.pem\0")),
        ]),
        eap_map(vec![
            ("eap", string_array(&["tls"])),
            ("identity", owned_str("probe-user")),
        ]),
    ];
    for raw in fixtures {
        let model = profile::parse(&raw).settings;
        assert_eq!(write(&raw, &model, &model), raw);
    }
}

#[test]
fn changing_the_inner_method_switches_the_one_key() {
    let autheap = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("phase2-autheap", owned_str("mschapv2")),
        ("identity", owned_str("probe-user")),
    ]);
    let model = profile::parse(&autheap).settings;
    let mut edited = model.clone();
    let eap = edited
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap();
    eap.method = EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Pap));

    let out = write(&autheap, &model, &edited);
    assert_eq!(text(&out["802-1x"]["phase2-auth"]), "pap");
    assert!(!out["802-1x"].contains_key("phase2-autheap"));

    let auth = eap_map(vec![
        ("eap", string_array(&["ttls"])),
        ("phase2-auth", owned_str("pap")),
        ("identity", owned_str("probe-user")),
    ]);
    let model = profile::parse(&auth).settings;
    let mut edited = model.clone();
    let eap = edited
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap();
    eap.method = EapMethod::Ttls(TtlsInner::Eap(TtlsEapInner::Mschapv2));

    let out = write(&auth, &model, &edited);
    assert_eq!(text(&out["802-1x"]["phase2-autheap"]), "mschapv2");
    assert!(!out["802-1x"].contains_key("phase2-auth"));

    let peap = peap_map();
    let model = profile::parse(&peap).settings;
    let mut edited = model.clone();
    let eap = edited
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap();
    eap.method = EapMethod::Ttls(TtlsInner::NonEap(NonEapInner::Pap));

    let out = write(&peap, &model, &edited);
    assert_eq!(
        Vec::<String>::try_from(out["802-1x"]["eap"].try_clone().unwrap()).unwrap(),
        vec!["ttls".to_owned()]
    );
    assert_eq!(text(&out["802-1x"]["phase2-auth"]), "pap");
    assert!(!out["802-1x"].contains_key("phase2-autheap"));
}

#[test]
fn changing_identity_keeps_unedited_advanced_keys_byte_for_byte() {
    let raw = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("phase2-auth", owned_str("mschapv2")),
        ("identity", owned_str("probe-user")),
        ("phase1-auth-flags", OwnedValue::from(96u32)),
        ("openssl-ciphers", owned_str("DEFAULT@SECLEVEL=0")),
        ("phase1-peapver", owned_str("0")),
        ("domain-match", owned_str("radius.example.edu")),
        (
            "altsubject-matches",
            string_array(&["DNS:radius.example.edu"]),
        ),
    ]);
    let model = profile::parse(&raw).settings;
    let mut edited = model.clone();
    let eap = edited
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap();
    eap.identity = "new-user".to_owned();

    let out = write(&raw, &model, &edited);
    for key in [
        "phase1-auth-flags",
        "openssl-ciphers",
        "phase1-peapver",
        "domain-match",
        "altsubject-matches",
    ] {
        assert_eq!(out["802-1x"][key], raw["802-1x"][key], "{key} changed");
    }
    assert_eq!(text(&out["802-1x"]["identity"]), "new-user");
}

#[test]
fn switching_ca_mode_clears_the_other_keys() {
    let raw = eap_map(vec![
        ("eap", string_array(&["peap"])),
        ("identity", owned_str("probe-user")),
        ("ca-cert", bytes_value(b"file:///etc/ssl/uni.pem\0")),
    ]);
    let model = profile::parse(&raw).settings;

    let mut none = model.clone();
    none.eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap()
        .ca = CaMode::None;
    let out = write(&raw, &model, &none);
    assert!(!out["802-1x"].contains_key("ca-cert"));
    assert!(!out["802-1x"].contains_key("system-ca-certs"));

    let mut system = model.clone();
    system
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap()
        .ca = CaMode::System;
    let out = write(&raw, &model, &system);
    assert!(!out["802-1x"].contains_key("ca-cert"));
    assert!(bool::try_from(out["802-1x"]["system-ca-certs"].try_clone().unwrap()).unwrap());
}

#[test]
fn enterprise_validation_checks_identity_and_the_ca_file() {
    let raw = peap_map();
    let model = profile::parse(&raw).settings;

    let mut broken = model.clone();
    broken
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap()
        .identity = "   ".to_owned();
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"802-1x.identity"));

    let mut broken = model.clone();
    broken
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap()
        .ca = CaMode::File("ca.pem".to_owned());
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"802-1x.ca-cert"));

    let mut broken = model.clone();
    broken
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .unwrap()
        .ca = CaMode::File("/definitely/not/a/file.pem".to_owned());
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"802-1x.ca-cert"));
}

#[test]
fn redacted_settings_hide_every_802_1x_secret() {
    let secrets = [
        ("password", "literal-password"),
        ("password-raw", "literal-password-raw"),
        ("pin", "literal-pin"),
        ("private-key-password", "literal-private-key-password"),
        (
            "phase2-private-key-password",
            "literal-phase2-private-key-password",
        ),
        ("ca-cert-password", "literal-ca-cert-password"),
        ("client-cert-password", "literal-client-cert-password"),
        ("phase2-ca-cert-password", "literal-phase2-ca-cert-password"),
        (
            "phase2-client-cert-password",
            "literal-phase2-client-cert-password",
        ),
    ];
    let section: HashMap<String, OwnedValue> = secrets
        .iter()
        .map(|(key, value)| ((*key).to_owned(), owned_str(value)))
        .collect();
    let raw = RawSettings::from([("802-1x".to_owned(), section)]);
    let debug = format!("{:?}", RedactedSettings(&raw));

    for (_, value) in secrets {
        assert!(!debug.contains(value), "{value} leaked in {debug}");
    }
    assert!(debug.contains("***"));
}

fn eap_secret_section(entries: &[(&str, &str)]) -> HashMap<String, OwnedValue> {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), owned_str(value)))
        .collect()
}

#[test]
fn updating_802_1x_carries_every_stored_secret() {
    let mut map = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[("identity", "probe-user")]),
    )]);
    assert_eq!(profile::settings_with_secrets(&map), vec!["802-1x"]);
    let current = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[
            ("password", "probe-pass-123"),
            ("private-key-password", "client-key-pass"),
        ]),
    )]);

    profile::merge_current_secrets(&mut map, "802-1x", &current);

    assert_eq!(text(&map["802-1x"]["password"]), "probe-pass-123");
    assert_eq!(
        text(&map["802-1x"]["private-key-password"]),
        "client-key-pass"
    );
    assert_eq!(text(&map["802-1x"]["identity"]), "probe-user");
}

#[test]
fn a_new_802_1x_password_wins_over_the_stored_one() {
    let mut map = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[("identity", "probe-user"), ("password", "new-pass")]),
    )]);
    let current = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[
            ("password", "probe-pass-123"),
            ("private-key-password", "client-key-pass"),
        ]),
    )]);

    profile::merge_current_secrets(&mut map, "802-1x", &current);

    assert_eq!(text(&map["802-1x"]["password"]), "new-pass");
    assert_eq!(
        text(&map["802-1x"]["private-key-password"]),
        "client-key-pass"
    );
}

#[test]
fn non_system_802_1x_secrets_are_not_written_back() {
    for flags in [1u32, 2, 4] {
        let mut map = RawSettings::from([(
            "802-1x".to_owned(),
            HashMap::from([
                ("identity".to_owned(), owned_str("probe-user")),
                ("password-flags".to_owned(), OwnedValue::from(flags)),
            ]),
        )]);
        let current = RawSettings::from([(
            "802-1x".to_owned(),
            eap_secret_section(&[("password", "probe-pass-123")]),
        )]);

        profile::merge_current_secrets(&mut map, "802-1x", &current);

        assert!(
            !map["802-1x"].contains_key("password"),
            "flags {flags} must not carry the stored password"
        );
    }

    // A secret already in the update map is dropped too.
    let mut map = RawSettings::from([(
        "802-1x".to_owned(),
        HashMap::from([
            ("password".to_owned(), owned_str("typed-pass")),
            ("password-flags".to_owned(), OwnedValue::from(2u32)),
        ]),
    )]);
    profile::merge_current_secrets(
        &mut map,
        "802-1x",
        &RawSettings::from([(
            "802-1x".to_owned(),
            eap_secret_section(&[("password", "stored-pass")]),
        )]),
    );
    assert!(!map["802-1x"].contains_key("password"));
}

#[test]
fn system_pin_survives_the_merge_but_is_redacted() {
    let mut map = RawSettings::from([(
        "802-1x".to_owned(),
        HashMap::from([("pin-flags".to_owned(), OwnedValue::from(0u32))]),
    )]);
    let current = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[("pin", "1234-literal-pin")]),
    )]);

    profile::merge_current_secrets(&mut map, "802-1x", &current);

    assert_eq!(text(&map["802-1x"]["pin"]), "1234-literal-pin");
    let debug = format!("{:?}", RedactedSettings(&map));
    assert!(!debug.contains("1234-literal-pin"));
}

// ---------------------------------------------------------------------------
// WireGuard edit to map
// ---------------------------------------------------------------------------

#[test]
fn changing_a_peers_endpoint_updates_only_that_key() {
    let (raw, model) = wireguard_fixture();
    let mut edited = model.clone();
    edited.wireguard.as_mut().unwrap().peers[0].endpoint = Some("198.51.100.7:51820".to_owned());

    let out = write(&raw, &model, &edited);
    let rows = peer_rows(&out);
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0]["endpoint"]), "198.51.100.7:51820");
    // Every other key of the dict is preserved.
    assert_eq!(
        text(&rows[0]["public-key"]),
        "p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk="
    );
    assert_eq!(
        string_list(&rows[0]["allowed-ips"]),
        vec!["10.99.0.0/24".to_owned(), "fd99::/64".to_owned()]
    );
    assert_eq!(flags(&rows[0]["preshared-key-flags"]), 0);
    assert_eq!(
        u32::try_from(rows[0]["persistent-keepalive"].try_clone().unwrap()).unwrap(),
        25
    );
    // The rest of the wireguard section is untouched.
    assert_eq!(
        out["wireguard"]["listen-port"],
        raw["wireguard"]["listen-port"]
    );
    assert_eq!(out["wireguard"]["mtu"], raw["wireguard"]["mtu"]);
}

#[test]
fn adding_a_peer_appends_its_dict() {
    let (raw, model) = wireguard_fixture();
    let mut edited = model.clone();
    edited
        .wireguard
        .as_mut()
        .unwrap()
        .peers
        .push(WireguardPeer {
            public_key: WireguardKey::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
                .unwrap(),
            endpoint: Some("203.0.113.9:51820".to_owned()),
            allowed_ips: vec![IpNet::V4(Ipv4Addr::new(10, 100, 0, 0), 24)],
            persistent_keepalive: Some(10),
            preshared_key_flags: PskFlags::default(),
        });

    let out = write(&raw, &model, &edited);
    let rows = peer_rows(&out);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        text(&rows[1]["public-key"]),
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    );
    assert_eq!(text(&rows[1]["endpoint"]), "203.0.113.9:51820");
    assert_eq!(string_list(&rows[1]["allowed-ips"]), vec!["10.100.0.0/24"]);
    assert_eq!(flags(&rows[1]["preshared-key-flags"]), 0);
}

#[test]
fn removing_the_peer_writes_an_empty_array() {
    let (raw, model) = wireguard_fixture();
    let mut edited = model.clone();
    edited.wireguard.as_mut().unwrap().peers.clear();

    let out = write(&raw, &model, &edited);
    assert!(peer_rows(&out).is_empty());
}

#[test]
fn a_new_private_key_writes_private_key() {
    let (raw, model) = wireguard_fixture();
    let edit = WireguardSecretsEdit {
        new_private_key: WireguardPrivateKey::parse("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="),
        peer_psks: HashMap::new(),
    };

    let out = edit_wireguard(&raw, &model, &edit);
    assert_eq!(
        text(&out["wireguard"]["private-key"]),
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
    );
    // System storage (value 0) is written alongside the key.
    assert_eq!(flags(&out["wireguard"]["private-key-flags"]), 0);
    // Peers are untouched.
    assert_eq!(out["wireguard"]["peers"], raw["wireguard"]["peers"]);
}

#[test]
fn setting_a_peer_psk_writes_it_in_that_dict() {
    let (raw, model) = wireguard_fixture();
    let edit = WireguardSecretsEdit {
        new_private_key: None,
        peer_psks: HashMap::from([(
            "p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk=".to_owned(),
            PskChange::Set(Secret::new(
                "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=".to_owned(),
            )),
        )]),
    };

    let out = edit_wireguard(&raw, &model, &edit);
    let rows = peer_rows(&out);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        text(&rows[0]["preshared-key"]),
        "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="
    );
    assert_eq!(flags(&rows[0]["preshared-key-flags"]), 0);
    assert!(!out["wireguard"].contains_key("private-key"));
}

#[test]
fn unchanged_wireguard_model_produces_the_original_map() {
    let (raw, model) = wireguard_fixture();
    let out = write(&raw, &model, &model);
    assert_eq!(out, raw);
}

#[test]
fn an_unparsable_peer_is_kept_verbatim_when_another_peer_changes() {
    let (mut raw, _) = wireguard_fixture();
    let garbage = HashMap::from([
        (
            "public-key".to_owned(),
            OwnedValue::from(Str::from("not-a-wireguard-key")),
        ),
        (
            "endpoint".to_owned(),
            OwnedValue::from(Str::from("203.0.113.9:51820")),
        ),
        (
            "allowed-ips".to_owned(),
            OwnedValue::try_from(Value::from(vec!["10.77.0.0/16".to_owned()]))
                .expect("allowed-ips value"),
        ),
    ]);
    let peers = raw
        .get_mut("wireguard")
        .expect("wireguard section")
        .get_mut("peers")
        .expect("peers value");
    let mut rows = Vec::<HashMap<String, Value<'static>>>::try_from(peers.try_clone().unwrap())
        .expect("peer rows");
    rows.push(
        garbage
            .iter()
            .map(|(key, value)| (key.clone(), Value::from(value.clone())))
            .collect(),
    );
    *peers = OwnedValue::try_from(Value::from(rows)).expect("peers array");

    let model = profile::parse(&raw).settings;
    let wireguard = model.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.peers.len(), 1);
    assert_eq!(wireguard.unparsed_peers.len(), 1);

    let mut edited = model.clone();
    edited.wireguard.as_mut().unwrap().peers[0].endpoint = Some("198.51.100.7:51820".to_owned());
    let out = write(&raw, &model, &edited);

    let rows = peer_rows(&out);
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0]["endpoint"]), "198.51.100.7:51820");
    // The peer nmrui could not parse is appended without a single change.
    assert_eq!(rows[1], garbage);
}

// ---------------------------------------------------------------------------
// Secret merging
// ---------------------------------------------------------------------------

const PEER_KEY: &str = "p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk=";
const OTHER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const PRIVATE_OLD: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const PRIVATE_NEW: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
const PSK_OLD: &str = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
const PSK_NEW: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

#[test]
fn merge_keeps_a_new_peer_psk_and_restores_the_private_key() {
    // The editor wrote a peer PSK but no private key; NetworkManager would
    // otherwise replace the whole `wireguard` secret set and drop the key.
    let mut map = wireguard_with_secrets(None, &[(PEER_KEY, Some(PSK_NEW))]);
    let current = wireguard_with_secrets(Some(PRIVATE_OLD), &[(PEER_KEY, Some(PSK_OLD))]);

    profile::merge_current_secrets(&mut map, "wireguard", &current);

    let rows = peer_rows(&map);
    assert_eq!(text(&rows[0]["preshared-key"]), PSK_NEW);
    assert_eq!(text(&map["wireguard"]["private-key"]), PRIVATE_OLD);
}

#[test]
fn merge_gives_a_map_peer_the_current_preshared_key() {
    // The editor wrote a new private key and lists the peer without a PSK.
    let mut map = wireguard_with_secrets(Some(PRIVATE_NEW), &[(PEER_KEY, None)]);
    let current = wireguard_with_secrets(Some(PRIVATE_OLD), &[(PEER_KEY, Some(PSK_OLD))]);

    profile::merge_current_secrets(&mut map, "wireguard", &current);

    assert_eq!(text(&map["wireguard"]["private-key"]), PRIVATE_NEW);
    let rows = peer_rows(&map);
    assert_eq!(text(&rows[0]["preshared-key"]), PSK_OLD);
}

#[test]
fn merge_leaves_a_peer_that_is_not_current_empty() {
    let mut map = wireguard_with_secrets(Some(PRIVATE_NEW), &[(OTHER_KEY, None)]);
    let current = wireguard_with_secrets(Some(PRIVATE_OLD), &[(PEER_KEY, Some(PSK_OLD))]);

    profile::merge_current_secrets(&mut map, "wireguard", &current);

    let rows = peer_rows(&map);
    assert!(!rows[0].contains_key("preshared-key"));
}

#[test]
fn merge_does_nothing_without_a_map_secret() {
    let mut map = wireguard_map(vec![("listen-port", OwnedValue::from(51820_u32))]);
    let before = map.clone();
    let current = wireguard_with_secrets(Some(PRIVATE_OLD), &[(PEER_KEY, Some(PSK_OLD))]);

    profile::merge_current_secrets(&mut map, "wireguard", &current);

    assert_eq!(map, before);
}

#[test]
fn settings_with_secrets_lists_only_settings_that_write_one() {
    let plain = wireguard_map(vec![("listen-port", OwnedValue::from(51820_u32))]);
    assert!(profile::settings_with_secrets(&plain).is_empty());

    let with_key = wireguard_with_secrets(Some(PRIVATE_NEW), &[(PEER_KEY, None)]);
    assert_eq!(profile::settings_with_secrets(&with_key), vec!["wireguard"]);

    let with_psk = wireguard_with_secrets(None, &[(PEER_KEY, Some(PSK_NEW))]);
    assert_eq!(profile::settings_with_secrets(&with_psk), vec!["wireguard"]);
}

// ---------------------------------------------------------------------------
// WireGuard keys
// ---------------------------------------------------------------------------

fn hex(text: &str) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        bytes[index] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    bytes
}

#[test]
fn public_key_derivation_matches_rfc7748_alice() {
    // RFC 7748, section 6.1: Alice's private key and its public key, in hex.
    let private = WireguardPrivateKey::from_bytes(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let public = private.public_key();
    assert_eq!(
        public.as_bytes(),
        &hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    // The same key survives the base64 round trip the editor uses.
    let secret = private.to_secret();
    let reparsed = WireguardPrivateKey::parse(secret.expose()).unwrap();
    assert_eq!(
        reparsed.public_key().to_base64(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
}

#[test]
fn generated_private_key_is_a_32_byte_base64_string() {
    let key = profile::generate_private_key();
    let secret = key.to_secret();
    assert_eq!(secret.expose().len(), 44);
    let reparsed = WireguardPrivateKey::parse(secret.expose()).unwrap();
    assert_eq!(reparsed.as_bytes(), key.as_bytes());
}

#[test]
fn private_key_debug_output_is_redacted() {
    let key = WireguardPrivateKey::parse("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=").unwrap();
    assert_eq!(format!("{key:?}"), "WireguardPrivateKey(***)");
}

// ---------------------------------------------------------------------------
// WireGuard validation
// ---------------------------------------------------------------------------

#[test]
fn validate_rejects_wireguard_mistakes() {
    let (_, model) = wireguard_fixture();

    // Interface name missing.
    let mut broken = model.clone();
    broken.connection.interface_name = None;
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"connection.interface-name"));

    // Interface name too long.
    let mut broken = model.clone();
    broken.connection.interface_name = Some("a".repeat(16));
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"connection.interface-name"));

    // Listen port 0.
    let mut broken = model.clone();
    broken.wireguard.as_mut().unwrap().listen_port = Some(0);
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"wireguard.listen-port"));

    // Malformed endpoint.
    let mut broken = model.clone();
    broken.wireguard.as_mut().unwrap().peers[0].endpoint = Some("192.0.2.10".to_owned());
    assert!(fields(&validate(&broken).unwrap_err()).contains(&"wireguard.peers.0.endpoint"));

    // Two peers with the same public key.
    let mut broken = model.clone();
    let peer = broken.wireguard.as_ref().unwrap().peers[0].clone();
    broken.wireguard.as_mut().unwrap().peers.push(peer);
    assert!(
        fields(&validate(&broken).unwrap_err())
            .iter()
            .any(|field| field.ends_with(".public-key"))
    );
}

#[test]
fn validate_accepts_bracketed_ipv6_endpoints() {
    let (_, model) = wireguard_fixture();
    let mut ok = model.clone();
    ok.wireguard.as_mut().unwrap().peers[0].endpoint = Some("[2001:db8::1]:51820".to_owned());
    assert!(validate(&ok).is_ok());
    assert!(validate(&model).is_ok());
}

// ---------------------------------------------------------------------------
// Backend wiring
// ---------------------------------------------------------------------------

struct RecordingBackend {
    recorded: Mutex<Option<RawSettings>>,
}

impl NetworkBackend for RecordingBackend {
    async fn snapshot(&self) -> Result<Snapshot, AppError> {
        Ok(Snapshot::default())
    }

    async fn scan(&self) -> Result<(), AppError> {
        Ok(())
    }

    async fn activate(&self, _target: &Target, _secret: Option<&str>) -> Result<(), AppError> {
        Ok(())
    }

    async fn deactivate(&self, _target: &Target) -> Result<(), AppError> {
        Ok(())
    }

    async fn set_wifi_enabled(&self, _enabled: bool) -> Result<(), AppError> {
        Ok(())
    }

    async fn set_autoconnect(&self, _uuid: Uuid, _enabled: bool) -> Result<(), AppError> {
        Ok(())
    }

    async fn rename(&self, _uuid: Uuid, _name: &str) -> Result<(), AppError> {
        Ok(())
    }

    async fn forget(&self, _target: &Target) -> Result<(), AppError> {
        Ok(())
    }

    async fn profile_settings(&self, _uuid: Uuid) -> Result<RawSettings, AppError> {
        Ok(RawSettings::new())
    }

    async fn import_openvpn(&self, _path: &std::path::Path) -> Result<Uuid, AppError> {
        Ok(Uuid::from_u128(0x40d495b3_72b5_4cb8_8cd6_4004f9b95c21))
    }

    async fn update_profile(&self, _uuid: Uuid, settings: RawSettings) -> Result<(), AppError> {
        *self.recorded.lock().expect("lock") = Some(settings);
        Ok(())
    }

    async fn add_profile(&self, settings: RawSettings) -> Result<Uuid, AppError> {
        let uuid = profile::parse(&settings).settings.connection.uuid;
        *self.recorded.lock().expect("lock") = Some(settings);
        Ok(uuid)
    }

    async fn events(&self) -> Result<BackendEvents, AppError> {
        Ok(Box::pin(futures::stream::pending()))
    }
}

#[tokio::test]
async fn fake_backend_receives_the_map_produced_by_edit_to_map() {
    let (raw, model) = ethernet_fixture();
    let mut edited = model.clone();
    edited.ipv4.dns = vec!["9.9.9.9".to_owned()];
    let expected = write(&raw, &model, &edited);

    let backend = RecordingBackend {
        recorded: Mutex::new(None),
    };
    backend
        .update_profile(model.connection.uuid, expected.clone())
        .await
        .expect("update");

    let recorded = backend
        .recorded
        .lock()
        .expect("lock")
        .clone()
        .expect("recorded map");
    assert_eq!(recorded, expected);
    assert_eq!(
        string_list(&recorded["ipv4"]["dns-data"]),
        vec!["9.9.9.9".to_owned()]
    );
    assert!(!recorded["ipv4"].contains_key("dns"));
}

#[tokio::test]
async fn fake_backend_receives_the_merged_802_1x_password() {
    let raw = peap_map();
    let model = profile::parse(&raw).settings;
    let mut edited = model.clone();
    edited
        .eap
        .as_mut()
        .and_then(EapSection::editable_mut)
        .expect("802-1x section")
        .identity = "new-user".to_owned();
    let valid =
        profile::validate(&model, &edited, None, None, None).expect("edited model is valid");
    let mut map = profile::edit_to_map(&raw, &model, &valid);
    assert!(!map["802-1x"].contains_key("password"));

    let current = RawSettings::from([(
        "802-1x".to_owned(),
        eap_secret_section(&[
            ("password", "probe-pass-123"),
            ("private-key-password", "client-key-pass"),
        ]),
    )]);
    for setting in profile::settings_with_secrets(&map) {
        profile::merge_current_secrets(&mut map, setting, &current);
    }
    assert_eq!(text(&map["802-1x"]["password"]), "probe-pass-123");

    let backend = RecordingBackend {
        recorded: Mutex::new(None),
    };
    backend
        .update_profile(model.connection.uuid, map)
        .await
        .expect("update");
    let recorded = backend
        .recorded
        .lock()
        .expect("lock")
        .clone()
        .expect("recorded map");
    assert_eq!(text(&recorded["802-1x"]["password"]), "probe-pass-123");
    assert_eq!(
        text(&recorded["802-1x"]["private-key-password"]),
        "client-key-pass"
    );
    assert_eq!(text(&recorded["802-1x"]["identity"]), "new-user");
}

// ---------------------------------------------------------------------------
// OpenVPN
// ---------------------------------------------------------------------------

#[test]
fn openvpn_fixture_parses_its_literal_settings() {
    let (raw, model) = openvpn_fixture();
    let vpn = model.vpn.as_ref().expect("OpenVPN section");

    assert_eq!(vpn.connection_type, OpenVpnConnectionType::PasswordTls);
    assert_eq!(vpn.remote, "192.0.2.30:1194");
    assert_eq!(vpn.dev, OpenVpnDev::Tun);
    assert!(!vpn.proto_tcp);
    assert_eq!(vpn.ca.as_deref(), Some("/tmp/claude-1000/m5/ca.crt"));
    assert_eq!(vpn.cert.as_deref(), Some("/tmp/claude-1000/m5/client.crt"));
    assert_eq!(vpn.key.as_deref(), Some("/tmp/claude-1000/m5/client.key"));
    assert_eq!(vpn.ta.as_deref(), Some("/tmp/claude-1000/m5/ta.key"));
    assert_eq!(vpn.ta_dir, Some(OpenVpnTaDir::One));
    assert_eq!(vpn.cipher.as_deref(), Some("AES-256-GCM"));
    assert_eq!(vpn.auth.as_deref(), Some("SHA256"));
    assert_eq!(vpn.remote_cert_tls, Some(OpenVpnRemoteCertTls::Server));
    assert_eq!(vpn.password_flags, PskStorage::Wallet);

    // Writing the untouched model preserves the unmodelled plugin key.
    let written = write(&raw, &model, &model);
    assert_eq!(
        vpn_data(&written)
            .get("challenge-response-flags")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn openvpn_changing_the_cipher_keeps_every_other_data_key() {
    let (raw, model) = openvpn_fixture();
    let mut edited = model.clone();
    edited.vpn.as_mut().expect("section").cipher = Some("AES-128-GCM".to_owned());
    let written = write(&raw, &model, &edited);

    let mut expected = vpn_data(&raw);
    expected.insert("cipher".to_owned(), "AES-128-GCM".to_owned());
    assert_eq!(vpn_data(&written), expected);
}

#[test]
fn openvpn_wrong_data_type_is_never_rewritten() {
    let (mut raw, _) = openvpn_fixture();
    raw.get_mut("vpn").expect("vpn section").insert(
        "data".to_owned(),
        OwnedValue::from(Str::from("not-a-string-map")),
    );
    let model = profile::parse(&raw).settings;
    let mut edited = model.clone();
    edited.vpn.as_mut().expect("section").cipher = Some("AES-128-GCM".to_owned());

    let written = write(&raw, &model, &edited);
    // The whole section, including the unreadable `data` value, is untouched.
    assert_eq!(written["vpn"], raw["vpn"]);
}

#[test]
fn openvpn_system_password_writes_the_secret_and_flags() {
    let (raw, model) = openvpn_fixture();
    let mut edited = model.clone();
    let vpn = edited.vpn.as_mut().expect("section");
    vpn.username = Some("alice".to_owned());
    vpn.password_flags = PskStorage::System;
    let edit = OpenVpnSecretsEdit {
        password: Some(Secret::new("s3cret".to_owned())),
    };
    let valid = profile::validate(&model, &edited, None, None, Some(&edit)).expect("valid edit");
    let written = profile::edit_to_map(&raw, &model, &valid);

    let data = vpn_data(&written);
    assert_eq!(data.get("username").map(String::as_str), Some("alice"));
    assert_eq!(data.get("password-flags").map(String::as_str), Some("0"));
    assert_eq!(
        vpn_secrets(&written).get("password").map(String::as_str),
        Some("s3cret")
    );
}

#[test]
fn openvpn_clearing_ta_removes_ta_and_its_direction() {
    let (raw, model) = openvpn_fixture();
    let mut edited = model.clone();
    let vpn = edited.vpn.as_mut().expect("section");
    vpn.ta = None;
    vpn.ta_dir = None;
    let written = write(&raw, &model, &edited);

    let mut expected = vpn_data(&raw);
    expected.remove("ta");
    expected.remove("ta-dir");
    assert_eq!(vpn_data(&written), expected);
}

#[test]
fn openvpn_secret_merge_copies_missing_keys_only() {
    let mut map = RawSettings::new();
    map.insert(
        "vpn".to_owned(),
        HashMap::from([("secrets".to_owned(), string_map(&[("password", "new")]))]),
    );
    let mut current = RawSettings::new();
    current.insert(
        "vpn".to_owned(),
        HashMap::from([(
            "secrets".to_owned(),
            string_map(&[("password", "old"), ("http-proxy-password", "proxy")]),
        )]),
    );

    profile::merge_current_secrets(&mut map, "vpn", &current);
    assert_eq!(
        vpn_secrets(&map),
        HashMap::from([
            ("password".to_owned(), "new".to_owned()),
            ("http-proxy-password".to_owned(), "proxy".to_owned()),
        ])
    );
}

#[test]
fn openvpn_settings_with_secrets_lists_vpn_only_when_it_writes_one() {
    let mut map = RawSettings::new();
    map.insert(
        "vpn".to_owned(),
        HashMap::from([("secrets".to_owned(), string_map(&[("password", "new")]))]),
    );
    assert!(profile::settings_with_secrets(&map).contains(&"vpn"));

    map.get_mut("vpn").expect("section").remove("secrets");
    assert!(!profile::settings_with_secrets(&map).contains(&"vpn"));
}

#[test]
fn nmcli_import_uuid_parses_the_success_line() {
    let output = "Connection 'ovpnfx' (40d495b3-72b5-4cb8-8cd6-4004f9b95c21) successfully added.\n";
    assert_eq!(
        parse_nmcli_import_uuid(output),
        Some(Uuid::parse_str("40d495b3-72b5-4cb8-8cd6-4004f9b95c21").expect("literal uuid"))
    );
}

#[test]
fn nmcli_import_uuid_rejects_errors_and_unexpected_output() {
    assert_eq!(
        parse_nmcli_import_uuid("Error: failed to import VPN connection 'ovpnfx'.\n"),
        None
    );
    assert_eq!(
        parse_nmcli_import_uuid("Connection 'ovpnfx' added.\n"),
        None
    );
    assert_eq!(
        parse_nmcli_import_uuid("Connection 'ovpnfx' (not-a-uuid) successfully added.\n"),
        None
    );
}
