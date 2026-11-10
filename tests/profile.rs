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

use nmrs::raw::zvariant::{OwnedValue, Str};
use nmru::nm::{
    AppError, BackendEvents, NetworkBackend, RawSettings, Snapshot, Target,
    profile::{
        self, Band, IpAddress, IpMethod, IpRoute, KeyMgmt, MacSetting, ParseWarning,
        ProfileSettings, PskStorage,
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

fn write(raw: &RawSettings, before: &ProfileSettings, after: &ProfileSettings) -> RawSettings {
    let valid = profile::validate(after).expect("edited model is valid");
    profile::edit_to_map(raw, before, &valid)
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

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn parses_ethernet_static_profile() {
    let (_, model) = ethernet_fixture();

    assert_eq!(model.connection.id, "nmru-fixture-eth");
    assert_eq!(model.connection.autoconnect, Some(false));
    assert_eq!(model.connection.autoconnect_priority, Some(5));
    assert_eq!(model.connection.interface_name.as_deref(), Some("nmrufx0"));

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
// Validation
// ---------------------------------------------------------------------------

#[test]
fn validate_accepts_the_fixtures() {
    for name in ["ethernet-static.json", "wifi-hidden-sae.json"] {
        let raw = settings::load(name);
        let model = profile::parse(&raw).settings;
        assert!(
            profile::validate(&model).is_ok(),
            "fixture {name} should validate"
        );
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
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"connection.id"));

    // SSID length.
    let mut broken = model.clone();
    broken.wireless = Some(profile::WirelessSettings {
        ssid: Vec::new(),
        ..Default::default()
    });
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-11-wireless.ssid"));

    let mut broken = model.clone();
    broken.wireless = Some(profile::WirelessSettings {
        ssid: vec![0u8; 33],
        ..Default::default()
    });
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-11-wireless.ssid"));

    // IPv4 prefix out of range.
    let mut broken = model.clone();
    broken.ipv4.addresses = vec![IpAddress {
        address: Ipv4Addr::new(10, 0, 0, 1),
        prefix: 33,
    }];
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.addresses"));

    // IPv6 prefix out of range.
    let mut broken = model.clone();
    broken.ipv6.addresses = vec![IpAddress {
        address: "fd00::1".parse().unwrap(),
        prefix: 129,
    }];
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv6.addresses"));

    // Manual method with no addresses.
    let mut broken = model.clone();
    broken.ipv4.method = IpMethod::Manual;
    broken.ipv4.addresses = Vec::new();
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.addresses"));

    // Gateway of the wrong family.
    let mut broken = model.clone();
    broken.ipv4.gateway = Some("fd00::1".to_owned());
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"ipv4.gateway"));

    // MAC syntax.
    let mut broken = model.clone();
    broken.ethernet.as_mut().unwrap().assigned_mac = Some(MacSetting::Other("nope".to_owned()));
    let errors = profile::validate(&broken).unwrap_err();
    assert!(fields(&errors).contains(&"802-3-ethernet.assigned-mac-address"));

    // MTU too small.
    let mut broken = model.clone();
    broken.ethernet.as_mut().unwrap().mtu = Some(67);
    let errors = profile::validate(&broken).unwrap_err();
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
    assert!(profile::validate(&model).is_ok());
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

    async fn update_profile(&self, _uuid: Uuid, settings: RawSettings) -> Result<(), AppError> {
        *self.recorded.lock().expect("lock") = Some(settings);
        Ok(())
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
