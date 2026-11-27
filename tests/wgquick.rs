//! wg-quick import parser tests.
//!
//! The fixtures under `tests/fixtures/wgquick/` and hand-written literals are
//! the oracle: no expected value is produced by `wgquick.rs`.

use std::net::{Ipv4Addr, Ipv6Addr};

use nmrui::nm::{
    profile::{IpAddress, IpMethod, IpNet, PskStorage},
    wgquick::{self, ImportError, WgImport},
};
use pretty_assertions::assert_eq;

const FILE_NAME_ERROR: &str = "the file name must be a valid interface name followed by .conf";

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/wgquick/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn parse_fixture(name: &str) -> WgImport {
    wgquick::parse(name, &fixture(name)).unwrap_or_else(|error| panic!("parse {name}: {error}"))
}

fn ipv4(text: &str, prefix: u8) -> IpAddress<Ipv4Addr> {
    IpAddress {
        address: text.parse().expect("IPv4 address"),
        prefix,
    }
}

fn ipv6(text: &str, prefix: u8) -> IpAddress<Ipv6Addr> {
    IpAddress {
        address: text.parse().expect("IPv6 address"),
        prefix,
    }
}

fn v4(text: &str, prefix: u8) -> IpNet {
    IpNet::V4(text.parse().expect("IPv4 address"), prefix)
}

fn v6(text: &str, prefix: u8) -> IpNet {
    IpNet::V6(text.parse().expect("IPv6 address"), prefix)
}

#[test]
fn parses_wg0_with_literal_values() {
    let import = parse_fixture("wg0.conf");
    let settings = &import.settings;

    assert_eq!(settings.connection.id, "wg0");
    assert_eq!(settings.connection.interface_name.as_deref(), Some("wg0"));
    assert_eq!(settings.connection.autoconnect, Some(false));
    assert_eq!(settings.connection.autoconnect(), false);

    let wireguard = settings.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.listen_port, Some(51820));
    assert_eq!(wireguard.fwmark, Some(16));
    assert_eq!(wireguard.mtu, Some(1380));
    assert_eq!(wireguard.peer_routes, None);

    assert_eq!(settings.ipv4.method, IpMethod::Manual);
    assert_eq!(
        settings.ipv4.addresses,
        vec![ipv4("10.99.0.2", 24)],
        "IPv4 address"
    );
    assert_eq!(settings.ipv4.dns, vec!["10.99.0.1".to_owned()]);
    assert_eq!(settings.ipv4.dns_search, vec!["example.org".to_owned()]);
    assert_eq!(settings.ipv4.route_table, None);

    assert_eq!(settings.ipv6.method, IpMethod::Manual);
    assert_eq!(
        settings.ipv6.addresses,
        vec![ipv6("fd99::2", 64)],
        "IPv6 address"
    );
    assert_eq!(settings.ipv6.dns, vec!["fd99::1".to_owned()]);
    assert_eq!(settings.ipv6.dns_search, vec!["example.org".to_owned()]);
    assert_eq!(settings.ipv6.route_table, None);

    assert_eq!(wireguard.peers.len(), 1);
    let peer = &wireguard.peers[0];
    // RFC 7748 section 6.1, Alice's public key.
    assert_eq!(
        peer.public_key.to_base64(),
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
    );
    assert_eq!(peer.endpoint.as_deref(), Some("192.0.2.10:51820"));
    assert_eq!(
        peer.allowed_ips,
        vec![v4("10.99.0.0", 24), v6("fd99::", 64)]
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.preshared_key_flags.storage, PskStorage::System);

    // The file's private key is Alice's private key, so it derives the peer's
    // public key.
    assert_eq!(
        import.private_key.public_key().to_base64(),
        peer.public_key.to_base64()
    );
    assert_eq!(
        import.private_key.to_secret().expose(),
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
    );
    assert_eq!(import.peer_preshared_keys.len(), 1);
    assert!(import.peer_preshared_keys[0].is_none());
}

#[test]
fn wg1_disables_the_family_without_an_address_and_drops_its_dns() {
    let import = parse_fixture("wg1.conf");
    let settings = &import.settings;

    assert_eq!(settings.connection.id, "wg1");
    assert_eq!(settings.connection.autoconnect, Some(false));

    assert_eq!(settings.ipv4.method, IpMethod::Manual);
    assert_eq!(settings.ipv4.addresses, vec![ipv4("10.0.0.1", 32)]);
    assert_eq!(settings.ipv4.dns, vec!["10.0.0.53".to_owned()]);
    // DNS without a search domain routes every query to the file's server.
    assert_eq!(settings.ipv4.dns_search, vec!["~".to_owned()]);
    assert_eq!(settings.ipv4.route_table, None);

    assert_eq!(settings.ipv6.method, IpMethod::Disabled);
    assert!(settings.ipv6.addresses.is_empty());
    assert!(
        settings.ipv6.dns.is_empty(),
        "IPv6 DNS is dropped without an IPv6 address"
    );
    assert!(
        settings.ipv6.dns_search.is_empty(),
        "the shared search domain is dropped too"
    );

    let wireguard = settings.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.peer_routes, Some(false));
    assert!(wireguard.peers.is_empty());
    assert!(import.peer_preshared_keys.is_empty());
}

#[test]
fn wg2_sets_both_route_tables_and_keeps_the_peer_psk() {
    let import = parse_fixture("wg2.conf");
    let settings = &import.settings;

    assert_eq!(settings.ipv4.route_table, Some(1234));
    assert_eq!(settings.ipv6.route_table, Some(1234));
    let wireguard = settings.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.peer_routes, None);

    assert_eq!(wireguard.peers.len(), 1);
    assert_eq!(
        wireguard.peers[0].preshared_key_flags.storage,
        PskStorage::System
    );
    assert_eq!(import.peer_preshared_keys.len(), 1);
    assert_eq!(
        import.peer_preshared_keys[0]
            .as_ref()
            .expect("preshared key")
            .expose(),
        "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="
    );
}

#[test]
fn a_line_before_any_section_is_unrecognized() {
    assert_error(
        "before-section.conf",
        &fixture("before-section.conf"),
        Some(1),
        "unrecognized line at 1",
    );
}

#[test]
fn an_unknown_interface_key_is_unrecognized() {
    assert_error(
        "unknown-key.conf",
        &fixture("unknown-key.conf"),
        Some(2),
        "unrecognized line at 2",
    );
}

#[test]
fn an_out_of_range_listen_port_is_invalid() {
    assert_error(
        "listen-port.conf",
        &fixture("listen-port.conf"),
        Some(3),
        "invalid value for 'ListenPort' at 3",
    );
}

#[test]
fn save_config_must_be_boolean() {
    assert_error(
        "saveconfig.conf",
        &fixture("saveconfig.conf"),
        Some(3),
        "invalid value for 'SaveConfig' at 3",
    );
}

#[test]
fn a_peer_without_a_public_key_is_invalid() {
    assert_error(
        "peer-no-key.conf",
        &fixture("peer-no-key.conf"),
        Some(4),
        "invalid peer starting at 4: missing PublicKey",
    );
}

#[test]
fn the_file_name_must_be_an_interface_name_ending_in_conf() {
    for name in [
        "wg/0.conf",
        ".conf",
        "averyveryverylongname.conf",
        "wg0.txt",
    ] {
        assert_error(name, name, None, FILE_NAME_ERROR);
    }
}

#[test]
fn an_invalid_private_key_is_an_invalid_secret() {
    let contents = "[Interface]\nPrivateKey = not-a-key\n";
    assert_error(
        "wg0.conf",
        contents,
        Some(2),
        "invalid secret 'PrivateKey' at 2",
    );
}

#[test]
fn keys_sections_and_values_follow_the_file_rules() {
    // Case-insensitive headers and keys, whitespace removed inside values,
    // comments cut after the whitespace removal, a host route without a prefix,
    // C-style base prefixes, and `off` keepalives.
    let contents = "\
        # leading comment\n\
        [INTERFACE]\n\
        private key = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n\
        Address = 10.0.0.9/24\n\
        FwMark = 010\n\
        MTU = 0x100\n\
        Table = 010 # routed table\n\
        SaveConfig = true\n\
        PreUp = true\n\
        \n\
        [Peer]\n\
        PUBLIC KEY = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\
        AllowedIPs = 10.0.0.7\n\
        PersistentKeepalive = off\n\
        Endpoint = [fd00::1]:51820\n";

    let import = wgquick::parse("wg9.conf", contents).expect("valid config");
    let settings = &import.settings;
    let wireguard = settings.wireguard.as_ref().expect("wireguard section");

    assert_eq!(settings.connection.id, "wg9");
    assert_eq!(wireguard.fwmark, Some(8));
    assert_eq!(wireguard.mtu, Some(256));
    assert_eq!(settings.ipv4.route_table, Some(8));
    assert_eq!(settings.ipv6.route_table, Some(8));
    assert_eq!(wireguard.peers.len(), 1);
    assert_eq!(wireguard.peers[0].allowed_ips, vec![v4("10.0.0.7", 32)]);
    assert_eq!(wireguard.peers[0].persistent_keepalive, Some(0));
    assert_eq!(
        wireguard.peers[0].endpoint.as_deref(),
        Some("[fd00::1]:51820")
    );
}

#[test]
fn each_peer_section_starts_a_new_peer() {
    let contents = "\
        [Interface]\n\
        PrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n\
        Address = 10.0.0.1/24\n\
        [Peer]\n\
        PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\
        AllowedIPs = 10.0.0.0/24\n\
        [Interface]\n\
        ListenPort = 51820\n\
        [Peer]\n\
        PublicKey = p2ok52B11srW/f4XwxU6HBqzgh3b3UE5Cs/s53B3/Fk=\n\
        AllowedIPs = 10.1.0.0/24\n";
    let import = wgquick::parse("wg0.conf", contents).expect("valid config");
    let wireguard = import
        .settings
        .wireguard
        .as_ref()
        .expect("wireguard section");
    assert_eq!(wireguard.listen_port, Some(51820));
    assert_eq!(wireguard.peers.len(), 2);
    assert_eq!(import.peer_preshared_keys.len(), 2);
}

#[test]
fn table_auto_leaves_the_route_tables_unset() {
    let contents = "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\nAddress = 10.0.0.1/24\nTable = auto\n";
    let import = wgquick::parse("wg0.conf", contents).expect("valid config");
    assert_eq!(import.settings.ipv4.route_table, None);
    assert_eq!(import.settings.ipv6.route_table, None);
    assert_eq!(
        import.settings.wireguard.as_ref().unwrap().peer_routes,
        None
    );
}

#[test]
fn a_missing_private_key_is_rejected() {
    let error = wgquick::parse("wg0.conf", "[Interface]\nAddress = 10.0.0.1/24\n")
        .expect_err("a private key is required");
    assert_eq!(error.line, Some(1));
    assert_eq!(error.message, "missing PrivateKey in [Interface]");
}

#[test]
fn more_than_32_peers_is_rejected() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let mut contents =
        String::from("[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n");
    for index in 0..33u8 {
        let key = STANDARD.encode([index; 32]);
        contents.push_str(&format!("[Peer]\nPublicKey = {key}\n"));
    }

    let error = wgquick::parse("wg0.conf", &contents).expect_err("33 peers must be rejected");
    // Two interface lines, then 32 two-line peers: the 33rd [Peer] is line 67.
    assert_eq!(error.line, Some(67));
    assert_eq!(error.message, "too many peers: at most 32 are supported");
}

#[test]
fn a_duplicate_peer_public_key_names_the_second_line() {
    let contents = "\
        [Interface]\n\
        PrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n\
        [Peer]\n\
        PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\
        [Peer]\n\
        PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n";

    let error = wgquick::parse("wg0.conf", contents).expect_err("duplicate keys must fail");
    assert_eq!(error.line, Some(6));
    assert_eq!(error.message, "duplicate peer public key at 6");
}

fn assert_error(name: &str, contents: &str, line: Option<usize>, message: &str) {
    let error: ImportError = wgquick::parse(name, contents).expect_err("parse should fail");
    assert_eq!(error.line, line, "line for {name}");
    assert_eq!(error.message, message, "message for {name}");
}
