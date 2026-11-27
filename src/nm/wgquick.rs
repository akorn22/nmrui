//! Import a wg-quick `.conf` file into a WireGuard profile model.
//!
//! The rules follow NetworkManager's own `nm_conn_wireguard_import()`, which
//! is what `nmcli connection import type wireguard` uses. The parser is pure:
//! it only sees the file name and its contents and never touches the disk.

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use uuid::Uuid;

use crate::action::Secret;

use super::profile::{
    ConnectionSettings, IpAddress, IpMethod, IpNet, IpSettings, ProfileSettings, PskFlags,
    WireguardKey, WireguardPeer, WireguardPrivateKey, WireguardSettings,
};

/// The name of the file is not usable as a WireGuard interface name.
const FILE_NAME_ERROR: &str = "the file name must be a valid interface name followed by .conf";

/// The most peers one imported WireGuard profile may carry.
const MAX_PEERS: usize = 32;

/// A parse failure and, when it concerns a line, its 1-based number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportError {
    pub line: Option<usize>,
    pub message: String,
}

impl ImportError {
    fn new(line: Option<usize>, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }

    fn unrecognized(line: usize) -> Self {
        Self::new(Some(line), format!("unrecognized line at {line}"))
    }

    fn invalid_value(key: &str, line: usize) -> Self {
        Self::new(Some(line), format!("invalid value for '{key}' at {line}"))
    }

    fn invalid_secret(key: &str, line: usize) -> Self {
        Self::new(Some(line), format!("invalid secret '{key}' at {line}"))
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ImportError {}

/// A parsed wg-quick file: the editable profile settings plus its secrets.
///
/// The secrets stay outside [`ProfileSettings`], just like in the editor: the
/// private key and peer preshared keys are inputs to the create path, not part
/// of the settings model.
#[derive(Debug, Clone)]
pub struct WgImport {
    /// The profile as it should be prefilled in the editor.
    pub settings: ProfileSettings,
    /// The `[Interface]` private key.
    pub private_key: WireguardPrivateKey,
    /// One entry per peer, aligned with `settings.wireguard.peers`.
    pub peer_preshared_keys: Vec<Option<Secret>>,
}

/// Parse `contents` named `file_name` as a wg-quick configuration.
pub fn parse(file_name: &str, contents: &str) -> Result<WgImport, ImportError> {
    let interface_name = interface_name(file_name)?;

    let mut section = None;
    let mut interface = Interface::default();
    let mut current_peer: Option<Peer> = None;
    let mut peers = Vec::new();
    let mut seen_keys = HashSet::new();

    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index + 1;
        let line = normalize(raw_line);
        if line.is_empty() {
            continue;
        }

        if let Some(header) = section_header(&line) {
            // Every section header closes the peer before it, if any.
            if let Some(peer) = current_peer.take() {
                push_peer(&mut peers, &mut seen_keys, peer)?;
            }
            if header.eq_ignore_ascii_case("Interface") {
                interface.start_line.get_or_insert(line_number);
                section = Some(Section::Interface);
            } else if header.eq_ignore_ascii_case("Peer") {
                current_peer = Some(Peer::new(line_number));
                section = Some(Section::Peer);
            } else {
                return Err(ImportError::unrecognized(line_number));
            }
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            return Err(ImportError::unrecognized(line_number));
        };
        match section {
            Some(Section::Interface) => interface.apply(key, value, line_number)?,
            Some(Section::Peer) => match current_peer.as_mut() {
                Some(peer) => peer.apply(key, value, line_number)?,
                // A `[Peer]` header always installs a peer, so this is only
                // reachable if the parser's state handling regresses.
                None => return Err(ImportError::unrecognized(line_number)),
            },
            None => return Err(ImportError::unrecognized(line_number)),
        }
    }

    if let Some(peer) = current_peer.take() {
        push_peer(&mut peers, &mut seen_keys, peer)?;
    }

    let private_key = interface.private_key.ok_or_else(|| {
        ImportError::new(interface.start_line, "missing PrivateKey in [Interface]")
    })?;

    let (peer_routes, route_table) = match interface.table {
        Table::Auto => (None, None),
        Table::Off => (Some(false), None),
        Table::Number(table) => (None, Some(table)),
    };

    let mut ipv4 = family_settings(interface.addresses4, interface.dns4, &interface.search);
    let mut ipv6 = family_settings(interface.addresses6, interface.dns6, &interface.search);
    // `Table=<n>` applies to both families; `Table=off` uses peer-routes.
    ipv4.route_table = route_table;
    ipv6.route_table = route_table;

    let mut import = WgImport {
        settings: ProfileSettings {
            connection: ConnectionSettings {
                id: interface_name.to_owned(),
                uuid: Uuid::new_v4(),
                interface_name: Some(interface_name.to_owned()),
                // Deliberately unlike nmcli: importing must not activate the
                // tunnel on its own, and the form shows this to the user.
                autoconnect: Some(false),
                autoconnect_priority: None,
            },
            wireless: None,
            security: None,
            eap: None,
            ethernet: None,
            wireguard: Some(WireguardSettings {
                listen_port: interface.listen_port,
                mtu: interface.mtu,
                fwmark: interface.fwmark,
                peer_routes,
                private_key_flags: PskFlags::default(),
                peers: Vec::new(),
                unparsed_peers: Vec::new(),
            }),
            vpn: None,
            ipv4,
            ipv6,
        },
        private_key,
        peer_preshared_keys: Vec::new(),
    };

    for (peer, preshared_key) in peers {
        import
            .settings
            .wireguard
            .as_mut()
            .expect("the parser always creates the section")
            .peers
            .push(peer);
        import.peer_preshared_keys.push(preshared_key);
    }

    Ok(import)
}

fn interface_name(file_name: &str) -> Result<&str, ImportError> {
    let (name, extension) = file_name
        .rsplit_once('.')
        .ok_or_else(|| ImportError::new(None, FILE_NAME_ERROR))?;
    if extension.eq_ignore_ascii_case("conf") && is_valid_interface_name(name) {
        Ok(name)
    } else {
        Err(ImportError::new(None, FILE_NAME_ERROR))
    }
}

/// A kernel interface name: 1–15 bytes, not `.`/`..`, no `/`, `:` or
/// whitespace.
fn is_valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=15).contains(&bytes.len())
        && name != "."
        && name != ".."
        && !bytes
            .iter()
            .any(|byte| matches!(*byte, b'/' | b':' | 0) || byte.is_ascii_whitespace())
}

/// Remove every whitespace character, then cut the line at its first `#`.
fn normalize(line: &str) -> String {
    let compact: String = line
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    match compact.split_once('#') {
        Some((before, _)) => before.to_owned(),
        None => compact,
    }
}

fn section_header(line: &str) -> Option<&str> {
    line.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
}

#[derive(Clone, Copy)]
enum Section {
    Interface,
    Peer,
}

#[derive(Clone, Copy, Default)]
enum Table {
    #[default]
    Auto,
    Off,
    Number(u32),
}

#[derive(Default)]
struct Interface {
    start_line: Option<usize>,
    private_key: Option<WireguardPrivateKey>,
    listen_port: Option<u16>,
    fwmark: Option<u32>,
    mtu: Option<u32>,
    addresses4: Vec<IpAddress<Ipv4Addr>>,
    addresses6: Vec<IpAddress<Ipv6Addr>>,
    dns4: Vec<String>,
    dns6: Vec<String>,
    search: Vec<String>,
    table: Table,
}

impl Interface {
    fn apply(&mut self, key: &str, value: &str, line: usize) -> Result<(), ImportError> {
        if key.eq_ignore_ascii_case("PrivateKey") {
            self.private_key = Some(
                WireguardPrivateKey::parse(value)
                    .ok_or_else(|| ImportError::invalid_secret("PrivateKey", line))?,
            );
        } else if key.eq_ignore_ascii_case("ListenPort") {
            self.listen_port = Some(
                parse_decimal(value, u64::from(u16::MAX))
                    .and_then(|port| u16::try_from(port).ok())
                    .ok_or_else(|| ImportError::invalid_value(key, line))?,
            );
        } else if key.eq_ignore_ascii_case("FwMark") {
            let mark = if value.eq_ignore_ascii_case("off") {
                Some(0)
            } else {
                parse_c_unsigned(value, i32::MAX as u64)
            };
            self.fwmark = Some(
                u32::try_from(mark.ok_or_else(|| ImportError::invalid_value(key, line))?)
                    .expect("bounded by parse_c_unsigned"),
            );
        } else if key.eq_ignore_ascii_case("MTU") {
            self.mtu = Some(
                u32::try_from(
                    parse_c_unsigned(value, u64::from(u32::MAX))
                        .ok_or_else(|| ImportError::invalid_value(key, line))?,
                )
                .expect("bounded by parse_c_unsigned"),
            );
        } else if key.eq_ignore_ascii_case("Address") {
            let (addresses4, addresses6) =
                parse_addresses(value).ok_or_else(|| ImportError::invalid_value(key, line))?;
            self.addresses4.extend(addresses4);
            self.addresses6.extend(addresses6);
        } else if key.eq_ignore_ascii_case("DNS") {
            push_dns(value, &mut self.dns4, &mut self.dns6, &mut self.search)
                .ok_or_else(|| ImportError::invalid_value(key, line))?;
        } else if key.eq_ignore_ascii_case("Table") {
            self.table = if value.eq_ignore_ascii_case("auto") {
                Table::Auto
            } else if value.eq_ignore_ascii_case("off") {
                Table::Off
            } else {
                Table::Number(
                    u32::try_from(
                        parse_c_unsigned(value, i32::MAX as u64)
                            .ok_or_else(|| ImportError::invalid_value(key, line))?,
                    )
                    .expect("bounded by parse_c_unsigned"),
                )
            };
        } else if key.eq_ignore_ascii_case("PreUp")
            || key.eq_ignore_ascii_case("PostUp")
            || key.eq_ignore_ascii_case("PreDown")
            || key.eq_ignore_ascii_case("PostDown")
        {
            // Commands are not modelled; wg-quick runs them, nmrui cannot.
        } else if key.eq_ignore_ascii_case("SaveConfig") {
            if value != "true" && value != "false" {
                return Err(ImportError::invalid_value(key, line));
            }
        } else {
            return Err(ImportError::unrecognized(line));
        }
        Ok(())
    }
}

struct Peer {
    start_line: usize,
    public_key: Option<WireguardKey>,
    public_key_line: Option<usize>,
    preshared_key: Option<Secret>,
    endpoint: Option<String>,
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: Option<u16>,
}

impl Peer {
    fn new(start_line: usize) -> Self {
        Self {
            start_line,
            public_key: None,
            public_key_line: None,
            preshared_key: None,
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive: None,
        }
    }

    fn apply(&mut self, key: &str, value: &str, line: usize) -> Result<(), ImportError> {
        if key.eq_ignore_ascii_case("PublicKey") {
            self.public_key = Some(
                WireguardKey::parse(value).ok_or_else(|| ImportError::invalid_value(key, line))?,
            );
            self.public_key_line = Some(line);
        } else if key.eq_ignore_ascii_case("PresharedKey") {
            let key =
                WireguardKey::parse(value).ok_or_else(|| ImportError::invalid_value(key, line))?;
            self.preshared_key = Some(Secret::new(key.to_base64()));
        } else if key.eq_ignore_ascii_case("Endpoint") {
            if !is_endpoint(value) {
                return Err(ImportError::invalid_value(key, line));
            }
            self.endpoint = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("AllowedIPs") {
            self.allowed_ips =
                parse_allowed_ips(value).ok_or_else(|| ImportError::invalid_value(key, line))?;
        } else if key.eq_ignore_ascii_case("PersistentKeepalive") {
            let keepalive = if value.eq_ignore_ascii_case("off") {
                Some(0)
            } else {
                parse_decimal(value, u64::from(u16::MAX))
                    .and_then(|value| u16::try_from(value).ok())
            };
            self.persistent_keepalive =
                Some(keepalive.ok_or_else(|| ImportError::invalid_value(key, line))?);
        } else {
            return Err(ImportError::unrecognized(line));
        }
        Ok(())
    }

    fn finish(self) -> Result<(WireguardPeer, Option<Secret>, usize), ImportError> {
        let Some(public_key) = self.public_key else {
            return Err(ImportError::new(
                Some(self.start_line),
                format!(
                    "invalid peer starting at {}: missing PublicKey",
                    self.start_line
                ),
            ));
        };
        let public_key_line = self.public_key_line.unwrap_or(self.start_line);
        Ok((
            WireguardPeer {
                public_key,
                endpoint: self.endpoint,
                allowed_ips: self.allowed_ips,
                persistent_keepalive: self.persistent_keepalive,
                // Preshared keys from the file live in the profile.
                preshared_key_flags: PskFlags::default(),
            },
            self.preshared_key,
            public_key_line,
        ))
    }
}

/// Add one finished peer, enforcing the peer limit and unique public keys.
fn push_peer(
    peers: &mut Vec<(WireguardPeer, Option<Secret>)>,
    seen_keys: &mut HashSet<[u8; 32]>,
    peer: Peer,
) -> Result<(), ImportError> {
    if peers.len() >= MAX_PEERS {
        return Err(ImportError::new(
            Some(peer.start_line),
            format!("too many peers: at most {MAX_PEERS} are supported"),
        ));
    }
    let (peer, preshared_key, public_key_line) = peer.finish()?;
    if !seen_keys.insert(*peer.public_key.as_bytes()) {
        return Err(ImportError::new(
            Some(public_key_line),
            format!("duplicate peer public key at {public_key_line}"),
        ));
    }
    peers.push((peer, preshared_key));
    Ok(())
}

/// Parse C-style unsigned integers: `0x10` is hex, a leading `0` octal, and
/// anything else decimal. `max` bounds the accepted value.
fn parse_c_unsigned(text: &str, max: u64) -> Option<u64> {
    if text.is_empty() || text.starts_with('+') || text.starts_with('-') {
        return None;
    }
    let (radix, digits) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (16, rest)
        } else if text.len() > 1 && text.starts_with('0') {
            (8, &text[1..])
        } else {
            (10, text)
        };
    if digits.is_empty() {
        return None;
    }
    let value = u64::from_str_radix(digits, radix).ok()?;
    (value <= max).then_some(value)
}

/// Parse a plain decimal value, with no sign or base prefix.
fn parse_decimal(text: &str, max: u64) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = text.parse::<u64>().ok()?;
    (value <= max).then_some(value)
}

/// Parse a comma-separated `ADDRESS[/PREFIX]` list, splitting it by family.
type AddressFamilies = (Vec<IpAddress<Ipv4Addr>>, Vec<IpAddress<Ipv6Addr>>);

fn parse_addresses(value: &str) -> Option<AddressFamilies> {
    let mut addresses4 = Vec::new();
    let mut addresses6 = Vec::new();
    for entry in value.split(',') {
        match parse_cidr(entry)? {
            IpNet::V4(address, prefix) => addresses4.push(IpAddress { address, prefix }),
            IpNet::V6(address, prefix) => addresses6.push(IpAddress { address, prefix }),
        }
    }
    Some((addresses4, addresses6))
}

/// Parse one `ADDRESS[/PREFIX]`; a missing prefix is a host route.
fn parse_cidr(entry: &str) -> Option<IpNet> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (entry, None),
    };
    if address.is_empty() {
        return None;
    }
    if let Ok(address) = address.parse::<Ipv4Addr>() {
        let prefix = match prefix {
            Some(prefix) => u8::try_from(parse_decimal(prefix, u64::from(u8::MAX))?).ok()?,
            None => 32,
        };
        return (prefix <= 32).then_some(IpNet::V4(address, prefix));
    }
    if let Ok(address) = address.parse::<Ipv6Addr>() {
        let prefix = match prefix {
            Some(prefix) => u8::try_from(parse_decimal(prefix, u64::from(u8::MAX))?).ok()?,
            None => 128,
        };
        return (prefix <= 128).then_some(IpNet::V6(address, prefix));
    }
    None
}

fn push_dns(
    value: &str,
    dns4: &mut Vec<String>,
    dns6: &mut Vec<String>,
    search: &mut Vec<String>,
) -> Option<()> {
    for entry in value.split(',') {
        if entry.is_empty() {
            return None;
        }
        match entry.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => dns4.push(address.to_string()),
            Ok(IpAddr::V6(address)) => dns6.push(address.to_string()),
            Err(_) => search.push(entry.to_owned()),
        }
    }
    Some(())
}

fn parse_allowed_ips(value: &str) -> Option<Vec<IpNet>> {
    value
        .split(',')
        .map(|entry| {
            if entry.is_empty() {
                None
            } else {
                parse_cidr(entry)
            }
        })
        .collect()
}

/// `host:port`, with IPv6 hosts written `[addr]:port`.
fn is_endpoint(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok() && is_port(port);
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && host.parse::<Ipv6Addr>().is_err() && is_port(port)
}

fn is_port(text: &str) -> bool {
    parse_decimal(text, u64::from(u16::MAX)).is_some_and(|port| port != 0)
}

/// A family with no address is disabled and drops its DNS and search entries.
fn family_settings<A>(
    addresses: Vec<IpAddress<A>>,
    dns: Vec<String>,
    search: &[String],
) -> IpSettings<A> {
    if addresses.is_empty() {
        return IpSettings {
            method: IpMethod::Disabled,
            ..IpSettings::default()
        };
    }
    let dns_search = if !search.is_empty() {
        search.to_vec()
    } else if dns.is_empty() {
        Vec::new()
    } else {
        // Route every query to the DNS servers from the file.
        vec!["~".to_owned()]
    };
    IpSettings {
        method: IpMethod::Manual,
        addresses,
        dns,
        dns_search,
        ..IpSettings::default()
    }
}

#[cfg(test)]
mod tests {
    use super::{is_valid_interface_name, parse_c_unsigned};

    #[test]
    fn c_integers_accept_base_prefixes_and_bounds() {
        assert_eq!(parse_c_unsigned("16", 100), Some(16));
        assert_eq!(parse_c_unsigned("0x10", 100), Some(16));
        assert_eq!(parse_c_unsigned("010", 100), Some(8));
        assert_eq!(parse_c_unsigned("0", 100), Some(0));
        assert_eq!(parse_c_unsigned("0x10", 15), None);
        assert_eq!(parse_c_unsigned("09", 100), None);
        assert_eq!(parse_c_unsigned("-1", 100), None);
        assert_eq!(parse_c_unsigned("", 100), None);
    }

    #[test]
    fn the_conf_extension_is_matched_case_insensitively() {
        let contents = "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n";
        let import = super::parse("wg9.CONF", contents).expect("uppercase extension");
        assert_eq!(import.settings.connection.id, "wg9");
        assert_eq!(
            import.settings.connection.interface_name.as_deref(),
            Some("wg9")
        );
    }

    #[test]
    fn interface_names_are_bounded_and_reject_separators() {
        assert!(is_valid_interface_name("wg0"));
        assert!(is_valid_interface_name("a"));
        assert!(is_valid_interface_name("averyverylong13"));
        assert!(!is_valid_interface_name(""));
        assert!(!is_valid_interface_name("."));
        assert!(!is_valid_interface_name(".."));
        assert!(!is_valid_interface_name("wg/0"));
        assert!(!is_valid_interface_name("wg:0"));
        assert!(!is_valid_interface_name("wg 0"));
        assert!(!is_valid_interface_name("averyveryverylongname"));
    }
}
