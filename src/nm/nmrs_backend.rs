//! Concrete [`NetworkBackend`] implementation on top of `nmrs`.

use std::{collections::HashMap, path::Path, time::Duration};

use futures::StreamExt;
use uuid::Uuid;

use super::{
    ActiveLink, AppError, BackendEvents, Connectivity, Device, DeviceKind, DeviceState,
    NetworkBackend, Radios, RawSettings, SavedKind, SavedProfile, SecurityKind, Snapshot, Target,
    VpnProfile, WifiNetwork, profile,
};
use nmrs::builders::WifiConnectionBuilder;
use nmrs::{
    ActiveConnection, ConnectByUuidConfig, ConnectionError, NetworkManager, SettingsPatch,
    TimeoutConfig,
};

/// How long to wait for a connection activation, including any time
/// NetworkManager spends waiting for our secret agent to answer a password
/// prompt.
///
/// Matches nmrs's own agent response timeout (120 s), so a user typing a Wi-Fi
/// password is never cut off by the activation timeout. Ordinary connects may
/// also wait this long, but Esc cancels an attempt that is in flight.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);

/// How long to wait for NetworkManager to publish the active connection of an
/// activation that was aborted while its request was already in flight.
const CANCEL_GRACE: Duration = Duration::from_secs(1);

/// How often to re-check NetworkManager while waiting out [`CANCEL_GRACE`].
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long `nmcli connection import` may take before it is killed.
const IMPORT_TIMEOUT: Duration = Duration::from_secs(30);

/// Arguments for `nmcli connection import`.
///
/// The path is made absolute first so a file whose name starts with `-` cannot
/// be read as an option. `--temporary` keeps the profile only in
/// NetworkManager's memory; saving from the editor later persists it with
/// `Update`.
fn import_openvpn_args(path: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    let path = std::path::absolute(path)?;
    Ok(vec![
        std::ffi::OsString::from("connection"),
        std::ffi::OsString::from("import"),
        std::ffi::OsString::from("--temporary"),
        std::ffi::OsString::from("type"),
        std::ffi::OsString::from("openvpn"),
        std::ffi::OsString::from("file"),
        path.into_os_string(),
    ])
}

/// NetworkManager backend backed by `nmrs` and the system D-Bus.
pub struct NmrsBackend {
    nm: NetworkManager,
}

impl NmrsBackend {
    /// Connect to the system bus.
    ///
    /// The connection timeout is raised so an activation can outlast a secret
    /// agent prompt; the disconnect timeout keeps its nmrs default.
    pub async fn new() -> Result<Self, AppError> {
        let config = TimeoutConfig::default().with_connection_timeout(CONNECTION_TIMEOUT);
        let nm = NetworkManager::with_config(config).await.map_err(|error| {
            AppError::Backend(format!("cannot connect to NetworkManager: {error}"))
        })?;
        Ok(Self { nm })
    }

    /// Find the active connection corresponding to an activation target.
    async fn active_uuid_for(&self, target: &Target) -> Result<Option<Uuid>, AppError> {
        let snapshot = self.nm.snapshot().await.map_err(AppError::from)?;
        let uuid = match target {
            Target::HiddenProfile { uuid, .. } => snapshot
                .active_connections
                .iter()
                .find(|connection| {
                    matches!(connection, ActiveConnection::Wifi(_))
                        && active_connection_uuid(connection) == Some(*uuid)
                })
                .and_then(active_connection_uuid),
            Target::Profile { uuid, .. }
            | Target::WifiProfile { uuid, .. }
            | Target::Vpn { uuid } => snapshot
                .active_connections
                .iter()
                .find(|connection| active_connection_uuid(connection) == Some(*uuid))
                .and_then(active_connection_uuid),
            Target::Wifi {
                ssid, interface, ..
            } => snapshot
                .active_connections
                .iter()
                .find(|connection| {
                    let ActiveConnection::Wifi(wifi) = connection else {
                        return false;
                    };
                    wifi_target_matches(
                        ssid,
                        interface.as_deref(),
                        &wifi.ssid,
                        wifi.interface.as_deref(),
                    )
                })
                .and_then(active_connection_uuid),
        };
        Ok(uuid)
    }

    /// Create or update a profile for a network that does not broadcast its
    /// SSID, then activate it.
    ///
    /// The UI passes the exact saved Wi-Fi profile UUID it matched by SSID.
    /// That profile is updated in place so its security, static addresses,
    /// DNS, MAC randomisation and autoconnect priority survive. A missing
    /// profile is created with the selected security and hidden flag.
    async fn activate_hidden(
        &self,
        ssid: &str,
        credentials: nmrs::WifiSecurity,
        interface: Option<&str>,
        existing: Option<Uuid>,
    ) -> Result<(), AppError> {
        if let Some(uuid) = existing {
            // Do not touch security here: the UI hides the security choice for
            // an existing profile, so the stored key-mgmt and secret remain
            // authoritative. Flipping only `hidden` avoids writing a PSK into
            // an open profile or silently changing WPA2 to WPA3.
            self.nm
                .update_saved_connection(&uuid.to_string(), hidden_wifi_patch())
                .await
                .map_err(AppError::from)?;
            let mut config = ConnectByUuidConfig::default();
            config.interface = interface;
            return self
                .nm
                .connect_by_uuid(&uuid.to_string(), config)
                .await
                .map_err(AppError::from);
        }

        let builder = WifiConnectionBuilder::new(ssid)
            .hidden(true)
            .ipv4_auto()
            .ipv6_auto();
        let builder = match credentials {
            nmrs::WifiSecurity::Open => builder.open(),
            nmrs::WifiSecurity::WpaPsk { psk } => builder.wpa_psk(psk),
            nmrs::WifiSecurity::Sae { psk } => builder.sae(psk),
            _ => {
                return Err(AppError::Message(
                    "unsupported Wi-Fi security for a hidden network".into(),
                ));
            }
        };
        self.nm
            .add_and_activate_connection(builder.build(), interface, None)
            .await
            .map(|_| ())
            .map_err(AppError::from)
    }
}

impl NetworkBackend for NmrsBackend {
    async fn snapshot(&self) -> Result<Snapshot, AppError> {
        let snapshot = self.nm.snapshot().await.map_err(AppError::from)?;

        let active_uuids = snapshot
            .active_connections
            .iter()
            .filter_map(active_connection_uuid)
            .collect::<Vec<_>>();

        let mut interface_uuids = HashMap::new();
        for connection in &snapshot.active_connections {
            if let (Some(interface), Some(uuid)) = (
                active_connection_interface(connection),
                active_connection_uuid(connection),
            ) {
                interface_uuids.insert(interface.to_owned(), uuid);
            }
        }

        let mut networks = snapshot
            .wifi_groups()
            .into_iter()
            .map(|group| WifiNetwork {
                ssid: group.ssid,
                interface: group.interface,
                security: SecurityKind::from_features(&group.strongest.security),
                signal: group.strongest.strength,
                frequency_mhz: Some(group.strongest.frequency_mhz),
                active: group.active,
                saved: group.known,
                bssid: Some(group.strongest.bssid),
            })
            .collect::<Vec<_>>();
        networks.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.saved.cmp(&a.saved))
                .then_with(|| b.signal.cmp(&a.signal))
                .then_with(|| a.ssid.cmp(&b.ssid))
        });

        let mut saved = snapshot
            .saved_connections
            .iter()
            .filter_map(|profile| {
                let uuid = Uuid::parse_str(&profile.uuid).ok()?;
                Some(SavedProfile {
                    uuid,
                    id: profile.id.clone(),
                    kind: saved_kind(profile),
                    autoconnect: profile.autoconnect,
                    active: active_uuids.contains(&uuid),
                    interface: profile.interface_name.clone(),
                    timestamp_unix: profile.timestamp_unix,
                })
            })
            .collect::<Vec<_>>();
        saved.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.id.to_lowercase().cmp(&b.id.to_lowercase()))
        });

        let mut vpns = saved
            .iter()
            .filter_map(|profile| match &profile.kind {
                SavedKind::Vpn { provider } => Some(VpnProfile {
                    uuid: profile.uuid,
                    id: profile.id.clone(),
                    provider: provider.clone(),
                    active: profile.active,
                    interface: profile.interface.clone(),
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        vpns.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.id.to_lowercase().cmp(&b.id.to_lowercase()))
        });

        let mut devices = Vec::new();
        for device in &snapshot.wifi_devices {
            devices.push(Device {
                interface: device.interface.clone(),
                kind: DeviceKind::Wifi,
                state: device_state(&device.state),
                ip4: None,
                ip6: None,
                speed_mbps: None,
                autoconnect: Some(device.autoconnect),
                active_connection: device.active_ssid.clone(),
                active_uuid: interface_uuids.get(&device.interface).copied(),
                mac: Some(device.hw_address.clone()),
            });
        }
        for device in &snapshot.wired_devices {
            devices.push(Device {
                interface: device.interface.clone(),
                kind: DeviceKind::Ethernet,
                state: device_state(&device.state),
                ip4: device.ip4_address.clone(),
                ip6: device.ip6_address.clone(),
                speed_mbps: device.speed_mbps,
                autoconnect: device.autoconnect,
                active_connection: None,
                active_uuid: interface_uuids.get(&device.interface).copied(),
                mac: Some(device.identity.current_mac.clone()),
            });
        }
        // Active address/speed fields are not always present on the device
        // summary; take them from the active connection where possible.
        for device in &mut devices {
            if let Some(uuid) = device.active_uuid
                && let Some(connection) = snapshot
                    .active_connections
                    .iter()
                    .find(|c| active_connection_uuid(c) == Some(uuid))
            {
                if device.ip4.is_none() {
                    device.ip4 = active_connection_ip4(connection).map(str::to_owned);
                }
                if device.ip6.is_none() {
                    device.ip6 = active_connection_ip6(connection).map(str::to_owned);
                }
                if device.speed_mbps.is_none() {
                    device.speed_mbps = active_connection_speed(connection);
                }
                if device.active_connection.is_none() {
                    device.active_connection =
                        active_connection_name(connection).map(str::to_owned);
                }
            }
        }

        let radios = Radios {
            wifi_enabled: snapshot.wifi.enabled,
            wifi_hardware_enabled: snapshot.wifi.hardware_enabled,
            wifi_present: snapshot.wifi.present,
            wwan_enabled: snapshot.wwan.enabled,
            wwan_present: snapshot.wwan.present,
        };

        let connectivity = match snapshot.connectivity.state {
            nmrs::ConnectivityState::Unknown => Connectivity::Unknown,
            nmrs::ConnectivityState::None => Connectivity::None,
            nmrs::ConnectivityState::Portal => Connectivity::Portal,
            nmrs::ConnectivityState::Limited => Connectivity::Limited,
            nmrs::ConnectivityState::Full => Connectivity::Full,
            _ => Connectivity::Unknown,
        };

        let active = snapshot
            .active_connections
            .iter()
            .find(|connection| {
                matches!(
                    connection,
                    ActiveConnection::Wifi(_) | ActiveConnection::Wired(_)
                )
            })
            .or_else(|| snapshot.active_connections.first())
            .map(active_link);

        Ok(Snapshot {
            devices,
            networks,
            saved,
            vpns,
            radios,
            connectivity,
            active,
        })
    }

    async fn scan(&self) -> Result<(), AppError> {
        self.nm.scan_networks(None).await.map_err(AppError::from)
    }

    async fn activate(&self, target: &Target, secret: Option<&str>) -> Result<(), AppError> {
        match target {
            Target::Wifi {
                ssid,
                security,
                interface,
                hidden,
            } => {
                let credentials = wifi_credentials(*security, secret)?;
                if *hidden {
                    self.activate_hidden(ssid, credentials, interface.as_deref(), None)
                        .await
                } else {
                    self.nm
                        .connect(ssid, interface.as_deref(), credentials)
                        .await
                        .map_err(AppError::from)
                }
            }
            // A matched hidden profile keeps its stored security, so no
            // password is required or accepted here.
            Target::HiddenProfile {
                ssid,
                uuid,
                interface,
            } => {
                self.activate_hidden(
                    ssid,
                    nmrs::WifiSecurity::Open,
                    interface.as_deref(),
                    Some(*uuid),
                )
                .await
            }
            // `Target::Profile` intentionally uses the credentials already
            // stored in the profile.
            Target::Profile { uuid, interface } => {
                let uuid = uuid.to_string();
                let mut config = ConnectByUuidConfig::default();
                config.interface = interface.as_deref();
                self.nm
                    .connect_by_uuid(&uuid, config)
                    .await
                    .map_err(AppError::from)
            }
            // A saved Wi-Fi profile whose stored secret was missing or wrong:
            // replace only the PSK, then activate the same profile so its IP,
            // DNS, MAC, autoconnect and hidden-network settings survive.
            Target::WifiProfile { uuid, interface } => {
                let uuid = uuid.to_string();
                if let Some(psk) = secret {
                    self.nm
                        .update_saved_connection(&uuid, wifi_psk_patch(psk))
                        .await
                        .map_err(AppError::from)?;
                }
                let mut config = ConnectByUuidConfig::default();
                config.interface = interface.as_deref();
                self.nm
                    .connect_by_uuid(&uuid, config)
                    .await
                    .map_err(AppError::from)
            }
            // `nmrs::connect_vpn_by_uuid` is deprecated since 3.5.1 and simply
            // delegates to `connect_by_uuid`, which activates saved WireGuard
            // and OpenVPN profiles by UUID.
            Target::Vpn { uuid } => {
                let uuid = uuid.to_string();
                self.nm
                    .connect_by_uuid(&uuid, ConnectByUuidConfig::default())
                    .await
                    .map_err(AppError::from)
            }
        }
    }

    async fn deactivate(&self, target: &Target) -> Result<(), AppError> {
        match target {
            // Never blindly disconnect the interface: an activation that has
            // not switched yet must leave the pre-existing connection alone.
            // Only deactivate an active Wi-Fi connection that matches the
            // attempted SSID (and interface, when known).
            Target::Wifi { .. } | Target::HiddenProfile { .. } => {
                let Some(uuid) = self.active_uuid_for(target).await? else {
                    return Ok(());
                };
                self.nm
                    .disconnect_by_uuid(&uuid.to_string())
                    .await
                    .map_err(AppError::from)
            }
            Target::Profile { uuid, .. }
            | Target::WifiProfile { uuid, .. }
            | Target::Vpn { uuid } => self
                .nm
                .disconnect_by_uuid(&uuid.to_string())
                .await
                .map_err(AppError::from),
        }
    }

    async fn cancel(&self, target: &Target) -> Result<(), AppError> {
        // Aborting the activation task does not cancel the D-Bus request that
        // nmrs may already have sent. NetworkManager can publish the resulting
        // active connection a moment later, so poll briefly instead of
        // concluding from one snapshot that nothing was started.
        let deadline = tokio::time::Instant::now() + CANCEL_GRACE;
        loop {
            if let Some(uuid) = self.active_uuid_for(target).await? {
                return self
                    .nm
                    .disconnect_by_uuid(&uuid.to_string())
                    .await
                    .map_err(AppError::from);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(());
            }
            tokio::time::sleep(CANCEL_POLL_INTERVAL).await;
        }
    }

    async fn set_wifi_enabled(&self, enabled: bool) -> Result<(), AppError> {
        self.nm
            .set_wireless_enabled(enabled)
            .await
            .map_err(AppError::from)
    }

    async fn set_autoconnect(&self, uuid: Uuid, enabled: bool) -> Result<(), AppError> {
        let mut patch = SettingsPatch::default();
        patch.autoconnect = Some(enabled);
        self.nm
            .update_saved_connection(&uuid.to_string(), patch)
            .await
            .map_err(AppError::from)
    }

    async fn rename(&self, uuid: Uuid, name: &str) -> Result<(), AppError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Message("connection name cannot be empty".into()));
        }
        let mut patch = SettingsPatch::default();
        patch.id = Some(name.to_owned());
        self.nm
            .update_saved_connection(&uuid.to_string(), patch)
            .await
            .map_err(AppError::from)
    }

    async fn profile_settings(&self, uuid: Uuid) -> Result<RawSettings, AppError> {
        self.nm
            .get_saved_connection_raw(&uuid.to_string())
            .await
            .map_err(AppError::from)
    }

    async fn import_openvpn(&self, path: &Path) -> Result<Uuid, AppError> {
        use tokio::process::Command;

        let args = import_openvpn_args(path).map_err(|error| {
            AppError::Message(format!("could not resolve {}: {error}", path.display()))
        })?;

        // Arguments are passed as a vector, never through a shell. `LC_ALL=C`
        // keeps nmcli's success line in the format parsed below.
        let mut command = Command::new("/usr/bin/nmcli");
        command.args(args).env("LC_ALL", "C").kill_on_drop(true);

        let output = tokio::time::timeout(IMPORT_TIMEOUT, command.output())
            .await
            .map_err(|_| AppError::Message("nmcli import timed out".into()))?
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    AppError::Message(
                        "nmcli was not found; install NetworkManager's command-line tool".into(),
                    )
                } else {
                    AppError::Message(format!("could not run nmcli: {error}"))
                }
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            return Err(AppError::Message(if stderr.is_empty() {
                "nmcli import failed".into()
            } else {
                stderr.to_owned()
            }));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_nmcli_import_uuid(&stdout).ok_or_else(|| {
            AppError::Message(format!(
                "nmcli did not report a connection UUID: {}",
                stdout.trim()
            ))
        })
    }

    async fn update_profile(&self, uuid: Uuid, mut settings: RawSettings) -> Result<(), AppError> {
        use nmrs::raw::zbus::Proxy;
        use nmrs::raw::zvariant::{DynamicTuple, OwnedObjectPath};

        let connection = self.nm.dbus_connection();

        // Resolve the profile's object path through the Settings interface,
        // then talk to the Settings.Connection object directly. `nmrs` keeps
        // both proxies private, so we rebuild the two calls it makes in
        // `update_saved_connection`, but send our full map instead of a merge.
        let settings_proxy = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )
        .await
        .map_err(profile_dbus_error)?;

        let path: OwnedObjectPath = settings_proxy
            .call("GetConnectionByUuid", &DynamicTuple((uuid.to_string(),)))
            .await
            .map_err(profile_dbus_error)?;

        let proxy = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            path.as_str(),
            "org.freedesktop.NetworkManager.Settings.Connection",
        )
        .await
        .map_err(profile_dbus_error)?;

        let unsaved: bool = proxy
            .get_property("Unsaved")
            .await
            .map_err(profile_dbus_error)?;

        // NetworkManager replaces *all* secrets of a setting when the `Update`
        // map carries any secret for it, so read back the secrets it currently
        // holds and merge in the ones this map leaves out (for example a
        // WireGuard private key when only a peer's preshared key changed).
        // `AgentManager.NoSecrets` means there is nothing to merge; any other
        // error means the read failed, so abort rather than risk an `Update`
        // that wipes the stored secrets.
        for setting in profile::settings_with_secrets(&settings) {
            let request = DynamicTuple((setting.to_owned(),));
            match proxy
                .call::<_, _, RawSettings>("GetSecrets", &request)
                .await
            {
                Ok(current) => {
                    profile::merge_current_secrets(&mut settings, setting, &current);
                }
                Err(error) => {
                    let name = match &error {
                        nmrs::raw::zbus::Error::MethodError(name, _, _) => Some(name.as_str()),
                        _ => None,
                    };
                    if classify_get_secrets_error(name) == GetSecretsError::Other {
                        return Err(AppError::Message(format!(
                            "could not read the stored secrets ({error}); not saving, to avoid losing them"
                        )));
                    }
                }
            }
        }

        let body = DynamicTuple((settings,));
        if unsaved {
            proxy
                .call::<_, _, ()>("UpdateUnsaved", &body)
                .await
                .map_err(profile_dbus_error)?;
        } else {
            proxy
                .call::<_, _, ()>("Update", &body)
                .await
                .map_err(profile_dbus_error)?;
        }
        Ok(())
    }

    async fn add_profile(&self, settings: RawSettings) -> Result<Uuid, AppError> {
        use nmrs::raw::zbus::Proxy;
        use nmrs::raw::zvariant::{DynamicTuple, OwnedObjectPath};

        // The template sets `connection.uuid`; NetworkManager keeps it. The
        // object path is not parsed back into a UUID.
        let uuid = profile::parse(&settings).settings.connection.uuid;
        let connection = self.nm.dbus_connection();

        // Mirror `update_profile`: talk to the Settings object directly, but
        // create a brand-new profile with `AddConnection` instead of replacing
        // one. `nmrs` keeps its settings proxy private, so it is rebuilt here.
        let settings_proxy = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )
        .await
        .map_err(add_dbus_error)?;

        let body = DynamicTuple((settings,));
        let _path: OwnedObjectPath = settings_proxy
            .call("AddConnection", &body)
            .await
            .map_err(add_dbus_error)?;
        Ok(uuid)
    }

    async fn forget(&self, target: &Target) -> Result<(), AppError> {
        match target {
            Target::Wifi { ssid, .. } => self.nm.forget(ssid).await.map_err(AppError::from),
            // Remove only the matched profile, not every profile with this SSID.
            Target::HiddenProfile { uuid, .. }
            | Target::Profile { uuid, .. }
            | Target::WifiProfile { uuid, .. }
            | Target::Vpn { uuid } => self
                .nm
                .delete_saved_connection(&uuid.to_string())
                .await
                .map_err(AppError::from),
        }
    }

    async fn events(&self) -> Result<BackendEvents, AppError> {
        let stream = self.nm.network_events().await.map_err(AppError::from)?;
        Ok(Box::pin(stream.map(|event| {
            if let Err(error) = event {
                tracing::debug!(%error, "network event stream error");
            }
        })))
    }
}

/// How a failed `GetSecrets` call should be treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetSecretsError {
    /// The setting has no stored secrets; there is nothing to merge.
    NothingStored,
    /// Any other failure: abort the save rather than overwrite the secrets.
    Other,
}

/// Classify a `GetSecrets` failure by its D-Bus error name.
///
/// NetworkManager reports a setting with nothing stored as
/// `org.freedesktop.NetworkManager.AgentManager.NoSecrets`. Every other name,
/// including `SettingNotFound` and the absence of a D-Bus error name (a
/// transport failure or timeout), must abort the update.
fn classify_get_secrets_error(name: Option<&str>) -> GetSecretsError {
    match name {
        Some("org.freedesktop.NetworkManager.AgentManager.NoSecrets") => {
            GetSecretsError::NothingStored
        }
        _ => GetSecretsError::Other,
    }
}

/// Map a low-level D-Bus failure from the profile write path to an [`AppError`].
fn profile_dbus_error(error: nmrs::raw::zbus::Error) -> AppError {
    AppError::Backend(format!("profile update failed: {error}"))
}

/// Map a low-level D-Bus failure from the profile create path to an [`AppError`].
fn add_dbus_error(error: nmrs::raw::zbus::Error) -> AppError {
    AppError::Backend(format!("profile create failed: {error}"))
}

/// Extract the UUID from nmcli's
/// `Connection '<id>' (<uuid>) successfully added.` line.
///
/// Returns `None` for an error line or any output in another format.
#[must_use]
pub fn parse_nmcli_import_uuid(output: &str) -> Option<Uuid> {
    output.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("Connection '")?;
        // The id may itself contain quotes or parentheses, so split on the
        // last `' (` and the exact success suffix.
        let (_, rest) = rest.rsplit_once("' (")?;
        let (uuid, _) = rest.split_once(") successfully added.")?;
        Uuid::parse_str(uuid).ok()
    })
}

fn required_secret(secret: Option<&str>) -> Result<String, AppError> {
    secret
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| AppError::Message("a password is required for this network".into()))
}

/// Translate a UI security choice and optional secret into nmrs credentials.
fn wifi_credentials(
    security: SecurityKind,
    secret: Option<&str>,
) -> Result<nmrs::WifiSecurity, AppError> {
    match security {
        SecurityKind::Open => Ok(nmrs::WifiSecurity::Open),
        SecurityKind::Wpa2 | SecurityKind::Wpa2Wpa3 => Ok(nmrs::WifiSecurity::WpaPsk {
            psk: required_secret(secret)?,
        }),
        SecurityKind::Wpa3 => Ok(nmrs::WifiSecurity::Sae {
            psk: required_secret(secret)?,
        }),
        SecurityKind::Enterprise => Err(AppError::Message(
            "802.1X / enterprise Wi-Fi is not supported in v1".into(),
        )),
        SecurityKind::Enterprise192 => Err(AppError::Message(
            "WPA3-Enterprise 192-bit (EAP-TLS) is not supported".into(),
        )),
        SecurityKind::Wep => Err(AppError::Message(
            "WEP networks are not supported in v1".into(),
        )),
        SecurityKind::Owe => Err(AppError::Message(
            "OWE networks are not supported in v1".into(),
        )),
        SecurityKind::Unknown => Err(AppError::Message(
            "this network's security type is unknown or unsupported".into(),
        )),
    }
}

/// Build a settings patch that replaces only the Wi-Fi passphrase.
///
/// `802-11-wireless-security.psk` holds the passphrase for both WPA-PSK and
/// SAE, so this works regardless of the profile's key-management mode. Every
/// other section and key is left untouched by `update_saved_connection`.
fn wifi_psk_patch(psk: &str) -> SettingsPatch {
    use nmrs::raw::zvariant::{OwnedValue, Str};

    let mut entries = HashMap::new();
    entries.insert("psk".to_owned(), OwnedValue::from(Str::from(psk)));
    let mut overlay = HashMap::new();
    overlay.insert("802-11-wireless-security".to_owned(), entries);

    let mut patch = SettingsPatch::default();
    patch.raw_overlay = Some(overlay);
    patch
}

/// Mark an existing Wi-Fi profile as hidden without touching its security.
fn hidden_wifi_patch() -> SettingsPatch {
    use nmrs::raw::zvariant::OwnedValue;

    let mut wireless = HashMap::new();
    wireless.insert("hidden".to_owned(), OwnedValue::from(true));

    let mut overlay = HashMap::new();
    overlay.insert("802-11-wireless".to_owned(), wireless);

    let mut patch = SettingsPatch::default();
    patch.raw_overlay = Some(overlay);
    patch
}

fn saved_kind(profile: &nmrs::SavedConnection) -> SavedKind {
    use nmrs::SettingsSummary;
    match &profile.summary {
        SettingsSummary::Wifi { ssid, security, .. } => {
            // `NM_SETTING_SECRET_FLAG_NOT_SAVED` (0x2) is not exposed through
            // `WifiSecuritySummary`, so read the raw flag for "ask every time".
            let psk_flags = profile
                .get_property(nmrs::models::Property::<u32>::new(
                    "802-11-wireless-security",
                    "psk-flags",
                ))
                .unwrap_or(0);
            SavedKind::Wifi {
                ssid: ssid.clone(),
                // An agent-owned PSK is not stored in the profile;
                // NetworkManager asks a secret agent for it, so a retry must
                // re-activate.
                agent_owned: security
                    .as_ref()
                    .is_some_and(|security| security.psk_agent_owned),
                ask_every_time: psk_flags & 0x2 != 0,
            }
        }
        SettingsSummary::Ethernet { .. } => SavedKind::Ethernet,
        SettingsSummary::Vpn { service_type, .. } => SavedKind::Vpn {
            provider: vpn_provider(service_type),
        },
        SettingsSummary::WireGuard { .. } => SavedKind::Vpn {
            provider: "WireGuard".into(),
        },
        SettingsSummary::Bluetooth { .. } => SavedKind::Other {
            kind: "Bluetooth".into(),
        },
        SettingsSummary::Gsm { .. } => SavedKind::Other {
            kind: "Mobile".into(),
        },
        SettingsSummary::Cdma { .. } => SavedKind::Other {
            kind: "Mobile".into(),
        },
        SettingsSummary::Other { .. } => SavedKind::Other {
            kind: "Other".into(),
        },
        _ => SavedKind::Other {
            kind: "Other".into(),
        },
    }
}

fn vpn_provider(service_type: &str) -> String {
    if service_type.contains("openvpn") {
        "OpenVPN".into()
    } else if service_type.contains("wireguard") {
        "WireGuard".into()
    } else if service_type.is_empty() {
        "VPN".into()
    } else {
        service_type.to_owned()
    }
}

fn device_state(state: &nmrs::DeviceState) -> DeviceState {
    match state {
        nmrs::DeviceState::Unmanaged => DeviceState::Unmanaged,
        nmrs::DeviceState::Unavailable => DeviceState::Unavailable,
        nmrs::DeviceState::Disconnected => DeviceState::Disconnected,
        nmrs::DeviceState::Prepare | nmrs::DeviceState::Config | nmrs::DeviceState::Secondaries => {
            DeviceState::Connecting
        }
        nmrs::DeviceState::NeedAuth => DeviceState::NeedAuth,
        nmrs::DeviceState::IpConfig | nmrs::DeviceState::IpCheck => DeviceState::IpConfig,
        nmrs::DeviceState::Activated => DeviceState::Activated,
        nmrs::DeviceState::Deactivating => DeviceState::Disconnecting,
        nmrs::DeviceState::Failed => DeviceState::Failed,
        _ => DeviceState::Unknown,
    }
}

fn active_connection_uuid(connection: &ActiveConnection) -> Option<Uuid> {
    let raw = match connection {
        ActiveConnection::Wired(wired) => &wired.uuid,
        ActiveConnection::Wifi(wifi) => &wifi.uuid,
        ActiveConnection::Vpn(vpn) => &vpn.uuid,
        ActiveConnection::Other(other) => &other.uuid,
        _ => return None,
    };
    parse_active_uuid(raw)
}

/// Parse an active connection UUID, skipping malformed values instead of
/// inventing the nil UUID (which would otherwise be passed to
/// `disconnect_by_uuid`).
fn parse_active_uuid(raw: &str) -> Option<Uuid> {
    Uuid::parse_str(raw).ok()
}

/// Whether an active Wi-Fi connection corresponds to the target of an
/// activation attempt.
fn wifi_target_matches(
    target_ssid: &str,
    target_interface: Option<&str>,
    active_ssid: &str,
    active_interface: Option<&str>,
) -> bool {
    active_ssid == target_ssid
        && target_interface.is_none_or(|interface| active_interface == Some(interface))
}

fn active_connection_name(connection: &ActiveConnection) -> Option<&str> {
    match connection {
        ActiveConnection::Wired(wired) => Some(wired.id.as_str()),
        ActiveConnection::Wifi(wifi) => Some(wifi.ssid.as_str()),
        ActiveConnection::Vpn(vpn) => Some(vpn.id.as_str()),
        ActiveConnection::Other(other) => Some(other.id.as_str()),
        _ => None,
    }
}

fn active_connection_interface(connection: &ActiveConnection) -> Option<&str> {
    match connection {
        ActiveConnection::Wired(wired) => wired.interface.as_deref(),
        ActiveConnection::Wifi(wifi) => wifi.interface.as_deref(),
        ActiveConnection::Vpn(vpn) => vpn.interface.as_deref(),
        ActiveConnection::Other(other) => other.interface.as_deref(),
        _ => None,
    }
}

fn active_connection_ip4(connection: &ActiveConnection) -> Option<&str> {
    match connection {
        ActiveConnection::Wired(wired) => wired.ip4_address.as_deref(),
        ActiveConnection::Wifi(wifi) => wifi.ip4_address.as_deref(),
        ActiveConnection::Vpn(vpn) => vpn.ip4_address.as_deref(),
        ActiveConnection::Other(other) => other.ip4_address.as_deref(),
        _ => None,
    }
}

fn active_connection_ip6(connection: &ActiveConnection) -> Option<&str> {
    match connection {
        ActiveConnection::Wired(wired) => wired.ip6_address.as_deref(),
        ActiveConnection::Wifi(wifi) => wifi.ip6_address.as_deref(),
        ActiveConnection::Vpn(vpn) => vpn.ip6_address.as_deref(),
        ActiveConnection::Other(other) => other.ip6_address.as_deref(),
        _ => None,
    }
}

fn active_connection_speed(connection: &ActiveConnection) -> Option<u32> {
    match connection {
        ActiveConnection::Wired(wired) => wired.speed_mbps,
        _ => None,
    }
}

fn active_link(connection: &ActiveConnection) -> ActiveLink {
    match connection {
        ActiveConnection::Wifi(wifi) => ActiveLink {
            name: wifi.ssid.clone(),
            kind: DeviceKind::Wifi,
            interface: wifi.interface.clone(),
            ip4: wifi.ip4_address.clone(),
            ip6: wifi.ip6_address.clone(),
            speed_mbps: None,
            signal: wifi.strength,
        },
        ActiveConnection::Wired(wired) => ActiveLink {
            name: wired.id.clone(),
            kind: DeviceKind::Ethernet,
            interface: wired.interface.clone(),
            ip4: wired.ip4_address.clone(),
            ip6: wired.ip6_address.clone(),
            speed_mbps: wired.speed_mbps,
            signal: None,
        },
        ActiveConnection::Vpn(vpn) => ActiveLink {
            name: vpn.id.clone(),
            kind: DeviceKind::Vpn,
            interface: vpn.interface.clone(),
            ip4: vpn.ip4_address.clone(),
            ip6: vpn.ip6_address.clone(),
            speed_mbps: None,
            signal: None,
        },
        ActiveConnection::Other(other) => ActiveLink {
            name: other.id.clone(),
            kind: DeviceKind::Other,
            interface: other.interface.clone(),
            ip4: other.ip4_address.clone(),
            ip6: other.ip6_address.clone(),
            speed_mbps: None,
            signal: None,
        },
        _ => ActiveLink {
            name: "unknown".into(),
            kind: DeviceKind::Other,
            interface: None,
            ip4: None,
            ip6: None,
            speed_mbps: None,
            signal: None,
        },
    }
}

#[allow(dead_code)]
fn _assert_error_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ConnectionError>();
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, path::Path};

    use super::{
        GetSecretsError, classify_get_secrets_error, hidden_wifi_patch, import_openvpn_args,
        parse_active_uuid, wifi_psk_patch, wifi_target_matches,
    };

    #[test]
    fn openvpn_import_arguments_are_temporary_and_keep_the_path() {
        let args = import_openvpn_args(Path::new("/tmp/my vpn.ovpn")).expect("absolute path");
        assert_eq!(
            args,
            vec![
                OsString::from("connection"),
                OsString::from("import"),
                OsString::from("--temporary"),
                OsString::from("type"),
                OsString::from("openvpn"),
                OsString::from("file"),
                OsString::from("/tmp/my vpn.ovpn"),
            ]
        );
    }

    #[test]
    fn openvpn_import_arguments_make_a_dash_path_absolute() {
        let args = import_openvpn_args(Path::new("-dash.ovpn")).expect("relative path");
        let expected = std::env::current_dir()
            .expect("current directory")
            .join("-dash.ovpn")
            .into_os_string();
        assert_eq!(args.last(), Some(&expected));
        assert!(
            !args
                .last()
                .expect("path argument")
                .to_string_lossy()
                .starts_with('-')
        );
    }

    #[test]
    fn only_no_secrets_is_treated_as_nothing_to_merge() {
        assert_eq!(
            classify_get_secrets_error(Some(
                "org.freedesktop.NetworkManager.AgentManager.NoSecrets"
            )),
            GetSecretsError::NothingStored
        );
        assert_eq!(
            classify_get_secrets_error(Some(
                "org.freedesktop.NetworkManager.Settings.Connection.SettingNotFound"
            )),
            GetSecretsError::Other
        );
        assert_eq!(
            classify_get_secrets_error(Some("org.freedesktop.PolicyKit1.Error.NotAuthorized")),
            GetSecretsError::Other
        );
        assert_eq!(classify_get_secrets_error(None), GetSecretsError::Other);
    }

    #[test]
    fn hidden_patch_only_flips_the_flag() {
        let patch = hidden_wifi_patch();
        let overlay = patch.raw_overlay.expect("overlay present");
        assert_eq!(overlay.len(), 1);
        assert!(overlay["802-11-wireless"].contains_key("hidden"));
        assert!(!overlay.contains_key("802-11-wireless-security"));
        assert!(patch.id.is_none());
        assert!(patch.autoconnect_priority.is_none());
    }

    #[test]
    fn malformed_active_uuids_are_skipped() {
        assert!(parse_active_uuid("not-a-uuid").is_none());
        assert!(parse_active_uuid("").is_none());
        assert!(parse_active_uuid("00000000-0000-0000-0000-000000000000").is_some());
    }

    #[test]
    fn psk_patch_only_replaces_the_secret() {
        let patch = wifi_psk_patch("new-secret");
        let overlay = patch.raw_overlay.expect("overlay present");
        assert_eq!(overlay.len(), 1);
        let security = &overlay["802-11-wireless-security"];
        assert_eq!(security.len(), 1);
        assert!(security.contains_key("psk"));

        // All the settings the rebuild path used to clobber stay untouched.
        assert!(patch.autoconnect.is_none());
        assert!(patch.autoconnect_priority.is_none());
        assert!(patch.id.is_none());
        assert!(patch.interface_name.is_none());
    }

    #[test]
    fn cancel_matches_only_the_attempted_wifi() {
        // Still on the old network: leave it alone.
        assert!(!wifi_target_matches(
            "new-net",
            Some("wlan0"),
            "old-net",
            Some("wlan0")
        ));
        // The attempted network is now active: deactivate it.
        assert!(wifi_target_matches(
            "new-net",
            Some("wlan0"),
            "new-net",
            Some("wlan0")
        ));
        // Same SSID on a different radio must not match.
        assert!(!wifi_target_matches(
            "new-net",
            Some("wlan0"),
            "new-net",
            Some("wlan1")
        ));
        // No interface constraint matches the SSID anywhere.
        assert!(wifi_target_matches("new-net", None, "new-net", None));
    }
}
