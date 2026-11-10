//! Shared snapshot data, indexed by the views.

use uuid::Uuid;

use crate::nm::{
    ActiveLink, Connectivity, Device, DeviceKind, Radios, SavedKind, SavedProfile, Snapshot,
    VpnProfile, WifiNetwork,
};
use crate::state::nav::Tab;

#[derive(Debug, Clone, Default)]
pub struct NetworkData {
    pub devices: Vec<Device>,
    pub networks: Vec<WifiNetwork>,
    pub saved: Vec<SavedProfile>,
    pub vpns: Vec<VpnProfile>,
    pub radios: Radios,
    pub connectivity: Connectivity,
    pub active: Option<ActiveLink>,
}

impl NetworkData {
    #[must_use]
    pub fn from_snapshot(snapshot: Snapshot) -> Self {
        let mut data = Self {
            devices: snapshot.devices,
            networks: snapshot.networks,
            saved: snapshot.saved,
            vpns: snapshot.vpns,
            radios: snapshot.radios,
            connectivity: snapshot.connectivity,
            active: snapshot.active,
        };
        data.sort();
        data
    }

    fn sort(&mut self) {
        self.devices.sort_by(|a, b| {
            device_rank(a.kind)
                .cmp(&device_rank(b.kind))
                .then_with(|| b.state.is_connected().cmp(&a.state.is_connected()))
                .then_with(|| a.interface.cmp(&b.interface))
        });
        self.networks.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.saved.cmp(&a.saved))
                .then_with(|| b.signal.cmp(&a.signal))
                .then_with(|| a.ssid.cmp(&b.ssid))
        });
        self.saved.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.id.to_lowercase().cmp(&b.id.to_lowercase()))
        });
        self.vpns.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| a.id.to_lowercase().cmp(&b.id.to_lowercase()))
        });
    }

    /// Number of rows in a tab's main list before filtering.
    #[must_use]
    pub fn tab_len(&self, tab: Tab) -> usize {
        match tab {
            Tab::Wifi => self.networks.len(),
            Tab::Ethernet => self
                .devices
                .iter()
                .filter(|device| device.kind == DeviceKind::Ethernet)
                .count(),
            Tab::Vpn => self.vpns.len(),
            Tab::Saved => self.saved.len(),
        }
    }

    /// Wired devices for the Ethernet tab.
    #[must_use]
    pub fn ethernet_devices(&self) -> Vec<&Device> {
        self.devices
            .iter()
            .filter(|device| device.kind == DeviceKind::Ethernet)
            .collect()
    }

    #[must_use]
    pub fn wifi_devices(&self) -> Vec<&Device> {
        self.devices
            .iter()
            .filter(|device| device.kind == DeviceKind::Wifi)
            .collect()
    }

    #[must_use]
    pub fn find_saved_uuid(&self, uuid: Uuid) -> Option<&SavedProfile> {
        self.saved.iter().find(|profile| profile.uuid == uuid)
    }

    #[must_use]
    pub fn find_saved_id(&self, id: &str) -> Option<&SavedProfile> {
        self.saved.iter().find(|profile| profile.id == id)
    }

    /// Find the saved Wi-Fi profile matching an SSID, preferring one bound to
    /// the same interface.
    #[must_use]
    pub fn saved_wifi_profile(&self, ssid: &str, interface: Option<&str>) -> Option<&SavedProfile> {
        let matches = |profile: &&SavedProfile| match &profile.kind {
            SavedKind::Wifi {
                ssid: saved_ssid, ..
            } => saved_ssid == ssid,
            _ => false,
        };
        self.saved
            .iter()
            .filter(matches)
            .find(|profile| {
                interface.is_some_and(|interface| profile.interface.as_deref() == Some(interface))
            })
            .or_else(|| self.saved.iter().find(matches))
    }

    /// Find the saved Ethernet profile for an interface, falling back to any
    /// Ethernet profile.
    #[must_use]
    pub fn saved_ethernet_profile(&self, interface: &str) -> Option<&SavedProfile> {
        let candidates = self
            .saved
            .iter()
            .filter(|profile| matches!(profile.kind, SavedKind::Ethernet));
        candidates
            .clone()
            .find(|profile| profile.interface.as_deref() == Some(interface))
            .or_else(|| candidates.into_iter().next())
    }

    /// Device by interface name.
    #[must_use]
    pub fn device_by_interface(&self, interface: &str) -> Option<&Device> {
        self.devices
            .iter()
            .find(|device| device.interface == interface)
    }
}

fn device_rank(kind: DeviceKind) -> u8 {
    match kind {
        DeviceKind::Wifi => 0,
        DeviceKind::Ethernet => 1,
        DeviceKind::Vpn => 2,
        DeviceKind::Other => 3,
    }
}
