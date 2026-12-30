// SPDX-License-Identifier: Apache-2.0

use std::cmp::Reverse;

use shuli_wifi::{WifiConfig, WifiNetworkConfig};
use zyri::{WifiProfile, parse_mac_address};

use crate::wifi::state::WifiInterfaceConfig;

/// Converts one Zyri Wi-Fi interface policy into shuli's runtime config.
///
/// Networks are ordered by descending configured priority. Every network in
/// the highest configured priority group is marked preferred so shuli chooses
/// it ahead of lower-priority SSIDs while still selecting the strongest BSS
/// within that group.
pub fn shuli_config(config: &WifiInterfaceConfig) -> Option<WifiConfig> {
    if !config.active() {
        return None;
    }
    let highest_priority = config
        .networks
        .iter()
        .map(|network| network.priority)
        .max()
        .unwrap_or(0);
    let mut networks = config.networks.clone();
    networks.sort_by_key(|network| {
        (Reverse(network.priority), network.ssid.clone())
    });

    let mut wifi = WifiConfig::new(&config.interface);
    for profile in networks {
        let mut network = WifiNetworkConfig::new(&profile.ssid);
        if let Some(password) = profile.password.as_deref() {
            network.set_password(password);
        }
        if let Some(bssid) = profile.bssid.as_deref() {
            network.set_bssid(parse_mac_address(bssid).ok());
        }
        network.set_hidden(profile.hidden);
        network.set_preferred(profile.priority == highest_priority);
        network.roaming = profile.roaming;
        network.roaming_threshold = profile.roaming_threshold_dbm;
        wifi.networks.push(network);
    }
    Some(wifi)
}

/// Returns the highest-priority network for diagnostics and status.
pub fn highest_priority_network(
    networks: &[WifiProfile],
) -> Option<&WifiProfile> {
    networks.iter().max_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| right.ssid.cmp(&left.ssid))
    })
}

#[cfg(test)]
#[path = "../unit_tests/wifi/config.rs"]
mod tests;
