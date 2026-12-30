// SPDX-License-Identifier: Apache-2.0

use zyri::{WifiProfile, WifiSecurity};

use super::{highest_priority_network, shuli_config};
use crate::wifi::state::WifiInterfaceConfig;

fn network(ssid: &str, priority: u32, hidden: bool) -> WifiProfile {
    WifiProfile {
        ssid: ssid.to_owned(),
        security: WifiSecurity::Wpa3Psk,
        password: Some("correct horse".to_owned()),
        priority,
        bssid: (ssid == "Pinned").then(|| "02:00:00:00:00:aa".to_owned()),
        hidden,
        roaming: true,
        roaming_threshold_dbm: -67,
    }
}

#[test]
fn priority_order_hidden_and_pin_are_forwarded_to_shuli() {
    let config = WifiInterfaceConfig {
        profile: "wlan".to_owned(),
        interface: "wlan0".to_owned(),
        enabled: true,
        networks: vec![
            network("Guest", 1, false),
            network("Pinned", 10, true),
            network("Home", 10, false),
        ],
    };
    let wifi = shuli_config(&config).expect("active shuli config");
    assert_eq!(wifi.iface_name, "wlan0");
    assert_eq!(
        wifi.networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        vec!["Home", "Pinned", "Guest"]
    );
    assert!(wifi.networks[0].preferred);
    assert!(wifi.networks[1].preferred);
    assert!(!wifi.networks[2].preferred);
    assert!(wifi.networks[1].hidden);
    assert_eq!(
        wifi.networks[1].bssid,
        Some([0x02, 0x00, 0x00, 0x00, 0x00, 0xaa])
    );
    assert_eq!(wifi.networks[0].roaming_threshold, -67);
    assert_eq!(
        highest_priority_network(&config.networks)
            .expect("highest priority")
            .ssid,
        "Home"
    );
}

#[test]
fn disabled_or_empty_policy_does_not_create_a_shuli_client() {
    let mut config = WifiInterfaceConfig {
        profile: "wlan".to_owned(),
        interface: "wlan0".to_owned(),
        enabled: true,
        networks: vec![network("Home", 1, false)],
    };
    assert!(shuli_config(&config).is_some());
    config.enabled = false;
    assert!(shuli_config(&config).is_none());
    config.enabled = true;
    config.networks.clear();
    assert!(shuli_config(&config).is_none());
}
