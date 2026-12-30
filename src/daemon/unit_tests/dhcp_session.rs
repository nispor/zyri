// SPDX-License-Identifier: Apache-2.0

use zyri::{
    Dhcp4Config, Interface, InterfaceIpv4, InterfaceKind, LinkSelector,
    WifiConfig, WifiState,
};

use super::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, dhcp4_network_key,
    dhcp4_profile_generation, dhcp4_session_identity, link_down_selector,
};
use crate::test_support::{interface, live_interface};

fn link(name: &str, _incarnation: u64) -> Interface {
    let mut link = live_interface(7, name, InterfaceKind::Wifi, true);
    let base = link.base_mut();
    base.mac_address = Some("02:00:00:00:00:07".to_owned());
    base.permanent_mac_address = Some("02:00:00:00:00:07".to_owned());
    base.sysfs_path = Some("/sys/devices/pci0/net/wlan0".to_owned());
    if let Interface::WifiPhy(wifi) = &mut link {
        wifi.wifi = Some(WifiConfig {
            ssid: "example".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    link
}

fn profile() -> Interface {
    interface(
        "wifi",
        LinkSelector::Name("wlan0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        Some(Dhcp4Config::default()),
        None,
    )
}

fn identity() -> Dhcp4SessionIdentity {
    dhcp4_session_identity(&profile(), &link("wlan0", 10)).expect("identity")
}

#[test]
fn same_ssid_roam_keeps_the_generation_and_bssid_is_not_in_the_key() {
    let first_link = link("wlan0", 10);
    let mut roaming_link = first_link.clone();
    roaming_link.base_mut().sysfs_path =
        Some("/sys/devices/pci0/net/wlan0-roamed".to_owned());
    let mut tracker = Dhcp4GenerationTracker::new();
    let first = tracker.select(identity());
    let roaming = tracker.select(
        dhcp4_session_identity(&profile(), &roaming_link)
            .expect("roaming identity"),
    );
    assert!(!roaming.changed);
    assert_eq!(roaming.generation, first.generation);
}

#[test]
fn changed_network_key_retires_old_results_without_release() {
    let first_identity = identity();
    let mut tracker = Dhcp4GenerationTracker::new();
    let first = tracker.select(first_identity.clone());
    let mut changed_link = link("wlan0", 10);
    if let Interface::WifiPhy(wifi) = &mut changed_link {
        wifi.wifi.as_mut().expect("wifi").ssid = "other".to_owned();
    }
    let changed_identity = dhcp4_session_identity(&profile(), &changed_link)
        .expect("changed identity");
    let changed = tracker.select(changed_identity.clone());

    assert!(changed.changed);
    assert!(!changed.release_previous);
    assert_ne!(changed.generation, first.generation);
    assert!(!tracker.accepts(&first_identity, first.generation));
    assert!(tracker.accepts(&changed_identity, changed.generation));
}

#[test]
fn invalidation_rejects_workers_while_retaining_cleanup_identity() {
    let current = identity();
    let mut tracker = Dhcp4GenerationTracker::new();
    let selected = tracker.select(current.clone());
    let cleanup_generation =
        tracker.invalidate(&current.profile).expect("invalidation");
    assert_ne!(cleanup_generation, selected.generation);
    assert!(!tracker.accepts(&current, selected.generation));
    assert!(tracker.accepts(&current, cleanup_generation));
}

#[test]
fn unauthorized_phy_and_wifi_without_key_are_gated() {
    let observed = live_interface(7, "wlan0", InterfaceKind::Wifi, true);
    assert!(dhcp4_session_identity(&profile(), &observed).is_err());

    let observed = link("wlan0", 10);
    assert!(dhcp4_session_identity(&profile(), &observed).is_ok());
}

#[test]
fn wired_key_survives_incarnation_and_profile_generation_tracks_config() {
    let mut observed = live_interface(7, "eth0", InterfaceKind::Ethernet, true);
    observed.base_mut().permanent_mac_address =
        Some("02:00:00:00:00:07".to_owned());
    let first = dhcp4_network_key(&observed).expect("first key");
    observed.base_mut().ifindex = 99;
    assert_eq!(dhcp4_network_key(&observed).expect("same key"), first);

    let mut changed = profile();
    changed.base_mut().ipv4 = Some(InterfaceIpv4 {
        enabled: Some(true),
        dhcp: Some(true),
        auto_route_metric: Some(42),
        ..InterfaceIpv4::default()
    });
    assert_ne!(
        dhcp4_profile_generation(&profile()),
        dhcp4_profile_generation(&changed)
    );
}

#[test]
fn link_down_selector_tracks_identity_across_rename() {
    let mut interface =
        live_interface(7, "eth0", InterfaceKind::Ethernet, true);
    interface.base_mut().mac_address = Some("02:00:00:00:00:07".to_owned());
    interface.base_mut().permanent_mac_address =
        Some("02:00:00:00:00:07".to_owned());
    let selector = link_down_selector(&interface);
    assert_eq!(
        selector,
        LinkSelector::PermanentMac("02:00:00:00:00:07".to_owned())
    );

    let mut renamed = interface.clone();
    renamed.base_mut().name = "usbc".to_owned();
    assert!(selector.matches(&renamed));
    assert!(!LinkSelector::Name("eth0".to_owned()).matches(&renamed));
}

#[test]
fn link_down_selector_falls_back_to_sysfs_then_name() {
    let mut interface = live_interface(7, "veth0", InterfaceKind::Veth, true);
    interface.base_mut().permanent_mac_address = None;
    interface.base_mut().mac_address = None;
    interface.base_mut().sysfs_path =
        Some("/sys/devices/virtual/net/veth0".to_owned());
    assert_eq!(
        link_down_selector(&interface),
        LinkSelector::SysfsPath("/sys/devices/virtual/net/veth0".to_owned())
    );

    interface.base_mut().sysfs_path = None;
    assert_eq!(
        link_down_selector(&interface),
        LinkSelector::Name("veth0".to_owned())
    );
}
