// SPDX-License-Identifier: Apache-2.0

use crate::{
    InterfaceKind, InterfaceType, IpPrefix, LinkSelector, MergedNetworkState,
    NetworkState, NipartInterface,
    tests::support::{interface, live_interface, running_state, state},
};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
const PRESHARED_KEY: &str = "TqIkTsTSxWJ1vSnhUW2oXFAtB5l9hRFWdgn2BrKX3ik=";

fn snapshot() -> NetworkState {
    running_state(vec![live_interface(
        7,
        "eth0",
        InterfaceKind::Ethernet,
        true,
    )])
}

fn desired() -> NetworkState {
    state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            false,
            None,
            None,
            vec![IpPrefix::new("192.0.2.10".parse().unwrap(), 24).unwrap()],
            None,
            None,
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

#[test]
fn ipv4_forwarding_merges_partially_and_ignores_disabled_enable() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "lan",
            "type": "ethernet",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "forwarding": true
            }
        }]
    }))
    .expect("saved forwarding state");
    let fragment: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "lan",
            "type": "ethernet",
            "state": "up",
            "mtu": 1400
        }]
    }))
    .expect("partial forwarding fragment");
    let merged = MergedNetworkState::new(fragment, snapshot(), Some(saved))
        .expect("merged partial forwarding");
    assert_eq!(
        merged
            .gen_state_for_save()
            .profile("lan")
            .and_then(|interface| interface.base().ipv4.as_ref())
            .and_then(|ipv4| ipv4.forwarding),
        Some(true)
    );

    let disabled: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "type": "ethernet",
            "state": "up",
            "ipv4": {
                "enabled": false,
                "forwarding": true
            }
        }]
    }))
    .expect("disabled IPv4 forwarding state");
    let merged = MergedNetworkState::new(disabled, snapshot(), None)
        .expect("merged disabled forwarding");
    assert_eq!(
        merged
            .gen_state_for_save()
            .profile("eth0")
            .and_then(|interface| interface.base().ipv4.as_ref())
            .and_then(|ipv4| ipv4.forwarding),
        None
    );
}

#[test]
fn mac_identified_desired_matches_current_mac_when_permanent_differs() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "uplink",
            "type": "ethernet",
            "identifier": "mac-address",
            "mac-address": "02:00:00:00:00:AA",
            "state": "up"
        }]
    }))
    .expect("desired MAC-identified state");
    let mut current = live_interface(7, "eth9", InterfaceKind::Ethernet, true);
    current.base_mut().mac_address = Some("02:00:00:00:00:aa".to_owned());
    current.base_mut().permanent_mac_address =
        Some("02:00:00:00:00:bb".to_owned());
    let observed = running_state(vec![current]);
    let merged =
        MergedNetworkState::new(desired, observed, None).expect("merged");
    let entry = merged.ifaces.get("uplink").expect("desired profile");
    assert!(
        entry.current.is_some(),
        "current link must match by current MAC"
    );
}

#[test]
fn unchanged_state_has_no_for_apply_view() {
    let desired = desired();
    let merged =
        MergedNetworkState::new(desired.clone(), desired.clone(), None)
            .expect("merged state");

    let iface = merged.ifaces.get("lan").expect("merged interface");
    assert!(iface.for_apply.is_none());
    assert!(iface.for_verify.is_some());
    assert!(iface.for_save.is_some());
    assert!(merged.gen_state_for_apply().is_empty());
    assert!(merged.gen_diff().is_empty());
    assert!(merged.plan().expect("plan").is_empty());
}

#[test]
fn changed_interface_is_discovered_from_observed_current_state() {
    let merged = MergedNetworkState::from_observed(desired(), None, snapshot())
        .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("merged interface");
    let for_apply = iface.for_apply.as_ref().expect("for_apply");
    assert_eq!(for_apply.name(), "eth0");
    assert_eq!(
        for_apply.addresses(),
        vec![IpPrefix::new("192.0.2.10".parse().unwrap(), 24).unwrap()]
    );

    let apply = merged.gen_state_for_apply();
    assert_eq!(
        apply
            .profile("lan")
            .expect("apply profile")
            .addresses()
            .len(),
        1
    );
    let plan = merged.plan().expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                crate::NetworkOperation::AddAddress(_)
            )
        })
    }));
}

#[test]
fn for_save_merges_previous_saved_properties() {
    let mut desired = desired();
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let mut saved_iface = desired.profile("lan").expect("lan").clone();
    saved_iface.base_mut().description = Some("saved description".to_owned());
    let mut saved = NetworkState::from_interfaces(vec![saved_iface]);
    saved.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1400);

    let merged = MergedNetworkState::new(desired, snapshot(), Some(saved))
        .expect("merged state");
    let saved_iface = merged
        .ifaces
        .get("lan")
        .and_then(|iface| iface.for_save.as_ref())
        .expect("for_save");
    assert_eq!(
        saved_iface.base().description.as_deref(),
        Some("saved description")
    );
    assert_eq!(saved_iface.base().mtu, Some(1500));
}

#[test]
fn admin_state_change_is_a_real_for_apply_change() {
    let desired = desired();
    let mut current = desired.profile("lan").expect("lan").clone();
    current.base_mut().state = crate::InterfaceState::Down;
    let merged = crate::MergedInterface::new(
        Some(desired.profile("lan").expect("lan").clone()),
        Some(current),
        None,
    )
    .expect("merged interface");
    assert_eq!(
        merged.for_apply.expect("for_apply").base().state,
        crate::InterfaceState::Up
    );
}

#[test]
fn save_only_interface_has_no_apply_or_verify_view() {
    let mut desired = desired();
    desired.interfaces.get_mut("lan").unwrap().base_mut().state =
        crate::InterfaceState::Ignore;
    let merged = MergedNetworkState::new(desired, NetworkState::empty(), None)
        .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("interface");
    assert!(iface.for_apply.is_none());
    assert!(iface.for_verify.is_none());
    assert!(iface.for_save.is_some());
}

#[test]
fn hidden_wifi_password_preserves_saved_for_save_value() {
    let saved = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Home",
            "password": "correct horse battery staple"
        }
    }))
    .expect("saved Wi-Fi interface");
    let desired = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Home",
            "password": crate::HIDE_SECRET_STR
        }
    }))
    .expect("desired Wi-Fi interface");
    let merged = crate::MergedInterface::new(Some(desired), None, Some(saved))
        .expect("merged interface");
    let for_save = merged.for_save.expect("for_save interface");
    assert_eq!(
        for_save.wifi().and_then(|wifi| wifi.password.as_deref()),
        Some("correct horse battery staple")
    );
}

#[test]
fn wifi_cfg_with_the_phy_profile_id_is_not_duplicated() {
    let saved: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "profile-name": "Home",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "permanent-mac-address": "02:00:00:00:00:01",
                "state": "up"
            },
            {
                "name": "Home",
                "profile-name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Home",
                    "password": "12345678",
                    "base-iface": "Home"
                }
            }
        ]
    }))
    .expect("saved Wi-Fi state");
    let observed = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    let merged = MergedNetworkState::new(saved.clone(), observed, Some(saved))
        .expect("merged state");
    let durable = merged.gen_state_for_save();
    assert_eq!(
        durable
            .interfaces
            .iter()
            .filter(|interface| interface.iface_type() == InterfaceType::WifiCfg)
            .count(),
        1,
        "{durable:#?}"
    );
}

#[test]
fn changed_wifi_ssid_does_not_inherit_saved_credentials() {
    let saved = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Home",
            "bssid": "02:00:00:00:00:01",
            "password": "correct horse battery staple"
        }
    }))
    .expect("saved Wi-Fi interface");
    let desired = serde_json::from_value(serde_json::json!({
        "name": "wlan0",
        "type": "wifi-phy",
        "state": "up",
        "wifi": {
            "ssid": "Guest"
        }
    }))
    .expect("desired Wi-Fi interface");
    let merged = crate::MergedInterface::new(Some(desired), None, Some(saved))
        .expect("merged interface");
    let wifi = merged
        .for_save
        .expect("for_save interface")
        .wifi()
        .cloned()
        .expect("merged Wi-Fi configuration");
    assert_eq!(wifi.ssid, "Guest");
    assert_eq!(wifi.password, None);
    assert_eq!(wifi.bssid, None);
}

#[test]
fn changed_mtu_keeps_full_ip_config_in_for_apply() {
    let mut desired = desired();
    let mut current = desired.clone();
    current.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1400);
    desired.interfaces.get_mut("lan").unwrap().base_mut().mtu = Some(1500);
    let merged =
        MergedNetworkState::new(desired, current, None).expect("merged state");
    let for_apply = merged
        .ifaces
        .get("lan")
        .and_then(|iface| iface.for_apply.as_ref())
        .expect("for_apply");
    assert_eq!(for_apply.base().mtu, Some(1500));
    assert_eq!(for_apply.addresses().len(), 1);
}

#[test]
fn observed_static_address_is_already_satisfied() {
    let mut desired = desired();
    let interface = desired.interfaces.get_mut("lan").unwrap();
    interface.base_mut().auto_connect = None;
    interface.base_mut().ipv6 = Some(crate::InterfaceIpv6 {
        enabled: Some(false),
        ..crate::InterfaceIpv6::default()
    });
    let mut observed = snapshot();
    let interface = observed.interfaces.get_mut("eth0").expect("eth0");
    interface.base_mut().ipv4 = Some(crate::InterfaceIpv4 {
        enabled: Some(true),
        addresses: Some(vec![crate::InterfaceIpAddr {
            ip: "192.0.2.10".parse().unwrap(),
            prefix_length: 24,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..crate::InterfaceIpv4::default()
    });
    let merged = MergedNetworkState::from_observed(desired, None, observed)
        .expect("merged state");
    let iface = merged.ifaces.get("lan").expect("interface");
    assert!(
        iface.for_apply.is_none(),
        "unexpected for_apply: {:#?}",
        iface.for_apply
    );
    assert!(merged.gen_state_for_apply().is_empty());
}

#[test]
fn userspace_wifi_profiles_are_kept_in_generated_states() {
    let mut desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "Home",
            "type": "wifi-cfg",
            "state": "up",
            "wifi": {
                "ssid": "Home",
                "base-iface": "wlan0"
            }
        }]
    }))
    .expect("wifi state");
    let observed = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    desired.materialize_wifi_profiles(Some(&observed));
    let merged =
        MergedNetworkState::new(desired.clone(), observed.clone(), None)
            .expect("merged wifi state");

    assert!(
        merged
            .gen_state_for_apply()
            .interfaces
            .wifi_cfg("Home")
            .is_some()
    );
    let saved = merged.gen_state_for_save();
    assert!(saved.interfaces.wifi_cfg("Home").is_some());

    let repeated = MergedNetworkState::new(desired, observed, Some(saved))
        .expect("repeated wifi state");
    assert!(
        repeated
            .ifaces
            .get("Home")
            .expect("wifi profile")
            .for_apply
            .is_none()
    );
    assert!(repeated.gen_state_for_apply().is_empty());
}

#[test]
fn adding_a_wifi_cfg_after_another_was_saved_keeps_the_phy_profile() {
    let mut desired: crate::NetworkState =
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "interfaces": [
                {
                    "name": "Fallback",
                    "type": "wifi-cfg",
                    "state": "absent",
                    "wifi": {
                        "ssid": "Fallback",
                        "base-iface": "wlan0"
                    }
                },
                {
                    "name": "Priority",
                    "type": "wifi-cfg",
                    "state": "up",
                    "auto-connect": true,
                    "wifi": {
                        "ssid": "Priority",
                        "password": "12345678",
                        "base-iface": "wlan0"
                    }
                }
            ]
        }))
        .expect("desired state");
    let observed = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    let saved: crate::NetworkState =
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "interfaces": [
                {
                    "name": "Fallback",
                    "type": "wifi-cfg",
                    "state": "up",
                    "auto-connect": true,
                    "wifi": {
                        "ssid": "Fallback",
                        "base-iface": "wlan0"
                    }
                },
                {
                    "name": "wlan0",
                    "type": "wifi-phy",
                    "kernel-iface-name": "wlan0",
                    "profile-name": "wlan0",
                    "identifier": "mac-address",
                    "state": "up",
                    "auto-connect": true,
                    "permanent-mac-address": "02:00:00:00:00:01"
                }
            ]
        }))
        .expect("saved state");
    desired.materialize_wifi_profiles(Some(&observed));
    let merged = MergedNetworkState::new(desired, observed, Some(saved))
        .expect("merged state");
    let saved = merged.gen_state_for_save();
    assert!(saved.profile("wlan0").is_some(), "{saved:#?}");
    assert!(saved.interfaces.wifi_cfg("Priority").is_some());
}

#[test]
fn unbound_wifi_cfg_aux_state_includes_its_current_phy() {
    let mut desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "Zyri-Pin",
            "type": "wifi-cfg",
            "state": "up",
            "auto-connect": true,
            "wifi": {
                "ssid": "Zyri-Pin",
                "base-iface": "wlan0"
            }
        }]
    }))
    .expect("wifi cfg state");
    let current = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    desired.materialize_wifi_profiles(Some(&current));
    let merged = MergedNetworkState::new(desired, current, None)
        .expect("merged wifi state");
    let aux = merged.gen_aux_state();
    assert!(
        aux.desired.profile("wlan0").is_some(),
        "aux state is missing wlan0: {aux:#?}"
    );
    aux.desired.validate().expect("aux state must validate");
}

fn wireguard_desired(mtu: u64) -> crate::Interface {
    serde_json::from_value(serde_json::json!({
        "name": "wg0",
        "profile-name": "wg-manual",
        "type": "wireguard",
        "state": "up",
        "auto-connect": false,
        "mtu": mtu,
        "ipv4": {
            "enabled": true,
            "dhcp": false,
            "address": [{
                "ip": "10.200.0.2",
                "prefix-length": 24
            }]
        },
        "ipv6": {
            "enabled": false
        },
        "wireguard": {
            "private-key": PRIVATE_KEY,
            "listen-port": 51820,
            "peers": [{
                "public-key": PEER_KEY,
                "preshared-key": PRESHARED_KEY,
                "endpoint": "192.0.2.1:51820",
                "persistent-keepalive": 25,
                "allowed-ips": [{
                    "ip": "10.200.0.0",
                    "prefix-length": 24
                }]
            }]
        }
    }))
    .expect("desired WireGuard interface")
}

fn wireguard_observed(
    mtu: u64,
    listen_port: u16,
    with_peer: bool,
) -> crate::Interface {
    let peers = if with_peer {
        serde_json::json!([{
            "public-key": PEER_KEY,
            "preshared-key": PRESHARED_KEY,
            "endpoint": "192.0.2.1:51820",
            "persistent-keepalive": 25,
            "allowed-ips": [{
                "ip": "10.200.0.0",
                "prefix-length": 24
            }],
            "rx-bytes": 0,
            "tx-bytes": 0,
            "protocol-version": 1
        }])
    } else {
        serde_json::json!([])
    };
    let mut interface: crate::Interface =
        serde_json::from_value(serde_json::json!({
            "name": "wg0",
            "type": "wireguard",
            "state": "up",
            "mtu": mtu,
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "address": [{
                    "ip": "10.200.0.2",
                    "prefix-length": 24
                }]
            },
            "ipv6": {
                "enabled": false
            },
            "wireguard": {
                "public-key": "JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=",
                "private-key": PRIVATE_KEY,
                "listen-port": listen_port,
                "peers": peers
            }
        }))
        .expect("observed WireGuard interface");
    interface.hide_secrets();
    interface
}

fn merged_wireguard(
    desired: crate::Interface,
    current: crate::Interface,
) -> MergedNetworkState {
    let saved = NetworkState::from_interfaces(vec![desired.clone()]);
    MergedNetworkState::new(
        NetworkState::from_interfaces(vec![desired]),
        NetworkState::from_interfaces(vec![current]),
        Some(saved),
    )
    .expect("merged WireGuard state")
}

#[test]
fn matching_wireguard_runtime_has_no_apply_state() {
    let merged = merged_wireguard(
        wireguard_desired(1420),
        wireguard_observed(1420, 51820, true),
    );
    let interface = merged.ifaces.get("wg-manual").expect("WireGuard");
    assert!(
        interface.for_apply.is_none(),
        "matching WireGuard state produced for_apply: {:#?}",
        interface.for_apply
    );
    assert!(merged.gen_state_for_apply().is_empty());
    assert!(
        merged
            .gen_aux_state()
            .desired
            .profile("wg-manual")
            .is_none()
    );
}

#[test]
fn stale_wireguard_runtime_produces_apply_state() {
    let merged = merged_wireguard(
        wireguard_desired(1420),
        wireguard_observed(1420, 56085, false),
    );
    let for_apply = merged
        .ifaces
        .get("wg-manual")
        .and_then(|interface| interface.for_apply.as_ref())
        .expect("WireGuard for_apply");
    let crate::Interface::Wireguard(for_apply) = for_apply else {
        panic!("for_apply is not WireGuard");
    };
    let wireguard = for_apply.wireguard.as_ref().expect("wireguard section");
    assert_eq!(wireguard.private_key.as_deref(), Some(PRIVATE_KEY));
    assert_eq!(wireguard.listen_port, Some(51820));
    assert_eq!(
        wireguard.peers.as_ref().expect("peers")[0].public_key,
        PEER_KEY
    );

    let aux = merged.gen_aux_state();
    let aux = aux
        .desired
        .profile("wg-manual")
        .expect("aux WireGuard profile");
    assert!(aux.is_virtual());
}

#[test]
fn unchanged_wireguard_section_is_omitted_from_unrelated_apply_state() {
    let merged = merged_wireguard(
        wireguard_desired(1500),
        wireguard_observed(1400, 51820, true),
    );
    let for_apply = merged
        .ifaces
        .get("wg-manual")
        .and_then(|interface| interface.for_apply.as_ref())
        .expect("MTU for_apply");
    assert_eq!(for_apply.base().mtu, Some(1500));
    let crate::Interface::Wireguard(for_apply) = for_apply else {
        panic!("for_apply is not WireGuard");
    };
    assert!(
        for_apply.wireguard.is_none(),
        "unchanged WireGuard config entered for_apply"
    );
    let aux = merged.gen_aux_state();
    let apply = aux
        .apply
        .profile("wg-manual")
        .expect("aux apply WireGuard profile");
    let crate::Interface::Wireguard(apply) = apply else {
        panic!("aux apply profile is not WireGuard");
    };
    assert!(apply.wireguard.is_none());
    let desired = aux
        .desired
        .profile("wg-manual")
        .expect("aux desired WireGuard profile");
    let crate::Interface::Wireguard(desired) = desired else {
        panic!("aux desired profile is not WireGuard");
    };
    assert!(desired.wireguard.is_some());
    assert!(!aux.desired.virtual_links().is_empty());
}

#[test]
fn absent_wireguard_cleanup_ignores_hidden_runtime_key() {
    let saved = NetworkState::from_interfaces(vec![wireguard_desired(1420)]);
    let current = NetworkState::from_interfaces(vec![wireguard_observed(
        1420, 51820, true,
    )]);
    let absent: crate::Interface = serde_json::from_value(serde_json::json!({
        "name": "wg0",
        "profile-name": "wg-manual",
        "type": "wireguard",
        "state": "absent"
    }))
    .expect("absent WireGuard interface");
    let merged = MergedNetworkState::new(
        NetworkState::from_interfaces(vec![absent]),
        current,
        Some(saved),
    )
    .expect("merged absent WireGuard state");
    merged
        .gen_aux_state()
        .desired
        .validate()
        .expect("aux state");
    merged.plan().expect("WireGuard cleanup plan");
}
