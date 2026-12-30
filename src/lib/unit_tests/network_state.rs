// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{
    BaseInterface, HIDE_SECRET_STR, Interface, InterfaceIdentifier,
    NetworkState, WifiPhyInterface, merge_network_states,
};

fn wifi_password(state: &NetworkState) -> Option<&str> {
    state
        .interfaces
        .iter()
        .find_map(|interface| match interface {
            Interface::WifiPhy(interface) => interface.wifi.as_ref(),
            Interface::WifiCfg(interface) => interface.wifi.as_ref(),
            _ => None,
        })
        .and_then(|wifi| wifi.password.as_deref())
}

fn wifi_state(password: &str) -> NetworkState {
    serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "wlan0",
            "type": "wifi-phy",
            "state": "up",
            "wifi": {
                "ssid": "Home",
                "password": password
            }
        }]
    }))
    .expect("Wi-Fi state")
}

#[test]
fn mac_selector_matches_current_mac_when_permanent_differs() {
    let interface = Interface::WifiPhy(WifiPhyInterface {
        base: BaseInterface {
            name: "wlan0".to_owned(),
            mac_address: Some("02:00:00:00:00:aa".to_owned()),
            permanent_mac_address: Some("02:00:00:00:00:bb".to_owned()),
            ..BaseInterface::default()
        },
        wifi: None,
    });
    assert!(
        crate::LinkSelector::PermanentMac("02:00:00:00:00:AA".to_owned())
            .matches(&interface)
    );
}

#[test]
fn wifi_password_is_hidden_from_formatting_and_public_yaml() {
    let secret = "correct horse battery staple";
    let state = wifi_state(secret);
    let redacted_yaml = state.redacted().to_yaml().expect("redacted YAML");

    for output in [format!("{state:?}"), format!("{state}"), redacted_yaml] {
        assert!(!output.contains(secret), "{output}");
        assert!(output.contains(HIDE_SECRET_STR), "{output}");
    }
}

#[test]
fn hidden_wifi_password_preserves_the_saved_secret_when_merged() {
    let secret = "correct horse battery staple";
    let saved = wifi_state(secret);
    let edited = wifi_state(HIDE_SECRET_STR);
    let merged = merge_network_states(saved, edited).expect("merge state");

    assert_eq!(wifi_password(&merged), Some(secret));
}

#[test]
fn down_wifi_cfg_is_excluded_from_the_phy_policy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "office",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Office",
                    "base-iface": "wlan0"
                }
            }
        ]
    }))
    .expect("Wi-Fi state");

    assert_eq!(state.wifi_for_profile("wlan0").unwrap().networks.len(), 1);
    state
        .interfaces
        .iter_mut()
        .find(|interface| interface.name() == "office")
        .expect("office")
        .base_mut()
        .state = crate::InterfaceState::Down;
    assert!(state.wifi_for_profile("wlan0").is_none());
}

#[test]
fn auth_type_is_ignored_when_building_wifi_policy() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "wlan0",
            "type": "wifi-phy",
            "wifi": {
                "ssid": "Home",
                "auth-type": "OPEN",
                "password": "passwd"
            }
        }]
    }))
    .expect("Wi-Fi state");

    state.validate().expect("auth-type is query-only");
    let wifi = state.wifi_for_profile("wlan0").expect("Wi-Fi policy");
    assert_eq!(wifi.networks[0].security, crate::WifiSecurity::Wpa2Psk);
    assert_eq!(wifi.networks[0].password.as_deref(), Some("passwd"));
}

#[test]
fn dns_cache_fallback_and_split_groups_are_preserved() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "dns-resolver": {
            "cache": {
                "enabled": true,
                "bind": "127.0.0.1:53",
                "fallback": {
                    "nameservers": ["192.0.2.53"]
                },
                "groups": [{
                    "name": "corp",
                    "domains": ["corp.example"],
                    "nameservers": ["192.0.2.54"]
                }]
            }
        }
    }))
    .expect("DNS cache state");
    let cache = state.cache().expect("cache").expect("enabled cache");
    assert_eq!(cache.default_group, "default");
    let default = cache
        .groups
        .iter()
        .find(|group| group.id == "default")
        .expect("fallback group");
    assert_eq!(
        default.upstreams[0].address,
        "192.0.2.53".parse::<std::net::IpAddr>().expect("address")
    );
    assert!(cache.groups.iter().any(|group| group.id == "corp"));
}

#[test]
fn diff_contains_only_changed_resources() {
    let previous: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "eth0",
                "type": "dummy",
                "state": "up",
                "mtu": 1400
            },
            {
                "name": "eth1",
                "type": "dummy",
                "state": "up"
            }
        ],
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0"
            }]
        }
    }))
    .expect("previous state");
    let mut current = previous.clone();
    current.interfaces.get_mut("eth0").unwrap().base_mut().mtu = Some(1500);
    current.interfaces.get_mut("eth1").unwrap().base_mut().state =
        crate::InterfaceState::Absent;

    let diff = current.diff(&previous);
    assert_eq!(diff.interfaces.len(), 2);
    let eth0 = diff
        .interfaces
        .iter()
        .find(|interface| interface.name() == "eth0")
        .expect("changed eth0");
    assert_eq!(eth0.base().mtu, Some(1500));
    let eth1 = diff
        .interfaces
        .iter()
        .find(|interface| interface.name() == "eth1")
        .expect("removed eth1");
    assert_eq!(eth1.base().state, crate::InterfaceState::Absent);
    assert!(diff.routes.config.is_none());
}

#[test]
fn diff_of_equal_states_is_empty() {
    let state = wifi_state("correct horse battery staple");
    assert!(state.diff(&state).is_diff_empty());
}

#[test]
fn running_wireguard_state_reports_configuration_and_redacts_secrets() {
    let base = BaseInterface {
        name: "wg0".to_owned(),
        kernel_iface_name: "wg0".to_owned(),
        state: crate::InterfaceState::Up,
        ifindex: 7,
        ..BaseInterface::default()
    };
    let mut state = NetworkState::from_interfaces(vec![Interface::Wireguard(
        crate::WireguardInterface {
            base,
            wireguard: Some(crate::WireguardConfig {
                public_key: Some("device-public-key".to_owned()),
                private_key: Some("device-private-key".to_owned()),
                listen_port: Some(51820),
                fwmark: Some(7),
                peers: Some(vec![crate::WireguardPeerConfig {
                    public_key: "peer-public-key".to_owned(),
                    preshared_key: Some("peer-preshared-key".to_owned()),
                    endpoint: Some(
                        "198.51.100.20:51820".parse().expect("endpoint"),
                    ),
                    allowed_ips: Some(vec![crate::WireguardIpAddress {
                        ip: "10.200.0.0".parse().expect("allowed IP"),
                        prefix_length: 24,
                    }]),
                    persistent_keepalive: Some(25),
                    last_handshake: Some("32 seconds ago".to_owned()),
                    rx_bytes: Some(1024),
                    tx_bytes: Some(2048),
                    protocol_version: Some(1),
                }]),
            }),
        },
    )]);
    state.hide_secrets();

    let Interface::Wireguard(interface) =
        state.interfaces.get("wg0").expect("wg0 running state")
    else {
        panic!("wg0 is not WireGuard");
    };
    let config = interface.wireguard.as_ref().expect("wireguard section");
    assert_eq!(config.public_key.as_deref(), Some("device-public-key"));
    assert_eq!(config.private_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(config.listen_port, Some(51820));
    assert_eq!(config.fwmark, Some(7));
    let peers = config.peers.as_ref().expect("peers");
    assert_eq!(peers.len(), 1);
    let peer = &peers[0];
    assert_eq!(peer.public_key, "peer-public-key");
    assert_eq!(peer.preshared_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(
        peer.endpoint,
        Some("198.51.100.20:51820".parse().expect("endpoint"))
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.last_handshake.as_deref(), Some("32 seconds ago"));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(2048));
    assert_eq!(peer.protocol_version, Some(1));
    assert_eq!(
        peer.allowed_ips.as_ref().expect("allowed IPs")[0],
        crate::WireguardIpAddress {
            ip: "10.200.0.0".parse().expect("allowed IP"),
            prefix_length: 24,
        }
    );

    let yaml = state.to_yaml().expect("running YAML");
    assert!(!yaml.contains("device-private-key"), "{yaml}");
    assert!(!yaml.contains("peer-preshared-key"), "{yaml}");
    assert!(yaml.contains(HIDE_SECRET_STR), "{yaml}");
}

fn snapshot_with_wifi(interface: &str) -> NetworkState {
    let base = BaseInterface {
        name: interface.to_owned(),
        kernel_iface_name: interface.to_owned(),
        state: crate::InterfaceState::Up,
        link_state: Some(crate::InterfaceLinkState::Up),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        ifindex: 7,
        carrier: true,
        ..BaseInterface::default()
    };
    NetworkState::from_interfaces(vec![Interface::WifiPhy(WifiPhyInterface {
        base,
        wifi: None,
    })])
}

#[test]
fn pinned_wifi_cfg_materializes_a_phy_profile_from_observation() {
    let mut state: NetworkState = serde_json::from_value(json!({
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
    .expect("state");
    let observed = snapshot_with_wifi("wlan0");
    state.materialize_wifi_profiles(Some(&observed));
    state.validate().expect("materialized state");
    let profile = state.profile("wlan0").expect("implicit profile");
    assert_eq!(profile.iface_type(), crate::InterfaceType::WifiPhy);
    assert_eq!(
        profile.base().identifier,
        Some(InterfaceIdentifier::MacAddress)
    );
    assert_eq!(
        profile.base().permanent_mac_address.as_deref(),
        Some("02:00:00:00:00:01")
    );
    assert!(
        state
            .wifi_for_profile("wlan0")
            .expect("wifi policy")
            .networks
            .iter()
            .any(|network| network.ssid == "Zyri-Pin")
    );
}

#[test]
fn wifi_cfg_ip_config_propagates_to_an_existing_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": true
                },
                "ipv6": {
                    "enabled": true,
                    "autoconf": true
                },
                "wifi": {
                    "ssid": "Home",
                    "base-iface": "wlan0"
                }
            }
        ]
    }))
    .expect("wifi state");
    state.materialize_wifi_profiles(None);
    let phy = state.profile("wlan0").expect("phy profile");
    assert_eq!(
        phy.base().ipv4.as_ref().and_then(|ipv4| ipv4.dhcp),
        Some(true)
    );
    assert_eq!(
        phy.base().ipv6.as_ref().and_then(|ipv6| ipv6.autoconf),
        Some(true)
    );
}

#[test]
fn bound_wifi_cfg_does_not_reenable_ignored_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "ignore"
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {
                    "ssid": "Home",
                    "base-iface": "wlan0"
                }
            }
        ]
    }))
    .expect("wifi state");
    state.materialize_wifi_profiles(None);
    let phy = state.profile("wlan0").expect("phy profile");
    assert_eq!(phy.base().state, crate::InterfaceState::Ignore);
    assert!(phy.base().ipv4.is_none());
}

#[test]
fn absent_wifi_cfg_still_resolves_its_materialized_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "Fallback",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Fallback",
                    "base-iface": "wlan0"
                }
            },
            {
                "name": "Priority",
                "type": "wifi-cfg",
                "state": "absent",
                "wifi": {
                    "ssid": "Priority",
                    "password": "12345678",
                    "base-iface": "wlan0"
                }
            }
        ]
    }))
    .expect("state");
    let observed = snapshot_with_wifi("wlan0");
    state.materialize_wifi_profiles(Some(&observed));
    state.validate().expect("materialized state");
}

fn wifi_link(name: &str, mac: &str, index: u32) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: crate::InterfaceState::Up,
        mtu: Some(1500),
        mac_address: Some(mac.to_owned()),
        permanent_mac_address: Some(mac.to_owned()),
        ifindex: 7 + index,
        ..BaseInterface::default()
    };
    Interface::WifiPhy(WifiPhyInterface { base, wifi: None })
}

#[test]
fn unbound_wifi_cfg_validates_without_a_declared_phy() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "SweatHome5G",
            "type": "wifi-cfg",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "address": [{
                    "ip": "172.17.2.5",
                    "prefix-length": 24
                }]
            },
            "wifi": {
                "ssid": "SweatHome5G",
                "password": "foobar123"
            }
        }]
    }))
    .expect("userspace Wi-Fi state");
    state.validate().expect("unbound wifi-cfg validates");
}

#[test]
fn binding_wifi_cfg_does_not_copy_l3_onto_the_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "Home",
            "type": "wifi-cfg",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "address": [{
                    "ip": "192.0.2.99",
                    "prefix-length": 24
                }]
            },
            "wifi": {"ssid": "Home"}
        }]
    }))
    .expect("userspace Wi-Fi state");
    state.bind_wifi_profiles(Some(&snapshot_with_wifi("wlan0")));
    state.validate().expect("bound state");
    let phy = state.profile("wlan0").expect("bound PHY profile");
    assert!(
        phy.base().ipv4.is_none(),
        "binding must not copy wifi-cfg L3 onto the PHY"
    );
    assert_eq!(
        state
            .interfaces
            .wifi_cfg("Home")
            .and_then(Interface::wifi)
            .and_then(|wifi| wifi.base_iface.as_deref()),
        Some("wlan0")
    );
}

#[test]
fn connected_projection_only_copies_the_associated_ssid_l3() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Home"}
            },
            {
                "name": "Guest",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "198.51.100.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Guest"}
            }
        ]
    }))
    .expect("userspace Wi-Fi state");
    let mut observed = snapshot_with_wifi("wlan0");
    if let Some(Interface::WifiPhy(phy)) =
        observed.interfaces.as_mut_slice().first_mut()
    {
        phy.wifi = Some(crate::WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(crate::WifiState::Completed),
            ..crate::WifiConfig::default()
        });
    }
    state.bind_wifi_profiles(Some(&observed));
    state.project_connected_wifi_profiles(&observed);
    let phy = state.profile("wlan0").expect("bound PHY profile");
    assert_eq!(
        phy.addresses()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["192.0.2.99/24".to_owned()]
    );
    assert!(
        !phy.addresses()
            .iter()
            .any(|address| address.to_string() == "198.51.100.99/24"),
        "an unconnected SSID must not overwrite the PHY address"
    );
}

#[test]
fn unbound_wifi_cfg_skips_ignored_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "ignored-wifi",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "mac-address": "02:00:00:00:00:01",
                "state": "ignore"
            },
            {
                "name": "unbound",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Home",
                    "password": "12345678"
                }
            }
        ]
    }))
    .expect("state");
    let observed = NetworkState::from_interfaces(vec![
        wifi_link("wlan0", "02:00:00:00:00:01", 0),
        wifi_link("wlan1", "02:00:00:00:00:02", 1),
    ]);
    state.materialize_wifi_profiles(Some(&observed));
    state.validate().expect("materialized state");

    let cfg = state
        .interfaces
        .wifi_profiles()
        .next()
        .expect("unbound profile");
    assert_eq!(
        cfg.wifi().and_then(|wifi| wifi.base_iface.as_deref()),
        Some("wlan1")
    );
    assert!(state.profile("wlan1").is_some());
    let wifi = state.wifi_for_profile("wlan1").expect("wifi policy");
    assert_eq!(wifi.networks[0].ssid, "Home");
    assert!(state.wifi_for_profile("ignored-wifi").is_none());
}

#[test]
fn absent_profiles_and_their_routes_are_not_persisted() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wg0",
                "type": "wireguard",
                "state": "absent"
            },
            {
                "name": "dummy0",
                "type": "dummy",
                "state": "up"
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "wg0"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "dummy0"
                }
            ]
        }
    }))
    .expect("state");
    state.validate().expect("valid desired state");

    let durable = state.without_absent_profiles();
    assert!(durable.profile("wg0").is_none());
    assert!(durable.profile("dummy0").is_some());
    let routes = durable.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile.as_deref(), Some("dummy0"));
    durable.validate().expect("valid durable state");
}

#[test]
fn route_by_wifi_cfg_name_targets_the_bound_phy() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "office",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Office",
                    "password": "secret",
                    "base-iface": "wlan0"
                }
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "office",
                    "next-hop-address": "192.0.2.1"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "Office",
                    "next-hop-address": "192.0.2.1"
                }
            ]
        }
    }))
    .expect("Wi-Fi state");
    state.validate().expect("valid desired state");

    let routes = state.configured_routes().expect("routes");
    assert_eq!(routes.len(), 2);
    for route in routes {
        assert_eq!(route.profile.as_deref(), Some("wlan0"));
    }
}

#[test]
fn loopback_with_omitted_auto_connect_is_valid() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "lo",
            "type": "loopback",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "address": [{
                    "ip": "198.51.100.10",
                    "prefix-length": 32
                }]
            }
        }]
    }))
    .expect("loopback state");

    state
        .validate()
        .expect("loopback must accept omitted auto-connect");
    assert!(
        state
            .profile("lo")
            .expect("loopback profile")
            .auto_connect()
    );
}

#[test]
fn extended_route_properties_parse_and_convert() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0",
                "next-hop-address": "192.0.2.1",
                "metric": 100,
                "table-id": 100,
                "weight": 2,
                "source": "192.0.2.10",
                "cwnd": 20,
                "initcwnd": 10,
                "initrwnd": 30,
                "mtu": 1400,
                "quickack": true,
                "advmss": 1360
            }]
        }
    }))
    .expect("extended route state");
    state.validate().expect("valid extended route");
    let routes = state.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    let route = &routes[0];
    assert_eq!(route.weight, Some(2));
    assert_eq!(route.cwnd, Some(20));
    assert_eq!(route.initcwnd, Some(10));
    assert_eq!(route.initrwnd, Some(30));
    assert_eq!(route.mtu, Some(1400));
    assert_eq!(route.quickack, Some(true));
    assert_eq!(route.advmss, Some(1360));
}

#[test]
fn non_unicast_route_converts_without_next_hop_interface() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {
            "config": [{
                "destination": "203.0.113.0/24",
                "route-type": "blackhole",
                "table-id": 100
            }]
        }
    }))
    .expect("non-unicast route state");
    state.validate().expect("valid blackhole route");
    let routes = state.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile, None);
    assert_eq!(routes[0].route_type, Some(crate::RouteType::Blackhole));
}

#[test]
fn invalid_route_properties_are_rejected() {
    let cases = [
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "0.0.0.0/8",
                "next-hop-interface": "eth0"
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0",
                "weight": 0
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "2001:db8::/64",
                "next-hop-interface": "eth0",
                "weight": 2
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0",
                "cwnd": 0
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0",
                "mtu": 0
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0",
                "advmss": 0
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "next-hop-interface": "eth0"
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "198.51.100.0/24"
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "203.0.113.0/24",
                "route-type": "blackhole",
                "next-hop-interface": "eth0"
            }]}
        }),
        serde_json::json!({
            "version": 1,
            "routes": {"config": [{
                "destination": "203.0.113.0/24",
                "route-type": "blackhole",
                "next-hop-address": "192.0.2.1"
            }]}
        }),
    ];
    for value in cases {
        let state: NetworkState =
            serde_json::from_value(value).expect("parse invalid route state");
        assert!(
            state.validate().is_err(),
            "invalid route should be rejected: {state:?}"
        );
    }
}

#[test]
fn conflicting_special_routes_and_empty_absent_destination_are_rejected() {
    let conflicting: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {"config": [{
            "destination": "203.0.113.0/24",
            "route-type": "blackhole",
            "metric": 200,
            "table-id": 99
        }, {
            "destination": "203.0.113.0/24",
            "route-type": "prohibit",
            "metric": 200,
            "table-id": 99
        }]}
    }))
    .expect("conflicting special routes");
    assert!(
        conflicting
            .validate()
            .expect_err("conflicting special routes")
            .to_string()
            .contains("203.0.113.0/24")
    );

    let empty_absent: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {"config": [{
            "destination": "",
            "next-hop-interface": "eth0",
            "state": "absent"
        }]}
    }))
    .expect("empty absent destination");
    assert!(empty_absent.validate().is_err());

    let absent_zero_network: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {"config": [{
            "destination": "0.0.0.0/8",
            "table-id": 99,
            "state": "absent"
        }]}
    }))
    .expect("absent zero network");
    absent_zero_network
        .validate()
        .expect("absent zero network must be allowed");

    let special_zero_network: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "routes": {"config": [{
            "destination": "0.0.0.0/8",
            "route-type": "blackhole",
            "metric": 200,
            "table-id": 99
        }]}
    }))
    .expect("special zero network");
    special_zero_network
        .validate()
        .expect("non-unicast zero network must be allowed");
}

#[test]
fn route_rule_documented_properties_convert_and_validate() {
    let state: NetworkState = NetworkState::from_yaml(
        br#"version: 1
route-rules:
  config:
  - ip-from: 192.0.2.10/32
    ip-to: 198.51.100.0/24
    priority: 100
    route-table: 100
  - family: ipv4
    fwmark: 16
    priority: 101
    route-table: 100
    iif: eth0
    suppress-prefix-length: 24
  - family: ipv6
    ip-from: 2001:db8:1::/64
    priority: 102
    action: blackhole
  - family: ipv6
    priority: 103
    action: unreachable
    suppress-prefix-length: 64
  - family: ipv4
    priority: 104
    action: prohibit
"#,
    )
    .expect("parse route rules");
    state.validate().expect("valid route rules");
    let rules = state.configured_rules().expect("convert rules");
    assert_eq!(rules.len(), 5);
    assert_eq!(rules[0].family, crate::IpFamily::Ipv4);
    assert_eq!(rules[0].table, 100);
    assert_eq!(rules[0].action, None);
    assert_eq!(rules[1].fwmark, Some(16));
    assert_eq!(rules[1].fwmask, None);
    assert_eq!(rules[1].iifname.as_deref(), Some("eth0"));
    assert_eq!(rules[1].suppress_prefix_length, Some(24));
    assert_eq!(rules[2].action, Some(crate::RouteRuleAction::Blackhole));
    assert_eq!(rules[2].table, 254);
    assert_eq!(rules[3].action, Some(crate::RouteRuleAction::Unreachable));
    assert_eq!(rules[3].suppress_prefix_length, Some(64));
    assert_eq!(rules[4].action, Some(crate::RouteRuleAction::Prohibit));

    let mut round_trip = state.clone();
    round_trip.set_configured_rules(rules);
    let saved = round_trip
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .expect("saved rules");
    assert!(saved[2].table_id.is_none());
    assert_eq!(saved[2].action, Some(crate::RouteRuleAction::Blackhole));
    assert_eq!(saved[1].suppress_prefix_length, Some(24));

    for invalid in [
        br#"version: 1
route-rules:
  config:
  - family: ipv4
    fwmask: 255
    priority: 100
    route-table: 100
"#
        .as_slice(),
        br#"version: 1
route-rules:
  config:
  - family: ipv4
    ip-from: 192.0.2.0/24
    priority: 100
    route-table: 100
    suppress-prefix-length: 33
"#
        .as_slice(),
        br#"version: 1
route-rules:
  config:
  - fwmark: 16
    priority: 100
    route-table: 100
"#
        .as_slice(),
        br#"version: 1
route-rules:
  config:
  - family: ipv6
    ip-from: 192.0.2.0/24
    priority: 100
    route-table: 100
"#
        .as_slice(),
    ] {
        let state =
            NetworkState::from_yaml(invalid).expect("parse invalid route rule");
        assert!(state.validate().is_err());
    }
}
