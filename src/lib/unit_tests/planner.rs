// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    NetworkExpectation, NetworkOperation, ProfileBootState, classify_profile,
    operation_is_satisfied, plan_apply, plan_boot_rules,
    plan_carrier_activation, plan_dhcp4_lease, plan_link_renames,
    plan_link_restore, plan_profile_restore, verify_plan,
};
use crate::{
    Dhcp4Config, Dhcp4Route, Dhcp6Mode, DhcpLease4, Interface, InterfaceIpAddr,
    InterfaceIpv6, InterfaceKind, InterfaceState, IpFamily, IpPrefix,
    Ipv6Config, LinkId, LinkSelector, NetworkState, RouteEntry, StaticRoute,
    StaticRule, WifiConfig, WifiDesired, WifiProfile, WifiSecurity, WifiState,
    tests::support::{interface, live_interface, running_state, state},
};

fn link_id() -> LinkId {
    LinkId::new(7)
}

fn observed_link(carrier: bool) -> Interface {
    live_interface(7, "eth0", InterfaceKind::Ethernet, carrier)
}

fn snapshot(carrier: bool) -> NetworkState {
    running_state(vec![observed_link(carrier)])
}

fn add_test_address(
    state: &mut NetworkState,
    name: &str,
    address: IpAddr,
    prefix_length: u8,
) {
    let interface = state.interfaces.get_mut(name).expect("test interface");
    let ipv4 =
        interface
            .base_mut()
            .ipv4
            .get_or_insert_with(|| crate::InterfaceIpv4 {
                enabled: Some(true),
                ..crate::InterfaceIpv4::default()
            });
    ipv4.addresses
        .get_or_insert_with(Vec::new)
        .push(crate::InterfaceIpAddr {
            ip: address,
            prefix_length,
            valid_life_time: None,
            preferred_life_time: None,
        });
}

fn add_test_ipv6_address(
    state: &mut NetworkState,
    name: &str,
    address: IpAddr,
    prefix_length: u8,
    valid_life_time: Option<&str>,
) {
    let interface = state.interfaces.get_mut(name).expect("test interface");
    let ipv6 = interface
        .base_mut()
        .ipv6
        .get_or_insert_with(|| InterfaceIpv6 {
            enabled: Some(true),
            ..InterfaceIpv6::default()
        });
    ipv6.addresses
        .get_or_insert_with(Vec::new)
        .push(InterfaceIpAddr {
            ip: address,
            prefix_length,
            valid_life_time: valid_life_time.map(str::to_owned),
            preferred_life_time: valid_life_time.map(str::to_owned),
        });
}

fn ipv6_autoconf() -> Ipv6Config {
    Ipv6Config {
        ra: true,
        dhcp6: Dhcp6Mode::Off,
        request_prefix_delegation: false,
        route_metric: 1024,
    }
}

fn add_test_route(
    state: &mut NetworkState,
    destination: &str,
    gateway: &str,
    table: u32,
    metric: Option<u32>,
) {
    add_test_route_on(state, "eth0", destination, gateway, table, metric);
}

fn add_test_route_on(
    state: &mut NetworkState,
    interface: &str,
    destination: &str,
    gateway: &str,
    table: u32,
    metric: Option<u32>,
) {
    state
        .routes
        .running
        .get_or_insert_with(Vec::new)
        .push(RouteEntry {
            state: None,
            destination: Some(destination.to_owned()),
            next_hop_interface: Some(interface.to_owned()),
            next_hop_address: Some(gateway.to_owned()),
            metric: metric.map(i64::from),
            table_id: Some(table),
            route_type: None,
            source: None,

            ..Default::default()
        });
}

fn address() -> IpPrefix {
    IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
        .expect("address")
}

fn desired() -> NetworkState {
    state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            Some(1500),
            Some("02:00:00:00:00:01".to_owned()),
            vec![address()],
            None,
            None,
        )],
        vec![StaticRoute {
            profile: Some("lan".to_owned()),
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: None,

            ..Default::default()
        }],
        Vec::new(),
        Vec::new(),
    )
}

fn two_ethernet_static_route_state() -> (NetworkState, NetworkState) {
    let mut desired = desired();
    desired.interfaces.push(interface(
        "wan",
        LinkSelector::Name("eth1".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let mut routes = desired.configured_routes().expect("routes");
    routes.push(StaticRoute {
        profile: Some("wan".to_owned()),
        destination: None,
        gateway: Some("198.51.100.1".parse().expect("gateway")),
        preferred_source: None,
        table: 254,
        metric: None,

        ..Default::default()
    });
    desired.set_configured_routes(routes).expect("set routes");
    let mut observed = snapshot(true);
    observed.interfaces.push(live_interface(
        8,
        "eth1",
        InterfaceKind::Ethernet,
        true,
    ));
    (desired, observed)
}

fn clear_l3(state: &mut NetworkState, profile: &str) {
    let interface = state.interfaces.get_mut(profile).expect("profile");
    interface.base_mut().ipv4 = None;
    interface.base_mut().ipv6 = None;
    state.routes.config = None;
}

fn set_selector_name(interface: &mut Interface, name: &str) {
    interface.base_mut().name = name.to_owned();
    interface.base_mut().kernel_iface_name = name.to_owned();
}

#[test]
fn wifi_static_layer3_waits_for_an_authorized_association() {
    let desired = state(
        vec![interface(
            "lan",
            LinkSelector::Name("wlan0".to_owned()),
            InterfaceKind::Wifi,
            true,
            true,
            Some(1500),
            Some("02:00:00:00:00:01".to_owned()),
            vec![address()],
            None,
            None,
        )],
        vec![StaticRoute {
            profile: Some("lan".to_owned()),
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: None,

            ..Default::default()
        }],
        Vec::new(),
        vec![WifiDesired {
            profile: "lan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa2Psk,
                password: Some("correct horse".to_owned()),
                priority: 0,
                bssid: None,
                hidden: false,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }],
    );
    let mut unassociated = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        false,
    )]);
    if let Interface::WifiPhy(interface) =
        unassociated.interfaces.get_mut("wlan0").expect("wlan0")
    {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Disconnected),
            ..WifiConfig::default()
        });
    }
    let plan = plan_apply(&desired, None, &unassociated).expect("plan");
    assert!(plan.resources.iter().all(|resource| {
        !resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));

    let interface = unassociated.interfaces.get_mut("wlan0").expect("wlan0");
    interface.base_mut().carrier = true;
    interface.base_mut().link_state = Some(crate::InterfaceLinkState::Up);
    if let Interface::WifiPhy(interface) = interface {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let plan = plan_apply(&desired, None, &unassociated).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddAddress(_))
        })
    }));
}

#[test]
fn wifi_cfg_routes_apply_only_for_the_associated_ssid() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Home", "base-iface": "wlan0"}
            },
            {
                "name": "Guest",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Guest", "base-iface": "wlan0"}
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "Home",
                    "next-hop-address": "192.0.2.1"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "Guest",
                    "next-hop-address": "192.0.2.1"
                },
                {
                    "destination": "192.0.2.128/25",
                    "next-hop-interface": "wlan0",
                    "next-hop-address": "192.0.2.1"
                }
            ]
        }
    }))
    .expect("Wi-Fi route state");
    let mut observed = running_state(vec![live_interface(
        7,
        "wlan0",
        InterfaceKind::Wifi,
        true,
    )]);
    if let Interface::WifiPhy(phy) =
        observed.interfaces.get_mut("wlan0").expect("wlan0")
    {
        phy.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }

    let plan = plan_profile_restore(&desired, &observed, "wlan0")
        .expect("restore plan for the associated SSID");
    let destinations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => {
                route.destination.map(|prefix| prefix.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(destinations.contains(&"198.51.100.0/24".to_owned()));
    assert!(destinations.contains(&"192.0.2.128/25".to_owned()));
    assert!(
        !destinations.contains(&"203.0.113.0/24".to_owned()),
        "inactive SSID route was planned on the PHY: {destinations:?}"
    );
}

#[test]
fn boot_classification_distinguishes_absent_and_ready_links() {
    let desired = desired();
    let profile = desired.profile("lan").expect("lan");
    assert_eq!(
        classify_profile(profile, &snapshot(true)).state,
        ProfileBootState::Ready
    );
    assert_eq!(
        classify_profile(profile, &NetworkState::empty()).state,
        ProfileBootState::Absent
    );
}

#[test]
fn boot_classification_reports_ambiguous_selector_matches() {
    let desired = desired();
    let observed = running_state(vec![
        live_interface(7, "eth0", InterfaceKind::Ethernet, true),
        live_interface(8, "eth0", InterfaceKind::Ethernet, true),
    ]);
    assert_eq!(
        classify_profile(desired.profile("lan").expect("lan"), &observed).state,
        ProfileBootState::Ambiguous
    );
}

#[test]
fn ready_profile_restore_does_not_require_missing_profiles() {
    let mut desired = desired();
    desired.interfaces.push(interface(
        "missing",
        LinkSelector::Name("missing0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let plan = plan_profile_restore(&desired, &snapshot(true), "lan")
        .expect("ready profile plan");
    assert!(!plan.is_empty());
}

#[test]
fn unchanged_state_is_a_no_op() {
    let desired = desired();
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&desired, Some(&desired), &observed)
        .expect("plan unchanged state");
    assert!(plan.is_empty());
}

#[test]
fn carrier_down_defers_l3_but_plans_link_up() {
    let mut observed = snapshot(false);
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .state = crate::InterfaceState::Down;
    let plan = plan_apply(&desired(), None, &observed).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::SetAdminState { .. }
            )
        })
    }));
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn carrier_down_still_cleans_up_l3_resources_removed_from_network_state() {
    let previous = desired();
    let mut desired = previous.clone();
    clear_l3(&mut desired, "lan");
    let mut observed = snapshot(false);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&desired, Some(&previous), &observed)
        .expect("deferred cleanup plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveAddress(_))
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn l3_removal_plans_routes_before_addresses() {
    let previous = desired();
    let mut desired = previous.clone();
    clear_l3(&mut desired, "lan");
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&desired, Some(&previous), &observed)
        .expect("L3 removal plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    let route_index = operations
        .iter()
        .position(|operation| {
            matches!(operation, NetworkOperation::RemoveRoute(_))
        })
        .expect("route removal");
    let address_index = operations
        .iter()
        .position(|operation| {
            matches!(operation, NetworkOperation::RemoveAddress(_))
        })
        .expect("address removal");
    assert!(
        route_index < address_index,
        "routes must be removed before their addresses so rollback restores \
         the address first: {operations:?}"
    );
}

#[test]
fn mac_identifier_with_kernel_name_plans_a_rename() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "uplink",
            "type": "wifi-phy",
            "identifier": "mac-address",
            "mac-address": "02:00:00:00:00:01",
            "kernel-iface-name": "wlan0",
            "state": "up"
        }]
    }))
    .expect("desired rename state");
    let mut observed = snapshot(true);
    observed.interfaces = crate::Interfaces::from_vec(vec![live_interface(
        7,
        "wlp0",
        InterfaceKind::Wifi,
        true,
    )]);

    let plan = plan_link_renames(&desired, &observed).expect("rename plan");
    let operation = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .find_map(|planned| match &planned.operation {
            NetworkOperation::SetLinkName { name, .. } => {
                Some((planned, name.as_str()))
            }
            _ => None,
        })
        .expect("rename operation");
    assert_eq!(operation.1, "wlan0");
    assert!(matches!(
        &operation.0.inverse,
        NetworkOperation::SetLinkName { name, .. } if name == "wlp0"
    ));
    assert!(!operation_is_satisfied(&operation.0.operation, &observed));

    let renamed = observed.interface_by_name("wlp0").expect("observed link");
    let mut after_rename = observed.clone();
    after_rename
        .interfaces
        .as_mut_slice()
        .iter_mut()
        .find(|interface| interface.link_id() == renamed.link_id())
        .expect("renamed link")
        .base_mut()
        .name = "wlan0".to_owned();
    assert!(operation_is_satisfied(
        &operation.0.operation,
        &after_rename
    ));
}

#[test]
fn link_only_restore_renames_without_planning_layer3() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "uplink",
            "type": "wifi-phy",
            "identifier": "mac-address",
            "mac-address": "02:00:00:00:00:01",
            "kernel-iface-name": "wlan0",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": false,
                "address": [{
                    "ip": "192.0.2.99",
                    "prefix-length": 24
                }]
            }
        }]
    }))
    .expect("desired link-only state");
    let mut observed = NetworkState::from_interfaces(vec![live_interface(
        7,
        "wlp0",
        InterfaceKind::Wifi,
        false,
    )]);

    let plan = plan_link_restore(&desired, &observed, "uplink")
        .expect("link restore plan");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            !matches!(operation.operation, NetworkOperation::AddAddress(_))
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::SetLinkName { name, .. } if name == "wlan0"
            )
        })
    }));

    observed
        .interfaces
        .get_mut("wlp0")
        .expect("observed link")
        .base_mut()
        .name = "wlan0".to_owned();
    assert!(
        plan_link_restore(&desired, &observed, "uplink")
            .expect("settled link restore plan")
            .is_empty()
    );
}

#[test]
fn rename_is_planned_before_other_link_changes() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "uplink",
            "type": "wifi-phy",
            "identifier": "mac-address",
            "mac-address": "02:00:00:00:00:01",
            "kernel-iface-name": "wlan0",
            "state": "up",
            "mtu": 1400
        }]
    }))
    .expect("desired rename state");
    let mut observed = snapshot(true);
    let mut link = live_interface(7, "wlp0", InterfaceKind::Wifi, true);
    link.base_mut().state = InterfaceState::Down;
    observed.interfaces = crate::Interfaces::from_vec(vec![link]);

    let plan =
        plan_profile_restore(&desired, &observed, "uplink").expect("plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert!(matches!(
        operations.first(),
        Some(NetworkOperation::SetLinkName { name, .. }) if name == "wlan0"
    ));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::SetAdminState { up: true, .. }
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::SetMtu { mtu: 1400, .. }
    )));
}

#[test]
fn carrier_activation_plans_only_layer3() {
    let plan =
        plan_carrier_activation(&desired(), None, &snapshot(true), link_id())
            .expect("plan carrier activation")
            .expect("matching carrier profile");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddAddress(_) | NetworkOperation::AddRoute(_)
            )
        })
    }));
}

#[test]
fn carrier_activation_reports_no_match_after_a_transient_event() {
    assert!(
        plan_carrier_activation(&desired(), None, &snapshot(false), link_id(),)
            .expect("plan")
            .is_none()
    );
}

#[test]
fn down_profiles_are_not_carrier_activated() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .state = InterfaceState::Down;
    assert!(
        plan_carrier_activation(&desired, None, &snapshot(true), link_id())
            .expect("plan")
            .is_none()
    );
}

#[test]
fn route_rules_are_global_and_not_carrier_gated() {
    let mut desired = desired();
    let mut rules = desired.configured_rules().expect("rules");
    rules.push(StaticRule {
        family: IpFamily::Ipv4,
        priority: Some(4242),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: Some("eth0".to_owned()),
        fwmark: None,
        fwmask: None,
        action: None,
        suppress_prefix_length: None,
    });
    desired.set_configured_rules(rules);
    let deferred = plan_apply(&desired, None, &snapshot(false))
        .expect("carrier-down plan");
    assert!(deferred.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRule(_))
        })
    }));
    let boot_rules = plan_boot_rules(
        &desired,
        &snapshot(false),
        &std::collections::BTreeSet::new(),
    )
    .expect("boot rules");
    assert!(boot_rules.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRule(_))
        })
    }));
}

#[test]
fn route_rules_sharing_priority_with_distinct_selectors_do_not_conflict() {
    let mut desired = desired();
    desired.set_configured_rules(vec![StaticRule {
        family: IpFamily::Ipv4,
        priority: Some(100),
        table: 100,
        source: None,
        destination: None,
        iifname: Some("eth0".to_owned()),
        oifname: None,
        fwmark: Some(7),
        fwmask: None,
        action: None,
        suppress_prefix_length: None,
    }]);
    let mut observed = snapshot(true);
    observed.route_rules = Some(crate::RouteRules {
        running: Some(vec![crate::RouteRuleEntry {
            state: None,
            family: Some(crate::AddressFamily::Ipv4),
            source: None,
            destination: None,
            priority: Some(100),
            table_id: Some(100),
            fwmark: None,
            fwmask: None,
            action: None,
            iif: Some("eth0".to_owned()),
            suppress_prefix_length: None,
        }]),
        config: None,
    });
    let plan =
        plan_apply(&desired, None, &observed).expect("sibling rule plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::AddRule(_))
        })
    }));
}

#[test]
fn inverse_plan_removes_new_resources_in_reverse_order() {
    let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
    let inverse = plan.inverse();
    assert!(matches!(
        inverse.first(),
        Some(NetworkOperation::RemoveRoute(_))
    ));
    assert!(inverse.iter().any(|operation| matches!(
        operation,
        NetworkOperation::RemoveAddress(_)
    )));
}

#[test]
fn verification_rejects_missing_expected_resources() {
    let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
    let error = verify_plan(&plan, &snapshot(true))
        .expect_err("empty observed state cannot verify");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn removed_profile_plans_managed_address_and_route_cleanup() {
    let previous = desired();
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&NetworkState::empty(), Some(&previous), &observed)
        .expect("cleanup plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveAddress(_))
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(operation.operation, NetworkOperation::RemoveRoute(_))
        })
    }));
}

#[test]
fn unresolved_pending_and_duplicate_links_fail_before_mutation() {
    let missing =
        plan_apply(&missing_selector("missing0"), None, &snapshot(true))
            .expect_err("missing link");
    assert_eq!(missing.code(), crate::ErrorCode::DependencyUnavailable);

    let mut duplicate = desired();
    duplicate.interfaces.push(interface(
        "duplicate",
        LinkSelector::Name("eth0".to_owned()),
        InterfaceKind::Ethernet,
        true,
        true,
        None,
        None,
        Vec::new(),
        None,
        None,
    ));
    let error = plan_apply(&duplicate, None, &snapshot(true))
        .expect_err("duplicate link ownership");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn boot_route_satisfies_desired_static_route_and_verifies() {
    let desired = desired();
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&desired, None, &observed).expect("plan");
    assert!(
        plan.resources
            .iter()
            .all(|resource| resource.operations.is_empty())
    );
    assert!(plan.resources.iter().any(|resource| {
        resource.expectations.iter().any(|expectation| {
            matches!(
                expectation,
                NetworkExpectation::Route { present: true, .. }
            )
        })
    }));
    verify_plan(&plan, &observed).expect("running boot route must verify");
}

#[test]
fn conflicting_preexisting_route_fails_before_replacement() {
    let mut desired = desired();
    desired.routes.config.as_mut().expect("routes")[0].metric = Some(100);
    let mut observed = snapshot(true);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.2", 254, Some(100));
    let error = plan_apply(&desired, None, &observed)
        .expect_err("conflicting route must fail");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn static_route_without_metric_uses_interface_type_default() {
    let plan = plan_apply(&desired(), None, &snapshot(true)).expect("plan");
    let metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => route.metric,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(metrics, [100]);
}

#[test]
fn static_route_without_metric_uses_profile_auto_route_metric() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .ipv4
        .as_mut()
        .expect("ipv4")
        .auto_route_metric = Some(42);
    let plan = plan_apply(&desired, None, &snapshot(true)).expect("plan");
    let metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => route.metric,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(metrics, [42]);
}

#[test]
fn static_route_without_metric_bumps_occupied_metric() {
    let mut observed = snapshot(true);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.2", 254, Some(100));
    let plan = plan_apply(&desired(), None, &observed).expect("plan");
    let metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => route.metric,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(metrics, [101]);
}

#[test]
fn static_routes_without_metric_get_distinct_metrics_per_interface() {
    let (desired, observed) = two_ethernet_static_route_state();
    let plan = plan_apply(&desired, None, &observed).expect("plan");
    let mut metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => {
                Some((route.link_name.clone(), route.metric))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    metrics.sort();
    assert_eq!(
        metrics,
        [
            ("eth0".to_owned(), Some(100)),
            ("eth1".to_owned(), Some(101)),
        ]
    );
}

#[test]
fn static_route_without_metric_avoids_explicit_metric_claim() {
    let (mut desired, observed) = two_ethernet_static_route_state();
    let mut routes = desired.configured_routes().expect("routes");
    routes
        .iter_mut()
        .find(|route| route.profile.as_deref() == Some("wan"))
        .expect("wan route")
        .metric = Some(100);
    desired.set_configured_routes(routes).expect("set routes");
    let plan = plan_apply(&desired, None, &observed).expect("plan");
    let mut metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => {
                Some((route.link_name.clone(), route.metric))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    metrics.sort();
    assert_eq!(
        metrics,
        [
            ("eth0".to_owned(), Some(101)),
            ("eth1".to_owned(), Some(100)),
        ]
    );
}

#[test]
fn profile_restore_uses_global_static_route_metric_allocation() {
    let (desired, observed) = two_ethernet_static_route_state();
    let mut metrics = Vec::new();
    for profile in ["lan", "wan"] {
        let plan = plan_profile_restore(&desired, &observed, profile)
            .expect("profile restore plan");
        metrics.extend(plan.resources.iter().flat_map(|resource| {
            resource
                .operations
                .iter()
                .filter_map(|operation| match &operation.operation {
                    NetworkOperation::AddRoute(route) => {
                        Some((route.link_name.clone(), route.metric))
                    }
                    _ => None,
                })
        }));
    }
    metrics.sort();
    assert_eq!(
        metrics,
        [
            ("eth0".to_owned(), Some(100)),
            ("eth1".to_owned(), Some(101)),
        ]
    );
}

#[test]
fn static_route_without_metric_reuses_its_metric_on_gateway_change() {
    let previous = desired();
    let mut desired = previous.clone();
    desired.routes.config.as_mut().expect("routes")[0].next_hop_address =
        Some("192.0.2.2".to_owned());
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));

    let plan = plan_apply(&desired, Some(&previous), &observed)
        .expect("gateway change plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|operation| &operation.operation)
        .collect::<Vec<_>>();
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::RemoveRoute(route)
            if route.metric == Some(100)
                && route.gateway
                    == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddRoute(route)
            if route.metric == Some(100)
                && route.gateway
                    == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    )));
}

#[test]
fn ipv6_static_route_without_metric_uses_interface_type_default() {
    let mut desired = desired();
    let mut routes = desired.configured_routes().expect("routes");
    routes.push(StaticRoute {
        profile: Some("lan".to_owned()),
        destination: Some(
            IpPrefix::new(
                IpAddr::V6("2001:db8:2::".parse().expect("prefix")),
                64,
            )
            .expect("prefix"),
        ),
        gateway: None,
        preferred_source: None,
        table: 254,
        metric: None,

        ..Default::default()
    });
    desired.set_configured_routes(routes).expect("routes");
    let plan = plan_apply(&desired, None, &snapshot(true)).expect("IPv6 plan");
    let metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route)
                if route.family == IpFamily::Ipv6 =>
            {
                route.metric
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(metrics, [100]);
}

#[test]
fn selector_change_cleans_the_previous_link_before_using_the_new_one() {
    let previous = desired();
    let mut desired = previous.clone();
    set_selector_name(desired.interfaces.get_mut("lan").expect("lan"), "eth1");
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));
    observed.interfaces.push(live_interface(
        8,
        "eth1",
        InterfaceKind::Ethernet,
        true,
    ));

    let plan = plan_apply(&desired, Some(&previous), &observed).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::RemoveAddress(removed)
                    if removed.link == link_id()
            )
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::AddAddress(added)
                    if added.link.ifindex == 8
            )
        })
    }));
}

#[test]
fn autoconf_to_static_purges_slaac_addresses() {
    let previous = state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            None,
            None,
            Vec::new(),
            None,
            Some(ipv6_autoconf()),
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let static_address = IpPrefix::new(
        IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().expect("address")),
        64,
    )
    .expect("prefix");
    let desired = state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            None,
            None,
            vec![static_address],
            None,
            None,
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let link_local =
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("link-local"));
    let slaac =
        IpAddr::V6("2001:db8::abcd".parse::<Ipv6Addr>().expect("SLAAC"));
    let mut observed = snapshot(true);
    add_test_ipv6_address(&mut observed, "eth0", link_local, 64, None);
    add_test_ipv6_address(&mut observed, "eth0", slaac, 64, Some("600sec"));

    let plan = plan_apply(&desired, Some(&previous), &observed).expect("plan");
    let removed = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::RemoveAddress(id) => Some(id.address),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(removed.contains(&slaac));
    assert!(!removed.contains(&link_local));
}

#[test]
fn static_to_autoconf_purges_observed_slaac_addresses() {
    let static_address = IpPrefix::new(
        IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().expect("address")),
        64,
    )
    .expect("prefix");
    let previous = state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            None,
            None,
            vec![static_address],
            None,
            None,
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let desired = state(
        vec![interface(
            "lan",
            LinkSelector::Name("eth0".to_owned()),
            InterfaceKind::Ethernet,
            true,
            true,
            None,
            None,
            Vec::new(),
            None,
            Some(ipv6_autoconf()),
        )],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let slaac =
        IpAddr::V6("2001:db8::abcd".parse::<Ipv6Addr>().expect("SLAAC"));
    let mut observed = snapshot(true);
    add_test_ipv6_address(
        &mut observed,
        "eth0",
        static_address.address,
        static_address.prefix_len,
        None,
    );
    add_test_ipv6_address(&mut observed, "eth0", slaac, 64, Some("600sec"));

    let plan = plan_apply(&desired, Some(&previous), &observed).expect("plan");
    let removed = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::RemoveAddress(id) => Some(id.address),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(removed.contains(&static_address.address));
    assert!(removed.contains(&slaac));
}

fn dhcp_profile() -> Interface {
    interface(
        "lan",
        LinkSelector::Name("eth0".to_owned()),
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

fn dhcp_lease(address: [u8; 4], gateway: [u8; 4]) -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: link_id(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 7,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::from(address)), 24)
            .expect("lease address"),
        server: Ipv4Addr::from(gateway),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::from(gateway)),
            metric: 100,
        }],
        dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
        search_domains: vec!["example.test".to_owned()],
        mtu: Some(1400),
        original_mtu: Some(1500),
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 3_600_000,
    }
}

fn dhcp_observed(
    lease: &DhcpLease4,
    include_address: bool,
    include_route: bool,
) -> NetworkState {
    let mut observed = snapshot(true);
    if include_address {
        add_test_address(
            &mut observed,
            "eth0",
            lease.address.address,
            lease.address.prefix_len,
        );
    }
    if include_route && let Some(route) = lease.routes.first() {
        add_test_route(
            &mut observed,
            "0.0.0.0/0",
            &route
                .gateway
                .map_or("0.0.0.0".to_owned(), |gw| gw.to_string()),
            254,
            Some(lease.route_metric),
        );
    }
    observed
}

#[test]
fn dhcp_acquire_plans_address_default_route_and_mtu() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let plan = plan_dhcp4_lease(&profile, None, Some(&lease), &snapshot(true))
        .expect("acquire plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|operation| &operation.operation)
        .collect::<Vec<_>>();
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddAddress(id) if id.address == lease.address.address
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddRoute(route) if route.destination.is_none()
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::SetMtu { mtu: 1400, .. }
    )));
}

#[test]
fn explicit_profile_mtu_overrides_the_dhcp_mtu_option() {
    let mut profile = dhcp_profile();
    profile.base_mut().mtu = Some(1300);
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let plan = plan_dhcp4_lease(&profile, None, Some(&lease), &snapshot(true))
        .expect("DHCP plan with explicit MTU");
    assert!(plan.resources.iter().all(|resource| {
        resource.operations.iter().all(|operation| {
            !matches!(operation.operation, NetworkOperation::SetMtu { .. })
        })
    }));
}

#[test]
fn dhcp_route_does_not_replace_a_static_route_with_the_same_key() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut observed = snapshot(true);
    add_test_route(
        &mut observed,
        "0.0.0.0/0",
        "192.0.2.2",
        254,
        Some(lease.route_metric),
    );
    let error = plan_dhcp4_lease(&profile, None, Some(&lease), &observed)
        .expect_err("static route ownership conflict");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn dhcp_renewal_repairs_a_route_removed_before_the_address() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let observed = dhcp_observed(&lease, true, false);
    let plan =
        plan_dhcp4_lease(&profile, Some(&lease), Some(&lease), &observed)
            .expect("renewal repair");
    assert!(plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::AddRoute(_))
    }));
    assert!(!plan.resources[0].operations.iter().any(|operation| {
        matches!(operation.operation, NetworkOperation::AddAddress(_))
    }));
}

#[test]
fn dhcp_expiry_withdraws_address_route_and_managed_mtu() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut observed = dhcp_observed(&lease, true, true);
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .mtu = Some(1400);
    let plan = plan_dhcp4_lease(&profile, Some(&lease), None, &observed)
        .expect("expiry plan");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::RemoveAddress(_)
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::RemoveRoute(_)
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation.operation,
        NetworkOperation::SetMtu { mtu: 1500, .. }
    )));
}

#[test]
fn dhcp_expiry_keeps_an_identical_static_address() {
    let mut profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    profile.base_mut().ipv4 = Some(crate::InterfaceIpv4 {
        enabled: Some(true),
        addresses: Some(vec![crate::InterfaceIpAddr {
            ip: lease.address.address,
            prefix_length: lease.address.prefix_len,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..crate::InterfaceIpv4::default()
    });
    let observed = dhcp_observed(&lease, true, true);
    let plan = plan_dhcp4_lease(&profile, Some(&lease), None, &observed)
        .expect("expiry with static address");
    assert!(plan.resources[0].operations.iter().all(|operation| {
        !matches!(operation.operation, NetworkOperation::RemoveAddress(_))
    }));
    assert!(plan.resources[0].expectations.iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::Address { present: true, .. }
        )
    }));
}

#[test]
fn dhcp_replacement_swaps_the_default_route() {
    let profile = dhcp_profile();
    let old = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let new = dhcp_lease([192, 0, 2, 11], [192, 0, 2, 2]);
    let observed = dhcp_observed(&old, true, true);
    let plan = plan_dhcp4_lease(&profile, Some(&old), Some(&new), &observed)
        .expect("replacement plan");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::RemoveRoute(route)
            if route.gateway == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    )));
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::AddRoute(route)
            if route.gateway == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    )));
}

#[test]
fn dhcp_lease_routes_use_resolved_metrics() {
    let profile = dhcp_profile();
    let mut lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    lease.routes.push(Dhcp4Route {
        destination: None,
        gateway: Some(Ipv4Addr::new(192, 0, 2, 2)),
        metric: 101,
    });
    lease.routes.push(Dhcp4Route {
        destination: Some(
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
                .expect("classless prefix"),
        ),
        gateway: Some(Ipv4Addr::new(192, 0, 2, 254)),
        metric: 100,
    });
    let plan = plan_dhcp4_lease(&profile, None, Some(&lease), &snapshot(true))
        .expect("multi-route DHCP plan");
    let metrics = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => route.metric,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(metrics, [100, 101, 100]);
}

#[test]
fn dhcp_route_conflicts_with_same_metric_on_another_interface() {
    let profile = dhcp_profile();
    let lease = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut observed = snapshot(true);
    observed.interfaces.push(live_interface(
        8,
        "eth1",
        InterfaceKind::Ethernet,
        true,
    ));
    add_test_route_on(
        &mut observed,
        "eth1",
        "0.0.0.0/0",
        "192.0.2.2",
        254,
        Some(lease.route_metric),
    );
    let error = plan_dhcp4_lease(&profile, None, Some(&lease), &observed)
        .expect_err("cross-interface metric conflict");
    assert_eq!(error.code(), crate::ErrorCode::Conflict);
}

#[test]
fn dhcp_metric_change_removes_old_route_and_adds_new_metric() {
    let profile = dhcp_profile();
    let old = dhcp_lease([192, 0, 2, 10], [192, 0, 2, 1]);
    let mut new = old.clone();
    new.route_metric = 101;
    new.routes[0].metric = 101;
    let observed = dhcp_observed(&old, true, true);
    let plan = plan_dhcp4_lease(&profile, Some(&old), Some(&new), &observed)
        .expect("metric change plan");
    let operations = &plan.resources[0].operations;
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::RemoveRoute(route) if route.metric == Some(100)
    )));
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        NetworkOperation::AddRoute(route) if route.metric == Some(101)
    )));
}

fn missing_selector(name: &str) -> NetworkState {
    let mut state = desired();
    set_selector_name(state.interfaces.get_mut("lan").expect("lan"), name);
    state
}

#[test]
fn boot_classification_waits_for_physical_udev_readiness() {
    let desired = desired();
    let mut observed = snapshot(true);
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .udev_ready = Some(false);
    assert_eq!(
        classify_profile(desired.profile("lan").expect("lan"), &observed).state,
        ProfileBootState::UdevPending
    );
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .udev_ready = Some(true);
    assert_eq!(
        classify_profile(desired.profile("lan").expect("lan"), &observed).state,
        ProfileBootState::Ready
    );
}

#[test]
fn boot_restore_reapplies_wireguard_device_configuration() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "cn",
            "type": "wireguard",
            "state": "up",
            "auto-connect": true,
            "wireguard": {
                "private-key": "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=",
                "peers": [{
                    "public-key": "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=",
                    "endpoint": "198.51.100.20:51820"
                }]
            }
        }]
    }))
    .expect("desired WireGuard state");
    let observed = running_state(vec![live_interface(
        9,
        "cn",
        InterfaceKind::WireGuard,
        true,
    )]);
    let plan = plan_profile_restore(&desired, &observed, "cn")
        .expect("WireGuard boot restore plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetWireguard { link, .. }
                    if link == observed
                        .interface_by_name("cn")
                        .expect("cn link")
                        .link_id()
            )
        })
    }));
}

#[test]
fn non_unicast_route_without_next_hop_is_planned_globally() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "routes": {
            "config": [{
                "destination": "203.0.113.0/24",
                "route-type": "blackhole",
                "table-id": 100,
                "metric": 77
            }]
        }
    }))
    .expect("blackhole state");
    let observed = running_state(Vec::new());
    let plan = plan_apply(&desired, None, &observed).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.lease == crate::ResourceLeaseKey::GlobalRoutes
            && resource.operations.iter().any(|operation| {
                matches!(
                    &operation.operation,
                    NetworkOperation::AddRoute(route)
                        if route.route_type == Some(crate::RouteType::Blackhole)
                            && route.destination.map(|prefix| prefix.to_string())
                                == Some("203.0.113.0/24".to_owned())
                            && route.table == 100
                            && route.metric == Some(77)
                )
            })
    }));

    let mut observed = observed;
    observed.routes.running = Some(vec![RouteEntry {
        state: None,
        destination: Some("203.0.113.0/24".to_owned()),
        next_hop_interface: None,
        next_hop_address: None,
        metric: Some(77),
        table_id: Some(100),
        route_type: Some(crate::RouteType::Blackhole),
        source: None,
        ..Default::default()
    }]);
    let plan = plan_apply(&desired, None, &observed).expect("replan");
    assert!(
        plan.is_empty(),
        "existing blackhole route must be idempotent"
    );
    verify_plan(&plan, &observed).expect("verify");
}

#[test]
fn extended_route_properties_flow_into_managed_route() {
    let mut desired = desired();
    let routes = desired.routes.config.as_mut().expect("routes");
    let route = &mut routes[0];
    route.weight = Some(2);
    route.cwnd = Some(20);
    route.initcwnd = Some(10);
    route.initrwnd = Some(30);
    route.mtu = Some(1400);
    route.quickack = Some(true);
    route.advmss = Some(1360);
    let plan = plan_apply(&desired, None, &snapshot(true)).expect("plan");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                &operation.operation,
                NetworkOperation::AddRoute(route)
                    if route.weight == Some(2)
                        && route.cwnd == Some(20)
                        && route.initcwnd == Some(10)
                        && route.initrwnd == Some(30)
                        && route.mtu == Some(1400)
                        && route.quickack == Some(true)
                        && route.advmss == Some(1360)
            )
        })
    }));
}

#[test]
fn ecmp_routes_share_one_multipath_operation() {
    let (mut desired, observed) = two_ethernet_static_route_state();
    {
        let routes = desired.routes.config.as_mut().expect("routes");
        routes[0].destination = Some("198.51.100.0/24".to_owned());
        routes[0].metric = Some(100);
        routes[0].weight = Some(2);
        routes[1].destination = Some("198.51.100.0/24".to_owned());
        routes[1].metric = Some(100);
        routes[1].weight = Some(4);
    }
    let plan = plan_apply(&desired, None, &observed).expect("ECMP plan");
    let add_routes = plan
        .resources
        .iter()
        .flat_map(|resource| resource.operations.iter())
        .filter_map(|operation| match &operation.operation {
            NetworkOperation::AddRoute(route) => Some(route),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(add_routes.len(), 1, "ECMP must be one multipath route");
    let route = add_routes[0];
    assert_eq!(route.multipath.len(), 2);
    assert_eq!(route.multipath[0].link_name, "eth0");
    assert_eq!(route.multipath[0].weight, Some(2));
    assert_eq!(route.multipath[1].link_name, "eth1");
    assert_eq!(route.multipath[1].weight, Some(4));
}

#[test]
fn existing_ecmp_route_is_idempotent() {
    let (mut desired, mut observed) = two_ethernet_static_route_state();
    {
        let routes = desired.routes.config.as_mut().expect("routes");
        for route in routes.iter_mut() {
            route.destination = Some("198.51.100.0/24".to_owned());
            route.metric = Some(100);
        }
    }
    observed.routes.running = Some(vec![
        RouteEntry {
            state: None,
            destination: Some("198.51.100.0/24".to_owned()),
            next_hop_interface: Some("eth0".to_owned()),
            next_hop_address: Some("192.0.2.1".to_owned()),
            metric: Some(100),
            table_id: Some(254),
            weight: Some(1),
            route_type: None,
            source: None,
            ..Default::default()
        },
        RouteEntry {
            state: None,
            destination: Some("198.51.100.0/24".to_owned()),
            next_hop_interface: Some("eth1".to_owned()),
            next_hop_address: Some("198.51.100.1".to_owned()),
            metric: Some(100),
            table_id: Some(254),
            weight: Some(1),
            route_type: None,
            source: None,
            ..Default::default()
        },
    ]);
    let plan = plan_apply(&desired, None, &observed).expect("replan");
    assert!(!plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|operation| {
            matches!(
                operation.operation,
                NetworkOperation::AddRoute(_)
                    | NetworkOperation::RemoveRoute(_)
            )
        })
    }));
    assert!(plan.resources.iter().any(|resource| {
        resource.expectations.iter().any(|expectation| {
            matches!(
                expectation,
                NetworkExpectation::Route { present: true, .. }
            )
        })
    }));
}

#[test]
fn ipv4_forwarding_plans_reversible_sysctl_operation() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .ipv4
        .as_mut()
        .expect("ipv4")
        .forwarding = Some(true);
    let mut observed = snapshot(true);
    add_test_address(&mut observed, "eth0", address().address, 24);
    add_test_route(&mut observed, "0.0.0.0/0", "192.0.2.1", 254, Some(100));
    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .ipv4
        .as_mut()
        .expect("ipv4")
        .forwarding = Some(false);

    let plan = plan_apply(&desired, None, &observed).expect("forwarding plan");
    let planned = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .find(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetIpv4Forwarding { .. }
            )
        })
        .expect("forwarding operation");
    assert!(matches!(
        &planned.operation,
        NetworkOperation::SetIpv4Forwarding {
            link_name,
            forwarding: true,
            ..
        } if link_name == "eth0"
    ));
    assert!(matches!(
        &planned.inverse,
        NetworkOperation::SetIpv4Forwarding {
            forwarding: false,
            ..
        }
    ));
    assert!(!operation_is_satisfied(&planned.operation, &observed));

    observed
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .base_mut()
        .ipv4
        .as_mut()
        .expect("ipv4")
        .forwarding = Some(true);
    assert!(operation_is_satisfied(&planned.operation, &observed));
    verify_plan(&plan, &observed).expect("forwarding verification");
    assert!(
        plan_apply(&desired, None, &observed)
            .expect("replan satisfied forwarding")
            .is_empty()
    );
}

#[test]
fn carrier_activation_plans_ipv4_forwarding() {
    let mut desired = desired();
    desired
        .interfaces
        .get_mut("lan")
        .expect("lan")
        .base_mut()
        .ipv4
        .as_mut()
        .expect("ipv4")
        .forwarding = Some(true);
    let plan =
        plan_carrier_activation(&desired, None, &snapshot(true), link_id())
            .expect("forwarding carrier plan")
            .expect("matching carrier profile");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| {
            matches!(
                planned.operation,
                NetworkOperation::SetIpv4Forwarding {
                    forwarding: true,
                    ..
                }
            )
        })
    }));
}
