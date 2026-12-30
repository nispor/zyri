// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use zyri::{
    AddressId, BaseInterface, Dhcp4Config, Dhcp4Route, DhcpLease4, DhcpLease6,
    ErrorCode, EthernetInterface, Interface, InterfaceKind, InterfaceLinkState,
    InterfaceState, IpPrefix, LinkId, LinkSelector, NetworkOperation,
    NetworkState, ResourceLeaseKey, WifiConfig, WifiPhyInterface, WifiState,
    WireguardInterface,
};

use crate::{
    configuration::{ConfigurationService, select_missing_address},
    control::DaemonPolicy,
    dhcp_session::Dhcp4SessionIdentity,
    event::EventBus,
    observation::{ObservationClient, ObservationService},
    operation::{PendingObservationQueries, PendingOperations, PendingQueries},
    persistence::PersistenceStore,
    switch::{
        ApplyEvent, Endpoint, EventPayload, ObserveEvent, OperationEvent,
        TaskId,
    },
};

fn live_ethernet(
    name: &str,
    ifindex: u32,
    up: bool,
    carrier: bool,
) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: if up {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        },
        link_state: Some(if carrier {
            InterfaceLinkState::Up
        } else {
            InterfaceLinkState::Down
        }),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        ifindex,
        carrier,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn live_wireguard(name: &str, ifindex: u32) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Up),
        mtu: Some(1420),
        mac_address: Some("02:00:00:00:00:02".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:02".to_owned()),
        ifindex,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::Wireguard(WireguardInterface {
        base,
        wireguard: None,
    })
}

fn live_wifi(name: &str, ifindex: u32) -> Interface {
    let base = BaseInterface {
        name: name.to_owned(),
        kernel_iface_name: name.to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Up),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        ifindex,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::WifiPhy(WifiPhyInterface { base, wifi: None })
}

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn persistence() -> (Arc<PersistenceStore>, PathBuf) {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "zyri-configuration-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let (store, loaded) = PersistenceStore::open_with_config_directory(
        root.join("state"),
        Some(root.join("config")),
        root.join("runtime"),
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("persistence store");
    assert!(loaded.is_none());
    (store, root)
}

fn configuration(
    observation: Arc<ObservationService>,
    persistence: Arc<PersistenceStore>,
) -> Arc<ConfigurationService> {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let resolver = std::env::temp_dir().join(format!(
        "zyri-configuration-resolv-{}-{sequence}.conf",
        std::process::id()
    ));
    let _ = fs::remove_file(&resolver);
    Arc::new(ConfigurationService::new(
        ObservationClient::direct(observation),
        persistence,
        None,
        resolver,
        &std::env::temp_dir(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_config_is_empty_before_first_commit() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    assert_eq!(service.show(), (0, None));
    assert!(service.summary().contains("no desired"));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_configuration_is_rejected_before_operation_creation() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let mut invalid = NetworkState::empty();
    invalid.version = 99;
    let context = crate::operation::OperationHandle::detached(
        1,
        Instant::now() + Duration::from_secs(2),
    );
    let error = service
        .apply_direct(&context, invalid, zyri_ipc::ApplyOptions::default())
        .expect_err("invalid config");
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn carrier_activation_commit_does_not_rewrite_saved_configuration() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = NetworkState::empty();
    service
        .commit_apply(0, &desired, Some(1), true, None)
        .expect("initial configuration commit");
    assert_eq!(service.show(), (1, Some(desired.clone())));

    service
        .commit_activation(1)
        .expect("carrier activation commit");
    assert_eq!(service.show(), (1, Some(desired)));
    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_carrier_activation_is_ignored_before_planning() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = NetworkState::empty();
    service
        .commit_apply(0, &desired, None, true, None)
        .expect("initial configuration commit");
    let current_revision = service.show().0;

    let mut stale_desired = desired;
    stale_desired.version = 99;
    let context = crate::operation::OperationHandle::detached(
        2,
        Instant::now() + Duration::from_secs(2),
    );
    service
        .activate_carrier(
            &context,
            &stale_desired,
            current_revision - 1,
            LinkId::new(7),
        )
        .expect("stale carrier activation must be skipped");
    assert_eq!(service.show().0, current_revision);

    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciler_materializes_wifi_cfg_l3_after_association() {
    use zyri::{NetworkOperation, plan_profile_restore};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = crate::test_support::state(serde_json::json!({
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
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Home"}
            }
        ]
    }));
    service
        .commit_apply(0, &desired, None, true, None)
        .expect("commit saved Wi-Fi profile");

    let mut link = live_wifi("wlan0", 7);
    if let Interface::WifiPhy(interface) = &mut link {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let observed = NetworkState::from_interfaces(vec![link]);

    let (_, raw_desired) = service.show();
    assert!(
        raw_desired
            .as_ref()
            .expect("saved state")
            .profile("wlan0")
            .expect("PHY profile")
            .addresses()
            .is_empty(),
        "the userspace profile owns the saved L3 configuration"
    );

    let (_, materialized) = service.reconciler_desired(&observed);
    let materialized = materialized.expect("materialized desired state");
    assert_eq!(
        materialized
            .profile("wlan0")
            .expect("materialized PHY profile")
            .addresses(),
        vec![
            IpPrefix::new("192.0.2.99".parse().expect("address"), 24)
                .expect("prefix")
        ]
    );
    let plan = plan_profile_restore(&materialized, &observed, "wlan0")
        .expect("link-up restore plan");
    assert!(
        plan.resources
            .iter()
            .flat_map(|resource| &resource.operations)
            .any(|operation| matches!(
                &operation.operation,
                NetworkOperation::AddAddress(id)
                    if id.address
                        == "192.0.2.99"
                            .parse::<std::net::IpAddr>()
                            .expect("address")
            )),
        "link-up restore must add the static address from the wifi-cfg profile"
    );

    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_activation_skips_bare_wifi_phy_and_clears_stale_retry() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let sender = crate::test_support::event_sender();
    let desired = crate::test_support::state(serde_json::json!({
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
                "ipv4": {
                    "enabled": true,
                    "dhcp": false,
                    "address": [{
                        "ip": "192.0.2.99",
                        "prefix-length": 24
                    }]
                },
                "wifi": {"ssid": "Home"}
            }
        ]
    }));
    service
        .commit_apply(0, &desired, None, true, None)
        .expect("commit saved Wi-Fi profile");
    let revision = service.show().0;
    {
        let mut boot = service
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.explicitly_applied_revision = None;
        boot.retries.insert(
            (ResourceLeaseKey::Link(LinkId::new(7)), revision, 0),
            super::BootRetry {
                attempts: 1,
                retry_at: Some(Instant::now() - Duration::from_secs(1)),
            },
        );
    }

    let mut link = live_wifi("wlan0", 7);
    if let Interface::WifiPhy(interface) = &mut link {
        interface.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    let observed = NetworkState::from_interfaces(vec![link]);

    service
        .reconcile_boot_activation(&observed, &sender)
        .expect("boot reconciliation");

    assert!(
        service
            .persistence_status()
            .boot_activations
            .iter()
            .all(|status| status.profile != "wlan0")
    );

    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn wifi_rollback_marks_connect_only_network_absent() {
    let previous = crate::test_support::state(serde_json::json!({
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
    }));
    let attempted = crate::test_support::state(serde_json::json!({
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
            },
            {
                "name": "Guest",
                "profile-name": "Guest",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Guest",
                    "password": "wrong-password",
                    "base-iface": "Home"
                }
            }
        ]
    }));

    let rollback =
        super::wifi_connect_rollback_state(Some(&previous), &attempted);
    let home = rollback
        .interfaces
        .wifi_profiles()
        .find(|interface| {
            interface.wifi().is_some_and(|wifi| wifi.ssid == "Home")
        })
        .expect("saved Home profile");
    assert_eq!(home.base().state, InterfaceState::Up);
    let guest = rollback
        .interfaces
        .wifi_profiles()
        .find(|interface| {
            interface.wifi().is_some_and(|wifi| wifi.ssid == "Guest")
        })
        .expect("attempted Guest profile");
    assert_eq!(guest.base().state, InterfaceState::Absent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absent_and_udev_pending_profiles_are_visible_without_operations() {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "zyri-boot-status-{}-{sequence}",
        std::process::id()
    ));
    let state = root.join("state");
    let config = root.join("config");
    let runtime = root.join("runtime");
    let desired = crate::test_support::ethernet_state("lan", "eth0");
    let (store, _) = PersistenceStore::open_with_config_directory(
        state.clone(),
        Some(config.clone()),
        runtime.clone(),
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("persistence");
    store
        .commit(&crate::persistence::LoadedConfiguration::new(
            1,
            desired.clone(),
        ))
        .expect("persist desired state");
    let (persistence, loaded) = PersistenceStore::open_with_config_directory(
        state,
        Some(config),
        runtime,
        zyri_ipc::RestorePolicy::Degraded,
    )
    .expect("reload persistence");
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let service = Arc::new(ConfigurationService::new(
        ObservationClient::direct(observation),
        persistence,
        loaded,
        std::env::temp_dir().join("zyri-configuration-loaded-resolv.conf"),
        &std::env::temp_dir(),
    ));
    let sender = crate::test_support::event_sender();
    let empty = NetworkState::empty();
    service
        .reconcile_boot_activation(&empty, &sender)
        .expect("absent reconciliation");
    assert_eq!(
        service.persistence_status().boot_activations[0].state,
        zyri_ipc::BootActivationState::Absent
    );

    let snapshot = NetworkState::from_interfaces(vec![live_ethernet(
        "eth0", 7, false, false,
    )]);
    service
        .reconcile_boot_activation(&snapshot, &sender)
        .expect("ready reconciliation");
    fs::remove_dir_all(root).expect("remove state directory");
}

#[test]
fn wifi_connect_builds_a_valid_persisted_profile() {
    use zyri::WifiSecurity;

    let link = LinkId::new(7);
    let snapshot =
        NetworkState::from_interfaces(vec![live_wifi("wlan0", link.ifindex)]);
    let mut desired = NetworkState::empty();
    let profile = super::prepare_wifi_connect(
        &mut desired,
        &snapshot,
        "Home",
        Some("12345678".to_owned()),
        true,
    )
    .expect("prepare Wi-Fi connect");
    desired.validate().expect("valid desired state");
    let merged = crate::configuration::tests_merged_wifi(
        desired.clone(),
        snapshot.clone(),
    )
    .expect("merged Wi-Fi state");
    merged
        .gen_state_for_apply()
        .validate()
        .expect("connect apply state validates");

    assert_eq!(profile, "Home");
    let profile = desired.profile("Home").expect("Wi-Fi profile");
    assert_eq!(profile.kind().ok(), Some(InterfaceKind::Wifi));
    assert_eq!(
        profile.selector().expect("selector"),
        LinkSelector::PermanentMac("02:00:00:00:00:01".to_owned())
    );
    assert!(profile.dhcp4().is_some());
    let wifi = desired.wifi_for_profile("Home").expect("wifi policy");
    assert_eq!(wifi.profile, "Home");
    assert_eq!(wifi.networks[0].security, WifiSecurity::Wpa2Psk);
    assert!(wifi.networks[0].hidden);
    assert_eq!(wifi.networks[0].password.as_deref(), Some("12345678"));
}

#[test]
fn up_state_marks_the_saved_profile_up_with_its_routes_and_rules() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "office",
            "type": "ethernet",
            "state": "down",
            "auto-connect": false,
            "ipv4": {"enabled": true, "dhcp": true}
        }],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "office"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "unrelated"
                }
            ]
        },
        "route-rules": {
            "config": [{
                "family": "ipv4",
                "iif": "eth0",
                "priority": 100,
                "route-table": 100
            }]
        }
    }));

    let profile =
        super::find_saved_profile(&saved, "office").expect("profile name");
    let desired = super::up_state_for_profile(&saved, profile);
    assert_eq!(desired.interfaces.len(), 1);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.profile_id(), "office");
    assert!(target.base().state.is_up());
    assert_eq!(
        target.base().auto_connect,
        Some(zyri::InterfaceAutoConnect::Bool(false)),
        "explicit activation must not change the saved policy"
    );
    assert_eq!(
        desired
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|route| route.destination.as_deref())
            .collect::<Vec<_>>(),
        ["198.51.100.0/24"]
    );
    assert_eq!(
        desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default()
            .iter()
            .filter_map(|rule| rule.iif.as_deref())
            .collect::<Vec<_>>(),
        ["eth0"]
    );
    assert!(super::find_saved_profile(&saved, "eth0").is_some());
    assert!(super::find_saved_profile(&saved, "missing").is_none());
}

#[test]
fn up_state_for_a_wifi_profile_includes_its_phy() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "down"
            },
            {
                "name": "office-network",
                "type": "wifi-cfg",
                "state": "down",
                "wifi": {
                    "ssid": "OfficeNetwork",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "OfficeNetwork").expect("SSID");
    assert_eq!(
        super::wifi_activation_target(&saved, profile),
        Some(("wlan0".to_owned(), "OfficeNetwork".to_owned()))
    );
    let desired = super::up_state_for_profile(&saved, profile);
    assert_eq!(
        desired
            .interfaces
            .iter()
            .map(Interface::name)
            .collect::<Vec<_>>(),
        ["wlan0", "office-network"]
    );
    assert!(
        desired
            .interfaces
            .iter()
            .all(|interface| interface.base().state.is_up())
    );
}

#[test]
fn up_state_prioritizes_the_requested_wifi_profile_over_saved_fallbacks() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Gris-X9",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Gris-X9",
                    "base-iface": "wlan0"
                }
            },
            {
                "name": "Gris-WIFI6",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Gris-WIFI6",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "Gris-WIFI6").expect("SSID");
    let desired = super::up_state_for_profile(&saved, profile);
    let wifi = desired.wifi_for_profile("wlan0").expect("Wi-Fi PHY policy");
    assert_eq!(
        wifi.networks
            .iter()
            .map(|network| network.ssid.as_str())
            .collect::<Vec<_>>(),
        ["Gris-X9", "Gris-WIFI6"]
    );
    let fallback = &wifi.networks[0];
    let target = &wifi.networks[1];
    assert!(
        target.priority > fallback.priority,
        "the explicitly activated profile must win scan selection"
    );
}

#[test]
fn boot_retry_backoff_prevents_tight_retry_loops() {
    use std::time::{Duration, Instant};

    use zyri::{Error, ErrorCode, LinkId, ResourceLeaseKey, Retryability};

    use super::{
        BootRetry, BootRuntime, boot_attempt_allowed, boot_retry_after,
        boot_retry_due,
    };

    let now = Instant::now();
    let lease = ResourceLeaseKey::Link(LinkId::new(4));
    let attempt = (lease, 1, 1);
    let mut boot = BootRuntime::default();
    assert!(boot_attempt_allowed(&boot, lease, &attempt, now));
    boot.attempted.insert(attempt);
    assert!(
        !boot_attempt_allowed(&boot, lease, &attempt, now),
        "a completed attempt without a retry must remain suppressed"
    );
    let retry = boot_retry_after(Retryability::AfterDelay, 1, now);
    assert_eq!(retry.retry_at, Some(now + Duration::from_millis(2_000)));
    assert!(!boot_retry_due(&retry, now));
    assert!(!boot_retry_due(&retry, now + Duration::from_millis(1_999)));
    assert!(boot_retry_due(&retry, now + Duration::from_millis(2_000)));

    let capped = boot_retry_after(Retryability::AfterDelay, 32, now);
    assert_eq!(
        capped.retry_at,
        Some(now + Duration::from_secs(60)),
        "boot retries must be bounded"
    );

    let permanent = Error::new(
        ErrorCode::InvalidRequest,
        "invalid saved profile",
        Retryability::Never,
    );
    let permanent_retry = boot_retry_after(permanent.retryability(), 1, now);
    assert_eq!(
        permanent_retry,
        BootRetry {
            attempts: 1,
            retry_at: None,
        }
    );
    boot.retries.insert(attempt, permanent_retry);
    assert!(
        !boot_attempt_allowed(
            &boot,
            lease,
            &attempt,
            now + Duration::from_secs(60)
        ),
        "a non-retryable failure must not be retried in a tight loop"
    );

    boot.retries.insert(attempt, retry);
    assert!(!boot_attempt_allowed(
        &boot,
        lease,
        &attempt,
        now + Duration::from_millis(1_999)
    ));
    assert!(boot_attempt_allowed(
        &boot,
        lease,
        &attempt,
        now + Duration::from_millis(2_000)
    ));
}

#[test]
fn wifi_conflict_message_has_no_alignment_padding() {
    let error = super::ConfigurationService::wifi_associated_elsewhere_error(
        "wlan0",
        "Gris-X9",
        "Gris-WIFI6",
    );
    assert_eq!(
        error.message(),
        "Wi-Fi profile \"wlan0\" is associated with \"Gris-X9\" while waiting \
         for \"Gris-WIFI6\""
    );
}

#[test]
fn down_state_downs_a_physical_profile_and_purges_l3() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "profile-name": "office",
            "type": "ethernet",
            "state": "up",
            "auto-connect": true,
            "ipv4": {
                "enabled": true,
                "dhcp": true,
                "address": [{
                    "ip": "192.0.2.10",
                    "prefix-length": 24
                }]
            },
            "ipv6": {
                "enabled": true,
                "autoconf": true,
                "address": [{
                    "ip": "2001:db8::10",
                    "prefix-length": 64
                }]
            }
        }],
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "office"
            }]
        },
        "route-rules": {
            "config": [{
                "family": "ipv4",
                "iif": "eth0",
                "priority": 100,
                "route-table": 100
            }]
        }
    }));

    let profile =
        super::find_saved_profile(&saved, "office").expect("profile name");
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Down);
    assert_eq!(target.base().auto_connect, profile.base().auto_connect);
    let ipv4 = target.base().ipv4.as_ref().expect("IPv4");
    assert_eq!(ipv4.enabled, Some(false));
    assert_eq!(ipv4.dhcp, Some(false));
    assert_eq!(ipv4.addresses, Some(Vec::new()));
    let ipv6 = target.base().ipv6.as_ref().expect("IPv6");
    assert_eq!(ipv6.enabled, Some(true));
    assert_eq!(ipv6.autoconf, Some(false));
    assert_eq!(ipv6.dhcp, Some(false));
    assert_eq!(ipv6.addresses, Some(Vec::new()));
    assert_eq!(
        desired
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|route| route.state)
            .collect::<Vec<_>>(),
        [Some(zyri::RouteState::Absent)]
    );
    assert_eq!(
        desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default()
            .iter()
            .map(|rule| rule.state)
            .collect::<Vec<_>>(),
        [Some(zyri::RouteRuleState::Absent)]
    );
}

#[test]
fn down_state_removes_a_virtual_profile() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "dummy0",
            "type": "dummy",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }));

    let profile = super::find_saved_profile(&saved, "dummy0").expect("dummy");
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Absent);
    assert_eq!(
        target.base().ipv4.as_ref().and_then(|ipv4| ipv4.dhcp),
        Some(false)
    );
}

#[test]
fn down_state_drops_a_wifi_cfg_network_from_the_phy_policy() {
    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "office-network",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "OfficeNetwork",
                    "base-iface": "wlan0"
                }
            }
        ]
    }));

    let profile =
        super::find_saved_profile(&saved, "OfficeNetwork").expect("SSID");
    assert_eq!(saved.wifi_for_profile("wlan0").unwrap().networks.len(), 1);
    let desired = super::down_state_for_profile(&saved, profile);
    let target = desired.interfaces.iter().next().expect("target profile");
    assert_eq!(target.base().state, InterfaceState::Down);
    assert!(desired.wifi_for_profile("wlan0").is_none());
}

fn managed_wifi(
    ifindex: u32,
    ssid: Option<&str>,
    has_l3: bool,
) -> super::ManagedWifiPhy {
    let wifi_state = if ssid.is_some() {
        zyri::WifiState::Completed
    } else {
        zyri::WifiState::Disconnected
    };
    managed_wifi_in_state(ifindex, ssid, has_l3, Some(wifi_state))
}

fn managed_wifi_in_state(
    ifindex: u32,
    ssid: Option<&str>,
    has_l3: bool,
    wifi_state: Option<zyri::WifiState>,
) -> super::ManagedWifiPhy {
    super::ManagedWifiPhy {
        link: LinkId::new(ifindex),
        interface: live_wifi("wlan0", ifindex),
        observed_name: "wlan0".to_owned(),
        ssid: ssid.map(str::to_owned),
        wifi_state,
        has_l3,
    }
}

#[test]
fn first_wifi_association_marks_l3_for_reapply() {
    use super::{WifiLinkRuntime, update_wifi_link_runtime};

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        Instant::now(),
    );

    assert!(decision.purge_links.is_empty());
    assert!(runtime[&LinkId::new(7)].needs_l3_reapply);
}

#[test]
fn wifi_disconnect_waits_for_grace_before_ip_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let phy = managed_wifi(7, None, true);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();

    let decision =
        update_wifi_link_runtime(std::slice::from_ref(&phy), &mut runtime, now);
    assert!(decision.purge_links.is_empty());
    assert!(!decision.l3_blocked_links.contains(&LinkId::new(7)));
    assert_eq!(
        runtime[&LinkId::new(7)].purge_deadline,
        Some(now + WIFI_DISCONNECT_PURGE_GRACE)
    );

    let decision = update_wifi_link_runtime(
        std::slice::from_ref(&phy),
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE / 2,
    );
    assert!(decision.purge_links.is_empty());

    let decision = update_wifi_link_runtime(
        std::slice::from_ref(&phy),
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert_eq!(
        decision.disconnected_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert!(!decision.l3_blocked_links.contains(&LinkId::new(7)));

    let decision = update_wifi_link_runtime(
        &[phy],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.l3_blocked_links.contains(&LinkId::new(7)));
}

#[test]
fn wifi_connecting_with_stale_l3_does_not_schedule_a_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    for state in [
        zyri::WifiState::Scanning,
        zyri::WifiState::Connecting,
        zyri::WifiState::Unknown,
    ] {
        let phy = managed_wifi_in_state(7, None, true, Some(state));
        let decision = update_wifi_link_runtime(&[phy], &mut runtime, now);
        assert!(decision.purge_links.is_empty());
        assert!(
            runtime[&LinkId::new(7)].purge_deadline.is_none(),
            "{state:?} must not start the disconnect purge timer"
        );
    }

    let phy = managed_wifi_in_state(
        7,
        None,
        true,
        Some(zyri::WifiState::Disconnected),
    );
    let decision = update_wifi_link_runtime(&[phy], &mut runtime, now);
    assert!(decision.purge_links.is_empty());
    assert_eq!(
        runtime[&LinkId::new(7)].purge_deadline,
        Some(now + WIFI_DISCONNECT_PURGE_GRACE)
    );

    let phy = managed_wifi_in_state(7, None, true, None);
    let decision = update_wifi_link_runtime(&[phy], &mut runtime, now);
    assert!(decision.purge_links.is_empty());
    assert_eq!(
        runtime[&LinkId::new(7)].purge_deadline,
        Some(now + WIFI_DISCONNECT_PURGE_GRACE)
    );
}

#[test]
fn wifi_reconnect_to_same_ssid_cancels_disconnect_purge() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let disconnected = managed_wifi(7, None, true);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    let _ = update_wifi_link_runtime(&[disconnected], &mut runtime, now);
    assert!(
        update_wifi_link_runtime(
            &[managed_wifi(7, Some("Home"), true)],
            &mut runtime,
            now + WIFI_DISCONNECT_PURGE_GRACE / 2,
        )
        .purge_links
        .is_empty()
    );
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE * 2,
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.disconnected_links.is_empty());
}

#[test]
fn wifi_ssid_change_purges_previous_ip_before_reconfiguration() {
    use super::{WifiLinkRuntime, update_wifi_link_runtime};

    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    let now = Instant::now();
    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now,
    );
    assert!(decision.purge_links.is_empty());

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Office"), true)],
        &mut runtime,
        now + std::time::Duration::from_millis(1),
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([LinkId::new(7)])
    );
    assert!(decision.disconnected_links.is_empty());
    assert!(
        !decision.l3_blocked_links.contains(&LinkId::new(7)),
        "the new SSID L3 must be applied in the same operation after the purge"
    );
}

#[test]
fn wifi_ssid_change_replaces_previous_projected_l3_and_routes() {
    use super::clear_projected_wifi_phy_l3;

    let saved = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "type": "wifi-phy",
                "state": "up",
                "auto-connect": true
            },
            {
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
                "wifi": {"ssid": "SweatHome5G", "base-iface": "wlan0"}
            },
            {
                "name": "Gris-X9",
                "type": "wifi-cfg",
                "state": "up",
                "ipv4": {"enabled": true, "dhcp": true},
                "wifi": {"ssid": "Gris-X9", "base-iface": "wlan0"}
            }
        ],
        "routes": {
            "config": [{
                "destination": "0.0.0.0/0",
                "next-hop-interface": "SweatHome5G",
                "next-hop-address": "172.17.2.1",
                "metric": 100
            }]
        }
    }));
    let wifi_observed = |ssid: &str| {
        let mut link = live_wifi("wlan0", 7);
        if let Interface::WifiPhy(phy) = &mut link {
            phy.wifi = Some(WifiConfig {
                ssid: ssid.to_owned(),
                state: Some(WifiState::Completed),
                ..WifiConfig::default()
            });
        }
        NetworkState::from_interfaces(vec![link])
    };

    // The runtime desired state carries the previous SSID's projected address
    // on the PHY after it was associated.
    let old_observed = wifi_observed("SweatHome5G");
    let mut previous = saved.clone();
    previous.bind_wifi_profiles(Some(&old_observed));
    previous.project_connected_wifi_profiles(&old_observed);
    assert_eq!(
        previous
            .profile("wlan0")
            .expect("projected PHY")
            .addresses()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["172.17.2.5/24".to_owned()]
    );

    // After re-association to a DHCP profile, the L3 state intentionally omits
    // the address list and static routes belonging to SweatHome5G.
    let observed = wifi_observed("Gris-X9");
    let mut projected = saved.clone();
    projected.bind_wifi_profiles(Some(&observed));
    projected.project_connected_wifi_profiles(&observed);
    let mut l3_state = NetworkState::empty();
    l3_state.version = projected.version;
    l3_state.interfaces.push(
        projected
            .interfaces
            .wifi_cfg("Gris-X9")
            .expect("new connected profile")
            .clone(),
    );
    l3_state.interfaces.push(
        projected
            .profile("wlan0")
            .expect("new projected PHY")
            .clone(),
    );

    clear_projected_wifi_phy_l3(&mut previous, &l3_state);
    let merged = zyri::MergedNetworkState::from_observed(
        l3_state,
        Some(previous),
        observed,
    )
    .expect("merged Wi-Fi L3 state");
    let committed = merged.gen_state_for_save();
    let phy = committed.profile("wlan0").expect("committed PHY");
    assert!(phy.addresses().is_empty(), "stale static address kept");
    assert_eq!(
        phy.base().ipv4.as_ref().and_then(|ipv4| ipv4.dhcp),
        Some(true)
    );

    let operations = merged
        .plan()
        .expect("Wi-Fi L3 plan")
        .resources
        .into_iter()
        .flat_map(|resource| resource.operations)
        .map(|planned| planned.operation)
        .collect::<Vec<_>>();
    assert!(
        !operations.iter().any(|operation| matches!(
            operation,
            NetworkOperation::AddAddress(id)
                if id.address
                    == "172.17.2.5"
                        .parse::<std::net::IpAddr>()
                        .expect("old address")
        )),
        "the old SSID address must not be re-applied: {operations:?}"
    );
    assert!(
        !operations.iter().any(|operation| matches!(
            operation,
            NetworkOperation::AddRoute(route)
                if route.destination
                    == Some(
                        zyri::IpPrefix::new(
                            "0.0.0.0".parse().expect("destination"),
                            0
                        )
                        .expect("default route")
                    )
        )),
        "the old SSID static route must not be re-applied: {operations:?}"
    );
}

#[test]
fn wifi_purge_state_clears_ip_and_running_routes() {
    let managed = vec![managed_wifi(7, None, true)];
    let mut observed =
        crate::test_support::running_state(vec![live_wifi("wlan0", 7)]);
    observed.routes.running = Some(vec![zyri::RouteEntry {
        state: None,
        destination: Some("0.0.0.0/0".to_owned()),
        next_hop_interface: Some("wlan0".to_owned()),
        next_hop_address: Some("192.0.2.1".to_owned()),
        metric: Some(100),
        table_id: Some(254),
        route_type: None,
        source: None,

        ..Default::default()
    }]);
    let purge = super::wifi_phy_purge_state(
        &managed,
        &std::collections::BTreeSet::from([LinkId::new(7)]),
        &observed,
        1,
    );
    let phy = purge.interfaces.iter().next().expect("purge PHY");
    let ipv4 = phy.base().ipv4.as_ref().expect("IPv4 purge");
    assert_eq!(ipv4.enabled, Some(false));
    assert_eq!(ipv4.dhcp, Some(false));
    assert!(ipv4.addresses.as_ref().is_some_and(Vec::is_empty));
    let ipv6 = phy.base().ipv6.as_ref().expect("IPv6 purge");
    assert_eq!(ipv6.enabled, Some(true));
    assert_eq!(ipv6.autoconf, Some(false));
    assert!(ipv6.addresses.as_ref().is_some_and(Vec::is_empty));
    let route = purge
        .routes
        .config
        .as_deref()
        .and_then(|routes| routes.first())
        .expect("running route purge");
    assert_eq!(route.state, Some(zyri::RouteState::Absent));
}

#[test]
fn wifi_address_purge_plan_removes_observed_unicast_addresses_and_routes() {
    let managed = vec![managed_wifi(7, None, true)];
    let mut observed =
        crate::test_support::running_state(vec![live_wifi("wlan0", 7)]);
    let phy = observed
        .interfaces
        .iter_mut()
        .next()
        .expect("observed Wi-Fi PHY");
    phy.base_mut().ipv4 = Some(zyri::InterfaceIpv4 {
        enabled: Some(true),
        dhcp: Some(true),
        addresses: Some(vec![zyri::InterfaceIpAddr {
            ip: "192.0.2.5".parse().expect("IPv4"),
            prefix_length: 24,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..zyri::InterfaceIpv4::default()
    });
    phy.base_mut().ipv6 = Some(zyri::InterfaceIpv6 {
        enabled: Some(true),
        autoconf: Some(true),
        addresses: Some(vec![
            zyri::InterfaceIpAddr {
                ip: "fe80::1".parse().expect("link-local"),
                prefix_length: 64,
                valid_life_time: None,
                preferred_life_time: None,
            },
            zyri::InterfaceIpAddr {
                ip: "2001:db8::5".parse().expect("global IPv6"),
                prefix_length: 64,
                valid_life_time: None,
                preferred_life_time: None,
            },
        ]),
        ..zyri::InterfaceIpv6::default()
    });
    observed.routes.running = Some(vec![zyri::RouteEntry {
        state: None,
        destination: Some("0.0.0.0/0".to_owned()),
        next_hop_interface: Some("wlan0".to_owned()),
        next_hop_address: Some("192.0.2.1".to_owned()),
        metric: Some(100),
        table_id: Some(254),
        route_type: None,
        source: None,

        ..Default::default()
    }]);

    let plan = super::wifi_phy_address_purge_plan(
        &managed,
        &std::collections::BTreeSet::from([LinkId::new(7)]),
        &observed,
    );
    let operations = &plan.resources[0].operations;
    let removed_addresses = operations
        .iter()
        .filter_map(|operation| match &operation.operation {
            zyri::NetworkOperation::RemoveAddress(id) => {
                Some(id.address.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        removed_addresses,
        vec!["192.0.2.5".to_owned(), "2001:db8::5".to_owned()]
    );
    assert!(operations.iter().any(|operation| matches!(
        &operation.operation,
        zyri::NetworkOperation::RemoveRoute(route)
            if route.link == LinkId::new(7)
                && route.gateway
                    == Some("192.0.2.1".parse().expect("gateway"))
    )));
}

#[test]
fn wifi_purge_retry_backoff_is_not_cleared_by_reconnect() {
    use super::{
        WIFI_DISCONNECT_PURGE_GRACE, WifiLinkRuntime, update_wifi_link_runtime,
    };

    let now = Instant::now();
    let link = LinkId::new(7);
    let mut runtime = BTreeMap::<LinkId, WifiLinkRuntime>::new();
    runtime.insert(
        link,
        WifiLinkRuntime {
            last_ssid: Some("Home".to_owned()),
            needs_purge: true,
            needs_l3_reapply: true,
            purge_deadline: Some(now + WIFI_DISCONNECT_PURGE_GRACE),
            purge_timer_scheduled: false,
            purge_in_flight: false,
            l3_retry_deadline: None,
            l3_retry_timer_scheduled: false,
        },
    );

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + Duration::from_secs(1),
    );
    assert!(decision.purge_links.is_empty());
    assert!(decision.l3_blocked_links.contains(&link));

    let decision = update_wifi_link_runtime(
        &[managed_wifi(7, Some("Home"), true)],
        &mut runtime,
        now + WIFI_DISCONNECT_PURGE_GRACE,
    );
    assert_eq!(
        decision.purge_links,
        std::collections::BTreeSet::from([link])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolver_facts_include_dhcp_dns_for_projected_wifi_phy() {
    use zyri::{DhcpLease4, IpPrefix, LinkId};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "dns-resolver": {
            "config": {"server": ["192.0.2.53"]}
        },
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
                "ipv4": {"enabled": true, "dhcp": true},
                "wifi": {"ssid": "Home", "base-iface": "wlan0"}
            }
        ]
    }));
    service
        .commit_apply(0, &desired, None, true, None)
        .expect("commit saved Wi-Fi configuration");
    let lease = DhcpLease4 {
        profile: "wlan0".to_owned(),
        link: LinkId::new(7),
        network_key: "wifi:ssid:home".to_owned(),
        profile_generation: 1,
        address: IpPrefix::new("192.0.2.99".parse().expect("address"), 24)
            .expect("prefix"),
        server: "192.0.2.1".parse().expect("server"),
        routes: Vec::new(),
        dns_servers: vec!["192.0.2.54".parse().expect("DNS server")],
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 4_000_000_000_000,
    };
    service
        .dhcp
        .lock()
        .expect("DHCP runtime")
        .persisted
        .insert("wlan0".to_owned(), lease);

    let mut observed =
        NetworkState::from_interfaces(vec![live_wifi("wlan0", 7)]);
    if let Interface::WifiPhy(phy) =
        observed.interfaces.get_mut("wlan0").expect("wlan0")
    {
        phy.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }

    let facts = service.resolver_facts(Some(&observed));
    assert!(
        facts.profiles.iter().any(|profile| {
            profile.profile == "wlan0"
                && profile.servers.iter().any(|server| {
                    server.address
                        == "192.0.2.54"
                            .parse::<std::net::IpAddr>()
                            .expect("DNS")
                })
        }),
        "projected Wi-Fi DHCP DNS was filtered out: {facts:?}"
    );

    fs::remove_dir_all(path).expect("remove state directory");
}

fn home_wifi_observed() -> NetworkState {
    let mut observed =
        NetworkState::from_interfaces(vec![live_wifi("wlan0", 7)]);
    if let Interface::WifiPhy(phy) =
        observed.interfaces.get_mut("wlan0").expect("wlan0")
    {
        phy.wifi = Some(WifiConfig {
            ssid: "Home".to_owned(),
            state: Some(WifiState::Completed),
            ..WifiConfig::default()
        });
    }
    observed
}

fn wifi_dhcp_profile() -> Interface {
    crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "wlan0",
            "type": "wifi-phy",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }]
    }))
    .profile("wlan0")
    .expect("wlan0 profile")
    .clone()
}

fn home_dhcp_lease(network_key: String) -> DhcpLease4 {
    DhcpLease4 {
        profile: "wlan0".to_owned(),
        link: LinkId::new(7),
        network_key,
        profile_generation: 1,
        address: IpPrefix::new(
            "192.0.2.10".parse().expect("lease address"),
            24,
        )
        .expect("prefix"),
        server: "192.0.2.1".parse().expect("server"),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some("192.0.2.1".parse().expect("gateway")),
            metric: 600,
        }],
        dns_servers: vec!["192.0.2.53".parse().expect("DNS server")],
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: 600,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_801_000,
        rebind_at_unix_ms: 3_151_000,
        expires_at_unix_ms: 3_601_000,
    }
}

#[test]
fn active_dhcp_leases_only_match_the_current_wifi_network() {
    use crate::{
        dhcp::Dhcp4Runtime, dhcp_session::dhcp4_session_identity,
        ipv6::Ipv6Runtime,
    };

    let mut observed = home_wifi_observed();
    let profile = wifi_dhcp_profile();
    let link = observed
        .interface_by_id(LinkId::new(7))
        .expect("wlan0 link");
    let identity =
        dhcp4_session_identity(&profile, link).expect("DHCPv4 identity");
    let mut runtime = Dhcp4Runtime::default();
    runtime.select(identity.clone());
    let lease = home_dhcp_lease(identity.network_key.clone());
    let session = runtime.sessions.get_mut("wlan0").expect("DHCPv4 session");
    session.lease = Some(lease.clone());
    session.state = zyri_ipc::Dhcp4SessionState::Bound;
    let links = BTreeSet::from([LinkId::new(7)]);
    let active = super::active_dhcp4_leases(&runtime, &observed, &links);
    assert_eq!(active, vec![(lease, 1)]);

    let mut ipv6 = Ipv6Runtime::default();
    let ipv6_identity = crate::ipv6_plan::Ipv6SessionIdentity {
        profile: "wlan0".to_owned(),
        link: LinkId::new(7),
        network_key: identity.network_key.clone(),
        profile_generation: 1,
    };
    ipv6.select_dhcp6(ipv6_identity);
    let lease6 = DhcpLease6 {
        profile: "wlan0".to_owned(),
        link: LinkId::new(7),
        network_key: identity.network_key.clone(),
        profile_generation: 1,
        iaid: 1,
        server_duid: "0001".to_owned(),
        addresses: Vec::new(),
        delegated_prefixes: Vec::new(),
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_801_000,
        rebind_at_unix_ms: 3_151_000,
        expires_at_unix_ms: 3_601_000,
    };
    ipv6.dhcp6_sessions
        .get_mut("wlan0")
        .expect("DHCPv6 session")
        .lease = Some(lease6.clone());
    let active6 = super::active_dhcp6_leases(&ipv6, &observed, &links);
    assert_eq!(active6, vec![(lease6, 1)]);

    if let Interface::WifiPhy(phy) =
        observed.interfaces.get_mut("wlan0").expect("wlan0")
    {
        phy.wifi.as_mut().expect("Wi-Fi state").ssid = "Office".to_owned();
    }
    assert!(
        super::active_dhcp4_leases(&runtime, &observed, &links).is_empty(),
        "DHCPv4 lease from the old SSID must not be restored"
    );
    assert!(
        super::active_dhcp6_leases(&ipv6, &observed, &links).is_empty(),
        "DHCPv6 lease from the old SSID must not be restored"
    );
}

#[test]
fn purged_wifi_dhcp_lease_plan_restores_address_and_default_route() {
    let observed = home_wifi_observed();
    let profile = wifi_dhcp_profile();
    let link = observed
        .interface_by_id(LinkId::new(7))
        .expect("wlan0 link");
    let identity = crate::dhcp_session::dhcp4_session_identity(&profile, link)
        .expect("DHCPv4 identity");
    let lease = home_dhcp_lease(identity.network_key);
    let plan = zyri::plan_dhcp4_lease(&profile, None, Some(&lease), &observed)
        .expect("restore plan");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddAddress(id)
            if id.link == LinkId::new(7)
                && id.address
                    == "192.0.2.10"
                        .parse::<std::net::IpAddr>()
                        .expect("address")
    )));
    assert!(operations.iter().any(|operation| matches!(
        operation,
        NetworkOperation::AddRoute(route)
            if route.link == LinkId::new(7)
                && route.gateway
                    == Some("192.0.2.1".parse().expect("gateway"))
    )));
}

#[test]
fn internal_l3_apply_preserves_wifi_profile_order() {
    use super::restore_interface_order;

    let previous = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "wlan0", "type": "wifi-phy", "state": "up"},
            {
                "name": "Fallback",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Fallback", "base-iface": "wlan0"}
            },
            {
                "name": "Preferred",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Preferred", "base-iface": "wlan0"}
            }
        ]
    }));
    // A partial L3 apply places the connected profile ahead of the
    // omitted saved profiles in the merged state.
    let mut committed = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "Preferred",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Preferred", "base-iface": "wlan0"}
            },
            {"name": "wlan0", "type": "wifi-phy", "state": "up"},
            {
                "name": "Fallback",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Fallback", "base-iface": "wlan0"}
            }
        ]
    }));

    restore_interface_order(&mut committed, Some(&previous));

    assert_eq!(
        committed
            .interfaces
            .iter()
            .map(Interface::name)
            .collect::<Vec<_>>(),
        vec!["wlan0", "Fallback", "Preferred"]
    );
    let wifi = committed.wifi();
    assert_eq!(
        wifi[0].networks.last().expect("preferred network").ssid,
        "Preferred"
    );
}

#[test]
fn restoring_interface_order_appends_new_profiles() {
    use super::restore_interface_order;

    let previous = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "wlan0", "type": "wifi-phy", "state": "up"},
            {
                "name": "Old",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Old", "base-iface": "wlan0"}
            }
        ]
    }));
    let mut committed = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "New",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "New", "base-iface": "wlan0"}
            },
            {
                "name": "Old",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {"ssid": "Old", "base-iface": "wlan0"}
            },
            {"name": "wlan0", "type": "wifi-phy", "state": "up"}
        ]
    }));

    restore_interface_order(&mut committed, Some(&previous));

    assert_eq!(
        committed
            .interfaces
            .iter()
            .map(Interface::name)
            .collect::<Vec<_>>(),
        vec!["wlan0", "Old", "New"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commander_answers_observe_query_while_apply_is_blocked() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, root) = persistence();
    let mut bus = EventBus::new();
    let mut commander_events = bus.take_receiver(Endpoint::Commander);
    let observation_events = bus.take_receiver(Endpoint::Observe);
    let apply_events = bus.take_receiver(Endpoint::Apply);
    let commander_tx = bus.sender(Endpoint::Commander);
    let observation_tx = bus.sender(Endpoint::Observe);
    let apply_tx = bus.sender(Endpoint::Apply);
    let pending_observations = Arc::new(PendingObservationQueries::default());
    let observation_endpoint = crate::observation::start_observation_endpoint(
        observation_events,
        observation_tx.clone(),
        Arc::clone(&pending_observations),
    );
    let switch = bus.take_switch();
    let switch_stop = Arc::new(AtomicBool::new(false));
    let switch_notify = Arc::new(tokio::sync::Notify::new());
    let switch_stop_for_thread = Arc::clone(&switch_stop);
    let switch_notify_for_thread = Arc::clone(&switch_notify);
    let switch_thread = std::thread::spawn(move || {
        switch.run(switch_stop_for_thread, switch_notify_for_thread)
    });

    let observation_client = ObservationClient::new(
        observation_tx.clone(),
        Arc::clone(&pending_observations),
    );
    let service = Arc::new(ConfigurationService::new(
        observation_client.clone(),
        persistence,
        None,
        root.join("resolv.conf"),
        &root.join("runtime"),
    ));
    let apply_handle = crate::apply_endpoint::start_apply_endpoint(
        apply_events,
        apply_tx.clone(),
        Arc::clone(&service),
    );

    let (gate_held_tx, gate_held_rx) = tokio::sync::oneshot::channel();
    let (release_gate_tx, release_gate_rx) = std::sync::mpsc::channel::<()>();
    let gate_service = Arc::clone(&service);
    let gate_holder = std::thread::spawn(move || {
        let _guard = gate_service
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = gate_held_tx.send(());
        let _ = release_gate_rx.recv();
    });
    gate_held_rx.await.expect("apply gate held");
    let apply_task = TaskId::new();
    apply_tx.send_apply(
        apply_task,
        0,
        Some(Duration::from_secs(1)),
        ApplyEvent::Apply {
            desired: Box::new(NetworkState::empty()),
            options: zyri_ipc::ApplyOptions::default(),
        },
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(service.show(), (0, None), "blocked apply must not commit");

    let operations = Arc::new(PendingOperations::default());
    let queries = Arc::new(PendingQueries::default());
    let policy = DaemonPolicy {
        features: Arc::new(Vec::new()),
        privileged: true,
    };
    let query_client = observation_client.clone();
    let query = tokio::spawn(async move {
        query_client.fresh_async(Duration::from_secs(2)).await
    });
    loop {
        let event = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("observe event reached commander");
        let is_query = matches!(
            &event.payload,
            EventPayload::Observe(ObserveEvent::Query {
                mode: crate::switch::ObserveMode::Full,
            })
        );
        super::dispatch_commander_event(
            &service,
            &observation,
            &commander_tx,
            &operations,
            &queries,
            &pending_observations,
            &policy,
            Instant::now(),
            event,
        )
        .await;
        if is_query {
            break;
        }
    }
    let (snapshot, _) = tokio::time::timeout(Duration::from_secs(1), query)
        .await
        .expect("query must not wait for apply")
        .expect("query task")
        .expect("fresh observation");
    assert!(!snapshot.interfaces.is_empty());

    apply_tx.cancel_apply(apply_task);
    tokio::time::sleep(Duration::from_millis(100)).await;
    release_gate_tx.send(()).expect("release apply gate");
    gate_holder.join().expect("apply gate holder");
    loop {
        let event = commander_events
            .recv_event_until(Duration::from_secs(2))
            .await
            .expect("apply completion");
        if event.task_id == apply_task
            && let EventPayload::Operation(OperationEvent::Completed {
                result,
                ..
            }) = event.payload
        {
            assert!(result.is_err(), "cancelled apply must not succeed");
            break;
        }
    }

    commander_tx.shutdown_to(Endpoint::Apply);
    commander_tx.shutdown_to(Endpoint::Observe);
    let mut stopped = std::collections::BTreeSet::new();
    while stopped.len() < 2 {
        let event = commander_events
            .recv_event_until(Duration::from_secs(2))
            .await
            .expect("endpoint shutdown acknowledgement");
        if let EventPayload::EndpointStopped(endpoint) = event.payload {
            stopped.insert(endpoint);
        }
    }
    apply_handle.await.expect("apply endpoint");
    observation_endpoint.await.expect("observation endpoint");
    observation.shutdown(Duration::from_secs(2)).await;

    drop(observation_client);
    drop(service);
    drop(observation);
    drop(observation_tx);
    drop(apply_tx);
    drop(commander_tx);
    drop(commander_events);
    bus.close();
    switch_thread
        .join()
        .expect("switch thread")
        .expect("switch");
    fs::remove_dir_all(root).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_worker_queries_commander_over_observe_events() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, root) = persistence();
    let mut bus = EventBus::new();
    let mut commander_events = bus.take_receiver(Endpoint::Commander);
    let observation_events = bus.take_receiver(Endpoint::Observe);
    let commander_tx = bus.sender(Endpoint::Commander);
    let observation_tx = bus.sender(Endpoint::Observe);
    let pending_observations = Arc::new(PendingObservationQueries::default());
    let observation_endpoint = crate::observation::start_observation_endpoint(
        observation_events,
        observation_tx.clone(),
        Arc::clone(&pending_observations),
    );
    let switch = bus.take_switch();
    let switch_stop = Arc::new(AtomicBool::new(false));
    let switch_notify = Arc::new(tokio::sync::Notify::new());
    let switch_stop_for_thread = Arc::clone(&switch_stop);
    let switch_notify_for_thread = Arc::clone(&switch_notify);
    let switch_thread = std::thread::spawn(move || {
        switch.run(switch_stop_for_thread, switch_notify_for_thread)
    });

    let observation_client = ObservationClient::new(
        observation_tx.clone(),
        Arc::clone(&pending_observations),
    );
    let service = Arc::new(ConfigurationService::new(
        observation_client.clone(),
        persistence,
        None,
        root.join("resolv.conf"),
        &root.join("runtime"),
    ));
    let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(1);
    let worker = tokio::spawn(super::run_reconciliation_worker(
        Arc::clone(&service),
        trigger_rx,
        commander_tx.clone(),
        Arc::new(AtomicBool::new(false)),
    ));
    trigger_tx.send(()).await.expect("trigger reconciliation");

    let operations = Arc::new(PendingOperations::default());
    let queries = Arc::new(PendingQueries::default());
    let policy = DaemonPolicy {
        features: Arc::new(Vec::new()),
        privileged: true,
    };
    loop {
        let event = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("reconciliation query reached commander");
        let is_reconcile_query = matches!(
            &event.payload,
            EventPayload::Observe(ObserveEvent::Query {
                mode: crate::switch::ObserveMode::Reconcile,
            })
        );
        super::dispatch_commander_event(
            &service,
            &observation,
            &commander_tx,
            &operations,
            &queries,
            &pending_observations,
            &policy,
            Instant::now(),
            event,
        )
        .await;
        if is_reconcile_query {
            break;
        }
    }
    drop(trigger_tx);
    tokio::time::timeout(Duration::from_secs(3), worker)
        .await
        .expect("reconciliation worker must finish")
        .expect("reconciliation worker task");

    commander_tx.shutdown_to(Endpoint::Observe);
    let stopped = commander_events
        .recv_event_until(Duration::from_secs(1))
        .await
        .expect("observation endpoint stopped");
    assert!(matches!(
        stopped.payload,
        EventPayload::EndpointStopped(Endpoint::Observe)
    ));
    observation_endpoint.await.expect("observation endpoint");
    observation.shutdown(Duration::from_secs(2)).await;

    drop(observation_client);
    drop(service);
    drop(observation);
    drop(observation_tx);
    drop(commander_tx);
    drop(commander_events);
    bus.close();
    switch_thread
        .join()
        .expect("switch thread")
        .expect("switch");
    fs::remove_dir_all(root).expect("remove state directory");
}

fn radio_tree(label: &str) -> PathBuf {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "zyri-radio-{label}-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create fake rfkill root");
    root
}

fn add_radio_switch(
    root: &std::path::Path,
    index: u32,
    kind: &str,
    name: &str,
    soft: bool,
    hard: bool,
) {
    let dir = root.join(format!("rfkill{index}"));
    fs::create_dir_all(&dir).expect("create rfkill entry");
    fs::write(dir.join("type"), format!("{kind}\n")).expect("write type");
    fs::write(dir.join("name"), format!("{name}\n")).expect("write name");
    fs::write(dir.join("soft"), format!("{}\n", u8::from(soft)))
        .expect("write soft");
    fs::write(dir.join("hard"), format!("{}\n", u8::from(hard)))
        .expect("write hard");
}

fn read_switch_soft(root: &std::path::Path, index: u32) -> bool {
    fs::read_to_string(root.join(format!("rfkill{index}")).join("soft"))
        .expect("read soft")
        .trim()
        == "1"
}

fn configuration_with_radio(
    observation: Arc<ObservationService>,
    persistence: Arc<PersistenceStore>,
    loaded: Option<crate::persistence::LoadedConfiguration>,
    radio_root: PathBuf,
) -> Arc<ConfigurationService> {
    let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let resolver = std::env::temp_dir().join(format!(
        "zyri-configuration-radio-resolv-{}-{sequence}.conf",
        std::process::id()
    ));
    let _ = fs::remove_file(&resolver);
    Arc::new(ConfigurationService::new_with_rfkill(
        ObservationClient::direct(observation),
        persistence,
        loaded,
        resolver,
        &std::env::temp_dir(),
        zyri_netconf::Rfkill::new(radio_root),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn radio_apply_persists_and_subsystem_control_preserves_others() {
    use zyri::{RadioConfig, RadioPower, RadioSubsystem};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("apply");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", false, false);
    add_radio_switch(&radio_root, 1, "bluetooth", "hci0", false, false);
    let service = configuration_with_radio(
        observation,
        persistence,
        None,
        radio_root.clone(),
    );
    let context = crate::operation::OperationHandle::detached(
        1,
        Instant::now() + Duration::from_secs(5),
    );

    let mut desired = NetworkState::empty();
    desired.radio = Some(RadioConfig::with_all(RadioPower::Off));
    service
        .apply_direct(&context, desired, zyri_ipc::ApplyOptions::default())
        .expect("persistent radio apply");
    assert!(read_switch_soft(&radio_root, 0));
    assert!(read_switch_soft(&radio_root, 1));
    assert_eq!(
        service
            .show_saved()
            .1
            .and_then(|state| state.radio)
            .and_then(|radio| radio.all),
        Some(RadioPower::Off)
    );

    let mut wifi_on = NetworkState::empty();
    wifi_on.radio = Some(RadioConfig::with_subsystem(
        RadioSubsystem::Wifi,
        RadioPower::On,
    ));
    service
        .apply_direct(
            &context,
            wifi_on,
            zyri_ipc::ApplyOptions {
                memory_only: true,
                ..zyri_ipc::ApplyOptions::default()
            },
        )
        .expect("runtime radio override");
    assert!(!read_switch_soft(&radio_root, 0));
    assert!(read_switch_soft(&radio_root, 1));

    let saved_radio = service
        .show_saved()
        .1
        .and_then(|state| state.radio)
        .expect("saved radio");
    assert_eq!(saved_radio.all, Some(RadioPower::Off));
    assert_eq!(saved_radio.wifi, None);

    let runtime_radio = service
        .show()
        .1
        .and_then(|state| state.radio)
        .expect("runtime radio");
    assert_eq!(runtime_radio.all, Some(RadioPower::Off));
    assert_eq!(runtime_radio.wifi, Some(RadioPower::On));

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_without_a_saved_radio_policy_enables_all_radios() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("startup-on");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", true, false);
    add_radio_switch(&radio_root, 1, "bluetooth", "hci0", true, false);
    let service = configuration_with_radio(
        observation,
        persistence,
        Some(crate::persistence::LoadedConfiguration::new(
            1,
            NetworkState::empty(),
        )),
        radio_root.clone(),
    );

    service
        .apply_saved_radio_policy()
        .expect("default radio policy");
    assert!(!read_switch_soft(&radio_root, 0));
    assert!(!read_switch_soft(&radio_root, 1));

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_wifi_fails_when_radio_is_off_without_applying_profile() {
    use zyri::{RadioConfig, RadioPower};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("up-off");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", true, false);

    let mut saved = crate::test_support::wifi_state(
        "wlan", "wlan0", "Home", None, "OPEN", true,
    );
    saved.radio = Some(RadioConfig::with_all(RadioPower::Off));
    let service = configuration_with_radio(
        observation,
        persistence,
        Some(crate::persistence::LoadedConfiguration::new(1, saved)),
        radio_root.clone(),
    );
    let revision = service.show().0;
    let context = crate::operation::OperationHandle::detached(
        2,
        Instant::now() + Duration::from_secs(5),
    );
    let snapshot = NetworkState::empty();
    let error = service
        .up_direct(&context, "Home", &snapshot)
        .expect_err("radio off must reject Wi-Fi up");
    assert_eq!(error.code(), ErrorCode::Conflict);
    assert!(error.message().contains("Wi-Fi radio is off"), "{error}");
    assert_eq!(service.show().0, revision);
    assert!(read_switch_soft(&radio_root, 0));

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn radio_status_reports_hard_block_and_present_subsystems() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("status");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", false, true);
    add_radio_switch(&radio_root, 1, "bluetooth", "hci0", false, false);
    let service = configuration_with_radio(
        observation,
        persistence,
        None,
        radio_root.clone(),
    );

    let status = service.radio_status();
    assert!(status.available);
    assert!(status.wifi_bluetooth_separable);
    assert_eq!(status.subsystems.len(), 2);
    let wifi = status
        .subsystems
        .iter()
        .find(|item| item.subsystem == zyri::RadioSubsystem::Wifi)
        .expect("wifi status");
    assert!(wifi.hard_blocked);
    assert_eq!(wifi.state, Some(zyri::RadioPower::Off));

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlay_radio_shows_all_with_present_details_or_omits_all_when_mixed()
{
    use zyri::{RadioConfig, RadioPower};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("overlay");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", false, false);
    add_radio_switch(&radio_root, 1, "bluetooth", "hci0", false, false);
    let service = configuration_with_radio(
        observation,
        persistence,
        None,
        radio_root.clone(),
    );

    let mut state = NetworkState::empty();
    service.overlay_radio(&mut state);
    assert_eq!(
        state.radio,
        Some(RadioConfig {
            all: Some(RadioPower::On),
            wifi: Some(RadioPower::On),
            bluetooth: Some(RadioPower::On),
            ..RadioConfig::default()
        })
    );

    fs::write(radio_root.join("rfkill1").join("soft"), "1\n")
        .expect("soft-block bluetooth");
    service.overlay_radio(&mut state);
    assert_eq!(
        state.radio,
        Some(RadioConfig {
            all: None,
            wifi: Some(RadioPower::On),
            bluetooth: Some(RadioPower::Off),
            ..RadioConfig::default()
        })
    );

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn radio_apply_reports_missing_subsystem_without_touching_existing_switches()
 {
    use zyri::{RadioConfig, RadioPower, RadioSubsystem};

    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, state_root) = persistence();
    let radio_root = radio_tree("missing");
    add_radio_switch(&radio_root, 0, "wlan", "phy0", false, false);
    let service = configuration_with_radio(
        observation,
        persistence,
        None,
        radio_root.clone(),
    );
    let context = crate::operation::OperationHandle::detached(
        3,
        Instant::now() + Duration::from_secs(5),
    );
    let mut desired = NetworkState::empty();
    desired.radio = Some(RadioConfig::with_subsystem(
        RadioSubsystem::Bluetooth,
        RadioPower::Off,
    ));
    let error = service
        .apply_direct(&context, desired, zyri_ipc::ApplyOptions::default())
        .expect_err("missing bluetooth must fail");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    assert!(error.message().contains("bluetooth"), "{error}");
    assert!(!read_switch_soft(&radio_root, 0));

    fs::remove_dir_all(state_root).expect("remove state root");
    fs::remove_dir_all(radio_root).expect("remove radio root");
}

fn dhcp_session_candidate(
    profile: &str,
    link: Interface,
    metric: Option<u32>,
    previous: Option<DhcpLease4>,
) -> super::Dhcp4SessionCandidate {
    let link_id = link.link_id();
    super::Dhcp4SessionCandidate {
        profile: profile.to_owned(),
        link,
        config: Dhcp4Config {
            route_metric: metric,
            ..Dhcp4Config::default()
        },
        identity: Dhcp4SessionIdentity {
            profile: profile.to_owned(),
            link: link_id,
            network_key: format!("wired:mac:{profile}"),
            profile_generation: 1,
        },
        previous,
    }
}

fn dhcp_lease_with_metrics(
    profile: &str,
    link: LinkId,
    metrics: &[u32],
) -> DhcpLease4 {
    DhcpLease4 {
        profile: profile.to_owned(),
        link,
        network_key: format!("wired:mac:{profile}"),
        profile_generation: 1,
        address: IpPrefix::new(
            "192.0.2.10".parse().expect("lease address"),
            24,
        )
        .expect("prefix"),
        server: "192.0.2.1".parse().expect("server"),
        routes: metrics
            .iter()
            .map(|metric| Dhcp4Route {
                destination: None,
                gateway: Some("192.0.2.1".parse().expect("gateway")),
                metric: *metric,
            })
            .collect(),
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: metrics[0],
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 3_600_000,
    }
}

fn observed_default(
    link_name: &str,
    metric: u32,
) -> super::ObservedRouteMetric {
    super::ObservedRouteMetric {
        link_name: Some(link_name.to_owned()),
        metric,
    }
}

#[test]
fn dhcp_route_metrics_allocate_type_defaults_and_bump_collisions() {
    let candidates = vec![
        dhcp_session_candidate(
            "eth0",
            live_ethernet("eth0", 7, true, true),
            None,
            None,
        ),
        dhcp_session_candidate(
            "eth1",
            live_ethernet("eth1", 8, true, true),
            None,
            None,
        ),
        dhcp_session_candidate("wlan0", live_wifi("wlan0", 9), None, None),
    ];
    let metrics = super::allocate_dhcp4_route_metrics(&candidates, &[])
        .expect("allocate metrics");
    assert_eq!(metrics, [100, 101, 600]);
}

#[test]
fn dhcp_route_metrics_skip_explicit_and_observed_metrics() {
    let candidates = vec![
        dhcp_session_candidate(
            "eth0",
            live_ethernet("eth0", 7, true, true),
            None,
            None,
        ),
        dhcp_session_candidate(
            "eth1",
            live_ethernet("eth1", 8, true, true),
            Some(100),
            None,
        ),
        dhcp_session_candidate(
            "eth2",
            live_ethernet("eth2", 9, true, true),
            None,
            None,
        ),
    ];
    let observed = vec![observed_default("eth2", 101)];
    let metrics = super::allocate_dhcp4_route_metrics(&candidates, &observed)
        .expect("allocate metrics");
    assert_eq!(metrics, [102, 100, 103]);
}

#[test]
fn dhcp_route_metrics_preserve_existing_lease_metrics_and_reserve_all_routes() {
    let eth0 = live_ethernet("eth0", 7, true, true);
    let previous = dhcp_lease_with_metrics("eth0", eth0.link_id(), &[100, 101]);
    let candidates = vec![
        dhcp_session_candidate("eth0", eth0, None, Some(previous)),
        dhcp_session_candidate(
            "eth1",
            live_ethernet("eth1", 8, true, true),
            None,
            None,
        ),
    ];
    let observed =
        vec![observed_default("eth0", 100), observed_default("eth0", 101)];
    let metrics = super::allocate_dhcp4_route_metrics(&candidates, &observed)
        .expect("allocate metrics");
    assert_eq!(metrics, [100, 102]);
}

#[test]
fn observed_default_metrics_ignore_non_defaults_and_other_tables() {
    use zyri::{RouteEntry, Routes};

    let mut state = NetworkState::from_interfaces(vec![live_ethernet(
        "eth0", 7, true, true,
    )]);
    state.routes = Routes {
        config: None,
        running: Some(vec![
            RouteEntry {
                state: None,
                destination: Some("0.0.0.0/0".to_owned()),
                next_hop_interface: Some("eth0".to_owned()),
                next_hop_address: Some("192.0.2.1".to_owned()),
                metric: Some(100),
                table_id: Some(254),
                route_type: None,
                source: None,

                ..Default::default()
            },
            RouteEntry {
                state: None,
                destination: Some("::/0".to_owned()),
                next_hop_interface: Some("eth0".to_owned()),
                next_hop_address: Some("fe80::1".to_owned()),
                metric: Some(1024),
                table_id: Some(254),
                route_type: None,
                source: None,

                ..Default::default()
            },
            RouteEntry {
                state: None,
                destination: Some("10.0.0.0/8".to_owned()),
                next_hop_interface: Some("eth0".to_owned()),
                next_hop_address: Some("192.0.2.2".to_owned()),
                metric: Some(200),
                table_id: Some(254),
                route_type: None,
                source: None,

                ..Default::default()
            },
            RouteEntry {
                state: None,
                destination: Some("0.0.0.0/0".to_owned()),
                next_hop_interface: Some("eth0".to_owned()),
                next_hop_address: Some("192.0.2.3".to_owned()),
                metric: Some(300),
                table_id: Some(100),
                route_type: None,
                source: None,

                ..Default::default()
            },
        ]),
    };
    let observed = super::observed_ipv4_default_metrics(&state);
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].metric, 100);
    assert_eq!(observed[0].link_name.as_deref(), Some("eth0"));
}

#[test]
fn dhcp_route_metrics_prefer_vpn_over_ethernet_over_wifi() {
    let candidates = vec![
        dhcp_session_candidate(
            "eth0",
            live_ethernet("eth0", 7, true, true),
            None,
            None,
        ),
        dhcp_session_candidate("wlan0", live_wifi("wlan0", 8), None, None),
        dhcp_session_candidate("wg0", live_wireguard("wg0", 9), None, None),
    ];
    let metrics = super::allocate_dhcp4_route_metrics(&candidates, &[])
        .expect("allocate metrics");
    assert_eq!(metrics, [100, 600, 50]);
    assert!(metrics[2] < metrics[0]);
    assert!(metrics[0] < metrics[1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_cache_uses_dynamic_dhcp_servers_for_fallback_and_groups() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let port = {
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("pick UDP port");
        let port = udp.local_addr().expect("UDP address").port();
        let tcp =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
                .expect("pick TCP port");
        drop((udp, tcp));
        port
    };
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "lan",
            "type": "ethernet",
            "state": "up",
            "ipv4": {"enabled": true, "dhcp": true}
        }],
        "dns-resolver": {
            "config": {"server": ["127.0.0.1"]},
            "cache": {
                "enabled": true,
                "bind": format!("127.0.0.1:{port}"),
                "fallback": {
                    "auto-dns": true,
                    "nameservers": ["192.0.2.53"]
                },
                "groups": [{
                    "name": "corp",
                    "domains": ["corp.example"],
                    "from-dhcp": true,
                    "nameservers": ["192.0.2.54"]
                }]
            }
        }
    }));
    let lease = DhcpLease4 {
        profile: "lan".to_owned(),
        link: LinkId::new(3),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        address: IpPrefix::new("192.0.2.10".parse().expect("address"), 24)
            .expect("prefix"),
        server: "192.0.2.1".parse().expect("server"),
        routes: Vec::new(),
        dns_servers: vec!["198.51.100.53".parse().expect("DNS server")],
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 4_000_000_000_000,
    };
    service
        .dhcp
        .lock()
        .expect("DHCP runtime")
        .persisted
        .insert("lan".to_owned(), lease);

    let blocking_service = Arc::clone(&service);
    tokio::task::spawn_blocking(move || {
        blocking_service
            .prepare_dns(Some(&desired), None)
            .expect("start DNS cache with dynamic servers");
        let status = blocking_service.dns_status();
        assert!(status.enabled);
        let default = status
            .groups
            .iter()
            .find(|group| group.id == "default")
            .expect("fallback group");
        let default_addresses = default
            .upstreams
            .iter()
            .map(|upstream| upstream.address.to_string())
            .collect::<Vec<_>>();
        assert_eq!(default_addresses, ["198.51.100.53", "192.0.2.53"]);
        let corp = status
            .groups
            .iter()
            .find(|group| group.id == "corp")
            .expect("corp group");
        let corp_addresses = corp
            .upstreams
            .iter()
            .map(|upstream| upstream.address.to_string())
            .collect::<Vec<_>>();
        assert_eq!(corp_addresses, ["192.0.2.54", "198.51.100.53"]);
        blocking_service.shutdown_dns();
    })
    .await
    .expect("DNS cache task");

    fs::remove_dir_all(path).expect("remove state directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolver_facts_omit_dhcp_dns_when_interface_auto_dns_disabled() {
    let observation =
        Arc::new(ObservationService::start().await.expect("observer"));
    let (persistence, path) = persistence();
    let service = configuration(observation, persistence);
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "lan",
            "type": "ethernet",
            "state": "up",
            "ipv4": {
                "enabled": true,
                "dhcp": true,
                "auto-dns": false
            }
        }]
    }));
    service
        .commit_apply(0, &desired, None, true, None)
        .expect("commit desired state");
    let lease = DhcpLease4 {
        profile: "lan".to_owned(),
        link: LinkId::new(3),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        address: IpPrefix::new("192.0.2.10".parse().expect("address"), 24)
            .expect("prefix"),
        server: "192.0.2.1".parse().expect("server"),
        routes: Vec::new(),
        dns_servers: vec!["198.51.100.53".parse().expect("DNS server")],
        search_domains: Vec::new(),
        mtu: None,
        original_mtu: None,
        route_metric: 100,
        lease_duration_seconds: 3600,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 1_800_000,
        rebind_at_unix_ms: 3_000_000,
        expires_at_unix_ms: 4_000_000_000_000,
    };
    service
        .dhcp
        .lock()
        .expect("DHCP runtime")
        .persisted
        .insert("lan".to_owned(), lease);

    let facts = service.resolver_facts(None);
    assert!(
        facts.profiles.is_empty(),
        "auto-dns disabled interface leaked DHCP DNS: {facts:?}"
    );
    fs::remove_dir_all(path).expect("remove state directory");
}

#[test]
fn dad_failure_selects_the_address_missing_from_observation() {
    let mut link = live_ethernet("eth0", 7, true, true);
    link.base_mut().ipv6 = Some(zyri::InterfaceIpv6 {
        enabled: Some(true),
        addresses: Some(vec![zyri::InterfaceIpAddr {
            ip: "2001:db8::1".parse().expect("IPv6 address"),
            prefix_length: 64,
            valid_life_time: None,
            preferred_life_time: None,
        }]),
        ..zyri::InterfaceIpv6::default()
    });
    let observed = NetworkState::from_interfaces(vec![link]);
    let id = LinkId::new(7);
    let present = AddressId {
        link: id,
        address: "2001:db8::1".parse().expect("present address"),
        prefix_len: 64,
    };
    let missing = AddressId {
        link: id,
        address: "2001:db8::2".parse().expect("missing address"),
        prefix_len: 64,
    };
    assert_eq!(
        select_missing_address(&observed, id, &[present, missing.clone()]),
        Some(&missing)
    );
}
