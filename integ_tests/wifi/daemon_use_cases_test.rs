// SPDX-License-Identifier: Apache-2.0

//! Live daemon-level Wi-Fi use cases ported from the nipart WIFI
//! integration suite and served by `shuli-ap` instead of `hostapd`.

use std::{
    fs,
    path::Path,
    process::{Child, Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread::{self, JoinHandle},
    time::Duration,
};

use rstest::rstest;
use shuli_ap::ApConfig;
use zyri::{ErrorCode, WifiLinkState};
use zyri_integ_tests::support::{
    Binary, Root, TestDirectory, activate_profile, apply_yaml, connect_wifi,
    deactivate_profile, root, test_directory, wait_for_socket,
};
use zyri_ipc::{
    Client, Command, Dhcp4SessionState, Dhcp6SessionState, ReplyPayload,
    WifiAuthType, WifiScanResult,
};
use zyrid::{Daemon, DaemonConfig};

#[path = "common.rs"]
mod common;

use common::{
    ApHandle, Hostapd, Hwsim, TestNamespace, add_address, add_ipv4_address,
    ap_radio, connected_ssid, hidden_wpa2_bss, interface_addresses,
    interface_ipv6_addresses, move_phy_to_main_netns, move_phy_to_netns,
    open_bss, rename_interface, sae_bss, set_link_up, wait_for,
    wait_for_interface, wpa2_bss,
};

const SSID: &str = "Zyri-WPA2";
const PSK: &str = "correct horse battery";
const DUMMY: &str = "zyri-wifi-dum0";
const STATIC_ADDRESS: &str = "192.0.2.99/24";
const BOOT_STATIC_ADDRESS: &str = "172.17.2.5/24";
const BOOT_FALLBACK_SSID: &str = "Zyri-Boot-Fallback";
const EMPTY_CONFIGURATION: &str = "---\nversion: 1\ninterfaces: []\n";
const DHCP_A_SSID: &str = "Zyri-DHCP-A";
const DHCP_B_SSID: &str = "Zyri-DHCP-B";
const DHCP_A_PREFIX: &str = "192.0.2.";
const DHCP_B_PREFIX: &str = "198.51.100.";
const PRIORITY_SSID: &str = "Zyri-Priority";
const FALLBACK_SSID: &str = "Zyri-Fallback";
const SWITCH_SSID: &str = "Zyri-Switch";
const PIN_SSID: &str = "Zyri-Pin";
const LATE_SSID: &str = "Zyri-Later";
const LONG_SSID: &str = "Zyri-Connect-Long-SSID-123456";
const UNBOUND_SSID: &str = "Zyri-Unbound";
const IGNORE_CONNECTED_SSID: &str = "Zyri-Ignore-Connected";
const HOTPLUG_SSID: &str = "Zyri-Hotplug-Connected";
const HIDDEN_SSID: &str = "Zyri-Hidden";
const HIDDEN_PSK: &str = "hidden password";
const OPEN_SSID: &str = "Zyri-Open";
const WPA3_SSID: &str = "Zyri-WPA3";
const ROLLBACK_SSID: &str = "Zyri-Rollback";
const REJECTED_SSID: &str = "Zyri-Rejected";
const UP_DHCP_SSID: &str = "Zyri-Up-DHCP";
const UP_DHCP_PREFIX: &str = "203.0.113.";
const DHCPV6_PREFIX: &str = "2001:db8:5::";

const MAC_RESTART_SSID: &str = "Zyri-MAC-Restart";

const SWEAT_SSID: &str = "SweatHome5G";
const SWEAT_PSK: &str = "foobar123";
const SWEAT_STATIC_ADDRESS: &str = "172.17.2.5/24";

#[rstest]
fn live_mac_identified_wifi_reconnects_after_daemon_restart(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_mac_identified_wifi_reconnects_after_daemon_restart",
        || {
            let hwsim = Hwsim::start(2);
            let original = hwsim.client().name.clone();
            let mac = hwsim.client().permanent_mac.clone();
            rename_interface(&original, "zyri-mac0");
            let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                1,
                vec![wpa2_bss(MAC_RESTART_SSID, PSK)],
            )]));
            wait_for_scan_ready("zyri-mac0", MAC_RESTART_SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&mac_restart_configuration(&mac));
            wait_for_wifi(&session, MAC_RESTART_SSID);
            wait_for_address("wlan0", STATIC_ADDRESS);

            daemon.stop();
            wait_for(
                "Wi-Fi to disconnect on daemon stop",
                common::WAIT,
                || connected_ssid("wlan0").is_none(),
            );
            rename_interface("wlan0", "zyri-mac0");

            let mut restarted =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);
            wait_for_wifi(&session, MAC_RESTART_SSID);
            wait_for(
                "the renamed PHY to reconnect after restart",
                common::WAIT,
                || connected_ssid("wlan0").as_deref() == Some(MAC_RESTART_SSID),
            );
            wait_for_address("wlan0", STATIC_ADDRESS);

            session.apply(EMPTY_CONFIGURATION);
            restarted.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_boot_renames_mac_wifi_phy_and_connects_preferred_hidden_ssid(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_boot_renames_mac_wifi_phy_and_connects_preferred_hidden_ssid",
        || {
            let hwsim = Hwsim::start(3);
            let client = hwsim.client().name.clone();
            let mac = hwsim.client().permanent_mac.clone();
            // Simulate systemd-udevd predictable naming at boot before zyri
            // restores the configured `kernel-iface-name: wlan0`.
            rename_interface(&client, "wlp194s0");
            let ap = ApHandle::start(ApConfig::new(vec![
                ap_radio(
                    hwsim.ap(0),
                    1,
                    vec![wpa2_bss("SweatHome5G", "0nly4wifi")],
                ),
                ap_radio(
                    hwsim.ap(1),
                    6,
                    vec![hidden_sae_bss("Gris-WIFI6", "0nly4wifi!")],
                ),
            ]));
            wait_for_scan_ready("wlp194s0", "SweatHome5G");

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let config_directory = directory.join("config");
            fs::create_dir_all(&config_directory)
                .expect("create config directory");
            fs::write(
                config_directory.join("applied.yml"),
                laptop_boot_wifi_configuration(&mac),
            )
            .expect("write applied configuration");

            let mut daemon = DaemonHandle::start_with_config_directory(
                &socket,
                &state_directory,
                &resolver,
                Some(&config_directory),
            );
            wait_for_socket(&socket);
            let session = Session::new(&socket);
            wait_for(
                "the boot-time Wi-Fi PHY rename to wlan0",
                common::WAIT,
                || interface_exists("wlan0") && !interface_exists("wlp194s0"),
            );
            wait_for(
                "the preferred hidden SSID association",
                common::WAIT,
                || connected_ssid("wlan0").as_deref() == Some("Gris-WIFI6"),
            );
            wait_for_wifi(&session, "Gris-WIFI6");

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_boot_discovers_wifi_phy_appearing_after_daemon_start(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_boot_discovers_wifi_phy_appearing_after_daemon_start",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            let client_phy = hwsim.client().phy.clone();
            let mac = hwsim.client().permanent_mac.clone();
            let namespace = TestNamespace::create("zyri-wifi-boot-race");
            move_phy_to_netns(&client_phy, namespace.name());
            let status = ProcessCommand::new("ip")
                .args([
                    "netns",
                    "exec",
                    namespace.name(),
                    "ip",
                    "link",
                    "set",
                    &client,
                    "name",
                    "wlp194s0",
                ])
                .status()
                .expect("rename PHY inside netns");
            assert!(status.success(), "failed to rename PHY inside netns");

            let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                6,
                vec![hidden_sae_bss("Gris-WIFI6", "0nly4wifi!")],
            )]));

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let config_directory = directory.join("config");
            fs::create_dir_all(&config_directory)
                .expect("create config directory");
            fs::write(
                config_directory.join("applied.yml"),
                laptop_boot_wifi_configuration(&mac),
            )
            .expect("write applied configuration");

            let mut daemon = DaemonHandle::start_with_config_directory(
                &socket,
                &state_directory,
                &resolver,
                Some(&config_directory),
            );
            wait_for_socket(&socket);
            let session = Session::new(&socket);
            // Let boot activation record the missing PHY and arm its link
            // wait before the driver probe publishes the interface.
            thread::sleep(Duration::from_secs(1));

            move_phy_to_main_netns(&client_phy, namespace.name());
            wait_for(
                "the late-appearing Wi-Fi PHY rename to wlan0",
                common::WAIT,
                || interface_exists("wlan0") && !interface_exists("wlp194s0"),
            );
            wait_for(
                "the late-appearing PHY to associate with Gris-WIFI6",
                common::WAIT,
                || connected_ssid("wlan0").as_deref() == Some("Gris-WIFI6"),
            );
            wait_for_wifi(&session, "Gris-WIFI6");

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_mac_identified_wifi_phy_renames_to_kernel_iface_name(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_mac_identified_wifi_phy_renames_to_kernel_iface_name",
        || {
            let hwsim = Hwsim::start(1);
            let original = hwsim.client().name.clone();
            let mac = hwsim.client().permanent_mac.clone();
            rename_interface(&original, "zyri-mac0");

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&mac_rename_configuration(&mac));
            wait_for(
                "the Wi-Fi PHY to be renamed to wlan0",
                common::WAIT,
                || interface_exists("wlan0") && !interface_exists("zyri-mac0"),
            );

            daemon.stop();
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_static_ipv4_connects_and_unrelated_apply_keeps_link(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_static_ipv4_connects_and_unrelated_apply_keeps_link",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            let ap_config = || {
                ApConfig::new(vec![ap_radio(
                    hwsim.ap(0),
                    1,
                    vec![wpa2_bss(SSID, PSK)],
                )])
            };
            let ap = ApHandle::start(ap_config());
            wait_for_scan_ready(&client, SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&static_ipv4_configuration(&client));
            wait_for_wifi(&session, SSID);
            wait_for_address(&client, STATIC_ADDRESS);

            // An unrelated apply must not disturb the existing Wi-Fi link
            // nor its static address.
            session.apply(&dummy_configuration(&client));
            thread::sleep(Duration::from_secs(3));
            assert_eq!(connected_ssid(&client).as_deref(), Some(SSID));
            assert!(interface_addresses(&client).contains(STATIC_ADDRESS));

            // A global Wi-Fi off drops the association; active scans are
            // rejected while off. Enabling again reconnects the saved
            // profile and restores its address.
            session.wifi_radio(false);
            wait_for("Wi-Fi to disconnect", common::WAIT, || {
                connected_ssid(&client).is_none()
            });
            let error = session
                .execute(
                    Command::WifiScan {
                        interface: Some(client.clone()),
                        hidden_ssids: Vec::new(),
                        dump: false,
                    },
                    30_000,
                )
                .expect_err("Wi-Fi scan must fail while off");
            assert_eq!(error.code(), ErrorCode::Conflict);
            session.wifi_radio(true);
            // rfkill blocks the AP radio on the same simulated host. Restart
            // the test AP so this exercises client reconnection rather than
            // an AP interface left down by the radio toggle.
            drop(ap);
            let ap = ApHandle::start(ap_config());
            wait_for_scan_ready(&client, SSID);
            wait_for_wifi(&session, SSID);
            wait_for_address(&client, STATIC_ADDRESS);

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_wifi_cfg_down_and_absent_disconnects(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_cfg_down_and_absent_disconnects", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_state(&client, SSID, Some(PSK), "up"));
        wait_for_wifi(&session, SSID);

        session.apply(&wifi_cfg_state(&client, SSID, Some(PSK), "down"));
        wait_for(
            "`down` to disconnect the Wi-Fi profile",
            common::WAIT,
            || connected_ssid(&client).is_none(),
        );
        assert!(
            session.show_config().contains("state: down"),
            "the down state was not persisted: {}",
            session.show_config()
        );

        session.apply(&wifi_cfg_state(&client, SSID, Some(PSK), "absent"));
        thread::sleep(Duration::from_secs(1));
        assert!(connected_ssid(&client).is_none());
        assert!(
            !session.show_config().contains(SSID),
            "the absent profile is still saved: {}",
            session.show_config()
        );

        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cfg_routes_by_profile_name(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_cfg_routes_by_profile_name", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        add_ipv4_address(&hwsim.ap(0).name, "192.0.2.1/24");
        wait_for_scan_ready(&client, SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_with_route(&client, SSID, PSK));
        wait_for_wifi(&session, SSID);
        wait_for_address(&client, STATIC_ADDRESS);
        wait_for(
            "the route by wifi-cfg profile name to be installed",
            common::WAIT,
            || {
                interface_routes(&client)
                    .contains("198.51.100.0/24 via 192.0.2.1")
            },
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_connect_switches_connected_profile_with_route(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_wifi_connect_switches_connected_profile_with_route",
        || {
            let hwsim = Hwsim::start(3);
            let client = hwsim.client().name.clone();
            let ap = ApHandle::start(ApConfig::new(vec![
                ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(SSID, PSK)]),
                ap_radio(hwsim.ap(1), 6, vec![wpa2_bss(SWITCH_SSID, PSK)]),
            ]));
            add_ipv4_address(&hwsim.ap(0).name, "192.0.2.1/24");
            wait_for_scan_ready(&client, SSID);
            wait_for_scan_ready(&client, SWITCH_SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&wifi_cfg_with_route(&client, SSID, PSK));
            wait_for_wifi(&session, SSID);
            wait_for_address(&client, STATIC_ADDRESS);
            wait_for(
                "the connected profile route to be installed",
                common::WAIT,
                || {
                    interface_routes(&client)
                        .contains("198.51.100.0/24 via 192.0.2.1")
                },
            );

            session
                .connect(SWITCH_SSID, Some(PSK), false, 60_000)
                .expect("switch from a routed connected profile");
            assert_eq!(connected_ssid(&client).as_deref(), Some(SWITCH_SSID));
            wait_for(
                "the old profile route to be removed",
                common::WAIT,
                || !interface_routes(&client).contains("198.51.100.0/24"),
            );

            // Restoring the old saved profile during the durable commit must
            // not make it win priority over the explicitly requested SSID.
            thread::sleep(Duration::from_secs(3));
            assert_eq!(connected_ssid(&client).as_deref(), Some(SWITCH_SSID));
            let saved = session.show_config();
            assert!(saved.contains(SSID), "{saved}");
            assert!(saved.contains(SWITCH_SSID), "{saved}");

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_hidden_wifi_phy_nipart_yaml_connects_with_static_ipv4(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_hidden_wifi_phy_nipart_yaml_connects_with_static_ipv4",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            assert_eq!(client, "wlan0", "hwsim client interface");
            let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
                    hwsim.ap(0),
                    1,
                    vec![hidden_wpa2_bss(
                        "Test-WIFI",
                        // PBKDF2-HMAC-SHA1("passwd", "Test-WIFI")
                        "389801b363a548362c570ccaf4c1575ac1d9e8f7ea51fbb87c8d785c8d4a4580",
                    )],
                )]));

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(
                r#"---
interfaces:
  - name: wlan0
    type: wifi-phy
    wifi:
      ssid: Test-WIFI
      password: passwd
      hidden: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
"#,
            );
            wait_for_wifi(&session, "Test-WIFI");
            wait_for_address(&client, STATIC_ADDRESS);
            assert_eq!(
                connected_ssid(&client).as_deref(),
                Some("Test-WIFI")
            );
            wait_for(
                "the hidden AP to be classified as WPA2-PSK",
                common::WAIT,
                || {
                    session.status().wifi.links.iter().any(|link| {
                        link.observed.as_ref().is_some_and(|observed| {
                            observed.ssid == "Test-WIFI"
                                && observed.security
                                    == zyri::WifiSecurity::Wpa2Psk
                        })
                    })
                },
            );
            let running = match session
                .execute(Command::ShowRunning, 30_000)
                .expect("show running state")
            {
                ReplyPayload::RunningState { state_yaml, .. } => state_yaml,
                reply => panic!("show running returned {reply:?}"),
            };
            assert!(
                running.contains("auth-type: WPA2-PSK"),
                "running state did not report the discovered auth type: \
                 {running}"
            );

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_hidden_wifi_phy_dhcpv4(root: Root, test_directory: TestDirectory) {
    root.run("live_hidden_wifi_phy_dhcpv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![hidden_wpa2_bss(HIDDEN_SSID, HIDDEN_PSK)],
        )]));
        add_ipv4_address(&ap, "192.0.2.1/24");
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_phy_hidden_dhcp_configuration(&client));
        wait_for_wifi(&session, HIDDEN_SSID);
        wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_scan_hides_hidden_ssid(root: Root, test_directory: TestDirectory) {
    root.run("live_wifi_scan_hides_hidden_ssid", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![hidden_wpa2_bss(HIDDEN_SSID, HIDDEN_PSK)],
        )]));
        add_ipv4_address(&ap, "192.0.2.1/24");

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        set_link_up(&client);
        wait_for(
            "an initial scan on the Wi-Fi PHY to succeed",
            Duration::from_secs(30),
            || {
                ProcessCommand::new("iw")
                    .args(["dev", &client, "scan", "freq", "2412", "2437"])
                    .output()
                    .is_ok_and(|output| output.status.success())
            },
        );
        thread::sleep(Duration::from_millis(500));

        let results = session.scan(Some(&client), Vec::new());
        assert!(
            !results.iter().any(|result| result.ssid == HIDDEN_SSID),
            "a hidden SSID was reported without probing: {results:?}"
        );

        let results = session.scan(Some(&client), vec![HIDDEN_SSID.to_owned()]);
        assert!(
            results.iter().any(|result| result.ssid == HIDDEN_SSID),
            "a probed hidden SSID was not reported: {results:?}"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_hidden_wifi_connects_when_ap_starts_later(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_hidden_wifi_connects_when_ap_starts_later", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // Apply while no AP exists: the profile is saved and the Wi-Fi
        // worker keeps probing the hidden SSID in the background.
        session.apply(&wifi_phy_hidden_static_configuration(&client));
        wait_for("the Wi-Fi worker to start scanning", common::WAIT, || {
            session.status().wifi.links.iter().any(|link| {
                link.observed.is_none()
                    && matches!(
                        link.state,
                        WifiLinkState::Scanning
                            | WifiLinkState::Reconnecting
                            | WifiLinkState::Associating
                    )
            })
        });

        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![hidden_wpa2_bss(HIDDEN_SSID, HIDDEN_PSK)],
        )]));
        wait_for_wifi(&session, HIDDEN_SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_open_wifi_phy_static_ipv4(root: Root, test_directory: TestDirectory) {
    root.run("live_open_wifi_phy_static_ipv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![open_bss(OPEN_SSID)],
        )]));
        wait_for_scan_ready(&client, OPEN_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_phy_open_static_configuration(&client));
        wait_for_wifi(&session, OPEN_SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_open_wifi_phy_dhcpv4(root: Root, test_directory: TestDirectory) {
    root.run("live_open_wifi_phy_dhcpv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![open_bss(OPEN_SSID)],
        )]));
        add_ipv4_address(&ap, "192.0.2.1/24");
        wait_for_scan_ready(&client, OPEN_SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&dhcp_configuration(&client, OPEN_SSID, ""));
        wait_for_wifi(&session, OPEN_SSID);
        wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wpa3_wifi_phy_static_ipv4(root: Root, test_directory: TestDirectory) {
    root.run("live_wpa3_wifi_phy_static_ipv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![sae_bss(WPA3_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, WPA3_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&static_ipv4_configuration_for(&client, WPA3_SSID, PSK));
        wait_for_wifi(&session, WPA3_SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wpa3_wifi_phy_dhcpv4(root: Root, test_directory: TestDirectory) {
    root.run("live_wpa3_wifi_phy_dhcpv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![sae_bss(WPA3_SSID, PSK)],
        )]));
        add_ipv4_address(&ap, "192.0.2.1/24");
        wait_for_scan_ready(&client, WPA3_SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&dhcp_configuration(&client, WPA3_SSID, PSK));
        wait_for_wifi(&session, WPA3_SSID);
        wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_connect_hidden_ssid(root: Root, test_directory: TestDirectory) {
    root.run("live_wifi_connect_hidden_ssid", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![hidden_wpa2_bss(HIDDEN_SSID, HIDDEN_PSK)],
        )]));

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session
            .connect(HIDDEN_SSID, Some(HIDDEN_PSK), true, 60_000)
            .expect("connect hidden Wi-Fi");
        assert_eq!(connected_ssid(&client).as_deref(), Some(HIDDEN_SSID));
        assert!(
            session.show_config().contains(HIDDEN_SSID),
            "the connected hidden profile was not persisted"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cli_dumps_cached_scan_results(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_cli_dumps_cached_scan_results", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&static_ipv4_configuration(&client));
        wait_for_wifi(&session, SSID);

        // `zyri wifi` without a subcommand dumps the kernel scan cache in
        // the same table format as `zyri wifi scan`.
        let output = ProcessCommand::new(Binary::Zyri.path())
            .arg("--socket")
            .arg(&socket)
            .arg("wifi")
            .output()
            .expect("run zyri wifi");
        assert!(
            output.status.success(),
            "zyri wifi failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        for expected in ["IN-USE", "SSID", "SECURITY", SSID] {
            assert!(
                stdout.contains(expected),
                "zyri wifi output is missing {expected:?}: {stdout}"
            );
        }

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cfg_for_other_phy_not_loaded_when_phy_appears(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_wifi_cfg_for_other_phy_not_loaded_when_phy_appears",
        || {
            let hwsim = Hwsim::start(2);
            let client_phy = hwsim.interfaces[0].phy.clone();
            let client = hwsim.interfaces[0].name.clone();
            let namespace = TestNamespace::create("zyri-wifi-other-phy");
            move_phy_to_netns(&client_phy, namespace.name());

            let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                1,
                vec![wpa2_bss(LATE_SSID, PSK)],
            )]));

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&wifi_cfg_for_other_phy_configuration());
            assert!(session.show_config().contains("zyri-other-phy9"));

            move_phy_to_main_netns(&client_phy, namespace.name());
            wait_for_interface(&client);
            thread::sleep(Duration::from_secs(10));
            assert!(
                connected_ssid(&client).is_none(),
                "the profile bound to another PHY was applied to {client}"
            );

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap_handle);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_wifi_connect_supports_a_long_ssid(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_connect_supports_a_long_ssid", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(LONG_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, LONG_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session
            .connect(LONG_SSID, Some(PSK), false, 60_000)
            .expect("connect Wi-Fi");

        wait_for_wifi(&session, LONG_SSID);
        assert_eq!(connected_ssid(&client).as_deref(), Some(LONG_SSID));
        let saved = session.show_config();
        assert!(saved.contains(LONG_SSID), "{saved}");

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_connect_is_rejected_while_wifi_is_off(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_connect_is_rejected_while_wifi_is_off", || {
        let hwsim = Hwsim::start(1);
        let _client = hwsim.client().name.clone();

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.wifi_radio(false);
        let started = std::time::Instant::now();
        let error = session
            .connect(SSID, Some(PSK), false, 2_000)
            .expect_err("Wi-Fi connect must fail while Wi-Fi is off");
        assert_eq!(error.code(), ErrorCode::Conflict, "{error:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "Wi-Fi connect did not fail fast while Wi-Fi was off"
        );
        assert!(session.show_config().is_empty());

        session.wifi_radio(true);
        daemon.stop();
        drop(hwsim);
    });
}

#[rstest]
fn live_unbound_wifi_cfg_skips_ignored_phy(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_unbound_wifi_cfg_skips_ignored_phy", || {
        let hwsim = Hwsim::start(3);
        let ignored = hwsim.client().name.clone();
        let usable = hwsim.interfaces[1].name.clone();
        let ignored_mac = hwsim.client().permanent_mac.to_ascii_uppercase();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(1),
            1,
            vec![wpa2_bss(UNBOUND_SSID, PSK)],
        )]));
        wait_for_scan_ready(&usable, UNBOUND_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&unbound_configuration_with_ignored_phy(
            &ignored_mac,
            UNBOUND_SSID,
            PSK,
        ));
        wait_for(
            &format!("unbound {UNBOUND_SSID} to associate"),
            Duration::from_secs(30),
            || {
                session.status().wifi.links.iter().any(|link| {
                    link.observed
                        .as_ref()
                        .is_some_and(|observed| observed.ssid == UNBOUND_SSID)
                })
            },
        );
        wait_for_address(&usable, STATIC_ADDRESS);
        assert_eq!(connected_ssid(&usable).as_deref(), Some(UNBOUND_SSID));
        assert!(connected_ssid(&ignored).is_none());
        let link = session
            .status()
            .wifi
            .links
            .into_iter()
            .find(|link| {
                link.observed
                    .as_ref()
                    .is_some_and(|observed| observed.ssid == UNBOUND_SSID)
            })
            .expect("unbound Wi-Fi status");
        assert_eq!(link.interface, usable);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_ignoring_connected_phy_disconnects_it(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_ignoring_connected_phy_disconnects_it", || {
        let hwsim = Hwsim::start(3);
        let kept = hwsim.interfaces[0].name.clone();
        let ignored = hwsim.interfaces[1].name.clone();
        let ignored_mac =
            hwsim.interfaces[1].permanent_mac.to_ascii_uppercase();
        let ap_config = || {
            ApConfig::new(vec![ap_radio(
                hwsim.ap(1),
                1,
                vec![wpa2_bss(IGNORE_CONNECTED_SSID, PSK)],
            )])
        };
        let ap = ApHandle::start(ap_config());
        wait_for_scan_ready(&kept, IGNORE_CONNECTED_SSID);
        wait_for_scan_ready(&ignored, IGNORE_CONNECTED_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_on_two_phys(
            &kept,
            &ignored,
            IGNORE_CONNECTED_SSID,
            PSK,
        ));
        wait_for_wifi(&session, IGNORE_CONNECTED_SSID);
        wait_for("both Wi-Fi PHYs to associate", common::WAIT, || {
            connected_ssid(&kept).as_deref() == Some(IGNORE_CONNECTED_SSID)
                && connected_ssid(&ignored).as_deref()
                    == Some(IGNORE_CONNECTED_SSID)
        });

        session.apply(&ignored_phy_configuration(&ignored, &ignored_mac));
        wait_for("the ignored PHY to disconnect", common::WAIT, || {
            connected_ssid(&ignored).is_none()
        });
        assert_eq!(
            connected_ssid(&kept).as_deref(),
            Some(IGNORE_CONNECTED_SSID)
        );

        // A Wi-Fi off/on cycle must not re-adopt the ignored PHY.
        session.wifi_radio(false);
        wait_for("Wi-Fi to disconnect", common::WAIT, || {
            connected_ssid(&kept).is_none()
        });
        session.wifi_radio(true);
        // rfkill also stops the test AP radio. Restart it before checking
        // that only the managed PHY reconnects.
        drop(ap);
        let ap = ApHandle::start(ap_config());
        wait_for_scan_ready(&kept, IGNORE_CONNECTED_SSID);
        wait_for("the managed PHY to reconnect", common::WAIT, || {
            connected_ssid(&kept).as_deref() == Some(IGNORE_CONNECTED_SSID)
        });
        thread::sleep(Duration::from_secs(3));
        assert!(
            connected_ssid(&ignored).is_none(),
            "the ignored PHY reconnected after Wi-Fi was enabled"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_new_phy_insert_keeps_connection(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_new_phy_insert_keeps_connection", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.interfaces[0].name.clone();
        let extra = hwsim.interfaces[1].name.clone();
        let extra_phy = hwsim.interfaces[1].phy.clone();
        let namespace = TestNamespace::create("zyri-wifi-hotplug");
        move_phy_to_netns(&extra_phy, namespace.name());
        assert!(
            !Path::new("/sys/class/net").join(&extra).exists(),
            "the extra PHY is still visible in the main namespace"
        );

        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(1),
            1,
            vec![wpa2_bss(HOTPLUG_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, HOTPLUG_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // Both profiles are saved before the second PHY exists. The first
        // one connects immediately, the second waits for its PHY.
        session.apply(&wifi_cfg_on_two_phys(
            &client,
            &extra,
            HOTPLUG_SSID,
            PSK,
        ));
        wait_for_wifi(&session, HOTPLUG_SSID);
        wait_for("the present PHY to associate", common::WAIT, || {
            connected_ssid(&client).as_deref() == Some(HOTPLUG_SSID)
        });

        // Plug the extra radio back in and watch the existing association
        // stay connected until the hot-plugged PHY finishes associating.
        move_phy_to_main_netns(&extra_phy, namespace.name());
        wait_for_interface(&extra);
        let deadline = std::time::Instant::now() + common::WAIT;
        loop {
            assert_eq!(
                connected_ssid(&client).as_deref(),
                Some(HOTPLUG_SSID),
                "the existing association dropped when a PHY appeared"
            );
            if connected_ssid(&extra).as_deref() == Some(HOTPLUG_SSID) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for the hot-plugged PHY to associate"
            );
            thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(connected_ssid(&client).as_deref(), Some(HOTPLUG_SSID));

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_scan_reports_wpa2_akm_and_cipher_suites(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_scan_reports_wpa2_akm_and_cipher_suites", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        let results = session.scan(Some(&client), Vec::new());
        let entry = results
            .iter()
            .find(|result| result.ssid == SSID)
            .unwrap_or_else(|| panic!("{SSID} missing from scan: {results:?}"));
        let detail = entry
            .auth_types
            .first()
            .unwrap_or_else(|| panic!("{SSID} has no auth types: {entry:?}"));
        assert_eq!(detail.auth_type, WifiAuthType::Wpa2Psk);
        assert!(
            detail.akm.iter().any(|suite| suite == "PSK"),
            "missing PSK AKM: {detail:?}"
        );
        assert!(
            detail.cipher.iter().any(|suite| suite == "CCMP"),
            "missing CCMP cipher: {detail:?}"
        );

        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_failed_wifi_connect_restores_previous_saved_network(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_failed_wifi_connect_restores_previous_saved_network",
        || {
            let hwsim = Hwsim::start(3);
            let client = hwsim.client().name.clone();
            let ap = ApHandle::start(ApConfig::new(vec![
                ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(ROLLBACK_SSID, PSK)]),
                ap_radio(hwsim.ap(1), 6, vec![wpa2_bss(REJECTED_SSID, PSK)]),
            ]));
            wait_for_scan_ready(&client, ROLLBACK_SSID);
            wait_for_scan_ready(&client, REJECTED_SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session
                .connect(ROLLBACK_SSID, Some(PSK), false, 60_000)
                .expect("connect first Wi-Fi network");
            wait_for_wifi(&session, ROLLBACK_SSID);

            let error = session
                .connect(REJECTED_SSID, Some("definitely wrong"), false, 60_000)
                .expect_err("rejected Wi-Fi connect must fail");
            let status = session.status();
            assert_eq!(
                error.code(),
                ErrorCode::AuthenticationFailed,
                "{error:?} wifi={:?}",
                status.wifi
            );

            wait_for(
                &format!("{ROLLBACK_SSID} to reconnect after rollback"),
                Duration::from_secs(60),
                || connected_ssid(&client).as_deref() == Some(ROLLBACK_SSID),
            );
            let saved = session.show_config();
            assert!(saved.contains(ROLLBACK_SSID), "{saved}");
            assert!(!saved.contains(REJECTED_SSID), "{saved}");

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_up_wifi_cfg_starts_dhcp_on_bound_phy(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_up_wifi_cfg_starts_dhcp_on_bound_phy", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // Save the userspace profile before the AP exists. Its IP config is
        // deliberately not duplicated on the bound PHY.
        session.apply(&wifi_cfg_with_phy_without_ip(
            &client,
            UP_DHCP_SSID,
            PSK,
        ));

        let ap_name = hwsim.ap(0).name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(UP_DHCP_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, UP_DHCP_SSID);
        add_ipv4_address(&ap_name, "203.0.113.1/24");
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap_name),
            (
                "--dhcp-range",
                "203.0.113.100,203.0.113.110,255.255.255.0,1h",
            ),
            ("--dhcp-option", "6,203.0.113.1"),
        ]);

        session
            .up(UP_DHCP_SSID, 60_000)
            .expect("activate explicit Wi-Fi profile");

        wait_for_wifi(&session, UP_DHCP_SSID);
        let address = wait_for_address_prefix(&client, UP_DHCP_PREFIX);
        wait_for_dhcp_bound(&session, &client);
        assert!(!address.is_empty());
        wait_for(
            "the DHCP-provided DNS server to remain active after `up`",
            common::WAIT,
            || {
                let status = session.status();
                let dns_known =
                    status.resolver.profiles.iter().any(|profile| {
                        profile.servers.iter().any(|server| {
                            server.address
                                == "203.0.113.1"
                                    .parse::<std::net::IpAddr>()
                                    .expect("DHCP DNS")
                        })
                    });
                let file = fs::read_to_string(&resolver).unwrap_or_default();
                dns_known && file.contains("nameserver 203.0.113.1")
            },
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_disconnect_purges_ip_after_grace_and_restores_on_reconnect(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_wifi_disconnect_purges_ip_after_grace_and_restores_on_reconnect",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            let ap_config = || {
                ApConfig::new(vec![ap_radio(
                    hwsim.ap(0),
                    1,
                    vec![wpa2_bss(SSID, PSK)],
                )])
            };
            let mut ap = ApHandle::start(ap_config());
            wait_for_scan_ready(&client, SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&static_ipv4_configuration(&client));
            wait_for_wifi(&session, SSID);
            wait_for_address(&client, STATIC_ADDRESS);

            // Sleep/resume can leave the old address behind when the AP
            // disappears. The wifi-phy must drop it after the disconnect
            // grace period even while no new SSID is connected.
            ap.stop();
            wait_for("Wi-Fi to disconnect", common::WAIT, || {
                connected_ssid(&client).is_none()
            });
            wait_for(
                "the disconnected wifi-phy IP to be purged after grace",
                common::WAIT,
                || !interface_addresses(&client).contains(STATIC_ADDRESS),
            );

            let ap = ApHandle::start(ap_config());
            wait_for_wifi(&session, SSID);
            wait_for_address(&client, STATIC_ADDRESS);

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_dhcpv4_ssid_switch_purges_previous_lease(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_dhcpv4_ssid_switch_purges_previous_lease", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap_a = hwsim.ap(0).name.clone();
        let ap_b = hwsim.ap(1).name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(DHCP_A_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(DHCP_B_SSID)]),
        ]));
        wait_for_scan_ready(&client, DHCP_A_SSID);
        wait_for_scan_ready(&client, DHCP_B_SSID);
        add_ipv4_address(&ap_a, "192.0.2.1/24");
        add_ipv4_address(&ap_b, "198.51.100.1/24");
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap_a),
            ("--interface", &ap_b),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
            (
                "--dhcp-range",
                "198.51.100.100,198.51.100.110,255.255.255.0,1h",
            ),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&dhcp_configuration(&client, DHCP_A_SSID, PSK));
        wait_for_wifi(&session, DHCP_A_SSID);
        let first = wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);
        assert!(
            !interface_addresses(&client)
                .iter()
                .any(|address| address.starts_with(DHCP_B_PREFIX))
        );

        session.apply(&dhcp_configuration(&client, DHCP_B_SSID, ""));
        wait_for_wifi(&session, DHCP_B_SSID);
        let second = wait_for_address_prefix(&client, DHCP_B_PREFIX);
        wait_for_dhcp_bound(&session, &client);
        wait_for("the previous DHCP lease to be purged", common::WAIT, || {
            !interface_addresses(&client)
                .iter()
                .any(|address| address.starts_with(DHCP_A_PREFIX))
        });
        assert_ne!(first, second);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cfg_profile_switch_purges_previous_dhcp(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_cfg_profile_switch_purges_previous_dhcp", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap_a = hwsim.ap(0).name.clone();
        let ap_b = hwsim.ap(1).name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(DHCP_A_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(DHCP_B_SSID)]),
        ]));
        wait_for_scan_ready(&client, DHCP_A_SSID);
        wait_for_scan_ready(&client, DHCP_B_SSID);
        add_ipv4_address(&ap_a, "192.0.2.1/24");
        add_ipv4_address(&ap_b, "198.51.100.1/24");
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap_a),
            ("--interface", &ap_b),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
            (
                "--dhcp-range",
                "198.51.100.100,198.51.100.110,255.255.255.0,1h",
            ),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_dhcp_configuration(&client, DHCP_B_SSID, ""));
        wait_for_wifi(&session, DHCP_B_SSID);
        wait_for_address_prefix(&client, DHCP_B_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        // Switching the userspace profile to another SSID must purge the
        // previous network's DHCP address within the apply.
        session.apply(&wifi_cfg_dhcp_configuration(&client, DHCP_A_SSID, PSK));
        wait_for_wifi(&session, DHCP_A_SSID);
        wait_for(
            "the previous DHCP address to be purged",
            common::WAIT,
            || {
                !interface_addresses(&client)
                    .iter()
                    .any(|address| address.starts_with(DHCP_B_PREFIX))
            },
        );
        wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        // Let the post-switch reconciliation settle before shutdown.
        thread::sleep(Duration::from_secs(2));
        daemon.stop();
        dnsmasq.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_phy_dhcpv6(root: Root, test_directory: TestDirectory) {
    root.run("live_wifi_phy_dhcpv6", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let hostapd = Hostapd::start(&ap, SSID, Some(PSK), false);
        add_address(&ap, &format!("{DHCPV6_PREFIX}1/64"));
        wait_for_scan_ready(&client, SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--enable-ra", ""),
            (
                "--dhcp-range",
                "2001:db8:5::2,2001:db8:5::fff,ra-names,slaac,64,2m",
            ),
            ("--no-ping", ""),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_phy_dhcpv6_configuration(&client, SSID, PSK));
        wait_for_wifi(&session, SSID);
        wait_for_dhcp6_bound(&session, &client);
        wait_for(
            "the DHCPv6 address to be assigned to the Wi-Fi PHY",
            common::WAIT,
            || {
                interface_ipv6_addresses(&client)
                    .iter()
                    .any(|address| address.starts_with(DHCPV6_PREFIX))
            },
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(hostapd);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cfg_dhcpv6(root: Root, test_directory: TestDirectory) {
    root.run("live_wifi_cfg_dhcpv6", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let hostapd = Hostapd::start(&ap, SSID, Some(PSK), false);
        add_address(&ap, &format!("{DHCPV6_PREFIX}1/64"));
        wait_for_scan_ready(&client, SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--enable-ra", ""),
            (
                "--dhcp-range",
                "2001:db8:5::2,2001:db8:5::fff,ra-names,slaac,64,2m",
            ),
            ("--no-ping", ""),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_dhcpv6_configuration(&client, SSID, Some(PSK)));
        wait_for_wifi(&session, SSID);
        wait_for_dhcp6_bound(&session, &client);
        wait_for(
            "the DHCPv6 address to be assigned to the wifi-cfg",
            common::WAIT,
            || {
                interface_ipv6_addresses(&client)
                    .iter()
                    .any(|address| address.starts_with(DHCPV6_PREFIX))
            },
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(hostapd);
        drop(hwsim);
    });
}

#[rstest]
fn live_wifi_cfg_dhcpv6_already_connected(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_wifi_cfg_dhcpv6_already_connected", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let hostapd = Hostapd::start(&ap, SSID, Some(PSK), false);
        add_address(&ap, &format!("{DHCPV6_PREFIX}1/64"));
        wait_for_scan_ready(&client, SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--enable-ra", ""),
            (
                "--dhcp-range",
                "2001:db8:5::2,2001:db8:5::fff,ra-names,slaac,64,2m",
            ),
            ("--no-ping", ""),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_state(&client, SSID, Some(PSK), "up"));
        wait_for_wifi(&session, SSID);
        assert_eq!(connected_ssid(&client).as_deref(), Some(SSID));

        session.apply(&wifi_cfg_dhcpv6_configuration(&client, SSID, Some(PSK)));
        wait_for_dhcp6_bound(&session, &client);
        wait_for(
            "the DHCPv6 address to be assigned after enabling it",
            common::WAIT,
            || {
                interface_ipv6_addresses(&client)
                    .iter()
                    .any(|address| address.starts_with(DHCPV6_PREFIX))
            },
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(hostapd);
        drop(hwsim);
    });
}

#[rstest]
fn live_unrelated_up_does_not_restart_wifi_dhcp(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_unrelated_up_does_not_restart_wifi_dhcp", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                1,
                vec![wpa2_bss(SSID, PSK)],
            )]));
        add_ipv4_address(&ap, "192.0.2.1/24");
        wait_for_scan_ready(&client, SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&format!(
            r#"---
version: 1
interfaces:
  - name: {DUMMY}
    type: dummy
    state: up
  - name: {client}
    type: wifi-phy
    state: up
    wifi:
      ssid: {SSID}
      password: {PSK}
    ipv4:
      enabled: true
      dhcp: true
"#
        ));
        wait_for_wifi(&session, SSID);
        let address = wait_for_address_prefix(&client, DHCP_A_PREFIX);
        wait_for_dhcp_bound(&session, &client);

        // With no DHCP server available, a spurious DHCP restart caused by
        // the observation after an unrelated `up` purges the lease.
        dnsmasq.stop();
        session
            .up(DUMMY, 60_000)
            .expect("activate unrelated profile");
        thread::sleep(Duration::from_secs(3));
        assert!(
            interface_addresses(&client).contains(&address),
            "unrelated `up` restarted the Wi-Fi DHCP client and purged              {address}"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_daemon_connects_when_ap_starts_later(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_daemon_connects_when_ap_starts_later", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // Apply while no AP exists: the profile is saved and the Wi-Fi
        // worker keeps hunting for the SSID in the background.
        session.apply(&static_ipv4_configuration_for(&client, LATE_SSID, PSK));
        wait_for("the Wi-Fi worker to start scanning", common::WAIT, || {
            session.status().wifi.links.iter().any(|link| {
                link.observed.is_none()
                    && matches!(
                        link.state,
                        WifiLinkState::Scanning
                            | WifiLinkState::Reconnecting
                            | WifiLinkState::Associating
                    )
            })
        });

        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(LATE_SSID, PSK)],
        )]));
        wait_for_wifi(&session, LATE_SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_daemon_restart_reconnects_saved_wifi(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_daemon_restart_reconnects_saved_wifi", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);
        session.apply(&static_ipv4_configuration(&client));
        wait_for_wifi(&session, SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        daemon.stop();
        wait_for("Wi-Fi to disconnect on daemon stop", common::WAIT, || {
            connected_ssid(&client).is_none()
        });

        // The persisted profile must reconnect and restore the static
        // address without another apply.
        let mut restarted =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);
        wait_for_wifi(&session, SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        restarted.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_manual_wifi_cfg_stays_disconnected_after_daemon_restart(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_manual_wifi_cfg_stays_disconnected_after_daemon_restart",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                1,
                vec![wpa2_bss(SSID, PSK)],
            )]));
            wait_for_scan_ready(&client, SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            // The apply that submits an `auto-connect: false` profile must
            // still activate it once.
            session.apply(&manual_wifi_cfg_state(&client, SSID, PSK));
            wait_for_wifi(&session, SSID);

            daemon.stop();
            wait_for(
                "Wi-Fi to disconnect on daemon stop",
                common::WAIT,
                || connected_ssid(&client).is_none(),
            );

            let mut restarted =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);
            thread::sleep(Duration::from_secs(3));
            assert_eq!(
                connected_ssid(&client),
                None,
                "auto-connect: false Wi-Fi profile reconnected at daemon \
                 startup"
            );
            assert!(
                session.status().wifi.links.iter().all(|link| {
                    link.observed
                        .as_ref()
                        .is_none_or(|observed| observed.ssid != SSID)
                }),
                "auto-connect: false Wi-Fi profile entered the startup policy"
            );

            session.apply(EMPTY_CONFIGURATION);
            restarted.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_wifi_cfg_static_ip_is_not_persisted_as_materialized_phy(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run(
        "live_wifi_cfg_static_ip_is_not_persisted_as_materialized_phy",
        || {
            let hwsim = Hwsim::start(2);
            let client = hwsim.client().name.clone();
            let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
                hwsim.ap(0),
                1,
                vec![wpa2_bss(SWEAT_SSID, SWEAT_PSK)],
            )]));
            wait_for_scan_ready(&client, SWEAT_SSID);

            let directory = test_directory.path();
            let socket = directory.join("control.sock");
            let state_directory = directory.join("state");
            let resolver = directory.join("resolv.conf");
            let mut daemon =
                DaemonHandle::start(&socket, &state_directory, &resolver);
            wait_for_socket(&socket);
            let session = Session::new(&socket);

            session.apply(&sweat_home_configuration());
            wait_for_wifi(&session, SWEAT_SSID);
            wait_for_address(&client, SWEAT_STATIC_ADDRESS);

            let saved = session.show_config();
            let saved_state: zyri::NetworkState =
                zyri::NetworkState::from_yaml(saved.as_bytes())
                    .expect("saved configuration is valid YAML");
            let wifi_cfg = saved_state
                .interfaces
                .wifi_profiles()
                .next()
                .expect("saved wifi-cfg profile");
            assert_eq!(
                wifi_cfg.wifi().and_then(|wifi| wifi.base_iface.as_deref()),
                None,
                "the unbound wifi-cfg must stay unbound: {saved}"
            );
            assert!(
                saved_state.profiles().next().is_none(),
                "no synthetic wifi-phy may be persisted: {saved}"
            );
            assert!(
                wifi_cfg
                    .addresses()
                    .iter()
                    .any(|address| address.to_string() == SWEAT_STATIC_ADDRESS),
                "the static address must stay on the wifi-cfg profile: {saved}"
            );

            session.apply(EMPTY_CONFIGURATION);
            daemon.stop();
            drop(ap);
            drop(hwsim);
        },
    );
}

#[rstest]
fn live_boot_restores_wifi_cfg_static_ipv4(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_boot_restores_wifi_cfg_static_ipv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![open_bss(OPEN_SSID)],
        )]));
        wait_for_scan_ready(&client, OPEN_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let config_directory = directory.join("config");
        fs::create_dir_all(&config_directory).expect("create config directory");

        // Seed the userspace form of the profile: the static address lives on
        // the `wifi-cfg` entry and the `wifi-phy` entry has no L3 section.
        // Configurations imported from nipart or written before PHY
        // materialization can have this shape.
        fs::write(
            config_directory.join("applied.yml"),
            wifi_cfg_static_without_base_iface(&client, OPEN_SSID),
        )
        .expect("write applied configuration");

        let mut daemon = DaemonHandle::start_with_config_directory(
            &socket,
            &state_directory,
            &resolver,
            Some(&config_directory),
        );
        wait_for_socket(&socket);
        let session = Session::new(&socket);
        wait_for_wifi(&session, OPEN_SSID);
        wait_for_address(&client, STATIC_ADDRESS);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_boot_restores_wifi_cfg_static_ipv4_and_route(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_boot_restores_wifi_cfg_static_ipv4_and_route", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let mac = hwsim.client().permanent_mac.clone();
        let ap = hwsim.ap(0).name.clone();

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let config_directory = directory.join("config");
        fs::create_dir_all(&config_directory).expect("create config directory");

        // The userspace Wi-Fi profile owns the static address and default
        // route while the MAC-identified PHY has no layer-3 section. Boot must
        // project that intent onto the PHY after the Wi-Fi link associates.
        fs::write(
            config_directory.join("applied.yml"),
            boot_static_wifi_configuration(&client, &mac, OPEN_SSID),
        )
        .expect("write applied configuration");

        let mut daemon = DaemonHandle::start_with_config_directory(
            &socket,
            &state_directory,
            &resolver,
            Some(&config_directory),
        );
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // The AP appears only after zyri has already reconciled the saved
        // profile once, matching an OS boot where Wi-Fi association completes
        // long after zyrid startup.
        wait_for("the Wi-Fi worker to start scanning", common::WAIT, || {
            session.status().wifi.links.iter().any(|link| {
                link.observed.is_none()
                    && matches!(
                        link.state,
                        WifiLinkState::Scanning
                            | WifiLinkState::Reconnecting
                            | WifiLinkState::Associating
                    )
            })
        });
        add_ipv4_address(&ap, "172.17.2.1/24");
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(hwsim.ap(0), 1, vec![open_bss(OPEN_SSID)])]));

        wait_for_wifi(&session, OPEN_SSID);
        wait_for_address(&client, BOOT_STATIC_ADDRESS);
        wait_for(
            "the boot-restored default route to be installed",
            common::WAIT,
            || interface_routes(&client).contains("default via 172.17.2.1"),
        );

        let status = session.status();
        let attempts = status
            .ipv6
            .ra_sessions
            .first()
            .map_or(0, |session| session.attempts);
        thread::sleep(Duration::from_secs(3));
        let attempts_after = session
            .status()
            .ipv6
            .ra_sessions
            .first()
            .map_or(0, |session| session.attempts);
        assert!(
            attempts_after <= attempts + 2,
            "router discovery retried {attempts_after} times after boot              (was {attempts}) while no IPv6 router is available"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_boot_restores_wifi_cfg_dhcpv4(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_boot_restores_wifi_cfg_dhcpv4", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = hwsim.ap(0).name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![open_bss(OPEN_SSID)],
        )]));
        add_ipv4_address(&ap, "192.0.2.1/24");
        wait_for_scan_ready(&client, OPEN_SSID);
        let mut dnsmasq = Dnsmasq::start(&[
            ("--interface", &ap),
            ("--dhcp-range", "192.0.2.100,192.0.2.110,255.255.255.0,1h"),
        ]);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let config_directory = directory.join("config");
        fs::create_dir_all(&config_directory).expect("create config directory");

        // A userspace Wi-Fi profile owns the DHCP policy while the bound PHY
        // has no layer-3 section.
        fs::write(
            config_directory.join("applied.yml"),
            wifi_cfg_dhcp_without_phy_ip(&client, OPEN_SSID),
        )
        .expect("write applied configuration");

        let mut daemon = DaemonHandle::start_with_config_directory(
            &socket,
            &state_directory,
            &resolver,
            Some(&config_directory),
        );
        wait_for_socket(&socket);
        let session = Session::new(&socket);
        wait_for_wifi(&session, OPEN_SSID);
        let address = wait_for_address_prefix(&client, DHCP_A_PREFIX);
        assert!(!address.is_empty());
        wait_for_dhcp_bound(&session, &client);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        dnsmasq.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_open_wifi_cfg_reconnects_after_daemon_restart(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_open_wifi_cfg_reconnects_after_daemon_restart", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap_handle = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![open_bss(OPEN_SSID)],
        )]));
        wait_for_scan_ready(&client, OPEN_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_state(&client, OPEN_SSID, None, "up"));
        wait_for_wifi(&session, OPEN_SSID);

        daemon.stop();
        wait_for("Wi-Fi to disconnect on daemon stop", common::WAIT, || {
            connected_ssid(&client).is_none()
        });

        let mut restarted =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);
        wait_for_wifi(&session, OPEN_SSID);

        session.apply(EMPTY_CONFIGURATION);
        restarted.stop();
        drop(ap_handle);
        drop(hwsim);
    });
}

#[rstest]
fn live_priority_selection_switches_ssid(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_priority_selection_switches_ssid", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(PRIORITY_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(FALLBACK_SSID)]),
        ]));
        wait_for_scan_ready(&client, PRIORITY_SSID);
        wait_for_scan_ready(&client, FALLBACK_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // The last wifi-cfg entry gets the highest generated priority.
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (FALLBACK_SSID, None, false),
                (PRIORITY_SSID, Some(PSK), false),
            ],
        ));
        wait_for_wifi(&session, PRIORITY_SSID);

        // Removing the preferred profile explicitly switches the same client
        // to the remaining saved network.
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (FALLBACK_SSID, None, false),
                (PRIORITY_SSID, Some(PSK), true),
            ],
        ));
        wait_for_wifi(&session, FALLBACK_SSID);

        // Saving only the preferred profile switches back, matching
        // nipart's client-reuse case.
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (FALLBACK_SSID, None, true),
                (PRIORITY_SSID, Some(PSK), false),
            ],
        ));
        wait_for_wifi(&session, PRIORITY_SSID);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_up_and_down_wifi_cfg_profile(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_up_and_down_wifi_cfg_profile", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(PRIORITY_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(FALLBACK_SSID)]),
        ]));
        wait_for_scan_ready(&client, PRIORITY_SSID);
        wait_for_scan_ready(&client, FALLBACK_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (PRIORITY_SSID, Some(PSK), false),
                (FALLBACK_SSID, None, false),
            ],
        ));
        let mut connected = None;
        wait_for(
            "either saved Wi-Fi profile to associate",
            common::WAIT,
            || {
                connected = connected_ssid(&client);
                connected.as_deref().is_some_and(|ssid| {
                    ssid == PRIORITY_SSID || ssid == FALLBACK_SSID
                })
            },
        );
        let connected = connected.expect("connected SSID");

        session
            .down(&connected, 60_000)
            .expect("deactivate Wi-Fi profile");
        assert_ne!(
            connected_ssid(&client).as_deref(),
            Some(connected.as_str()),
            "`down` returned before leaving {connected}"
        );

        session
            .up(&connected, 60_000)
            .expect("activate Wi-Fi profile");
        assert_eq!(
            connected_ssid(&client).as_deref(),
            Some(connected.as_str()),
            "`up` returned before associating with {connected}"
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_up_switches_from_the_connected_saved_profile(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_up_switches_from_the_connected_saved_profile", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(PRIORITY_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(FALLBACK_SSID)]),
        ]));
        wait_for_scan_ready(&client, PRIORITY_SSID);
        wait_for_scan_ready(&client, FALLBACK_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        // The last wifi-cfg entry is preferred, so the saved policy starts
        // on PRIORITY_SSID while FALLBACK_SSID remains a reachable fallback.
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (FALLBACK_SSID, None, false),
                (PRIORITY_SSID, Some(PSK), false),
            ],
        ));
        wait_for_wifi(&session, PRIORITY_SSID);
        assert_eq!(connected_ssid(&client).as_deref(), Some(PRIORITY_SSID));

        // Explicitly activating an already saved network must leave the
        // current link even though shuli keeps connections whose SSID stays
        // in the updated network list.
        session
            .up(FALLBACK_SSID, 60_000)
            .expect("activate Wi-Fi profile");
        wait_for(
            "the explicitly activated SSID to become connected",
            common::WAIT,
            || connected_ssid(&client).as_deref() == Some(FALLBACK_SSID),
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_down_does_not_wait_for_another_ssid(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_down_does_not_wait_for_another_ssid", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(PRIORITY_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, PRIORITY_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        let missing_ssid = "No-Such-SSID-XY";
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (missing_ssid, None, false),
                (PRIORITY_SSID, Some(PSK), false),
            ],
        ));
        wait_for_wifi(&session, PRIORITY_SSID);
        assert_eq!(connected_ssid(&client).as_deref(), Some(PRIORITY_SSID));

        // `down` must return once the target SSID is disconnected. The
        // remaining saved profile is unreachable and must not turn the
        // command into a full connect timeout.
        let started = std::time::Instant::now();
        session
            .down(PRIORITY_SSID, 60_000)
            .expect("deactivate Wi-Fi profile");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(30),
            "`down` waited {elapsed:?} for the unreachable saved profile"
        );
        assert_ne!(connected_ssid(&client).as_deref(), Some(PRIORITY_SSID));

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_up_of_connected_profile_keeps_link(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_up_of_connected_profile_keeps_link", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![wpa2_bss(PRIORITY_SSID, PSK)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(FALLBACK_SSID)]),
        ]));
        wait_for_scan_ready(&client, PRIORITY_SSID);
        wait_for_scan_ready(&client, FALLBACK_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (PRIORITY_SSID, Some(PSK), false),
                (FALLBACK_SSID, None, false),
            ],
        ));
        let mut connected = None;
        wait_for(
            "either saved Wi-Fi profile to associate",
            common::WAIT,
            || {
                connected = connected_ssid(&client);
                connected.as_deref().is_some_and(|ssid| {
                    ssid == PRIORITY_SSID || ssid == FALLBACK_SSID
                })
            },
        );
        let connected = connected.expect("connected SSID");

        session
            .up(&connected, 60_000)
            .expect("activate Wi-Fi profile");
        let lost =
            connected_ssid(&client).as_deref() != Some(connected.as_str());
        assert!(!lost, "`up {connected}` dropped the existing association");
        assert_eq!(
            connected_ssid(&client).as_deref(),
            Some(connected.as_str())
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_up_of_unavailable_ssid_fails_fast(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_up_of_unavailable_ssid_fails_fast", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(PRIORITY_SSID, PSK)],
        )]));
        wait_for_scan_ready(&client, PRIORITY_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        let missing_ssid = "No-Such-SSID-XY";
        session.apply(&wifi_cfg_networks(
            &client,
            &[
                (missing_ssid, None, false),
                (PRIORITY_SSID, Some(PSK), false),
            ],
        ));
        wait_for_wifi(&session, PRIORITY_SSID);

        // An explicit activation of an unavailable SSID must fail quickly
        // while the reachable saved profile remains available as fallback.
        let started = std::time::Instant::now();
        let error = session
            .up(missing_ssid, 60_000)
            .expect_err("unavailable Wi-Fi profile activation must fail");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(30),
            "`up {missing_ssid}` took {elapsed:?} instead of failing fast: \
             {error}"
        );
        wait_for(
            "the reachable saved profile to be restored",
            common::WAIT,
            || connected_ssid(&client).as_deref() == Some(PRIORITY_SSID),
        );

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

#[rstest]
fn live_bssid_pin_connects_to_selected_ap(
    root: Root,
    test_directory: TestDirectory,
) {
    root.run("live_bssid_pin_connects_to_selected_ap", || {
        let hwsim = Hwsim::start(3);
        let client = hwsim.client().name.clone();
        let first_mac = hwsim.ap(0).permanent_mac.to_ascii_uppercase();
        let second_mac = hwsim.ap(1).permanent_mac.to_ascii_uppercase();
        let ap = ApHandle::start(ApConfig::new(vec![
            ap_radio(hwsim.ap(0), 1, vec![open_bss(PIN_SSID)]),
            ap_radio(hwsim.ap(1), 6, vec![open_bss(PIN_SSID)]),
        ]));
        wait_for_scan_ready(&client, PIN_SSID);

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let resolver = directory.join("resolv.conf");
        let mut daemon =
            DaemonHandle::start(&socket, &state_directory, &resolver);
        wait_for_socket(&socket);
        let session = Session::new(&socket);

        session.apply(&wifi_cfg_pin(&client, PIN_SSID, &second_mac));
        wait_for_wifi_bssid(&session, PIN_SSID, &second_mac);

        session.apply(&wifi_cfg_pin(&client, PIN_SSID, &first_mac));
        wait_for_wifi_bssid(&session, PIN_SSID, &first_mac);

        session.apply(EMPTY_CONFIGURATION);
        daemon.stop();
        drop(ap);
        drop(hwsim);
    });
}

fn hidden_sae_bss(ssid: &str, password: &str) -> shuli_ap::ApBssConfig {
    let mut bss = sae_bss(ssid, password);
    bss.hidden = true;
    bss
}

/// Mirrors the laptop's saved boot configuration shape: a MAC-identified
/// `wlan0` PHY requesting `kernel-iface-name: wlan0`, a visible static
/// `SweatHome5G` profile listed first, and a hidden `Gris-WIFI6` profile last
/// (highest generated priority).
fn laptop_boot_wifi_configuration(mac: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: SweatHome5G
    type: wifi-cfg
    state: up
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 172.17.2.5
          prefix-length: 24
    wifi:
      ssid: SweatHome5G
      password: 0nly4wifi
  - name: wlan0
    type: wifi-phy
    kernel-iface-name: wlan0
    profile-name: wlan0
    identifier: mac-address
    state: up
    auto-connect: true
    permanent-mac-address: {mac}
  - name: Gris-X9
    type: wifi-cfg
    profile-name: Gris-X9
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: Gris-X9
      password: 0nly4wifi
  - name: Gris-WIFI6
    type: wifi-cfg
    profile-name: Gris-WIFI6
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: Gris-WIFI6
      password: 0nly4wifi!
      hidden: true
"#
    )
}

fn mac_restart_configuration(mac: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: uplink
    type: wifi-phy
    identifier: mac-address
    mac-address: {mac}
    kernel-iface-name: wlan0
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
  - name: {MAC_RESTART_SSID}
    type: wifi-cfg
    state: up
    auto-connect: true
    wifi:
      ssid: {MAC_RESTART_SSID}
      password: {PSK}
      base-iface: wlan0
"#
    )
}

fn mac_rename_configuration(mac: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: uplink
    type: wifi-phy
    identifier: mac-address
    mac-address: {mac}
    kernel-iface-name: wlan0
    state: up
    auto-connect: false
"#
    )
}

fn interface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

fn unbound_configuration_with_ignored_phy(
    ignored_mac: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: ignored-wifi
    type: wifi-phy
    identifier: mac-address
    mac-address: {ignored_mac}
    state: ignore
  - name: unbound-network
    type: wifi-cfg
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
    wifi:
      ssid: {ssid}
      password: {password}
"#
    )
}

fn wait_for_dhcp6_bound(session: &Session, profile: &str) {
    wait_for(
        &format!("DHCPv6 profile {profile} to commit its lease"),
        common::WAIT,
        || {
            session.status().ipv6.dhcp6_sessions.iter().any(|session| {
                session.profile == profile
                    && session.state == Dhcp6SessionState::Bound
                    && session.lease.is_some()
            })
        },
    );
}

fn wifi_cfg_dhcpv6_configuration(
    interface: &str,
    ssid: &str,
    password: Option<&str>,
) -> String {
    let password_line = password
        .map(|password| format!("      password: {password}\n"))
        .unwrap_or_default();
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: up
    wifi:
      ssid: {ssid}
{password_line}      base-iface: {interface}
    ipv6:
      enabled: true
      dhcp: true
"#
    )
}

fn wifi_cfg_for_other_phy_configuration() -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {LATE_SSID}
    type: wifi-cfg
    state: up
    wifi:
      ssid: {LATE_SSID}
      password: {PSK}
      base-iface: zyri-other-phy9
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
"#
    )
}

fn wifi_phy_open_static_configuration(interface: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    wifi:
      ssid: {OPEN_SSID}
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
"#
    )
}

fn wifi_phy_hidden_static_configuration(interface: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    wifi:
      ssid: {HIDDEN_SSID}
      password: {HIDDEN_PSK}
      hidden: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
"#
    )
}

fn wifi_phy_hidden_dhcp_configuration(interface: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    wifi:
      ssid: {HIDDEN_SSID}
      password: {HIDDEN_PSK}
      hidden: true
    ipv4:
      enabled: true
      dhcp: true
"#
    )
}

fn wifi_phy_dhcpv6_configuration(
    interface: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    wifi:
      ssid: {ssid}
      password: {password}
    ipv6:
      enabled: true
      dhcp: true
      autoconf: true
"#
    )
}

fn wait_for_dhcp_bound(session: &Session, profile: &str) {
    wait_for(
        &format!("DHCPv4 profile {profile} to commit its lease"),
        common::WAIT,
        || {
            session.status().dhcp.sessions.iter().any(|session| {
                session.profile == profile
                    && session.state == Dhcp4SessionState::Bound
                    && session.lease.is_some()
            })
        },
    );
}

fn manual_wifi_cfg_state(
    interface: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: up
    auto-connect: false
    wifi:
      ssid: {ssid}
      password: {password}
      base-iface: {interface}
"#
    )
}

fn wifi_cfg_state(
    interface: &str,
    ssid: &str,
    password: Option<&str>,
    state: &str,
) -> String {
    let password_line = password
        .map(|password| format!("      password: {password}\n"))
        .unwrap_or_default();
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: {state}
    wifi:
      ssid: {ssid}
{password_line}      base-iface: {interface}
"#
    )
}

fn wifi_cfg_on_two_phys(
    first: &str,
    second: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}-first
    type: wifi-cfg
    state: up
    wifi:
      ssid: {ssid}
      password: {password}
      base-iface: {first}
  - name: {ssid}-second
    type: wifi-cfg
    state: up
    wifi:
      ssid: {ssid}
      password: {password}
      base-iface: {second}
"#
    )
}

fn ignored_phy_configuration(name: &str, mac: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {name}
    type: wifi-phy
    identifier: mac-address
    mac-address: {mac}
    state: ignore
"#
    )
}

fn wifi_cfg_dhcp_configuration(
    interface: &str,
    ssid: &str,
    password: &str,
) -> String {
    let password_line = if password.is_empty() {
        String::new()
    } else {
        format!("      password: {password}\n")
    };
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: up
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: {ssid}
{password_line}      base-iface: {interface}
"#
    )
}

fn wifi_cfg_with_route(interface: &str, ssid: &str, password: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: up
    wifi:
      ssid: {ssid}
      password: {password}
      base-iface: {interface}
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
routes:
  config:
    - destination: 198.51.100.0/24
      next-hop-interface: {ssid}
      next-hop-address: 192.0.2.1
      table-id: 254
"#
    )
}

fn interface_routes(interface: &str) -> String {
    let output = ProcessCommand::new("ip")
        .args(["-4", "route", "show", "dev", interface])
        .output()
        .expect("run ip route");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn wifi_cfg_networks(
    interface: &str,
    networks: &[(&str, Option<&str>, bool)],
) -> String {
    let mut entries = Vec::new();
    let first_active = networks.iter().position(|(_, _, absent)| !absent);
    for (index, (ssid, password, absent)) in networks.iter().enumerate() {
        let state = if *absent { "absent" } else { "up" };
        let auto_connect = if Some(index) == first_active {
            "    auto-connect: true\n"
        } else {
            ""
        };
        let password_line = password
            .map(|password| format!("      password: {password}\n"))
            .unwrap_or_default();
        entries.push(format!(
            r#"  - name: {ssid}
    type: wifi-cfg
    state: {state}
{auto_connect}    wifi:
      ssid: {ssid}
{password_line}      base-iface: {interface}
"#
        ));
    }
    format!("---\nversion: 1\ninterfaces:\n{}", entries.join(""))
}

fn wifi_cfg_pin(interface: &str, ssid: &str, bssid: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {ssid}
    type: wifi-cfg
    state: up
    auto-connect: true
    wifi:
      ssid: {ssid}
      bssid: {bssid}
      base-iface: {interface}
"#
    )
}

fn wait_for_wifi_bssid(session: &Session, ssid: &str, bssid: &str) {
    wait_for(
        &format!("Wi-Fi status to report {ssid} on {bssid}"),
        common::WAIT,
        || {
            session.status().wifi.links.iter().any(|link| {
                link.observed.as_ref().is_some_and(|observed| {
                    observed.ssid == ssid
                        && observed.bssid.eq_ignore_ascii_case(bssid)
                })
            })
        },
    );
    let expected = bssid.to_ascii_uppercase();
    assert_eq!(
        connected_bssid_by_observation(session, ssid).as_deref(),
        Some(expected.as_str())
    );
}

fn connected_bssid_by_observation(
    session: &Session,
    ssid: &str,
) -> Option<String> {
    session.status().wifi.links.iter().find_map(|link| {
        link.observed.as_ref().and_then(|observed| {
            (observed.ssid == ssid).then(|| observed.bssid.to_ascii_uppercase())
        })
    })
}

fn wifi_cfg_with_phy_without_ip(
    interface: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
dns-resolver:
  config:
    server:
      - 203.0.113.2
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: false
  - name: {ssid}
    type: wifi-cfg
    state: up
    auto-connect: false
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: {ssid}
      password: {password}
      base-iface: {interface}
"#
    )
}

fn dhcp_configuration(interface: &str, ssid: &str, password: &str) -> String {
    let password_line = if password.is_empty() {
        String::new()
    } else {
        format!("      password: {password}\n")
    };
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: {ssid}
{password_line}"#
    )
}

fn wait_for_address_prefix(interface: &str, prefix: &str) -> String {
    let mut matched = None;
    wait_for(
        &format!("{interface} to receive an address in {prefix}0/24"),
        common::WAIT,
        || {
            matched = interface_addresses(interface)
                .into_iter()
                .find(|address| address.starts_with(prefix));
            matched.is_some()
        },
    );
    matched.expect("matched DHCP address")
}

struct Dnsmasq {
    child: Option<Child>,
}

impl Dnsmasq {
    fn start(arguments: &[(&str, &str)]) -> Self {
        let mut command = ProcessCommand::new("dnsmasq");
        command.args([
            "--no-daemon",
            "--no-resolv",
            "--no-hosts",
            "--port=0",
            "--bind-interfaces",
            "--quiet-dhcp",
        ]);
        for (flag, value) in arguments {
            command.arg(flag);
            if !value.is_empty() {
                command.arg(value);
            }
        }
        let child = command
            .stdout(Stdio::null())
            .spawn()
            .expect("start dnsmasq");
        let mut dnsmasq = Self { child: Some(child) };
        thread::sleep(Duration::from_millis(300));
        let status = dnsmasq
            .child
            .as_mut()
            .expect("dnsmasq child")
            .try_wait()
            .expect("poll dnsmasq");
        assert!(status.is_none(), "dnsmasq exited during startup");
        dnsmasq
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Dnsmasq {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_for_scan_ready(client: &str, ssid: &str) {
    wait_for(
        &format!("{ssid} to be visible from {client}"),
        Duration::from_secs(30),
        || {
            std::process::Command::new("iw")
                .args(["dev", client, "scan", "freq", "2412", "2437"])
                .output()
                .is_ok_and(|output| {
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout)
                            .contains(&format!("SSID: {ssid}"))
                })
        },
    );
}

struct Session {
    socket: std::path::PathBuf,
}

impl Session {
    fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
        }
    }

    fn execute(
        &self,
        command: Command,
        deadline_ms: u64,
    ) -> Result<ReplyPayload, zyri::Error> {
        Client::connect(&self.socket)
            .expect("connect to daemon")
            .execute(command, deadline_ms)
    }

    fn apply(&self, yaml: &str) {
        let mut client = Client::connect(&self.socket).expect("connect");
        apply_yaml(&mut client, yaml).expect("apply");
    }

    fn wifi_radio(&self, on: bool) {
        let yaml = format!(
            "version: 1\nradio:\n  wifi: {}\n",
            if on { "on" } else { "off" }
        );
        let reply = self
            .execute(
                Command::Apply {
                    configuration_yaml: yaml,
                    task_deadline_ms: 30_000,
                    options: zyri_ipc::ApplyOptions {
                        memory_only: true,
                        ..zyri_ipc::ApplyOptions::default()
                    },
                },
                30_000,
            )
            .expect("apply runtime Wi-Fi radio state");
        assert!(
            matches!(reply, ReplyPayload::Applied { .. }),
            "unexpected radio apply reply: {reply:?}"
        );
    }

    fn up(
        &self,
        name: &str,
        _task_deadline_ms: u64,
    ) -> Result<(), zyri::Error> {
        let mut client = Client::connect(&self.socket)?;
        activate_profile(&mut client, name)
    }

    fn down(
        &self,
        name: &str,
        _task_deadline_ms: u64,
    ) -> Result<(), zyri::Error> {
        let mut client = Client::connect(&self.socket)?;
        deactivate_profile(&mut client, name)
    }

    fn connect(
        &self,
        ssid: &str,
        password: Option<&str>,
        hidden: bool,
        _task_deadline_ms: u64,
    ) -> Result<(), zyri::Error> {
        let mut client = Client::connect(&self.socket)?;
        connect_wifi(&mut client, ssid, password, hidden)
    }

    fn scan(
        &self,
        interface: Option<&str>,
        hidden_ssids: Vec<String>,
    ) -> Vec<WifiScanResult> {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match self.execute(
                Command::WifiScan {
                    interface: interface.map(str::to_owned),
                    hidden_ssids: hidden_ssids.clone(),
                    dump: false,
                },
                30_000,
            ) {
                Ok(ReplyPayload::WifiScan { results, .. }) => return results,
                Ok(reply) => panic!("scan returned {reply:?}"),
                Err(error)
                    if std::time::Instant::now() < deadline
                        && error
                            .message()
                            .contains("Device or resource busy") =>
                {
                    thread::sleep(Duration::from_millis(500));
                }
                Err(error) => panic!("scan Wi-Fi: {error}"),
            }
        }
    }

    fn show_config(&self) -> String {
        match self
            .execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("show saved configuration")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml, ..
            } => configuration_yaml.unwrap_or_default(),
            reply => panic!("show config returned {reply:?}"),
        }
    }

    fn status(&self) -> Box<zyri_ipc::Status> {
        match self
            .execute(
                Command::Status {
                    include_secrets: false,
                },
                30_000,
            )
            .expect("status")
        {
            ReplyPayload::Status { status } => status,
            reply => panic!("status returned {reply:?}"),
        }
    }
}

fn wait_for_wifi(session: &Session, ssid: &str) {
    let deadline = std::time::Instant::now() + common::WAIT;
    let mut last_links = Vec::new();
    loop {
        let status = session.status();
        if status.wifi.links.iter().any(|link| {
            link.observed
                .as_ref()
                .is_some_and(|observed| observed.ssid == ssid)
        }) {
            break;
        }
        last_links.clone_from(&status.wifi.links);
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for Wi-Fi status to report {ssid}: {:?}",
            last_links
        );
        thread::sleep(Duration::from_millis(100));
    }
    let link = session
        .status()
        .wifi
        .links
        .into_iter()
        .find(|link| {
            link.observed
                .as_ref()
                .is_some_and(|observed| observed.ssid == ssid)
        })
        .expect("Wi-Fi profile status");
    assert!(
        matches!(
            link.state,
            WifiLinkState::AddressConfiguration
                | WifiLinkState::Verifying
                | WifiLinkState::Online
        ),
        "unexpected Wi-Fi state: {link:?}"
    );
}

fn wait_for_address(interface: &str, address: &str) {
    wait_for(
        &format!("{interface} to receive {address}"),
        common::WAIT,
        || interface_addresses(interface).contains(address),
    );
}

fn wifi_cfg_dhcp_without_phy_ip(interface: &str, ssid: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: true
  - name: {ssid}
    type: wifi-cfg
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: true
    wifi:
      ssid: {ssid}
      base-iface: {interface}
"#
    )
}

fn boot_static_wifi_configuration(
    interface: &str,
    mac: &str,
    ssid: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - type: wifi-phy
    name: {interface}
    kernel-iface-name: {interface}
    profile-name: {interface}
    identifier: mac-address
    state: up
    auto-connect: true
    permanent-mac-address: {mac}
  - type: wifi-cfg
    name: {ssid}
    state: up
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 172.17.2.5
          prefix-length: 24
    ipv6:
      enabled: true
      autoconf: true
    wifi:
      ssid: {ssid}
  - type: wifi-cfg
    name: {BOOT_FALLBACK_SSID}
    profile-name: {BOOT_FALLBACK_SSID}
    state: up
    auto-connect: true
    wifi:
      ssid: {BOOT_FALLBACK_SSID}
      hidden: true
routes:
  config:
    - destination: 0.0.0.0/0
      next-hop-interface: {ssid}
      next-hop-address: 172.17.2.1
      table-id: 254
"#
    )
}

fn wifi_cfg_static_without_base_iface(interface: &str, ssid: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: true
  - name: {ssid}
    type: wifi-cfg
    state: up
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
    wifi:
      ssid: {ssid}
"#
    )
}

fn sweat_home_configuration() -> String {
    format!(
        r#"---
version: 1
interfaces:
  - type: wifi-cfg
    name: {SWEAT_SSID}
    state: up
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 172.17.2.5
          prefix-length: 24
    ipv6:
      enabled: true
      autoconf: true
    wifi:
      ssid: {SWEAT_SSID}
      password: {SWEAT_PSK}
"#
    )
}

fn static_ipv4_configuration(interface: &str) -> String {
    static_ipv4_configuration_for(interface, SSID, PSK)
}

fn static_ipv4_configuration_for(
    interface: &str,
    ssid: &str,
    password: &str,
) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
    wifi:
      ssid: {ssid}
      password: {password}
"#
    )
}

fn dummy_configuration(interface: &str) -> String {
    format!(
        r#"---
version: 1
interfaces:
  - name: {interface}
    type: wifi-phy
    state: up
    auto-connect: true
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 192.0.2.99
          prefix-length: 24
    wifi:
      ssid: {SSID}
      password: {PSK}
  - name: {DUMMY}
    type: dummy
    state: up
"#
    )
}

struct DaemonHandle {
    stop: zyrid::StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl DaemonHandle {
    fn start(socket: &Path, state_directory: &Path, resolver: &Path) -> Self {
        Self::start_with_config_directory(
            socket,
            state_directory,
            resolver,
            None,
        )
    }

    fn start_with_config_directory(
        socket: &Path,
        state_directory: &Path,
        resolver: &Path,
        config_directory: Option<&Path>,
    ) -> Self {
        let daemon = Daemon::bind(
            DaemonConfig {
                socket_path: socket.to_path_buf(),
                state_directory: state_directory.to_path_buf(),
                config_directory: Some(
                    config_directory.map(Path::to_path_buf).unwrap_or_else(
                        || state_directory.with_file_name("config"),
                    ),
                ),
                resolver_path: resolver.to_path_buf(),
                ..DaemonConfig::default()
            },
            zyrid::enabled_features(),
        )
        .expect("bind daemon");
        let stop = daemon.stop_handle();
        let thread = thread::spawn(move || daemon.run().expect("daemon run"));
        Self {
            stop,
            thread: Some(thread),
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("daemon lifecycle");
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
