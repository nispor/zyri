// SPDX-License-Identifier: Apache-2.0

//! Live Wi-Fi worker use cases that need a PHY to appear after the
//! worker is already running. nipart covers the equivalent case with an
//! unbound `wifi-cfg` profile; Zyri binds the profile to the kernel name
//! and therefore tests the rename path that a hot-plugged USB dongle
//! produces.

use std::time::Duration;

use rstest::rstest;
use shuli_ap::ApConfig;
use zyri::{ErrorCode, WifiProfile, WifiSecurity};
use zyri_integ_tests::support::{Root, root};
use zyri_netconf::{WifiInterfaceConfig, WifiService};

#[path = "common.rs"]
mod common;

use common::{
    ApHandle, Hwsim, ap_radio, connected_ssid, rename_interface, wait_for,
    wpa2_bss,
};

const SSID: &str = "Zyri-Hotplug";
const PSK: &str = "correct horse battery";
const LATE_INTERFACE: &str = "zyri-late0";

#[rstest]
fn live_service_connects_when_phy_appears_later(root: Root) {
    root.run("live_service_connects_when_phy_appears_later", || {
        let hwsim = Hwsim::start(2);
        let client = hwsim.client().name.clone();
        let ap = ApHandle::start(ApConfig::new(vec![ap_radio(
            hwsim.ap(0),
            1,
            vec![wpa2_bss(SSID, PSK)],
        )]));
        wait_for(
            &format!("{SSID} to be visible from {client}"),
            Duration::from_secs(30),
            || {
                std::process::Command::new("iw")
                    .args(["dev", &client, "scan", "freq", "2412", "2437"])
                    .output()
                    .is_ok_and(|output| {
                        output.status.success()
                            && String::from_utf8_lossy(&output.stdout)
                                .contains(&format!("SSID: {SSID}"))
                    })
            },
        );

        let config = WifiInterfaceConfig {
            profile: "late".to_owned(),
            interface: LATE_INTERFACE.to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: SSID.to_owned(),
                security: WifiSecurity::Wpa2Psk,
                password: Some(PSK.to_owned()),
                priority: 10,
                bssid: None,
                hidden: false,
                roaming: true,
                // Must match WifiProfile's documented roaming default.
                roaming_threshold_dbm: -70,
            }],
        };
        let mut service =
            WifiService::start(vec![config]).expect("start Wi-Fi service");

        wait_for(
            "the missing Wi-Fi interface to be reported",
            common::WAIT,
            || {
                service
                    .status()
                    .links
                    .get(LATE_INTERFACE)
                    .and_then(|link| link.error.as_ref())
                    .is_some_and(|error| error.code() == ErrorCode::NotFound)
            },
        );

        rename_interface(&client, LATE_INTERFACE);
        service
            .retry(LATE_INTERFACE)
            .expect("retry Wi-Fi interface after hot plug");
        wait_for(
            &format!("{LATE_INTERFACE} to associate after hot plug"),
            common::WAIT,
            || {
                service
                    .status()
                    .links
                    .get(LATE_INTERFACE)
                    .is_some_and(|link| {
                        link.observed
                            .as_ref()
                            .is_some_and(|observed| observed.ssid == SSID)
                    })
            },
        );
        assert_eq!(connected_ssid(LATE_INTERFACE).as_deref(), Some(SSID));

        service.shutdown();
        drop(ap);
        drop(hwsim);
    });
}
