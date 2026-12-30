// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use zyri::{InterfaceKind, LinkSelector};

use super::{
    UDEV_INITIALIZATION_RETRY, WaitEntry, WaitKind, link_is_up,
    waits_waiting_for_udev,
};
use crate::{
    switch::{Endpoint, EventId, TaskId},
    test_support::{live_interface, running_state},
};

fn wait_up() -> WaitEntry {
    WaitEntry::new(
        Endpoint::Dhcp4,
        TaskId::new(),
        EventId::new(),
        7,
        LinkSelector::Name("eth0".to_owned()),
        WaitKind::Up { hold_for: None },
    )
}

#[test]
fn link_up_uses_admin_state_carrier_and_udev_readiness() {
    let mut interface =
        live_interface(4, "eth0", InterfaceKind::Ethernet, true);
    assert!(link_is_up(&interface));
    interface.base_mut().state = zyri::InterfaceState::Down;
    assert!(!link_is_up(&interface));
    interface.base_mut().state = zyri::InterfaceState::Up;
    interface.base_mut().udev_ready = Some(false);
    assert!(!link_is_up(&interface));
    interface.base_mut().udev_ready = Some(true);
    interface.base_mut().carrier = false;
    assert!(!link_is_up(&interface));
}

#[test]
fn virtual_link_up_uses_admin_state() {
    let mut interface =
        live_interface(5, "dummy0", InterfaceKind::Dummy, false);
    interface.base_mut().state = zyri::InterfaceState::Up;
    assert!(link_is_up(&interface));
    interface.base_mut().state = zyri::InterfaceState::Down;
    assert!(!link_is_up(&interface));
}

#[test]
fn wifi_phy_wait_uses_presence_and_udev_readiness() {
    let mut interface = live_interface(6, "wlan0", InterfaceKind::Wifi, false);
    assert!(link_is_up(&interface));
    interface.base_mut().udev_ready = Some(false);
    assert!(!link_is_up(&interface));
}

#[test]
fn waits_retry_while_matched_interface_awaits_udev_initialization() {
    assert_eq!(UDEV_INITIALIZATION_RETRY, Duration::from_secs(5));
    let mut waits = BTreeMap::new();
    let up = wait_up();
    let task_id = up.task_id;
    waits.insert(task_id, up);

    let mut interface =
        live_interface(4, "eth0", InterfaceKind::Ethernet, true);
    interface.base_mut().udev_ready = Some(false);
    let snapshot = running_state(vec![interface.clone()]);
    assert!(waits_waiting_for_udev(&snapshot, &waits));

    interface.base_mut().udev_ready = Some(true);
    let snapshot = running_state(vec![interface]);
    assert!(!waits_waiting_for_udev(&snapshot, &waits));
    assert!(!waits_waiting_for_udev(&running_state(Vec::new()), &waits));
}

#[test]
fn wait_up_satisfies_immediately_for_an_up_link() {
    let interface = live_interface(4, "eth0", InterfaceKind::Ethernet, true);
    let now = Instant::now();
    let mut wait = wait_up();
    let satisfied = wait.evaluate(Some(&interface), now).expect("satisfied");
    assert!(satisfied.up);
    assert_eq!(satisfied.name, "eth0");
}

#[test]
fn wait_down_requires_continuous_hold_time() {
    let interface = live_interface(4, "eth0", InterfaceKind::Ethernet, false);
    let now = Instant::now();
    let mut wait = WaitEntry::new(
        Endpoint::Dhcp4,
        TaskId::new(),
        EventId::new(),
        9,
        LinkSelector::Name("eth0".to_owned()),
        WaitKind::Down {
            hold_for: Duration::from_secs(5),
        },
    );
    assert!(wait.evaluate(Some(&interface), now).is_none());
    assert!(
        wait.evaluate(Some(&interface), now + Duration::from_secs(4))
            .is_none()
    );
    let satisfied = wait
        .evaluate(Some(&interface), now + Duration::from_secs(5))
        .expect("satisfied after hold");
    assert!(!satisfied.up);

    let up = live_interface(4, "eth0", InterfaceKind::Ethernet, true);
    let mut reset = wait_up();
    assert!(reset.evaluate(Some(&up), now).is_some());
}

#[test]
fn link_flap_restarts_the_up_hold_window() {
    let up = live_interface(4, "eth0", InterfaceKind::Ethernet, true);
    let down = live_interface(4, "eth0", InterfaceKind::Ethernet, false);
    let now = Instant::now();
    let mut wait = WaitEntry::new(
        Endpoint::Dhcp4,
        TaskId::new(),
        EventId::new(),
        11,
        LinkSelector::Name("eth0".to_owned()),
        WaitKind::Up {
            hold_for: Some(Duration::from_secs(2)),
        },
    );

    assert!(wait.evaluate(Some(&up), now).is_none());
    assert!(
        wait.evaluate(Some(&down), now + Duration::from_secs(1))
            .is_none()
    );
    assert!(
        wait.evaluate(Some(&up), now + Duration::from_secs(2))
            .is_none(),
        "a flap must restart the hold window"
    );
    assert!(
        wait.evaluate(Some(&up), now + Duration::from_secs(4))
            .is_some()
    );
}
