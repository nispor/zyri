// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use zyri::{ErrorCode, RadioConfig, RadioPower, RadioSubsystem};

use super::{RadioSwitch, Rfkill, RfkillInventory, verify_targets};

fn temp_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-rfkill-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).expect("create fake rfkill root");
    root
}

fn add_switch(
    root: &Path,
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

fn switch(index: u32, kind: RadioSubsystem, blocked: bool) -> RadioSwitch {
    RadioSwitch {
        index,
        name: format!("switch-{index}"),
        subsystem: kind,
        soft_blocked: blocked,
        hard_blocked: false,
    }
}

#[test]
fn snapshot_reads_supported_switches_and_ignores_wimax() {
    let root = temp_root("snapshot");
    add_switch(&root, 0, "wlan", "phy0", false, false);
    add_switch(&root, 1, "bluetooth", "hci0", true, false);
    add_switch(&root, 2, "wimax", "wmx0", false, false);
    add_switch(&root, 3, "ultrawideband", "uwb0", false, false);

    let snapshot = Rfkill::new(&root).inventory().expect("snapshot");
    assert_eq!(snapshot.switches.len(), 3);
    assert_eq!(snapshot.switches[0].subsystem, RadioSubsystem::Wifi);
    assert!(snapshot.switches[0].name == "phy0");
    assert_eq!(snapshot.switches[1].subsystem, RadioSubsystem::Bluetooth);
    assert!(snapshot.switches[1].soft_blocked);
    assert_eq!(snapshot.switches[2].subsystem, RadioSubsystem::Uwb);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn observed_config_shows_all_and_only_present_details_when_uniform() {
    let root = temp_root("uniform");
    add_switch(&root, 0, "wlan", "phy0", false, false);
    add_switch(&root, 1, "bluetooth", "hci0", false, false);

    let config = Rfkill::new(&root)
        .inventory()
        .expect("snapshot")
        .to_config()
        .expect("config");
    assert_eq!(config.all, Some(RadioPower::On));
    assert_eq!(config.wifi, Some(RadioPower::On));
    assert_eq!(config.bluetooth, Some(RadioPower::On));
    assert_eq!(config.nfc, None);
    assert_eq!(config.uwb, None);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn observed_config_omits_all_when_present_subsystems_differ() {
    let root = temp_root("mixed");
    add_switch(&root, 0, "wlan", "phy0", false, false);
    add_switch(&root, 1, "bluetooth", "hci0", true, false);

    let config = Rfkill::new(&root)
        .inventory()
        .expect("snapshot")
        .to_config()
        .expect("config");
    assert_eq!(config.all, None);
    assert_eq!(config.wifi, Some(RadioPower::On));
    assert_eq!(config.bluetooth, Some(RadioPower::Off));
    assert_eq!(config.wwan, None);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn apply_subsystem_only_changes_target_and_verifies() {
    let root = temp_root("apply");
    add_switch(&root, 0, "wlan", "phy0", true, false);
    add_switch(&root, 1, "bluetooth", "hci0", false, false);
    let rfkill = Rfkill::new(&root);

    let record = rfkill
        .apply(&RadioConfig::with_subsystem(
            RadioSubsystem::Wifi,
            RadioPower::On,
        ))
        .expect("apply");
    assert!(record.changed());
    let snapshot = rfkill.inventory().expect("snapshot");
    assert!(!snapshot.switches[0].soft_blocked);
    assert!(!snapshot.switches[1].soft_blocked);

    rfkill.restore(&record).expect("restore");
    let snapshot = rfkill.inventory().expect("snapshot");
    assert!(snapshot.switches[0].soft_blocked);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn restore_does_not_clobber_unrelated_switch_changes() {
    let root = temp_root("restore-scope");
    add_switch(&root, 0, "wlan", "phy0", true, false);
    add_switch(&root, 1, "bluetooth", "hci0", false, false);
    let rfkill = Rfkill::new(&root);

    let record = rfkill
        .apply(&RadioConfig::with_subsystem(
            RadioSubsystem::Wifi,
            RadioPower::On,
        ))
        .expect("apply");
    fs::write(root.join("rfkill1").join("soft"), "1\n")
        .expect("change unrelated switch");

    rfkill.restore(&record).expect("restore");
    let snapshot = rfkill.inventory().expect("snapshot");
    assert!(snapshot.switches[0].soft_blocked, "Wi-Fi must be restored");
    assert!(
        snapshot.switches[1].soft_blocked,
        "unrelated Bluetooth change must be preserved"
    );

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn apply_hard_block_fails_without_mutation() {
    let root = temp_root("hard");
    add_switch(&root, 0, "wlan", "phy0", true, true);
    let rfkill = Rfkill::new(&root);

    let error = rfkill
        .apply(&RadioConfig::with_subsystem(
            RadioSubsystem::Wifi,
            RadioPower::On,
        ))
        .expect_err("hard block must fail");
    assert_eq!(error.code(), ErrorCode::Conflict);
    assert!(error.message().contains("hard-blocked"), "{error}");
    assert!(rfkill.inventory().expect("snapshot").switches[0].soft_blocked);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn coupled_change_is_reported_as_non_separable() {
    let before = RfkillInventory {
        available: true,
        switches: vec![
            switch(0, RadioSubsystem::Wifi, true),
            switch(1, RadioSubsystem::Bluetooth, false),
        ],
    };
    let after = RfkillInventory {
        available: true,
        switches: vec![
            switch(0, RadioSubsystem::Wifi, false),
            switch(1, RadioSubsystem::Bluetooth, true),
        ],
    };
    let targets = BTreeMap::from([(RadioSubsystem::Wifi, RadioPower::On)]);
    let error = verify_targets(&before, &after, &targets)
        .expect_err("coupled switches must fail");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    assert!(error.message().contains("not supported"), "{error}");
}

#[test]
fn wifi_allowed_requires_one_unblocked_wlan_switch() {
    let root = temp_root("wifi-allowed");
    add_switch(&root, 0, "bluetooth", "hci0", true, false);
    let rfkill = Rfkill::new(&root);
    assert!(rfkill.wifi_allowed().expect("no wlan switch"));

    add_switch(&root, 1, "wlan", "phy0", true, false);
    assert!(!rfkill.wifi_allowed().expect("blocked wifi"));

    add_switch(&root, 2, "wlan", "phy1", false, false);
    assert!(rfkill.wifi_allowed().expect("one wifi unblocked"));

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}

#[test]
fn single_present_subsystem_shows_all_and_omits_absent_hardware() {
    let root = temp_root("single");
    add_switch(&root, 0, "wlan", "phy0", false, false);

    let config = Rfkill::new(&root)
        .inventory()
        .expect("snapshot")
        .to_config()
        .expect("config");
    assert_eq!(config.all, Some(RadioPower::On));
    assert_eq!(config.wifi, Some(RadioPower::On));
    assert_eq!(config.bluetooth, None);
    assert_eq!(config.nfc, None);
    assert_eq!(config.uwb, None);

    fs::remove_dir_all(root).expect("remove fake rfkill root");
}
