// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use zyri::{
    Dhcp4Route, DhcpLease4, ErrorCode, HIDE_SECRET_STR, IpPrefix, LinkId,
    NetworkState,
};
use zyri_ipc::{PersistenceSource, PersistenceState, RestorePolicy};

use super::{
    APPLIED_CONFIG_FILE, APPLIED_LAST_GOOD_CONFIG_FILE,
    APPLIED_LAST_GOOD_SECRETS_FILE, APPLIED_SECRETS_FILE, AtomicWriteStage,
    DHCP_LEASES_FILE, LoadedConfiguration, PersistenceStore,
    QUARANTINE_DIRECTORY, REVISION_FILE, copy_and_remove, write_atomic,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn test_root() -> PathBuf {
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "zyri-persistence-{}-{sequence}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    create_private_directory(&path);
    path
}

fn create_private_directory(path: &Path) {
    fs::create_dir_all(path).expect("create test directory");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .expect("set test directory permissions");
}

fn write_private(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        create_private_directory(parent);
    }
    fs::write(path, contents).expect("write private test file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("set private test file permissions");
}

fn write_public(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create public test directory");
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
            .expect("set public test directory permissions");
    }
    fs::write(path, contents).expect("write public test file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .expect("set public test file permissions");
}

fn open_store(
    root: &Path,
    policy: RestorePolicy,
) -> Result<(Arc<PersistenceStore>, Option<LoadedConfiguration>), zyri::Error> {
    PersistenceStore::open_with_config_directory(
        root.join("state"),
        Some(root.join("config")),
        root.join("runtime"),
        policy,
    )
}

fn open(root: &Path) -> (Arc<PersistenceStore>, Option<LoadedConfiguration>) {
    open_store(root, RestorePolicy::Degraded).expect("open persistence store")
}

fn loaded(revision: u64) -> LoadedConfiguration {
    LoadedConfiguration::new(revision, NetworkState::empty())
}

fn wifi_desired() -> NetworkState {
    crate::test_support::wifi_state(
        "wlan",
        "wlan0",
        "Home",
        Some("correct horse"),
        "WPA3-PSK",
        true,
    )
}

fn directory_entries(path: &Path) -> Vec<String> {
    let mut entries = fs::read_dir(path)
        .expect("read directory")
        .map(|entry| entry.expect("directory entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    entries.sort();
    entries
}

#[test]
fn missing_applied_configuration_is_reported_and_not_restored() {
    let root = test_root();
    let state = root.join("state");
    create_private_directory(&state);
    write_private(
        &state.join("configuration.yml"),
        br#"{"format_version":2,"revision":7,"desired":{},"secret_file":""}"#,
    );
    write_private(
        &state.join("configuration.last-good.yml"),
        br#"{"format_version":2,"revision":6,"desired":{},"secret_file":""}"#,
    );

    let (store, loaded) = open(&root);
    assert!(loaded.is_none());
    let status = store.status();
    assert_eq!(status.source, PersistenceSource::None);
    assert_eq!(status.state, PersistenceState::Degraded);
    assert!(
        status
            .error
            .as_ref()
            .is_some_and(|error| error.message().contains("missing")),
        "{status:?}"
    );
    assert!(!state.join("configuration.yml").exists());
    assert!(!state.join("configuration.last-good.yml").exists());
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn corrupt_applied_configuration_does_not_fall_back() {
    let root = test_root();
    let config = root.join("config");
    fs::create_dir_all(&config).expect("create config directory");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755))
        .expect("set config permissions");
    let desired = wifi_desired();
    super::write_applied_pair(
        &config.join(APPLIED_LAST_GOOD_CONFIG_FILE),
        &config.join(APPLIED_LAST_GOOD_SECRETS_FILE),
        &desired,
    )
    .expect("write legacy last-good pair");
    write_public(&config.join(APPLIED_CONFIG_FILE), b"{not-valid-yaml");
    write_private(
        &root.join("state/configuration.yml"),
        br#"{"format_version":2,"revision":9,"desired":{},"secret_file":""}"#,
    );

    let (store, loaded) = open(&root);
    assert!(loaded.is_none());
    let status = store.status();
    assert_eq!(status.source, PersistenceSource::None);
    assert_eq!(status.state, PersistenceState::Degraded);
    assert_eq!(
        status.error.as_ref().map(zyri::Error::code),
        Some(ErrorCode::StateCorrupt)
    );
    assert!(!config.join(APPLIED_LAST_GOOD_CONFIG_FILE).exists());
    assert!(!config.join(APPLIED_LAST_GOOD_SECRETS_FILE).exists());
    assert!(!root.join("state/configuration.yml").exists());
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn fail_closed_rejects_missing_or_corrupt_applied_configuration() {
    let root = test_root();
    let error = open_store(&root, RestorePolicy::FailClosed)
        .expect_err("missing applied configuration");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

    write_public(&root.join("config/applied.yml"), b"{not-valid-yaml");
    let error = open_store(&root, RestorePolicy::FailClosed)
        .expect_err("corrupt applied configuration");
    assert_eq!(error.code(), ErrorCode::StateCorrupt);
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn applied_yaml_round_trips_with_secrets_in_separate_file() {
    let root = test_root();
    let (store, loaded) = open(&root);
    assert!(loaded.is_none());
    let desired = wifi_desired();
    store
        .commit(&LoadedConfiguration::new(1, desired.clone()))
        .expect("commit applied configuration");
    drop(store);

    let config = root.join("config");
    let applied_path = config.join(APPLIED_CONFIG_FILE);
    let secrets_path = config.join(APPLIED_SECRETS_FILE);
    let applied = fs::read_to_string(&applied_path).expect("applied YAML");
    let secrets = fs::read_to_string(&secrets_path).expect("secret YAML");
    assert!(applied.contains("type: wifi-phy"), "{applied}");
    assert!(applied.contains("auth-type: WPA3-PSK"), "{applied}");
    assert!(
        applied.contains(&format!("password: {HIDE_SECRET_STR}")),
        "{applied}"
    );
    assert!(!applied.contains("correct horse"), "{applied}");
    assert!(secrets.contains("correct horse"), "{secrets}");
    assert_eq!(
        fs::metadata(&applied_path)
            .expect("applied metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&secrets_path)
            .expect("secret metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let (_, reopened) = open(&root);
    let reopened = reopened.expect("applied configuration");
    assert_eq!(reopened.revision, 1);
    assert_eq!(reopened.desired, desired);
    assert_eq!(
        fs::read_to_string(root.join("runtime").join(REVISION_FILE))
            .expect("revision file")
            .trim(),
        "1"
    );
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn wireguard_private_material_is_written_only_to_the_secret_sidecar() {
    let root = test_root();
    let (store, _) = open(&root);
    let private_key = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
    let public_key = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
    let desired = crate::test_support::state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "wg0",
            "type": "wireguard",
            "state": "up",
            "wireguard": {
                "private-key": private_key,
                "listen-port": 51820,
                "peers": [{
                    "public-key": public_key,
                    "endpoint": "192.0.2.1:51820",
                    "preshared-key": "JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA="
                }]
            }
        }]
    }));
    store
        .commit(&LoadedConfiguration::new(1, desired.clone()))
        .expect("commit applied configuration");
    let config = root.join("config");
    let applied = fs::read_to_string(config.join(APPLIED_CONFIG_FILE))
        .expect("applied YAML");
    let secrets = fs::read_to_string(config.join(APPLIED_SECRETS_FILE))
        .expect("secret YAML");
    assert!(
        applied.contains(&format!("private-key: {HIDE_SECRET_STR}")),
        "{applied}"
    );
    assert!(
        applied.contains(&format!("preshared-key: {HIDE_SECRET_STR}")),
        "{applied}"
    );
    assert!(!applied.contains(private_key), "{applied}");
    assert!(secrets.contains(private_key), "{secrets}");
    let (_, reopened) = open(&root);
    assert_eq!(reopened.expect("reopened").desired, desired);
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn applied_files_load_without_legacy_metadata() {
    let root = test_root();
    let config = root.join("config");
    fs::create_dir_all(&config).expect("create config directory");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755))
        .expect("set config permissions");
    let desired = wifi_desired();
    super::write_applied_pair(
        &config.join(APPLIED_CONFIG_FILE),
        &config.join(APPLIED_SECRETS_FILE),
        &desired,
    )
    .expect("write applied pair");

    let (_, loaded) = open(&root);
    let loaded = loaded.expect("applied configuration");
    assert_eq!(loaded.revision, 0);
    assert_eq!(loaded.desired, desired);
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn lease_directory_only_contains_dhcp_leases_and_no_secrets() {
    let root = test_root();
    let (store, _) = open(&root);
    let desired = wifi_desired();
    store
        .commit(&LoadedConfiguration::new(1, desired.clone()))
        .expect("commit applied configuration");
    store
        .begin_transaction(9, 1, &desired)
        .expect("begin transaction");
    store
        .commit_dhcp4_leases(&[dhcp_lease()])
        .expect("persist DHCPv4 lease");

    let state = root.join("state");
    assert_eq!(directory_entries(&state), [DHCP_LEASES_FILE]);
    let lease = fs::read_to_string(state.join(DHCP_LEASES_FILE))
        .expect("lease contents");
    assert!(!lease.contains("correct horse"), "{lease}");
    assert!(root.join("runtime/pending/transaction-9.yml").exists());

    let mut all_state_contents = String::new();
    for name in directory_entries(&state) {
        all_state_contents.push_str(
            &fs::read_to_string(state.join(name)).expect("state contents"),
        );
    }
    assert!(!all_state_contents.contains("correct horse"));
    assert!(!all_state_contents.contains("6LTHiAM4vgKEgi5vm30f"));
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn legacy_state_is_removed_from_the_lease_directory() {
    let root = test_root();
    let state = root.join("state");
    create_private_directory(&state);
    for name in [
        "configuration.yml",
        "configuration.last-good.yml",
        "resolver-original.yml",
    ] {
        write_private(&state.join(name), b"legacy");
    }
    write_private(
        &state.join("secrets/control-plane-current-01.yml"),
        b"secret",
    );
    write_private(&state.join("pending/transaction-1.yml"), b"pending");
    write_private(&state.join("quarantine/corrupt.yml"), b"corrupt");

    let config = root.join("config");
    write_public(&config.join(APPLIED_LAST_GOOD_CONFIG_FILE), b"legacy");
    write_public(&config.join(APPLIED_LAST_GOOD_SECRETS_FILE), b"legacy");

    let (_, loaded) = open(&root);
    assert!(loaded.is_none());
    assert!(
        directory_entries(&state).is_empty(),
        "{:?}",
        directory_entries(&state)
    );
    assert!(!config.join(APPLIED_LAST_GOOD_CONFIG_FILE).exists());
    assert!(!config.join(APPLIED_LAST_GOOD_SECRETS_FILE).exists());
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn pending_transactions_use_the_runtime_directory() {
    let root = test_root();
    let (store, _) = open(&root);
    store
        .begin_transaction(9, 0, &NetworkState::empty())
        .expect("begin transaction");
    let pending_path = root.join("runtime/pending/transaction-9.yml");
    assert!(pending_path.is_file());
    assert!(!root.join("state/pending").exists());
    let pending = store.pending_transactions().expect("pending transactions");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, 9);
    assert_eq!(pending[0].base_revision, 0);
    store.finish_transaction(9).expect("finish transaction");
    assert!(!pending_path.exists());
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn invalid_pending_transaction_is_quarantined_in_runtime_state() {
    let root = test_root();
    let (store, _) = open(&root);
    write_private(&root.join("runtime/pending/transaction-1.yml"), b"{broken");
    let pending = store.pending_transactions().expect("pending transactions");
    assert!(pending.is_empty());
    assert!(!root.join("runtime/pending/transaction-1.yml").exists());
    assert_eq!(
        directory_entries(&root.join("runtime").join(QUARANTINE_DIRECTORY))
            .len(),
        1
    );
    assert_eq!(store.status().state, PersistenceState::Degraded);
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn interrupted_atomic_write_never_exposes_partial_contents() {
    let root = test_root();
    let path = root.join("snapshot.yml");
    let old = br#"{"value":"old"}"#;
    let new = br#"{"value":"new"}"#;
    let stages = [
        AtomicWriteStage::BeforeTemporaryCreate,
        AtomicWriteStage::TemporaryCreated,
        AtomicWriteStage::ContentsWritten,
        AtomicWriteStage::FileSynced,
        AtomicWriteStage::BeforeRename,
        AtomicWriteStage::Renamed,
        AtomicWriteStage::BeforeDirectorySync,
        AtomicWriteStage::DirectorySynced,
    ];
    for interrupted in stages {
        fs::write(&path, old).expect("write old snapshot");
        let result = write_atomic(&path, new, &mut |stage| {
            if stage == interrupted {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "simulated power loss",
                ))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err(), "interruption {interrupted:?}");
        let visible = fs::read(&path).expect("visible snapshot");
        assert!(
            visible == old || visible == new,
            "partial snapshot after {interrupted:?}: {visible:?}"
        );
    }
    fs::remove_dir_all(root).expect("remove test root");
}

fn dhcp_lease() -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: LinkId::new(7),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 11,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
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

#[test]
fn dhcp_leases_round_trip_atomically_and_are_removed() {
    let root = test_root();
    let (store, _) = open(&root);
    let lease = dhcp_lease();
    store
        .commit_dhcp4_leases(std::slice::from_ref(&lease))
        .expect("persist DHCP lease");
    assert!(root.join("state").join(DHCP_LEASES_FILE).is_file());
    assert_eq!(store.load_dhcp4_leases().expect("load lease"), [lease]);

    store
        .commit_dhcp4_leases(&[])
        .expect("remove persisted lease");
    assert!(
        store
            .load_dhcp4_leases()
            .expect("empty lease set")
            .is_empty()
    );
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn corrupt_dhcp_lease_snapshot_is_quarantined_in_runtime_state() {
    let root = test_root();
    let (store, _) = open(&root);
    write_private(&root.join("state").join(DHCP_LEASES_FILE), b"{not-json");
    assert!(store.load_dhcp4_leases().expect("degraded load").is_empty());
    assert_eq!(store.status().state, PersistenceState::Degraded);
    assert!(!root.join("state").join(DHCP_LEASES_FILE).exists());
    assert_eq!(
        directory_entries(&root.join("runtime").join(QUARANTINE_DIRECTORY))
            .len(),
        1
    );
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn fail_closed_rejects_a_corrupt_dhcp_lease_snapshot() {
    let root = test_root();
    let (store, _) = open(&root);
    store.commit(&loaded(1)).expect("commit configuration");
    drop(store);
    write_private(&root.join("state").join(DHCP_LEASES_FILE), b"{not-json");

    let (store, _) = open_store(&root, RestorePolicy::FailClosed)
        .expect("fail-closed store");
    assert!(store.load_dhcp4_leases().is_err());
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn quarantine_copy_fallback_moves_file_with_private_mode() {
    let root = test_root();
    let source = root.join("state").join("corrupt.yml");
    let destination = root.join("runtime").join("quarantine.yml");
    write_private(&source, b"corrupt");
    create_private_directory(&root.join("runtime"));
    copy_and_remove(&source, &destination).expect("copy fallback");
    assert!(!source.exists());
    assert_eq!(fs::read(&destination).expect("copied data"), b"corrupt");
    assert_eq!(
        fs::metadata(&destination)
            .expect("destination metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::remove_dir_all(root).expect("remove test root");
}

#[test]
fn world_readable_secret_sidecar_is_rejected() {
    let root = test_root();
    let (store, _) = open(&root);
    store
        .commit(&LoadedConfiguration::new(1, wifi_desired()))
        .expect("commit applied configuration");
    drop(store);
    let secrets_path = root.join("config").join(APPLIED_SECRETS_FILE);
    fs::set_permissions(&secrets_path, fs::Permissions::from_mode(0o644))
        .expect("make secret sidecar readable");
    let (_, loaded) = open(&root);
    assert!(loaded.is_none(), "world-readable secrets must be rejected");
    let error = open_store(&root, RestorePolicy::FailClosed)
        .expect_err("fail-closed must reject public secret sidecar");
    assert_eq!(error.code(), ErrorCode::StateCorrupt);
    fs::remove_dir_all(root).expect("remove test root");
}
