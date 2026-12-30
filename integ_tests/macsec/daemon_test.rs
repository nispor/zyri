// SPDX-License-Identifier: Apache-2.0

use std::{
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{ErrorCode, NetworkState};
use zyri_integ_tests::support::{
    NetworkNamespace, TestDirectory, apply_configuration, netns, test_directory,
};
use zyri_ipc::{Client, Command, ReplyPayload, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

const FIRST_CAK: &str = "00112233445566778899aabbccddeeff";
const ROTATED_CAK: &str = "ffeeddccbbaa99887766554433221100";

#[rstest]
fn macsec_apply_rotate_status_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("macsec_apply_rotate_status_and_remove", || {
        let _veth = VethPair::setup("m14da", "m14db");

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let invalid = configuration("00", "lab");
        let error = client
            .execute(
                Command::Apply {
                    configuration_yaml: invalid.to_yaml().expect("YAML"),
                    task_deadline_ms: 30_000,
                    options: zyri_ipc::ApplyOptions::default(),
                },
                30_000,
            )
            .expect_err(
                "invalid CAK must be rejected before an operation starts",
            );
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
        assert!(!link_exists("m14dmac0"), "invalid apply created a netdev");
        assert!(!link_exists("m14dmac1"), "invalid apply created a netdev");

        apply_configuration(&mut client, &configuration(FIRST_CAK, "6c6162"))
            .expect("apply");
        assert!(link_exists("m14dmac0"), "missing m14dmac0");
        assert!(link_exists("m14dmac1"), "missing m14dmac1");
        wait_for_connected(&mut client, 2);
        assert_status_keeps_secrets(&mut client, FIRST_CAK);

        // Key rotation restarts both workers and re-establishes MKA.
        apply_configuration(&mut client, &configuration(ROTATED_CAK, "6c6162"))
            .expect("apply");
        wait_for_connected(&mut client, 2);
        assert_status_keeps_secrets(&mut client, ROTATED_CAK);

        // Removing the MACsec configuration stops the workers and deletes the
        // netdevs while the parent veth profiles stay configured.
        apply_configuration(&mut client, &parent_configuration())
            .expect("apply");
        wait_for_removed(&mut client);

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

#[rstest]
fn macsec_properties_apply_update_and_remove(
    netns: NetworkNamespace,
    test_directory: TestDirectory,
) {
    netns.run("macsec_properties_apply_update_and_remove", || {
        let _veth_first = VethPair::setup("m14da", "m14db");
        let _veth_second = VethPair::setup("m14ea", "m14eb");

        let directory = test_directory.path();
        let socket = directory.join("control.sock");
        let state_directory = directory.join("state");
        let (stop, thread) = start_daemon(&socket, &state_directory);
        wait_for_socket(&socket);
        let mut client = Client::connect(&socket).expect("connect");

        let initial = NetworkState::from_yaml(
            format!(
                r#"
version: 1
interfaces:
- name: m14da
  type: veth
  state: up
  veth:
    peer: m14da-peer
- name: m14db
  type: veth
  state: up
  veth:
    peer: m14db-peer
- name: m14ea
  type: veth
  state: up
  veth:
    peer: m14ea-peer
- name: m14eb
  type: veth
  state: up
  veth:
    peer: m14eb-peer
- name: m14mac0
  type: macsec
  state: up
  macsec:
    base-iface: m14da
    cak: "{FIRST_CAK}"
    ckn: "6c6162"
    key-server-priority: 10
    can-be-key-server: true
    replay-window: 32
    encrypt: true
- name: m14mac1
  type: macsec
  state: up
  macsec:
    base-iface: m14db
    cak: "{FIRST_CAK}"
    ckn: "6c6162"
    key-server-priority: 255
    can-be-key-server: false
    replay-window: 32
    encrypt: true
"#
            )
            .as_bytes(),
        )
        .expect("parse initial macsec properties");
        apply_configuration(&mut client, &initial)
            .expect("create macsec links");
        wait_for_connected(&mut client, 2);
        let link0 = ip_json("m14mac0");
        assert_eq!(link0["link"], "m14da");
        assert_eq!(link0["linkinfo"]["info_data"]["encrypt"], true);
        assert_eq!(link0["linkinfo"]["info_data"]["window"], 32);
        assert_eq!(link0["linkinfo"]["info_data"]["replay_protect"], true);
        let link1 = ip_json("m14mac1");
        assert_eq!(link1["link"], "m14db");
        assert_eq!(link1["linkinfo"]["info_data"]["encrypt"], true);
        assert_eq!(link1["linkinfo"]["info_data"]["window"], 32);

        let updated = NetworkState::from_yaml(
            format!(
                r#"
version: 1
interfaces:
- name: m14mac0
  type: macsec
  state: up
  macsec:
    base-iface: m14ea
    macsec-iface: m14mx0
    cak: "{ROTATED_CAK}"
    ckn: "6c6163"
    key-server-priority: 20
    can-be-key-server: false
    replay-window: 64
    encrypt: false
- name: m14mac1
  type: macsec
  state: up
  macsec:
    base-iface: m14eb
    cak: "{ROTATED_CAK}"
    ckn: "6c6163"
    key-server-priority: 100
    can-be-key-server: true
    replay-window: 64
    encrypt: false
"#
            )
            .as_bytes(),
        )
        .expect("parse updated macsec properties");
        apply_configuration(&mut client, &updated)
            .expect("update macsec properties");
        let saved = match client
            .execute(
                Command::ShowConfig {
                    include_secrets: true,
                },
                30_000,
            )
            .expect("show config")
        {
            ReplyPayload::DesiredConfiguration {
                configuration_yaml: Some(yaml),
                ..
            } => NetworkState::from_yaml(yaml.as_bytes()).expect("parse saved"),
            _ => panic!("unexpected show config reply"),
        };
        let zyri::Interface::Macsec(macsec0) =
            saved.profile("m14mac0").expect("saved m14mac0")
        else {
            panic!("m14mac0 is not MACsec");
        };
        let config = macsec0.macsec.as_ref().expect("saved macsec0 config");
        assert_eq!(config.base_iface.as_deref(), Some("m14ea"));
        assert_eq!(config.macsec_iface.as_deref(), Some("m14mx0"));
        assert_eq!(config.cak, ROTATED_CAK);
        assert_eq!(config.ckn, "6c6163");
        assert_eq!(config.key_server_priority, Some(20));
        assert!(!config.can_be_key_server);
        assert_eq!(config.replay_window, 64);
        assert!(!config.encrypt);
        let zyri::Interface::Macsec(macsec1) =
            saved.profile("m14mac1").expect("saved m14mac1")
        else {
            panic!("m14mac1 is not MACsec");
        };
        let config = macsec1.macsec.as_ref().expect("saved macsec1 config");
        assert_eq!(config.base_iface.as_deref(), Some("m14eb"));
        assert_eq!(config.cak, ROTATED_CAK);
        assert_eq!(config.ckn, "6c6163");
        assert_eq!(config.key_server_priority, Some(100));
        assert!(config.can_be_key_server);
        assert_eq!(config.replay_window, 64);
        assert!(!config.encrypt);
        wait_for_connected(&mut client, 2);
        assert!(
            !link_exists("m14mac0"),
            "old macsec interface survived rename"
        );
        assert!(link_exists("m14mx0"), "renamed macsec interface is missing");
        assert!(link_exists("m14mac1"), "peer macsec interface is missing");
        let link0 = ip_json("m14mx0");
        assert_eq!(link0["link"], "m14ea");
        assert_eq!(link0["linkinfo"]["info_data"]["encrypt"], false);
        assert_eq!(link0["linkinfo"]["info_data"]["window"], 64);
        let link1 = ip_json("m14mac1");
        assert_eq!(link1["link"], "m14eb");
        assert_eq!(link1["linkinfo"]["info_data"]["encrypt"], false);
        assert_eq!(link1["linkinfo"]["info_data"]["window"], 64);
        let macsec_status = status(&mut client);
        let link = macsec_status
            .macsec
            .links
            .iter()
            .find(|link| link.profile == "m14mac0")
            .expect("m14mac0 status");
        assert_eq!(link.interface, "m14mx0");
        assert_eq!(link.state, "connected");

        let cleanup = NetworkState::from_yaml(
            br#"
version: 1
interfaces:
- name: m14mac0
  type: macsec
  state: absent
- name: m14mac1
  type: macsec
  state: absent
"#,
        )
        .expect("parse macsec cleanup");
        apply_configuration(&mut client, &cleanup)
            .expect("remove macsec profiles");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let status = status(&mut client);
            if status.macsec.links.is_empty()
                && !link_exists("m14mac0")
                && !link_exists("m14mx0")
                && !link_exists("m14mac1")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "MACsec workers were not stopped: {:?}",
                status.macsec
            );
            thread::sleep(Duration::from_millis(50));
        }

        stop.store(true, Ordering::Release);
        thread.join().expect("join daemon");
    });
}

fn ip_json(name: &str) -> serde_json::Value {
    let output = ProcessCommand::new("ip")
        .args(["-d", "-j", "link", "show", "dev", name])
        .output()
        .expect("ip show JSON");
    assert!(output.status.success(), "ip show JSON failed for {name}");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ip JSON");
    value[0].clone()
}

fn parent_configuration() -> NetworkState {
    let yaml = r#"
version: 1
interfaces:
- name: m14da
  type: veth
  state: up
  veth:
    peer: m14da-peer
- name: m14db
  type: veth
  state: up
  veth:
    peer: m14db-peer
- name: m14dmac0
  type: macsec
  state: absent
- name: m14dmac1
  type: macsec
  state: absent
"#;
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse parents")
}

fn configuration(cak: &str, ckn: &str) -> NetworkState {
    let yaml = format!(
        r#"
version: 1
interfaces:
- name: m14da
  type: veth
  state: up
  veth:
    peer: m14da-peer
- name: m14db
  type: veth
  state: up
  veth:
    peer: m14db-peer
- name: m14dmac0
  type: macsec
  state: up
  macsec:
    base-iface: m14da
    cak: "{cak}"
    ckn: "{ckn}"
    key-server-priority: 10
    can-be-key-server: true
    replay-window: 32
    encrypt: true
- name: m14dmac1
  type: macsec
  state: up
  macsec:
    base-iface: m14db
    cak: "{cak}"
    ckn: "{ckn}"
    key-server-priority: 255
    can-be-key-server: false
    replay-window: 32
    encrypt: true
"#
    );
    NetworkState::from_yaml(yaml.as_bytes()).expect("parse configuration")
}

fn wait_for_connected(client: &mut Client, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = status(client);
        if status.macsec.links.len() == count
            && status
                .macsec
                .links
                .iter()
                .all(|link| link.state == "connected")
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("MACsec workers never connected: {:?}", status.macsec);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_removed(client: &mut Client) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = status(client);
        if status.macsec.links.is_empty()
            && !link_exists("m14dmac0")
            && !link_exists("m14dmac1")
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("MACsec workers were not stopped: {:?}", status.macsec);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn status(client: &mut Client) -> zyri_ipc::Status {
    match client
        .execute(
            Command::Status {
                include_secrets: false,
            },
            30_000,
        )
        .expect("status")
    {
        ReplyPayload::Status { status } => *status,
        _ => panic!("unexpected status reply"),
    }
}

fn assert_status_keeps_secrets(client: &mut Client, cak: &str) {
    let status = status(client);
    let encoded = serde_json::to_string(&status).expect("encode status");
    assert!(!encoded.contains(cak), "status leaked the MACsec CAK");
    assert!(!encoded.contains("6c6162"), "status leaked the MACsec CKN");
    let configuration = match client
        .execute(
            Command::ShowConfig {
                include_secrets: false,
            },
            30_000,
        )
        .expect("show config")
    {
        ReplyPayload::DesiredConfiguration {
            configuration_yaml: Some(configuration),
            ..
        } => configuration,
        _ => panic!("missing desired configuration"),
    };
    let configuration: NetworkState =
        NetworkState::from_yaml(configuration.as_bytes())
            .expect("parse configuration");
    let encoded =
        serde_json::to_string(&configuration.redacted()).expect("state");
    assert!(
        !encoded.contains(cak),
        "redacted state leaked the MACsec CAK"
    );
    assert!(
        !encoded.contains("6c6162"),
        "redacted state leaked the MACsec CKN"
    );
}

fn link_exists(name: &str) -> bool {
    ProcessCommand::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ip")
        .success()
}

struct VethPair {
    first: &'static str,
}

impl VethPair {
    fn setup(first: &'static str, second: &'static str) -> Self {
        let _ = ProcessCommand::new("ip")
            .args(["link", "del", first])
            .output();
        sh_ok(&format!("ip link add {first} type veth peer name {second}"));
        sh_ok(&format!("ip link set {first} up"));
        sh_ok(&format!("ip link set {second} up"));
        Self { first }
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        let _ = ProcessCommand::new("ip")
            .args(["link", "del", self.first])
            .output();
    }
}

fn sh_ok(command: &str) {
    let output = ProcessCommand::new("bash")
        .arg("-c")
        .arg(command)
        .output()
        .expect("spawn shell");
    assert!(
        output.status.success(),
        "command failed ({command}) status={:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn start_daemon(
    socket: &Path,
    state_directory: &Path,
) -> (zyrid::StopHandle, thread::JoinHandle<()>) {
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket.to_path_buf(),
            state_directory: state_directory.to_path_buf(),
            config_directory: Some(state_directory.with_file_name("config")),
            resolver_path: socket.with_file_name("resolv.conf"),
            restore_policy: RestorePolicy::Degraded,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )
    .expect("bind daemon");
    let stop = daemon.stop_handle();
    let thread = thread::spawn(move || daemon.run().expect("daemon"));
    (stop, thread)
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("control socket {} did not appear", path.display());
}
