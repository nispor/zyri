// SPDX-License-Identifier: Apache-2.0

use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri_integ_tests::support::{NetworkNamespace, netns};
use zyri_netconf::{MacsecInterfaceConfig, MacsecRuntimeStatus, MacsecService};

const FIRST_CAK: [u8; 16] = [0x11; 16];
const ROTATED_CAK: [u8; 16] = [0x33; 16];
const CKN: &[u8] = b"zyri-m14";

#[rstest]
fn macsec_mka_workers_secure_data_and_recover(netns: NetworkNamespace) {
    netns.run("macsec_mka_workers_secure_data_and_recover", || {
        let _veth = VethPair::setup("m14a", "m14b");
        let first = config("m14mac0", "m14a", FIRST_CAK, 0x10, true, 32);
        let second = config("m14mac1", "m14b", FIRST_CAK, 0xff, false, 32);
        let mut server = MacsecService::start(vec![first.clone()])
            .expect("start key server worker");
        let mut peer = MacsecService::start(vec![second.clone()])
            .expect("start peer worker");

        wait_connected(&server, &peer);
        assert!(link_exists("m14mac0"), "missing m14mac0");
        assert!(link_exists("m14mac1"), "missing m14mac1");
        assert_macsec_config("m14mac0", 32, true);
        assert_macsec_config("m14mac1", 32, true);
        assert_data_path();

        // Changing the CAK must restart the worker and re-establish MKA with
        // the new connectivity association.
        let rotated = config("m14mac0", "m14a", ROTATED_CAK, 0x10, true, 32);
        server
            .configure(vec![rotated.clone()])
            .expect("rotate server CAK");
        assert!(
            !is_connected(&server),
            "rotated key server must reauthenticate"
        );
        let rotated_peer =
            config("m14mac1", "m14b", ROTATED_CAK, 0xff, false, 32);
        peer.configure(vec![rotated_peer.clone()])
            .expect("rotate peer CAK");
        wait_connected(&server, &peer);
        assert_data_path();

        // Peer loss expires the live peer and reports an unsecured session.
        peer.configure(Vec::new()).expect("stop peer worker");
        assert!(!link_exists("m14mac1"), "peer netdev was not removed");
        wait_state(&server, "securing", Duration::from_secs(12));
        assert!(!is_connected(&server), "key server must report peer loss");

        // Peer recovery re-runs MKA and restores the secured data path.
        peer.configure(vec![rotated_peer])
            .expect("restart peer worker");
        wait_connected(&server, &peer);
        assert_data_path();

        server.shutdown();
        peer.shutdown();
        assert!(!link_exists("m14mac0"), "server netdev was not removed");
        assert!(!link_exists("m14mac1"), "peer netdev was not removed");
    });
}

fn config(
    interface: &str,
    parent: &str,
    cak: [u8; 16],
    key_server_priority: u8,
    can_be_key_server: bool,
    replay_window: u32,
) -> MacsecInterfaceConfig {
    MacsecInterfaceConfig {
        profile: interface.to_owned(),
        interface: interface.to_owned(),
        parent: parent.to_owned(),
        cak: cak.to_vec(),
        ckn: CKN.to_vec(),
        key_server_priority,
        can_be_key_server,
        replay_window,
        encrypt: true,
    }
}

fn wait_connected(server: &MacsecService, peer: &MacsecService) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let server_status = server.status();
        let peer_status = peer.status();
        if all_connected(&server_status) && all_connected(&peer_status) {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "MACsec workers did not connect: server={server_status:?} \
                 peer={peer_status:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn all_connected(status: &[MacsecRuntimeStatus]) -> bool {
    !status.is_empty() && status.iter().all(|item| item.state == "connected")
}

fn is_connected(service: &MacsecService) -> bool {
    all_connected(&service.status())
}

fn wait_state(service: &MacsecService, expected: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let status = service.status();
        if status.iter().all(|item| item.state == expected) {
            return;
        }
        if Instant::now() >= deadline {
            panic!("MACsec worker never reached {expected:?}: {status:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn assert_macsec_config(interface: &str, replay_window: u32, encrypt: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (connection, handle, _) =
            nl_macsec::new_connection().expect("MACsec connection");
        tokio::spawn(connection);
        let configs = handle.get_all().await.expect("MACsec configuration");
        let index = ifindex(interface);
        let config = configs
            .iter()
            .find(|config| config.ifindex == index)
            .unwrap_or_else(|| panic!("missing {interface} MACsec state"));
        assert!(config.secy.replay, "{interface} replay protection");
        assert_eq!(
            config.secy.window,
            Some(replay_window),
            "{interface} replay window"
        );
        assert_eq!(config.secy.encrypt, encrypt, "{interface} encryption");
    });
}

fn assert_data_path() {
    let mac_a = read_iface_mac("m14mac0");
    let mac_b = read_iface_mac("m14mac1");
    let raw_a = open_raw_socket("m14mac0");
    let raw_b = open_raw_socket("m14mac1");

    let payload = b"zyri-m14-secured";
    send_raw_frame(&raw_a, ifindex("m14mac0"), &mac_a, &mac_b, 0x88b5, payload);
    assert!(
        recv_raw_frame(&raw_b, 0x88b5, payload, Duration::from_secs(5)),
        "MACsec A->B data path never delivered the frame"
    );

    let reply = b"zyri-m14-reply";
    send_raw_frame(&raw_b, ifindex("m14mac1"), &mac_b, &mac_a, 0x88b5, reply);
    assert!(
        recv_raw_frame(&raw_a, 0x88b5, reply, Duration::from_secs(5)),
        "MACsec B->A data path never delivered the frame"
    );
}

struct VethPair {
    first: &'static str,
}

impl VethPair {
    fn setup(first: &'static str, second: &'static str) -> Self {
        sh_allow_fail(&format!("ip link del {first}"));
        sh_ok(&format!("ip link add {first} type veth peer name {second}"));
        sh_ok(&format!("ip link set {first} up"));
        sh_ok(&format!("ip link set {second} up"));
        Self { first }
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", self.first])
            .output();
    }
}

fn link_exists(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ip")
        .success()
}

fn ifindex(name: &str) -> u32 {
    let output = Command::new("ip")
        .args(["-o", "link", "show", "dev", name])
        .output()
        .expect("run ip");
    assert_output_success(output.status, "ip", &["link", name]);
    String::from_utf8_lossy(&output.stdout)
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}

fn read_iface_mac(iface: &str) -> [u8; 6] {
    let text =
        std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
            .unwrap_or_else(|error| panic!("read {iface} address: {error}"));
    let mut mac = [0u8; 6];
    for (index, part) in text.trim().split(':').enumerate() {
        mac[index] = u8::from_str_radix(part, 16).unwrap_or_else(|error| {
            panic!("invalid MAC octet {part:?}: {error}")
        });
    }
    mac
}

fn open_raw_socket(iface: &str) -> OwnedFd {
    let index = ifindex(iface);
    // SAFETY: the socket arguments are valid and the resulting descriptor
    // is owned by `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0x0003u16.to_be() as i32,
        )
    };
    assert!(
        fd >= 0,
        "raw socket on {iface}: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `sockaddr_ll` is a plain C struct that accepts zeroing.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = 0x0003u16.to_be();
    address.sll_ifindex = index as i32;
    // SAFETY: the address points to a valid `sockaddr_ll` of the given size.
    let rc = unsafe {
        libc::bind(
            fd,
            &address as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert!(
        rc >= 0,
        "bind raw socket on {iface}: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `fd` is a valid, newly created socket descriptor.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn send_raw_frame(
    fd: &OwnedFd,
    index: u32,
    source: &[u8; 6],
    destination: &[u8; 6],
    ethertype: u16,
    payload: &[u8],
) {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(destination);
    frame.extend_from_slice(source);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);

    // SAFETY: `sockaddr_ll` is a plain C struct that accepts zeroing.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = 0x0003u16.to_be();
    address.sll_ifindex = index as i32;
    address.sll_halen = 6;
    address.sll_addr[..6].copy_from_slice(destination);
    // SAFETY: the frame and address are valid for the duration of the call.
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &address as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        frame.len() as isize,
        "send raw frame: {}",
        std::io::Error::last_os_error()
    );
}

fn recv_raw_frame(
    fd: &OwnedFd,
    ethertype: u16,
    payload: &[u8],
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = (deadline - Instant::now()).as_millis().clamp(1, 500) as i32;
        // SAFETY: the poll descriptor array has exactly one valid element.
        let rc = unsafe { libc::poll(&mut poll, 1, wait) };
        if rc <= 0 {
            continue;
        }
        let mut buffer = [0u8; 2048];
        // SAFETY: the buffer is valid and its length is passed explicitly.
        let length = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
                0,
            )
        };
        let length = usize::try_from(length).unwrap_or(0);
        if length < 14 {
            continue;
        }
        if u16::from_be_bytes([buffer[12], buffer[13]]) != ethertype {
            continue;
        }
        if length >= 14 + payload.len()
            && &buffer[14..14 + payload.len()] == payload
        {
            return true;
        }
    }
    false
}

fn sh_ok(command: &str) {
    let output = Command::new("bash")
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

fn sh_allow_fail(command: &str) {
    let _ = Command::new("bash").arg("-c").arg(command).output();
}

fn assert_output_success(
    status: ExitStatus,
    program: &str,
    arguments: &[&str],
) {
    assert!(
        status.success(),
        "{program} {arguments:?} failed with {status}"
    );
}
