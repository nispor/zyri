// SPDX-License-Identifier: Apache-2.0

//! Shared live Wi-Fi test environment built on `mac80211_hwsim` and
//! `shuli-ap`.
//!
//! The module is included by the Wi-Fi integration test targets with
//! `#[path = "common.rs"] mod common;`. Only one target uses each helper,
//! so unused-item warnings are silenced here instead of in every target.

#![allow(dead_code)]

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use shuli_ap::{
    ApBssConfig, ApConfig, ApDaemon, ApRadioConfig, ApSecurityConfig,
};

/// Kernel module providing the simulated radios.
pub const HWSIM_MODULE: &str = "mac80211_hwsim";
/// Fixed number of simulated radios kept loaded for the integration suite.
const HWSIM_RADIOS: usize = 3;
/// Upper bound for association, DHCP and reconnect waits.
pub const WAIT: Duration = Duration::from_secs(120);

/// One simulated Wi-Fi interface.
#[derive(Debug, Clone)]
pub struct HwsimInterface {
    pub name: String,
    pub permanent_mac: String,
    pub phy: String,
}

/// A loaded `mac80211_hwsim` instance owning `radios` simulated radios.
pub struct Hwsim {
    pub interfaces: Vec<HwsimInterface>,
}

impl Hwsim {
    /// Returns a clean view of `radios` simulated interfaces.
    ///
    /// The kernel module is loaded once and shared by all integration test
    /// cases. Reloading it per test leaves asynchronous mac80211 cleanup
    /// behind and makes management-frame registration fail spuriously.
    pub fn start(radios: usize) -> Self {
        assert_root();
        ensure_hwsim_loaded(radios);
        reset_hwsim_interfaces();
        let interfaces = wait_for_hwsim(radios);
        Self { interfaces }
    }

    /// The client station radio.
    pub fn client(&self) -> &HwsimInterface {
        &self.interfaces[0]
    }

    /// The `index`-th access point radio.
    pub fn ap(&self, index: usize) -> &HwsimInterface {
        &self.interfaces[index + 1]
    }
}

fn ensure_hwsim_loaded(radios: usize) {
    let wanted = radios.max(HWSIM_RADIOS);
    let loaded = Path::new("/sys/module").join(HWSIM_MODULE).exists();
    if loaded {
        let deadline = Instant::now() + Duration::from_secs(2);
        while hwsim_interfaces().len() < wanted && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        if hwsim_interfaces().len() >= wanted {
            return;
        }
        let _ = ProcessCommand::new("modprobe")
            .args(["-r", HWSIM_MODULE])
            .status();
        wait_for("hwsim module removal", Duration::from_secs(10), || {
            !Path::new("/sys/module").join(HWSIM_MODULE).exists()
        });
    }
    let status = ProcessCommand::new("modprobe")
        .args([HWSIM_MODULE, &format!("radios={wanted}")])
        .status()
        .expect("run modprobe mac80211_hwsim");
    assert!(status.success(), "modprobe {HWSIM_MODULE} failed");
}

/// Restores the shared simulated radios to the state of a fresh module load.
fn reset_hwsim_interfaces() {
    run_quiet("rfkill", &["unblock", "wifi"]);

    // Move every interface to a temporary name first so restoring wlanN
    // names cannot collide with an interface that still holds that name.
    let interfaces = hwsim_interfaces();
    let needs_rename = interfaces
        .iter()
        .enumerate()
        .any(|(index, interface)| interface.name != format!("wlan{index}"));
    if needs_rename {
        let mut commands = Vec::new();
        for (index, interface) in interfaces.iter().enumerate() {
            let wanted = format!("wlan{index}");
            if interface.name != wanted {
                let temporary = format!("zyri-hwsim-tmp{index}");
                commands.push(format!("link set {} down", interface.name));
                commands.push(format!(
                    "link set {} name {temporary}",
                    interface.name
                ));
            }
        }
        run_ip_batch(&commands, None);
    }

    let interfaces = hwsim_interfaces();
    let mut commands = vec!["link del zyri-wifi-dum0".to_owned()];
    let mut ipv6_commands = Vec::new();
    for (index, interface) in interfaces.iter().enumerate() {
        let wanted = format!("wlan{index}");
        if interface.name != wanted {
            commands.push(format!("link set {} down", interface.name));
            commands.push(format!("link set {} name {wanted}", interface.name));
        }
        commands.push(format!("link set {wanted} down"));
        commands.push(format!("addr flush dev {wanted}"));
        commands.push(format!("route flush dev {wanted}"));
        ipv6_commands.push(format!("addr flush dev {wanted}"));
        ipv6_commands.push(format!("route flush dev {wanted}"));
    }
    run_ip_batch(&commands, None);
    run_ip_batch(&ipv6_commands, Some("-6"));

    for (index, interface) in interfaces.iter().enumerate() {
        let wanted = format!("wlan{index}");
        run_quiet("iw", &["dev", &wanted, "set", "type", "managed"]);
        run_quiet("iw", &["phy", &interface.phy, "set", "txpower", "auto"]);
        if Path::new("/run/NetworkManager").exists() {
            run_quiet("nmcli", &["device", "set", &wanted, "managed", "no"]);
        }
        for (key, value) in [
            ("disable_ipv6", "0"),
            ("accept_ra", "1"),
            ("autoconf", "1"),
            ("addr_gen_mode", "0"),
        ] {
            let path = format!("/proc/sys/net/ipv6/conf/{wanted}/{key}");
            let _ = fs::write(path, format!("{value}\n"));
        }
    }

    let up_commands = interfaces
        .iter()
        .enumerate()
        .map(|(index, _)| format!("link set wlan{index} up"))
        .collect::<Vec<_>>();
    run_ip_batch(&up_commands, None);

    if !interfaces.is_empty() {
        // Clear stale BSS entries from the previous test case.
        run_quiet(
            "iw",
            &["dev", "wlan0", "scan", "flush", "freq", "2412", "2437"],
        );
    }
}

fn run_ip_batch(commands: &[String], family: Option<&str>) {
    if commands.is_empty() {
        return;
    }
    let mut ip = ProcessCommand::new("ip");
    if let Some(family) = family {
        ip.arg(family);
    }
    let Ok(mut child) = ip
        .args(["-force", "-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        for command in commands {
            let _ = writeln!(stdin, "{command}");
        }
    }
    let _ = child.wait();
}

fn run_quiet(program: &str, arguments: &[&str]) {
    let _ = ProcessCommand::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A running `shuli-ap` access point daemon.
pub struct ApHandle {
    socket: PathBuf,
    worker: Option<JoinHandle<()>>,
}

impl ApHandle {
    /// Starts an AP daemon and waits until its control socket answers.
    pub fn start(mut config: ApConfig) -> Self {
        let socket = unique_socket_path();
        config.control_socket = Some(socket.clone());
        let worker_socket = socket.clone();
        let worker = thread::Builder::new()
            .name("zyri-wifi-test-ap".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("create shuli-ap runtime");
                runtime.block_on(async move {
                    let mut daemon =
                        ApDaemon::start(config).await.expect("start shuli-ap");
                    daemon.run().await.expect("run shuli-ap");
                });
            })
            .expect("spawn shuli-ap worker");
        let handle = Self {
            socket,
            worker: Some(worker),
        };
        handle.wait_ready(&worker_socket);
        handle
    }

    fn wait_ready(&self, socket: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
                panic!("shuli-ap worker exited during startup");
            }
            if control_request(socket, "status").is_ok() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for shuli-ap control socket"
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Stops the AP and waits for its worker to exit.
    pub fn stop(&mut self) {
        let _ = control_request(&self.socket, "stop");
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

impl Drop for ApHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A hostapd access point used by tests that need a full IPv6 data path.
///
/// `shuli-ap` reliably delivers group-addressed DHCPv4 traffic, but the
/// simulated station does not receive unicast IPv6 frames through it.
/// DHCPv6 needs neighbour discovery and unicast Advertise/Reply frames, so
/// those cases use hostapd like the nipart suite.
pub struct Hostapd {
    interface: String,
    pid_path: PathBuf,
    conf_path: PathBuf,
}

impl Hostapd {
    /// Starts hostapd on `interface`.
    pub fn start(
        interface: &str,
        ssid: &str,
        password: Option<&str>,
        hidden: bool,
    ) -> Self {
        use std::fmt::Write as _;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let base = std::env::temp_dir()
            .join(format!("zyri-hostapd-{}-{nonce}", std::process::id()));
        let conf_path = base.with_extension("conf");
        let pid_path = base.with_extension("pid");
        let mut conf = String::new();
        writeln!(conf, "interface={interface}").expect("write config");
        writeln!(conf, "driver=nl80211").expect("write config");
        writeln!(conf, "hw_mode=g").expect("write config");
        writeln!(conf, "channel=1").expect("write config");
        writeln!(conf, "ssid={ssid}").expect("write config");
        if hidden {
            writeln!(conf, "ignore_broadcast_ssid=1").expect("write config");
        }
        match password {
            Some(password) => {
                writeln!(conf, "wpa=2").expect("write config");
                writeln!(conf, "wpa_key_mgmt=WPA-PSK").expect("write config");
                writeln!(conf, "wpa_pairwise=CCMP").expect("write config");
                writeln!(conf, "wpa_passphrase={password}")
                    .expect("write config");
            }
            None => {
                writeln!(conf, "wpa=0").expect("write config");
                writeln!(conf, "auth_algs=1").expect("write config");
            }
        }
        fs::write(&conf_path, conf).expect("write hostapd configuration");
        let status = ProcessCommand::new("hostapd")
            .args(["-B", "-d"])
            .arg(&conf_path)
            .arg("-P")
            .arg(&pid_path)
            .status()
            .expect("run hostapd");
        assert!(status.success(), "hostapd failed to start");
        wait_for("hostapd to start", Duration::from_secs(10), || {
            let pid = fs::read_to_string(&pid_path)
                .ok()
                .and_then(|pid| pid.trim().parse::<i32>().ok());
            pid.is_some_and(|pid| {
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None)
                    .is_ok()
            })
        });
        Self {
            interface: interface.to_owned(),
            pid_path,
            conf_path,
        }
    }
}

impl Drop for Hostapd {
    fn drop(&mut self) {
        if let Some(pid) = fs::read_to_string(&self.pid_path)
            .ok()
            .and_then(|pid| pid.trim().parse::<i32>().ok())
        {
            let pid = nix::unistd::Pid::from_raw(pid);
            let _ =
                nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline
                && nix::sys::signal::kill(pid, None).is_ok()
            {
                thread::sleep(Duration::from_millis(20));
            }
            let _ =
                nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        }
        let _ = fs::remove_file(&self.conf_path);
        let _ = fs::remove_file(&self.pid_path);
    }
}

impl Hostapd {
    /// Returns the AP interface name.
    pub fn interface(&self) -> &str {
        &self.interface
    }
}

/// Builds one AP radio configuration for a simulated interface.
pub fn ap_radio(
    interface: &HwsimInterface,
    channel: u32,
    bss: Vec<ApBssConfig>,
) -> ApRadioConfig {
    ApRadioConfig::new(channel, "g")
        .with_phy(interface.phy.clone())
        .with_interface(interface.name.clone())
        .with_bss(bss)
}

/// Builds a WPA2-PSK BSS.
pub fn wpa2_bss(ssid: &str, password: &str) -> ApBssConfig {
    let mut bss = ApBssConfig::new(ssid);
    bss.security = ApSecurityConfig::wpa2_psk(password);
    bss
}

/// Builds an open BSS.
pub fn open_bss(ssid: &str) -> ApBssConfig {
    ApBssConfig::new(ssid)
}

/// Builds a WPA3-SAE BSS.
pub fn sae_bss(ssid: &str, password: &str) -> ApBssConfig {
    let mut bss = ApBssConfig::new(ssid);
    bss.security = ApSecurityConfig::sae(password);
    bss
}

/// Builds a hidden WPA2-PSK BSS.
pub fn hidden_wpa2_bss(ssid: &str, password: &str) -> ApBssConfig {
    let mut bss = wpa2_bss(ssid, password);
    bss.hidden = true;
    bss
}

/// A temporary network namespace used to hide a simulated PHY.
pub struct TestNamespace {
    name: String,
}

impl TestNamespace {
    /// Creates an empty, uniquely named network namespace.
    pub fn create(prefix: &str) -> Self {
        let name = format!("{prefix}-{}", std::process::id());
        let status = ProcessCommand::new("ip")
            .args(["netns", "add", &name])
            .status()
            .expect("run ip netns add");
        assert!(status.success(), "failed to create network namespace");
        Self { name }
    }

    /// Returns the namespace name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for TestNamespace {
    fn drop(&mut self) {
        let _ = ProcessCommand::new("ip")
            .args(["netns", "del", &self.name])
            .status();
    }
}

/// Moves a simulated PHY into `namespace`.
pub fn move_phy_to_netns(phy: &str, namespace: &str) {
    let status = ProcessCommand::new("iw")
        .args(["phy", phy, "set", "netns", "name", namespace])
        .status()
        .expect("run iw phy set netns");
    assert!(status.success(), "failed to move {phy} to {namespace}");
}

/// Moves a simulated PHY from `namespace` back to the main namespace.
pub fn move_phy_to_main_netns(phy: &str, namespace: &str) {
    let status = ProcessCommand::new("ip")
        .args([
            "netns", "exec", namespace, "iw", "phy", phy, "set", "netns", "1",
        ])
        .status()
        .expect("run iw phy set netns 1");
    assert!(status.success(), "failed to move {phy} back to the main ns");
}

/// Waits until a kernel interface with `name` exists.
pub fn wait_for_interface(name: &str) {
    wait_for(&format!("interface {name} to appear"), WAIT, || {
        Path::new("/sys/class/net").join(name).exists()
    });
}

/// Returns the SSID currently associated on `interface`, if any.
pub fn connected_ssid(interface: &str) -> Option<String> {
    let output = ProcessCommand::new("iw")
        .args(["dev", interface, "link"])
        .output()
        .expect("run iw link");
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("SSID:")
            .map(|ssid| ssid.trim().to_owned())
    })
}

/// Returns the BSSID currently associated on `interface`, if any.
pub fn connected_bssid(interface: &str) -> Option<String> {
    let output = ProcessCommand::new("iw")
        .args(["dev", interface, "link"])
        .output()
        .expect("run iw link");
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Connected to ")
            .and_then(|rest| rest.split_whitespace().next())
            .map(|bssid| bssid.to_ascii_uppercase())
    })
}

/// Waits for `interface` to associate with `ssid`.
pub fn wait_for_ssid(interface: &str, ssid: &str) {
    wait_for(
        &format!("{interface} to associate with {ssid}"),
        WAIT,
        || connected_ssid(interface).as_deref() == Some(ssid),
    );
}

/// Waits for `interface` to leave `ssid`.
pub fn wait_for_no_ssid(interface: &str, ssid: &str) {
    wait_for(&format!("{interface} to leave {ssid}"), WAIT, || {
        connected_ssid(interface).as_deref() != Some(ssid)
    });
}

/// Waits until an active scan on `interface` reports `ssid`.
pub fn wait_for_scan_ssid(interface: &str, ssid: &str) {
    wait_for(
        &format!("{ssid} to appear in a scan of {interface}"),
        Duration::from_secs(30),
        || {
            ProcessCommand::new("iw")
                .args(["dev", interface, "scan", "freq", "2412", "2437"])
                .output()
                .is_ok_and(|output| {
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout)
                            .contains(&format!("SSID: {ssid}"))
                })
        },
    );
}

/// Polls `predicate` until it becomes true or `timeout` elapses.
pub fn wait_for<F>(what: &str, timeout: Duration, mut predicate: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

/// Returns the addresses currently assigned to `interface` in CIDR form.
pub fn interface_addresses(interface: &str) -> BTreeSet<String> {
    let output = ProcessCommand::new("ip")
        .args(["-o", "addr", "show", "dev", interface])
        .output()
        .expect("run ip addr");
    if !output.status.success() {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            while let Some(part) = parts.next() {
                if part == "inet" {
                    return parts.next().map(str::to_owned);
                }
            }
            None
        })
        .collect()
}

/// Adds one IPv4 or IPv6 address to `interface`.
pub fn add_address(interface: &str, address: &str) {
    let status = ProcessCommand::new("ip")
        .args(["address", "add", address, "dev", interface])
        .status()
        .expect("run ip address add");
    assert!(status.success(), "failed to add {address} to {interface}");
}

/// Adds one IPv4 address to `interface`.
pub fn add_ipv4_address(interface: &str, address: &str) {
    add_address(interface, address);
}

/// Returns the IPv6 addresses currently assigned to `interface` in CIDR
/// form.
pub fn interface_ipv6_addresses(interface: &str) -> BTreeSet<String> {
    let output = ProcessCommand::new("ip")
        .args(["-6", "-o", "addr", "show", "dev", interface])
        .output()
        .expect("run ip -6 addr");
    if !output.status.success() {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            while let Some(part) = parts.next() {
                if part == "inet6" {
                    return parts.next().map(str::to_owned);
                }
            }
            None
        })
        .collect()
}

/// Removes one IPv4 address from `interface`, ignoring absence.
pub fn del_ipv4_address(interface: &str, address: &str) {
    let _ = ProcessCommand::new("ip")
        .args(["address", "del", address, "dev", interface])
        .status();
}

/// Renames a kernel interface.
pub fn rename_interface(from: &str, to: &str) {
    let status = ProcessCommand::new("ip")
        .args(["link", "set", from, "name", to])
        .status()
        .expect("run ip link set name");
    assert!(status.success(), "failed to rename {from} to {to}");
}

/// Asserts that the test process has root privileges.
pub fn assert_root() {
    let uid = nix::unistd::geteuid();
    assert!(uid.is_root(), "live Wi-Fi tests require root");
}

fn unique_socket_path() -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir()
        .join(format!("zyri-wifi-ap-{}-{nonce}.sock", std::process::id()))
}

fn control_request(path: &Path, request: &str) -> std::io::Result<String> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(request.as_bytes())?;
    stream.write_all(b"\n")?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    if response.trim_start().starts_with("OK") {
        Ok(response)
    } else {
        Err(std::io::Error::other(response.trim().to_owned()))
    }
}

fn wait_for_hwsim(radios: usize) -> Vec<HwsimInterface> {
    let mut interfaces = Vec::new();
    wait_for(
        &format!("{radios} mac80211_hwsim interfaces"),
        Duration::from_secs(30),
        || {
            interfaces = hwsim_interfaces();
            interfaces.len() >= radios
        },
    );
    interfaces.truncate(radios);
    for interface in &interfaces {
        set_link_up(&interface.name);
    }
    interfaces
}

/// Brings one kernel interface administratively up.
pub fn set_link_up(interface: &str) {
    let status = ProcessCommand::new("ip")
        .args(["link", "set", interface, "up"])
        .status()
        .expect("run ip link set up");
    assert!(status.success(), "failed to bring {interface} up");
}

fn hwsim_interfaces() -> Vec<HwsimInterface> {
    let mut interfaces = fs::read_dir("/sys/class/net")
        .expect("read /sys/class/net")
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let driver = fs::read_link(path.join("device/driver")).ok()?;
            if driver.file_name()?.to_str()? != HWSIM_MODULE {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let permanent_mac = fs::read_to_string(path.join("address"))
                .ok()?
                .trim()
                .to_owned();
            let phy = fs::read_link(path.join("phy80211"))
                .ok()?
                .file_name()?
                .to_string_lossy()
                .into_owned();
            Some(HwsimInterface {
                name,
                permanent_mac,
                phy,
            })
        })
        .collect::<Vec<_>>();
    interfaces.sort_by(|left, right| {
        left.permanent_mac
            .cmp(&right.permanent_mac)
            .then_with(|| left.name.cmp(&right.name))
    });
    interfaces
}
