// SPDX-License-Identifier: Apache-2.0

//! Live Wi-Fi coverage using `mac80211_hwsim` and the `shuli-ap` library.
//!
//! Run explicitly as root:
//! `sudo cargo test --test wifi_wpa2 -- --ignored`.

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rstest::rstest;
use shuli_ap::{
    ApBssConfig, ApConfig, ApDaemon, ApRadioConfig, ApSecurityConfig,
};
use zyri::{ErrorCode, WifiProfile, WifiSecurity};
use zyri_integ_tests::support::{Root, root};
use zyri_netconf::{WifiInterfaceConfig, WifiLinkFacts, WifiService};

const PROFILE: &str = "wlan";
const CLIENT_WAIT: Duration = Duration::from_secs(60);

struct WifiTestEnv {
    client: String,
    ap: String,
    ap_phy: String,
    ap_daemon: Option<ApTestDaemon>,
    loaded_module: bool,
}

impl WifiTestEnv {
    fn start() -> Self {
        assert_root();
        let before = wifi_interfaces();
        let loaded_module = if before.len() < 2 {
            let status = Command::new("modprobe")
                .args(["mac80211_hwsim", "radios=2"])
                .status()
                .expect("run modprobe");
            assert!(status.success(), "modprobe mac80211_hwsim failed");
            true
        } else {
            false
        };
        let interfaces = wait_for_interfaces(2);
        let mut interfaces = interfaces.into_iter();
        let client = interfaces.next().expect("client interface");
        let ap = interfaces.next().expect("AP interface");
        for interface in [&client, &ap] {
            let status = Command::new("ip")
                .args(["link", "set", interface, "up"])
                .status()
                .expect("bring hwsim interface up");
            assert!(status.success(), "failed to bring {interface} up");
        }
        let ap_phy = phy_name(&ap).expect("AP PHY name");
        Self {
            client,
            ap,
            ap_phy,
            ap_daemon: None,
            loaded_module,
        }
    }

    fn start_ap(&mut self, network: &WifiProfile, require_visible: bool) {
        self.stop_ap();
        let mut bss = ApBssConfig::new(&network.ssid);
        bss.hidden = network.hidden;
        bss.security = match network.security {
            WifiSecurity::Open => ApSecurityConfig::default(),
            WifiSecurity::Wpa2Psk => ApSecurityConfig::wpa2_psk(
                network.password.as_deref().expect("WPA2 password"),
            ),
            WifiSecurity::Wpa3Psk => ApSecurityConfig::sae(
                network.password.as_deref().expect("WPA3 password"),
            ),
        };
        let radio = ApRadioConfig::new(1, "g")
            .with_phy(self.ap_phy.clone())
            .with_interface(self.ap.clone())
            .with_bss(vec![bss]);
        let config = ApConfig::new(vec![radio]);
        let nonce = monotonic_nonce();
        let socket = std::env::temp_dir()
            .join(format!("zyri-wifi-ap-{}-{nonce}.sock", std::process::id()));
        self.ap_daemon = Some(ApTestDaemon::start(config, socket));
        self.wait_ap_up();
        if require_visible {
            wait_for_scan_ssid(&self.client, &network.ssid);
        }
    }

    fn wait_ap_up(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = fs::read_to_string(format!(
                "/sys/class/net/{}/operstate",
                self.ap
            ))
            .unwrap_or_default();
            if state.trim() == "up" {
                thread::sleep(Duration::from_millis(500));
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {} to become up",
                self.ap
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_ap(&mut self) {
        if let Some(mut daemon) = self.ap_daemon.take() {
            daemon.stop();
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn set_ap_txpower(&self, mbm: i32) {
        let status = Command::new("iw")
            .args([
                "phy",
                &self.ap_phy,
                "set",
                "txpower",
                "fixed",
                &mbm.to_string(),
            ])
            .status()
            .expect("run iw set txpower");
        assert!(status.success(), "failed to set AP txpower to {mbm} mBm");
        thread::sleep(Duration::from_millis(500));
    }

    fn client_config(&self, network: WifiProfile) -> WifiInterfaceConfig {
        WifiInterfaceConfig {
            profile: PROFILE.to_owned(),
            interface: self.client.clone(),
            enabled: true,
            networks: vec![network],
        }
    }
}

impl Drop for WifiTestEnv {
    fn drop(&mut self) {
        self.stop_ap();
        if self.loaded_module {
            let _ = Command::new("modprobe")
                .args(["-r", "mac80211_hwsim"])
                .status();
        }
    }
}

struct ApTestDaemon {
    socket: PathBuf,
    worker: Option<JoinHandle<()>>,
}

impl ApTestDaemon {
    fn start(mut config: ApConfig, socket: PathBuf) -> Self {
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
        let daemon = Self {
            socket,
            worker: Some(worker),
        };
        daemon.wait_ready(&worker_socket);
        daemon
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

    fn stop(&mut self) {
        let _ = control_request(&self.socket, "stop");
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

impl Drop for ApTestDaemon {
    fn drop(&mut self) {
        self.stop();
    }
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

fn phy_name(interface: &str) -> Option<String> {
    fs::read_link(format!("/sys/class/net/{interface}/phy80211"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
}

#[rstest]
#[ignore = "requires root, mac80211_hwsim, and shuli-ap"]
fn live_open_wpa2_wpa3_hidden_wrong_password_and_reconnect(root: Root) {
    root.run(
        "live_open_wpa2_wpa3_hidden_wrong_password_and_reconnect",
        || {
            let mut env = WifiTestEnv::start();

            let wpa2 = network(
                "Zyri-WPA2",
                WifiSecurity::Wpa2Psk,
                Some("correct horse battery"),
                false,
            );
            env.start_ap(&wpa2, true);

            let mut wrong = wpa2.clone();
            wrong.password = Some("definitely wrong".to_owned());
            let service = WifiService::start(vec![env.client_config(wrong)])
                .expect("start Wi-Fi");
            wait_for_auth_failure(&service);

            service
                .configure(vec![env.client_config(wpa2.clone())])
                .expect("configure correct WPA2 credentials");
            let first = wait_for_association(&service, "Zyri-WPA2");
            assert_eq!(
                first.observed.expect("WPA2 observation").security,
                WifiSecurity::Wpa2Psk
            );
            let first_key = first.network_key.expect("network key");

            env.stop_ap();
            wait_for_offline(&service);

            env.start_ap(&wpa2, false);
            let reconnected = wait_for_association(&service, "Zyri-WPA2");
            assert_eq!(
                reconnected.network_key.as_deref(),
                Some(first_key.as_str())
            );

            let wpa3_hidden = network(
                "Zyri-WPA3-Hidden",
                WifiSecurity::Wpa3Psk,
                Some("correct horse battery"),
                true,
            );
            env.start_ap(&wpa3_hidden, false);
            service
                .configure(vec![env.client_config(wpa3_hidden.clone())])
                .expect("configure WPA3");
            let wpa3 = wait_for_association(&service, "Zyri-WPA3-Hidden");
            assert_eq!(
                wpa3.observed.expect("WPA3 observation").security,
                WifiSecurity::Wpa3Psk
            );
            assert_ne!(wpa3.network_key, Some(first_key));

            let open = network("Zyri-Open", WifiSecurity::Open, None, false);
            env.start_ap(&open, false);
            service
                .configure(vec![env.client_config(open.clone())])
                .expect("configure open network");
            let open = wait_for_association(&service, "Zyri-Open");
            assert_eq!(
                open.observed.expect("open observation").security,
                WifiSecurity::Open
            );
        },
    );
}

#[rstest]
#[ignore = "requires root, mac80211_hwsim, and shuli-ap"]
fn live_status_reports_live_signal(root: Root) {
    root.run("live_status_reports_live_signal", || {
        let mut env = WifiTestEnv::start();
        let net = network(
            "Zyri-Signal",
            WifiSecurity::Wpa2Psk,
            Some("correct horse battery"),
            false,
        );
        env.start_ap(&net, true);
        env.set_ap_txpower(0);
        let service = WifiService::start(vec![env.client_config(net)])
            .expect("start Wi-Fi");
        let first = wait_for_association(&service, "Zyri-Signal");
        let first_signal = first
            .observed
            .and_then(|observed| observed.signal_dbm)
            .expect("initial live signal");
        assert!(
            first_signal > -60,
            "expected strong hwsim signal at 0 mBm, got {first_signal} dBm"
        );

        env.set_ap_txpower(20000);
        let deadline = Instant::now() + CLIENT_WAIT;
        loop {
            let status = service.status();
            let signal = status.links.values().find_map(|link| {
                link.observed
                    .as_ref()
                    .and_then(|observed| observed.signal_dbm)
            });
            if signal.is_some_and(|signal| signal >= first_signal + 10) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for live signal update: {status:?}"
            );
            thread::sleep(Duration::from_millis(200));
        }
    });
}

fn network(
    ssid: &str,
    security: WifiSecurity,
    password: Option<&str>,
    hidden: bool,
) -> WifiProfile {
    WifiProfile {
        ssid: ssid.to_owned(),
        security,
        password: password.map(str::to_owned),
        priority: 10,
        bssid: None,
        hidden,
        roaming: true,
        roaming_threshold_dbm: -70,
    }
}

fn wait_for_association(service: &WifiService, ssid: &str) -> WifiLinkFacts {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let status = service.status();
        if let Some(link) = status.links.values().find(|link| {
            link.observed
                .as_ref()
                .is_some_and(|observed| observed.ssid == ssid)
        }) {
            return link.clone();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SSID {ssid}: {status:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_auth_failure(service: &WifiService) {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let status = service.status();
        if status.links.values().any(|link| {
            link.error.as_ref().is_some_and(|error| {
                error.code() == ErrorCode::AuthenticationFailed
            })
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for authentication failure: {status:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_offline(service: &WifiService) {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let status = service.status();
        if status.links.values().all(|link| link.observed.is_none()) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for AP loss: {status:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_scan_ssid(interface: &str, ssid: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let output = Command::new("iw")
            .args(["dev", interface, "scan"])
            .output()
            .expect("run iw scan");
        if output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains(&format!("SSID: {ssid}"))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SSID {ssid} in scan: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_interfaces(count: usize) -> BTreeSet<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let interfaces = wifi_interfaces();
        if interfaces.len() >= count {
            return interfaces;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {count} hwsim interfaces"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wifi_interfaces() -> BTreeSet<String> {
    fs::read_dir("/sys/class/net")
        .expect("read /sys/class/net")
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            path.join("phy80211")
                .exists()
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect()
}

fn assert_root() {
    let output = Command::new("id").arg("-u").output().expect("run id -u");
    let uid = String::from_utf8_lossy(&output.stdout);
    assert_eq!(uid.trim(), "0", "live Wi-Fi tests require root");
}

fn monotonic_nonce() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}
