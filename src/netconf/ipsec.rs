// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! IPsec connection supervision through the strongSwan userspace daemon.
//!
//! Configuration is rendered into a private `swanctl.conf`, loaded through
//! VICI, and the connection state is queried live from `swanctl`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use futures_util::TryStreamExt;
use rtnetlink::{
    AddressMessageBuilder, LinkUnspec, LinkXfrm, new_connection,
    packet_route::route::{RouteAttribute, RouteFlags},
};
use zyri::{
    Error, ErrorCode, InterfaceIpv4, InterfaceIpv6, IpsecConfig, Retryability,
};

const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(5);
const INITIATE_TIMEOUT_SECONDS: u64 = 1;
const SWANCTL_BIN: &str = "swanctl";

/// One desired IPsec connection owned by the IPsec service.
#[derive(Clone, PartialEq, Eq)]
pub struct IpsecInterfaceConfig {
    pub profile: String,
    pub up: bool,
    pub ipsec: IpsecConfig,
    pub ipv4: Option<InterfaceIpv4>,
    pub ipv6: Option<InterfaceIpv6>,
}

impl std::fmt::Debug for IpsecInterfaceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IpsecInterfaceConfig")
            .field("profile", &self.profile)
            .field("up", &self.up)
            .field("ipsec", &self.ipsec)
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .finish()
    }
}

impl IpsecInterfaceConfig {
    /// Validates names and connection values before any userspace state is
    /// changed.
    pub fn validate(&self) -> Result<(), Error> {
        if self.profile.is_empty()
            || self.profile.len() > 128
            || self.profile.chars().any(char::is_control)
        {
            return Err(invalid(
                "IPsec profile name must contain 1 to 128 printable bytes",
            ));
        }
        if self.ipsec.remote.trim().is_empty() {
            return Err(invalid(format!(
                "IPsec profile {:?} has no remote endpoint",
                self.profile
            )));
        }
        validate_text("remote", &self.ipsec.remote)?;
        if let Some(psk) = self.ipsec.psk.as_deref() {
            validate_text("psk", psk)?;
            if psk.is_empty() && !zyri::is_hide_secret_str(psk) {
                return Err(invalid(format!(
                    "IPsec profile {:?} has an empty psk",
                    self.profile
                )));
            }
        }
        for (name, value) in optional_text_fields(&self.ipsec) {
            if let Some(value) = value {
                validate_text(name, value)?;
            }
        }
        if let Some(name) = self.ipsec.ipsec_interface.as_deref() {
            validate_text("ipsec-interface", name)?;
            if name.is_empty()
                || name.len() > 15
                || name.chars().any(|character| {
                    character.is_control() || character.is_whitespace()
                })
            {
                return Err(invalid(format!(
                    "IPsec profile {:?} has invalid ipsec-interface name \
                     {name:?}",
                    self.profile
                )));
            }
        }
        for (field, selectors) in [
            ("local-ts", self.ipsec.local_ts.as_deref()),
            ("remote-ts", self.ipsec.remote_ts.as_deref()),
        ] {
            for selector in selectors.into_iter().flatten() {
                validate_text(field, selector)?;
                if selector.trim().is_empty() {
                    return Err(invalid(format!(
                        "IPsec profile {:?} field {field} must not contain an \
                         empty selector",
                        self.profile
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Last non-secret runtime state for one IPsec connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpsecRuntimeStatus {
    pub profile: String,
    pub state: String,
    pub error: Option<Error>,
}

/// Owns strongSwan configuration and the private charon process.
pub struct IpsecService {
    root: PathBuf,
    configs: BTreeMap<String, IpsecInterfaceConfig>,
    connection_names: BTreeMap<String, String>,
    rendered: Option<String>,
    loaded: bool,
    charon: Option<CharonProcess>,
    vici_uri: String,
    xfrm: BTreeMap<String, XfrmInterface>,
    errors: BTreeMap<String, Error>,
}

struct CharonProcess {
    child: Child,
    owned: bool,
}

#[derive(Debug, Clone)]
struct XfrmInterface {
    name: String,
    if_id: u32,
    parent_ifindex: Option<u32>,
}

impl IpsecService {
    /// Creates a service rooted at a private state directory. Nothing is
    /// started until `configure()` receives at least one connection.
    pub fn new(root: PathBuf) -> Self {
        let vici_uri = uri_for_path(&root.join("run/charon.vici"));
        Self {
            root,
            configs: BTreeMap::new(),
            connection_names: BTreeMap::new(),
            rendered: None,
            loaded: false,
            charon: None,
            vici_uri,
            xfrm: BTreeMap::new(),
            errors: BTreeMap::new(),
        }
    }

    /// Reconciles the complete desired IPsec connection set.
    pub fn configure(
        &mut self,
        configs: Vec<IpsecInterfaceConfig>,
    ) -> Result<(), Error> {
        for config in &configs {
            config.validate()?;
        }
        let mut desired = BTreeMap::new();
        for config in configs {
            if desired.insert(config.profile.clone(), config).is_some() {
                return Err(invalid("duplicate IPsec profile"));
            }
        }
        if desired.is_empty()
            && self.configs.is_empty()
            && self.charon.is_none()
        {
            self.ensure_layout()?;
            self.remove_swanctl_config()?;
            self.rendered = None;
            self.loaded = false;
            return Ok(());
        }
        self.ensure_layout()?;

        let connection_names = desired
            .keys()
            .map(|profile| (profile.clone(), connection_name(profile)))
            .collect::<BTreeMap<_, _>>();
        let unique = connection_names.values().collect::<BTreeSet<_>>().len()
            == connection_names.len();
        if !unique {
            return Err(invalid(
                "IPsec profile names collide after swanctl encoding",
            ));
        }

        let changed_or_added = desired
            .iter()
            .filter(|(profile, config)| {
                self.configs.get(*profile) != Some(*config)
            })
            .map(|(profile, _)| profile.clone())
            .collect::<BTreeSet<_>>();
        let removed_or_changed = self
            .configs
            .keys()
            .filter(|profile| {
                desired.get(*profile) != self.configs.get(*profile)
            })
            .cloned()
            .collect::<Vec<_>>();

        if !desired.is_empty() || !self.configs.is_empty() {
            self.ensure_charon()?;
        }
        for profile in &removed_or_changed {
            if let Some(name) = self.connection_names.get(profile) {
                self.terminate_connection(name);
            }
            self.delete_xfrm_for_profile(profile);
        }

        for (profile, config) in &desired {
            let Some(name) = config.ipsec.ipsec_interface.as_deref() else {
                continue;
            };
            if !config.up {
                continue;
            }
            if self.xfrm.get(profile).is_some_and(|xfrm| xfrm.name == name) {
                continue;
            }
            let if_id = xfrm_if_id(name);
            let parent = self.resolve_xfrm_parent(&config.ipsec.remote)?;
            let xfrm = XfrmInterface {
                name: name.to_owned(),
                if_id,
                parent_ifindex: parent,
            };
            self.ensure_xfrm_interface(config, &xfrm)?;
            self.xfrm.insert(profile.clone(), xfrm);
        }

        let rendered = render_swanctl_config(&desired, &connection_names);
        let previous_rendered = fs::read_to_string(self.swanctl_path()).ok();
        let needs_load = !self.loaded
            || self.rendered.as_deref() != Some(rendered.as_str())
            || previous_rendered.as_deref() != Some(rendered.as_str());
        if previous_rendered.as_deref() != Some(rendered.as_str()) {
            write_private_file(&self.swanctl_path(), rendered.as_bytes())?;
        }

        if desired.is_empty() {
            self.stop_owned_charon();
            self.remove_swanctl_config()?;
            self.configs.clear();
            self.connection_names.clear();
            self.rendered = None;
            self.loaded = false;
            self.xfrm.clear();
            self.errors.clear();
            return Ok(());
        }

        if needs_load {
            let path = self.swanctl_path();
            let path_text = path.to_string_lossy().into_owned();
            let result =
                self.run_swanctl(&["--load-all", "--file", &path_text]);
            if let Err(error) = result {
                self.loaded = false;
                let _ = fs::remove_file(&path);
                if let Some(old) = previous_rendered {
                    let _ = write_private_file(&path, old.as_bytes());
                    let _ =
                        self.run_swanctl(&["--load-all", "--file", &path_text]);
                }
                return Err(error);
            }
        }
        self.loaded = true;
        self.rendered = Some(rendered);
        self.configs = desired;
        self.connection_names = connection_names;
        self.errors.clear();

        // Ensure every desired up connection has an active IKE SA. Load the
        // complete configuration first so responder connections in the same
        // daemon are available before any initiator starts.
        let active = self.active_connections();
        for (profile, config) in &self.configs {
            if !config.up {
                continue;
            }
            let name = &self.connection_names[profile];
            if active.contains(name) && !changed_or_added.contains(profile) {
                continue;
            }
            let result = self.run_swanctl(&[
                "--initiate",
                "--child",
                name,
                "--timeout",
                &INITIATE_TIMEOUT_SECONDS.to_string(),
            ]);
            if let Err(error) = result {
                log::warn!(
                    target: "zyri-netconf",
                    "IPsec connection {:?} initiation is pending: {error}",
                    profile
                );
                let auth_failed =
                    error.to_string().to_ascii_lowercase().contains("auth");
                let stored = if auth_failed {
                    Error::new(
                        ErrorCode::AuthenticationFailed,
                        format!("IPsec connection {profile:?}: {error}"),
                        Retryability::AfterDelay,
                    )
                } else {
                    error
                };
                self.errors.insert(profile.clone(), stored);
            }
        }
        Ok(())
    }

    /// Returns live connection status without exposing secrets.
    pub fn status(&mut self) -> Vec<IpsecRuntimeStatus> {
        if self.configs.is_empty() {
            return Vec::new();
        }
        let active = self.active_connections();
        let mut status = Vec::new();
        for (profile, config) in &self.configs {
            let name = &self.connection_names[profile];
            let state = if active.contains(name) {
                "connected".to_owned()
            } else if config.up {
                if self.errors.contains_key(profile) {
                    "failed".to_owned()
                } else {
                    "connecting".to_owned()
                }
            } else {
                "down".to_owned()
            };
            let error = if active.contains(name) {
                None
            } else {
                self.errors.get(profile).cloned()
            };
            status.push(IpsecRuntimeStatus {
                profile: profile.clone(),
                state,
                error,
            });
        }
        status
    }

    /// Terminates connections, stops the owned charon, and removes private
    /// configuration files.
    pub fn shutdown(&mut self) {
        let names = self.connection_names.values().cloned().collect::<Vec<_>>();
        for name in names {
            self.terminate_connection(&name);
        }
        for profile in self.configs.keys().cloned().collect::<Vec<_>>() {
            self.delete_xfrm_for_profile(&profile);
        }
        self.stop_owned_charon();
        let _ = self.remove_swanctl_config();
        self.configs.clear();
        self.connection_names.clear();
        self.rendered = None;
        self.loaded = false;
        self.xfrm.clear();
        self.errors.clear();
    }

    fn ensure_layout(&self) -> Result<(), Error> {
        for path in [&self.root, &self.root.join("run")] {
            fs::create_dir_all(path).map_err(|error| {
                Error::from_io(
                    format!("create IPsec directory {}", path.display()),
                    &error,
                )
            })?;
            let _ =
                fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        for name in [
            "x509", "x509ca", "x509ocsp", "x509aa", "x509ac", "x509crl",
            "pubkey", "private", "rsa", "ecdsa", "pkcs8", "pkcs12",
        ] {
            let path = self.root.join(name);
            fs::create_dir_all(&path).map_err(|error| {
                Error::from_io(
                    format!(
                        "create IPsec credential directory {}",
                        path.display()
                    ),
                    &error,
                )
            })?;
            let _ =
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        let vici = uri_for_path(&self.root.join("run/charon.vici"));
        let strongswan_conf = if Path::new("/etc/strongswan.conf").is_file() {
            format!(
                "include /etc/strongswan.conf\n\ncharon {{\n  filelog {{\n    \
                 zyri {{\n      path = {}\n      default = 1\n      append = \
                 yes\n      flush_line = yes\n    }}\n  }}\n  plugins {{\n    \
                 vici {{\n      socket = {}\n    }}\n  }}\n}}\n",
                config_value(&self.root.join("charon.log").to_string_lossy()),
                config_value(&vici),
            )
        } else {
            let plugin_include =
                if Path::new("/etc/strongswan.d/charon").is_dir() {
                    "    include /etc/strongswan.d/charon/*.conf\n"
                } else {
                    ""
                };
            format!(
                "charon {{\n  load_modular = yes\n  filelog {{\n    zyri {{\n      path = {}\n      default = 1\n      append = yes\n      flush_line = yes\n    }}\n  }}\n  plugins {{\n{}    vici {{\n      socket = {}\n    }}\n  }}\n}}\n",
                config_value(&self.root.join("charon.log").to_string_lossy()),
                plugin_include,
                config_value(&vici),
            )
        };
        let strongswan_path = self.root.join("strongswan.conf");
        let current = fs::read_to_string(&strongswan_path).ok();
        if current.as_deref() != Some(strongswan_conf.as_str()) {
            write_private_file(&strongswan_path, strongswan_conf.as_bytes())?;
        }
        Ok(())
    }

    fn swanctl_path(&self) -> PathBuf {
        self.root.join("swanctl.conf")
    }

    fn remove_swanctl_config(&self) -> Result<(), Error> {
        let path = self.swanctl_path();
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(())
            }
            Err(error) => Err(Error::from_io(
                format!("remove IPsec configuration {}", path.display()),
                &error,
            )),
        }
    }

    fn ensure_charon(&mut self) -> Result<(), Error> {
        if self.charon.as_mut().is_some_and(|charon| {
            charon.child.try_wait().ok().flatten().is_none()
        }) {
            return Ok(());
        }
        self.charon = None;
        if let Some(uri) = system_charon_uri() {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "another strongSwan charon is already running at {uri}; \
                     Zyri owns its isolated charon instance and will not \
                     replace a system daemon"
                ),
                Retryability::Never,
            ));
        }
        let binary = find_charon_binary().ok_or_else(|| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                "strongSwan charon binary is not installed",
                Retryability::Never,
            )
        })?;
        let socket_path = self.root.join("run/charon.vici");
        let _ = fs::remove_file(&socket_path);
        let stderr_path = self.root.join("charon.stderr.log");
        let stderr = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&stderr_path)
            .map_err(|error| {
                Error::from_io(
                    format!("open IPsec charon log {}", stderr_path.display()),
                    &error,
                )
            })?;
        let stdout = stderr.try_clone().map_err(|error| {
            Error::from_io("duplicate IPsec charon log handle", &error)
        })?;
        let mut command = Command::new(&binary);
        command
            .env("STRONGSWAN_CONF", self.root.join("strongswan.conf"))
            .env("SWANCTL_DIR", &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let child = command.spawn().map_err(|error| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "start strongSwan charon {}: {error}",
                    binary.display()
                ),
                Retryability::AfterDelay,
            )
        })?;
        self.vici_uri = uri_for_path(&socket_path);
        self.charon = Some(CharonProcess { child, owned: true });
        let deadline = Instant::now() + DEFAULT_START_TIMEOUT;
        loop {
            if socket_path.exists() && self.run_swanctl(&["--list-sas"]).is_ok()
            {
                self.loaded = false;
                return Ok(());
            }
            if let Some(charon) = self.charon.as_mut()
                && let Ok(Some(status)) = charon.child.try_wait()
            {
                self.charon = None;
                let log = fs::read_to_string(&stderr_path)
                    .unwrap_or_default()
                    .chars()
                    .rev()
                    .take(2000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>();
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("strongSwan charon exited with {status}: {log}"),
                    Retryability::AfterDelay,
                ));
            }
            if Instant::now() >= deadline {
                self.stop_owned_charon();
                return Err(Error::new(
                    ErrorCode::Timeout,
                    "timed out waiting for strongSwan VICI socket",
                    Retryability::AfterDelay,
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop_owned_charon(&mut self) {
        if let Some(mut charon) = self.charon.take()
            && charon.owned
        {
            if let Ok(pid) = i32::try_from(charon.child.id()) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                );
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match charon.child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => {
                        let _ = charon.child.kill();
                        let _ = charon.child.wait();
                        break;
                    }
                }
            }
        }
        let _ = fs::remove_file(self.root.join("run/charon.vici"));
    }

    fn run_swanctl(&self, args: &[&str]) -> Result<String, Error> {
        let output = Command::new(SWANCTL_BIN)
            .env("SWANCTL_DIR", &self.root)
            .args(args)
            .arg("--uri")
            .arg(&self.vici_uri)
            .output()
            .map_err(|error| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("run strongSwan swanctl: {error}"),
                    Retryability::Never,
                )
            })?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                stdout.trim().to_owned()
            } else {
                stderr.trim().to_owned()
            };
            Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!("swanctl {} failed: {detail}", args.join(" ")),
                Retryability::AfterDelay,
            ))
        }
    }

    fn terminate_connection(&self, name: &str) {
        let _ = self.run_swanctl(&[
            "--terminate",
            "--ike",
            name,
            "--timeout",
            &INITIATE_TIMEOUT_SECONDS.to_string(),
        ]);
    }

    fn active_connections(&self) -> BTreeSet<String> {
        let Ok(output) = self.run_swanctl(&["--list-sas"]) else {
            return BTreeSet::new();
        };
        parse_active_connections(&output)
    }

    fn resolve_xfrm_parent(&self, remote: &str) -> Result<Option<u32>, Error> {
        if let Ok(address) = remote.parse::<IpAddr>() {
            let parent = lookup_output_ifindex(address)?;
            if parent.is_some() {
                return Ok(parent);
            }
        }
        for probe in [
            "0.0.0.0".parse::<IpAddr>().ok(),
            "::".parse::<IpAddr>().ok(),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(Some(index)) = lookup_output_ifindex(probe) {
                return Ok(Some(index));
            }
        }
        link_index_by_name("lo")
    }

    fn ensure_xfrm_interface(
        &mut self,
        config: &IpsecInterfaceConfig,
        xfrm: &XfrmInterface,
    ) -> Result<(), Error> {
        let index = ensure_xfrm_link(xfrm)?;
        apply_xfrm_addresses(config, index)
    }

    fn delete_xfrm_for_profile(&mut self, profile: &str) {
        if let Some(xfrm) = self.xfrm.remove(profile) {
            let _ = delete_link(&xfrm.name);
        }
    }
}

impl Drop for IpsecService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn optional_text_fields(
    config: &IpsecConfig,
) -> Vec<(&'static str, Option<&str>)> {
    vec![
        ("remote-id", config.remote_id.as_deref()),
        ("remote-pubkey", config.remote_pubkey.as_deref()),
        ("remote-cert", config.remote_cert.as_deref()),
        ("local", config.local.as_deref()),
        ("local-id", config.local_id.as_deref()),
        ("local-pubkey", config.local_pubkey.as_deref()),
        ("local-cert", config.local_cert.as_deref()),
        ("ike-rekey-time", config.ike_rekey_time.as_deref()),
        ("child-life-time", config.child_life_time.as_deref()),
        ("proposals", config.proposals.as_deref()),
        ("esp-proposals", config.esp_proposals.as_deref()),
        ("dpd-action", config.dpd_action.as_deref()),
        ("send-cert", config.send_cert.as_deref()),
        ("remote-ca", config.remote_ca.as_deref()),
    ]
}

fn validate_text(field: &str, value: &str) -> Result<(), Error> {
    if value.chars().any(char::is_control) {
        return Err(invalid(format!(
            "IPsec field {field} must not contain control characters"
        )));
    }
    Ok(())
}

fn connection_name(profile: &str) -> String {
    if !profile.is_empty()
        && profile.len() <= 64
        && profile.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '-' | '_' | '.')
        })
    {
        return profile.to_owned();
    }
    let mut name = String::from("zyri-");
    for byte in profile.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut name, "{byte:02x}");
    }
    name
}

fn render_swanctl_config(
    configs: &BTreeMap<String, IpsecInterfaceConfig>,
    names: &BTreeMap<String, String>,
) -> String {
    let mut output = String::from("connections {\n");
    let mut secrets = Vec::new();
    for (profile, config) in configs {
        let name = &names[profile];
        let ipsec = &config.ipsec;
        let auth = connection_auth(ipsec);
        output.push_str(&format!("  {} {{\n", config_value(name)));
        output.push_str("    version = 2\n");
        output.push_str(&format!(
            "    local_addrs = {}\n",
            config_value(ipsec.local.as_deref().unwrap_or("%any"))
        ));
        output.push_str(&format!(
            "    remote_addrs = {}\n",
            config_value(&ipsec.remote)
        ));
        if let Some(vips) = requested_vips(config) {
            output.push_str(&format!("    vips = {}\n", config_value(&vips)));
        }
        if let Some(value) = ipsec.ike_rekey_time.as_deref() {
            output.push_str(&format!(
                "    rekey_time = {}\n",
                config_value(value)
            ));
        }
        if let Some(delay) = ipsec.dpd_delay {
            output.push_str(&format!("    dpd_delay = {delay}s\n"));
        }
        if let Some(timeout) = ipsec.dpd_timeout {
            output.push_str(&format!("    dpd_timeout = {timeout}s\n"));
        }
        if let Some(proposals) = ipsec.proposals.as_deref() {
            output.push_str(&format!(
                "    proposals = {}\n",
                config_value(proposals)
            ));
        }
        if let Some(send_cert) = ipsec.send_cert.as_deref() {
            let value = match send_cert.to_ascii_lowercase().as_str() {
                "always" | "yes" => "always",
                "never" | "no" => "never",
                _ => "ifasked",
            };
            output.push_str(&format!("    send_cert = {value}\n"));
        }
        output.push_str("    local {\n");
        output.push_str(&format!("      auth = {auth}\n"));
        if let Some(id) = local_identity(ipsec) {
            output.push_str(&format!("      id = {}\n", config_value(&id)));
        }
        if let Some(cert) = ipsec.local_cert.as_deref() {
            output.push_str(&format!("      certs = {}\n", config_value(cert)));
        }
        if let Some(key) = ipsec.local_pubkey.as_deref()
            && key != "%cert"
        {
            output
                .push_str(&format!("      pubkeys = {}\n", config_value(key)));
        }
        output.push_str("    }\n");
        output.push_str("    remote {\n");
        output.push_str(&format!("      auth = {auth}\n"));
        if let Some(id) = remote_identity(ipsec) {
            output.push_str(&format!("      id = {}\n", config_value(&id)));
        }
        if let Some(cert) = ipsec.remote_cert.as_deref() {
            output.push_str(&format!("      certs = {}\n", config_value(cert)));
        }
        if let Some(key) = ipsec.remote_pubkey.as_deref()
            && key != "%cert"
        {
            output
                .push_str(&format!("      pubkeys = {}\n", config_value(key)));
        }
        if let Some(ca) = ipsec.remote_ca.as_deref()
            && ca != "%same"
        {
            output.push_str(&format!("      cacerts = {}\n", config_value(ca)));
        }
        output.push_str("    }\n");
        output.push_str("    children {\n");
        output.push_str(&format!("      {} {{\n", config_value(name)));
        output.push_str("        start_action = none\n");
        if let Some(selectors) = join_selectors(ipsec.local_ts.as_deref()) {
            output.push_str(&format!(
                "        local_ts = {}\n",
                config_value(&selectors)
            ));
        }
        if let Some(selectors) = join_selectors(ipsec.remote_ts.as_deref()) {
            output.push_str(&format!(
                "        remote_ts = {}\n",
                config_value(&selectors)
            ));
        }
        if let Some(esp) = ipsec.esp_proposals.as_deref() {
            output.push_str(&format!(
                "        esp_proposals = {}\n",
                config_value(esp)
            ));
        }
        if let Some(lifetime) = ipsec.child_life_time.as_deref() {
            output.push_str(&format!(
                "        life_time = {}\n",
                config_value(lifetime)
            ));
        }
        if let Some(action) = ipsec.dpd_action.as_deref() {
            output.push_str(&format!(
                "        dpd_action = {}\n",
                config_value(action)
            ));
            if action.eq_ignore_ascii_case("restart") {
                output.push_str("        close_action = restart\n");
            }
        }
        if let Some(name) = ipsec.ipsec_interface.as_deref() {
            let if_id = xfrm_if_id(name);
            output.push_str(&format!("        if_id_in = {if_id}\n"));
            output.push_str(&format!("        if_id_out = {if_id}\n"));
        }
        output.push_str("      }\n    }\n  }\n");

        if let Some(psk) = ipsec.psk.as_deref() {
            secrets.push(format!(
                concat!(
                    "  ike-{} {{\n",
                    "    id-1 = {}\n",
                    "    id-2 = {}\n",
                    "    secret = {}\n",
                    "  }}\n",
                ),
                secrets.len(),
                config_value(
                    &local_identity(ipsec)
                        .or_else(|| ipsec.local.clone())
                        .unwrap_or_else(|| "%any".to_owned())
                ),
                config_value(
                    remote_identity(ipsec)
                        .as_deref()
                        .unwrap_or(ipsec.remote.as_str())
                ),
                config_value(psk)
            ));
        }
    }
    output.push_str("}\n");
    if !secrets.is_empty() {
        output.push_str("secrets {\n");
        for secret in secrets {
            output.push_str(&secret);
        }
        output.push_str("}\n");
    }
    output
}

fn connection_auth(config: &IpsecConfig) -> &'static str {
    if config.psk.is_some() {
        "psk"
    } else {
        "pubkey"
    }
}

fn local_identity(config: &IpsecConfig) -> Option<String> {
    map_identity(config.local_id.as_deref(), config.local.as_deref())
}

fn remote_identity(config: &IpsecConfig) -> Option<String> {
    map_identity(config.remote_id.as_deref(), Some(config.remote.as_str()))
}

fn map_identity(
    identity: Option<&str>,
    fallback: Option<&str>,
) -> Option<String> {
    if let Some(identity) = identity {
        if identity == "%fromcert" {
            return None;
        }
        if let Some(fqdn) = identity.strip_prefix('@') {
            return Some(format!("fqdn:{fqdn}"));
        }
        return Some(identity.to_owned());
    }
    fallback.map(str::to_owned)
}

fn requested_vips(config: &IpsecInterfaceConfig) -> Option<String> {
    let ipv4_dhcp =
        config.ipv4.as_ref().and_then(|ipv4| ipv4.dhcp) == Some(true);
    let ipv6_dhcp =
        config.ipv6.as_ref().and_then(|ipv6| ipv6.dhcp) == Some(true);
    if !ipv4_dhcp && !ipv6_dhcp {
        return None;
    }
    let mut values = Vec::new();
    if ipv4_dhcp {
        values.push("0.0.0.0");
    }
    if ipv6_dhcp {
        values.push("::");
    }
    (!values.is_empty()).then(|| values.join(", "))
}

fn join_selectors(selectors: Option<&[String]>) -> Option<String> {
    let selectors = selectors?;
    if selectors.is_empty() {
        return None;
    }
    Some(
        selectors
            .iter()
            .map(|selector| selector.trim().to_owned())
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn config_value(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '-' | '_'
                        | '.'
                        | ':'
                        | '/'
                        | '@'
                        | '%'
                        | '+'
                        | '='
                        | ','
                        | '['
                        | ']'
                )
        });
    if safe {
        value.to_owned()
    } else {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('"');
        for character in value.chars() {
            match character {
                '\\' | '"' => {
                    quoted.push('\\');
                    quoted.push(character);
                }
                '\n' => quoted.push_str("\\n"),
                '\r' => quoted.push_str("\\r"),
                '\t' => quoted.push_str("\\t"),
                other => quoted.push(other),
            }
        }
        quoted.push('"');
        quoted
    }
}

fn xfrm_if_id(name: &str) -> u32 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    u32::try_from(hash % 0xefff_fffe)
        .unwrap_or(0)
        .saturating_add(1)
}

fn ensure_xfrm_link(xfrm: &XfrmInterface) -> Result<u32, Error> {
    if let Some(index) = link_index_by_name(&xfrm.name)? {
        block_on_netlink(async {
            let (connection, handle, _) =
                new_connection().map_err(|error| {
                    Error::from_io(
                        "open rtnetlink socket for IPsec XFRM link",
                        &error,
                    )
                })?;
            let driver = tokio::spawn(connection);
            let builder = LinkUnspec::new_with_ifindex(index).up().build();
            let result = handle.link().set(builder).execute().await;
            driver.abort();
            result.map_err(netlink_error)
        })?;
        return Ok(index);
    }
    let parent = xfrm.parent_ifindex.ok_or_else(|| {
        Error::new(
            ErrorCode::DependencyUnavailable,
            format!(
                "no parent interface is available for IPsec XFRM interface \
                 {:?}",
                xfrm.name
            ),
            Retryability::AfterDelay,
        )
    })?;
    block_on_netlink(async {
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open rtnetlink socket for IPsec XFRM link", &error)
        })?;
        let driver = tokio::spawn(connection);
        let add = handle
            .link()
            .add(LinkXfrm::new(&xfrm.name, parent, xfrm.if_id).build())
            .execute()
            .await;
        match add {
            Ok(()) => {}
            Err(rtnetlink::Error::NetlinkError(message))
                if message.code == -libc::EEXIST => {}
            Err(error) => {
                driver.abort();
                return Err(netlink_error(error));
            }
        }
        driver.abort();
        Ok::<(), Error>(())
    })?;
    let index = link_index_by_name(&xfrm.name)?.ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            format!("IPsec XFRM interface {:?} was not created", xfrm.name),
            Retryability::AfterDelay,
        )
    })?;
    block_on_netlink(async {
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open rtnetlink socket for IPsec XFRM link", &error)
        })?;
        let driver = tokio::spawn(connection);
        let up = LinkUnspec::new_with_ifindex(index).up().build();
        let result = handle.link().set(up).execute().await;
        driver.abort();
        result.map_err(netlink_error)
    })?;
    Ok(index)
}

fn apply_xfrm_addresses(
    config: &IpsecInterfaceConfig,
    ifindex: u32,
) -> Result<(), Error> {
    let addresses = config
        .ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.addresses.as_deref())
        .into_iter()
        .flatten()
        .chain(
            config
                .ipv6
                .as_ref()
                .and_then(|ipv6| ipv6.addresses.as_deref())
                .into_iter()
                .flatten(),
        )
        .map(|address| (address.ip, address.prefix_length))
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Ok(());
    }
    block_on_netlink(async {
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open rtnetlink socket for IPsec address", &error)
        })?;
        let driver = tokio::spawn(connection);
        for (address, prefix_len) in addresses {
            let message = match address {
                IpAddr::V4(address) => AddressMessageBuilder::<Ipv4Addr>::new()
                    .ifindex(ifindex)
                    .address(address, prefix_len)
                    .build(),
                IpAddr::V6(address) => AddressMessageBuilder::<Ipv6Addr>::new()
                    .ifindex(ifindex)
                    .address(address, prefix_len)
                    .build(),
            };
            handle
                .address()
                .replace(message)
                .execute()
                .await
                .map_err(netlink_error)?;
        }
        driver.abort();
        Ok::<(), Error>(())
    })
}

fn block_on_netlink<F, T>(future: F) -> Result<T, Error>
where
    F: Future<Output = Result<T, Error>> + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> Result<T, Error> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| {
                        Error::from_io("create IPsec netlink runtime", &error)
                    })?;
                runtime.block_on(future)
            })
            .join()
            .unwrap_or_else(|_| {
                Err(Error::new(
                    ErrorCode::Internal,
                    "IPsec netlink worker panicked",
                    Retryability::AfterDelay,
                ))
            })
    })
}

fn lookup_output_ifindex(address: IpAddr) -> Result<Option<u32>, Error> {
    block_on_netlink(async {
        use rtnetlink::RouteMessageBuilder;
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        let mut builder = RouteMessageBuilder::<IpAddr>::new();
        builder = builder.destination_prefix(address, prefix);
        let mut message = builder.build();
        message.header.flags = RouteFlags::LookupTable;
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open IPsec route lookup socket", &error)
        })?;
        let driver = tokio::spawn(connection);
        let request = match handle.route().lookup(message) {
            Ok(request) => request,
            Err(error) => {
                driver.abort();
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("IPsec route lookup is invalid: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        };
        let result = request.execute().try_next().await;
        driver.abort();
        match result {
            Ok(Some(message)) => {
                Ok(message.attributes.iter().find_map(|attribute| {
                    if let RouteAttribute::Oif(ifindex) = attribute {
                        Some(*ifindex)
                    } else {
                        None
                    }
                }))
            }
            Ok(None) => Ok(None),
            Err(rtnetlink::Error::NetlinkError(message))
                if message.code == -libc::ENETUNREACH
                    || message.code == -libc::EHOSTUNREACH =>
            {
                Ok(None)
            }
            Err(error) => Err(netlink_error(error)),
        }
    })
}

fn link_index_by_name(name: &str) -> Result<Option<u32>, Error> {
    block_on_netlink(async {
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open IPsec link lookup socket", &error)
        })?;
        let driver = tokio::spawn(connection);
        let mut stream =
            handle.link().dump().match_name(name.to_owned()).execute();
        let result = stream.try_next().await;
        driver.abort();
        match result {
            Ok(Some(message)) => Ok(Some(message.header.index)),
            Ok(None) => Ok(None),
            Err(rtnetlink::Error::NetlinkError(message))
                if message.code == -libc::ENODEV =>
            {
                Ok(None)
            }
            Err(error) => Err(netlink_error(error)),
        }
    })
}

fn delete_link(name: &str) -> Result<(), Error> {
    let Some(index) = link_index_by_name(name)? else {
        return Ok(());
    };
    block_on_netlink(async {
        let (connection, handle, _) = new_connection().map_err(|error| {
            Error::from_io("open IPsec link delete socket", &error)
        })?;
        let driver = tokio::spawn(connection);
        let result = handle.link().del_ifindex(index).execute().await;
        driver.abort();
        result.map_err(netlink_error)
    })
}

fn netlink_error(error: rtnetlink::Error) -> Error {
    Error::new(
        ErrorCode::Io,
        format!("IPsec netlink request failed: {error}"),
        Retryability::AfterDelay,
    )
}

fn parse_active_connections(output: &str) -> BTreeSet<String> {
    let mut ike_established = BTreeSet::new();
    let mut child_installed = BTreeSet::new();
    for line in output.lines() {
        let trimmed = line.trim_start();
        let Some((name, rest)) = trimmed.split_once(": #") else {
            continue;
        };
        let name = name.trim();
        if line.len() == trimmed.len() {
            if rest.split(',').any(|part| part.trim() == "ESTABLISHED") {
                ike_established.insert(name.to_owned());
            }
        } else if rest.split(',').any(|part| part.trim() == "INSTALLED") {
            child_installed.insert(name.to_owned());
        }
    }
    ike_established
        .intersection(&child_installed)
        .cloned()
        .collect()
}

fn system_charon_uri() -> Option<String> {
    for path in ["/run/charon.vici", "/var/run/charon.vici"] {
        if !Path::new(path).exists() {
            continue;
        }
        let uri = uri_for_path(Path::new(path));
        if Command::new(SWANCTL_BIN)
            .args(["--list-sas", "--uri", &uri])
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return Some(uri);
        }
    }
    None
}

fn uri_for_path(path: &Path) -> String {
    format!("unix://{}", path.display())
}

fn find_charon_binary() -> Option<PathBuf> {
    for candidate in [
        "/usr/lib/strongswan/charon",
        "/usr/libexec/ipsec/charon",
        "/usr/lib/ipsec/charon",
        "/usr/sbin/charon",
        "/usr/bin/charon",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join("charon"))
        .find(|candidate| candidate.is_file())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            Error::from_io(
                format!("create IPsec config directory {}", parent.display()),
                &error,
            )
        })?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        path.file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default()
    ));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|error| {
                Error::from_io(
                    format!("open IPsec config temp {}", tmp.display()),
                    &error,
                )
            })?;
        use std::io::Write as _;
        file.write_all(bytes).map_err(|error| {
            Error::from_io(
                format!("write IPsec config temp {}", tmp.display()),
                &error,
            )
        })?;
        file.sync_all().map_err(|error| {
            Error::from_io(
                format!("sync IPsec config temp {}", tmp.display()),
                &error,
            )
        })?;
    }
    fs::rename(&tmp, path).map_err(|error| {
        Error::from_io(
            format!("replace IPsec config {}", path.display()),
            &error,
        )
    })?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/ipsec.rs"]
mod tests;
