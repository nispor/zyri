// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use shuli_wifi::{
    WifiClient, WifiError, WifiErrorKind, WifiInterface, WifiInterfaceState,
    WifiLinkStatus, WifiSecurityType, WifiSubscriptionEvent,
};
use tokio::sync::mpsc as tokio_mpsc;
use zyri::{
    Error, ErrorCode, ErrorContext, NetworkState, Retryability, WifiLinkState,
    WifiObserved, WifiRfkillState, WifiSecurity, format_mac_address,
    wifi_network_key,
};

use crate::wifi::{
    config::shuli_config,
    resume,
    signal::{SignalQuerier, SignalQuery},
    state::{WifiInterfaceConfig, WifiLinkFacts, apply_wifi_overlay},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_SIGNAL_TIMEOUT: Duration = Duration::from_millis(500);

/// One authoritative shuli association state change.
#[derive(Debug, Clone)]
pub struct WifiStateChange {
    /// Kernel interface name. Empty means the event stream lagged or lost a
    /// specific interface identity; consumers should refresh their view.
    pub interface: String,
    /// Logical profile that owns the interface, when known.
    pub profile: Option<String>,
    /// Shuli snapshot revision. Zero means an unknown or lagged event.
    pub revision: u64,
    /// Whether shuli reports a completed association.
    pub connected: bool,
    /// SSID reported by shuli for a completed association.
    pub ssid: Option<String>,
    /// Latest per-interface shuli error, when known.
    pub error: Option<Error>,
}

impl WifiStateChange {
    fn refresh() -> Self {
        Self {
            interface: String::new(),
            profile: None,
            revision: 0,
            connected: false,
            ssid: None,
            error: None,
        }
    }
}

/// Non-blocking notification hook for shuli state changes.
pub type WifiEventSink = Arc<dyn Fn(WifiStateChange) + Send + Sync + 'static>;

/// A one-shot Wi-Fi status result returned by an on-demand query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiSnapshot {
    pub links: BTreeMap<String, WifiLinkFacts>,
}

#[derive(Default)]
struct ManagedWifi {
    configs: BTreeMap<String, WifiInterfaceConfig>,
    interfaces: BTreeMap<String, WifiInterface>,
    errors: BTreeMap<String, Error>,
}

enum WifiCommand {
    Configure(Vec<WifiInterfaceConfig>),
    Retry(String),
    Reselect(String),
    LiveSignals {
        requests: Vec<SignalQuery>,
        reply: mpsc::SyncSender<BTreeMap<String, i32>>,
    },
    Stop,
}

/// Owner of the live shuli client and interface handles.
///
/// No network state is stored here. Status queries read shuli's authoritative
/// snapshots and the kernel's live station signal on demand.
pub struct WifiService {
    shared: Arc<RwLock<ManagedWifi>>,
    commands: tokio_mpsc::UnboundedSender<WifiCommand>,
    worker: Option<JoinHandle<()>>,
}

impl WifiService {
    /// Starts the Wi-Fi owner with an initial interface policy.
    pub fn start(configs: Vec<WifiInterfaceConfig>) -> Result<Self, Error> {
        Self::start_with_event_sink(configs, None)
    }

    /// Starts the Wi-Fi owner and forwards shuli state-change notifications.
    pub fn start_with_event_sink(
        configs: Vec<WifiInterfaceConfig>,
        event_sink: Option<WifiEventSink>,
    ) -> Result<Self, Error> {
        let shared = Arc::new(RwLock::new(ManagedWifi::default()));
        let (commands, receiver) = tokio_mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("zyrid-wifi".to_owned())
            .spawn(move || {
                run_worker(
                    receiver,
                    worker_shared,
                    configs,
                    ready_tx,
                    event_sink,
                );
            })
            .map_err(|error| {
                Error::from_io("spawn Wi-Fi owner", &error).with_context(
                    ErrorContext::default().with_operation("wifi_start"),
                )
            })?;

        match ready_rx.recv_timeout(STARTUP_TIMEOUT) {
            Ok(Ok(())) => Ok(Self {
                shared,
                commands,
                worker: Some(worker),
            }),
            Ok(Err(error)) => {
                let _ = commands.send(WifiCommand::Stop);
                let _ = worker.join();
                Err(error)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = commands.send(WifiCommand::Stop);
                let _ = worker.join();
                Err(Error::new(
                    ErrorCode::Timeout,
                    "timed out waiting for Wi-Fi owner startup",
                    Retryability::AfterDelay,
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = worker.join();
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "Wi-Fi owner stopped during startup",
                    Retryability::AfterDelay,
                ))
            }
        }
    }

    /// Replaces the desired Wi-Fi policy without disturbing unchanged PHYs.
    pub fn configure(
        &self,
        configs: Vec<WifiInterfaceConfig>,
    ) -> Result<(), Error> {
        self.send(WifiCommand::Configure(configs), "wifi_configure")
    }

    /// Forces one interface to be removed and re-added from its policy.
    ///
    /// This is used by the daemon recovery audit, not by a background loop.
    pub fn retry(&self, interface: &str) -> Result<(), Error> {
        self.send(WifiCommand::Retry(interface.to_owned()), "wifi_retry")
    }

    /// Clears and restores one interface's shuli network list so the current
    /// preferred network is selected without replacing the interface handle.
    pub fn reselect(&self, interface: &str) -> Result<(), Error> {
        self.send(WifiCommand::Reselect(interface.to_owned()), "wifi_reselect")
    }

    /// Returns current status, including a one-shot rfkill query and live
    /// station signal.
    pub fn status(&self) -> WifiSnapshot {
        self.query(true, true)
    }

    /// Returns one interface's current facts without querying rfkill.
    pub fn link(&self, interface: &str) -> Option<WifiLinkFacts> {
        let (config, handle, error) = {
            let shared = self
                .shared
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                shared.configs.get(interface).cloned()?,
                shared.interfaces.get(interface).cloned(),
                shared.errors.get(interface).cloned(),
            )
        };
        Some(build_facts(&config, handle.as_ref(), error, false))
    }

    /// Applies an on-demand association overlay to an observed snapshot.
    pub fn overlay(&self, snapshot: &mut NetworkState) {
        let facts = self.query(false, true);
        apply_wifi_overlay(snapshot, &facts.links);
    }

    /// Stops the owner and waits for shuli to disconnect managed interfaces.
    pub fn shutdown(&mut self) {
        let _ = self.commands.send(WifiCommand::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn send(&self, command: WifiCommand, operation: &str) -> Result<(), Error> {
        self.commands.send(command).map_err(|_| {
            Error::new(
                ErrorCode::Cancelled,
                "Wi-Fi owner is no longer running",
                Retryability::AfterExternalChange,
            )
            .with_context(ErrorContext::default().with_operation(operation))
        })
    }

    fn query(&self, include_rfkill: bool, live_signal: bool) -> WifiSnapshot {
        let (configs, interfaces, errors) = {
            let shared = self
                .shared
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                shared.configs.clone(),
                shared.interfaces.clone(),
                shared.errors.clone(),
            )
        };
        let mut links = configs
            .iter()
            .map(|(interface, config)| {
                let handle = interfaces.get(interface);
                let error = errors.get(interface).cloned();
                (
                    interface.clone(),
                    build_facts(config, handle, error, include_rfkill),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if live_signal {
            let requests = interfaces
                .iter()
                .filter_map(|(interface, handle)| {
                    links
                        .get(interface)
                        .and_then(|facts| facts.observed.as_ref())?;
                    let link = handle.current_link()?;
                    (link.bssid != [0; 6]).then(|| SignalQuery {
                        interface: interface.clone(),
                        if_index: handle.if_index(),
                        bssid: link.bssid,
                    })
                })
                .collect::<Vec<_>>();
            for (interface, signal_dbm) in self.live_signals(requests) {
                if let Some(observed) = links
                    .get_mut(&interface)
                    .and_then(|facts| facts.observed.as_mut())
                {
                    observed.signal_dbm = Some(signal_dbm);
                }
            }
        }
        WifiSnapshot { links }
    }

    fn live_signals(
        &self,
        requests: Vec<SignalQuery>,
    ) -> BTreeMap<String, i32> {
        if requests.is_empty() {
            return BTreeMap::new();
        }
        let (reply, response) = mpsc::sync_channel(1);
        if self
            .commands
            .send(WifiCommand::LiveSignals { requests, reply })
            .is_err()
        {
            return BTreeMap::new();
        }
        match response.recv_timeout(LIVE_SIGNAL_TIMEOUT) {
            Ok(signals) => signals,
            Err(_) => {
                log::debug!("timed out waiting for live Wi-Fi signal query");
                BTreeMap::new()
            }
        }
    }
}

impl Drop for WifiService {
    fn drop(&mut self) {
        let _ = self.commands.send(WifiCommand::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run_worker(
    mut receiver: tokio_mpsc::UnboundedReceiver<WifiCommand>,
    shared: Arc<RwLock<ManagedWifi>>,
    initial: Vec<WifiInterfaceConfig>,
    ready: mpsc::SyncSender<Result<(), Error>>,
    event_sink: Option<WifiEventSink>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = Error::from_io("create Wi-Fi runtime", &error);
            let _ = ready.send(Err(error));
            return;
        }
    };

    runtime.block_on(async move {
        let client = match WifiClient::new().await {
            Ok(client) => client,
            Err(error) => {
                let _ = ready.send(Err(map_shuli_error("wifi", error)));
                return;
            }
        };
        resume::spawn(client.clone());
        if let Some(event_sink) = event_sink {
            let mut subscription = client.subscribe();
            for state in subscription.initial() {
                publish_shuli_state(&event_sink, &shared, state);
            }
            let sink = Arc::clone(&event_sink);
            let sink_shared = Arc::clone(&shared);
            tokio::spawn(async move {
                while let Some(event) = subscription.recv().await {
                    match event {
                        Ok(event) => match event.as_ref() {
                            WifiSubscriptionEvent::InterfaceAdded { state }
                            | WifiSubscriptionEvent::StateChanged { state } => {
                                publish_shuli_state(&sink, &sink_shared, state);
                            }
                            _ => sink(WifiStateChange::refresh()),
                        },
                        Err(_lag) => sink(WifiStateChange::refresh()),
                    }
                }
            });
        }
        let mut desired = initial;
        let mut managed = BTreeMap::new();
        let mut applied = BTreeMap::new();
        let mut errors = BTreeMap::new();
        apply_configs(
            &client,
            &shared,
            &mut managed,
            &mut applied,
            &mut errors,
            desired.clone(),
        )
        .await;
        let _ = ready.send(Ok(()));
        let mut signal_querier = SignalQuerier::default();

        while let Some(command) = receiver.recv().await {
            match command {
                WifiCommand::Configure(configs) => {
                    desired = configs;
                    apply_configs(
                        &client,
                        &shared,
                        &mut managed,
                        &mut applied,
                        &mut errors,
                        desired.clone(),
                    )
                    .await;
                }
                WifiCommand::Retry(interface) => {
                    if let Some(iface) = managed.remove(&interface)
                        && let Err(error) =
                            client.remove_interface(iface.id()).await
                    {
                        errors.insert(
                            interface.clone(),
                            map_shuli_error(&interface, error),
                        );
                    }
                    applied.remove(&interface);
                    apply_configs(
                        &client,
                        &shared,
                        &mut managed,
                        &mut applied,
                        &mut errors,
                        desired.clone(),
                    )
                    .await;
                }
                WifiCommand::Reselect(interface) => {
                    reselect_interface(
                        &client,
                        &shared,
                        &mut managed,
                        &mut applied,
                        &mut errors,
                        &desired,
                        &interface,
                    )
                    .await;
                }
                WifiCommand::LiveSignals { requests, reply } => {
                    let signals = signal_querier.query(&requests).await;
                    let _ = reply.send(signals);
                }
                WifiCommand::Stop => break,
            }
        }

        client.shutdown().await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn reselect_interface(
    client: &WifiClient,
    shared: &Arc<RwLock<ManagedWifi>>,
    managed: &mut BTreeMap<String, WifiInterface>,
    applied: &mut BTreeMap<String, WifiInterfaceConfig>,
    errors: &mut BTreeMap<String, Error>,
    desired: &[WifiInterfaceConfig],
    interface: &str,
) {
    if let Some(iface) = managed.get(interface).cloned()
        && let Err(error) = iface.set_networks(Vec::new()).await
    {
        errors.insert(interface.to_owned(), map_shuli_error(interface, error));
        let desired = index_configs(desired.to_vec());
        publish_handles(shared, &desired, managed, errors);
        return;
    }
    applied.remove(interface);
    apply_configs(client, shared, managed, applied, errors, desired.to_vec())
        .await;
}

async fn apply_configs(
    client: &WifiClient,
    shared: &Arc<RwLock<ManagedWifi>>,
    managed: &mut BTreeMap<String, WifiInterface>,
    applied: &mut BTreeMap<String, WifiInterfaceConfig>,
    errors: &mut BTreeMap<String, Error>,
    configs: Vec<WifiInterfaceConfig>,
) {
    let desired = index_configs(configs);
    let removed = managed
        .keys()
        .filter(|interface| {
            desired
                .get(*interface)
                .is_none_or(|config| !config.active())
        })
        .cloned()
        .collect::<Vec<_>>();
    for interface in removed {
        if let Some(iface) = managed.remove(&interface)
            && let Err(error) = client.remove_interface(iface.id()).await
        {
            errors
                .insert(interface.clone(), map_shuli_error(&interface, error));
        }
        applied.remove(&interface);
    }

    for (interface, config) in &desired {
        if !config.active() {
            applied.remove(interface);
            continue;
        }
        let Some(shuli) = shuli_config(config) else {
            continue;
        };
        if let Some(iface) = managed.get(interface).cloned() {
            let needs_update = applied
                .get(interface)
                .is_none_or(|previous| previous.networks != config.networks);
            if needs_update {
                match iface.set_networks(shuli.networks).await {
                    Ok(_) => {
                        applied.insert(interface.clone(), config.clone());
                        errors.remove(interface);
                    }
                    Err(error) => {
                        errors.insert(
                            interface.clone(),
                            map_shuli_error(interface, error),
                        );
                    }
                }
            } else {
                applied.insert(interface.clone(), config.clone());
            }
            continue;
        }
        match client.add_interface(shuli).await {
            Ok(iface) => {
                managed.insert(interface.clone(), iface);
                applied.insert(interface.clone(), config.clone());
                errors.remove(interface);
            }
            Err(error) => {
                errors.insert(
                    interface.clone(),
                    map_shuli_error(interface, error),
                );
            }
        }
    }

    errors.retain(|interface, _| {
        desired
            .get(interface)
            .is_some_and(WifiInterfaceConfig::active)
    });
    publish_handles(shared, &desired, managed, errors);
}

fn publish_handles(
    shared: &Arc<RwLock<ManagedWifi>>,
    configs: &BTreeMap<String, WifiInterfaceConfig>,
    managed: &BTreeMap<String, WifiInterface>,
    errors: &BTreeMap<String, Error>,
) {
    let mut shared = shared
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    shared.configs = configs.clone();
    shared.interfaces = managed.clone();
    shared.errors = errors.clone();
}

fn publish_shuli_state(
    sink: &WifiEventSink,
    shared: &Arc<RwLock<ManagedWifi>>,
    state: &WifiInterfaceState,
) {
    let interface = state.name.to_string();
    let profile = shared
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .configs
        .get(&interface)
        .map(|config| config.profile.clone());
    let ssid = state
        .current_link
        .as_ref()
        .map(|link| link.ssid.clone())
        .filter(|ssid| !ssid.is_empty());
    let error = state
        .last_error
        .as_ref()
        .map(|error| map_shuli_error(&interface, error.clone()));
    sink(WifiStateChange {
        interface,
        profile,
        revision: state.revision,
        connected: state.link == WifiLinkStatus::Connected,
        ssid,
        error,
    });
}

fn build_facts(
    config: &WifiInterfaceConfig,
    handle: Option<&WifiInterface>,
    setup_error: Option<Error>,
    include_rfkill: bool,
) -> WifiLinkFacts {
    let mut facts = WifiLinkFacts::for_config(config);
    if let Some(handle) = handle {
        let state = handle.current_state();
        let fatal = state.last_error.as_ref().is_some_and(fatal_shuli_error)
            || setup_error.as_ref().is_some_and(fatal_zyri_error);
        facts.state_revision = state.revision;
        facts.scan_in_flight = state.scanning;
        facts.error = state
            .last_error
            .as_ref()
            .map(|error| map_shuli_error(&config.interface, error.clone()))
            .or(setup_error);
        if config.active() {
            facts.state = if fatal {
                WifiLinkState::Degraded
            } else {
                map_shuli_state(&state)
            };
        }
        if state.link == WifiLinkStatus::Connected && config.active() {
            facts.observed = observed_from_state(&state);
            facts.network_key = facts
                .observed
                .as_ref()
                .map(|observed| wifi_network_key(&observed.ssid));
        }
    } else if config.active() {
        facts.error = Some(setup_error.unwrap_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!(
                    "Wi-Fi interface {:?} is not present",
                    config.interface
                ),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("wifi_status")
                    .with_interface(config.interface.as_str())
                    .with_profile(&config.profile),
            )
        }));
        facts.state = WifiLinkState::Degraded;
    }

    if include_rfkill {
        facts.rfkill = crate::radio::wifi_rfkill_state(&config.interface);
    }
    if matches!(
        facts.rfkill,
        WifiRfkillState::SoftBlocked | WifiRfkillState::HardBlocked
    ) {
        facts.state = WifiLinkState::Blocked;
        facts.observed = None;
        facts.network_key = None;
    }
    facts
}

fn map_shuli_state(state: &WifiInterfaceState) -> WifiLinkState {
    match state.link {
        WifiLinkStatus::Connected => WifiLinkState::AddressConfiguration,
        WifiLinkStatus::Connecting if state.scanning => WifiLinkState::Scanning,
        WifiLinkStatus::Connecting | WifiLinkStatus::Roaming => {
            WifiLinkState::Associating
        }
        WifiLinkStatus::Disconnecting
        | WifiLinkStatus::Disconnected
        | WifiLinkStatus::Retrying
        | WifiLinkStatus::Unavailable
        | _ => WifiLinkState::Reconnecting,
    }
}

fn fatal_zyri_error(error: &Error) -> bool {
    matches!(
        error.code(),
        ErrorCode::AuthenticationFailed
            | ErrorCode::UnsupportedCapability
            | ErrorCode::InvalidRequest
    )
}

fn observed_from_state(state: &WifiInterfaceState) -> Option<WifiObserved> {
    let current = state.current_link.as_ref()?;
    if current.ssid.is_empty() {
        return None;
    }
    let bss = state.current_bss.as_ref();
    Some(WifiObserved {
        ssid: current.ssid.clone(),
        bssid: if current.bssid != [0; 6] {
            format_mac_address(current.bssid)
        } else {
            String::new()
        },
        security: map_security(current.security),
        signal_dbm: Some(current.signal_dbm),
        frequency_mhz: (current.frequency_mhz != 0)
            .then_some(current.frequency_mhz),
        beacon_interval: bss.and_then(|bss| {
            (bss.beacon_interval != 0).then_some(bss.beacon_interval)
        }),
        dtim_period: bss
            .and_then(|bss| (bss.dtim_period != 0).then_some(bss.dtim_period)),
        supported_rates_100kbps: bss
            .map(|bss| bss.supported_rates_100kbps.clone())
            .unwrap_or_default(),
    })
}

fn fatal_shuli_error(error: &WifiError) -> bool {
    matches!(
        error.kind,
        WifiErrorKind::WrongPassword
            | WifiErrorKind::AuthFailed
            | WifiErrorKind::SaeFailed
            | WifiErrorKind::HandshakeFailed
            | WifiErrorKind::KeyInstallFailed
            | WifiErrorKind::NoSupport
    )
}

fn map_security(security: WifiSecurityType) -> WifiSecurity {
    match security {
        WifiSecurityType::Open => WifiSecurity::Open,
        WifiSecurityType::Wpa2Psk
        | WifiSecurityType::Wpa2PskSha256
        | WifiSecurityType::FtPsk => WifiSecurity::Wpa2Psk,
        WifiSecurityType::Sae
        | WifiSecurityType::SaeExtKey
        | WifiSecurityType::FtSae
        | WifiSecurityType::FtSaeExtKey
        | WifiSecurityType::Owe => WifiSecurity::Wpa3Psk,
        _ => WifiSecurity::Open,
    }
}

/// Maps a shuli error into a stable Zyri error without secret material.
pub fn map_shuli_error(interface: &str, error: WifiError) -> Error {
    let (code, retryability, message) = match error.kind {
        WifiErrorKind::WrongPassword => (
            ErrorCode::AuthenticationFailed,
            Retryability::AfterExternalChange,
            "wrong password for Wi-Fi network".to_owned(),
        ),
        WifiErrorKind::AuthFailed
        | WifiErrorKind::SaeFailed
        | WifiErrorKind::HandshakeFailed
        | WifiErrorKind::KeyInstallFailed => (
            ErrorCode::AuthenticationFailed,
            Retryability::AfterExternalChange,
            error.msg,
        ),
        WifiErrorKind::NoSupport => (
            ErrorCode::UnsupportedCapability,
            Retryability::Never,
            error.msg,
        ),
        WifiErrorKind::InterfaceNotFound => {
            (ErrorCode::NotFound, Retryability::AfterDelay, error.msg)
        }
        WifiErrorKind::InvalidConfig | WifiErrorKind::Config => {
            (ErrorCode::InvalidRequest, Retryability::Never, error.msg)
        }
        WifiErrorKind::Nl80211 => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            error.msg,
        ),
        WifiErrorKind::ScanFailed
        | WifiErrorKind::ConnectFailed
        | WifiErrorKind::SsidNotFound => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            error.msg,
        ),
        WifiErrorKind::NetlinkDecode => {
            (ErrorCode::Protocol, Retryability::AfterDelay, error.msg)
        }
        WifiErrorKind::Roaming => {
            (ErrorCode::Conflict, Retryability::AfterDelay, error.msg)
        }
        WifiErrorKind::Io => {
            (ErrorCode::Io, Retryability::AfterDelay, error.msg)
        }
        _ => (ErrorCode::Io, Retryability::AfterDelay, error.msg),
    };
    Error::new(code, message, retryability).with_context(
        ErrorContext::default()
            .with_operation("wifi")
            .with_interface(interface),
    )
}

fn index_configs(
    configs: Vec<WifiInterfaceConfig>,
) -> BTreeMap<String, WifiInterfaceConfig> {
    configs
        .into_iter()
        .map(|config| (config.interface.clone(), config))
        .collect()
}

#[cfg(test)]
#[path = "../unit_tests/wifi/service.rs"]
mod tests;
