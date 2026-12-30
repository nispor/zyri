// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Bounded MACsec/MKA worker around `shuli-wired`.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use shuli_wired::{
    MacsecConfig as ShuliMacsecConfig, WiredAuth, WiredClient, WiredState,
};
use zyri::{Error, ErrorCode, Retryability};

/// One MACsec interface owned by a dedicated wired worker.
#[derive(Clone, PartialEq, Eq)]
pub struct MacsecInterfaceConfig {
    pub profile: String,
    pub interface: String,
    pub parent: String,
    pub cak: Vec<u8>,
    pub ckn: Vec<u8>,
    pub key_server_priority: u8,
    pub can_be_key_server: bool,
    pub replay_window: u32,
    pub encrypt: bool,
}

impl std::fmt::Debug for MacsecInterfaceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MacsecInterfaceConfig")
            .field("profile", &self.profile)
            .field("interface", &self.interface)
            .field("parent", &self.parent)
            .field("cak_len", &self.cak.len())
            .field("ckn_len", &self.ckn.len())
            .field("key_server_priority", &self.key_server_priority)
            .field("can_be_key_server", &self.can_be_key_server)
            .field("replay_window", &self.replay_window)
            .field("encrypt", &self.encrypt)
            .finish()
    }
}

impl MacsecInterfaceConfig {
    /// Validates key material and names before any worker or kernel state is
    /// touched.
    pub fn validate(&self) -> Result<(), Error> {
        if self.profile.is_empty() {
            return Err(invalid("MACsec profile name must not be empty"));
        }
        if !valid_link_name(&self.interface) {
            return Err(invalid(format!(
                "MACsec interface name {:?} is not a valid link name",
                self.interface
            )));
        }
        if !valid_link_name(&self.parent) {
            return Err(invalid(format!(
                "MACsec parent interface {:?} is not a valid link name",
                self.parent
            )));
        }
        if !matches!(self.cak.len(), 16 | 32) {
            return Err(invalid("MACsec CAK must be 16 or 32 octets"));
        }
        if self.ckn.is_empty() || self.ckn.len() > 32 {
            return Err(invalid("MACsec CKN must contain 1 to 32 octets"));
        }
        Ok(())
    }
}

/// Last non-secret worker state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacsecRuntimeStatus {
    pub profile: String,
    pub interface: String,
    pub state: String,
    pub error: Option<Error>,
}

/// One bounded worker per MACsec interface.
pub struct MacsecService {
    workers: BTreeMap<String, MacsecWorker>,
}

struct MacsecWorker {
    config: MacsecInterfaceConfig,
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    status: Arc<Mutex<MacsecRuntimeStatus>>,
    thread: JoinHandle<()>,
}

impl MacsecService {
    /// Starts workers for a complete desired MACsec interface set.
    pub fn start(configs: Vec<MacsecInterfaceConfig>) -> Result<Self, Error> {
        let mut service = Self {
            workers: BTreeMap::new(),
        };
        service.configure(configs)?;
        Ok(service)
    }

    /// Reconciles workers by interface and full configuration equality.
    pub fn configure(
        &mut self,
        configs: Vec<MacsecInterfaceConfig>,
    ) -> Result<(), Error> {
        for config in &configs {
            config.validate()?;
        }
        let desired = configs
            .into_iter()
            .map(|config| (config.interface.clone(), config))
            .collect::<BTreeMap<_, _>>();
        let removed = self
            .workers
            .iter()
            .filter(|(interface, worker)| {
                !desired.contains_key(*interface)
                    || desired.get(*interface) != Some(&worker.config)
            })
            .map(|(interface, _)| interface.clone())
            .collect::<Vec<_>>();
        for interface in removed {
            if let Some(worker) = self.workers.remove(&interface) {
                worker.stop.store(true, Ordering::Release);
                let _ = worker.thread.join();
            }
        }
        let finished = self
            .workers
            .iter()
            .filter(|(_, worker)| worker.finished.load(Ordering::Acquire))
            .map(|(interface, _)| interface.clone())
            .collect::<Vec<_>>();
        for interface in finished {
            if let Some(worker) = self.workers.remove(&interface) {
                let _ = worker.thread.join();
            }
        }
        for (interface, config) in desired {
            if self.workers.contains_key(&interface) {
                continue;
            }
            let worker = MacsecWorker::start(config)?;
            self.workers.insert(interface, worker);
        }
        Ok(())
    }

    /// Returns worker state without secret material.
    pub fn status(&self) -> Vec<MacsecRuntimeStatus> {
        let mut status = self
            .workers
            .values()
            .map(|worker| {
                worker
                    .status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            })
            .collect::<Vec<_>>();
        status.sort_by(|left, right| left.profile.cmp(&right.profile));
        status
    }

    /// Stops every worker and removes its MACsec netdev.
    pub fn shutdown(&mut self) {
        let workers = std::mem::take(&mut self.workers);
        for worker in workers.into_values() {
            worker.stop.store(true, Ordering::Release);
            let _ = worker.thread.join();
        }
    }
}

impl Drop for MacsecService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl MacsecWorker {
    fn start(config: MacsecInterfaceConfig) -> Result<Self, Error> {
        let worker_config = config.clone();
        let status = Arc::new(Mutex::new(MacsecRuntimeStatus {
            profile: config.profile.clone(),
            interface: config.interface.clone(),
            state: "initializing".to_owned(),
            error: None,
        }));
        let worker_status = Arc::clone(&status);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);
        let thread = thread::Builder::new()
            .name(format!("zyri-macsec-{}", config.interface))
            .spawn(move || {
                let runtime =
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            set_error(
                                &worker_status,
                                "failed",
                                Error::from_io(
                                    "create MACsec worker runtime",
                                    &error,
                                ),
                            );
                            return;
                        }
                    };
                let shuli = ShuliMacsecConfig::new(config.cak, config.ckn)
                    .with_key_server_priority(config.key_server_priority)
                    .with_can_be_key_server(config.can_be_key_server)
                    .with_macsec_iface(config.interface.clone())
                    .with_replay_window(config.replay_window)
                    .with_encrypt(config.encrypt);
                let mut client = match runtime.block_on(async {
                    WiredClient::init_with_auth(
                        &config.parent,
                        WiredAuth::Macsec(shuli),
                    )
                }) {
                    Ok(client) => client,
                    Err(error) => {
                        set_error(
                            &worker_status,
                            "failed",
                            wired_error("initialize MACsec", error),
                        );
                        return;
                    }
                };
                while !worker_stop.load(Ordering::Acquire) {
                    match runtime.block_on(client.run()) {
                        Ok(state) => {
                            let mut guard =
                                worker_status.lock().unwrap_or_else(
                                    std::sync::PoisonError::into_inner,
                                );
                            guard.state = state_name(state).to_owned();
                            guard.error = None;
                        }
                        Err(error) => {
                            set_error(
                                &worker_status,
                                "failed",
                                wired_error("run MACsec", error),
                            );
                            break;
                        }
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                if let Err(error) = runtime.block_on(client.shutdown()) {
                    set_error(
                        &worker_status,
                        "cleanup_failed",
                        wired_error("shutdown MACsec", error),
                    );
                }
                worker_finished.store(true, Ordering::Release);
            })
            .map_err(|error| Error::from_io("spawn MACsec worker", &error))?;
        Ok(Self {
            config: worker_config,
            stop,
            finished,
            status,
            thread,
        })
    }
}

fn state_name(state: WiredState) -> &'static str {
    match state {
        WiredState::Init => "init",
        WiredState::Authenticating => "authenticating",
        WiredState::Securing => "securing",
        WiredState::Connected => "connected",
        WiredState::Failed => "failed",
        _ => "unknown",
    }
}

fn valid_link_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.chars().any(|character| {
            character.is_control() || character.is_whitespace()
        })
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn wired_error(operation: &str, error: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::AuthenticationFailed,
        format!("{operation}: {error}"),
        Retryability::AfterDelay,
    )
}

fn set_error(
    status: &Arc<Mutex<MacsecRuntimeStatus>>,
    state: &str,
    error: Error,
) {
    let mut guard = status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.state = state.to_owned();
    guard.error = Some(error);
}

#[cfg(test)]
#[path = "unit_tests/macsec.rs"]
mod tests;
