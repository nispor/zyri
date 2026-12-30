// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use mudz::{
    MudzConfig, MudzError, MudzFallbackConfig, MudzGroupConfig, MudzMainConfig,
    MudzNotifier, MudzServer,
};
use zyri::{
    DnsCacheDesired, DnsCacheStatus, DnsGroupStatus, DnsUpstreamStatus, Error,
    ErrorCode, ErrorContext, IpFamily, NetworkState, Retryability,
    RoutePathStatus, canonical_dns_name,
};

use crate::dns::route::{DnsEnvironment, RoutePath};

/// Worker threads owned by the embedded DNS cache runtime.
const DNS_RUNTIME_WORKERS: usize = 2;
/// Placeholder interface used when a configured profile cannot be resolved.
///
/// Passing the profile ID through unchanged would let the query escape via
/// the default route when an interface with that name exists. The embedded
/// server validates the interface lazily, so an unresolvable profile is
/// reported as unreachable until a later observation resolves it and the
/// server is restarted with the real device name.
const UNAVAILABLE_INTERFACE: &str = "zyri-dns-unavailable";

/// Runtime listener overrides for the DNS cache server, mainly for tests.
#[derive(Debug, Clone, Default)]
pub struct DnsServerOptions {
    /// Overrides the configured UDP bind address.
    pub udp_bind: Option<SocketAddr>,
    /// Overrides the configured TCP bind address.
    pub tcp_bind: Option<SocketAddr>,
}

/// Embedded UDP/TCP caching DNS server backed by the `mudz` crate.
pub struct DnsServer {
    desired: DnsCacheDesired,
    environment: Arc<dyn DnsEnvironment>,
    observed: Option<NetworkState>,
    options: DnsServerOptions,
    running: Option<RunningServer>,
    bindings: Vec<Vec<UpstreamBinding>>,
    groups: Vec<GroupRuntime>,
    last_error: Option<Error>,
    run_error: Arc<Mutex<Option<Error>>>,
}

impl std::fmt::Debug for DnsServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("DnsServer");
        match &self.running {
            Some(running) => {
                debug.field("udp", &running.udp_bind);
                debug.field("tcp", &running.tcp_bind);
            }
            None => {
                debug.field("udp", &None::<SocketAddr>);
                debug.field("tcp", &None::<SocketAddr>);
            }
        }
        debug.finish()
    }
}

impl DnsServer {
    /// Validates, binds, and starts the cache server.
    pub fn start(
        desired: &DnsCacheDesired,
        environment: Arc<dyn DnsEnvironment>,
        observed: Option<NetworkState>,
    ) -> Result<Self, Error> {
        Self::start_with_options(
            desired,
            environment,
            observed,
            DnsServerOptions::default(),
        )
    }

    /// Starts the cache server with explicit listener overrides.
    pub fn start_with_options(
        desired: &DnsCacheDesired,
        environment: Arc<dyn DnsEnvironment>,
        observed: Option<NetworkState>,
        options: DnsServerOptions,
    ) -> Result<Self, Error> {
        desired.validate()?;
        let bindings =
            build_bindings(desired, environment.as_ref(), observed.as_ref())?;
        let udp_bind = options.udp_bind.unwrap_or(desired.udp_bind);
        let tcp_bind = options.tcp_bind.unwrap_or(desired.effective_tcp_bind());
        let run_error = Arc::new(Mutex::new(None));
        let running = RunningServer::start(
            desired,
            &bindings,
            udp_bind,
            tcp_bind,
            Arc::clone(&run_error),
        )?;
        let mut server = Self {
            desired: desired.clone(),
            environment,
            observed,
            options,
            running: Some(running),
            bindings,
            groups: (0..desired.groups.len())
                .map(|_| GroupRuntime::new())
                .collect(),
            last_error: None,
            run_error,
        };
        server.reconcile_paths();
        Ok(server)
    }

    /// Updates the observed snapshot and retries upstreams after path changes.
    pub fn reconcile(&mut self, observed: Option<&NetworkState>) {
        self.observed = observed.cloned();
        let bindings = match build_bindings(
            &self.desired,
            self.environment.as_ref(),
            self.observed.as_ref(),
        ) {
            Ok(bindings) => bindings,
            Err(error) => {
                self.last_error = Some(error);
                return;
            }
        };
        let mut restarted = false;
        let task_stopped = self
            .running
            .as_ref()
            .is_none_or(|running| running.handle.is_finished());
        if bindings != self.bindings || task_stopped {
            let udp_bind =
                self.options.udp_bind.unwrap_or(self.desired.udp_bind);
            let tcp_bind = self
                .options
                .tcp_bind
                .unwrap_or(self.desired.effective_tcp_bind());
            if let Some(running) = self.running.take() {
                running.stop();
            }
            self.groups = (0..self.desired.groups.len())
                .map(|_| GroupRuntime::new())
                .collect();
            match RunningServer::start(
                &self.desired,
                &bindings,
                udp_bind,
                tcp_bind,
                Arc::clone(&self.run_error),
            ) {
                Ok(running) => {
                    self.running = Some(running);
                    self.bindings = bindings;
                    self.last_error = None;
                    *self
                        .run_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        None;
                    restarted = true;
                }
                Err(error) => {
                    self.last_error = Some(error);
                    return;
                }
            }
        }
        if self.running.is_none() {
            return;
        }
        if self.reconcile_paths() && !restarted {
            let running = self.running.as_ref().expect("running DNS server");
            if let Err(error) = running.notifier.notify_network_change() {
                log::warn!(
                    "Failed to notify the DNS cache about a network path \
                     change: {error}"
                );
            }
        }
    }

    /// Returns the bound UDP and TCP listener addresses.
    pub fn bound_addresses(&self) -> (SocketAddr, SocketAddr) {
        let running = self.running.as_ref().expect("started DNS server");
        (running.udp_bind, running.tcp_bind)
    }

    /// Returns cache listener addresses suitable for `resolv.conf`.
    pub fn resolver_bind_addresses(&self) -> Vec<IpAddr> {
        self.running
            .as_ref()
            .map(|running| resolver_bind_addresses(running.udp_bind))
            .unwrap_or_default()
    }

    /// Returns non-secret cache status.
    pub fn status(&self) -> DnsCacheStatus {
        let active = self
            .running
            .as_ref()
            .is_some_and(|running| !running.handle.is_finished());
        let running = self.running.as_ref();
        let groups = self
            .desired
            .groups
            .iter()
            .zip(self.groups.iter())
            .map(|(group, runtime)| DnsGroupStatus {
                id: group.id.clone(),
                domains: group
                    .domains
                    .iter()
                    .filter_map(|domain| canonical_dns_name(domain).ok())
                    .collect(),
                path_generation: runtime.path_generation,
                dirty: runtime.dirty,
                upstreams: group
                    .upstreams
                    .iter()
                    .enumerate()
                    .map(|(index, upstream)| DnsUpstreamStatus {
                        address: upstream.address,
                        port: upstream.port,
                        interface: upstream.interface.clone(),
                        mark: upstream.mark,
                        path: runtime
                            .paths
                            .get(index)
                            .and_then(Option::as_ref)
                            .map(route_path_status),
                        error: runtime.errors.get(index).cloned().flatten(),
                    })
                    .collect(),
            })
            .collect();
        DnsCacheStatus {
            enabled: active,
            udp_bind: active
                .then(|| running.expect("running DNS server").udp_bind),
            tcp_bind: active
                .then(|| running.expect("running DNS server").tcp_bind),
            max_entries: self.desired.max_entries,
            groups,
            error: self.last_error.clone().or_else(|| {
                self.run_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            }),
        }
    }

    /// Stops all listeners and worker threads.
    pub fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.stop();
        }
    }

    fn reconcile_paths(&mut self) -> bool {
        let mut any_changed = false;
        for (group_index, group) in self.desired.groups.iter().enumerate() {
            let runtime = &mut self.groups[group_index];
            let mut paths = Vec::with_capacity(group.upstreams.len());
            let mut errors = Vec::with_capacity(group.upstreams.len());
            for (upstream_index, upstream) in group.upstreams.iter().enumerate()
            {
                let binding = &self.bindings[group_index][upstream_index];
                if let Some(profile) = &binding.unresolved_profile {
                    paths.push(Some(RoutePath::Unreachable {
                        family: IpFamily::of(upstream.address),
                        reason: format!(
                            "interface profile {profile:?} is unavailable"
                        ),
                    }));
                    errors.push(Some(interface_error(upstream, profile)));
                    continue;
                }
                match self.environment.route_path(
                    upstream.address,
                    binding.interface.as_deref(),
                    upstream.mark,
                    self.observed.as_ref(),
                ) {
                    Ok(path) => {
                        paths.push(Some(path));
                        errors.push(None);
                    }
                    Err(error) => {
                        paths.push(None);
                        errors.push(Some(error));
                    }
                }
            }
            if paths != runtime.paths {
                runtime.path_generation =
                    runtime.path_generation.wrapping_add(1).max(1);
                any_changed = true;
            }
            runtime.paths = paths;
            runtime.errors = errors;
            runtime.dirty = false;
        }
        any_changed
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        // Dropping the runtime aborts the serving tasks; send the graceful
        // shutdown signal first so a task that is still scheduled can leave
        // `run_with_shutdown` normally.
        if let Some(mut running) = self.running.take()
            && let Some(shutdown) = running.shutdown.take()
        {
            let _ = shutdown.send(());
        }
    }
}

struct RunningServer {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    notifier: MudzNotifier,
    handle: tokio::task::JoinHandle<()>,
    runtime: tokio::runtime::Runtime,
    udp_bind: SocketAddr,
    tcp_bind: SocketAddr,
}

impl RunningServer {
    fn start(
        desired: &DnsCacheDesired,
        bindings: &[Vec<UpstreamBinding>],
        udp_bind: SocketAddr,
        tcp_bind: SocketAddr,
        run_error: Arc<Mutex<Option<Error>>>,
    ) -> Result<Self, Error> {
        let config = mudz_config(desired, bindings, udp_bind, tcp_bind);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(DNS_RUNTIME_WORKERS)
            .thread_name("zyri-dns")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| {
                Error::from_io("create DNS cache runtime", &error)
            })?;
        let server = runtime
            .block_on(MudzServer::new(config))
            .map_err(|error| start_error(error, udp_bind))?;
        let notifier = server.notifier();
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = runtime.spawn(async move {
            if let Err(error) = server
                .run_with_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
            {
                *run_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(mudz_error(error));
            }
        });
        Ok(Self {
            shutdown: Some(shutdown),
            notifier,
            handle,
            runtime,
            udp_bind,
            tcp_bind,
        })
    }

    fn stop(self) {
        let Self {
            shutdown,
            notifier: _,
            handle,
            runtime,
            ..
        } = self;
        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(());
        }
        let _ = runtime.block_on(handle);
    }
}

struct GroupRuntime {
    path_generation: u64,
    dirty: bool,
    paths: Vec<Option<RoutePath>>,
    errors: Vec<Option<Error>>,
}

impl GroupRuntime {
    fn new() -> Self {
        Self {
            path_generation: 1,
            dirty: true,
            paths: Vec::new(),
            errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpstreamBinding {
    /// Kernel device name passed to the embedded server, when resolved.
    interface: Option<String>,
    /// Configured profile which could not be resolved yet.
    unresolved_profile: Option<String>,
    /// Nameserver string understood by `mudz`.
    nameserver: String,
}

fn build_bindings(
    desired: &DnsCacheDesired,
    environment: &dyn DnsEnvironment,
    observed: Option<&NetworkState>,
) -> Result<Vec<Vec<UpstreamBinding>>, Error> {
    let mut groups = Vec::with_capacity(desired.groups.len());
    for group in &desired.groups {
        let mut upstreams = Vec::with_capacity(group.upstreams.len());
        for upstream in &group.upstreams {
            if let Some(mark) = upstream.mark {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    format!(
                        "DNS upstream {}:{} requires firewall mark {mark}, \
                         which the embedded mudz server does not support",
                        upstream.address, upstream.port
                    ),
                    Retryability::Never,
                ));
            }
            let (interface, unresolved_profile) = match &upstream.interface {
                None => (None, None),
                Some(profile) => {
                    match environment.resolve_interface(profile, observed) {
                        Some(name) => (Some(name), None),
                        None => (
                            Some(UNAVAILABLE_INTERFACE.to_owned()),
                            Some(profile.clone()),
                        ),
                    }
                }
            };
            let address = SocketAddr::new(upstream.address, upstream.port);
            let nameserver = if interface.is_some() {
                format!(
                    "{address}%{}",
                    interface.as_deref().expect("interface")
                )
            } else {
                address.to_string()
            };
            upstreams.push(UpstreamBinding {
                interface,
                unresolved_profile,
                nameserver,
            });
        }
        groups.push(upstreams);
    }
    Ok(groups)
}

fn mudz_config(
    desired: &DnsCacheDesired,
    bindings: &[Vec<UpstreamBinding>],
    udp_bind: SocketAddr,
    tcp_bind: SocketAddr,
) -> MudzConfig {
    let default_index = desired
        .groups
        .iter()
        .position(|group| group.id == desired.default_group)
        .expect("validated DNS default group");
    let fallback = MudzFallbackConfig::new(
        bindings[default_index]
            .iter()
            .map(|binding| binding.nameserver.clone())
            .collect(),
        desired.fallback_disable_ipv6,
    );
    let mut groups = HashMap::new();
    for (index, group) in desired.groups.iter().enumerate() {
        if index == default_index && group.domains.is_empty() {
            continue;
        }
        groups.insert(
            group.id.clone(),
            MudzGroupConfig::new(
                bindings[index]
                    .iter()
                    .map(|binding| binding.nameserver.clone())
                    .collect(),
                group.domains.clone(),
                group.disable_ipv6,
            ),
        );
    }
    let mut main = MudzMainConfig::default();
    main.udp_bind = udp_bind.to_string();
    main.tcp_bind = Some(tcp_bind.to_string());
    main.max_cache_size = desired.max_entries;
    main.load_etc_hosts = desired.load_etc_hosts;
    MudzConfig::new(main, fallback, None, groups)
}

fn route_path_status(path: &RoutePath) -> RoutePathStatus {
    match path {
        RoutePath::Unicast {
            family,
            table,
            output_interface,
            source,
            gateway,
            metric,
            kind,
        } => RoutePathStatus::Unicast {
            family: *family,
            table: *table,
            output_interface: *output_interface,
            source: *source,
            gateway: *gateway,
            metric: *metric,
            kind: kind.clone(),
        },
        RoutePath::Unreachable { family, reason } => {
            RoutePathStatus::Unreachable {
                family: *family,
                reason: reason.clone(),
            }
        }
    }
}

fn resolver_bind_addresses(address: SocketAddr) -> Vec<IpAddr> {
    if address.port() != 53 {
        return Vec::new();
    }
    match address.ip() {
        IpAddr::V4(ip) if ip == Ipv4Addr::UNSPECIFIED => {
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        }
        IpAddr::V6(ip) if ip == Ipv6Addr::UNSPECIFIED => {
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        }
        ip => vec![ip],
    }
}

fn interface_error(
    upstream: &zyri::DnsUpstreamDesired,
    profile: &str,
) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!(
            "DNS upstream {}:{} interface profile {profile:?} is not available",
            upstream.address, upstream.port
        ),
        Retryability::AfterExternalChange,
    )
}

fn mudz_error(error: MudzError) -> Error {
    let (code, retryability) = match error.kind {
        mudz::ErrorKind::Bug => (ErrorCode::Internal, Retryability::Never),
        mudz::ErrorKind::InvalidPacket
        | mudz::ErrorKind::InvalidArgument
        | mudz::ErrorKind::InvalidConfig => {
            (ErrorCode::InvalidRequest, Retryability::Never)
        }
        mudz::ErrorKind::Rejected => {
            (ErrorCode::DependencyUnavailable, Retryability::AfterDelay)
        }
        mudz::ErrorKind::Timeout => {
            (ErrorCode::Timeout, Retryability::AfterDelay)
        }
        // `mudz::ErrorKind` is `#[non_exhaustive]`.
        _ => (ErrorCode::Internal, Retryability::Never),
    };
    Error::new(
        code,
        format!("DNS cache server: {}", error.message),
        retryability,
    )
}

fn start_error(error: MudzError, address: SocketAddr) -> Error {
    if error.message.contains("already in use") {
        return Error::new(
            ErrorCode::AlreadyExists,
            format!("DNS UDP listener {address} is already in use"),
            Retryability::AfterExternalChange,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("bind_dns_listener")
                .with_resource_id(address.to_string()),
        );
    }
    if error.message.contains("Permission denied") {
        return Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "permission denied binding DNS UDP listener {address}: {}",
                error.message
            ),
            Retryability::Never,
        );
    }
    mudz_error(error)
}

#[cfg(test)]
#[path = "../unit_tests/dns/server.rs"]
mod tests;
