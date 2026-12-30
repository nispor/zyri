// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::{DefaultHasher, Hash, Hasher},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use zyri::{
    AddressId, BaseInterface, Dhcp6Mode, DhcpLease4, DhcpLease6,
    DnsCacheDesired, DnsCacheStatus, DnsResolverClient, Error, ErrorCause,
    ErrorCode, ErrorContext, EthernetInterface, Interface,
    InterfaceAutoConnect, InterfaceIdentifier, InterfaceIpv4, InterfaceIpv6,
    InterfaceKind, InterfaceState, InterfaceType, IpFamily, IpPrefix, LinkId,
    LinkSelector, MAIN_ROUTE_TABLE, ManagedRoute, ManagedRouteProtocol,
    MergedNetworkState, NetworkOperation, NetworkState, NipartInterface, Plan,
    PlannedOperation, RadioConfig, RadioPower, RadioSubsystem, ResolverFacts,
    ResolverStatus, ResourceLeaseKey, ResourcePlan, Retryability,
    RouteRuleState, RouteRules, RouteState, WifiAuthType, WifiCfgInterface,
    WifiConfig, WifiState, classify_profile, plan_apply, plan_boot_routes,
    plan_boot_rules, plan_carrier_activation, plan_dhcp4_lease,
    plan_link_renames, plan_link_restore, plan_profile_restore,
    resolve_profile,
};
use zyri_ipc::{
    ApplyOptions, BootActivationState, BootActivationStatus, Dhcp4SessionState,
    Dhcp6SessionState, PersistenceStatus,
};
use zyri_netconf::{
    DnsServer, IpsecInterfaceConfig, MacsecInterfaceConfig, ResolverFile,
    ResolverSnapshot,
};

use crate::{
    boot::{
        BootNonNicSelection, boot_desired_state, physical_admin_up_profiles,
        select_boot_non_nic_state,
    },
    carrier_activation::ActivationTracker,
    control::{DaemonPolicy, RequestContext, process_request},
    dhcp::{Dhcp4LeaseAction, Dhcp4LeaseRequest, Dhcp4Runtime},
    dhcp_session::{
        Dhcp4SessionIdentity, dhcp4_network_key, dhcp4_session_identity,
    },
    event::{EventReceiver, EventSender, ReconcileKind},
    ipv6::{Dhcp6LeaseAction, Dhcp6LeaseRequest, Ipv6Runtime},
    ipv6_plan::{
        Ipv6KernelState, Ipv6SessionIdentity, dhcp6_iaid, dhcp6_kernel_state,
        dhcp6_session_identity, ipv6_network_key, plan_ipv6_kernel_state,
    },
    leases::ResourceLeaseManager,
    observation::{ObservationClient, ObservationService},
    operation::{
        CommanderState, OperationContext, PendingObservationQueries,
        PendingOperations, PendingQueries, QueryReply,
    },
    persistence::{LoadedConfiguration, PendingTransaction, PersistenceStore},
    switch::{
        ApiEvent, Endpoint, Event, EventPayload, IpsecEvent, LinkEvent,
        LogEvent, MacsecEvent, ObservationSnapshot, ObserveEvent, ObserveMode,
        OperationEvent, TaskId, WifiEvent,
    },
    transaction::{
        SimpleHooks, TransactionAdapter, TransactionHooks, execute_plan,
        execute_plan_without_verify,
    },
    virtual_links::{
        plan_boot_virtual_link_phase, plan_bridge_phase, plan_controller_phase,
        plan_virtual_link_phase, plan_wireguard_phase,
    },
    wifi::WifiManager,
};

const WIFI_DISCONNECT_PURGE_GRACE: Duration = Duration::from_secs(3);
const LARGE_CONFIGURATION_INTERFACE_WARNING: usize = 1000;
const BOOT_OPERATION_DEADLINE_MS: u64 = 30_000;
const BOOT_NON_NIC_RESOURCE: &str = "boot non-NIC state";
// Match nipart: the kernel owns RA/SLAAC. Keep the userspace RA workers
// compiled until rollback ownership handling is implemented, but do not
// schedule them.

#[derive(Debug, Clone, Default)]
struct CommittedState {
    revision: u64,
    desired: Option<NetworkState>,
    saved_revision: u64,
    saved: Option<NetworkState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WifiL3Attempt {
    ssid: String,
    signature: u64,
}

#[derive(Debug, Clone, Default)]
struct WifiLinkRuntime {
    last_ssid: Option<String>,
    needs_purge: bool,
    needs_l3_reapply: bool,
    purge_deadline: Option<Instant>,
    purge_timer_scheduled: bool,
    purge_in_flight: bool,
    l3_retry_deadline: Option<Instant>,
    l3_retry_timer_scheduled: bool,
}

/// Restores rfkill soft states when an apply transaction fails after changing
/// the radio.
struct RadioRollbackGuard {
    rfkill: zyri_netconf::Rfkill,
    record: Option<zyri_netconf::RadioApplyRecord>,
}

impl RadioRollbackGuard {
    fn new(
        rfkill: zyri_netconf::Rfkill,
        record: zyri_netconf::RadioApplyRecord,
    ) -> Self {
        Self {
            rfkill,
            record: Some(record),
        }
    }

    fn disarm(&mut self) {
        self.record = None;
    }
}

impl Drop for RadioRollbackGuard {
    fn drop(&mut self) {
        let Some(record) = self.record.take() else {
            return;
        };
        if let Err(error) = self.rfkill.restore(&record) {
            log::error!(
                target: "zyrid",
                "failed to roll back radio state after apply failure: {error}"
            );
        }
    }
}

#[derive(Debug, Default)]
struct WifiPurgeDecision {
    purge_links: BTreeSet<LinkId>,
    disconnected_links: BTreeSet<LinkId>,
    l3_blocked_links: BTreeSet<LinkId>,
}

#[derive(Debug, Clone)]
struct ManagedWifiPhy {
    link: LinkId,
    interface: Interface,
    observed_name: String,
    ssid: Option<String>,
    wifi_state: Option<WifiState>,
    has_l3: bool,
}

/// Backoff for one failed boot resource attempt.
///
/// The attempt stays in `BootRuntime::attempted` while this delay is active,
/// so the terminal-operation reconciliation event cannot immediately start the
/// same failing operation again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootRetry {
    attempts: u32,
    retry_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct BootRuntime {
    statuses: Vec<BootActivationStatus>,
    active: BTreeSet<ResourceLeaseKey>,
    attempted: BTreeSet<(ResourceLeaseKey, u64, u64)>,
    retries: BTreeMap<(ResourceLeaseKey, u64, u64), BootRetry>,
    completed_states: BTreeMap<ResourceLeaseKey, BootActivationState>,
    errors: BTreeMap<String, Error>,
    pending_virtuals: BTreeMap<String, BTreeSet<String>>,
    explicitly_applied_revision: Option<u64>,
    link_waits: BTreeMap<String, (u64, TaskId)>,
}

#[derive(Debug, Clone)]
struct BootResourceMetadata {
    lease: ResourceLeaseKey,
    resource_name: String,
    generation: u64,
    active_after_success: bool,
    carrier_ready: bool,
}

struct BootActivationView<'a> {
    snapshot: &'a NetworkState,
    revision: u64,
    desired: &'a NetworkState,
    boot_desired: &'a NetworkState,
    selection: Option<&'a BootNonNicSelection>,
    explicitly_applied: bool,
    wifi_allowed: bool,
}

#[derive(Default)]
struct DnsRuntime {
    server: Option<DnsServer>,
    config: Option<DnsCacheDesired>,
    error: Option<Error>,
}

struct DnsRollback {
    changed: bool,
    old_config: Option<DnsCacheDesired>,
    old_profiles: BTreeMap<String, LinkSelector>,
}

/// Event-switch client used by the commander and apply workers to supervise
/// MACsec without owning the worker service directly.
#[derive(Clone)]
struct MacsecClient {
    to_switch: EventSender,
    queries: Arc<PendingQueries>,
}

impl MacsecClient {
    fn send(&self, generation: u64, timeout: Duration, event: MacsecEvent) {
        self.to_switch.send_macsec_command(
            TaskId::new(),
            generation,
            timeout,
            event,
        );
    }

    fn request(
        &self,
        generation: u64,
        timeout: Duration,
        event: MacsecEvent,
    ) -> Result<MacsecEvent, Error> {
        let deadline = Instant::now() + timeout;
        let task_id = TaskId::new();
        let waiter = self.queries.register(task_id);
        self.to_switch
            .send_macsec_command(task_id, generation, timeout, event);
        match waiter.wait(deadline) {
            Ok(QueryReply::Macsec(result)) => result,
            Ok(_) => Err(Error::new(
                ErrorCode::Internal,
                "MACsec endpoint returned the wrong query reply",
                Retryability::Never,
            )),
            Err(()) => {
                self.queries.remove(task_id);
                Err(Error::new(
                    ErrorCode::Timeout,
                    "MACsec endpoint did not reply before the deadline",
                    Retryability::AfterDelay,
                ))
            }
        }
    }
}

struct CacheEnvironment {
    profiles: RwLock<BTreeMap<String, LinkSelector>>,
}

impl CacheEnvironment {
    fn new(desired: Option<&NetworkState>) -> Self {
        let environment = Self {
            profiles: RwLock::new(BTreeMap::new()),
        };
        if let Some(desired) = desired {
            environment.set_profiles(desired);
        }
        environment
    }

    fn set_profiles(&self, desired: &NetworkState) -> bool {
        let profiles = desired
            .profiles()
            .filter_map(|profile| {
                profile
                    .selector()
                    .ok()
                    .map(|selector| (profile.profile_id().to_owned(), selector))
            })
            .collect::<BTreeMap<_, _>>();
        let mut current = self
            .profiles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current == profiles {
            false
        } else {
            *current = profiles;
            true
        }
    }

    fn profiles_snapshot(&self) -> BTreeMap<String, LinkSelector> {
        self.profiles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn restore_profiles(&self, profiles: BTreeMap<String, LinkSelector>) {
        *self
            .profiles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = profiles;
    }
}

impl zyri_netconf::DnsEnvironment for CacheEnvironment {
    fn resolve_interface(
        &self,
        profile: &str,
        observed: Option<&NetworkState>,
    ) -> Option<String> {
        let selector = self
            .profiles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(profile)
            .cloned()?;
        let observed = observed?;
        observed
            .interfaces
            .iter()
            .find(|interface| selector.matches(interface))
            .map(|interface| interface.name().to_owned())
    }

    fn route_path(
        &self,
        address: std::net::IpAddr,
        interface: Option<&str>,
        mark: Option<u32>,
        observed: Option<&NetworkState>,
    ) -> Result<zyri_netconf::RoutePath, Error> {
        {
            let mut links = HashMap::new();
            let mut ifindex = None;
            if let Some(observed) = observed {
                for item in &observed.interfaces {
                    let id = item.link_id();
                    links.insert(item.base().ifindex, id);
                    if interface == Some(item.name()) {
                        ifindex = Some(item.base().ifindex);
                    }
                }
            }
            if interface.is_some() && ifindex.is_none() {
                return Ok(zyri_netconf::RoutePath::Unreachable {
                    family: zyri::IpFamily::of(address),
                    reason: format!(
                        "interface {interface:?} is not present in the \
                         observed snapshot"
                    ),
                });
            }
            zyri_netconf::lookup_route_path(address, ifindex, mark, &links)
        }
    }
}

/// Event-switch client used by the commander and apply workers to supervise
/// IPsec without owning the service directly.
#[derive(Clone)]
struct IpsecClient {
    to_switch: EventSender,
    queries: Arc<PendingQueries>,
}

impl IpsecClient {
    fn send(&self, generation: u64, timeout: Duration, event: IpsecEvent) {
        self.to_switch.send_ipsec_command(
            TaskId::new(),
            generation,
            timeout,
            event,
        );
    }

    fn request(
        &self,
        generation: u64,
        timeout: Duration,
        event: IpsecEvent,
    ) -> Result<IpsecEvent, Error> {
        let deadline = Instant::now() + timeout;
        let task_id = TaskId::new();
        let waiter = self.queries.register(task_id);
        self.to_switch
            .send_ipsec_command(task_id, generation, timeout, event);
        match waiter.wait(deadline) {
            Ok(QueryReply::Ipsec(result)) => result,
            Ok(_) => Err(Error::new(
                ErrorCode::Internal,
                "IPsec endpoint returned the wrong query reply",
                Retryability::Never,
            )),
            Err(()) => {
                self.queries.remove(task_id);
                Err(Error::new(
                    ErrorCode::Timeout,
                    "IPsec endpoint did not reply before the deadline",
                    Retryability::AfterDelay,
                ))
            }
        }
    }
}

/// Durable committed desired state and network transaction coordinator.
pub(crate) struct ConfigurationService {
    state: RwLock<CommittedState>,
    commit_lock: Mutex<()>,
    /// Prevents the reconciler from observing the old committed state while
    /// an apply is still building the new one. MACsec workers must survive
    /// the whole transaction.
    apply_gate: Mutex<()>,
    observation: ObservationClient,
    persistence: Arc<PersistenceStore>,
    leases: ResourceLeaseManager,
    activation: Mutex<ActivationTracker>,
    executor: zyri_netconf::NetworkExecutor,
    boot: Mutex<BootRuntime>,
    dhcp: Mutex<Dhcp4Runtime>,
    ipv6: Mutex<Ipv6Runtime>,
    radio: zyri_netconf::Rfkill,
    wifi: Mutex<WifiManager>,
    wifi_l3: Mutex<BTreeMap<LinkId, WifiL3Attempt>>,
    wifi_links: Mutex<BTreeMap<LinkId, WifiLinkRuntime>>,
    macsec: RwLock<Option<MacsecClient>>,
    ipsec: RwLock<Option<IpsecClient>>,
    resolver: ResolverFile,
    resolver_lock: Mutex<()>,
    resolver_error: Mutex<Option<Error>>,
    dns_environment: Arc<CacheEnvironment>,
    dns: Mutex<DnsRuntime>,
}

impl ConfigurationService {
    /// Creates the coordinator around the commander-backed observation
    /// client.
    pub(crate) fn new(
        observation: ObservationClient,
        persistence: Arc<PersistenceStore>,
        loaded: Option<LoadedConfiguration>,
        resolver_path: PathBuf,
        runtime_directory: &Path,
    ) -> Self {
        Self::new_with_rfkill(
            observation,
            persistence,
            loaded,
            resolver_path,
            runtime_directory,
            zyri_netconf::Rfkill::default(),
        )
    }

    fn new_with_rfkill(
        observation: ObservationClient,
        persistence: Arc<PersistenceStore>,
        loaded: Option<LoadedConfiguration>,
        resolver_path: PathBuf,
        runtime_directory: &Path,
        radio: zyri_netconf::Rfkill,
    ) -> Self {
        let initial_desired =
            loaded.as_ref().map(|loaded| loaded.desired.clone());
        observation.set_link_interest(initial_desired.as_ref());
        let state = loaded.map_or_else(CommittedState::default, |loaded| {
            CommittedState {
                revision: loaded.revision,
                desired: Some(loaded.desired.clone()),
                saved_revision: loaded.revision,
                saved: Some(loaded.desired),
            }
        });
        Self {
            state: RwLock::new(state),
            commit_lock: Mutex::new(()),
            apply_gate: Mutex::new(()),
            observation,
            persistence,
            leases: ResourceLeaseManager::new(),
            activation: Mutex::new(ActivationTracker::new()),
            executor: zyri_netconf::NetworkExecutor::new(),
            boot: Mutex::new(BootRuntime::default()),
            dhcp: Mutex::new(Dhcp4Runtime::default()),
            ipv6: Mutex::new(Ipv6Runtime::default()),
            radio,
            wifi: Mutex::new(WifiManager::new()),
            wifi_l3: Mutex::new(BTreeMap::new()),
            wifi_links: Mutex::new(BTreeMap::new()),
            macsec: RwLock::new(None),
            ipsec: RwLock::new(None),
            resolver: ResolverFile::new(resolver_path, runtime_directory),
            resolver_lock: Mutex::new(()),
            resolver_error: Mutex::new(None),
            dns_environment: Arc::new(CacheEnvironment::new(
                initial_desired.as_ref(),
            )),
            dns: Mutex::new(DnsRuntime::default()),
        }
    }

    /// Validates that restored durable state is supported by this build.
    pub(crate) fn validate_capabilities(&self) -> Result<(), Error> {
        let (_, desired) = self.show();
        if let Some(desired) = desired {
            crate::capabilities::validate_configuration(
                &desired,
                &crate::enabled_features(),
            )?;
        }
        Ok(())
    }

    /// Returns the current non-secret desired state.
    pub(crate) fn show(&self) -> (u64, Option<NetworkState>) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.revision, state.desired.clone())
    }

    /// Returns the desired configuration with userspace Wi-Fi layer-3
    /// settings projected onto the PHY that will own them.
    ///
    /// `wifi-cfg` profiles are userspace-only and are not returned by
    /// [`NetworkState::profiles`]. Their IP configuration must therefore be
    /// materialized for runtime DHCP, IPv6, and link-up reconciliation.
    /// Boot activation deliberately skips a bare `wifi-phy`; the matching
    /// `wifi-cfg` is handed to shuli and owns the PHY layer-3 state only
    /// after a matching association event.
    fn reconciler_desired(
        &self,
        snapshot: &NetworkState,
    ) -> (u64, Option<NetworkState>) {
        let (revision, mut desired) = self.show();
        let (_, saved) = self.show_saved();
        if let Some(desired) = desired.as_mut() {
            if let Some(saved) = saved.as_ref() {
                desired.retain_saved_wifi_phys(saved);
            }
            desired.bind_wifi_profiles(Some(snapshot));
            desired.project_connected_wifi_profiles(snapshot);
        }
        (revision, desired)
    }

    /// Returns the durable saved configuration.
    ///
    /// Memory-only applies change the runtime desired state without updating
    /// this snapshot.
    pub(crate) fn show_saved(&self) -> (u64, Option<NetworkState>) {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.saved_revision, state.saved.clone())
    }

    /// Returns whether a committed configuration is available for startup
    /// restoration.
    pub(crate) fn has_saved_configuration(&self) -> bool {
        self.show_saved().1.is_some()
    }

    /// Returns a stable status summary without secret material.
    pub(crate) fn summary(&self) -> String {
        let (revision, desired) = self.show();
        let summary = match desired {
            None => "no desired configuration loaded".to_owned(),
            Some(desired) => format!(
                "revision {revision}: {} interfaces, {} routes, {} rules",
                desired.profiles().count(),
                desired.configured_routes().map_or(0, |routes| routes.len()),
                desired.configured_rules().map_or(0, |rules| rules.len())
            ),
        };
        if self.persistence.status().state
            == zyri_ipc::PersistenceState::Degraded
        {
            format!("{summary} (degraded restore)")
        } else {
            summary
        }
    }

    /// Returns non-secret durable-state health and latest boot status.
    pub(crate) fn persistence_status(&self) -> PersistenceStatus {
        let status = self.persistence.status();
        {
            let mut status = status;
            let boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut statuses = boot.statuses.clone();
            for activation in &mut statuses {
                let key = activation.link.map(ResourceLeaseKey::Link);
                if let Some(error) = boot.errors.get(&activation.profile) {
                    activation.state = BootActivationState::Failed;
                    activation.error = Some(error.clone());
                } else if key.is_some_and(|key| boot.active.contains(&key)) {
                    activation.state = BootActivationState::Applying;
                } else if let Some(state) =
                    key.and_then(|key| boot.completed_states.get(&key))
                {
                    activation.state = *state;
                }
            }
            status.boot_activations = statuses;
            if !boot.errors.is_empty() {
                status.state = zyri_ipc::PersistenceState::Degraded;
                if status.error.is_none() {
                    status.error = boot.errors.values().next().cloned();
                }
            }
            status
        }
    }

    /// Returns the persisted root-only secret sentinel.
    pub(crate) fn secret_material(&self) -> Result<String, Error> {
        self.persistence.secret_material()
    }

    /// Starts the configured DNS cache and writes the initial resolver file.
    pub(crate) fn initialize_dns_cache(&self) -> Result<(), Error> {
        let (_, desired) = self.show();
        let observed =
            self.reconcile_observation(Instant::now() + Duration::from_secs(2));
        let _rollback =
            self.prepare_dns(desired.as_ref(), observed.as_ref())?;
        self.reconcile_resolver(observed.as_ref())
    }

    /// Returns the current non-secret resolver-file status.
    pub(crate) fn resolver_status(&self) -> ResolverStatus {
        ResolverStatus {
            managed: self.resolver.is_managed(),
            path: self.resolver.path().display().to_string(),
            error: self
                .resolver_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
    }

    /// Returns the current non-secret DNS cache status.
    pub(crate) fn dns_status(&self) -> DnsCacheStatus {
        let (_, desired) = self.show();
        let configured = desired
            .as_ref()
            .and_then(|desired| desired.cache().ok().flatten());
        let configured_max =
            configured.as_ref().map_or(0, |cache| cache.max_entries);
        let dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = &dns.server {
            server.status()
        } else {
            DnsCacheStatus {
                max_entries: configured_max,
                error: dns.error.clone(),
                ..DnsCacheStatus::default()
            }
        }
    }

    /// Reads the effective resolver file for the running-state query.
    pub(crate) fn running_dns_resolver(&self) -> Option<DnsResolverClient> {
        let content = std::fs::read_to_string(self.resolver.path()).ok()?;
        parse_running_dns_resolver(&content)
    }

    fn reconcile_observation(&self, deadline: Instant) -> Option<NetworkState> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.observation
            .fresh_for_reconcile(remaining)
            .ok()
            .map(|(snapshot, _)| snapshot)
    }

    /// Returns a fresh observation with the authoritative Wi-Fi association
    /// overlay applied.
    ///
    /// Detached DHCP and IPv6 operations compare their intent against this
    /// snapshot. The raw kernel observation has no Wi-Fi address-network key,
    /// so using it directly would reject every result produced on a Wi-Fi link
    /// as stale intent.
    fn reconcile_observation_with_wifi(
        &self,
        deadline: Instant,
    ) -> Option<NetworkState> {
        self.reconcile_observation(deadline).map(|mut snapshot| {
            self.overlay_wifi(&mut snapshot);
            snapshot
        })
    }

    fn prepare_dns(
        &self,
        desired: Option<&NetworkState>,
        observed: Option<&NetworkState>,
    ) -> Result<DnsRollback, Error> {
        let new_config = desired
            .and_then(|desired| desired.cache().ok().flatten())
            .map(|cache| {
                let facts = self.resolver_facts_for(desired, observed);
                cache.with_dynamic_servers(&facts)
            });
        let old_profiles = self.dns_environment.profiles_snapshot();
        let profiles_changed = match desired {
            Some(desired) => self.dns_environment.set_profiles(desired),
            None => self.dns_environment.set_profiles(&NetworkState::empty()),
        };
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_config = dns.config.clone();
        let restart = dns.config != new_config
            || dns.server.is_some() != new_config.is_some()
            || dns.error.is_some();
        if !restart {
            return Ok(DnsRollback {
                changed: profiles_changed,
                old_config: None,
                old_profiles,
            });
        }
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        if let Some(config) = &new_config {
            match DnsServer::start(
                config,
                Arc::clone(&self.dns_environment)
                    as Arc<dyn zyri_netconf::DnsEnvironment>,
                observed.cloned(),
            ) {
                Ok(server) => {
                    dns.server = Some(server);
                    dns.config = Some(config.clone());
                    dns.error = None;
                }
                Err(error) => {
                    dns.error = Some(error.clone());
                    self.dns_environment.restore_profiles(old_profiles.clone());
                    if let Some(old_config) = &old_config {
                        match DnsServer::start(
                            old_config,
                            Arc::clone(&self.dns_environment)
                                as Arc<dyn zyri_netconf::DnsEnvironment>,
                            observed.cloned(),
                        ) {
                            Ok(server) => {
                                dns.server = Some(server);
                                dns.config = Some(old_config.clone());
                            }
                            Err(restore_error) => {
                                dns.error = Some(restore_error);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        } else {
            dns.config = None;
            dns.error = None;
        }
        Ok(DnsRollback {
            changed: true,
            old_config,
            old_profiles,
        })
    }

    fn rollback_dns(&self, rollback: DnsRollback) {
        if !rollback.changed {
            return;
        }
        let observed =
            self.reconcile_observation(Instant::now() + Duration::from_secs(2));
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        dns.server = None;
        dns.config = None;
        self.dns_environment.restore_profiles(rollback.old_profiles);
        if let Some(old_config) = rollback.old_config {
            match DnsServer::start(
                &old_config,
                Arc::clone(&self.dns_environment)
                    as Arc<dyn zyri_netconf::DnsEnvironment>,
                observed,
            ) {
                Ok(server) => {
                    dns.server = Some(server);
                    dns.config = Some(old_config);
                }
                Err(error) => {
                    dns.error = Some(error);
                }
            }
        }
    }

    /// Reconciles DNS cache configuration and paths against a snapshot.
    pub(crate) fn reconcile_dns(&self, snapshot: &NetworkState) {
        let (_, desired) = self.reconciler_desired(snapshot);
        if let Err(error) = self.prepare_dns(desired.as_ref(), Some(snapshot)) {
            log::warn!(
                target: "zyrid",
                "DNS cache refresh failed: {error}"
            );
        }
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.as_mut() {
            server.reconcile(Some(snapshot));
        }
    }

    /// Rewrites or restores the resolver file from current facts.
    pub(crate) fn reconcile_resolver(
        &self,
        snapshot: Option<&NetworkState>,
    ) -> Result<(), Error> {
        let result = self.reconcile_resolver_inner(snapshot);
        let mut error = self
            .resolver_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &result {
            Ok(()) => *error = None,
            Err(failure) => *error = Some(failure.clone()),
        }
        result
    }

    fn reconcile_resolver_inner(
        &self,
        snapshot: Option<&NetworkState>,
    ) -> Result<(), Error> {
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, desired) = self.show();
        let Some(desired) = desired else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                return self.resolver.restore();
            }
            return Ok(());
        };
        let resolver = desired.resolver();
        let Some(resolver) = resolver.as_ref() else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                return self.resolver.restore();
            }
            return Ok(());
        };
        let facts = self.resolver_facts_for(Some(&desired), snapshot);
        let cache = desired.cache().ok().flatten();
        let cache_bind =
            if cache.as_ref().is_some_and(|cache| cache.bind_resolver) {
                self.dns_resolver_bind_addresses()
            } else {
                Vec::new()
            };
        let snapshot = ResolverSnapshot::build(resolver, &facts, &cache_bind);
        self.resolver.apply(&snapshot)?;
        Ok(())
    }

    fn write_resolver_file(
        &self,
        desired: &NetworkState,
        observed: Option<&NetworkState>,
    ) -> Result<(), Error> {
        let resolver = desired.resolver();
        let Some(resolver) = resolver.as_ref() else {
            if self.resolver.is_managed() || self.resolver.has_saved_original()
            {
                self.resolver.restore()?;
            }
            return Ok(());
        };
        let facts = self.resolver_facts_for(Some(desired), observed);
        let cache = desired.cache().ok().flatten();
        let cache_bind =
            if cache.as_ref().is_some_and(|cache| cache.bind_resolver) {
                self.dns_resolver_bind_addresses()
            } else {
                Vec::new()
            };
        let snapshot = ResolverSnapshot::build(resolver, &facts, &cache_bind);
        self.resolver.apply(&snapshot)?;
        Ok(())
    }

    fn dns_resolver_bind_addresses(&self) -> Vec<std::net::IpAddr> {
        self.dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .server
            .as_ref()
            .map(DnsServer::resolver_bind_addresses)
            .unwrap_or_default()
    }

    /// Stops the DNS cache during daemon shutdown.
    pub(crate) fn shutdown_dns(&self) {
        let mut dns = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = dns.server.take() {
            server.shutdown();
        }
        dns.config = None;
    }

    /// Restores the pre-takeover resolver file during daemon shutdown.
    pub(crate) fn shutdown_resolver(&self) -> Result<(), Error> {
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.resolver.is_managed() || self.resolver.has_saved_original() {
            self.resolver.restore()?;
        }
        Ok(())
    }

    /// Validates and applies a configuration on the caller's operation
    /// context.
    pub(crate) fn apply_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        configuration: NetworkState,
        options: ApplyOptions,
    ) -> Result<(), Error> {
        if configuration.profiles().count()
            > LARGE_CONFIGURATION_INTERFACE_WARNING
        {
            let interface_count = configuration.profiles().count().to_string();
            crate::logging::warn(
                "apply_large_configuration",
                &[("interfaces", &interface_count)],
            );
        }
        crate::capabilities::validate_configuration(
            &configuration,
            &crate::enabled_features(),
        )?;
        log::debug!(
            target: "zyrid",
            "accepted apply request with {} profile(s), memory_only={}",
            configuration.profiles().count(),
            options.memory_only
        );
        let explicit_wifi = configuration
            .interfaces
            .iter()
            .filter(|interface| interface.wifi().is_some())
            .map(|interface| interface.profile_id().to_owned())
            .collect::<BTreeSet<_>>();
        self.apply_with_wifi_activation(
            context,
            &configuration,
            options,
            &explicit_wifi,
        )
    }

    /// Activates one saved profile on the caller's operation context.
    pub(crate) fn up_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        name: &str,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(up_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            up_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = up_state_for_profile(&saved, profile);
        let wifi_wait = wifi_activation_target(&saved, profile);
        let wifi_profile = matches!(
            profile.iface_type(),
            InterfaceType::WifiCfg | InterfaceType::WifiPhy
        );
        if wifi_wait.is_some() || wifi_profile {
            let runtime = self.show().1.unwrap_or_else(|| saved.clone());
            self.ensure_wifi_radio_on(
                &runtime,
                ErrorContext::default()
                    .with_operation("up")
                    .with_resource_id(name),
            )?;
        }
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        let explicit_wifi = BTreeSet::from([profile.profile_id().to_owned()]);
        self.apply_with_wifi_activation(
            context,
            &desired,
            ApplyOptions {
                memory_only: true,
                ..ApplyOptions::default()
            },
            &explicit_wifi,
        )?;
        if let Some((profile, ssid)) = wifi_wait {
            context.stage("connect")?;
            self.reconnect_wifi_if_not_associated(&profile, &ssid)?;
            self.wait_wifi_connected(context, &profile, &ssid)?;
        }
        Ok(())
    }

    /// Deactivates one saved profile on the caller's operation context.
    pub(crate) fn down_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        name: &str,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, saved) = self.show_saved();
        let Some(mut saved) = saved else {
            return Err(down_error(
                ErrorCode::NotFound,
                "no saved configuration is available",
                name,
            ));
        };
        saved.bind_wifi_profiles(Some(snapshot));
        let profile = find_saved_profile(&saved, name).ok_or_else(|| {
            down_error(
                ErrorCode::NotFound,
                format!(
                    "No interface or profile '{name}' found in saved state"
                ),
                name,
            )
        })?;
        let desired = down_state_for_profile(&saved, profile);
        desired.validate()?;
        crate::capabilities::validate_configuration(
            &desired,
            &crate::enabled_features(),
        )?;
        let explicit_wifi = BTreeSet::from([profile.profile_id().to_owned()]);
        self.apply_with_wifi_activation(
            context,
            &desired,
            ApplyOptions {
                memory_only: true,
                ..ApplyOptions::default()
            },
            &explicit_wifi,
        )
    }

    /// Starts the commander event loop and its separate reconciliation worker.
    ///
    /// The loop answers live observation queries and dispatches work. All
    /// observation reads from workers, and all mutating work, are forked so
    /// queries never wait on an apply.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_reconciler(
        self: &Arc<Self>,
        mut events: EventReceiver,
        to_switch: EventSender,
        commander: CommanderState,
        observation: Arc<ObservationService>,
        reconcile_ready: Arc<AtomicBool>,
        policy: DaemonPolicy,
        epoch: Instant,
        stop: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let (reconcile_tx, reconcile_rx) =
                tokio::sync::mpsc::channel::<()>(1);
            let worker_service = Arc::clone(&service);
            let worker_switch = to_switch.clone();
            let worker_stop = Arc::clone(&stop);
            let worker_done = Arc::new(tokio::sync::Notify::new());
            let worker_done_signal = Arc::clone(&worker_done);
            let mut reconcile_worker = tokio::spawn(async move {
                run_reconciliation_worker(
                    worker_service,
                    reconcile_rx,
                    worker_switch,
                    worker_stop,
                )
                .await;
                worker_done_signal.notify_one();
            });
            let mut reconcile_tx = Some(reconcile_tx);
            let mut reconcile_draining = false;
            let mut observation_stopping = false;
            let mut shutdown_wait: Option<(Instant, BTreeSet<Endpoint>)> = None;
            loop {
                enum CommanderWake {
                    Event(Event),
                    WorkerDone,
                    Timeout,
                }
                let wake = if let Some((deadline, _)) = shutdown_wait.as_ref() {
                    let timeout =
                        deadline.saturating_duration_since(Instant::now());
                    tokio::select! {
                        _ = tokio::time::sleep(timeout) => {
                            CommanderWake::Timeout
                        }
                        event = events.recv_event() => {
                            let Some(event) = event else {
                                break;
                            };
                            CommanderWake::Event(event)
                        }
                    }
                } else if reconcile_draining {
                    tokio::select! {
                        _ = worker_done.notified() => CommanderWake::WorkerDone,
                        event = events.recv_event() => {
                            let Some(event) = event else {
                                break;
                            };
                            CommanderWake::Event(event)
                        }
                    }
                } else if stop.load(Ordering::Acquire) {
                    // Wait for the server's Shutdown control event instead of
                    // dropping the commander receiver immediately. Endpoints
                    // may still publish queued replies, and the switch treats
                    // a disconnected commander destination as fatal.
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        events.recv_event(),
                    )
                    .await
                    {
                        Ok(Some(event)) => CommanderWake::Event(event),
                        Ok(None) | Err(_) => break,
                    }
                } else {
                    let Some(event) = events.recv_event().await else {
                        break;
                    };
                    CommanderWake::Event(event)
                };
                let first = match wake {
                    CommanderWake::Timeout => {
                        if let Some((_, pending)) = shutdown_wait.as_ref() {
                            log::warn!(
                                target: "zyrid",
                                "endpoints did not stop before the shutdown \
                                 deadline: {pending:?}"
                            );
                        }
                        break;
                    }
                    CommanderWake::WorkerDone => {
                        reconcile_draining = false;
                        let deadline = Instant::now() + Duration::from_secs(5);
                        let mut pending = BTreeSet::new();
                        for endpoint in [
                            Endpoint::Monitor,
                            Endpoint::Dhcp4,
                            Endpoint::Dhcp6,
                            Endpoint::Wifi,
                            Endpoint::Macsec,
                            Endpoint::Ipsec,
                            Endpoint::Apply,
                        ] {
                            to_switch.shutdown_to(endpoint);
                            pending.insert(endpoint);
                        }
                        shutdown_wait = Some((deadline, pending));
                        continue;
                    }
                    CommanderWake::Event(event) => event,
                };
                let mut observed = commander_event_requests_reconcile(&first);
                let mut batch = vec![first];
                batch.extend(events.drain_events());
                for event in batch {
                    if commander_event_is_shutdown(&event) {
                        if shutdown_wait.is_none() && !reconcile_draining {
                            drop(reconcile_tx.take());
                            stop.store(true, Ordering::Release);
                            to_switch.begin_shutdown();
                            reconcile_draining = true;
                        }
                        continue;
                    }
                    if reconcile_draining {
                        if matches!(&event.payload, EventPayload::Observe(_)) {
                            dispatch_commander_event(
                                &service,
                                &observation,
                                &to_switch,
                                &commander.operations,
                                &commander.queries,
                                &commander.observations,
                                &policy,
                                epoch,
                                event,
                            )
                            .await;
                        }
                        continue;
                    }
                    if let Some((_, pending)) = shutdown_wait.as_mut() {
                        if let EventPayload::EndpointStopped(endpoint) =
                            &event.payload
                        {
                            pending.remove(endpoint);
                            if pending.is_empty() && !observation_stopping {
                                observation_stopping = true;
                                to_switch.shutdown_to(Endpoint::Observe);
                                pending.insert(Endpoint::Observe);
                            }
                        } else if matches!(
                            &event.payload,
                            EventPayload::Observe(_)
                        ) {
                            // Keep answering in-flight state queries until the
                            // apply and protocol endpoints have stopped.
                            dispatch_commander_event(
                                &service,
                                &observation,
                                &to_switch,
                                &commander.operations,
                                &commander.queries,
                                &commander.observations,
                                &policy,
                                epoch,
                                event,
                            )
                            .await;
                        }
                        continue;
                    }
                    observed |= commander_event_requests_reconcile(&event);
                    dispatch_commander_event(
                        &service,
                        &observation,
                        &to_switch,
                        &commander.operations,
                        &commander.queries,
                        &commander.observations,
                        &policy,
                        epoch,
                        event,
                    )
                    .await;
                }
                if shutdown_wait
                    .as_ref()
                    .is_some_and(|(_, pending)| pending.is_empty())
                {
                    break;
                }
                if !observed
                    || !reconcile_ready.load(Ordering::Acquire)
                    || shutdown_wait.is_some()
                    || stop.load(Ordering::Acquire)
                {
                    continue;
                }
                if let Some(reconcile_tx) = reconcile_tx.as_ref()
                    && let Err(error) = reconcile_tx.try_send(())
                    && !matches!(
                        error,
                        tokio::sync::mpsc::error::TrySendError::Full(())
                    )
                {
                    log::warn!(
                        target: "zyrid",
                        "reconciliation worker is unavailable"
                    );
                }
            }
            drop(reconcile_tx);
            if tokio::time::timeout(
                Duration::from_secs(5),
                &mut reconcile_worker,
            )
            .await
            .is_err()
            {
                log::warn!(
                    target: "zyrid",
                    "reconciliation worker did not stop before shutdown"
                );
                reconcile_worker.abort();
                let _ = reconcile_worker.await;
            }
        })
    }

    /// Reconciles only the administrative up/down state of managed links.
    ///
    /// Runtime reconciliation intentionally does not enforce the rest of the
    /// saved configuration. External tools may add or change addresses,
    /// routes, rules, MTU, MAC addresses, or other properties after Zyri's
    /// apply; those changes are left alone. Only the requested administrative
    /// up/down state is checked and repaired.
    fn reconcile_admin_state(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        revision: u64,
    ) {
        let service = Arc::clone(self);
        let snapshot = snapshot.clone();
        let run = move || {
            service.reconcile_admin_state_blocking(&snapshot, revision);
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(run);
        } else {
            run();
        }
    }

    fn reconcile_admin_state_blocking(
        &self,
        snapshot: &NetworkState,
        revision: u64,
    ) {
        let Ok(_apply_gate) = self.apply_gate.try_lock() else {
            return;
        };
        if self.show().0 != revision {
            return;
        }
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        for profile in desired.profiles() {
            if !profile.auto_connect() {
                continue;
            }
            if profile.iface_type() == InterfaceType::Ipsec {
                // IPsec owns its XFRM link state through the IPsec endpoint.
                continue;
            }
            let want_up = match profile.base().state {
                InterfaceState::Up => true,
                InterfaceState::Down => false,
                _ => continue,
            };
            let Ok(link) = resolve_profile(profile, snapshot) else {
                continue;
            };
            let current_up = link.interface.base().state == InterfaceState::Up;
            if current_up == want_up {
                continue;
            }
            let operation = NetworkOperation::SetAdminState {
                link: link.id,
                up: want_up,
            };
            if let Err(error) = self.executor.execute(&operation, deadline) {
                log::warn!(
                    target: "zyrid",
                    "administrative state reconciliation for profile {:?} \
                     failed: {error}",
                    profile.profile_id()
                );
            }
        }
    }

    fn reconcile_snapshot(
        self: &Arc<Self>,
        mut snapshot: Option<NetworkState>,
        to_switch: &EventSender,
    ) {
        if let Some(snapshot) = snapshot.as_mut() {
            let revision = self.show().0;
            self.register_link_waits(snapshot, revision, to_switch);
            if let Err(error) = self.reconcile_wifi(snapshot, false) {
                log::warn!(
                    target: "zyrid",
                    "Wi-Fi reconciliation failed: {error}"
                );
            }
            if let Err(error) = self.reconcile_macsec(snapshot) {
                log::warn!(
                    target: "zyrid",
                    "MACsec reconciliation failed: {error}"
                );
            }
            if let Err(error) = self.reconcile_ipsec() {
                log::warn!(
                    target: "zyrid",
                    "IPsec reconciliation failed: {error}"
                );
            }
            self.overlay_wifi(snapshot);
            if let Err(error) = self.reconcile_wifi_l3(snapshot, to_switch) {
                log::warn!(
                    target: "zyrid",
                    "Wi-Fi layer-3 event reconciliation failed: {error}"
                );
            }
            if let Err(error) =
                self.reconcile_boot_activation(snapshot, to_switch)
            {
                log::warn!(
                    target: "zyrid",
                    "boot activation reconciliation failed: {error}"
                );
            }
            if let Err(error) = self.reconcile_auto_connect(snapshot, to_switch)
            {
                log::warn!(
                    target: "zyrid",
                    "auto-connect reconciliation failed: {error}"
                );
            }
            let revision = self.show().0;
            if let Err(error) =
                self.sync_dhcp4_sessions(snapshot, revision, to_switch)
            {
                log::warn!(
                    target: "zyrid",
                    "DHCPv4 endpoint sync failed: {error}"
                );
            }
            if let Err(error) =
                self.sync_dhcp6_sessions(snapshot, revision, to_switch)
            {
                log::warn!(
                    target: "zyrid",
                    "DHCPv6 endpoint sync failed: {error}"
                );
            }
            self.reconcile_dns(snapshot);
        }
        if let Err(error) = self.reconcile_resolver(snapshot.as_ref()) {
            log::warn!(
                target: "zyrid",
                "resolver reconciliation failed: {error}"
            );
        }
    }

    /// Applies nipart's kernel-owned IPv6 autoconf policy.
    ///
    /// When `ipv6.autoconf` is true, enable IPv6 and set `accept_ra=2` before
    /// the address plan runs. The kernel then performs router discovery,
    /// SLAAC, and RA route installation. Deliberately do nothing when
    /// autoconf is false, matching nipart; the address plan handles the mode
    /// transition.
    fn apply_kernel_autoconf_policy(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
    ) -> Result<(), Error> {
        for profile in desired.profiles() {
            if !profile.up() {
                continue;
            }
            let Some(config) = profile.ipv6_config() else {
                continue;
            };
            if !config.ra {
                continue;
            }
            let link_name = profile
                .wifi()
                .and_then(|wifi| wifi.base_iface.as_deref())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| {
                    let name = profile.base().kernel_iface_name.as_str();
                    if name.is_empty() {
                        profile.name()
                    } else {
                        name
                    }
                });
            let Some(link) = observed.interface_by_name(link_name) else {
                log::debug!(
                    target: "zyrid",
                    "deferring kernel IPv6 autoconf on {link_name}: \
                     link is absent"
                );
                continue;
            };
            let host = zyri_netconf::Ipv6Host::new();
            host.enable_ipv6(link)?;
            host.enable_autoconf(link)?;
            log::debug!(
                target: "zyrid",
                "enabled kernel IPv6 autoconf on {link_name}"
            );
        }
        Ok(())
    }

    fn apply(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        options: ApplyOptions,
    ) -> Result<(), Error> {
        self.apply_with_interface_order(
            context, desired, options, false, true, None, false,
        )
    }

    /// Applies an explicit request and updates the in-memory manual Wi-Fi
    /// activation set before the post-apply reconciliation reaches shuli.
    fn apply_with_wifi_activation(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        options: ApplyOptions,
        explicit_wifi: &BTreeSet<String>,
    ) -> Result<(), Error> {
        self.apply_with_interface_order(
            context,
            desired,
            options,
            false,
            true,
            Some(explicit_wifi),
            false,
        )
    }

    /// Applies an internal partial state without changing the runtime
    /// interface order.
    ///
    /// Wi-Fi profile order is the generated priority order. Internal
    /// layer-3 projection must not move the connected profile ahead of
    /// the saved profiles in the committed desired state.
    ///
    /// When `replace_wifi_phy_l3` is set, layer-3 fields previously projected
    /// onto the PHYs in `desired` are dropped from the merge baseline so the
    /// new profile's projection replaces them instead of inheriting stale
    /// state from the previous SSID.
    fn apply_preserving_interface_order(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        options: ApplyOptions,
        commit_state: bool,
        replace_wifi_phy_l3: bool,
    ) -> Result<(), Error> {
        self.apply_with_interface_order(
            context,
            desired,
            options,
            true,
            commit_state,
            None,
            replace_wifi_phy_l3,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_with_interface_order(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        options: ApplyOptions,
        preserve_interface_order: bool,
        commit_state: bool,
        explicit_wifi: Option<&BTreeSet<String>>,
        replace_wifi_phy_l3: bool,
    ) -> Result<(), Error> {
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let mut observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        let (base_revision, previous) = self.show();
        let (_, saved_previous) = self.show_saved();
        let mut resolved_desired = desired.clone();
        resolved_desired.clear_wireguard_query_values();
        if let Some(previous) = saved_previous.as_ref().or(previous.as_ref()) {
            resolved_desired.inherit_wireguard_saved_values(previous);
        }
        // Keep the durable desired state exactly as the user expressed it.
        // Wi-Fi `wifi-cfg` layer-3 intent is projected onto the associated PHY
        // by the event path instead of being written back into the saved
        // document. Memory-only edits merge against runtime state so an
        // internal reconciliation cannot discard an in-flight runtime change
        // such as an explicit Wi-Fi connect.
        let mut merge_previous = previous.clone();
        if replace_wifi_phy_l3 && let Some(base) = merge_previous.as_mut() {
            clear_projected_wifi_phy_l3(base, &resolved_desired);
        }
        let merge_base = if options.memory_only {
            &merge_previous
        } else {
            &saved_previous
        };
        let preliminary_merged = match MergedNetworkState::from_observed(
            resolved_desired.clone(),
            merge_base.clone(),
            observed.clone(),
        ) {
            Ok(merged) => merged,
            Err(error) => {
                return Err(with_operation(error, context.id()));
            }
        };
        let mut committed_desired = preliminary_merged
            .gen_state_for_save()
            .without_absent_profiles();
        if preserve_interface_order {
            restore_interface_order(&mut committed_desired, previous.as_ref());
        }
        let mut runtime_desired = resolved_desired.clone();
        runtime_desired.bind_wifi_profiles(Some(&observed));
        self.apply_kernel_autoconf_policy(&runtime_desired, &observed)
            .map_err(|error| with_operation(error, context.id()))?;
        let aux_state = preliminary_merged.gen_aux_state();
        let desired = &aux_state.desired;
        let aux_apply = &aux_state.apply;
        let aux_previous = aux_state.previous.as_ref();
        let committed_desired = &committed_desired;
        let operation_id = context.id().to_string();
        let base_revision_text = base_revision.to_string();
        crate::logging::info(
            "apply_start",
            &[
                ("operation_id", &operation_id),
                ("revision", &base_revision_text),
            ],
        );
        let transaction_id = context.id();
        let journal_transaction = saved_previous.as_ref()
            != Some(committed_desired)
            && !options.memory_only;
        if journal_transaction {
            self.persistence
                .begin_transaction(
                    transaction_id,
                    base_revision,
                    committed_desired,
                )
                .map_err(|error| with_operation(error, context.id()))?;
        }
        let mut radio_guard = None;
        if let Some(radio) = resolved_desired
            .radio
            .as_ref()
            .filter(|radio| !radio.is_empty())
        {
            match self.radio.apply(radio) {
                Ok(record) => {
                    if record.changed() {
                        radio_guard = Some(RadioRollbackGuard::new(
                            self.radio.clone(),
                            record,
                        ));
                    }
                }
                Err(error) => {
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            }
        }
        let mut compensation = Vec::new();
        let rename_plan = match plan_link_renames(&resolved_desired, &observed)
        {
            Ok(plan) => plan,
            Err(error) => {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !rename_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &rename_plan) {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(rename_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let link_plan =
            match plan_virtual_link_phase(desired, aux_previous, &observed) {
                Ok(plan) => plan,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        if !link_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &link_plan) {
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(link_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let controller_plan = match plan_controller_phase(desired, &observed) {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !controller_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &controller_plan)
            {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(controller_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let bridge_plan = match plan_bridge_phase(desired, &observed) {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !bridge_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &bridge_plan) {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(bridge_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        let wireguard_plan = match plan_wireguard_phase(
            desired,
            aux_apply,
            aux_previous,
            &observed,
        ) {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        if !wireguard_plan.is_empty() {
            if let Err(error) = self.execute_aux_plan(context, &wireguard_plan)
            {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
            compensation.push(wireguard_plan);
            observed = match self.reobserve_after_link_change(context) {
                Ok(observed) => observed,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        }
        if preliminary_merged.aux_touches_macsec() {
            let macsec_generation = base_revision.saturating_add(1);
            let macsec_configs =
                macsec_configs(committed_desired, &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let synced = self
                .sync_macsec(
                    macsec_configs,
                    macsec_generation,
                    context
                        .deadline()
                        .saturating_duration_since(Instant::now()),
                )
                .map_err(|error| with_operation(error, context.id()))
                .and_then(|()| {
                    self.fresh_macsec(
                        context,
                        committed_desired,
                        macsec_generation,
                    )
                    .map_err(|error| with_operation(error, context.id()))
                });
            match synced {
                Ok(snapshot) => observed = snapshot,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(error);
                }
            }
        }
        if preliminary_merged.aux_touches_ipsec() {
            let ipsec_generation = base_revision.saturating_add(1);
            let ipsec_configs = ipsec_configs(committed_desired)
                .map_err(|error| with_operation(error, context.id()))?;
            let synced = self
                .sync_ipsec(
                    ipsec_configs,
                    ipsec_generation,
                    context
                        .deadline()
                        .saturating_duration_since(Instant::now()),
                )
                .map_err(|error| with_operation(error, context.id()));
            if let Err(error) = synced {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(error);
            }
        }
        let merged = match MergedNetworkState::from_observed(
            runtime_desired,
            merge_previous,
            observed.clone(),
        ) {
            Ok(merged) => merged,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        let plan = match merged.plan() {
            Ok(plan) => plan,
            Err(error) => {
                warn_on_error(
                    "apply compensation",
                    self.compensate_plans(context, &compensation),
                );
                if journal_transaction {
                    warn_on_error(
                        "finish apply transaction",
                        self.persistence.finish_transaction(transaction_id),
                    );
                }
                return Err(with_operation(error, context.id()));
            }
        };
        let dns_rollback =
            match self.prepare_dns(Some(committed_desired), Some(&observed)) {
                Ok(rollback) => rollback,
                Err(error) => {
                    warn_on_error(
                        "apply compensation",
                        self.compensate_plans(context, &compensation),
                    );
                    if journal_transaction {
                        warn_on_error(
                            "finish apply transaction",
                            self.persistence.finish_transaction(transaction_id),
                        );
                    }
                    return Err(with_operation(error, context.id()));
                }
            };
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let mut result = if options.no_verify {
            execute_plan_without_verify(
                &plan,
                &adapter,
                &self.leases,
                &hooks,
                || {
                    if commit_state {
                        self.commit_apply(
                            base_revision,
                            committed_desired,
                            journal_transaction.then_some(transaction_id),
                            !options.memory_only,
                            Some(&observed),
                        )
                    } else {
                        Ok(())
                    }
                },
            )
        } else {
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                if commit_state {
                    self.commit_apply(
                        base_revision,
                        committed_desired,
                        journal_transaction.then_some(transaction_id),
                        !options.memory_only,
                        Some(&observed),
                    )
                } else {
                    Ok(())
                }
            })
        }
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()));
        if result.is_err()
            && let Err(error) = self.compensate_plans(context, &compensation)
        {
            result = Err(error);
        }
        if result.is_err() {
            self.rollback_dns(dns_rollback);
        }
        if journal_transaction
            && result
                .as_ref()
                .is_err_and(|error| error.code() != ErrorCode::StateCorrupt)
        {
            warn_on_error(
                "finish apply transaction",
                self.persistence.finish_transaction(transaction_id),
            );
        }
        match &result {
            Ok(()) => {
                let committed_revision = self.show().0.to_string();
                crate::logging::info(
                    "apply_commit",
                    &[
                        ("operation_id", &operation_id),
                        ("revision", &committed_revision),
                    ],
                );
            }
            Err(error) => crate::logging::error(
                "apply_failed",
                &[
                    ("operation_id", &operation_id),
                    ("revision", &base_revision_text),
                    ("error_code", error.code().as_str()),
                    ("error", &error.to_string()),
                ],
            ),
        }
        if result.is_ok() && commit_state {
            if let Some(guard) = radio_guard.as_mut() {
                guard.disarm();
            }
            if let Some(explicit_wifi) = explicit_wifi {
                self.sync_wifi_manual_activations(
                    explicit_wifi,
                    committed_desired,
                );
            }
            let mut wifi_desired = committed_desired.clone();
            wifi_desired.bind_wifi_profiles(Some(&observed));
            wifi_desired.project_connected_wifi_profiles(&observed);
            warn_on_error(
                "reconcile Wi-Fi after apply",
                self.reconcile_wifi_desired(&wifi_desired, &observed),
            );
        }
        result
    }

    fn execute_aux_plan(
        &self,
        context: &dyn OperationContext,
        plan: &Plan,
    ) -> Result<(), Error> {
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        execute_plan(
            plan,
            &adapter,
            &self.leases,
            &OperationHooks { context },
            || Ok(()),
        )
        .map(|_| ())
    }

    fn fresh_macsec(
        &self,
        context: &dyn OperationContext,
        desired: &NetworkState,
        generation: u64,
    ) -> Result<NetworkState, Error> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            context.check_active("verify")?;
            let snapshot = self.fresh(context.deadline())?;
            let ready = desired.virtual_links().iter().all(|link| {
                let Interface::Macsec(iface) = link else {
                    return true;
                };
                let Some(config) = iface.macsec.as_ref() else {
                    return false;
                };
                let expected = config.macsec_iface.clone().or_else(|| {
                    desired
                        .profile(link.profile_id())
                        .and_then(|profile| profile.selector().ok())
                        .and_then(|selector| selector_name(&selector))
                });
                expected.is_some_and(|name| {
                    snapshot.interface_by_name(&name).is_some_and(|item| {
                        item.iface_type() == InterfaceType::Macsec
                    })
                })
            });
            if ready {
                return Ok(snapshot);
            }
            if Instant::now() >= deadline {
                let status = self
                    .macsec_client()
                    .and_then(|client| {
                        client
                            .request(
                                generation,
                                Duration::from_secs(2),
                                MacsecEvent::Status,
                            )
                            .ok()
                    })
                    .and_then(|event| match event {
                        MacsecEvent::StatusResult(status) => Some(*status),
                        _ => None,
                    })
                    .unwrap_or_default();
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "MACsec interfaces did not appear before the verify \
                         deadline: {status:?}"
                    ),
                    Retryability::AfterDelay,
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn reobserve_after_link_change(
        &self,
        context: &dyn OperationContext,
    ) -> Result<NetworkState, Error> {
        context.check_active("verify")?;
        let mut snapshot = self.fresh(context.deadline())?;
        self.overlay_wifi(&mut snapshot);
        Ok(snapshot)
    }

    fn compensate_plans(
        &self,
        context: &dyn OperationContext,
        plans: &[Plan],
    ) -> Result<(), Error> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut failures = Vec::new();
        for plan in plans.iter().rev() {
            for operation in plan.inverse() {
                if let Err(error) = self.executor.execute(&operation, deadline)
                {
                    failures.push(error);
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::StateCorrupt,
                "apply failed and virtual-link compensation also failed",
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("rollback")
                    .with_profile("virtual-links")
                    .with_transaction_id(context.id().to_string()),
            )
            .with_cause(ErrorCause::new(
                failures
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )))
        }
    }

    fn commit_apply(
        &self,
        base_revision: u64,
        desired: &NetworkState,
        transaction_id: Option<u64>,
        persist: bool,
        observed: Option<&NetworkState>,
    ) -> Result<(), Error> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.revision != base_revision {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "configuration changed from revision {base_revision} \
                         to {} while apply was running",
                        state.revision
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
            if state.desired.as_ref() == Some(desired)
                && (!persist || state.saved.as_ref() == Some(desired))
            {
                return Ok(());
            }
        }
        let _resolver = self
            .resolver_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let checkpoint = self.resolver.checkpoint()?;
        let mut resolver_touched = false;
        let result = (|| -> Result<(), Error> {
            resolver_touched = true;
            self.write_resolver_file(desired, observed)?;
            let mut state = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.revision != base_revision {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "configuration changed from revision {base_revision} \
                         to {} while apply was running",
                        state.revision
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
            if state.desired.as_ref() == Some(desired)
                && (!persist || state.saved.as_ref() == Some(desired))
            {
                return Ok(());
            }
            let revision = state.revision.checked_add(1).ok_or_else(|| {
                Error::new(
                    ErrorCode::StateCorrupt,
                    "configuration revision space is exhausted",
                    Retryability::Never,
                )
            })?;
            if persist {
                let current =
                    LoadedConfiguration::new(revision, desired.clone());
                self.persistence.commit(&current)?;
                state.saved_revision = revision;
                state.saved = Some(desired.clone());
            }
            state.revision = revision;
            state.desired = Some(desired.clone());
            drop(state);
            self.observation.set_link_interest(Some(desired));
            self.dns_environment.set_profiles(desired);
            if let Some(transaction_id) = transaction_id {
                warn_on_error(
                    "finish apply transaction",
                    self.persistence.finish_transaction(transaction_id),
                );
            }
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            boot.statuses.clear();
            boot.attempted.retain(|(_, attempted_revision, _)| {
                *attempted_revision == revision
            });
            boot.retries.retain(|(_, attempted_revision, _), _| {
                *attempted_revision == revision
            });
            boot.completed_states.clear();
            boot.errors.clear();
            boot.pending_virtuals.clear();
            boot.explicitly_applied_revision = Some(revision);
            Ok(())
        })();
        if let Err(error) = result {
            if resolver_touched {
                warn_on_error(
                    "restore resolver file after failed apply",
                    self.resolver.restore_checkpoint(checkpoint),
                );
            }
            return Err(error);
        }
        Ok(())
    }

    fn fresh(&self, deadline: Instant) -> Result<NetworkState, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "apply transaction has no remaining observation deadline",
                Retryability::AfterDelay,
            ));
        }
        let (mut snapshot, _) = self.observation.fresh(remaining)?;
        self.overlay_wifi(&mut snapshot);
        Ok(snapshot)
    }

    /// Adds the current IPsec connection state to a running snapshot.
    pub(crate) fn overlay_ipsec(&self, snapshot: &mut NetworkState) {
        let (_, desired) = self.show();
        let Some(desired) = desired else {
            return;
        };
        let status = self.ipsec_status();
        let states = status
            .links
            .into_iter()
            .map(|link| (link.profile, link.state))
            .collect::<BTreeMap<_, _>>();
        for profile in desired.profiles() {
            if !matches!(profile, Interface::Ipsec(_)) {
                continue;
            }
            let mut running = profile.clone();
            let connected = states
                .get(profile.profile_id())
                .is_some_and(|state| state == "connected");
            running.base_mut().state = if connected {
                InterfaceState::Up
            } else {
                InterfaceState::Down
            };
            if let Interface::Ipsec(ipsec) = &mut running {
                ipsec.hide_secrets();
            }
            snapshot.interfaces.retain(|interface| {
                !(interface.iface_type() == InterfaceType::Ipsec
                    && interface.profile_id() == profile.profile_id())
            });
            snapshot.interfaces.push(running);
        }
    }

    /// Reconciles IPsec connections with the committed desired state.
    pub(crate) fn reconcile_ipsec(&self) -> Result<(), Error> {
        let Ok(_apply_gate) = self.apply_gate.try_lock() else {
            return Ok(());
        };
        let (revision, desired) = self.show();
        let configs = desired.as_ref().map_or(Ok(Vec::new()), ipsec_configs)?;
        if let Some(client) = self.ipsec_client() {
            let generation = revision.saturating_add(1);
            client.send(
                generation,
                Duration::from_secs(5),
                IpsecEvent::Sync {
                    generation,
                    configs,
                },
            );
        }
        Ok(())
    }

    /// Installs the event-switch client used to supervise IPsec connections.
    pub(crate) fn set_ipsec_client(
        &self,
        to_switch: EventSender,
        queries: Arc<PendingQueries>,
    ) {
        *self
            .ipsec
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(IpsecClient { to_switch, queries });
    }

    fn sync_ipsec(
        &self,
        configs: Vec<IpsecInterfaceConfig>,
        generation: u64,
        timeout: Duration,
    ) -> Result<(), Error> {
        let Some(client) = self.ipsec_client() else {
            return Ok(());
        };
        match client.request(
            generation,
            timeout,
            IpsecEvent::Sync {
                generation,
                configs,
            },
        )? {
            IpsecEvent::SyncResult { result, .. } => result,
            _ => Err(Error::new(
                ErrorCode::Internal,
                "IPsec endpoint returned the wrong sync reply",
                Retryability::Never,
            )),
        }
    }

    /// Returns non-secret IPsec endpoint status.
    pub(crate) fn ipsec_status(&self) -> zyri_ipc::IpsecStatus {
        let Some(client) = self.ipsec_client() else {
            return zyri_ipc::IpsecStatus::default();
        };
        let generation = self.show().0.saturating_add(1);
        match client.request(
            generation,
            Duration::from_secs(2),
            IpsecEvent::Status,
        ) {
            Ok(IpsecEvent::StatusResult(status)) => *status,
            Ok(_) => zyri_ipc::IpsecStatus::default(),
            Err(error) => {
                log::warn!(
                    target: "zyrid",
                    "failed to query IPsec endpoint status: {error}"
                );
                zyri_ipc::IpsecStatus::default()
            }
        }
    }

    fn ipsec_client(&self) -> Option<IpsecClient> {
        self.ipsec
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Reconciles MACsec workers with the committed desired state.
    pub(crate) fn reconcile_macsec(
        &self,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        // The commander must never block on the apply gate: an in-flight
        // apply may be waiting for a MACsec endpoint reply that can only be
        // dispatched by this event loop. The apply path itself synchronizes
        // MACsec before verification; the next observation will reconcile
        // again after the apply finishes.
        let Ok(_apply_gate) = self.apply_gate.try_lock() else {
            return Ok(());
        };
        let (revision, desired) = self.show();
        let configs = desired.as_ref().map_or(Ok(Vec::new()), |desired| {
            macsec_configs(desired, snapshot)
        })?;
        if let Some(client) = self.macsec_client() {
            let generation = revision.saturating_add(1);
            client.send(
                generation,
                Duration::from_secs(5),
                MacsecEvent::Sync {
                    generation,
                    configs,
                },
            );
        }
        Ok(())
    }

    /// Installs the event-switch client used to supervise MACsec workers.
    pub(crate) fn set_macsec_client(
        &self,
        to_switch: EventSender,
        queries: Arc<PendingQueries>,
    ) {
        *self
            .macsec
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(MacsecClient { to_switch, queries });
    }

    /// Reconciles MACsec workers through the supervised endpoint.
    fn sync_macsec(
        &self,
        configs: Vec<MacsecInterfaceConfig>,
        generation: u64,
        timeout: Duration,
    ) -> Result<(), Error> {
        let Some(client) = self.macsec_client() else {
            return Ok(());
        };
        match client.request(
            generation,
            timeout,
            MacsecEvent::Sync {
                generation,
                configs,
            },
        )? {
            MacsecEvent::SyncResult { result, .. } => result,
            _ => Err(Error::new(
                ErrorCode::Internal,
                "MACsec endpoint returned the wrong sync reply",
                Retryability::Never,
            )),
        }
    }

    /// Returns non-secret MACsec worker status.
    pub(crate) fn macsec_status(&self) -> zyri_ipc::MacsecStatus {
        let Some(client) = self.macsec_client() else {
            return zyri_ipc::MacsecStatus::default();
        };
        let generation = self.show().0.saturating_add(1);
        match client.request(
            generation,
            Duration::from_secs(2),
            MacsecEvent::Status,
        ) {
            Ok(MacsecEvent::StatusResult(status)) => *status,
            Ok(_) => zyri_ipc::MacsecStatus::default(),
            Err(error) => {
                log::warn!(
                    target: "zyrid",
                    "failed to query MACsec endpoint status: {error}"
                );
                zyri_ipc::MacsecStatus::default()
            }
        }
    }

    fn macsec_client(&self) -> Option<MacsecClient> {
        self.macsec
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn reconcile_wifi(
        &self,
        snapshot: &NetworkState,
        recovery_audit: bool,
    ) -> Result<(), Error> {
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            let mut wifi = self
                .wifi
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            wifi.shutdown();
            return Ok(());
        };
        let radio_enabled = self.wifi_radio_allowed(&desired)?;
        if radio_enabled {
            self.ensure_wifi_phys_admin_up(&desired, snapshot);
        }
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconcile(&desired, snapshot, recovery_audit, radio_enabled)
    }

    fn ensure_wifi_phys_admin_up(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
    ) {
        let deadline = Instant::now() + Duration::from_secs(2);
        for profile in desired.profiles().filter(|profile| {
            profile.iface_type() == InterfaceType::WifiPhy && profile.up()
        }) {
            let Ok(link) = resolve_profile(profile, observed) else {
                continue;
            };
            if link.interface.up() {
                continue;
            }
            let operation = NetworkOperation::SetAdminState {
                link: link.id,
                up: true,
            };
            if let Err(error) = self.executor.execute(&operation, deadline) {
                log::warn!(
                    target: "zyrid",
                    "failed to bring Wi-Fi PHY {:?} up before reconciliation: \
                     {error}",
                    profile.profile_id()
                );
            }
        }
    }

    /// Installs the shuli state-change sink used to wake the reconciler.
    pub(crate) fn set_wifi_event_sink(
        &self,
        event_sink: Option<zyri_netconf::WifiEventSink>,
    ) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_event_sink(event_sink);
    }

    pub(crate) fn overlay_wifi(&self, snapshot: &mut NetworkState) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .overlay(snapshot);
    }

    pub(crate) fn wifi_status(
        &self,
        snapshot: Option<&NetworkState>,
    ) -> zyri_ipc::WifiStatus {
        let Some(snapshot) = snapshot else {
            return zyri_ipc::WifiStatus::default();
        };
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return zyri_ipc::WifiStatus::default();
        };
        let radio_enabled = self.wifi_radio_allowed_or_log(&desired);
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status(&desired, snapshot, radio_enabled, |profile, link| {
                self.wifi_l3_status(profile, link, snapshot)
            })
    }

    /// Returns detailed rfkill facts without caching them.
    pub(crate) fn radio_status(&self) -> zyri_ipc::RadioStatus {
        match self.radio.inventory() {
            Ok(inventory) => {
                let present = inventory.present_subsystems();
                zyri_ipc::RadioStatus {
                    available: inventory.available,
                    wifi_bluetooth_separable: present
                        .contains(&RadioSubsystem::Wifi)
                        && present.contains(&RadioSubsystem::Bluetooth),
                    subsystems: inventory
                        .subsystem_facts()
                        .into_iter()
                        .map(|facts| zyri_ipc::RadioSubsystemStatus {
                            subsystem: facts.subsystem,
                            state: facts.state,
                            hard_blocked: facts.hard_blocked,
                            switches: facts
                                .switches
                                .into_iter()
                                .map(|switch| zyri_ipc::RadioSwitchStatus {
                                    index: switch.index,
                                    name: switch.name,
                                    soft_blocked: switch.soft_blocked,
                                    hard_blocked: switch.hard_blocked,
                                })
                                .collect(),
                        })
                        .collect(),
                    error: None,
                }
            }
            Err(error) => zyri_ipc::RadioStatus {
                available: false,
                wifi_bluetooth_separable: false,
                subsystems: Vec::new(),
                error: Some(error),
            },
        }
    }

    /// Adds the observed radio state to one running snapshot.
    pub(crate) fn overlay_radio(&self, snapshot: &mut NetworkState) {
        match self.radio.observed_config() {
            Ok(radio) => snapshot.radio = radio,
            Err(error) => {
                log::warn!(
                    target: "zyrid",
                    "failed to query rfkill state: {error}"
                );
                snapshot.radio = None;
            }
        }
    }

    /// Applies saved radio policy during daemon startup.
    pub(crate) fn apply_saved_radio_policy(&self) -> Result<(), Error> {
        let (_, desired) = self.show();
        let Some(radio) = desired
            .and_then(|state| state.radio)
            .filter(|radio| !radio.is_empty())
        else {
            if self.radio.inventory()?.switches.is_empty() {
                return Ok(());
            }
            return self
                .radio
                .apply(&RadioConfig::with_all(RadioPower::On))
                .map(|_| ());
        };
        self.radio.apply(&radio).map(|_| ())
    }

    /// Returns the reason Wi-Fi cannot currently be activated, when blocked.
    fn wifi_radio_blocked(
        &self,
        desired: &NetworkState,
    ) -> Result<Option<String>, Error> {
        if desired.radio.as_ref().and_then(RadioConfig::wifi_power)
            == Some(RadioPower::Off)
        {
            return Ok(Some("Wi-Fi radio is off".to_owned()));
        }
        let inventory = self.radio.inventory()?;
        let wlan = inventory
            .switches
            .iter()
            .filter(|switch| switch.subsystem == RadioSubsystem::Wifi)
            .collect::<Vec<_>>();
        if wlan.is_empty() || wlan.iter().any(|switch| !switch.blocked()) {
            return Ok(None);
        }
        if wlan.iter().all(|switch| switch.hard_blocked) {
            Ok(Some("Wi-Fi radio is hard-blocked by hardware".to_owned()))
        } else {
            Ok(Some("Wi-Fi radio is off".to_owned()))
        }
    }

    pub(crate) fn wifi_radio_allowed(
        &self,
        desired: &NetworkState,
    ) -> Result<bool, Error> {
        Ok(self.wifi_radio_blocked(desired)?.is_none())
    }

    fn wifi_radio_allowed_or_log(&self, desired: &NetworkState) -> bool {
        match self.wifi_radio_allowed(desired) {
            Ok(allowed) => allowed,
            Err(error) => {
                log::warn!(
                    target: "zyrid",
                    "failed to query rfkill for Wi-Fi reconciliation: {error}"
                );
                false
            }
        }
    }

    /// Rejects Wi-Fi activation while the radio is off or hard-blocked.
    pub(crate) fn ensure_wifi_radio_on(
        &self,
        desired: &NetworkState,
        context: ErrorContext,
    ) -> Result<(), Error> {
        if let Some(message) = self.wifi_radio_blocked(desired)? {
            return Err(Error::new(
                ErrorCode::Conflict,
                message,
                Retryability::AfterExternalChange,
            )
            .with_context(context));
        }
        Ok(())
    }

    /// Checks runtime radio policy and live rfkill before Wi-Fi activation.
    pub(crate) fn ensure_runtime_wifi_radio_on(
        &self,
        context: ErrorContext,
    ) -> Result<(), Error> {
        let (_, desired) = self.show();
        let desired = desired.unwrap_or_default();
        self.ensure_wifi_radio_on(&desired, context)
    }

    /// Starts a fresh association for an explicit Wi-Fi profile activation
    /// when the PHY is currently linked to a different SSID.
    fn reconnect_wifi_if_not_associated(
        &self,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconnect_if_not_associated(profile, ssid)
    }

    /// Updates the in-memory manual Wi-Fi activation set for profiles named
    /// by an explicit apply, up, or down request.
    ///
    /// The effective values come from the committed state so a partial apply
    /// that omits `auto-connect` still inherits the saved manual policy.
    fn sync_wifi_manual_activations(
        &self,
        profiles: &BTreeSet<String>,
        effective: &NetworkState,
    ) {
        let mut wifi = self
            .wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for profile_id in profiles {
            // `NetworkState::profile()` deliberately skips userspace
            // `wifi-cfg` profiles, so look through the raw interface list.
            let active = effective
                .interfaces
                .iter()
                .find(|profile| profile.profile_id() == profile_id)
                .is_some_and(|profile| {
                    profile.up()
                        && profile.wifi().is_some()
                        && profile
                            .base()
                            .auto_connect
                            .as_ref()
                            .is_some_and(InterfaceAutoConnect::is_manual)
                });
            wifi.set_manual_activation(profile_id, active);
        }
    }

    fn begin_explicit_wifi_connect(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .begin_explicit_connect(desired, snapshot, profile, ssid)
    }

    fn finish_explicit_wifi_connect(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let radio_enabled = self.wifi_radio_allowed_or_log(desired);
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish_explicit_connect(desired, snapshot, radio_enabled)
    }

    fn rollback_failed_wifi_connect(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        previous: Option<&NetworkState>,
        attempted: &NetworkState,
        snapshot: &NetworkState,
        persist_rollback: bool,
    ) {
        let rollback = wifi_connect_rollback_state(previous, attempted);
        let options = ApplyOptions {
            memory_only: !persist_rollback,
            ..ApplyOptions::default()
        };
        warn_on_error(
            "roll back failed Wi-Fi connect state",
            self.apply(context, &rollback, options),
        );
        let restore = previous.cloned().unwrap_or_default();
        warn_on_error(
            "restore Wi-Fi runtime policy",
            self.finish_explicit_wifi_connect(&restore, snapshot),
        );
    }

    /// Runs one explicit Wi-Fi connect on the caller's operation context.
    pub(crate) fn wifi_connect_direct(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        ssid: String,
        password: Option<String>,
        hidden: bool,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let (_, previous) = self.show();
        let mut desired = previous.clone().unwrap_or_default();
        self.ensure_wifi_radio_on(
            &desired,
            ErrorContext::default().with_operation("wifi_connect"),
        )?;
        // Runtime radio controls are memory-only; a later persistent Wi-Fi
        // profile apply must preserve the saved radio policy instead of
        // persisting the current runtime override.
        desired.radio = None;
        let profile = prepare_wifi_connect(
            &mut desired,
            snapshot,
            &ssid,
            password,
            hidden,
        )?;
        desired.validate()?;
        self.begin_explicit_wifi_connect(&desired, snapshot, &profile, &ssid)?;
        if let Err(error) = self.apply(
            context,
            &desired,
            ApplyOptions {
                memory_only: true,
                ..ApplyOptions::default()
            },
        ) {
            let previous = previous.unwrap_or_default();
            warn_on_error(
                "restore Wi-Fi runtime policy",
                self.finish_explicit_wifi_connect(&previous, snapshot),
            );
            return Err(error);
        }
        if let Err(error) = context.stage("connect") {
            self.rollback_failed_wifi_connect(
                context,
                previous.as_ref(),
                &desired,
                snapshot,
                false,
            );
            return Err(error);
        }
        if let Err(error) = self.wait_wifi_connected(context, &profile, &ssid) {
            self.rollback_failed_wifi_connect(
                context,
                previous.as_ref(),
                &desired,
                snapshot,
                false,
            );
            return Err(error);
        }
        if let Err(error) =
            self.finish_explicit_wifi_connect(&desired, snapshot)
        {
            self.rollback_failed_wifi_connect(
                context,
                previous.as_ref(),
                &desired,
                snapshot,
                false,
            );
            return Err(error);
        }
        if let Err(error) =
            self.apply(context, &desired, ApplyOptions::default())
        {
            self.rollback_failed_wifi_connect(
                context,
                previous.as_ref(),
                &desired,
                snapshot,
                true,
            );
            return Err(error);
        }
        self.wait_wifi_connected(context, &profile, &ssid)
    }

    fn wait_wifi_connected(
        &self,
        context: &dyn OperationContext,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        let mut settled_other: Option<(Instant, String)> = None;
        loop {
            context.check_active("wifi_connect")?;
            let (associated, error, linked) = {
                let wifi = self
                    .wifi
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    wifi.associated_ssid(profile, ssid),
                    wifi.connection_error(profile),
                    wifi.linked_ssid(profile),
                )
            };
            if associated {
                return Ok(());
            }
            if let Some(error) = error {
                return Err(error);
            }
            // A profile can fall back to another saved network while the
            // requested SSID is unreachable. Failing after a short grace
            // period keeps `up <unavailable SSID>` from burning the whole
            // task deadline when the phy settled on a different network.
            match linked {
                Some(other) => {
                    let first_seen = match &settled_other {
                        Some((since, previous)) if *previous == other => *since,
                        _ => {
                            let now = Instant::now();
                            settled_other = Some((now, other.clone()));
                            now
                        }
                    };
                    if first_seen.elapsed() >= Duration::from_secs(3) {
                        return Err(Self::wifi_associated_elsewhere_error(
                            profile, &other, ssid,
                        ));
                    }
                }
                None => settled_other = None,
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Builds the error returned when an explicit Wi-Fi activation settled
    /// on another configured SSID.
    fn wifi_associated_elsewhere_error(
        profile: &str,
        other: &str,
        ssid: &str,
    ) -> Error {
        Error::new(
            ErrorCode::Conflict,
            format!(
                "Wi-Fi profile {profile:?} is associated with {other:?} while \
                 waiting for {ssid:?}"
            ),
            Retryability::AfterExternalChange,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("wifi_connect")
                .with_profile(profile),
        )
    }

    /// Applies the saved `wifi-cfg` layer-3 intent after the Wi-Fi link
    /// associates.
    ///
    /// The saved document keeps the address on the userspace profile. The
    /// event path finds the saved profile matching the connected SSID and
    /// applies a memory-only state carrying that intent on the observed
    /// `wifi-phy`. This is the counterpart of nipart's link-up event flow.
    fn reconcile_wifi_l3(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let (revision, runtime_desired) = self.show();
        let (_, saved) = self.show_saved();
        let Some(saved) = saved else {
            self.wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            self.wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            return Ok(());
        };

        let mut source = saved.clone();
        for cfg in saved.interfaces.wifi_profiles() {
            if !cfg.up() {
                continue;
            }
            if runtime_desired
                .as_ref()
                .and_then(|desired| {
                    desired.interfaces.wifi_cfg(cfg.profile_id())
                })
                .is_some_and(|runtime| !runtime.up())
            {
                continue;
            }
            let Some(link) = connected_wifi_link(cfg, snapshot) else {
                continue;
            };
            let Some(source_cfg) =
                source.interfaces.wifi_cfg(cfg.profile_id()).cloned()
            else {
                continue;
            };
            let mut source_cfg = source_cfg;
            if let Interface::WifiCfg(cfg) = &mut source_cfg
                && let Some(wifi) = cfg.wifi.as_mut()
            {
                wifi.base_iface = Some(link.profile_id().to_owned());
            }
            let index = source
                .interfaces
                .iter()
                .position(|interface| {
                    interface.iface_type() == InterfaceType::WifiCfg
                        && interface.profile_id() == cfg.profile_id()
                })
                .expect("saved wifi-cfg profile");
            source.interfaces.as_mut_slice()[index] = source_cfg;
        }
        source.bind_wifi_profiles(Some(snapshot));

        let now = Instant::now();
        let managed =
            managed_wifi_phys(&source, runtime_desired.as_ref(), snapshot);
        let decision = {
            let mut runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            update_wifi_link_runtime(&managed, &mut runtime, now)
        };
        self.schedule_wifi_runtime_wakes(to_switch, revision);
        let purge_links = decision.purge_links;
        let disconnected_purge_links = decision.disconnected_links;
        let l3_blocked_links = decision.l3_blocked_links;
        let l3_backoff_links = {
            let runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            managed
                .iter()
                .filter_map(|phy| {
                    runtime.get(&phy.link).and_then(|state| {
                        state
                            .l3_retry_deadline
                            .filter(|deadline| now < *deadline)
                            .map(|_| phy.link)
                    })
                })
                .collect::<BTreeSet<_>>()
        };
        let purge_state = (!purge_links.is_empty()).then(|| {
            wifi_phy_purge_state(
                &managed,
                &purge_links,
                snapshot,
                source.version,
            )
        });
        source.project_connected_wifi_profiles(snapshot);

        let mut state = NetworkState::empty();
        state.version = source.version;
        state.description.clone_from(&source.description);
        let mut selected_profiles = BTreeSet::new();
        let mut current = Vec::new();
        for cfg in source.interfaces.iter().filter(|interface| {
            matches!(interface, Interface::WifiCfg(_) | Interface::WifiPhy(_))
                && interface.wifi().is_some()
        }) {
            if !cfg.up() {
                continue;
            }
            let Some(wifi) = cfg.wifi() else {
                continue;
            };
            let Some(link) = connected_wifi_link(cfg, snapshot) else {
                continue;
            };
            if l3_blocked_links.contains(&link.link_id())
                || l3_backoff_links.contains(&link.link_id())
            {
                continue;
            }
            let phy = if cfg.iface_type() == InterfaceType::WifiPhy {
                // A `wifi-phy` with its own Wi-Fi login information also owns
                // its layer-3 configuration.
                cfg.clone()
            } else {
                let Some(base) = wifi.base_iface.as_deref() else {
                    continue;
                };
                let Some(phy) = source.profile(base) else {
                    continue;
                };
                phy.clone()
            };
            let routes = source
                .routes
                .config
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|route| route_targets_wifi_cfg(route, cfg))
                .cloned()
                .collect::<Vec<_>>();
            let rules = source
                .route_rules
                .as_ref()
                .and_then(|rules| rules.config.as_deref())
                .unwrap_or_default()
                .iter()
                .filter(|rule| rule_targets_wifi_cfg(rule, cfg))
                .cloned()
                .collect::<Vec<_>>();
            if cfg.base().ipv4.is_none()
                && cfg.base().ipv6.is_none()
                && routes.is_empty()
                && rules.is_empty()
            {
                continue;
            }
            current.push((
                link.link_id(),
                wifi.ssid.clone(),
                wifi_l3_signature(cfg, &routes, &rules),
            ));
            if selected_profiles.insert(cfg.profile_id().to_owned()) {
                state.interfaces.push(cfg.clone());
            }
            if selected_profiles.insert(phy.profile_id().to_owned()) {
                state.interfaces.push(phy.clone());
            }
            if !routes.is_empty() {
                state.routes.config.get_or_insert_default().extend(routes);
            }
            if !rules.is_empty() {
                let section = state.route_rules.get_or_insert(RouteRules {
                    running: None,
                    config: None,
                });
                section.config.get_or_insert_default().extend(rules);
            }
        }

        if !purge_links.is_empty() {
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in &purge_links {
                attempts.remove(link);
            }
        }
        let pending = {
            let attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            current
                .iter()
                .filter(|(link, ssid, signature)| {
                    !attempts.get(link).is_some_and(|attempt| {
                        attempt.ssid == *ssid && attempt.signature == *signature
                    })
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        let reapply_after_purge = {
            let runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.iter().any(|(link, _, _)| {
                runtime
                    .get(link)
                    .is_some_and(|state| state.needs_l3_reapply)
            })
        };
        let apply_l3 =
            !pending.is_empty() && (explicitly_applied || reapply_after_purge);
        if purge_links.is_empty() && !apply_l3 {
            return Ok(());
        }
        if apply_l3 {
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (link, ssid, signature) in &current {
                attempts.insert(
                    *link,
                    WifiL3Attempt {
                        ssid: ssid.clone(),
                        signature: *signature,
                    },
                );
            }
        }

        let service = Arc::clone(self);
        let keys = if apply_l3 { current } else { Vec::new() };
        let keys_for_cleanup = keys.clone();
        let keys_for_purge_failure = keys.clone();
        let managed_for_operation = managed.clone();
        let purge_links_for_operation = purge_links.clone();
        let purge_links_for_cleanup = purge_links.clone();
        let disconnected_for_operation = disconnected_purge_links;
        let l3_state = apply_l3.then_some(state);
        let to_switch = to_switch.clone();
        let revision_for_reconcile = revision;
        tokio::task::spawn_blocking(move || {
            let context = crate::operation::OperationHandle::new(
                crate::operation::next_operation_id(),
                TaskId::new(),
                revision_for_reconcile,
                Instant::now() + Duration::from_secs(30),
                to_switch.clone(),
            );
            let result = (|| -> Result<(), Error> {
                let mut purged_links = BTreeSet::new();
                if let Some(purge_state) = purge_state {
                    if let Err(error) = service
                        .apply_preserving_interface_order(
                            &context,
                            &purge_state,
                            ApplyOptions {
                                memory_only: true,
                                ..ApplyOptions::default()
                            },
                            false,
                            false,
                        )
                    {
                        cleanup_wifi_purge_failure(
                            &service,
                            &purge_links_for_operation,
                            &keys_for_purge_failure,
                        );
                        return Err(error);
                    }
                    let snapshot = match service.fresh(context.deadline()) {
                        Ok(snapshot) => snapshot,
                        Err(error) => {
                            cleanup_wifi_purge_failure(
                                &service,
                                &purge_links_for_operation,
                                &keys_for_purge_failure,
                            );
                            return Err(error);
                        }
                    };
                    let address_plan = wifi_phy_address_purge_plan(
                        &managed_for_operation,
                        &purge_links_for_operation,
                        &snapshot,
                    );
                    if !address_plan.is_empty() {
                        let adapter = HostAdapter {
                            observation: &service.observation,
                            executor: &service.executor,
                        };
                        let hooks = OperationHooks { context: &context };
                        if let Err(error) = execute_plan_without_verify(
                            &address_plan,
                            &adapter,
                            &service.leases,
                            &hooks,
                            || Ok(()),
                        ) {
                            cleanup_wifi_purge_failure(
                                &service,
                                &purge_links_for_operation,
                                &keys_for_purge_failure,
                            );
                            return Err(error);
                        }
                    }
                    purged_links
                        .extend(purge_links_for_operation.iter().copied());
                }

                let mut restore_links = keys
                    .iter()
                    .map(|(link, _, _)| *link)
                    .collect::<BTreeSet<_>>();
                restore_links.extend(purged_links);

                let l3_result = if let Some(l3_state) = l3_state {
                    service.apply_preserving_interface_order(
                        &context,
                        &l3_state,
                        ApplyOptions {
                            memory_only: true,
                            ..ApplyOptions::default()
                        },
                        true,
                        true,
                    )
                } else {
                    Ok(())
                };
                let restore_result =
                    service.restore_dhcp_leases(&context, &restore_links);
                let result = match (l3_result, restore_result) {
                    (Ok(()), Ok(())) => Ok(()),
                    (Err(error), Ok(())) => Err(error),
                    (Ok(()), Err(error)) => Err(error),
                    (Err(error), Err(restore_error)) => {
                        log::warn!(
                            target: "zyrid",
                            "Wi-Fi layer-3 restoration failed ({error}) and \
                             DHCP lease restoration also failed: \
                             {restore_error}"
                        );
                        Err(error)
                    }
                };

                {
                    let mut runtime = service
                        .wifi_links
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for link in &purge_links_for_operation {
                        if let Some(state) = runtime.get_mut(link) {
                            state.purge_in_flight = false;
                            if result.is_ok() {
                                state.needs_purge = false;
                                state.needs_l3_reapply = true;
                                state.purge_deadline = None;
                                if disconnected_for_operation.contains(link) {
                                    state.last_ssid = None;
                                }
                            } else {
                                state.purge_timer_scheduled = false;
                                state.purge_deadline = Some(
                                    Instant::now()
                                        + WIFI_DISCONNECT_PURGE_GRACE,
                                );
                            }
                        }
                    }
                }

                let mut attempts = service
                    .wifi_l3
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let retry_after_delay =
                    result.as_ref().err().is_some_and(|error| {
                        error.retryability() == Retryability::AfterDelay
                    });
                let mut reapply = result.is_ok().then(|| {
                    service
                        .wifi_links
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                });
                for (link, ssid, signature) in keys {
                    if result.is_ok() {
                        attempts
                            .insert(link, WifiL3Attempt { ssid, signature });
                        if let Some(runtime) = reapply.as_mut()
                            && let Some(state) = runtime.get_mut(&link)
                        {
                            state.needs_l3_reapply = false;
                            state.l3_retry_deadline = None;
                            state.l3_retry_timer_scheduled = false;
                        }
                    } else {
                        if attempts.get(&link).is_some_and(|attempt| {
                            attempt.ssid == ssid
                                && attempt.signature == signature
                        }) {
                            attempts.remove(&link);
                        }
                        let mut runtime = service
                            .wifi_links
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(state) = runtime.get_mut(&link) {
                            state.l3_retry_deadline =
                                retry_after_delay.then(|| {
                                    Instant::now() + WIFI_DISCONNECT_PURGE_GRACE
                                });
                            state.l3_retry_timer_scheduled = false;
                        }
                    }
                }
                result
            })();
            to_switch.notify_observation(revision_for_reconcile);
            result
        });
        let started: Result<(), Error> = Ok(());
        if started.is_err() {
            let mut runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in &purge_links_for_cleanup {
                if let Some(state) = runtime.get_mut(link) {
                    state.purge_in_flight = false;
                }
            }
            drop(runtime);
            let mut attempts = self
                .wifi_l3
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (link, ssid, signature) in keys_for_cleanup {
                if attempts.get(&link).is_some_and(|attempt| {
                    attempt.ssid == ssid && attempt.signature == signature
                }) {
                    attempts.remove(&link);
                }
            }
        }
        started.map(|_| ())
    }

    fn schedule_wifi_runtime_wakes(
        self: &Arc<Self>,
        to_switch: &EventSender,
        revision: u64,
    ) {
        let now = Instant::now();
        let mut timers = Vec::new();
        {
            let mut runtime = self
                .wifi_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (link, state) in runtime.iter_mut() {
                if let Some(deadline) = state.purge_deadline
                    && !state.purge_timer_scheduled
                {
                    state.purge_timer_scheduled = true;
                    timers.push((
                        *link,
                        true,
                        deadline,
                        deadline.saturating_duration_since(now),
                    ));
                }
                if let Some(deadline) = state.l3_retry_deadline
                    && !state.l3_retry_timer_scheduled
                {
                    state.l3_retry_timer_scheduled = true;
                    timers.push((
                        *link,
                        false,
                        deadline,
                        deadline.saturating_duration_since(now),
                    ));
                }
            }
        }
        for (link, purge, deadline, delay) in timers {
            let service = Arc::clone(self);
            let to_switch = to_switch.clone();
            let name = format!("zyri-wifi-wake-{link}");
            if let Err(error) =
                thread::Builder::new().name(name).spawn(move || {
                    thread::sleep(delay.max(Duration::from_millis(1)));
                    {
                        let mut runtime = service
                            .wifi_links
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(state) = runtime.get_mut(&link) {
                            if purge && state.purge_deadline == Some(deadline) {
                                state.purge_timer_scheduled = false;
                            } else if !purge
                                && state.l3_retry_deadline == Some(deadline)
                            {
                                state.l3_retry_timer_scheduled = false;
                            }
                        }
                    }
                    to_switch.notify_observation(revision);
                })
            {
                log::warn!(
                    target: "zyrid",
                    "failed to schedule Wi-Fi runtime wake for link {link}: \
                     {error}"
                );
                if let Some(state) = self
                    .wifi_links
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&link)
                {
                    if purge {
                        state.purge_timer_scheduled = false;
                    } else {
                        state.l3_retry_timer_scheduled = false;
                    }
                }
            }
        }
    }

    fn reconcile_wifi_desired(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        let radio_enabled = self.wifi_radio_allowed(desired)?;
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reconcile(desired, snapshot, false, radio_enabled)
    }

    fn wifi_l3_status(
        &self,
        profile: &Interface,
        link: &Interface,
        snapshot: &NetworkState,
    ) -> (bool, Option<Error>) {
        let link_id = link.link_id();
        let static_ready = profile.addresses().iter().all(|expected| {
            snapshot.interface_has_address(
                link_id,
                expected.address,
                expected.prefix_len,
            )
        });
        if !static_ready {
            return (false, None);
        }
        if profile.dhcp4().is_none() {
            return (true, None);
        }
        let runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(session) = runtime.sessions.get(profile.profile_id()) else {
            return (false, None);
        };
        if matches!(
            session.state,
            zyri_ipc::Dhcp4SessionState::Failed
                | zyri_ipc::Dhcp4SessionState::RetryWait
        ) && let Some(error) = session.error.clone()
        {
            return (false, Some(error));
        }
        let Some(lease) = session.lease.as_ref() else {
            return (false, None);
        };
        let address_present = snapshot.interface_has_address(
            link_id,
            lease.address.address,
            lease.address.prefix_len,
        );
        (address_present, None)
    }

    pub(crate) fn shutdown_wifi(&self) {
        self.wifi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shutdown();
    }

    /// Reconciles kernel state left behind by an interrupted apply.
    pub(crate) fn recover_pending_transactions(&self) -> Result<(), Error> {
        let pending = self.persistence.pending_transactions()?;
        if pending.is_empty() {
            return Ok(());
        }
        let (revision, desired) = self.show();
        let current = desired.clone().unwrap_or_else(NetworkState::empty);
        for transaction in pending {
            if desired.as_ref() == Some(&transaction.target) {
                self.finish_pending_transaction(&transaction)?;
                continue;
            }
            let observed =
                self.fresh(Instant::now() + Duration::from_secs(5))?;
            let plan = match plan_apply(
                &current,
                Some(&transaction.target),
                &observed,
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    if self.persistence.policy()
                        == zyri_ipc::RestorePolicy::FailClosed
                    {
                        return Err(error);
                    }
                    self.persistence.mark_recovery_error(error);
                    continue;
                }
            };
            let mut failed = None;
            for resource in plan.resources {
                let resource_plan = Plan {
                    resources: vec![resource],
                };
                let hooks =
                    SimpleHooks::new(Instant::now() + Duration::from_secs(5));
                if let Err(error) = execute_plan(
                    &resource_plan,
                    &HostAdapter {
                        observation: &self.observation,
                        executor: &self.executor,
                    },
                    &self.leases,
                    &hooks,
                    || self.commit_activation(revision),
                ) {
                    failed = Some(error);
                    break;
                }
            }
            if let Some(error) = failed {
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::FailClosed
                {
                    return Err(error);
                }
                self.persistence.mark_recovery_error(error);
                continue;
            }
            self.finish_pending_transaction(&transaction)?;
        }
        Ok(())
    }

    fn finish_pending_transaction(
        &self,
        transaction: &PendingTransaction,
    ) -> Result<(), Error> {
        match self.persistence.finish_recovered_transaction(transaction) {
            Ok(()) => Ok(()),
            Err(error)
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::Degraded =>
            {
                self.persistence.mark_recovery_error(error);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn reconcile_boot_activation(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            self.boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_virtuals
                .clear();
            return Ok(());
        };
        let boot_desired = boot_desired_state(&desired);
        self.reconcile_boot_activation_with_boot_desired(
            snapshot,
            revision,
            &desired,
            &boot_desired,
            to_switch,
        )
    }

    fn reconcile_boot_activation_with_boot_desired(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        revision: u64,
        desired: &NetworkState,
        boot_desired: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let selection = match select_boot_non_nic_state(boot_desired, snapshot)
        {
            Ok(selection) => Some(selection),
            Err(error) => {
                self.record_boot_error(BOOT_NON_NIC_RESOURCE.to_owned(), error);
                None
            }
        };
        self.reconcile_admin_state(snapshot, revision);
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        if !explicitly_applied
            && let Some(selection) = selection.as_ref()
            && let Err(error) = self.reconcile_pending_boot_virtuals(
                revision, selection, snapshot, to_switch,
            )
        {
            self.record_boot_error(BOOT_NON_NIC_RESOURCE.to_owned(), error);
        }
        let wifi_allowed = self.wifi_radio_allowed_or_log(desired);
        self.reconcile_boot_activation_for(
            to_switch,
            BootActivationView {
                snapshot,
                revision,
                desired,
                boot_desired,
                selection: selection.as_ref(),
                explicitly_applied,
                wifi_allowed,
            },
        )
    }

    /// Sends the boot admin-up request for eligible physical profiles.
    ///
    /// Eligibility is exactly the saved profile's `state: up` plus
    /// `auto-connect: true` (including the omitted default). Manual, down,
    /// ignore and unmanaged links are not touched here.
    fn boot_admin_up_physical(
        &self,
        desired: &NetworkState,
        observed: &NetworkState,
        deadline: Instant,
    ) {
        for profile in physical_admin_up_profiles(desired) {
            let Ok(link) = resolve_profile(profile, observed) else {
                continue;
            };
            let operation = NetworkOperation::SetAdminState {
                link: link.id,
                up: true,
            };
            if let Err(error) = self.executor.execute(&operation, deadline) {
                self.record_boot_error(profile.profile_id().to_owned(), error);
            }
        }
    }

    /// Registers one-shot link-up waits for eligible physical profiles.
    ///
    /// This is boot step 3. The monitor checks the current link predicate
    /// immediately, so an already-up link completes without waiting for a
    /// later carrier transition. It runs again on later reconciliations so a
    /// saved physical profile added by an apply also wakes the observer when
    /// its device appears.
    ///
    /// Bare `wifi-phy` profiles are included: their layer-3 restore waits for
    /// association, but their link appearance still has to wake the daemon so
    /// the requested kernel rename and admin-up can run before shuli starts.
    pub(crate) fn register_link_waits(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) {
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return;
        };
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.link_waits.retain(|_, (registered_revision, _)| {
            *registered_revision == revision
        });
        for profile in physical_admin_up_profiles(&desired) {
            let profile_id = profile.profile_id().to_owned();
            if boot.link_waits.contains_key(&profile_id) {
                continue;
            }
            let Ok(selector) = profile.selector() else {
                continue;
            };
            let task_id = TaskId::new();
            to_switch.wait_link_up(task_id, revision, selector, None);
            boot.link_waits.insert(profile_id, (revision, task_id));
        }
    }

    /// Performs the one startup non-NIC apply that creates saved virtual
    /// profiles before physical link activation begins.
    pub(crate) fn reconcile_initial_boot_activation(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return Ok(());
        };
        let explicitly_applied = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .explicitly_applied_revision
            == Some(revision);
        let boot_desired = boot_desired_state(&desired);
        let mut observed = snapshot.clone();
        if !explicitly_applied {
            let deadline = Instant::now()
                + Duration::from_millis(BOOT_OPERATION_DEADLINE_MS);
            self.boot_admin_up_physical(&desired, &observed, deadline);
            if let Ok(fresh) = self.fresh(deadline) {
                observed = fresh;
            }
            match select_boot_non_nic_state(&boot_desired, &observed) {
                Ok(selection) => {
                    self.set_pending_boot_virtuals(&selection);
                    if !selection.state.is_empty() {
                        let hooks = SimpleHooks::new(
                            Instant::now()
                                + Duration::from_millis(
                                    BOOT_OPERATION_DEADLINE_MS,
                                ),
                        );
                        match self.apply_boot_non_nic_state(
                            &hooks,
                            revision,
                            &selection,
                            observed.clone(),
                        ) {
                            Ok(fresh) => {
                                observed = fresh;
                                self.mark_boot_virtuals_handled(
                                    revision, &selection, &observed,
                                );
                                self.boot
                                    .lock()
                                    .unwrap_or_else(
                                        std::sync::PoisonError::into_inner,
                                    )
                                    .errors
                                    .remove(BOOT_NON_NIC_RESOURCE);
                            }
                            Err(error) => {
                                self.record_boot_error(
                                    BOOT_NON_NIC_RESOURCE.to_owned(),
                                    error,
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    self.record_boot_error(
                        BOOT_NON_NIC_RESOURCE.to_owned(),
                        error,
                    );
                }
            }
        }
        self.reconcile_boot_activation_with_boot_desired(
            &observed,
            revision,
            &desired,
            &boot_desired,
            to_switch,
        )
    }

    /// Restores only the kernel link attributes of a bare Wi-Fi PHY.
    ///
    /// A bare `wifi-phy` has no layer-3 policy of its own. Layer-3 is owned
    /// by a matching `wifi-cfg` and applied by the association event, but the
    /// requested kernel rename and admin-up must still happen before shuli
    /// can start on the final interface name. Keeping this separate from
    /// `plan_profile_restore` prevents boot from duplicating the projected
    /// `wifi-cfg` layer-3 work.
    #[allow(clippy::too_many_arguments)]
    fn reconcile_bare_wifi_phy_link(
        self: &Arc<Self>,
        profile: &Interface,
        readiness: &zyri::ProfileBootObservation,
        desired: &NetworkState,
        snapshot: &NetworkState,
        revision: u64,
        explicitly_applied: bool,
        to_switch: &EventSender,
    ) {
        let link_key = readiness.link.map(ResourceLeaseKey::Link);
        if explicitly_applied
            || readiness.state != zyri::ProfileBootState::Ready
            || !profile.up()
            || !profile.auto_connect()
        {
            if let Some(key) = link_key {
                self.clear_boot_retries(key, revision);
            }
            self.boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .errors
                .remove(profile.profile_id());
            return;
        }
        let Some(lease) = link_key else {
            return;
        };
        if !self.boot_attempt_needed(lease, revision, 0) {
            return;
        }
        match plan_link_restore(desired, snapshot, profile.profile_id()) {
            Ok(plan) if plan.is_empty() => {
                self.mark_boot_resource_handled(lease, revision, 0);
                self.boot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .errors
                    .remove(profile.profile_id());
            }
            Ok(plan) => {
                for resource in plan.resources {
                    let lease = resource.lease;
                    if let Err(error) = self.start_boot_resource(
                        revision,
                        Plan {
                            resources: vec![resource],
                        },
                        BootResourceMetadata {
                            lease,
                            resource_name: profile.profile_id().to_owned(),
                            generation: 0,
                            active_after_success: false,
                            carrier_ready: false,
                        },
                        to_switch,
                    ) {
                        self.record_boot_error(
                            profile.profile_id().to_owned(),
                            error,
                        );
                    }
                }
            }
            Err(error) => {
                self.record_boot_error(profile.profile_id().to_owned(), error);
            }
        }
    }

    fn reconcile_boot_activation_for(
        self: &Arc<Self>,
        to_switch: &EventSender,
        view: BootActivationView<'_>,
    ) -> Result<(), Error> {
        let BootActivationView {
            snapshot,
            revision,
            desired,
            boot_desired,
            selection,
            explicitly_applied,
            wifi_allowed,
        } = view;
        let mut statuses = Vec::with_capacity(desired.profiles().count());
        let mut active_rule_profiles = BTreeSet::new();
        let mut ordered_profiles =
            desired.profiles().enumerate().collect::<Vec<_>>();
        ordered_profiles.sort_by_key(|(index, profile)| {
            let priority = boot_desired
                .profile(profile.profile_id())
                .and_then(|profile| profile.base().up_priority)
                .unwrap_or(u32::MAX);
            (priority, *index)
        });
        for (_, profile) in ordered_profiles {
            let readiness = classify_profile(profile, snapshot);
            if profile.is_bare_wifi_phy() {
                if wifi_allowed {
                    self.reconcile_bare_wifi_phy_link(
                        profile,
                        &readiness,
                        desired,
                        snapshot,
                        revision,
                        explicitly_applied,
                        to_switch,
                    );
                }
                continue;
            }
            let wifi_profile = matches!(
                profile.iface_type(),
                InterfaceType::WifiPhy | InterfaceType::WifiCfg
            );
            if readiness.state == zyri::ProfileBootState::Ready {
                let carrier = readiness
                    .link
                    .and_then(|link| snapshot.interface_carrier(link))
                    .unwrap_or(false);
                let l3_authorized = readiness.link.is_none_or(|link| {
                    snapshot.interface_by_id(link).is_none_or(|link| {
                        link.iface_type() != InterfaceType::WifiPhy
                            || link.wifi().and_then(|wifi| wifi.state)
                                == Some(zyri::WifiState::Completed)
                    })
                });
                // Wi-Fi layer-3 work is only authorized after shuli reports
                // a completed association. Starting the link-only restore
                // before that point marks the link as attempted and can leave
                // a saved static profile waiting forever without an address.
                let waiting_wifi = profile.iface_type()
                    == InterfaceType::WifiPhy
                    && profile.auto_connect()
                    && (!carrier || !l3_authorized);
                let auto_active = profile.up()
                    && boot_desired.profile(profile.profile_id()).is_some()
                    && profile.auto_connect()
                    && carrier
                    && l3_authorized
                    && (!wifi_profile || wifi_allowed);
                if auto_active {
                    active_rule_profiles
                        .insert(profile.profile_id().to_owned());
                }
                let active_after_success = auto_active;
                // Link-level boot work (including MAC-address renames) must
                // still run before association. Use a distinct generation for
                // the later layer-3 phase so a completed link-only attempt
                // cannot suppress the address and route restore.
                let generation = u64::from(!waiting_wifi);
                let attempt_needed = readiness.link.is_some_and(|link| {
                    self.boot_attempt_needed(
                        ResourceLeaseKey::Link(link),
                        revision,
                        generation,
                    )
                });
                if !explicitly_applied
                    && attempt_needed
                    && boot_desired.profile(profile.profile_id()).is_some()
                    && profile.up()
                    && profile.auto_connect()
                    && (!wifi_profile || wifi_allowed)
                {
                    match plan_profile_restore(
                        boot_desired,
                        snapshot,
                        profile.profile_id(),
                    ) {
                        Ok(plan) => {
                            if plan.resources.is_empty() {
                                if let Some(link) = readiness.link {
                                    let lease = ResourceLeaseKey::Link(link);
                                    self.mark_boot_resource_handled(
                                        lease, revision, generation,
                                    );
                                    if generation == 1 {
                                        self.mark_boot_resource_handled(
                                            lease, revision, 0,
                                        );
                                    }
                                    if carrier && l3_authorized {
                                        self.activation
                                            .lock()
                                            .unwrap_or_else(
                                                std::sync::PoisonError::into_inner,
                                            )
                                            .mark_attempted(link, revision);
                                    }
                                }
                                self.boot
                                    .lock()
                                    .unwrap_or_else(
                                        std::sync::PoisonError::into_inner,
                                    )
                                    .errors
                                    .remove(profile.profile_id());
                            }
                            for resource in plan.resources {
                                let lease = resource.lease;
                                let result = self.start_boot_resource(
                                    revision,
                                    Plan {
                                        resources: vec![resource],
                                    },
                                    BootResourceMetadata {
                                        lease,
                                        resource_name: profile
                                            .profile_id()
                                            .to_owned(),
                                        generation,
                                        active_after_success,
                                        carrier_ready: carrier && l3_authorized,
                                    },
                                    to_switch,
                                );
                                match result {
                                    Ok(()) if generation == 1 => {
                                        if let Some(link) = readiness.link {
                                            // Generation 1 supersedes the
                                            // link-only generation 0 phase.
                                            self.mark_boot_resource_handled(
                                                ResourceLeaseKey::Link(link),
                                                revision,
                                                0,
                                            );
                                        }
                                    }
                                    Ok(()) => {}
                                    Err(error) => {
                                        self.record_boot_error(
                                            profile.profile_id().to_owned(),
                                            error,
                                        );
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            if let Some(link) = readiness.link {
                                self.clear_boot_retries(
                                    ResourceLeaseKey::Link(link),
                                    revision,
                                );
                            }
                            self.record_boot_error(
                                profile.profile_id().to_owned(),
                                error,
                            );
                        }
                    }
                }
            }
            statuses.push(boot_status(
                profile,
                readiness.state,
                readiness.link,
                readiness.link_name,
            ));
        }
        let rules_generation = boot_rules_generation(&active_rule_profiles);

        if !explicitly_applied
            && let Some(selection) = selection
            && self.boot_lease_activation_needed(
                ResourceLeaseKey::GlobalRules,
                revision,
            )
        {
            match plan_boot_rules(
                &selection.state,
                snapshot,
                &active_rule_profiles,
            ) {
                Ok(plan) => {
                    if plan.resources.is_empty() {
                        self.mark_boot_resource_handled(
                            ResourceLeaseKey::GlobalRules,
                            revision,
                            rules_generation,
                        );
                        self.boot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .errors
                            .remove("routing rules");
                    }
                    for resource in plan.resources {
                        let lease = resource.lease;
                        if let Err(error) = self.start_boot_resource(
                            revision,
                            Plan {
                                resources: vec![resource],
                            },
                            BootResourceMetadata {
                                lease,
                                resource_name: "routing rules".to_owned(),
                                generation: rules_generation,
                                active_after_success: false,
                                carrier_ready: false,
                            },
                            to_switch,
                        ) {
                            self.record_boot_error(
                                "routing rules".to_owned(),
                                error,
                            );
                        }
                    }
                }
                Err(error) => {
                    self.clear_boot_retries(
                        ResourceLeaseKey::GlobalRules,
                        revision,
                    );
                    self.record_boot_error("routing rules".to_owned(), error);
                }
            }
        }

        if !explicitly_applied
            && self.boot_lease_activation_needed(
                ResourceLeaseKey::GlobalRoutes,
                revision,
            )
        {
            match plan_boot_routes(boot_desired, snapshot) {
                Ok(plan) => {
                    if plan.resources.is_empty() {
                        self.mark_boot_resource_handled(
                            ResourceLeaseKey::GlobalRoutes,
                            revision,
                            rules_generation,
                        );
                        self.boot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .errors
                            .remove("routing routes");
                    }
                    for resource in plan.resources {
                        let lease = resource.lease;
                        if let Err(error) = self.start_boot_resource(
                            revision,
                            Plan {
                                resources: vec![resource],
                            },
                            BootResourceMetadata {
                                lease,
                                resource_name: "routing routes".to_owned(),
                                generation: rules_generation,
                                active_after_success: false,
                                carrier_ready: false,
                            },
                            to_switch,
                        ) {
                            self.record_boot_error(
                                "routing routes".to_owned(),
                                error,
                            );
                        }
                    }
                }
                Err(error) => {
                    self.clear_boot_retries(
                        ResourceLeaseKey::GlobalRoutes,
                        revision,
                    );
                    self.record_boot_error("routing routes".to_owned(), error);
                }
            }
        }

        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut explicitly_applied_links = BTreeSet::new();
        for status in &statuses {
            if status.state != BootActivationState::Ready {
                boot.errors.remove(&status.profile);
            }
        }
        if explicitly_applied {
            for status in &statuses {
                if let Some(link) = status.link
                    && status.state == BootActivationState::Ready
                {
                    boot.attempted.insert((
                        ResourceLeaseKey::Link(link),
                        revision,
                        0,
                    ));
                    boot.attempted.insert((
                        ResourceLeaseKey::Link(link),
                        revision,
                        1,
                    ));
                    let l3_ready =
                        snapshot.interface_by_id(link).is_some_and(|link| {
                            desired.profile(&status.profile).is_some_and(
                                |profile| {
                                    profile.kind().ok()
                                        != Some(InterfaceKind::Wifi)
                                        || link
                                            .wifi()
                                            .and_then(|wifi| wifi.state)
                                            == Some(zyri::WifiState::Completed)
                                },
                            )
                        });
                    if snapshot.interface_carrier(link).unwrap_or(false)
                        && l3_ready
                        && desired.profile(&status.profile).is_some_and(
                            |profile| profile.up() && profile.auto_connect(),
                        )
                    {
                        explicitly_applied_links.insert(link);
                    }
                }
            }
            boot.attempted.insert((
                ResourceLeaseKey::GlobalRules,
                revision,
                rules_generation,
            ));
            boot.attempted.insert((
                ResourceLeaseKey::GlobalRoutes,
                revision,
                rules_generation,
            ));
            boot.explicitly_applied_revision = None;
        }
        for status in &mut statuses {
            let key = status.link.map(ResourceLeaseKey::Link);
            if let Some(error) = boot.errors.get(&status.profile) {
                status.state = BootActivationState::Failed;
                status.error = Some(error.clone());
            } else if key.is_some_and(|key| boot.active.contains(&key)) {
                status.state = BootActivationState::Applying;
            } else if status.state == BootActivationState::Ready
                && boot_desired.profile(&status.profile).is_some()
                && desired
                    .profile(&status.profile)
                    .is_some_and(|profile| profile.up())
                && desired
                    .profile(&status.profile)
                    .is_some_and(|profile| profile.auto_connect())
                && status.link.is_none_or(|link| {
                    !snapshot.interface_carrier(link).unwrap_or(false)
                        || (desired.profile(&status.profile).is_some_and(
                            |profile| {
                                profile.iface_type() == InterfaceType::WifiPhy
                            },
                        ) && !snapshot.interface_by_id(link).is_some_and(
                            |link| {
                                link.wifi().and_then(|wifi| wifi.state)
                                    == Some(zyri::WifiState::Completed)
                            },
                        ))
                })
            {
                status.state = BootActivationState::WaitingCarrier;
            } else if key.is_some_and(|key| boot.active.contains(&key)) {
                status.state = BootActivationState::Active;
            }
        }
        boot.statuses = statuses;
        drop(boot);
        if !explicitly_applied_links.is_empty() {
            let mut activation = self
                .activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for link in explicitly_applied_links {
                activation.mark_attempted(link, revision);
            }
        }
        Ok(())
    }

    fn set_pending_boot_virtuals(&self, selection: &BootNonNicSelection) {
        self.boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending_virtuals = selection.pending_virtuals.clone();
    }

    fn apply_boot_non_nic_state<H>(
        &self,
        hooks: &H,
        revision: u64,
        selection: &BootNonNicSelection,
        observed: NetworkState,
    ) -> Result<NetworkState, Error>
    where
        H: TransactionHooks + ?Sized,
    {
        // Boot restoration mutates the same kernel resources as an explicit
        // apply. Serialize the whole boot transaction so background boot work
        // cannot race an apply's resource leases.
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A stale boot selection must not mutate the kernel after a newer
        // explicit apply has committed.
        self.commit_activation(revision)?;
        let mut compensation = Vec::new();
        let result = self
            .apply_boot_non_nic_phases(
                hooks,
                revision,
                selection,
                observed,
                &mut compensation,
            )
            .and_then(|observed| {
                self.commit_activation(revision)?;
                Ok(observed)
            });
        match result {
            Ok(observed) => Ok(observed),
            Err(error) => {
                if let Err(compensation_error) =
                    self.compensate_boot_plans(hooks, &compensation)
                {
                    return Err(Error::new(
                        ErrorCode::StateCorrupt,
                        "boot virtual transaction failed and compensation \
                         also failed",
                        Retryability::AfterExternalChange,
                    )
                    .with_cause(ErrorCause::new(format!(
                        "transaction error: {error}; compensation error: \
                         {compensation_error}"
                    ))));
                }
                Err(error)
            }
        }
    }

    fn apply_boot_non_nic_phases<H>(
        &self,
        hooks: &H,
        revision: u64,
        selection: &BootNonNicSelection,
        mut observed: NetworkState,
        compensation: &mut Vec<Plan>,
    ) -> Result<NetworkState, Error>
    where
        H: TransactionHooks + ?Sized,
    {
        let link_plan =
            plan_boot_virtual_link_phase(&selection.state, &observed)?;
        if !link_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &link_plan)?;
            compensation.push(link_plan);
            observed = self.fresh(hooks.deadline())?;
        }

        let controller_plan =
            plan_controller_phase(&selection.state, &observed)?;
        if !controller_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &controller_plan)?;
            compensation.push(controller_plan);
            observed = self.fresh(hooks.deadline())?;
        }

        let bridge_plan = plan_bridge_phase(&selection.state, &observed)?;
        if !bridge_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &bridge_plan)?;
            compensation.push(bridge_plan);
            observed = self.fresh(hooks.deadline())?;
        }

        let mut resources = Vec::new();
        for profile_id in &selection.virtual_profiles {
            let plan =
                plan_profile_restore(&selection.state, &observed, profile_id)?;
            resources.extend(plan.resources);
        }
        let profile_plan = Plan { resources };
        if !profile_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &profile_plan)?;
            compensation.push(profile_plan);
            observed = self.fresh(hooks.deadline())?;
        }

        let active_profiles = selection
            .virtual_profiles
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let rules_plan =
            plan_boot_rules(&selection.state, &observed, &active_profiles)?;
        if !rules_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &rules_plan)?;
            compensation.push(rules_plan);
            observed = self.fresh(hooks.deadline())?;
        }
        let routes_plan = plan_boot_routes(&selection.state, &observed)?;
        if !routes_plan.is_empty() {
            self.execute_boot_plan(hooks, revision, &routes_plan)?;
            compensation.push(routes_plan);
            observed = self.fresh(hooks.deadline())?;
        }
        Ok(observed)
    }

    fn compensate_boot_plans<H>(
        &self,
        hooks: &H,
        plans: &[Plan],
    ) -> Result<(), Error>
    where
        H: TransactionHooks + ?Sized,
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        for plan in plans.iter().rev() {
            for operation in plan.inverse() {
                self.executor.execute(&operation, deadline)?;
            }
        }
        let _ = hooks;
        Ok(())
    }

    fn execute_boot_plan<H>(
        &self,
        hooks: &H,
        revision: u64,
        plan: &Plan,
    ) -> Result<(), Error>
    where
        H: TransactionHooks + ?Sized,
    {
        let _ = revision;
        execute_plan(
            plan,
            &HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            },
            &self.leases,
            hooks,
            || Ok(()),
        )
        .map(|_| ())
    }

    fn mark_boot_virtuals_handled(
        &self,
        revision: u64,
        selection: &BootNonNicSelection,
        observed: &NetworkState,
    ) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for profile_id in &selection.virtual_profiles {
            let Some(profile) = selection.state.profile(profile_id) else {
                continue;
            };
            if let Ok(link) = resolve_profile(profile, observed) {
                boot.attempted.insert((
                    ResourceLeaseKey::Link(link.id),
                    revision,
                    0,
                ));
            }
        }
    }

    fn reconcile_pending_boot_virtuals(
        self: &Arc<Self>,
        revision: u64,
        selection: &BootNonNicSelection,
        observed: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let pending = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending_virtuals
            .clone();
        let ready = selection
            .virtual_profiles
            .iter()
            .filter(|profile_id| {
                let Some(profile) = selection.state.profile(profile_id) else {
                    return false;
                };
                let missing = resolve_profile(profile, observed).is_err();
                let has_dependencies =
                    selection.state.virtual_link(profile_id).is_some_and(
                        |interface| !interface.dependencies().is_empty(),
                    );
                pending.contains_key(*profile_id)
                    || (missing && has_dependencies)
            })
            .cloned()
            .collect::<Vec<_>>();
        if ready.is_empty() {
            return Ok(());
        }
        self.start_boot_virtual_operation(
            revision,
            selection.clone(),
            ready,
            to_switch,
        )
    }

    fn start_boot_virtual_operation(
        self: &Arc<Self>,
        revision: u64,
        selection: BootNonNicSelection,
        ready_profiles: Vec<String>,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let lease = ResourceLeaseKey::VirtualLinks;
        {
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if boot.active.contains(&lease) {
                return Ok(());
            }
            boot.active.insert(lease);
        }
        let service = Arc::clone(self);
        let to_switch = to_switch.clone();
        tokio::task::spawn_blocking(move || {
            let context = crate::operation::OperationHandle::new(
                crate::operation::next_operation_id(),
                TaskId::new(),
                revision,
                Instant::now()
                    + Duration::from_millis(BOOT_OPERATION_DEADLINE_MS),
                to_switch.clone(),
            );
            let result =
                service.restore_boot_virtuals(&context, revision, &selection);
            service.finish_boot_virtual_operation(
                revision,
                &ready_profiles,
                result.as_ref().err().cloned(),
            );
            to_switch.notify_observation(revision);
        });
        Ok(())
    }

    fn restore_boot_virtuals(
        &self,
        context: &dyn OperationContext,
        revision: u64,
        selection: &BootNonNicSelection,
    ) -> Result<(), Error> {
        let observed = self.fresh(context.deadline())?;
        let observed = self.apply_boot_non_nic_state(
            &OperationHooks { context },
            revision,
            selection,
            observed,
        )?;
        self.mark_boot_virtuals_handled(revision, selection, &observed);
        Ok(())
    }

    fn finish_boot_virtual_operation(
        &self,
        revision: u64,
        ready_profiles: &[String],
        error: Option<Error>,
    ) {
        let current_revision = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision;
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.active.remove(&ResourceLeaseKey::VirtualLinks);
        if current_revision != revision {
            return;
        }
        if let Some(error) = error {
            boot.errors.insert(BOOT_NON_NIC_RESOURCE.to_owned(), error);
            return;
        }
        boot.errors.remove(BOOT_NON_NIC_RESOURCE);
        for profile_id in ready_profiles {
            boot.pending_virtuals.remove(profile_id);
        }
    }

    fn start_boot_resource(
        self: &Arc<Self>,
        revision: u64,
        plan: Plan,
        metadata: BootResourceMetadata,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let resource = plan.resources.first().ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "boot restore received an empty resource plan",
                Retryability::Never,
            )
        })?;
        let lease = resource.lease;
        let metadata = BootResourceMetadata { lease, ..metadata };
        let attempt = (lease, revision, metadata.generation);
        {
            let mut boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !boot_attempt_allowed(&boot, lease, &attempt, Instant::now()) {
                return Ok(());
            }
            boot.active.insert(lease);
            boot.attempted.insert(attempt);
        }
        let service = Arc::clone(self);
        let finish_metadata = metadata.clone();
        let to_switch = to_switch.clone();
        tokio::task::spawn_blocking(move || {
            let context = crate::operation::OperationHandle::new(
                crate::operation::next_operation_id(),
                TaskId::new(),
                revision,
                Instant::now()
                    + Duration::from_millis(BOOT_OPERATION_DEADLINE_MS),
                to_switch.clone(),
            );
            let result =
                service.restore_boot_resource(&context, &plan, revision);
            service.finish_boot_resource(
                finish_metadata,
                revision,
                result.as_ref().err().cloned(),
            );
            to_switch.notify_observation(revision);
        });
        Ok(())
    }

    fn restore_boot_resource(
        &self,
        context: &dyn OperationContext,
        plan: &Plan,
        revision: u64,
    ) -> Result<(), Error> {
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        execute_plan(plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()))
    }

    fn finish_boot_resource(
        &self,
        metadata: BootResourceMetadata,
        revision: u64,
        error: Option<Error>,
    ) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.active.remove(&metadata.lease);
        let current_revision = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision;
        let attempt = (metadata.lease, revision, metadata.generation);
        if current_revision != revision {
            boot.attempted.remove(&attempt);
            boot.retries.remove(&attempt);
            return;
        }
        let succeeded = error.is_none();
        if let Some(error) = error {
            let attempts = boot
                .retries
                .get(&attempt)
                .map_or(1, |retry| retry.attempts.saturating_add(1));
            boot.retries.insert(
                attempt,
                boot_retry_after(
                    error.retryability(),
                    attempts,
                    Instant::now(),
                ),
            );
            boot.errors.insert(metadata.resource_name.clone(), error);
        } else {
            boot.retries.remove(&attempt);
            boot.errors.remove(&metadata.resource_name);
            boot.completed_states.insert(
                metadata.lease,
                if metadata.active_after_success {
                    BootActivationState::Active
                } else {
                    BootActivationState::WaitingCarrier
                },
            );
        }
        drop(boot);
        if succeeded
            && metadata.carrier_ready
            && let ResourceLeaseKey::Link(link) = metadata.lease
        {
            self.activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mark_attempted(link, revision);
        }
    }

    fn record_boot_error(&self, resource_name: String, error: Error) {
        self.boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .errors
            .insert(resource_name, error);
    }

    /// Returns whether a boot resource still needs its one-time activation.
    fn boot_attempt_needed(
        &self,
        lease: ResourceLeaseKey,
        revision: u64,
        generation: u64,
    ) -> bool {
        let boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot_attempt_allowed(
            &boot,
            lease,
            &(lease, revision, generation),
            Instant::now(),
        )
    }

    /// Returns whether a lease-wide boot resource still needs activation.
    ///
    /// Generation changes on active profile sets must not re-run global rule
    /// or route restoration after the one-time activation.
    fn boot_lease_activation_needed(
        &self,
        lease: ResourceLeaseKey,
        revision: u64,
    ) -> bool {
        let boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if boot.active.contains(&lease) {
            return false;
        }
        let Some(attempt) = boot.attempted.iter().find(
            |(attempt_lease, attempt_revision, _)| {
                *attempt_lease == lease && *attempt_revision == revision
            },
        ) else {
            return true;
        };
        boot_attempt_allowed(&boot, lease, attempt, Instant::now())
    }

    /// Records that a boot resource is already satisfied for this revision
    /// and generation.
    ///
    /// Reconcile must not keep re-planning full saved state after activation.
    /// The per-pass administrative up/down check is handled separately by
    /// `reconcile_admin_state()`.
    fn mark_boot_resource_handled(
        &self,
        lease: ResourceLeaseKey,
        revision: u64,
        generation: u64,
    ) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.retries
            .retain(|(attempt_lease, attempt_revision, _), _| {
                *attempt_lease != lease || *attempt_revision != revision
            });
        boot.attempted.insert((lease, revision, generation));
    }

    /// Clears retry state for one boot resource after it becomes
    /// unactionable for the current configuration revision.
    ///
    /// A retry deadline is only useful while a later observation or timer
    /// can still start real work. When planning fails or a profile is no
    /// longer eligible, keeping the old deadline makes the reconciler wake
    /// at `MIN_RECONCILE_DELAY` forever.
    fn clear_boot_retries(&self, lease: ResourceLeaseKey, revision: u64) {
        let mut boot = self
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        boot.retries
            .retain(|(attempt_lease, attempt_revision, _), _| {
                *attempt_lease != lease || *attempt_revision != revision
            });
        boot.attempted
            .retain(|(attempt_lease, attempt_revision, _)| {
                *attempt_lease != lease || *attempt_revision != revision
            });
    }

    fn reconcile_auto_connect(
        self: &Arc<Self>,
        snapshot: &NetworkState,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let (revision, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            return Ok(());
        };
        let (explicitly_applied, active_boot) = {
            let boot = self
                .boot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                boot.explicitly_applied_revision == Some(revision),
                boot.active.clone(),
            )
        };
        if explicitly_applied {
            return Ok(());
        }
        let mut activation = self
            .activation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = activation
            .pending(&desired, snapshot, revision)
            .into_iter()
            .filter(|candidate| {
                !active_boot.contains(&ResourceLeaseKey::Link(candidate.link))
            })
            .collect::<Vec<_>>();
        for candidate in pending {
            if self
                .start_activation(
                    desired.clone(),
                    revision,
                    candidate.link,
                    to_switch,
                )
                .is_ok()
            {
                activation.mark_attempted(candidate.link, revision);
            }
        }
        Ok(())
    }

    fn start_activation(
        self: &Arc<Self>,
        desired: NetworkState,
        revision: u64,
        link: LinkId,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        let service = Arc::clone(self);
        let to_switch = to_switch.clone();
        tokio::task::spawn_blocking(move || {
            let context = crate::operation::OperationHandle::new(
                crate::operation::next_operation_id(),
                TaskId::new(),
                revision,
                Instant::now() + Duration::from_secs(30),
                to_switch.clone(),
            );
            if let Err(error) =
                service.activate_carrier(&context, &desired, revision, link)
            {
                log::warn!(
                    target: "zyrid",
                    "carrier activation for link {link} failed: {error}"
                );
            }
            to_switch.notify_observation(service.show().0);
        });
        Ok(())
    }

    fn activate_carrier(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        desired: &NetworkState,
        revision: u64,
        link: LinkId,
    ) -> Result<(), Error> {
        let _apply_gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        context.stage("prepare")?;
        context.check_active("prepare")?;
        // An in-flight Wi-Fi layer-3 apply can commit a newer revision while
        // this activation waits for the apply gate. Planning stale work would
        // mutate state and then roll back at the final commit check.
        let current_revision = self.show().0;
        if current_revision != revision {
            log::debug!(
                target: "zyrid",
                "carrier activation for link {link} skipped: configuration \
                 revision changed from {revision} to {current_revision}"
            );
            return Ok(());
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        let plan =
            plan_carrier_activation(desired, Some(desired), &observed, link)
                .map_err(|error| with_operation(error, context.id()))?;
        let Some(plan) = plan else {
            self.activation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_attempted(link, revision);
            return Ok(());
        };
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        execute_plan(&plan, &adapter, &self.leases, &hooks, || {
            self.commit_activation(revision)
        })
        .map(|_| ())
        .map_err(|error| with_operation(error, context.id()))
    }

    fn commit_activation(&self, revision: u64) -> Result<(), Error> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "saved configuration changed from revision {revision} to \
                     {} during carrier activation",
                    state.revision
                ),
                Retryability::AfterExternalChange,
            ));
        }
        Ok(())
    }

    pub(crate) fn load_dhcp4_leases(&self) -> Result<(), Error> {
        let loaded = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded;
        if loaded {
            return Ok(());
        }
        if let Some(error) = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .load_error
            .clone()
        {
            return Err(error);
        }
        let leases = match self.persistence.load_dhcp4_leases() {
            Ok(leases) => leases,
            Err(error) => {
                let mut runtime = self
                    .dhcp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::FailClosed
                {
                    runtime.load_error = Some(error.clone());
                } else {
                    runtime.loaded = true;
                    runtime.persisted.clear();
                }
                return Err(error);
            }
        };
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime.loaded {
            runtime.persisted = leases
                .into_iter()
                .map(|lease| (lease.profile.clone(), lease))
                .collect();
            runtime.loaded = true;
        }
        Ok(())
    }

    /// Returns provider-neutral resolver facts from every dynamic source.
    pub(crate) fn resolver_facts(
        &self,
        snapshot: Option<&NetworkState>,
    ) -> ResolverFacts {
        let (_, desired) = self.show();
        self.resolver_facts_for(desired.as_ref(), snapshot)
    }

    fn resolver_facts_for(
        &self,
        desired: Option<&NetworkState>,
        snapshot: Option<&NetworkState>,
    ) -> ResolverFacts {
        let now = unix_time_ms();
        let mut desired = desired.cloned();
        if let (Some(desired), Some(snapshot)) = (desired.as_mut(), snapshot) {
            desired.bind_wifi_profiles(Some(snapshot));
            desired.project_connected_wifi_profiles(snapshot);
        }
        let dhcp4 = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .persisted
            .values()
            .filter(|lease| {
                desired.as_ref().is_none_or(|desired| {
                    desired.profile(&lease.profile).is_some_and(|profile| {
                        profile.dhcp4().is_some()
                            && profile
                                .base()
                                .ipv4
                                .as_ref()
                                .and_then(|ipv4| ipv4.auto_dns)
                                != Some(false)
                    })
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        let ipv6 = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dhcp6 = ipv6
            .dhcp6_leases()
            .into_iter()
            .filter(|lease| {
                desired.as_ref().is_none_or(|desired| {
                    desired.profile(&lease.profile).is_some_and(|profile| {
                        profile.ipv6_config().as_ref().is_some_and(|config| {
                            config.dhcp6 != Dhcp6Mode::Off
                        })
                    })
                })
            })
            .collect::<Vec<_>>();
        ResolverFacts::aggregate(&dhcp4, &dhcp6, &[], now)
    }

    pub(crate) fn load_dhcp6_leases(&self) -> Result<(), Error> {
        let loaded = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded;
        if loaded {
            return Ok(());
        }
        if let Some(error) = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .load_error
            .clone()
        {
            return Err(error);
        }
        let leases = match self.persistence.load_dhcp6_leases() {
            Ok(leases) => leases,
            Err(error) => {
                let mut runtime = self
                    .ipv6
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.persistence.policy()
                    == zyri_ipc::RestorePolicy::FailClosed
                {
                    runtime.load_error = Some(error.clone());
                } else {
                    runtime.loaded = true;
                    runtime.persisted.clear();
                }
                return Err(error);
            }
        };
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime.loaded {
            runtime.persisted = leases
                .into_iter()
                .map(|lease| (lease.profile.clone(), lease))
                .collect();
            runtime.loaded = true;
        }
        Ok(())
    }

    /// Records that the DHCPv4 endpoint started a session.
    pub(crate) fn note_dhcp4_session_started(
        &self,
        profile: &str,
        link: LinkId,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            if session.identity.link != link {
                session.identity.link = link;
            }
            session.state = Dhcp4SessionState::Discovering;
            session.error = None;
        }
    }

    /// Records one DHCPv4 endpoint failure for status reporting.
    pub(crate) fn note_dhcp4_failure(
        &self,
        profile: &str,
        error: Error,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp4SessionState::Failed;
            session.error = Some(error);
        }
    }

    /// Records that a DHCPv4 endpoint session stopped.
    pub(crate) fn note_dhcp4_session_stopped(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp4SessionState::Stopped;
        }
    }

    /// Replaces the DHCPv6 endpoint session set with the current intent.
    pub(crate) fn sync_dhcp6_sessions(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        self.load_dhcp6_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            to_switch.sync_dhcp6(
                crate::switch::Endpoint::Dhcp6,
                revision,
                crate::switch::EventClass::Notification,
                TaskId::new(),
                Vec::new(),
            );
            return Ok(());
        };
        let mut specs = Vec::new();
        {
            let mut runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for profile in desired.profiles() {
                if !profile.up() {
                    continue;
                }
                let Some(config) = profile.ipv6_config() else {
                    continue;
                };
                if config.dhcp6 == Dhcp6Mode::Off {
                    continue;
                }
                let Ok(link) = resolve_profile(profile, snapshot) else {
                    continue;
                };
                if link.interface.base().state != InterfaceState::Up {
                    continue;
                }
                let Ok(identity) =
                    dhcp6_session_identity(profile, link.interface)
                else {
                    continue;
                };
                let selection = runtime.select_dhcp6(identity.clone());
                let previous = runtime
                    .dhcp6_sessions
                    .get(profile.profile_id())
                    .and_then(|session| session.lease.clone())
                    .or_else(|| {
                        runtime.persisted.get(profile.profile_id()).cloned()
                    })
                    .filter(|lease| {
                        lease.profile == identity.profile
                            && lease.network_key == identity.network_key
                            && lease.profile_generation
                                == identity.profile_generation
                    });
                let iaid = previous.as_ref().map_or_else(
                    || {
                        dhcp6_iaid(
                            profile.profile_id(),
                            &identity.network_key,
                            0,
                        )
                    },
                    |lease| lease.iaid,
                );
                specs.push(crate::switch::Dhcp6SessionSpec {
                    profile: profile.profile_id().to_owned(),
                    link: link.interface.clone(),
                    network_key: identity.network_key,
                    profile_generation: identity.profile_generation,
                    generation: selection.generation,
                    iaid,
                    stateless: config.dhcp6 == Dhcp6Mode::Stateless,
                    request_prefix_delegation: config.request_prefix_delegation,
                    previous_lease: previous,
                });
            }
        }
        to_switch.sync_dhcp6(
            crate::switch::Endpoint::Dhcp6,
            revision,
            crate::switch::EventClass::Notification,
            TaskId::new(),
            specs,
        );
        Ok(())
    }

    /// Applies one lease reported by the DHCPv6 endpoint.
    pub(crate) fn apply_dhcp6_lease(
        self: &Arc<Self>,
        lease: DhcpLease6,
        _previous: Option<DhcpLease6>,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let identity = Ipv6SessionIdentity {
            profile: lease.profile.clone(),
            link: lease.link,
            network_key: lease.network_key.clone(),
            profile_generation: lease.profile_generation,
        };
        let previous_kernel = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dhcp6_sessions
            .get(&identity.profile)
            .and_then(|session| session.kernel.clone());
        let request = Dhcp6LeaseRequest {
            identity,
            generation,
            kind: Dhcp6LeaseAction::Dhcp6Restore,
            previous_kernel,
            cleanup_lease: None,
            restore_lease: Some(lease),
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp6_lease_action(context, &request)
    }

    /// Withdraws one expired DHCPv6 lease reported by the endpoint.
    pub(crate) fn withdraw_dhcp6_lease(
        self: &Arc<Self>,
        lease: DhcpLease6,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let identity = Ipv6SessionIdentity {
            profile: lease.profile.clone(),
            link: lease.link,
            network_key: lease.network_key.clone(),
            profile_generation: lease.profile_generation,
        };
        let previous_kernel = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dhcp6_sessions
            .get(&identity.profile)
            .and_then(|session| session.kernel.clone());
        let request = Dhcp6LeaseRequest {
            identity,
            generation,
            kind: Dhcp6LeaseAction::Dhcp6Expire,
            previous_kernel,
            cleanup_lease: Some(lease),
            restore_lease: None,
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp6_lease_action(context, &request)
    }

    /// Records that the DHCPv6 endpoint started a session.
    pub(crate) fn note_dhcp6_session_started(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Soliciting;
            session.error = None;
        }
    }

    /// Records one DHCPv6 endpoint failure for status reporting.
    pub(crate) fn note_dhcp6_failure(
        &self,
        profile: &str,
        error: Error,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Failed;
            session.error = Some(error);
        }
    }

    /// Records that a DHCPv6 endpoint session stopped.
    pub(crate) fn note_dhcp6_session_stopped(
        &self,
        profile: &str,
        generation: u64,
    ) {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = runtime.dhcp6_sessions.get_mut(profile) {
            session.generation = generation;
            session.state = Dhcp6SessionState::Released;
        }
    }

    /// Replaces the DHCPv4 endpoint session set with the current intent.
    pub(crate) fn sync_dhcp4_sessions(
        &self,
        snapshot: &NetworkState,
        revision: u64,
        to_switch: &EventSender,
    ) -> Result<(), Error> {
        self.load_dhcp4_leases()?;
        let (_, desired) = self.reconciler_desired(snapshot);
        let Some(desired) = desired else {
            to_switch.sync_dhcp4(
                crate::switch::Endpoint::Dhcp4,
                revision,
                crate::switch::EventClass::Notification,
                TaskId::new(),
                Vec::new(),
            );
            return Ok(());
        };
        let mut specs = Vec::new();
        {
            let mut runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut candidates = Vec::new();
            for profile in desired.profiles() {
                if !profile.up() {
                    continue;
                }
                let Some(config) = profile.dhcp4() else {
                    continue;
                };
                let Ok(link) = resolve_profile(profile, snapshot) else {
                    continue;
                };
                if link.interface.base().state != InterfaceState::Up {
                    continue;
                }
                let Ok(identity) =
                    dhcp4_session_identity(profile, link.interface)
                else {
                    continue;
                };
                let previous = runtime
                    .sessions
                    .get(profile.profile_id())
                    .and_then(|session| session.lease.clone())
                    .or_else(|| {
                        runtime.persisted.get(profile.profile_id()).cloned()
                    })
                    // Keep a stale lease for the same network as the
                    // previous hint so the next lease transition can clean
                    // up its old address and routes after a profile change.
                    .filter(|lease| {
                        lease.profile == identity.profile
                            && lease.network_key == identity.network_key
                    });
                candidates.push(Dhcp4SessionCandidate {
                    profile: profile.profile_id().to_owned(),
                    link: link.interface.clone(),
                    config,
                    identity,
                    previous,
                });
            }
            let observed_defaults = observed_ipv4_default_metrics(snapshot);
            let route_metrics =
                allocate_dhcp4_route_metrics(&candidates, &observed_defaults)?;
            for (candidate, route_metric) in
                candidates.into_iter().zip(route_metrics)
            {
                let selection = runtime.select(candidate.identity.clone());
                specs.push(crate::switch::Dhcp4SessionSpec {
                    profile: candidate.profile,
                    link: candidate.link,
                    config: candidate.config,
                    route_metric,
                    network_key: candidate.identity.network_key,
                    profile_generation: candidate.identity.profile_generation,
                    generation: selection.generation,
                    previous_lease: candidate.previous,
                });
            }
        }
        to_switch.sync_dhcp4(
            crate::switch::Endpoint::Dhcp4,
            revision,
            crate::switch::EventClass::Notification,
            TaskId::new(),
            specs,
        );
        Ok(())
    }

    /// Applies one lease reported by the DHCPv4 endpoint.
    pub(crate) fn apply_dhcp4_lease(
        self: &Arc<Self>,
        lease: DhcpLease4,
        previous: Option<DhcpLease4>,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let request = Dhcp4LeaseRequest {
            identity: Dhcp4SessionIdentity {
                profile: lease.profile.clone(),
                link: lease.link,
                network_key: lease.network_key.clone(),
                profile_generation: lease.profile_generation,
            },
            generation,
            kind: Dhcp4LeaseAction::Restore,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            previous: None,
            cleanup: previous,
            restore: Some(lease),
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp4_lease_action(context, &request)
    }

    /// Re-applies active dynamic leases for links whose layer-3 state was
    /// purged or reconciled after Wi-Fi association.
    ///
    /// A DHCP lease can be reported and applied before the Wi-Fi purge for a
    /// new SSID runs. Re-applying the current session's lease after the purge
    /// restores its address and routes instead of leaving the associated link
    /// without its IP stack.
    fn restore_dhcp_leases(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        links: &BTreeSet<LinkId>,
    ) -> Result<(), Error> {
        if links.is_empty() {
            return Ok(());
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        let dhcp4 = {
            let runtime = self
                .dhcp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active_dhcp4_leases(&runtime, &observed, links)
        };
        for (lease, generation) in dhcp4 {
            if let Err(error) =
                self.apply_dhcp4_lease(lease.clone(), None, generation, context)
            {
                if error.code() == ErrorCode::Cancelled
                    && !context.is_cancelled()
                {
                    log::debug!(
                        target: "zyrid",
                        "skipping stale DHCPv4 lease restoration for link \
                         {}: {error}",
                        lease.link
                    );
                    continue;
                }
                return Err(with_operation(error, context.id()));
            }
        }
        let dhcp6 = {
            let runtime = self
                .ipv6
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active_dhcp6_leases(&runtime, &observed, links)
        };
        for (lease, generation) in dhcp6 {
            if let Err(error) =
                self.apply_dhcp6_lease(lease.clone(), None, generation, context)
            {
                if error.code() == ErrorCode::Cancelled
                    && !context.is_cancelled()
                {
                    log::debug!(
                        target: "zyrid",
                        "skipping stale DHCPv6 lease restoration for link \
                         {}: {error}",
                        lease.link
                    );
                    continue;
                }
                return Err(with_operation(error, context.id()));
            }
        }
        Ok(())
    }

    /// Withdraws one expired DHCPv4 lease reported by the endpoint.
    pub(crate) fn withdraw_dhcp4_lease(
        self: &Arc<Self>,
        lease: DhcpLease4,
        generation: u64,
        context: &dyn OperationContext,
    ) -> Result<(), Error> {
        let request = Dhcp4LeaseRequest {
            identity: Dhcp4SessionIdentity {
                profile: lease.profile.clone(),
                link: lease.link,
                network_key: lease.network_key.clone(),
                profile_generation: lease.profile_generation,
            },
            generation,
            kind: Dhcp4LeaseAction::Expire,
            link: zyri::Interface::Dummy(zyri::DummyInterface {
                base: BaseInterface {
                    name: format!("dhcp-{}", lease.link),
                    ..BaseInterface::default()
                },
            }),
            previous: None,
            cleanup: Some(lease),
            restore: None,
        };
        let _gate = self
            .apply_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_dhcp4_lease_action(context, &request)
    }

    fn find_dad_failed(
        &self,
        context: &dyn OperationContext,
        link: LinkId,
        addresses: &[zyri::AddressId],
    ) -> Option<zyri::AddressId> {
        let deadline = context
            .deadline()
            .min(Instant::now() + Duration::from_secs(2));
        let observed = self.fresh(deadline).ok()?;
        select_missing_address(&observed, link, addresses).cloned()
    }

    fn run_dhcp6_lease_action(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Dhcp6LeaseRequest,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.ipv6_request_is_current(request)
            || !self.ipv6_request_matches_current(request, &observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "DHCPv6 session {} generation {} was retired",
                    request.identity.profile, request.generation
                ),
                Retryability::Never,
            ));
        }
        let (_, desired) = self.reconciler_desired(&observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .cloned()
            .unwrap_or_else(|| cleanup_profile(&request.identity.profile));
        let live_link =
            observed.interface_by_id(request.identity.link).cloned();
        if request.restore_lease.is_none()
            && matches!(
                request.kind,
                Dhcp6LeaseAction::Dhcp6Acquire
                    | Dhcp6LeaseAction::Dhcp6Renew
                    | Dhcp6LeaseAction::Dhcp6Rebind
            )
            && live_link.is_none()
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "DHCPv6 link disappeared before its worker ran",
                Retryability::AfterDelay,
            ));
        }
        let next_lease = match request.kind {
            Dhcp6LeaseAction::Dhcp6Restore => {
                context.stage("restore")?;
                request.restore_lease.clone()
            }
            Dhcp6LeaseAction::Dhcp6Expire
            | Dhcp6LeaseAction::Dhcp6Release
            | Dhcp6LeaseAction::Dhcp6Cleanup => None,
            Dhcp6LeaseAction::Dhcp6Acquire
            | Dhcp6LeaseAction::Dhcp6Renew
            | Dhcp6LeaseAction::Dhcp6Rebind
            | Dhcp6LeaseAction::Dhcp6Replan => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "DHCPv6 acquisition is owned by the endpoint",
                    Retryability::Never,
                ));
            }
        };
        let next_lease = next_lease.map(|lease| {
            if lease.link == request.identity.link {
                lease
            } else {
                lease.with_link(request.identity.link)
            }
        });
        if !self.ipv6_request_is_current(request) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv6 worker result belongs to an obsolete session",
                Retryability::Never,
            ));
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.ipv6_request_matches_current(request, &observed) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv6 worker result no longer matches current intent",
                Retryability::Never,
            ));
        }
        let next_kernel = next_lease
            .as_ref()
            .map(|lease| dhcp6_kernel_state(&profile, lease, unix_time_ms()));
        let operation_link = next_lease
            .as_ref()
            .map(|lease| lease.link)
            .or_else(|| request.cleanup_lease.as_ref().map(|lease| lease.link))
            .unwrap_or(request.identity.link);
        let operation_live = observed.interface_by_id(operation_link).is_some();
        if !operation_live && next_lease.is_none() {
            context.stage("persist")?;
            return self.commit_dhcp6_state(
                request,
                None,
                None,
                context.deadline(),
            );
        }
        let plan = plan_ipv6_kernel_state(
            &profile,
            request.previous_kernel.as_ref(),
            next_kernel.as_ref(),
            &observed,
        )
        .map_err(|error| with_operation(error, context.id()))?;
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let previous_persisted =
            self.persist_pending_dhcp6_lease(request, next_lease.as_ref())?;
        let lease_for_commit = next_lease.clone();
        let kernel_for_commit = next_kernel.clone();
        let result =
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp6_state(
                    request,
                    lease_for_commit.clone(),
                    kernel_for_commit.clone(),
                    context.deadline(),
                )
            });
        if let Err(error) = result {
            if let Err(restore_error) = self.restore_persisted_dhcp6_lease(
                &request.identity.profile,
                previous_persisted,
            ) {
                return Err(Error::new(
                    ErrorCode::StateCorrupt,
                    "DHCPv6 transaction failed and its pending lease snapshot \
                     could not be restored",
                    Retryability::AfterExternalChange,
                )
                .with_cause(zyri::ErrorCause::new(format!(
                    "transaction error: {error}; persistence restore error: \
                     {restore_error}"
                ))));
            }
            return Err(with_operation(error, context.id()));
        }
        let addresses = next_kernel
            .as_ref()
            .map(|state| {
                state
                    .addresses
                    .iter()
                    .map(|address| address.id.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if let Err(error) = self.wait_dad(context, operation_link, &addresses) {
            if let (Some(link), Some(lease)) =
                (live_link.as_ref(), next_lease.as_ref())
                && let Some(address) =
                    self.find_dad_failed(context, operation_link, &addresses)
                && let std::net::IpAddr::V6(address) = address.address
            {
                let _ = zyri_netconf::Dhcp6Client::new().decline(
                    link,
                    lease,
                    address,
                    context.deadline(),
                    || context.is_cancelled(),
                );
            }
            return Err(error);
        }
        Ok(())
    }

    fn ipv6_request_is_current(&self, request: &Dhcp6LeaseRequest) -> bool {
        self.ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dhcp6_tracker
            .accepts(&request.identity, request.generation)
    }

    fn ipv6_request_matches_current(
        &self,
        request: &Dhcp6LeaseRequest,
        observed: &NetworkState,
    ) -> bool {
        if matches!(
            request.kind,
            Dhcp6LeaseAction::Dhcp6Expire
                | Dhcp6LeaseAction::Dhcp6Release
                | Dhcp6LeaseAction::Dhcp6Cleanup
        ) {
            return true;
        }
        let (_, desired) = self.reconciler_desired(observed);
        let Some(profile) = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
        else {
            return false;
        };
        let Some(link) = observed.interface_by_id(request.identity.link) else {
            return false;
        };
        dhcp6_session_identity(profile, link)
            .is_ok_and(|identity| identity == request.identity)
    }

    fn commit_dhcp6_state(
        &self,
        request: &Dhcp6LeaseRequest,
        lease: Option<DhcpLease6>,
        kernel: Option<Ipv6KernelState>,
        deadline: Instant,
    ) -> Result<(), Error> {
        let current_observed = self.reconcile_observation_with_wifi(deadline);
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .dhcp6_tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit an obsolete DHCPv6 result",
                Retryability::Never,
            ));
        }
        if let Some(observed) = &current_observed
            && !self.ipv6_request_matches_current(request, observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit a DHCPv6 result for stale intent",
                Retryability::Never,
            ));
        }
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease.as_ref() {
            leases.insert(lease.profile.clone(), lease.clone());
        } else {
            leases.remove(&request.identity.profile);
        }
        let lease_values = leases.values().cloned().collect::<Vec<_>>();
        self.persistence.commit_dhcp6_leases(&lease_values)?;
        runtime.persisted = leases;
        if let Some(session) =
            runtime.dhcp6_sessions.get_mut(&request.identity.profile)
            && session.generation == request.generation
        {
            session.lease = lease;
            session.kernel = kernel;
            session.obsolete_lease = None;
            session.obsolete_kernel = None;
            session.state = if session.lease.is_some() {
                Dhcp6SessionState::Bound
            } else {
                Dhcp6SessionState::Released
            };
            session.error = None;
        }
        drop(runtime);
        if let Err(error) = self.reconcile_resolver(current_observed.as_ref()) {
            log::warn!(
                target: "zyrid",
                "resolver reconciliation failed: {error}"
            );
        }
        Ok(())
    }

    fn persist_pending_dhcp6_lease(
        &self,
        request: &Dhcp6LeaseRequest,
        lease: Option<&DhcpLease6>,
    ) -> Result<Option<DhcpLease6>, Error> {
        let Some(lease) = lease else {
            return Ok(None);
        };
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .dhcp6_tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to persist an obsolete DHCPv6 result",
                Retryability::Never,
            ));
        }
        let previous = runtime.persisted.get(&lease.profile).cloned();
        let mut leases = runtime.persisted.clone();
        leases.insert(lease.profile.clone(), lease.clone());
        self.persistence.commit_dhcp6_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(previous)
    }

    fn restore_persisted_dhcp6_lease(
        &self,
        profile: &str,
        lease: Option<DhcpLease6>,
    ) -> Result<(), Error> {
        let mut runtime = self
            .ipv6
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(profile.to_owned(), lease);
        } else {
            leases.remove(profile);
        }
        self.persistence.commit_dhcp6_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(())
    }

    fn wait_dad(
        &self,
        context: &dyn OperationContext,
        link: LinkId,
        addresses: &[zyri::AddressId],
    ) -> Result<(), Error> {
        if addresses.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        loop {
            context.check_active("dad")?;
            let deadline = context
                .deadline()
                .min(Instant::now() + Duration::from_secs(5));
            let observed = self
                .fresh(deadline)
                .map_err(|error| with_operation(error, context.id()))?;
            let mut pending = false;
            for id in addresses {
                if !observed.interface_has_address(
                    link,
                    id.address,
                    id.prefix_len,
                ) {
                    pending = true;
                }
            }
            if !pending {
                return Ok(());
            }
            if started.elapsed() > Duration::from_millis(5_000) {
                return Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "IPv6 addresses on link {link} did not become usable"
                    ),
                    Retryability::AfterDelay,
                )
                .with_cause(
                    zyri::ErrorCause::new(
                        "duplicate address detection timed out",
                    )
                    .with_code("ipv6.dad_timeout"),
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn run_dhcp4_lease_action(
        self: &Arc<Self>,
        context: &dyn OperationContext,
        request: &Dhcp4LeaseRequest,
    ) -> Result<(), Error> {
        context.stage("prepare")?;
        context.check_active("prepare")?;
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.dhcp_generation_is_current(request)
            || !self.dhcp_request_matches_current(request, &observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                format!(
                    "DHCPv4 session {} generation {} was retired",
                    request.identity.profile, request.generation
                ),
                Retryability::Never,
            ));
        }
        let (_, desired) = self.reconciler_desired(&observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .cloned()
            .unwrap_or_else(|| cleanup_profile(&request.identity.profile));
        let live_link =
            observed.interface_by_id(request.identity.link).cloned();
        if request.restore.is_none()
            && matches!(
                request.kind,
                Dhcp4LeaseAction::Acquire
                    | Dhcp4LeaseAction::Renew
                    | Dhcp4LeaseAction::Rebind
                    | Dhcp4LeaseAction::Replan
            )
            && live_link.is_none()
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "DHCPv4 link {} disappeared before its worker ran",
                    request.identity.link
                ),
                Retryability::AfterDelay,
            ));
        }
        if request.kind == Dhcp4LeaseAction::Acquire
            && let Some(lease) = request.cleanup.as_ref()
            && lease.link == request.identity.link
            && lease.network_key != request.identity.network_key
        {
            let cleanup =
                plan_dhcp4_lease(&profile, Some(lease), None, &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let adapter = HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            };
            let hooks = OperationHooks { context };
            execute_plan(&cleanup, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(request, None, context.deadline())
            })
            .map_err(|error| with_operation(error, context.id()))?;
        }
        if matches!(
            request.kind,
            Dhcp4LeaseAction::Renew | Dhcp4LeaseAction::Rebind
        ) && let Some(lease) = request.cleanup.as_ref()
        {
            let repair =
                plan_dhcp4_lease(&profile, Some(lease), Some(lease), &observed)
                    .map_err(|error| with_operation(error, context.id()))?;
            let adapter = HostAdapter {
                observation: &self.observation,
                executor: &self.executor,
            };
            let hooks = OperationHooks { context };
            execute_plan(&repair, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(
                    request,
                    Some(lease),
                    context.deadline(),
                )
            })
            .map_err(|error| with_operation(error, context.id()))?;
        }

        let next = match request.kind {
            Dhcp4LeaseAction::Restore => {
                context.stage("restore")?;
                request.restore.clone()
            }
            Dhcp4LeaseAction::Acquire => {
                context.stage("discover")?;
                Some(self.exchange_dhcp4(context, request, &observed)?)
            }
            Dhcp4LeaseAction::Renew | Dhcp4LeaseAction::Rebind => {
                context.stage(if request.kind == Dhcp4LeaseAction::Renew {
                    "discover"
                } else {
                    "request"
                })?;
                Some(self.exchange_dhcp4(context, request, &observed)?)
            }
            Dhcp4LeaseAction::Replan => {
                context.stage("replan")?;
                request.previous.clone()
            }
            Dhcp4LeaseAction::Expire
            | Dhcp4LeaseAction::Release
            | Dhcp4LeaseAction::Cleanup => {
                if request.kind == Dhcp4LeaseAction::Release {
                    context.stage("request")?;
                    let link = live_link.as_ref().ok_or_else(|| {
                        Error::new(
                            ErrorCode::DependencyUnavailable,
                            "cannot release a DHCPv4 lease on an absent link",
                            Retryability::AfterDelay,
                        )
                    })?;
                    if let Some(lease) = request.cleanup.as_ref()
                        && dhcp4_network_key(link)
                            .is_ok_and(|key| key == lease.network_key)
                    {
                        let _ = zyri_netconf::Dhcp4Client::new().release(
                            link,
                            lease,
                            context.deadline(),
                            || context.is_cancelled(),
                        );
                    }
                }
                None
            }
        };
        let next = next.map(|lease| {
            if lease.link == request.identity.link {
                lease
            } else {
                lease.with_link(request.identity.link)
            }
        });
        if !self.dhcp_generation_is_current(request) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 worker result belongs to an obsolete session",
                Retryability::Never,
            ));
        }
        let observed = self
            .fresh(context.deadline())
            .map_err(|error| with_operation(error, context.id()))?;
        if !self.dhcp_request_matches_current(request, &observed) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 worker result no longer matches current intent",
                Retryability::Never,
            ));
        }
        let operation_link = next
            .as_ref()
            .map(|lease| lease.link)
            .or_else(|| request.cleanup.as_ref().map(|lease| lease.link))
            .unwrap_or(request.identity.link);
        let operation_live = observed.interface_by_id(operation_link).is_some();
        if !operation_live && next.is_none() {
            context.stage("persist")?;
            return self.commit_dhcp4_state(request, None, context.deadline());
        }
        let previous = request
            .cleanup
            .as_ref()
            .filter(|lease| lease.link == operation_link)
            .cloned();
        let plan = plan_dhcp4_lease(
            &profile,
            previous.as_ref(),
            next.as_ref(),
            &observed,
        )
        .map_err(|error| with_operation(error, context.id()))?;
        let adapter = HostAdapter {
            observation: &self.observation,
            executor: &self.executor,
        };
        let hooks = OperationHooks { context };
        let previous_persisted =
            self.persist_pending_dhcp_lease(request, next.as_ref())?;
        let result =
            execute_plan(&plan, &adapter, &self.leases, &hooks, || {
                context.stage("persist")?;
                self.commit_dhcp4_state(
                    request,
                    next.as_ref(),
                    context.deadline(),
                )
            });
        match result {
            Ok(_) => Ok(()),
            Err(error) => {
                if let Err(restore_error) = self.restore_persisted_dhcp_lease(
                    &request.identity.profile,
                    previous_persisted,
                ) {
                    return Err(Error::new(
                        ErrorCode::StateCorrupt,
                        "DHCPv4 transaction failed and its pending lease \
                         snapshot could not be restored",
                        Retryability::AfterExternalChange,
                    )
                    .with_cause(zyri::ErrorCause::new(format!(
                        "transaction error: {error}; persistence restore \
                         error: {restore_error}"
                    ))));
                }
                Err(with_operation(error, context.id()))
            }
        }
    }

    fn exchange_dhcp4(
        &self,
        context: &dyn OperationContext,
        request: &Dhcp4LeaseRequest,
        observed: &NetworkState,
    ) -> Result<DhcpLease4, Error> {
        let (_, desired) = self.reconciler_desired(observed);
        let profile = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Cancelled,
                    "DHCPv4 profile was removed before exchange",
                    Retryability::Never,
                )
            })?;
        let dhcp4 = profile.dhcp4();
        let config = dhcp4.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::Cancelled,
                "DHCPv4 was disabled before exchange",
                Retryability::Never,
            )
        })?;
        let route_metric = if let Some(previous) = request.previous.as_ref() {
            previous.route_metric
        } else {
            let observed_defaults = observed_ipv4_default_metrics(observed);
            next_available_route_metric(
                config.route_metric.unwrap_or_else(|| {
                    profile.iface_type().default_route_metric()
                }),
                &std::collections::BTreeSet::new(),
                &observed_defaults,
                profile.profile_id(),
            )?
        };
        zyri_netconf::Dhcp4Client::new().exchange(
            zyri_netconf::Dhcp4ExchangeRequest {
                profile: profile.profile_id(),
                link: &request.link,
                config,
                route_metric,
                network_key: &request.identity.network_key,
                profile_generation: request.identity.profile_generation,
                previous: request.previous.as_ref(),
            },
            context.deadline(),
            || context.is_cancelled(),
        )
    }

    fn dhcp_generation_is_current(&self, request: &Dhcp4LeaseRequest) -> bool {
        self.dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tracker
            .accepts(&request.identity, request.generation)
    }

    fn dhcp_request_matches_current(
        &self,
        request: &Dhcp4LeaseRequest,
        observed: &NetworkState,
    ) -> bool {
        if matches!(
            request.kind,
            Dhcp4LeaseAction::Expire
                | Dhcp4LeaseAction::Release
                | Dhcp4LeaseAction::Cleanup
        ) {
            return true;
        }
        let (_, desired) = self.reconciler_desired(observed);
        let Some(profile) = desired
            .as_ref()
            .and_then(|desired| desired.profile(&request.identity.profile))
        else {
            return false;
        };
        let Some(link) = observed.interface_by_id(request.identity.link) else {
            return false;
        };
        dhcp4_session_identity(profile, link)
            .is_ok_and(|identity| identity == request.identity)
    }

    fn commit_dhcp4_state(
        &self,
        request: &Dhcp4LeaseRequest,
        lease: Option<&DhcpLease4>,
        deadline: Instant,
    ) -> Result<(), Error> {
        let current_observed = self.reconcile_observation_with_wifi(deadline);
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit an obsolete DHCPv4 result",
                Retryability::Never,
            ));
        }
        if let Some(observed) = &current_observed
            && !self.dhcp_request_matches_current(request, observed)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to commit a DHCPv4 result for stale intent",
                Retryability::Never,
            ));
        }
        if current_observed.is_none()
            && !matches!(
                request.kind,
                Dhcp4LeaseAction::Expire
                    | Dhcp4LeaseAction::Release
                    | Dhcp4LeaseAction::Cleanup
            )
        {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "cannot confirm current DHCPv4 intent without observation",
                Retryability::AfterDelay,
            ));
        }
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(lease.profile.clone(), lease.clone());
        } else {
            leases.remove(&request.identity.profile);
        }
        let lease_values = leases.values().cloned().collect::<Vec<_>>();
        self.persistence.commit_dhcp4_leases(&lease_values)?;
        runtime.persisted = leases;
        if let Some(session) =
            runtime.sessions.get_mut(&request.identity.profile)
            && session.generation == request.generation
        {
            session.lease = lease.cloned();
            session.obsolete_lease = None;
            session.state = if lease.is_some() {
                Dhcp4SessionState::Bound
            } else {
                Dhcp4SessionState::Released
            };
            session.error = None;
        }
        drop(runtime);
        if let Err(error) = self.reconcile_resolver(current_observed.as_ref()) {
            log::warn!(
                target: "zyrid",
                "resolver reconciliation failed: {error}"
            );
        }
        Ok(())
    }

    fn persist_pending_dhcp_lease(
        &self,
        request: &Dhcp4LeaseRequest,
        lease: Option<&DhcpLease4>,
    ) -> Result<Option<DhcpLease4>, Error> {
        let Some(lease) = lease else {
            return Ok(None);
        };
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime
            .tracker
            .accepts(&request.identity, request.generation)
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "refusing to persist an obsolete DHCPv4 result",
                Retryability::Never,
            ));
        }
        let previous = runtime.persisted.get(&lease.profile).cloned();
        let mut leases = runtime.persisted.clone();
        leases.insert(lease.profile.clone(), lease.clone());
        self.persistence.commit_dhcp4_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(previous)
    }

    fn restore_persisted_dhcp_lease(
        &self,
        profile: &str,
        lease: Option<DhcpLease4>,
    ) -> Result<(), Error> {
        let mut runtime = self
            .dhcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut leases = runtime.persisted.clone();
        if let Some(lease) = lease {
            leases.insert(profile.to_owned(), lease);
        } else {
            leases.remove(profile);
        }
        self.persistence.commit_dhcp4_leases(
            &leases.values().cloned().collect::<Vec<_>>(),
        )?;
        runtime.persisted = leases;
        Ok(())
    }
}

fn active_dhcp4_leases(
    runtime: &Dhcp4Runtime,
    observed: &NetworkState,
    links: &BTreeSet<LinkId>,
) -> Vec<(DhcpLease4, u64)> {
    runtime
        .sessions
        .values()
        .filter_map(|session| {
            let lease = session.lease.as_ref()?;
            if !links.contains(&lease.link)
                || lease.profile != session.identity.profile
                || lease.network_key != session.identity.network_key
                || !runtime
                    .tracker
                    .accepts(&session.identity, session.generation)
            {
                return None;
            }
            let link = observed.interface_by_id(lease.link)?;
            let network_key = dhcp4_network_key(link).ok()?;
            (network_key == session.identity.network_key)
                .then(|| (lease.clone(), session.generation))
        })
        .collect()
}

fn active_dhcp6_leases(
    runtime: &Ipv6Runtime,
    observed: &NetworkState,
    links: &BTreeSet<LinkId>,
) -> Vec<(DhcpLease6, u64)> {
    runtime
        .dhcp6_sessions
        .values()
        .filter_map(|session| {
            let lease = session.lease.as_ref()?;
            if !links.contains(&lease.link)
                || lease.profile != session.identity.profile
                || lease.network_key != session.identity.network_key
                || !runtime
                    .dhcp6_tracker
                    .accepts(&session.identity, session.generation)
            {
                return None;
            }
            let link = observed.interface_by_id(lease.link)?;
            let network_key = ipv6_network_key(link).ok()?;
            (network_key == session.identity.network_key)
                .then(|| (lease.clone(), session.generation))
        })
        .collect()
}

#[derive(Debug, Clone)]
struct Dhcp4SessionCandidate {
    profile: String,
    link: Interface,
    config: zyri::Dhcp4Config,
    identity: Dhcp4SessionIdentity,
    previous: Option<DhcpLease4>,
}

#[derive(Debug, Clone)]
struct ObservedRouteMetric {
    link_name: Option<String>,
    metric: u32,
}

fn ipv4_default_route_metric(route: &zyri::RouteEntry) -> Option<u32> {
    if route.table_id.unwrap_or(MAIN_ROUTE_TABLE) != MAIN_ROUTE_TABLE {
        return None;
    }
    let destination = route.destination.as_deref()?;
    let (address, prefix_len) = destination.split_once('/')?;
    let address = address.parse::<std::net::Ipv4Addr>().ok()?;
    let prefix_len = prefix_len.parse::<u8>().ok()?;
    if address.is_unspecified() && prefix_len == 0 {
        route.metric.and_then(|metric| u32::try_from(metric).ok())
    } else {
        None
    }
}

fn observed_ipv4_default_metrics(
    snapshot: &NetworkState,
) -> Vec<ObservedRouteMetric> {
    snapshot
        .routes
        .running
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|route| {
            ipv4_default_route_metric(route).map(|metric| ObservedRouteMetric {
                link_name: route.next_hop_interface.clone(),
                metric,
            })
        })
        .collect()
}

fn next_available_route_metric(
    mut metric: u32,
    reserved: &BTreeSet<u32>,
    observed: &[ObservedRouteMetric],
    profile: &str,
) -> Result<u32, Error> {
    loop {
        if !reserved.contains(&metric)
            && !observed.iter().any(|used| used.metric == metric)
        {
            return Ok(metric);
        }
        metric = metric.checked_add(1).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "no available DHCPv4 route metric for profile {profile:?}"
                ),
                Retryability::Never,
            )
        })?;
    }
}

fn allocate_dhcp4_route_metrics(
    candidates: &[Dhcp4SessionCandidate],
    observed: &[ObservedRouteMetric],
) -> Result<Vec<u32>, Error> {
    let mut reserved = BTreeSet::new();
    let mut allocations = vec![None; candidates.len()];

    // Keep an existing automatic lease's metrics when they are still
    // available so reconciliation does not renumber a running interface.
    for (index, candidate) in candidates.iter().enumerate() {
        if candidate.config.route_metric.is_some() {
            continue;
        }
        let Some(previous) = candidate.previous.as_ref() else {
            continue;
        };
        let mut lease_metrics = BTreeSet::new();
        lease_metrics.insert(previous.route_metric);
        lease_metrics.extend(previous.routes.iter().map(|route| route.metric));
        let link_name = candidate.link.name();
        let conflicts = lease_metrics.iter().any(|metric| {
            reserved.contains(metric)
                || observed.iter().any(|used| {
                    used.metric == *metric
                        && used.link_name.as_deref() != Some(link_name)
                })
        });
        if !conflicts {
            allocations[index] = Some(previous.route_metric);
            reserved.extend(lease_metrics);
        }
    }

    // Explicit metrics are used exactly and reserve their value for new
    // automatic allocations.
    for (index, candidate) in candidates.iter().enumerate() {
        if let Some(metric) = candidate.config.route_metric {
            allocations[index] = Some(metric);
            reserved.insert(metric);
        }
    }

    // Allocate the lowest available metric at or above the type-based
    // default for every remaining automatic interface.
    for (index, candidate) in candidates.iter().enumerate() {
        if allocations[index].is_some() {
            continue;
        }
        let base = candidate.config.route_metric.unwrap_or_else(|| {
            candidate.link.iface_type().default_route_metric()
        });
        let metric = next_available_route_metric(
            base,
            &reserved,
            observed,
            &candidate.profile,
        )?;
        allocations[index] = Some(metric);
        reserved.insert(metric);
    }

    Ok(allocations
        .into_iter()
        .map(|metric| metric.expect("all metrics allocated"))
        .collect())
}

fn boot_rules_generation(profiles: &BTreeSet<String>) -> u64 {
    let mut generation = 0xcbf2_9ce4_8422_2325_u64;
    for profile in profiles {
        for byte in profile.bytes() {
            generation ^= u64::from(byte);
            generation = generation.wrapping_mul(0x0000_0100_0000_01b3);
        }
        generation ^= 0xff;
        generation = generation.wrapping_mul(0x0000_0100_0000_01b3);
    }
    generation
}

fn cleanup_profile(profile: &str) -> Interface {
    let name: String = profile.chars().take(15).collect();
    let base = BaseInterface {
        name: name.clone(),
        kernel_iface_name: name,
        profile_name: Some(profile.to_owned()),
        state: InterfaceState::Up,
        ipv4: Some(InterfaceIpv4 {
            enabled: Some(false),
            ..InterfaceIpv4::default()
        }),
        ipv6: Some(zyri::InterfaceIpv6 {
            enabled: Some(false),
            ..zyri::InterfaceIpv6::default()
        }),
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn boot_status(
    profile: &zyri::Interface,
    state: zyri::ProfileBootState,
    link: Option<LinkId>,
    link_name: Option<String>,
) -> BootActivationStatus {
    let state = match state {
        zyri::ProfileBootState::Absent => BootActivationState::Absent,
        zyri::ProfileBootState::UdevPending => BootActivationState::UdevPending,
        zyri::ProfileBootState::Ambiguous => BootActivationState::Ambiguous,
        zyri::ProfileBootState::Ready => BootActivationState::Ready,
    };
    BootActivationStatus {
        profile: profile.profile_id().to_owned(),
        state,
        link,
        link_name,
        error: None,
    }
}

struct HostAdapter<'a> {
    observation: &'a ObservationClient,
    executor: &'a zyri_netconf::NetworkExecutor,
}

impl TransactionAdapter for HostAdapter<'_> {
    fn execute(
        &self,
        operation: &NetworkOperation,
        deadline: Instant,
    ) -> Result<(), Error> {
        if let Some(expected) = operation.link() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    "link identity validation has no remaining deadline",
                    Retryability::AfterDelay,
                ));
            }
            let snapshot = self.observation.fresh(remaining)?.0;
            if snapshot.interface_by_id(expected).is_none() {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "target link incarnation {expected} disappeared \
                         before mutation"
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("validate_link_incarnation")
                        .with_resource_id(expected.to_string()),
                ));
            }
        }
        self.executor.execute(operation, deadline)
    }

    fn observe(&self, deadline: Instant) -> Result<NetworkState, Error> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(
                ErrorCode::Timeout,
                "verification has no remaining deadline",
                Retryability::AfterDelay,
            ));
        }
        let (snapshot, _) = self.observation.fresh(remaining)?;
        Ok(snapshot)
    }
}

struct OperationHooks<'a> {
    context: &'a dyn OperationContext,
}

impl TransactionHooks for OperationHooks<'_> {
    fn stage(&self, stage: &str) -> Result<(), Error> {
        self.context.stage(stage)
    }

    fn is_cancelled(&self) -> bool {
        self.context.is_cancelled()
    }

    fn deadline(&self) -> Instant {
        self.context.deadline()
    }

    fn owner(&self) -> u64 {
        self.context.id()
    }
}

fn boot_attempt_allowed(
    boot: &BootRuntime,
    lease: ResourceLeaseKey,
    attempt: &(ResourceLeaseKey, u64, u64),
    now: Instant,
) -> bool {
    if boot.active.contains(&lease) {
        return false;
    }
    if boot.attempted.contains(attempt) {
        return boot
            .retries
            .get(attempt)
            .is_some_and(|retry| boot_retry_due(retry, now));
    }
    true
}

fn retry_delay_ms(attempts: u32) -> u64 {
    let exponent = attempts.min(6);
    1_000_u64.saturating_mul(1_u64 << exponent).min(60_000)
}

fn boot_retry_after(
    retryability: Retryability,
    attempts: u32,
    now: Instant,
) -> BootRetry {
    BootRetry {
        attempts,
        retry_at: (retryability != Retryability::Never)
            .then(|| now + Duration::from_millis(retry_delay_ms(attempts))),
    }
}

fn boot_retry_due(retry: &BootRetry, now: Instant) -> bool {
    retry.retry_at.is_some_and(|deadline| now >= deadline)
}

fn ipsec_configs(
    desired: &NetworkState,
) -> Result<Vec<IpsecInterfaceConfig>, Error> {
    let mut configs = Vec::new();
    for profile in desired.profiles() {
        let Interface::Ipsec(iface) = profile else {
            continue;
        };
        if iface.base.state == InterfaceState::Absent {
            continue;
        }
        let ipsec = iface.ipsec.clone().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "IPsec profile {:?} has no ipsec section",
                    profile.profile_id()
                ),
                Retryability::Never,
            )
        })?;
        configs.push(IpsecInterfaceConfig {
            profile: profile.profile_id().to_owned(),
            up: profile.up(),
            ipsec,
            ipv4: iface.base.ipv4.clone(),
            ipv6: iface.base.ipv6.clone(),
        });
    }
    configs.sort_by(|left, right| left.profile.cmp(&right.profile));
    Ok(configs)
}

fn macsec_configs(
    desired: &NetworkState,
    snapshot: &NetworkState,
) -> Result<Vec<MacsecInterfaceConfig>, Error> {
    let mut configs = Vec::new();
    for link in &desired.virtual_links() {
        let Interface::Macsec(iface) = link else {
            continue;
        };
        let config = iface.macsec.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} has no macsec section",
                    link.profile_id()
                ),
                Retryability::Never,
            )
        })?;
        let parent = config.base_iface.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} has no base-iface",
                    link.profile_id()
                ),
                Retryability::Never,
            )
        })?;
        let profile = desired.profile(link.profile_id()).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("unknown MACsec profile {:?}", link.profile_id()),
                Retryability::Never,
            )
        })?;
        let parent_profile = desired.profile(parent).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidRequest,
                format!("unknown MACsec parent profile {parent:?}"),
                Retryability::Never,
            )
        })?;
        let profile_selector = profile.selector()?;
        let Some(interface) = selector_name(&profile_selector) else {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec profile {:?} must use a name selector",
                    profile.profile_id()
                ),
                Retryability::Never,
            ));
        };
        let parent_selector = parent_profile.selector()?;
        let Some(parent_name) = selector_name(&parent_selector) else {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "MACsec parent profile {parent:?} must use a name selector"
                ),
                Retryability::Never,
            ));
        };
        if snapshot.interface_by_name(&parent_name).is_none() {
            continue;
        }
        configs.push(MacsecInterfaceConfig {
            profile: profile.profile_id().to_owned(),
            interface: config.macsec_iface.clone().unwrap_or(interface),
            parent: parent_name,
            cak: decode_hex(&config.cak)?,
            ckn: decode_hex(&config.ckn)?,
            key_server_priority: config.key_server_priority.unwrap_or(0xff),
            can_be_key_server: config.can_be_key_server,
            replay_window: config.replay_window,
            encrypt: config.encrypt,
        });
    }
    Ok(configs)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, Error> {
    let value = value
        .chars()
        .filter(|character| {
            !character.is_ascii_whitespace() && *character != ':'
        })
        .collect::<String>();
    if value.len() % 2 != 0 {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "MACsec CAK has an odd number of hexadecimal characters",
            Retryability::Never,
        ));
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|chunk| {
            std::str::from_utf8(chunk)
                .ok()
                .and_then(|part| u8::from_str_radix(part, 16).ok())
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidRequest,
                        "MACsec CAK is not hexadecimal",
                        Retryability::Never,
                    )
                })
        })
        .collect()
}

fn selector_name(selector: &zyri::LinkSelector) -> Option<String> {
    match selector {
        zyri::LinkSelector::Name(name) => Some(name.clone()),
        _ => None,
    }
}

fn up_error(code: ErrorCode, message: impl Into<String>, name: &str) -> Error {
    Error::new(code, message, Retryability::Never).with_context(
        ErrorContext::default()
            .with_operation("up")
            .with_resource_id(name),
    )
}

fn down_error(
    code: ErrorCode,
    message: impl Into<String>,
    name: &str,
) -> Error {
    Error::new(code, message, Retryability::Never).with_context(
        ErrorContext::default()
            .with_operation("down")
            .with_resource_id(name),
    )
}

fn wifi_phy_matches_saved_base(phy: &Interface, base: &str) -> bool {
    phy.name() == base
        || phy.profile_id() == base
        || phy.base().kernel_iface_name == base
        || phy.base().profile_name.as_deref() == Some(base)
        || phy
            .base()
            .permanent_mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
        || phy
            .base()
            .mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
}

fn connected_wifi_link<'a>(
    cfg: &Interface,
    snapshot: &'a NetworkState,
) -> Option<&'a Interface> {
    let wifi = cfg.wifi()?;
    if wifi.ssid.is_empty() {
        return None;
    }
    snapshot.interfaces.iter().find(|link| {
        link.iface_type() == InterfaceType::WifiPhy
            && link.wifi().is_some_and(|observed| {
                observed.ssid == wifi.ssid
                    && observed.state == Some(zyri::WifiState::Completed)
            })
            && wifi
                .base_iface
                .as_deref()
                .filter(|base| !base.is_empty())
                .is_none_or(|base| wifi_phy_matches_saved_base(link, base))
    })
}

fn wifi_cfg_matches_route_name(cfg: &Interface, name: &str) -> bool {
    cfg.name() == name
        || cfg.profile_id() == name
        || cfg.base().profile_name.as_deref() == Some(name)
        || cfg.wifi().is_some_and(|wifi| wifi.ssid == name)
}

fn route_targets_wifi_cfg(route: &zyri::RouteEntry, cfg: &Interface) -> bool {
    route
        .next_hop_interface
        .as_deref()
        .is_some_and(|target| wifi_cfg_matches_route_name(cfg, target))
}

fn rule_targets_wifi_cfg(rule: &zyri::RouteRuleEntry, cfg: &Interface) -> bool {
    rule.iif
        .as_deref()
        .is_some_and(|target| wifi_cfg_matches_route_name(cfg, target))
}

fn wifi_phy_address_purge_plan(
    managed: &[ManagedWifiPhy],
    purge_links: &BTreeSet<LinkId>,
    snapshot: &NetworkState,
) -> Plan {
    let mut resources = Vec::new();
    for phy in managed.iter().filter(|phy| purge_links.contains(&phy.link)) {
        let Some(observed) = snapshot.interface_by_id(phy.link) else {
            continue;
        };
        let mut resource = ResourcePlan::new(
            zyri::ResourceLeaseKey::Link(phy.link),
            Some(phy.interface.profile_id().to_owned()),
        );
        let base = observed.base();
        for route in snapshot
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|route| {
                route.next_hop_interface.as_deref()
                    == Some(phy.observed_name.as_str())
            })
        {
            let Some(family) = observed_route_family(route) else {
                continue;
            };
            let managed_route = ManagedRoute {
                link: phy.link,
                link_name: phy.observed_name.clone(),
                family,
                destination: route
                    .destination
                    .as_deref()
                    .and_then(parse_route_prefix),
                gateway: route
                    .next_hop_address
                    .as_deref()
                    .and_then(parse_route_gateway),
                preferred_source: route
                    .source
                    .as_deref()
                    .and_then(|value| value.parse().ok()),
                table: route.table_id.unwrap_or(MAIN_ROUTE_TABLE),
                metric: route
                    .metric
                    .and_then(|metric| u32::try_from(metric).ok()),
                weight: None,
                route_type: None,
                cwnd: None,
                initcwnd: None,
                initrwnd: None,
                mtu: None,
                quickack: None,
                advmss: None,
                protocol: ManagedRouteProtocol::Static,
                lifetime_seconds: None,

                multipath: Vec::new(),
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed_route.clone()),
                NetworkOperation::AddRoute(managed_route),
            ));
        }
        for address in base
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_ref())
            .into_iter()
            .flatten()
        {
            let id = AddressId {
                link: phy.link,
                address: address.ip,
                prefix_len: address.prefix_length,
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id),
            ));
        }
        for address in base
            .ipv6
            .as_ref()
            .and_then(|ipv6| ipv6.addresses.as_ref())
            .into_iter()
            .flatten()
            .filter(|address| {
                !matches!(address.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
            })
        {
            let id = AddressId {
                link: phy.link,
                address: address.ip,
                prefix_len: address.prefix_length,
            };
            resource.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id),
            ));
        }
        if !resource.operations.is_empty() {
            resources.push(resource);
        }
    }
    Plan { resources }
}

fn observed_route_family(route: &zyri::RouteEntry) -> Option<IpFamily> {
    route
        .destination
        .as_deref()
        .and_then(parse_route_prefix)
        .map(IpPrefix::family)
        .or_else(|| {
            route
                .next_hop_address
                .as_deref()
                .and_then(parse_route_gateway)
                .map(IpFamily::of)
        })
        .or_else(|| {
            route
                .source
                .as_deref()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .map(IpFamily::of)
        })
}

fn parse_route_prefix(value: &str) -> Option<IpPrefix> {
    let (address, prefix_len) = value.split_once('/')?;
    IpPrefix::new(address.parse().ok()?, prefix_len.parse().ok()?).ok()
}

fn parse_route_gateway(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .filter(|address| !address.is_unspecified())
}

fn cleanup_wifi_purge_failure(
    service: &ConfigurationService,
    links: &BTreeSet<LinkId>,
    keys: &[(LinkId, String, u64)],
) {
    let mut runtime = service
        .wifi_links
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for link in links {
        if let Some(state) = runtime.get_mut(link) {
            state.purge_in_flight = false;
            state.purge_timer_scheduled = false;
            state.purge_deadline =
                Some(Instant::now() + WIFI_DISCONNECT_PURGE_GRACE);
        }
    }
    drop(runtime);
    let mut attempts = service
        .wifi_l3
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (link, ssid, signature) in keys {
        if attempts.get(link).is_some_and(|attempt| {
            attempt.ssid == *ssid && attempt.signature == *signature
        }) {
            attempts.remove(link);
        }
    }
}

fn update_wifi_link_runtime(
    managed: &[ManagedWifiPhy],
    runtime: &mut BTreeMap<LinkId, WifiLinkRuntime>,
    now: Instant,
) -> WifiPurgeDecision {
    let present = managed.iter().map(|phy| phy.link).collect::<BTreeSet<_>>();
    runtime
        .retain(|link, state| present.contains(link) || state.purge_in_flight);

    let mut decision = WifiPurgeDecision::default();
    for phy in managed {
        let state = runtime.entry(phy.link).or_default();
        if let Some(ssid) = phy.ssid.as_deref() {
            let previous = state.last_ssid.as_deref();
            let changed = previous.is_some_and(|previous| previous != ssid);
            if previous.is_none() || changed {
                // First association after boot (or SSID change) must apply
                // the matching wifi-cfg layer-3 state. There is no boot
                // activation for a bare wifi-phy anymore.
                state.needs_l3_reapply = true;
            }
            if changed {
                state.needs_purge = true;
            }
            if !state.needs_purge {
                state.purge_deadline = None;
                state.purge_timer_scheduled = false;
            }
            state.last_ssid = Some(ssid.to_owned());
        } else if matches!(phy.wifi_state, None | Some(WifiState::Disconnected))
            && (state.last_ssid.is_some() || phy.has_l3)
            && !state.needs_purge
            && state.purge_deadline.is_none()
        {
            state.purge_deadline = Some(now + WIFI_DISCONNECT_PURGE_GRACE);
        }

        if state.purge_deadline.is_some_and(|deadline| now >= deadline) {
            state.needs_purge = true;
            state.purge_deadline = None;
            state.purge_timer_scheduled = false;
        }
        if state.needs_purge
            && !state.purge_in_flight
            && state.purge_deadline.is_none_or(|deadline| now >= deadline)
        {
            state.purge_deadline = None;
            state.purge_in_flight = true;
            decision.purge_links.insert(phy.link);
            if phy.ssid.is_none() {
                decision.disconnected_links.insert(phy.link);
            }
        }
    }
    for phy in managed {
        if runtime.get(&phy.link).is_some_and(|state| {
            state.needs_purge && !decision.purge_links.contains(&phy.link)
                || state.purge_in_flight
                    && !decision.purge_links.contains(&phy.link)
        }) {
            decision.l3_blocked_links.insert(phy.link);
        }
    }
    decision
}

fn managed_wifi_phys(
    source: &NetworkState,
    runtime_desired: Option<&NetworkState>,
    snapshot: &NetworkState,
) -> Vec<ManagedWifiPhy> {
    let mut profile_ids = BTreeSet::new();
    for cfg in source.interfaces.wifi_profiles() {
        if !cfg.up() {
            continue;
        }
        if runtime_desired.is_some_and(|desired| {
            desired
                .interfaces
                .wifi_cfg(cfg.profile_id())
                .is_some_and(|runtime| !runtime.up())
        }) {
            continue;
        }
        let Some(base) = cfg.wifi().and_then(|wifi| wifi.base_iface.as_deref())
        else {
            continue;
        };
        if let Some(phy) = source.profile(base)
            && phy.iface_type() == InterfaceType::WifiPhy
        {
            profile_ids.insert(phy.profile_id().to_owned());
        }
    }
    for profile in source.profiles() {
        if profile.iface_type() == InterfaceType::WifiPhy
            && profile.up()
            && profile.wifi().is_some()
        {
            profile_ids.insert(profile.profile_id().to_owned());
        }
    }

    let mut managed = Vec::new();
    for profile_id in profile_ids {
        let Some(profile) = source.profile(&profile_id) else {
            continue;
        };
        let Some(observed) = observed_wifi_phy(profile, snapshot) else {
            continue;
        };
        let wifi_state = observed.wifi().and_then(|wifi| wifi.state);
        let ssid = observed
            .wifi()
            .filter(|wifi| {
                wifi.state == Some(zyri::WifiState::Completed)
                    && !wifi.ssid.is_empty()
            })
            .map(|wifi| wifi.ssid.clone());
        managed.push(ManagedWifiPhy {
            link: observed.link_id(),
            interface: profile.clone(),
            observed_name: observed.name().to_owned(),
            ssid,
            wifi_state,
            has_l3: wifi_phy_has_l3(observed, snapshot),
        });
    }
    managed
}

fn observed_wifi_phy<'a>(
    profile: &Interface,
    snapshot: &'a NetworkState,
) -> Option<&'a Interface> {
    let selector = profile.selector().ok()?;
    snapshot.interfaces.iter().find(|interface| {
        interface.iface_type() == InterfaceType::WifiPhy
            && selector.matches(interface)
    })
}

fn wifi_phy_has_l3(observed: &Interface, snapshot: &NetworkState) -> bool {
    let base = observed.base();
    let has_ipv4 = base
        .ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.addresses.as_ref())
        .is_some_and(|addresses| !addresses.is_empty());
    let has_ipv6 = base
        .ipv6
        .as_ref()
        .and_then(|ipv6| ipv6.addresses.as_ref())
        .is_some_and(|addresses| {
            addresses.iter().any(|address| {
                !matches!(address.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
            })
        });
    let has_routes = snapshot
        .routes
        .running
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|route| {
            route.next_hop_interface.as_deref() == Some(observed.name())
        });
    has_ipv4 || has_ipv6 || has_routes
}

fn wifi_phy_purge_state(
    managed: &[ManagedWifiPhy],
    purge_links: &BTreeSet<LinkId>,
    snapshot: &NetworkState,
    version: u32,
) -> NetworkState {
    let mut state = NetworkState::empty();
    state.version = version;
    let mut routes = Vec::new();
    for phy in managed.iter().filter(|phy| purge_links.contains(&phy.link)) {
        let mut interface = phy.interface.clone();
        interface.base_mut().state = InterfaceState::Up;
        interface.base_mut().ipv4 = Some(InterfaceIpv4 {
            enabled: Some(false),
            dhcp: Some(false),
            addresses: Some(Vec::new()),
            ..InterfaceIpv4::default()
        });
        interface.base_mut().ipv6 = Some(InterfaceIpv6 {
            enabled: Some(true),
            dhcp: Some(false),
            autoconf: Some(false),
            addresses: Some(Vec::new()),
            ..InterfaceIpv6::default()
        });
        state.interfaces.push(interface);
        for route in snapshot
            .routes
            .running
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|route| {
                route.next_hop_interface.as_deref()
                    == Some(phy.observed_name.as_str())
            })
        {
            let mut route = route.clone();
            route.state = Some(RouteState::Absent);
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
    }
    state.routes.config = (!routes.is_empty()).then_some(routes);
    state
}

/// Drops the previously projected layer-3 fields of PHYs being reassigned.
///
/// A `wifi-cfg` profile owns the PHY layer-3 while its SSID is associated.
/// The internal L3 state is a partial document, so merging it over the old
/// projection would inherit omitted fields such as the static address or
/// DHCP options of the previously connected SSID. The new projection must
/// replace those fields instead of partially merging with them.
fn clear_projected_wifi_phy_l3(
    previous: &mut NetworkState,
    desired: &NetworkState,
) {
    let targets = desired
        .interfaces
        .iter()
        .filter(|interface| interface.iface_type() == InterfaceType::WifiPhy)
        .collect::<Vec<_>>();
    if targets.is_empty() {
        return;
    }
    for interface in previous.interfaces.iter_mut() {
        if interface.iface_type() != InterfaceType::WifiPhy
            || !targets
                .iter()
                .any(|target| same_interface(interface, target))
        {
            continue;
        }
        let base = interface.base_mut();
        base.ipv4 = None;
        base.ipv6 = None;
    }
}

fn wifi_l3_signature(
    cfg: &Interface,
    routes: &[zyri::RouteEntry],
    rules: &[zyri::RouteRuleEntry],
) -> u64 {
    let mut hasher = DefaultHasher::new();
    format!(
        "{:?}{:?}{routes:?}{rules:?}",
        cfg.base().ipv4,
        cfg.base().ipv6
    )
    .hash(&mut hasher);
    hasher.finish()
}

/// Finds a saved profile by profile ID, interface name, kernel name, or SSID.
fn find_saved_profile<'a>(
    saved: &'a NetworkState,
    name: &str,
) -> Option<&'a Interface> {
    saved.interfaces.iter().find(|profile| {
        profile_matches_name(profile, name)
            || profile.wifi().is_some_and(|wifi| wifi.ssid == name)
    })
}

fn profile_matches_name(profile: &Interface, name: &str) -> bool {
    profile.profile_id() == name
        || profile.name() == name
        || profile.base().kernel_iface_name == name
        || profile.base().profile_name.as_deref() == Some(name)
}

/// Builds the partial state used by an explicit `up` action.
///
/// The target profile and its routes and route rules are taken from the saved
/// document. A `wifi-cfg` profile also carries its bound PHY so the partial
/// state passes validation and the Wi-Fi worker can activate it.
fn up_state_for_profile(
    saved: &NetworkState,
    profile: &Interface,
) -> NetworkState {
    let mut aliases = profile_name_aliases(profile);
    let mut interfaces = Vec::new();
    if profile.iface_type() == InterfaceType::WifiCfg
        && let Some(base) =
            profile.wifi().and_then(|wifi| wifi.base_iface.as_deref())
        && let Some(phy) = saved.profile(base)
    {
        let mut phy = phy.clone();
        // A Wi-Fi profile cannot be activated without its PHY.
        phy.base_mut().state = InterfaceState::Up;
        let phy_id = phy.profile_id().to_owned();
        let phy_name = phy.name().to_owned();
        let phy_kernel = phy.base().kernel_iface_name.clone();
        let phy_mac = phy
            .base()
            .permanent_mac_address
            .as_deref()
            .or(phy.base().mac_address.as_deref())
            .map(str::to_owned);
        aliases.extend(profile_name_aliases(&phy));
        interfaces.push(phy);
        // Keep the other saved networks bound to this PHY as fallback, with
        // the requested profile pushed last so it gets the highest priority.
        for fallback in saved.interfaces.wifi_profiles() {
            if fallback.profile_id() == profile.profile_id() || !fallback.up() {
                continue;
            }
            let Some(fallback_wifi) = fallback.wifi() else {
                continue;
            };
            let targets_phy = match fallback_wifi.base_iface.as_deref() {
                Some(base) if !base.is_empty() => {
                    base == phy_id
                        || base == phy_name
                        || base == phy_kernel
                        || phy_mac
                            .as_deref()
                            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
                }
                _ => true,
            };
            if !targets_phy {
                continue;
            }
            let mut fallback = fallback.clone();
            fallback.base_mut().state = InterfaceState::Up;
            aliases.extend(profile_name_aliases(&fallback));
            interfaces.push(fallback);
        }
    }
    let mut target = profile.clone();
    target.base_mut().state = InterfaceState::Up;
    interfaces.push(target);
    let mut state = NetworkState::from_interfaces(interfaces);

    let routes = saved
        .routes
        .config
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| route.state.is_none())
        .filter(|route| {
            route
                .next_hop_interface
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .collect::<Vec<_>>();
    state.routes.config = (!routes.is_empty()).then_some(routes);

    let rules = saved
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|rule| rule.state.is_none())
        .filter(|rule| {
            rule.iif
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .collect::<Vec<_>>();
    if !rules.is_empty() {
        state.route_rules = Some(RouteRules {
            running: None,
            config: Some(rules),
        });
    }
    state
}

/// Builds the partial state used by an explicit `down` action.
///
/// Virtual profiles are removed from the runtime state, physical profiles are
/// administratively downed with their configured L3 state purged, and a
/// `wifi-cfg` profile is kept in the document as down so the Wi-Fi worker
/// drops its network from the PHY policy.
fn down_state_for_profile(
    saved: &NetworkState,
    profile: &Interface,
) -> NetworkState {
    let mut target = profile.clone();
    target.base_mut().state = InterfaceState::Down;
    if profile.iface_type() == InterfaceType::WifiCfg {
        return NetworkState::from_interfaces(vec![target]);
    }

    let aliases = profile_name_aliases(profile);
    if is_virtual_profile(profile) {
        target.base_mut().state = InterfaceState::Absent;
    }
    // Explicit values are required: a partial merge would otherwise keep the
    // saved DHCP and address properties.
    target.base_mut().ipv4 = Some(InterfaceIpv4 {
        enabled: Some(false),
        dhcp: Some(false),
        addresses: Some(Vec::new()),
        ..InterfaceIpv4::default()
    });
    target.base_mut().ipv6 = Some(InterfaceIpv6 {
        enabled: Some(true),
        dhcp: Some(false),
        autoconf: Some(false),
        addresses: Some(Vec::new()),
        ..InterfaceIpv6::default()
    });
    let mut state = NetworkState::from_interfaces(vec![target]);

    let routes = saved
        .routes
        .config
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| {
            route
                .next_hop_interface
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .map(|mut route| {
            route.state = Some(RouteState::Absent);
            route
        })
        .collect::<Vec<_>>();
    state.routes.config = (!routes.is_empty()).then_some(routes);

    let rules = saved
        .route_rules
        .as_ref()
        .and_then(|rules| rules.config.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|rule| {
            rule.iif
                .as_deref()
                .is_some_and(|interface| aliases.contains(interface))
        })
        .cloned()
        .map(|mut rule| {
            rule.state = Some(RouteRuleState::Absent);
            rule
        })
        .collect::<Vec<_>>();
    if !rules.is_empty() {
        state.route_rules = Some(RouteRules {
            running: None,
            config: Some(rules),
        });
    }
    state
}

fn is_virtual_profile(profile: &Interface) -> bool {
    matches!(
        profile.iface_type(),
        InterfaceType::Dummy
            | InterfaceType::Veth
            | InterfaceType::LinuxBridge
            | InterfaceType::Bond
            | InterfaceType::Vlan
            | InterfaceType::IpVlan
            | InterfaceType::Vrf
            | InterfaceType::Vxlan
            | InterfaceType::IpTunnel
            | InterfaceType::Wireguard
            | InterfaceType::Macsec
            | InterfaceType::Hsr
    )
}

fn profile_name_aliases(profile: &Interface) -> BTreeSet<String> {
    let kernel_name = profile.base().kernel_iface_name.as_str();
    let mut aliases = BTreeSet::new();
    for name in [
        Some(profile.name()),
        Some(profile.profile_id()),
        profile.base().profile_name.as_deref(),
        (!kernel_name.is_empty()).then_some(kernel_name),
        profile.wifi().map(|wifi| wifi.ssid.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        aliases.insert(name.to_owned());
    }
    aliases
}

/// Returns the Wi-Fi worker profile and SSID that an explicit `up` must wait
/// for, matching nipart's Wi-Fi activation wait.
fn wifi_activation_target(
    saved: &NetworkState,
    profile: &Interface,
) -> Option<(String, String)> {
    match profile {
        Interface::WifiCfg(cfg) => {
            let wifi = cfg.wifi.as_ref()?;
            let base = saved.profile(wifi.base_iface.as_deref()?)?;
            Some((base.profile_id().to_owned(), wifi.ssid.clone()))
        }
        Interface::WifiPhy(phy) => {
            let wifi = phy.wifi.as_ref()?;
            Some((phy.base.profile_id().to_owned(), wifi.ssid.clone()))
        }
        _ => None,
    }
}

fn wifi_connect_rollback_state(
    previous: Option<&NetworkState>,
    attempted: &NetworkState,
) -> NetworkState {
    let mut rollback = previous.cloned().unwrap_or_default();
    let previous_networks = previous
        .map(|state| {
            state
                .interfaces
                .wifi_profiles()
                .filter_map(|interface| interface.wifi())
                .map(|wifi| wifi.ssid.clone())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    for interface in attempted.interfaces.wifi_profiles() {
        let Some(wifi) = interface.wifi() else {
            continue;
        };
        if previous_networks.contains(&wifi.ssid) {
            continue;
        }
        let mut absent = interface.clone();
        absent.base_mut().state = InterfaceState::Absent;
        rollback.interfaces.push(absent);
    }
    rollback
}

fn prepare_wifi_connect(
    desired: &mut NetworkState,
    snapshot: &NetworkState,
    ssid: &str,
    password: Option<String>,
    hidden: bool,
) -> Result<String, Error> {
    let target_link = snapshot
        .interfaces
        .iter()
        .find(|interface| interface.iface_type() == InterfaceType::WifiPhy)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "no Wi-Fi interface is present",
                Retryability::AfterExternalChange,
            )
        })?;
    let existing_profile = desired
        .profiles()
        .find(|profile| {
            profile.iface_type() == InterfaceType::WifiPhy
                && profile.selector().is_ok_and(|selector| {
                    snapshot.interfaces.iter().any(|interface| {
                        interface.iface_type() == InterfaceType::WifiPhy
                            && selector.matches(interface)
                    })
                })
        })
        .or_else(|| {
            desired.profiles().find(|profile| {
                profile.iface_type() == InterfaceType::WifiPhy
                    && (profile.profile_id() == ssid
                        || profile.name() == target_link.name()
                        || profile.base().kernel_iface_name
                            == target_link.name())
            })
        })
        .map(|profile| profile.profile_id().to_owned());

    let profile_id = if let Some(profile_id) = existing_profile {
        let profile = desired
            .interfaces
            .get_mut(&profile_id)
            .expect("existing Wi-Fi profile");
        profile.base_mut().state = InterfaceState::Up;
        profile.base_mut().auto_connect =
            Some(InterfaceAutoConnect::Bool(true));
        if profile.base().dhcp4().is_none() && profile.addresses().is_empty() {
            profile.base_mut().ipv4 = Some(InterfaceIpv4 {
                enabled: Some(true),
                dhcp: Some(true),
                ..InterfaceIpv4::default()
            });
        }
        profile_id
    } else {
        let mut suffix = 1_u32;
        let mut profile_id = ssid.to_owned();
        while desired.profile(&profile_id).is_some() {
            profile_id = format!("wifi-{ssid}-{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let mac = target_link
            .base()
            .permanent_mac_address
            .as_deref()
            .or(target_link.base().mac_address.as_deref())
            .filter(|value| !value.is_empty());
        let base = BaseInterface {
            name: target_link.name().to_owned(),
            kernel_iface_name: target_link.name().to_owned(),
            profile_name: Some(profile_id.clone()),
            identifier: mac.map(|_| InterfaceIdentifier::MacAddress),
            state: InterfaceState::Up,
            auto_connect: Some(InterfaceAutoConnect::Bool(true)),
            mac_address: mac.map(str::to_owned),
            ipv4: Some(InterfaceIpv4 {
                enabled: Some(true),
                dhcp: Some(true),
                ..InterfaceIpv4::default()
            }),
            ..BaseInterface::default()
        };
        desired
            .interfaces
            .push(Interface::WifiPhy(zyri::WifiPhyInterface {
                base,
                wifi: None,
            }));
        profile_id
    };

    desired.interfaces.retain(|interface| {
        !(interface.iface_type() == InterfaceType::WifiCfg
            && interface.wifi().is_some_and(|wifi| wifi.ssid == ssid))
    });
    let base = BaseInterface {
        name: ssid.to_owned(),
        profile_name: Some(ssid.to_owned()),
        state: InterfaceState::Up,
        auto_connect: Some(InterfaceAutoConnect::Bool(true)),
        ..BaseInterface::default()
    };
    desired
        .interfaces
        .push(Interface::WifiCfg(WifiCfgInterface {
            base,
            wifi: Some(WifiConfig {
                ssid: ssid.to_owned(),
                state: None,
                auth_type: Some(if password.is_some() {
                    WifiAuthType::Wpa2Psk
                } else {
                    WifiAuthType::Open
                }),
                bssid: None,
                password,
                hidden,
                base_iface: Some(profile_id.clone()),
                generation: None,
                frequency_mhz: None,
                rx_bitrate_mb: None,
                tx_bitrate_mb: None,
                signal_dbm: None,
                signal_percent: None,
            }),
        }));
    let mut seen_profiles = std::collections::HashSet::new();
    let mut deduplicated = Vec::with_capacity(desired.interfaces.len());
    for interface in desired.interfaces.iter().cloned() {
        if interface.iface_type() == InterfaceType::WifiPhy
            && !seen_profiles.insert(interface.profile_id().to_owned())
        {
            continue;
        }
        deduplicated.push(interface);
    }
    desired.interfaces = zyri::Interfaces::from_vec(deduplicated);
    Ok(profile_id)
}

fn parse_running_dns_resolver(content: &str) -> Option<DnsResolverClient> {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    let mut options = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((keyword, values)) = line.split_once(char::is_whitespace)
        else {
            continue;
        };
        let values = values
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if values.is_empty() {
            continue;
        }
        match keyword {
            "nameserver" | "server" => servers.extend(values),
            "search" | "domain" => search.extend(values),
            "options" => options.extend(values),
            _ => {}
        }
    }
    if servers.is_empty() && search.is_empty() && options.is_empty() {
        None
    } else {
        Some(DnsResolverClient {
            server: (!servers.is_empty()).then_some(servers),
            search: (!search.is_empty()).then_some(search),
            options: (!options.is_empty()).then_some(options),
        })
    }
}

/// Restores the pre-apply interface order after an internal partial apply.
///
/// Partial applies place submitted interfaces ahead of omitted saved
/// profiles. Wi-Fi profile order is the generated priority order, so
/// internal Wi-Fi layer-3 work must not reorder existing profiles in the
/// committed desired state.
fn restore_interface_order(
    desired: &mut NetworkState,
    previous: Option<&NetworkState>,
) {
    let Some(previous) = previous else {
        return;
    };
    let mut remaining = desired.interfaces.clone().into_vec();
    let mut ordered = Vec::with_capacity(remaining.len());
    for old in previous.interfaces.iter() {
        let Some(index) = remaining
            .iter()
            .position(|candidate| same_interface(candidate, old))
        else {
            continue;
        };
        ordered.push(remaining.remove(index));
    }
    ordered.extend(remaining);
    desired.interfaces = zyri::Interfaces::from_vec(ordered);
}

fn same_interface(left: &Interface, right: &Interface) -> bool {
    left.iface_type() == right.iface_type()
        && (left.profile_id() == right.profile_id()
            || left.name() == right.name()
            || (!left.base().kernel_iface_name.is_empty()
                && left.base().kernel_iface_name
                    == right.base().kernel_iface_name))
}

fn with_operation(error: Error, operation_id: u64) -> Error {
    error.with_context(
        ErrorContext::default().with_transaction_id(operation_id.to_string()),
    )
}

fn warn_on_error<T>(operation: &str, result: Result<T, Error>) {
    if let Err(error) = result {
        log::warn!(target: "zyrid", "{operation} failed: {error}");
    }
}

async fn run_reconciliation_worker(
    service: Arc<ConfigurationService>,
    mut triggers: tokio::sync::mpsc::Receiver<()>,
    to_switch: EventSender,
    stop: Arc<AtomicBool>,
) {
    while triggers.recv().await.is_some() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let snapshot = match service
            .observation
            .fresh_for_reconcile_async(Duration::from_secs(2))
            .await
        {
            Ok((snapshot, _)) => Some(snapshot),
            Err(error) => {
                log::warn!(
                    target: "zyrid",
                    "reconciliation observation failed: {error}"
                );
                None
            }
        };
        if stop.load(Ordering::Acquire) {
            continue;
        }
        let reconcile_service = Arc::clone(&service);
        let reconcile_switch = to_switch.clone();
        if tokio::task::spawn_blocking(move || {
            reconcile_service.reconcile_snapshot(snapshot, &reconcile_switch);
        })
        .await
        .is_err()
        {
            log::warn!(target: "zyrid", "reconciliation worker panicked");
        }
    }
}

fn commander_event_is_shutdown(event: &Event) -> bool {
    matches!(event.payload, EventPayload::Shutdown)
        || matches!(
            event.payload,
            EventPayload::Reconcile(ReconcileKind::Control)
        )
}

fn commander_event_requests_reconcile(event: &Event) -> bool {
    match &event.payload {
        EventPayload::Reconcile(_)
        | EventPayload::Link(LinkEvent::Observation { .. })
        | EventPayload::Link(LinkEvent::Satisfied { .. }) => true,
        EventPayload::Wifi(event) => event.is_notification(),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_commander_event(
    service: &Arc<ConfigurationService>,
    observation: &Arc<ObservationService>,
    to_switch: &EventSender,
    operations: &Arc<PendingOperations>,
    queries: &Arc<PendingQueries>,
    observations: &Arc<PendingObservationQueries>,
    policy: &DaemonPolicy,
    epoch: Instant,
    event: Event,
) {
    let task_id = event.task_id;
    let generation = event.generation;
    let source = event.src;
    let observed_at = event.observed_at;
    let timeout = event.timeout;
    match event.payload {
        EventPayload::Api(ApiEvent::Request { request, peer }) => {
            let context = RequestContext {
                peer,
                observation: service.observation.clone(),
                configuration: Arc::clone(service),
                event_tx: to_switch.clone(),
                operations: Arc::clone(operations),
                queries: Arc::clone(queries),
                policy: policy.clone(),
                epoch,
                received_at: observed_at,
            };
            let reply_to = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let reply = process_request(context, request);
                reply_to.send_api_reply(task_id, generation, reply);
            });
        }
        EventPayload::Api(ApiEvent::Cancel { operation }) => {
            log::debug!(
                target: "zyrid",
                "API task {} cancelled during {operation}",
                event.task_id
            );
        }
        EventPayload::Api(ApiEvent::Reply { .. }) => {
            log::debug!(
                target: "zyrid",
                "commander ignored an API reply event"
            );
        }
        EventPayload::Log(log_event) => {
            write_log_event(task_id, &log_event);
            if !task_id.is_nil() {
                to_switch.send_api_log(task_id, generation, log_event);
            }
        }
        EventPayload::Operation(OperationEvent::Completed {
            result, ..
        }) => {
            operations.complete(task_id, result);
            to_switch.notify_observation(generation);
        }
        EventPayload::Ping { .. }
        | EventPayload::Pong { .. }
        | EventPayload::StopSwitch => {}
        EventPayload::Dhcp4(crate::switch::Dhcp4Event::Status(status)) => {
            queries.complete(task_id, QueryReply::Dhcp4(status));
        }
        EventPayload::Dhcp4(event) => {
            dispatch_dhcp4_event(
                service, to_switch, task_id, generation, event,
            );
        }
        EventPayload::Dhcp6(crate::switch::Dhcp6Event::Status(status)) => {
            queries.complete(task_id, QueryReply::Dhcp6(status));
        }
        EventPayload::Dhcp6(event) => {
            dispatch_dhcp6_event(
                service, to_switch, task_id, generation, event,
            );
        }
        EventPayload::Wifi(event) => {
            dispatch_wifi_event(queries, task_id, event);
        }
        EventPayload::Macsec(event) => {
            if let MacsecEvent::SyncResult {
                generation,
                result: Err(error),
            } = &event
            {
                log::warn!(
                    target: "zyrid",
                    "MACsec generation {generation} synchronization failed: \
                     {error}"
                );
            }
            queries.complete(task_id, QueryReply::Macsec(Ok(event)));
        }
        EventPayload::Ipsec(event) => {
            if let IpsecEvent::SyncResult {
                generation,
                result: Err(error),
            } = &event
            {
                log::warn!(
                    target: "zyrid",
                    "IPsec generation {generation} synchronization failed: \
                     {error}"
                );
            }
            queries.complete(task_id, QueryReply::Ipsec(Ok(event)));
        }
        EventPayload::Observe(event) => {
            dispatch_observe_event(
                observation,
                to_switch,
                observations,
                task_id,
                source,
                observed_at,
                timeout,
                event,
            )
            .await;
        }
        EventPayload::Link(_)
        | EventPayload::Operation(OperationEvent::Progress { .. })
        | EventPayload::Apply(_)
        | EventPayload::EndpointStopped(_)
        | EventPayload::Reconcile(_)
        | EventPayload::Shutdown => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_observe_event(
    observation: &ObservationService,
    to_switch: &EventSender,
    pending: &PendingObservationQueries,
    task_id: TaskId,
    source: Endpoint,
    observed_at: Instant,
    timeout: Option<Duration>,
    event: ObserveEvent,
) {
    match event {
        ObserveEvent::Query { mode } => {
            let timeout = timeout.unwrap_or(Duration::from_secs(2));
            let remaining = timeout.saturating_sub(
                Instant::now().saturating_duration_since(observed_at),
            );
            let result = if remaining.is_zero() {
                Err(Error::new(
                    ErrorCode::Timeout,
                    "observed-state query was queued past its deadline",
                    Retryability::AfterDelay,
                ))
            } else {
                match mode {
                    ObserveMode::Full => {
                        observation.fresh_async(remaining).await
                    }
                    ObserveMode::Reconcile => {
                        observation.fresh_for_reconcile_async(remaining).await
                    }
                }
                .map(|(state, health)| ObservationSnapshot {
                    state: Box::new(state),
                    health,
                })
            };
            to_switch.reply_observation(source, task_id, result);
        }
        ObserveEvent::Reply { result } => {
            pending.complete(task_id, result);
        }
        ObserveEvent::SetLinkInterest { selectors } => {
            observation.set_link_interest_selectors(selectors);
        }
        ObserveEvent::SetLinkMonitorActive { active } => {
            observation.set_link_monitor_active(active);
        }
        ObserveEvent::SetUdevMonitorActive { active } => {
            observation.set_udev_monitor_active(active);
        }
    }
}

fn dispatch_wifi_event(
    queries: &Arc<PendingQueries>,
    task_id: TaskId,
    event: WifiEvent,
) {
    if let WifiEvent::Reply(result) = event {
        queries.complete(task_id, QueryReply::Wifi(result));
    }
}

fn dispatch_dhcp6_event(
    service: &Arc<ConfigurationService>,
    to_switch: &EventSender,
    task_id: TaskId,
    generation: u64,
    event: crate::switch::Dhcp6Event,
) {
    use crate::switch::Dhcp6Event;

    match event {
        Dhcp6Event::LeaseChanged { previous, lease } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.apply_dhcp6_lease(
                    *lease,
                    previous.map(|lease| *lease),
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to apply a DHCPv6 lease notification: \
                         {error}"
                    );
                }
            });
        }
        Dhcp6Event::LeaseExpired { lease, .. } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) =
                    service.withdraw_dhcp6_lease(*lease, generation, &operation)
                {
                    log::warn!(
                        target: "zyrid",
                        "failed to withdraw an expired DHCPv6 lease: \
                         {error}"
                    );
                }
            });
        }
        Dhcp6Event::SessionStarted { profile, .. } => {
            service.note_dhcp6_session_started(&profile, generation);
        }
        Dhcp6Event::Failed { profile, error, .. } => {
            service.note_dhcp6_failure(&profile, error, generation);
        }
        Dhcp6Event::SessionStopped { profile, .. } => {
            service.note_dhcp6_session_stopped(&profile, generation);
        }
        Dhcp6Event::Sync { .. }
        | Dhcp6Event::Release { .. }
        | Dhcp6Event::Query
        | Dhcp6Event::Status(_) => {}
    }
}

fn dispatch_dhcp4_event(
    service: &Arc<ConfigurationService>,
    to_switch: &EventSender,
    task_id: TaskId,
    generation: u64,
    event: crate::switch::Dhcp4Event,
) {
    use crate::switch::Dhcp4Event;

    match event {
        Dhcp4Event::LeaseChanged { previous, lease } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) = service.apply_dhcp4_lease(
                    *lease,
                    previous.map(|lease| *lease),
                    generation,
                    &operation,
                ) {
                    log::warn!(
                        target: "zyrid",
                        "failed to apply a DHCPv4 lease notification: \
                         {error}"
                    );
                }
            });
        }
        Dhcp4Event::LeaseExpired { lease, .. } => {
            let service = Arc::clone(service);
            let to_switch = to_switch.clone();
            tokio::task::spawn_blocking(move || {
                let operation = crate::operation::OperationHandle::new(
                    crate::operation::next_operation_id(),
                    task_id,
                    generation,
                    Instant::now() + Duration::from_secs(20),
                    to_switch,
                );
                if let Err(error) =
                    service.withdraw_dhcp4_lease(*lease, generation, &operation)
                {
                    log::warn!(
                        target: "zyrid",
                        "failed to withdraw an expired DHCPv4 lease: \
                         {error}"
                    );
                }
            });
        }
        Dhcp4Event::SessionStarted { profile, link } => {
            service.note_dhcp4_session_started(&profile, link, generation);
        }
        Dhcp4Event::Failed { profile, error, .. } => {
            service.note_dhcp4_failure(&profile, error, generation);
        }
        Dhcp4Event::SessionStopped { profile, .. } => {
            service.note_dhcp4_session_stopped(&profile, generation);
        }
        Dhcp4Event::Sync { .. }
        | Dhcp4Event::Release { .. }
        | Dhcp4Event::Query
        | Dhcp4Event::Status(_) => {}
    }
}

fn write_log_event(task_id: TaskId, event: &LogEvent) {
    if task_id.is_nil() {
        log::log!(target: &event.target, event.level, "{}", event.message);
    } else {
        // Client-visible streaming is not part of the current IPC frame
        // contract. Keep the correlation identity in the daemon log until
        // the API log sink is introduced.
        log::log!(
            target: &event.target,
            event.level,
            "task={} {}",
            task_id,
            event.message
        );
    }
}

pub(crate) fn select_missing_address<'a>(
    observed: &NetworkState,
    link: LinkId,
    addresses: &'a [zyri::AddressId],
) -> Option<&'a zyri::AddressId> {
    addresses.iter().find(|id| {
        !observed.interface_has_address(link, id.address, id.prefix_len)
    })
}

#[cfg(test)]
#[path = "unit_tests/configuration.rs"]
mod tests;

#[cfg(test)]
pub(crate) fn tests_merged_wifi(
    desired: NetworkState,
    current: NetworkState,
) -> Result<MergedNetworkState, Error> {
    MergedNetworkState::from_observed(desired, None, current)
}
