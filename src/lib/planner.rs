// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

use crate::{
    AddressId, Dhcp4Route, DhcpLease4, Error, ErrorCode, ErrorContext,
    Interface, InterfaceKind, InterfaceType, IpFamily, IpPrefix, LinkId,
    LinuxBridgePortVlan, NetworkState, NipartInterface, Retryability,
    RouteEntry, RouteRuleAction, RouteRuleEntry, RouteType, Routes,
    StaticRoute, StaticRule, dhcp4_route_table,
};

/// Resource identity guarded by an in-memory operation lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceLeaseKey {
    /// One live link and every link-scoped resource below it.
    Link(LinkId),
    /// Virtual-link namespace operations that have no live link yet.
    VirtualLinks,
    /// Global policy-routing rules.
    GlobalRules,
    /// Global static routes without a next-hop link.
    GlobalRoutes,
}

impl std::fmt::Display for ResourceLeaseKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Link(link) => write!(formatter, "link {link}"),
            Self::VirtualLinks => formatter.write_str("virtual links"),
            Self::GlobalRules => formatter.write_str("global rules"),
            Self::GlobalRoutes => formatter.write_str("global routes"),
        }
    }
}

/// Borrowed planner view of one running interface.
#[derive(Clone, Copy)]
pub struct LiveLink<'a> {
    pub interface: &'a Interface,
    pub id: LinkId,
    pub name: &'a str,
    pub(crate) admin_up: bool,
    pub carrier: bool,
    pub(crate) mtu: Option<u32>,
    pub(crate) wifi_phy: bool,
}

impl<'a> LiveLink<'a> {
    fn new(interface: &'a Interface) -> Self {
        let base = interface.base();
        Self {
            interface,
            id: interface.link_id(),
            name: interface.name(),
            admin_up: base.state.is_up(),
            carrier: base.carrier,
            mtu: base.mtu.and_then(|value| u32::try_from(value).ok()),
            wifi_phy: interface.iface_type() == InterfaceType::WifiPhy,
        }
    }

    fn is_l3_authorized(&self) -> bool {
        self.wifi_phy
            && self
                .interface
                .wifi()
                .and_then(|wifi| wifi.state)
                .is_some_and(|state| state == crate::WifiState::Completed)
    }
}

pub fn live_links(
    observed: &NetworkState,
) -> impl Iterator<Item = LiveLink<'_>> {
    observed.interfaces.iter().map(LiveLink::new)
}

fn running_routes(observed: &NetworkState) -> &[RouteEntry] {
    observed.routes.running.as_deref().unwrap_or_default()
}

fn running_rules(observed: &NetworkState) -> &[RouteRuleEntry] {
    observed
        .route_rules
        .as_ref()
        .and_then(|rules| rules.running.as_deref())
        .unwrap_or_default()
}

fn link_by_id(observed: &NetworkState, id: LinkId) -> Option<LiveLink<'_>> {
    live_links(observed).find(|link| link.id == id)
}

fn observed_ipv4_forwarding(
    observed: &NetworkState,
    link: LinkId,
) -> Option<bool> {
    let link = link_by_id(observed, link)?;
    Some(
        link.interface
            .base()
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.forwarding)
            .unwrap_or(false),
    )
}

fn link_by_name<'a>(
    observed: &'a NetworkState,
    name: &str,
) -> Option<LiveLink<'a>> {
    live_links(observed).find(|link| link.name == name)
}

fn network_family(family: IpFamily) -> crate::AddressFamily {
    match family {
        IpFamily::Ipv4 => crate::AddressFamily::Ipv4,
        IpFamily::Ipv6 => crate::AddressFamily::Ipv6,
    }
}

fn parse_prefix(value: &str) -> Option<IpPrefix> {
    let (address, prefix_len) = value.split_once('/')?;
    IpPrefix::new(address.parse().ok()?, prefix_len.parse().ok()?).ok()
}

pub(crate) fn route_destination_matches(
    expected: Option<IpPrefix>,
    observed: Option<&str>,
    _family: IpFamily,
) -> bool {
    let parsed = observed.and_then(parse_prefix);
    match expected {
        None => parsed.is_some_and(|prefix| {
            prefix.prefix_len == 0 && prefix.address.is_unspecified()
        }),
        Some(expected) => parsed == Some(expected),
    }
}

fn route_gateway(route: &RouteEntry) -> Option<std::net::IpAddr> {
    route
        .next_hop_address
        .as_deref()
        .and_then(|value| value.parse().ok())
        .filter(|address: &std::net::IpAddr| !address.is_unspecified())
}

/// One next hop of an ECMP multipath route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRouteNexthop {
    pub link: LinkId,
    pub link_name: String,
    pub gateway: Option<std::net::IpAddr>,
    pub weight: Option<u16>,
}

/// A static route resolved to one live link incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRoute {
    pub link: LinkId,
    pub link_name: String,
    pub family: IpFamily,
    pub destination: Option<IpPrefix>,
    pub gateway: Option<std::net::IpAddr>,
    pub preferred_source: Option<std::net::IpAddr>,
    pub table: u32,
    pub metric: Option<u32>,
    pub weight: Option<u16>,
    pub route_type: Option<RouteType>,
    pub cwnd: Option<u32>,
    pub initcwnd: Option<u32>,
    pub initrwnd: Option<u32>,
    pub mtu: Option<u32>,
    pub quickack: Option<bool>,
    pub advmss: Option<u32>,
    pub protocol: ManagedRouteProtocol,
    /// Remaining route lifetime in seconds when the route is temporary.
    pub lifetime_seconds: Option<u32>,
    /// ECMP next hops. Empty for a single-path route.
    pub multipath: Vec<ManagedRouteNexthop>,
}

/// Kernel ownership protocol for a managed route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedRouteProtocol {
    Static,
    Dhcp,
    Ra,
}

impl ManagedRouteProtocol {}

impl ManagedRoute {
    fn from_config(
        profile: &Interface,
        link: LinkId,
        link_name: &str,
        route: &StaticRoute,
    ) -> Result<Self, Error> {
        Ok(Self {
            link,
            link_name: link_name.to_owned(),
            family: StaticRoute::family(route).map_err(|_| {
                invalid(format!(
                    "route on profile {:?} does not identify one address \
                     family",
                    profile.profile_id()
                ))
            })?,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
            weight: route.weight,
            route_type: route.route_type,
            cwnd: route.cwnd,
            initcwnd: route.initcwnd,
            initrwnd: route.initrwnd,
            mtu: route.mtu,
            quickack: route.quickack,
            advmss: route.advmss,
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        })
    }

    fn from_observation(
        link: LinkId,
        link_name: &str,
        family: IpFamily,
        route: &StaticRoute,
        observed: &RouteEntry,
    ) -> Self {
        Self {
            link,
            link_name: link_name.to_owned(),
            family,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
            weight: route.weight,
            route_type: route.route_type,
            cwnd: route.cwnd,
            initcwnd: route.initcwnd,
            initrwnd: route.initrwnd,
            mtu: route.mtu,
            quickack: route.quickack,
            advmss: route.advmss,
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        }
        .with_observed_facts(observed)
    }

    fn from_global_config(
        link: LinkId,
        link_name: &str,
        route: &StaticRoute,
    ) -> Result<Self, Error> {
        Ok(Self {
            link,
            link_name: link_name.to_owned(),
            family: StaticRoute::family(route).map_err(|_| {
                invalid(format!(
                    "global route {:?} does not identify one address family",
                    route.destination
                ))
            })?,
            destination: route.destination,
            gateway: route.gateway,
            preferred_source: route.preferred_source,
            table: route.table,
            metric: route.metric,
            weight: route.weight,
            route_type: route.route_type,
            cwnd: route.cwnd,
            initcwnd: route.initcwnd,
            initrwnd: route.initrwnd,
            mtu: route.mtu,
            quickack: route.quickack,
            advmss: route.advmss,
            protocol: ManagedRouteProtocol::Static,
            lifetime_seconds: None,
            multipath: Vec::new(),
        })
    }

    fn with_observed_facts(mut self, observed: &RouteEntry) -> Self {
        if self.destination.is_none() {
            self.destination =
                observed.destination.as_deref().and_then(parse_prefix);
        }
        if self.gateway.is_none() {
            self.gateway = route_gateway(observed);
        }
        if self.preferred_source.is_none() {
            self.preferred_source = observed
                .source
                .as_deref()
                .and_then(|value| value.parse().ok());
        }
        self
    }

    pub fn matches(&self, observed: &RouteEntry) -> bool {
        let destination =
            observed.destination.as_deref().and_then(parse_prefix);
        let family = destination
            .map(IpPrefix::family)
            .or_else(|| route_gateway(observed).map(IpFamily::of))
            .unwrap_or(self.family);
        let metric_matches = match self.metric {
            Some(metric) => observed.metric == Some(i64::from(metric)),
            None if self.route_type.is_some() => match self.family {
                IpFamily::Ipv4 => {
                    observed.metric.is_none() || observed.metric == Some(0)
                }
                IpFamily::Ipv6 => {
                    observed.metric.is_none() || observed.metric == Some(1024)
                }
            },
            None => observed.metric.is_none(),
        };
        let common_matches = family == self.family
            && route_destination_matches(
                self.destination,
                observed.destination.as_deref(),
                self.family,
            )
            && observed
                .source
                .as_deref()
                .and_then(|value| value.parse().ok())
                == self.preferred_source
            && observed.table_id == Some(self.table)
            && metric_matches
            && observed.route_type == self.route_type
            && observed.cwnd == self.cwnd
            && observed.initcwnd == self.initcwnd
            && observed.initrwnd == self.initrwnd
            && observed.mtu == self.mtu
            && quickack_matches(self.quickack, observed.quickack)
            && observed.advmss == self.advmss;
        if !common_matches {
            return false;
        }
        if !self.multipath.is_empty() {
            return self.multipath.iter().any(|hop| hop_matches(hop, observed));
        }
        interface_matches(self.link_name.as_str(), self.route_type, observed)
            && route_gateway(observed) == self.gateway
            && (observed.weight.is_none()
                || weight_matches(self.weight, observed.weight))
    }
}

fn interface_matches(
    expected: &str,
    route_type: Option<RouteType>,
    observed: &RouteEntry,
) -> bool {
    if route_type.is_some() {
        match (expected, observed.next_hop_interface.as_deref()) {
            ("" | "lo", None | Some("lo")) => true,
            (expected, Some(actual)) => expected == actual,
            _ => false,
        }
    } else {
        observed.next_hop_interface.as_deref() == Some(expected)
    }
}

fn weight_matches(expected: Option<u16>, observed: Option<u16>) -> bool {
    expected.unwrap_or(1) == observed.unwrap_or(1)
}

fn quickack_matches(expected: Option<bool>, observed: Option<bool>) -> bool {
    match (expected, observed) {
        (Some(expected), Some(observed)) => expected == observed,
        (Some(false), None) | (None, Some(false)) | (None, None) => true,
        _ => false,
    }
}

fn hop_matches(hop: &ManagedRouteNexthop, observed: &RouteEntry) -> bool {
    interface_matches(hop.link_name.as_str(), None, observed)
        && route_gateway(observed) == hop.gateway
        && weight_matches(hop.weight, observed.weight)
}

/// Route-table lookup scope for automatic static-route metric allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct StaticRouteDomain {
    family: IpFamily,
    table: u32,
    destination: Option<(IpAddr, u8)>,
}

#[derive(Debug, Default)]
struct StaticRouteDomainState {
    explicit: BTreeSet<u32>,
    observed: BTreeSet<u32>,
    assigned: BTreeSet<u32>,
}

#[derive(Debug, Clone)]
struct ObservedStaticRoute {
    link_name: Option<String>,
    gateway: Option<IpAddr>,
    preferred_source: Option<IpAddr>,
    domain: StaticRouteDomain,
    reported_metric: Option<u32>,
    effective_metric: u32,
}

#[derive(Debug, Clone)]
struct StaticRouteCandidate<'a> {
    profile: &'a Interface,
    link_name: String,
    route: StaticRoute,
}

#[derive(Debug, Clone)]
struct ResolvedStaticRoute {
    route: StaticRoute,
    link: LinkId,
    link_name: String,
    ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EcmpGroupKey {
    family: IpFamily,
    destination: Option<(IpAddr, u8)>,
    table: u32,
    metric: Option<u32>,
    preferred_source: Option<IpAddr>,
    cwnd: Option<u32>,
    initcwnd: Option<u32>,
    initrwnd: Option<u32>,
    mtu: Option<u32>,
    quickack: Option<bool>,
    advmss: Option<u32>,
}

#[derive(Debug, Default)]
struct StaticRouteMetricPlan {
    desired: HashMap<StaticRoute, u32>,
    previous: HashMap<StaticRoute, u32>,
    desired_ecmp: HashSet<StaticRoute>,
    previous_ecmp: HashSet<StaticRoute>,
}

impl StaticRouteMetricPlan {
    fn resolve(
        desired: &NetworkState,
        previous: Option<&NetworkState>,
        observed: &NetworkState,
    ) -> Result<Self, Error> {
        let observed_routes = observed_static_routes(observed);
        let previous_metrics = match previous {
            Some(previous) => resolve_static_route_metrics(
                previous,
                observed,
                &observed_routes,
                None,
            )?,
            None => HashMap::new(),
        };
        let desired_metrics = resolve_static_route_metrics(
            desired,
            observed,
            &observed_routes,
            previous.map(|_| &previous_metrics),
        )?;
        let desired_ecmp =
            ecmp_member_routes(desired, observed, &desired_metrics)?;
        let previous_ecmp = match previous {
            Some(previous) => {
                ecmp_member_routes(previous, observed, &previous_metrics)?
            }
            None => HashSet::new(),
        };
        Ok(Self {
            desired: desired_metrics,
            previous: previous_metrics,
            desired_ecmp,
            previous_ecmp,
        })
    }
}

fn ecmp_group_key(route: &StaticRoute) -> Result<EcmpGroupKey, Error> {
    Ok(EcmpGroupKey {
        family: StaticRoute::family(route).map_err(|_| {
            invalid(
                "route does not identify one address family for ECMP grouping",
            )
        })?,
        destination: route
            .destination
            .map(|prefix| (prefix.address, prefix.prefix_len)),
        table: route.table,
        metric: route.metric,
        preferred_source: route.preferred_source,
        cwnd: route.cwnd,
        initcwnd: route.initcwnd,
        initrwnd: route.initrwnd,
        mtu: route.mtu,
        quickack: route.quickack,
        advmss: route.advmss,
    })
}

fn resolved_profile_static_routes(
    state: &NetworkState,
    observed: &NetworkState,
    metrics: &HashMap<StaticRoute, u32>,
) -> Result<Vec<ResolvedStaticRoute>, Error> {
    let mut resolved = Vec::new();
    for profile in state.profiles() {
        let Ok(link) = resolve_profile(profile, observed) else {
            continue;
        };
        let ready = profile.up()
            && (!profile.auto_connect() || link.carrier)
            && link_l3_ready(profile, link);
        for route in
            resolved_profile_routes(state, profile, link.interface, metrics)?
        {
            resolved.push(ResolvedStaticRoute {
                route,
                link: link.id,
                link_name: link.name.to_owned(),
                ready,
            });
        }
    }
    Ok(resolved)
}

fn ecmp_groups(
    resolved: &[ResolvedStaticRoute],
) -> BTreeMap<EcmpGroupKey, Vec<ResolvedStaticRoute>> {
    let mut groups: BTreeMap<EcmpGroupKey, Vec<ResolvedStaticRoute>> =
        BTreeMap::new();
    for item in resolved {
        if item.route.route_type.is_some() {
            continue;
        }
        let Ok(key) = ecmp_group_key(&item.route) else {
            continue;
        };
        groups.entry(key).or_default().push(item.clone());
    }
    groups.retain(|_, members| members.len() > 1);
    groups
}

fn ecmp_member_routes(
    state: &NetworkState,
    observed: &NetworkState,
    metrics: &HashMap<StaticRoute, u32>,
) -> Result<HashSet<StaticRoute>, Error> {
    let resolved = resolved_profile_static_routes(state, observed, metrics)?;
    Ok(ecmp_groups(&resolved)
        .into_values()
        .flatten()
        .map(|item| item.route)
        .collect())
}

fn static_route_domain(
    profile: &Interface,
    route: &StaticRoute,
) -> Result<StaticRouteDomain, Error> {
    Ok(StaticRouteDomain {
        family: StaticRoute::family(route).map_err(|_| {
            invalid(format!(
                "route on profile {:?} does not identify one address family",
                profile.profile_id()
            ))
        })?,
        table: route.table,
        destination: route
            .destination
            .map(|prefix| (prefix.address, prefix.prefix_len)),
    })
}

fn observed_route_domain(route: &RouteEntry) -> Option<StaticRouteDomain> {
    let destination = route.destination.as_deref().and_then(parse_prefix);
    let family = destination
        .map(IpPrefix::family)
        .or_else(|| route_gateway(route).map(IpFamily::of))
        .or_else(|| {
            route
                .next_hop_address
                .as_deref()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .filter(|address| !address.is_unspecified())
                .map(IpFamily::of)
        })?;
    let destination = destination.and_then(|prefix| {
        if prefix.prefix_len == 0 && prefix.address.is_unspecified() {
            None
        } else {
            Some((prefix.address, prefix.prefix_len))
        }
    });
    Some(StaticRouteDomain {
        family,
        table: route.table_id.unwrap_or(crate::MAIN_ROUTE_TABLE),
        destination,
    })
}

fn observed_static_routes(observed: &NetworkState) -> Vec<ObservedStaticRoute> {
    observed
        .routes
        .running
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|route| {
            if route.state.is_some() {
                return None;
            }
            let domain = observed_route_domain(route)?;
            let reported_metric =
                route.metric.and_then(|metric| u32::try_from(metric).ok());
            let effective_metric =
                reported_metric.unwrap_or(match domain.family {
                    IpFamily::Ipv4 => 0,
                    IpFamily::Ipv6 => 1024,
                });
            Some(ObservedStaticRoute {
                link_name: route.next_hop_interface.clone(),
                gateway: route_gateway(route),
                preferred_source: route
                    .source
                    .as_deref()
                    .and_then(|value| value.parse().ok()),
                domain,
                reported_metric,
                effective_metric,
            })
        })
        .collect()
}

fn static_route_candidates<'a>(
    state: &'a NetworkState,
    observed: &NetworkState,
) -> Result<Vec<StaticRouteCandidate<'a>>, Error> {
    let mut candidates = Vec::new();
    for profile in state.profiles() {
        let Ok(link) = resolve_profile(profile, observed) else {
            continue;
        };
        for route in
            state.configured_routes_for_profile(profile, link.interface)?
        {
            candidates.push(StaticRouteCandidate {
                profile,
                link_name: link.name.to_owned(),
                route,
            });
        }
    }
    Ok(candidates)
}

fn static_route_auto_metric(
    profile: &Interface,
    family: IpFamily,
) -> Option<u32> {
    let auto_metric = match family {
        IpFamily::Ipv4 => profile
            .base()
            .ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.auto_route_metric),
        IpFamily::Ipv6 => profile
            .base()
            .ipv6
            .as_ref()
            .and_then(|ipv6| ipv6.auto_route_metric),
    }?;
    let metric = u32::try_from(auto_metric).ok()?;
    (family == IpFamily::Ipv4 || metric != 0).then_some(metric)
}

fn static_route_base_metric(
    profile: &Interface,
    route: &StaticRoute,
) -> Result<u32, Error> {
    let family = StaticRoute::family(route).map_err(|_| {
        invalid(format!(
            "route on profile {:?} does not identify one address family",
            profile.profile_id()
        ))
    })?;
    Ok(static_route_auto_metric(profile, family)
        .unwrap_or_else(|| profile.iface_type().default_route_metric()))
}

fn previous_metric_for_route(
    previous: &HashMap<StaticRoute, u32>,
    route: &StaticRoute,
) -> Option<u32> {
    if let Some(metric) = previous.get(route) {
        return Some(*metric);
    }
    let mut matches = previous.iter().filter(|(previous_route, _)| {
        previous_route.profile == route.profile
            && previous_route.destination == route.destination
            && previous_route.preferred_source == route.preferred_source
            && previous_route.table == route.table
            && previous_route.metric == route.metric
    });
    let (_, metric) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(*metric)
}

fn observed_conflict_elsewhere(
    observed: &[ObservedStaticRoute],
    domain: &StaticRouteDomain,
    link_name: &str,
    metric: u32,
) -> bool {
    observed.iter().any(|route| {
        route.domain == *domain
            && route.link_name.as_deref() != Some(link_name)
            && (route.effective_metric == metric
                || route.reported_metric == Some(metric))
    })
}

fn observed_preserved_metric(
    observed: &[ObservedStaticRoute],
    link_name: &str,
    domain: &StaticRouteDomain,
    gateway: Option<IpAddr>,
    preferred_source: Option<IpAddr>,
    occupancy: &StaticRouteDomainState,
) -> Option<u32> {
    observed
        .iter()
        .filter_map(|route| {
            if route.link_name.as_deref() != Some(link_name)
                || route.domain != *domain
                || route.gateway != gateway
            {
                return None;
            }
            if preferred_source.is_some()
                && route.preferred_source != preferred_source
            {
                return None;
            }
            let metric = route.reported_metric?;
            if occupancy.explicit.contains(&metric)
                || occupancy.assigned.contains(&metric)
            {
                return None;
            }
            Some(metric)
        })
        .min()
}

fn resolve_static_route_metrics(
    state: &NetworkState,
    observed: &NetworkState,
    observed_routes: &[ObservedStaticRoute],
    previous_metrics: Option<&HashMap<StaticRoute, u32>>,
) -> Result<HashMap<StaticRoute, u32>, Error> {
    let candidates = static_route_candidates(state, observed)?;
    let mut domains: BTreeMap<StaticRouteDomain, StaticRouteDomainState> =
        BTreeMap::new();
    for observed_route in observed_routes {
        domains
            .entry(observed_route.domain)
            .or_default()
            .observed
            .insert(observed_route.effective_metric);
    }

    let mut resolved = HashMap::new();
    for candidate in &candidates {
        if let Some(metric) = candidate.route.metric {
            let domain =
                static_route_domain(candidate.profile, &candidate.route)?;
            domains.entry(domain).or_default().explicit.insert(metric);
            resolved.insert(candidate.route.clone(), metric);
        }
    }

    for candidate in &candidates {
        if candidate.route.metric.is_some() {
            continue;
        }
        let domain = static_route_domain(candidate.profile, &candidate.route)?;
        let base_metric =
            static_route_base_metric(candidate.profile, &candidate.route)?;
        let has_explicit_base =
            static_route_auto_metric(candidate.profile, domain.family)
                .is_some();
        let occupancy = domains.entry(domain).or_default();
        let mut chosen = None;
        if let Some(previous_metrics) = previous_metrics
            && let Some(metric) =
                previous_metric_for_route(previous_metrics, &candidate.route)
            && (!has_explicit_base || metric == base_metric)
            && !occupancy.explicit.contains(&metric)
            && !occupancy.assigned.contains(&metric)
            && !observed_conflict_elsewhere(
                observed_routes,
                &domain,
                &candidate.link_name,
                metric,
            )
        {
            chosen = Some(metric);
        }
        if chosen.is_none()
            && let Some(metric) = observed_preserved_metric(
                observed_routes,
                &candidate.link_name,
                &domain,
                candidate.route.gateway,
                candidate.route.preferred_source,
                occupancy,
            )
            && (!has_explicit_base || metric == base_metric)
        {
            chosen = Some(metric);
        }
        let metric = match chosen {
            Some(metric) => metric,
            None => {
                let mut metric = base_metric;
                loop {
                    if !occupancy.explicit.contains(&metric)
                        && !occupancy.assigned.contains(&metric)
                        && !occupancy.observed.contains(&metric)
                    {
                        break metric;
                    }
                    metric = metric.checked_add(1).ok_or_else(|| {
                        invalid(format!(
                            "no available route metric for profile {:?}",
                            candidate.profile.profile_id()
                        ))
                    })?;
                }
            }
        };
        occupancy.assigned.insert(metric);
        resolved.insert(candidate.route.clone(), metric);
    }
    Ok(resolved)
}

fn resolved_profile_routes(
    state: &NetworkState,
    profile: &Interface,
    observed_link: &Interface,
    metrics: &HashMap<StaticRoute, u32>,
) -> Result<Vec<StaticRoute>, Error> {
    let mut routes =
        state.configured_routes_for_profile(profile, observed_link)?;
    for route in &mut routes {
        if route.metric.is_none()
            && let Some(metric) = metrics.get(route)
        {
            route.metric = Some(*metric);
        }
    }
    Ok(routes)
}

/// A policy routing rule resolved to the current namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRule {
    pub family: IpFamily,
    pub priority: Option<u32>,
    pub table: u32,
    pub source: Option<IpPrefix>,
    pub destination: Option<IpPrefix>,
    pub iifname: Option<String>,
    pub oifname: Option<String>,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub action: Option<RouteRuleAction>,
    pub suppress_prefix_length: Option<u8>,
}

impl ManagedRule {
    fn from_config(rule: &StaticRule) -> Self {
        Self {
            family: rule.family,
            priority: rule.priority,
            table: rule.table,
            source: rule.source,
            destination: rule.destination,
            iifname: rule.iifname.clone(),
            oifname: rule.oifname.clone(),
            fwmark: rule.fwmark,
            fwmask: rule.fwmask,
            action: rule.action,
            suppress_prefix_length: rule.suppress_prefix_length,
        }
    }

    fn matches(&self, observed: &RouteRuleEntry) -> bool {
        observed.family == Some(network_family(self.family))
            && observed.priority == self.priority.map(i64::from)
            && (self.action.is_some() || observed.table_id == Some(self.table))
            && observed.source == self.source.map(|value| value.to_string())
            && observed.destination
                == self.destination.map(|value| value.to_string())
            && observed.iif == self.iifname
            && observed.fwmark == self.fwmark
            && normalized_fwmask(observed.fwmask)
                == normalized_fwmask(self.fwmask)
            && observed.action == self.action
            && observed.suppress_prefix_length == self.suppress_prefix_length
    }
}

fn normalized_fwmask(mask: Option<u32>) -> Option<u32> {
    mask.filter(|mask| *mask != u32::MAX)
}

/// One address together with optional kernel lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedAddress {
    pub id: AddressId,
    /// Preferred lifetime in seconds. `None` uses the kernel default.
    pub preferred_lifetime_seconds: Option<u32>,
    /// Valid lifetime in seconds. `None` uses the kernel default.
    pub valid_lifetime_seconds: Option<u32>,
}

/// One virtual link resolved to its namespace and kernel name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedVirtualLink {
    pub profile: String,
    pub name: String,
    pub parent: Option<String>,
    pub interface: Interface,
}

impl ManagedVirtualLink {
    /// Returns the interface kind of this managed link.
    pub fn kind(&self) -> Result<InterfaceKind, Error> {
        self.interface.kind()
    }
}

/// One reversible kernel operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkOperation {
    SetAdminState {
        link: LinkId,
        up: bool,
    },
    SetMtu {
        link: LinkId,
        mtu: u32,
    },
    SetIpv4Forwarding {
        link: LinkId,
        link_name: String,
        forwarding: bool,
    },
    SetMacAddress {
        link: LinkId,
        address: String,
    },
    SetLinkName {
        link: LinkId,
        name: String,
    },
    AddAddress(AddressId),
    /// Adds or updates an address together with its preferred and valid
    /// lifetimes in seconds.
    AddAddressWithLifetime(ManagedAddress),
    RemoveAddress(AddressId),
    AddRoute(ManagedRoute),
    RemoveRoute(ManagedRoute),
    AddRule(ManagedRule),
    RemoveRule(ManagedRule),
    CreateVirtualLink(ManagedVirtualLink),
    DeleteVirtualLink(ManagedVirtualLink),
    SetController {
        port: LinkId,
        controller: Option<LinkId>,
    },
    SetBondPort {
        port: LinkId,
        priority: Option<i32>,
        queue_id: Option<u16>,
    },
    SetBridgePort {
        port: LinkId,
        hairpin_mode: Option<bool>,
        path_cost: Option<u32>,
        priority: Option<u16>,
    },
    SetBridgeVlan {
        link: LinkId,
        self_entry: bool,
        vlan: Option<LinuxBridgePortVlan>,
    },
    SetWireguard {
        link: LinkId,
        interface: Interface,
    },
    SetEthtoolFeatures {
        link: LinkId,
        features: crate::EthtoolFeatureConfig,
    },
    SetEthtoolCoalesce {
        link: LinkId,
        config: crate::EthtoolCoalesceConfig,
    },
    SetEthtoolRing {
        link: LinkId,
        config: crate::EthtoolRingConfig,
    },
    SetEthtoolFec {
        link: LinkId,
        config: crate::EthtoolFecConfig,
    },
}

impl NetworkOperation {
    /// Returns the live link identity targeted by this operation, if any.
    pub fn link(&self) -> Option<LinkId> {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetIpv4Forwarding { link, .. }
            | Self::SetMacAddress { link, .. }
            | Self::SetLinkName { link, .. } => Some(*link),
            Self::AddAddress(id)
            | Self::AddAddressWithLifetime(ManagedAddress { id, .. })
            | Self::RemoveAddress(id) => Some(id.link),
            Self::AddRoute(route) | Self::RemoveRoute(route) => {
                (route.link.ifindex != 0).then_some(route.link)
            }
            Self::SetController { port, .. }
            | Self::SetBondPort { port, .. }
            | Self::SetBridgePort { port, .. }
            | Self::SetWireguard { link: port, .. }
            | Self::SetEthtoolFeatures { link: port, .. }
            | Self::SetEthtoolCoalesce { link: port, .. }
            | Self::SetEthtoolRing { link: port, .. }
            | Self::SetEthtoolFec { link: port, .. } => Some(*port),
            Self::SetBridgeVlan { link, .. } => Some(*link),
            Self::AddRule(_)
            | Self::RemoveRule(_)
            | Self::CreateVirtualLink(_)
            | Self::DeleteVirtualLink(_) => None,
        }
    }

    pub fn resource_id(&self) -> String {
        match self {
            Self::SetAdminState { link, .. }
            | Self::SetMtu { link, .. }
            | Self::SetMacAddress { link, .. }
            | Self::SetLinkName { link, .. } => link.to_string(),
            Self::SetIpv4Forwarding {
                link, link_name, ..
            } => format!("IPv4 forwarding on {link_name} ({link})"),
            Self::AddAddress(id)
            | Self::AddAddressWithLifetime(ManagedAddress { id, .. })
            | Self::RemoveAddress(id) => {
                format!("{}/{}/{}", id.link, id.address, id.prefix_len)
            }
            Self::AddRoute(route) | Self::RemoveRoute(route) => {
                format!(
                    "{} family {:?} table {}",
                    route.link, route.family, route.table
                )
            }
            Self::AddRule(rule) | Self::RemoveRule(rule) => match rule.action {
                Some(action) => format!(
                    "family {:?} priority {:?} action {:?}",
                    rule.family, rule.priority, action
                ),
                None => format!(
                    "family {:?} priority {:?} table {}",
                    rule.family, rule.priority, rule.table
                ),
            },
            Self::CreateVirtualLink(link) | Self::DeleteVirtualLink(link) => {
                format!("virtual link {}/{}", link.profile, link.name)
            }
            Self::SetController { port, controller } => match controller {
                Some(controller) => {
                    format!("controller {controller} for port {port}")
                }
                None => format!("detach controller from port {port}"),
            },
            Self::SetBondPort { port, .. } => {
                format!("bond port configuration on {port}")
            }
            Self::SetBridgePort { port, .. } => {
                format!("bridge port configuration on {port}")
            }
            Self::SetBridgeVlan { link, .. } => {
                format!("bridge VLAN configuration on {link}")
            }
            Self::SetWireguard { link, .. } => {
                format!("WireGuard configuration on {link}")
            }
            Self::SetEthtoolFeatures { link, .. } => {
                format!("ethtool feature configuration on {link}")
            }
            Self::SetEthtoolCoalesce { link, .. } => {
                format!("ethtool coalesce configuration on {link}")
            }
            Self::SetEthtoolRing { link, .. } => {
                format!("ethtool ring configuration on {link}")
            }
            Self::SetEthtoolFec { link, .. } => {
                format!("ethtool FEC configuration on {link}")
            }
        }
    }
}

/// One action and its inverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOperation {
    pub operation: NetworkOperation,
    pub(crate) inverse: NetworkOperation,
}

impl PlannedOperation {
    pub fn new(operation: NetworkOperation, inverse: NetworkOperation) -> Self {
        Self { operation, inverse }
    }

    /// Returns the operation that reverses this one.
    pub fn inverse(&self) -> &NetworkOperation {
        &self.inverse
    }
}

/// Expected state for one managed resource after a successful apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkExpectation {
    LinkUp {
        link: LinkId,
        up: bool,
    },
    LinkMtu {
        link: LinkId,
        mtu: u32,
    },
    Ipv4Forwarding {
        link: LinkId,
        forwarding: bool,
    },
    LinkMac {
        link: LinkId,
        address: String,
    },
    LinkName {
        link: LinkId,
        name: String,
    },
    Address {
        id: AddressId,
        present: bool,
    },
    Route {
        route: ManagedRoute,
        present: bool,
    },
    Rule {
        rule: ManagedRule,
        present: bool,
    },
    LinkKind {
        name: String,
        kind: InterfaceKind,
    },
    LinkAbsent {
        name: String,
    },
    Controller {
        port: LinkId,
        controller: Option<LinkId>,
    },
    BondPort {
        port: LinkId,
        priority: Option<i32>,
        queue_id: Option<u16>,
    },
    BridgePort {
        port: LinkId,
        hairpin_mode: Option<bool>,
        path_cost: Option<u32>,
        priority: Option<u16>,
    },
    BridgeVlan {
        link: LinkId,
        self_entry: bool,
        vlan: Option<LinuxBridgePortVlan>,
    },
    EthtoolFeatures {
        link: LinkId,
        features: crate::EthtoolFeatureConfig,
    },
    EthtoolCoalesce {
        link: LinkId,
        config: crate::EthtoolCoalesceConfig,
    },
    EthtoolRing {
        link: LinkId,
        config: crate::EthtoolRingConfig,
    },
    EthtoolFec {
        link: LinkId,
        config: crate::EthtoolFecConfig,
    },
}

/// Operations and verification conditions for one independently leased
/// resource set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePlan {
    pub lease: ResourceLeaseKey,
    pub(crate) profile: Option<String>,
    pub operations: Vec<PlannedOperation>,
    pub(crate) expectations: Vec<NetworkExpectation>,
}

impl ResourcePlan {
    pub fn new(lease: ResourceLeaseKey, profile: Option<String>) -> Self {
        Self {
            lease,
            profile,
            operations: Vec::new(),
            expectations: Vec::new(),
        }
    }

    /// Returns the profile owning this resource set, if any.
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// Adds one post-apply expectation.
    pub fn push_expectation(&mut self, expectation: NetworkExpectation) {
        self.expectations.push(expectation);
    }

    /// Returns the post-apply expectations for this resource set.
    pub fn expectations(&self) -> &[NetworkExpectation] {
        &self.expectations
    }
}

/// Pure plan produced from desired, prior desired, and observed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub resources: Vec<ResourcePlan>,
}

impl Plan {
    /// Returns whether the plan contains no kernel mutations.
    pub fn is_empty(&self) -> bool {
        self.resources
            .iter()
            .all(|resource| resource.operations.is_empty())
    }

    /// Returns the inverse operations in safe reverse execution order.
    pub fn inverse(&self) -> Vec<NetworkOperation> {
        self.resources
            .iter()
            .rev()
            .flat_map(|resource| resource.operations.iter().rev())
            .map(|planned| planned.inverse.clone())
            .collect()
    }
}

/// Plans kernel interface renames requested by MAC-identified profiles.
///
/// The rename is kept separate from the main apply plan so later planning and
/// verification observe the final kernel name. Without this phase, routes and
/// address work planned against the old name would fail after the rename.
pub fn plan_link_renames(
    desired: &NetworkState,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    let mut groups = BTreeMap::new();
    for profile in desired.profiles() {
        if profile.base().state.is_absent() {
            continue;
        }
        let Ok(link) = resolve_profile(profile, observed) else {
            continue;
        };
        let Some(new_name) =
            requested_link_name(profile).filter(|name| *name != link.name)
        else {
            continue;
        };
        let lease = ResourceLeaseKey::Link(link.id);
        let group = groups.entry(lease).or_insert_with(|| {
            ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
        });
        plan_link_rename(link, new_name, group);
    }
    Ok(Plan {
        resources: groups.into_values().collect(),
    })
}

/// Plans an explicit apply.
///
/// Auto-connect profiles bring their link administrative and link attributes
/// up immediately. Their address, route, and rule work remains inactive until
/// carrier is observed up.
pub fn plan_apply(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    if let Some(previous) = previous {
        previous.validate()?;
    }
    let route_metrics =
        StaticRouteMetricPlan::resolve(desired, previous, observed)?;

    let mut groups = BTreeMap::new();
    let mut claimed_links = BTreeSet::new();
    let mut resolved_links = BTreeMap::new();
    let mut active_profiles = BTreeSet::new();
    for profile in desired.profiles() {
        if profile.iface_type() == InterfaceType::Ipsec {
            continue;
        }
        let link = match resolve_profile(profile, observed) {
            Ok(link) => link,
            Err(error)
                if error.code() == ErrorCode::DependencyUnavailable
                    && (profile.base().state.is_absent()
                        || profile.iface_type() == InterfaceType::WifiPhy) =>
            {
                // A missing Wi-Fi PHY may appear later. Userspace
                // `wifi-cfg` profiles bind to a materialized PHY before it
                // is present, and the Wi-Fi worker hands the policy over
                // once the PHY shows up.
                continue;
            }
            Err(error) => return Err(error),
        };
        if !claimed_links.insert(link.id) {
            return Err(conflict(
                format!("multiple profiles resolve to link {:?}", link.name),
                profile,
            ));
        }
        resolved_links.insert(profile.profile_id(), link.id);
        let include_l3 = profile.up()
            && (!profile.auto_connect() || link.carrier)
            && link_l3_ready(profile, link);
        if include_l3 {
            active_profiles.insert(profile.profile_id());
        }
        plan_profile(
            desired,
            previous,
            observed,
            profile,
            link,
            true,
            include_l3,
            &route_metrics,
            &mut groups,
        )?;
    }

    if let Some(previous) = previous {
        for profile in desired.profiles() {
            let Some(previous_profile) = previous.profile(profile.profile_id())
            else {
                continue;
            };
            if previous_profile.selector().ok() == profile.selector().ok() {
                continue;
            }
            let Ok(old_link) = resolve_profile(previous_profile, observed)
            else {
                continue;
            };
            if claimed_links.contains(&old_link.id)
                || resolved_links.get(profile.profile_id())
                    == Some(&old_link.id)
            {
                continue;
            }
            let lease = ResourceLeaseKey::Link(old_link.id);
            let group = groups.entry(lease).or_insert_with(|| {
                ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
            });
            plan_all_previous_routes(
                previous,
                previous_profile,
                old_link,
                observed,
                &route_metrics.previous,
                &route_metrics.previous_ecmp,
                group,
            )?;
            plan_addresses(
                &[],
                None,
                Some(previous_profile),
                old_link,
                observed,
                group,
                false,
            );
        }
    }

    plan_removed_profiles(
        desired,
        previous,
        observed,
        &claimed_links,
        &route_metrics,
        &mut groups,
    )?;
    plan_rule_changes(
        desired,
        previous,
        observed,
        &active_profiles,
        true,
        &mut groups,
    )?;
    plan_global_routes(
        desired,
        previous,
        observed,
        &route_metrics,
        &mut groups,
    )?;

    Ok(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    })
}

/// Plans only the layer-3 activation for one link after carrier comes up.
pub fn plan_carrier_activation(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    link: LinkId,
) -> Result<Option<Plan>, Error> {
    desired.validate()?;
    let route_metrics =
        StaticRouteMetricPlan::resolve(desired, previous, observed)?;
    let mut groups = BTreeMap::new();
    let mut active_profiles = BTreeSet::new();
    for profile in desired.profiles() {
        if !profile.up() || !profile.auto_connect() {
            continue;
        }
        let Ok(observed_link) = resolve_profile(profile, observed) else {
            continue;
        };
        if observed_link.id != link
            || !observed_link.carrier
            || !link_l3_ready(profile, observed_link)
        {
            continue;
        }
        active_profiles.insert(profile.profile_id());
        plan_profile(
            desired,
            previous,
            observed,
            profile,
            observed_link,
            false,
            true,
            &route_metrics,
            &mut groups,
        )?;
    }
    if active_profiles.is_empty() {
        return Ok(None);
    }
    plan_rule_changes(
        desired,
        previous,
        observed,
        &active_profiles,
        false,
        &mut groups,
    )?;
    Ok(Some(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    }))
}

/// Plans startup restoration for one profile's link-scoped resources.
///
/// Each profile is resolved independently so a missing or not-yet-ready link
/// cannot prevent unrelated profiles from being restored.
pub fn plan_profile_restore(
    desired: &NetworkState,
    observed: &NetworkState,
    profile_id: &str,
) -> Result<Plan, Error> {
    desired.validate()?;
    let route_metrics =
        StaticRouteMetricPlan::resolve(desired, None, observed)?;
    let profile = desired.profile(profile_id).ok_or_else(|| {
        invalid(format!("desired profile {profile_id:?} does not exist"))
    })?;
    let link = resolve_profile(profile, observed)?;
    let include_l3 = profile.up()
        && (!profile.auto_connect() || link.carrier)
        && link_l3_ready(profile, link);
    let mut groups = BTreeMap::new();
    plan_profile(
        desired,
        None,
        observed,
        profile,
        link,
        true,
        include_l3,
        &route_metrics,
        &mut groups,
    )?;
    // A newly created virtual link starts with no WireGuard keys or peers.
    // Boot restoration must restore the device configuration as well as the
    // link and its layer-3 state.
    if matches!(profile, Interface::Wireguard(_))
        && let Some(group) = groups.get_mut(&ResourceLeaseKey::Link(link.id))
    {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetWireguard {
                link: link.id,
                interface: profile.clone(),
            },
            NetworkOperation::SetWireguard {
                link: link.id,
                interface: profile.clone(),
            },
        ));
    }
    Ok(Plan {
        resources: groups
            .into_values()
            .filter(|resource| {
                !resource.operations.is_empty()
                    || !resource.expectations.is_empty()
            })
            .collect(),
    })
}

/// Plans link-level restoration for one profile without layer-3 work.
///
/// A bare Wi-Fi PHY owns no saved Wi-Fi activation policy and gets its
/// layer-3 state projected from a `wifi-cfg` only after association. Its
/// requested kernel name and administrative state still have to be restored
/// at boot, before the Wi-Fi worker can start on the final interface name.
pub fn plan_link_restore(
    desired: &NetworkState,
    observed: &NetworkState,
    profile_id: &str,
) -> Result<Plan, Error> {
    desired.validate()?;
    let profile = desired.profile(profile_id).ok_or_else(|| {
        invalid(format!("desired profile {profile_id:?} does not exist"))
    })?;
    let link = resolve_profile(profile, observed)?;
    let lease = ResourceLeaseKey::Link(link.id);
    let mut groups = BTreeMap::new();
    let group = groups.entry(lease).or_insert_with(|| {
        ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
    });
    plan_link(profile, link, group)?;
    Ok(Plan {
        resources: groups
            .into_values()
            .filter(|resource| !resource.operations.is_empty())
            .collect(),
    })
}

/// Plans global and currently active profile-gated rules as one namespace
/// resource.
pub fn plan_boot_rules(
    desired: &NetworkState,
    observed: &NetworkState,
    active_profiles: &BTreeSet<String>,
) -> Result<Plan, Error> {
    desired.validate()?;
    let mut groups = BTreeMap::new();
    let active_profiles = active_profiles.iter().map(String::as_str).collect();
    plan_rule_changes(
        desired,
        None,
        observed,
        &active_profiles,
        true,
        &mut groups,
    )?;
    Ok(Plan {
        resources: groups.into_values().collect(),
    })
}

/// Plans global static routes for boot restoration.
///
/// This covers non-unicast routes and ECMP multipath groups; single-path
/// unicast routes are restored with their target profile.
pub fn plan_boot_routes(
    desired: &NetworkState,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    desired.validate()?;
    let route_metrics =
        StaticRouteMetricPlan::resolve(desired, None, observed)?;
    let mut groups = BTreeMap::new();
    plan_global_routes(desired, None, observed, &route_metrics, &mut groups)?;
    Ok(Plan {
        resources: groups.into_values().collect(),
    })
}

/// Plans the complete kernel footprint of one DHCPv4 lease transition.
///
/// `next` is `None` for expiry, release, shutdown, or profile removal.
/// Supplying the same lease for `previous` and `next` verifies and repairs
/// routes that disappeared while the address remained configured.
pub fn plan_dhcp4_lease(
    profile: &Interface,
    previous: Option<&DhcpLease4>,
    next: Option<&DhcpLease4>,
    observed: &NetworkState,
) -> Result<Plan, Error> {
    if profile.dhcp4().is_none() && next.is_some() {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv4",
            profile.profile_id()
        )));
    }
    if let Some(lease) = previous {
        lease.validate()?;
        if lease.profile != profile.profile_id() {
            return Err(invalid(format!(
                "previous DHCPv4 lease belongs to profile {:?}, not {:?}",
                lease.profile,
                profile.profile_id()
            )));
        }
    }
    if let Some(lease) = next {
        lease.validate()?;
        if lease.profile != profile.profile_id() {
            return Err(invalid(format!(
                "new DHCPv4 lease belongs to profile {:?}, not {:?}",
                lease.profile,
                profile.profile_id()
            )));
        }
    }
    let link = next
        .map(|lease| lease.link)
        .or_else(|| previous.map(|lease| lease.link));
    let Some(link) = link else {
        return Ok(Plan::default());
    };
    let lease_key = ResourceLeaseKey::Link(link);
    let mut group =
        ResourcePlan::new(lease_key, Some(profile.profile_id().to_owned()));
    let link_name = link_by_id(observed, link)
        .map_or_else(String::new, |link| link.name.to_owned());
    let old_address = previous.map(|lease| AddressId {
        link,
        address: lease.address.address,
        prefix_len: lease.address.prefix_len,
    });
    let new_address = next.map(|lease| AddressId {
        link,
        address: lease.address.address,
        prefix_len: lease.address.prefix_len,
    });
    let address_changes = old_address != new_address;

    let old_routes = previous
        .map(|lease| dhcp4_managed_routes(lease, &link_name))
        .unwrap_or_default();
    let new_routes = next
        .map(|lease| dhcp4_managed_routes(lease, &link_name))
        .unwrap_or_default();
    for (old, managed) in &old_routes {
        if next.zip(previous).is_some_and(|(next, previous)| {
            next.address == previous.address
                && new_routes.iter().any(|(route, _)| route == old)
        }) {
            continue;
        }
        let present = running_routes(observed)
            .iter()
            .any(|route| managed.matches(route));
        if present {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed.clone()),
                NetworkOperation::AddRoute(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: managed.clone(),
            present: false,
        });
    }

    if address_changes && let Some(address) = old_address.as_ref() {
        let statically_owned = previous
            .is_some_and(|lease| profile.addresses().contains(&lease.address));
        if statically_owned {
            group.expectations.push(NetworkExpectation::Address {
                id: address.clone(),
                present: true,
            });
        } else {
            let present = address_present(observed, address);
            if present {
                group.operations.push(PlannedOperation::new(
                    NetworkOperation::RemoveAddress(address.clone()),
                    NetworkOperation::AddAddress(address.clone()),
                ));
            }
            group.expectations.push(NetworkExpectation::Address {
                id: address.clone(),
                present: false,
            });
        }
    }

    let dhcp_mtu_enabled = profile.mtu().ok().flatten().is_none();
    let next_mtu = if dhcp_mtu_enabled {
        next.and_then(|lease| lease.mtu)
    } else {
        None
    };
    let previous_mtu = if dhcp_mtu_enabled {
        previous.and_then(|lease| lease.mtu)
    } else {
        None
    };
    let restore_mtu = if previous_mtu.is_some() && next_mtu != previous_mtu {
        previous.and_then(|lease| lease.original_mtu)
    } else {
        None
    };
    let desired_mtu = next_mtu.or(restore_mtu);
    let observed_link = link_by_id(observed, link);
    if desired_mtu != observed_link.and_then(|item| item.mtu)
        && let Some(mtu) = desired_mtu
    {
        let Some(old_mtu) = observed_link.and_then(|item| item.mtu) else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot apply DHCPv4 MTU on link {link}: current MTU is \
                     unreadable"
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu { link, mtu },
            NetworkOperation::SetMtu { link, mtu: old_mtu },
        ));
    }
    if let Some(mtu) = desired_mtu {
        group
            .expectations
            .push(NetworkExpectation::LinkMtu { link, mtu });
    }

    if let Some(address) = new_address.as_ref() {
        if !address_present(observed, address) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddAddress(address.clone()),
                NetworkOperation::RemoveAddress(address.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Address {
            id: address.clone(),
            present: true,
        });
    }

    for (_, managed) in &new_routes {
        if running_routes(observed)
            .iter()
            .any(|route| managed.matches(route))
        {
            group.expectations.push(NetworkExpectation::Route {
                route: managed.clone(),
                present: true,
            });
            continue;
        }
        let replacing_previous = old_routes.iter().any(|(_, old)| {
            old.family == managed.family
                && old.destination == managed.destination
                && old.table == managed.table
                && old.metric == managed.metric
                && running_routes(observed)
                    .iter()
                    .any(|route| old.matches(route))
        });
        let conflict = running_routes(observed).iter().any(|route| {
            route_destination_matches(
                managed.destination,
                route.destination.as_deref(),
                managed.family,
            ) && route.table_id == Some(managed.table)
                && route.metric == managed.metric.map(i64::from)
                && !replacing_previous
        });
        if conflict {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "DHCPv4 route on profile {:?} conflicts with a \
                     pre-existing route",
                    profile.profile_id()
                ),
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("plan_dhcp4_route")
                    .with_profile(profile.profile_id())
                    .with_interface(
                        observed_link.map_or("unknown", |item| item.name),
                    ),
            ));
        }
        group.operations.push(PlannedOperation::new(
            NetworkOperation::AddRoute(managed.clone()),
            NetworkOperation::RemoveRoute(managed.clone()),
        ));
        group.expectations.push(NetworkExpectation::Route {
            route: managed.clone(),
            present: true,
        });
    }

    Ok(Plan {
        resources: if group.operations.is_empty()
            && group.expectations.is_empty()
        {
            Vec::new()
        } else {
            vec![group]
        },
    })
}

fn dhcp4_managed_routes(
    lease: &DhcpLease4,
    link_name: &str,
) -> Vec<(Dhcp4Route, ManagedRoute)> {
    lease
        .routes
        .iter()
        .copied()
        .map(|route| {
            (
                route,
                ManagedRoute {
                    link: lease.link,
                    family: IpFamily::Ipv4,
                    destination: route.destination,
                    gateway: route.gateway.map(std::net::IpAddr::V4),
                    preferred_source: None,
                    table: dhcp4_route_table(),
                    metric: Some(route.metric),
                    weight: None,
                    route_type: None,
                    cwnd: None,
                    initcwnd: None,
                    initrwnd: None,
                    mtu: None,
                    quickack: None,
                    advmss: None,
                    link_name: link_name.to_owned(),
                    protocol: ManagedRouteProtocol::Dhcp,
                    lifetime_seconds: None,
                    multipath: Vec::new(),
                },
            )
        })
        .collect()
}

/// Startup readiness classification for one configured profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileBootState {
    Absent,
    UdevPending,
    Ambiguous,
    Ready,
}

/// One profile's readiness and matching link, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBootObservation {
    pub state: ProfileBootState,
    pub link: Option<LinkId>,
    pub link_name: Option<String>,
}

/// Classifies one profile without failing unrelated profiles.
pub fn classify_profile(
    profile: &Interface,
    observed: &NetworkState,
) -> ProfileBootObservation {
    let Ok(selector) = profile.selector() else {
        return ProfileBootObservation {
            state: ProfileBootState::Ambiguous,
            link: None,
            link_name: None,
        };
    };
    let matches = live_links(observed)
        .filter(|link| selector.matches(link.interface))
        .collect::<Vec<_>>();
    let [link] = matches.as_slice() else {
        return ProfileBootObservation {
            state: if matches.is_empty() {
                ProfileBootState::Absent
            } else {
                ProfileBootState::Ambiguous
            },
            link: None,
            link_name: None,
        };
    };
    let state = if !profile_kind_matches(profile, *link) {
        ProfileBootState::Ambiguous
    } else if link.interface.base().udev_ready == Some(false) {
        ProfileBootState::UdevPending
    } else {
        ProfileBootState::Ready
    };
    ProfileBootObservation {
        state,
        link: Some(link.id),
        link_name: Some(link.name.to_owned()),
    }
}

/// Resolves one profile to exactly one applicable running interface.
pub fn resolve_profile<'a>(
    profile: &Interface,
    observed: &'a NetworkState,
) -> Result<LiveLink<'a>, Error> {
    let selector = profile.selector()?;
    let matches = live_links(observed)
        .filter(|link| selector.matches(link.interface))
        .collect::<Vec<_>>();
    let link = match matches.as_slice() {
        [] => {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "profile {:?} selector does not match a live link",
                    profile.profile_id()
                ),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("resolve_profile")
                    .with_profile(profile.profile_id()),
            ));
        }
        [link] => *link,
        _ => {
            return Err(conflict(
                format!(
                    "profile {:?} selector matches {} links",
                    profile.profile_id(),
                    matches.len()
                ),
                profile,
            ));
        }
    };
    if !profile_kind_matches(profile, link) {
        return Err(conflict(
            format!(
                "profile {:?} expects {:?}, but link {:?} is {:?}",
                profile.profile_id(),
                profile.kind().ok(),
                link.name,
                link.interface.iface_type()
            ),
            profile,
        ));
    }
    Ok(link)
}

fn profile_kind_matches(profile: &Interface, link: LiveLink<'_>) -> bool {
    match (profile.kind(), link.interface.kind()) {
        (Ok(expected), Ok(actual)) => expected == actual,
        _ => false,
    }
}

/// Wi-Fi layer-3 work is authorized by shuli association rather than the
/// kernel carrier bit alone.
fn link_l3_ready(profile: &Interface, link: LiveLink<'_>) -> bool {
    profile.kind().ok() != Some(InterfaceKind::Wifi) || link.is_l3_authorized()
}

#[allow(clippy::too_many_arguments)]
fn plan_profile(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    profile: &Interface,
    link: LiveLink<'_>,
    include_link: bool,
    include_l3: bool,
    route_metrics: &StaticRouteMetricPlan,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let lease = ResourceLeaseKey::Link(link.id);
    let group = groups.entry(lease).or_insert_with(|| {
        ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
    });

    if include_link {
        plan_link(profile, link, group)?;
    }
    if include_l3 {
        plan_ipv4_forwarding(profile, link, group);
    }
    let previous_profile =
        previous.and_then(|state| state.profile(profile.profile_id()));
    let previous_routes = previous
        .map(|state| {
            resolved_profile_routes(
                state,
                profile,
                link.interface,
                &route_metrics.previous,
            )
        })
        .transpose()?
        .unwrap_or_default();
    // Remove routes before their addresses. The transaction rolls operations
    // back in reverse order, so this also restores addresses before routes.
    plan_previous_routes(
        desired,
        previous,
        profile,
        link,
        observed,
        route_metrics,
        group,
    )?;
    let addresses = profile.addresses();
    plan_addresses(
        &addresses,
        Some(profile),
        previous_profile,
        link,
        observed,
        group,
        include_l3,
    );
    if include_l3 {
        plan_desired_routes(
            desired,
            profile,
            link,
            observed,
            route_metrics,
            &previous_routes,
            group,
        )?;
    }
    Ok(())
}

fn plan_link(
    profile: &Interface,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    // Rename first so later operations and verification use the final name.
    if let Some(name) =
        requested_link_name(profile).filter(|name| *name != link.name)
    {
        plan_link_rename(link, name, group);
    }
    if link.admin_up != profile.up() {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetAdminState {
                link: link.id,
                up: profile.up(),
            },
            NetworkOperation::SetAdminState {
                link: link.id,
                up: link.admin_up,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::LinkUp {
        link: link.id,
        up: profile.up(),
    });

    if let Some(mtu) = profile.mtu().ok().flatten()
        && link.mtu != Some(mtu)
    {
        let Some(old_mtu) = link.mtu else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot safely change MTU on link {:?}: current MTU is \
                     unreadable",
                    link.name
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMtu { link: link.id, mtu },
            NetworkOperation::SetMtu {
                link: link.id,
                mtu: old_mtu,
            },
        ));
    }
    if let Some(mtu) = profile.mtu().ok().flatten() {
        group
            .expectations
            .push(NetworkExpectation::LinkMtu { link: link.id, mtu });
    }

    let hardware_address = link.interface.base().mac_address.as_deref();
    if let Some(address) = profile.mac_address()
        && !hardware_address.is_some_and(|actual| mac_equal(actual, address))
    {
        let Some(old_address) = hardware_address else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot safely change MAC address on link {:?}: current \
                     address is unreadable",
                    link.name
                ),
                Retryability::AfterDelay,
            ));
        };
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetMacAddress {
                link: link.id,
                address: address.to_owned(),
            },
            NetworkOperation::SetMacAddress {
                link: link.id,
                address: old_address.to_owned(),
            },
        ));
    }
    if let Some(address) = profile.mac_address() {
        group.expectations.push(NetworkExpectation::LinkMac {
            link: link.id,
            address: address.to_owned(),
        });
    }
    plan_ethtool(profile, link, group)?;
    Ok(())
}

fn plan_ipv4_forwarding(
    profile: &Interface,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) {
    let Some(ipv4) = profile.base().ipv4.as_ref() else {
        return;
    };
    let Some(forwarding) = ipv4.forwarding else {
        return;
    };
    if ipv4.enabled == Some(false) && forwarding {
        // Match nmstate: enabling forwarding on a disabled IPv4 stack is
        // ignored instead of failing.
        return;
    }
    let current = link
        .interface
        .base()
        .ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.forwarding)
        .unwrap_or(false);
    if current != forwarding {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetIpv4Forwarding {
                link: link.id,
                link_name: link.name.to_owned(),
                forwarding,
            },
            NetworkOperation::SetIpv4Forwarding {
                link: link.id,
                link_name: link.name.to_owned(),
                forwarding: current,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::Ipv4Forwarding {
        link: link.id,
        forwarding,
    });
}

fn plan_ethtool(
    profile: &Interface,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let Some(ethtool) = profile.base().ethtool.as_ref() else {
        return Ok(());
    };
    if let Some(features) = ethtool.feature.as_ref() {
        plan_ethtool_features(features, link, group)?;
    }
    if let Some(coalesce) = ethtool.coalesce.as_ref() {
        plan_ethtool_coalesce(coalesce, link, group)?;
    }
    if let Some(ring) = ethtool.ring.as_ref() {
        plan_ethtool_ring(ring, link, group)?;
    }
    if let Some(fec) = ethtool.fec.as_ref() {
        plan_ethtool_fec(fec, link, group)?;
    }
    Ok(())
}

fn plan_ethtool_features(
    desired: &crate::EthtoolFeatureConfig,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let desired = desired.canonicalized()?;
    if desired.is_empty() {
        return Ok(());
    }
    let observed_ethtool = link.interface.base().ethtool.as_ref();
    let observed_features = observed_ethtool
        .and_then(|config| config.feature.as_ref())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "cannot read current ethtool features on link {:?}",
                    link.name
                ),
                Retryability::AfterDelay,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("plan_ethtool")
                    .with_interface(link.name),
            )
        })?;
    let mut changed = crate::EthtoolFeatureConfig::new();
    let mut previous = crate::EthtoolFeatureConfig::new();
    for (name, desired_value) in desired.iter() {
        let observed_value = observed_features.get(name).ok_or_else(|| {
            Error::new(
                ErrorCode::UnsupportedCapability,
                format!(
                    "interface {:?} does not support changeable ethtool \
                     feature {name:?}",
                    link.name
                ),
                Retryability::Never,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation("plan_ethtool")
                    .with_interface(link.name),
            )
        })?;
        if observed_value != desired_value {
            changed.insert(name.clone(), *desired_value);
            previous.insert(name.clone(), *observed_value);
        }
    }
    if !changed.is_empty() {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetEthtoolFeatures {
                link: link.id,
                features: changed,
            },
            NetworkOperation::SetEthtoolFeatures {
                link: link.id,
                features: previous,
            },
        ));
    }
    group
        .expectations
        .push(NetworkExpectation::EthtoolFeatures {
            link: link.id,
            features: desired,
        });
    Ok(())
}

fn plan_ethtool_coalesce(
    desired: &crate::EthtoolCoalesceConfig,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    if desired.is_empty() {
        return Ok(());
    }
    let observed = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.coalesce.as_ref())
        .ok_or_else(|| ethtool_dependency_error("coalesce", link.name))?;
    let mut changed = crate::EthtoolCoalesceConfig::default();
    let mut previous = crate::EthtoolCoalesceConfig::default();
    macro_rules! plan_field {
        ($field:ident, $name:literal) => {
            if let Some(value) = desired.$field {
                let old = observed.$field.ok_or_else(|| {
                    ethtool_field_unavailable_error(
                        "coalesce", $name, link.name,
                    )
                })?;
                if old != value {
                    changed.$field = Some(value);
                    previous.$field = Some(old);
                }
            }
        };
    }
    plan_field!(adaptive_rx, "adaptive-rx");
    plan_field!(adaptive_tx, "adaptive-tx");
    plan_field!(pkt_rate_high, "pkt-rate-high");
    plan_field!(pkt_rate_low, "pkt-rate-low");
    plan_field!(rx_frames, "rx-frames");
    plan_field!(rx_frames_high, "rx-frames-high");
    plan_field!(rx_frames_irq, "rx-frames-irq");
    plan_field!(rx_frames_low, "rx-frames-low");
    plan_field!(rx_usecs, "rx-usecs");
    plan_field!(rx_usecs_high, "rx-usecs-high");
    plan_field!(rx_usecs_irq, "rx-usecs-irq");
    plan_field!(rx_usecs_low, "rx-usecs-low");
    plan_field!(sample_interval, "sample-interval");
    plan_field!(stats_block_usecs, "stats-block-usecs");
    plan_field!(tx_frames, "tx-frames");
    plan_field!(tx_frames_high, "tx-frames-high");
    plan_field!(tx_frames_irq, "tx-frames-irq");
    plan_field!(tx_frames_low, "tx-frames-low");
    plan_field!(tx_usecs, "tx-usecs");
    plan_field!(tx_usecs_high, "tx-usecs-high");
    plan_field!(tx_usecs_irq, "tx-usecs-irq");
    plan_field!(tx_usecs_low, "tx-usecs-low");
    if !changed.is_empty() {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetEthtoolCoalesce {
                link: link.id,
                config: changed,
            },
            NetworkOperation::SetEthtoolCoalesce {
                link: link.id,
                config: previous,
            },
        ));
    }
    group
        .expectations
        .push(NetworkExpectation::EthtoolCoalesce {
            link: link.id,
            config: desired.clone(),
        });
    Ok(())
}

fn plan_ethtool_ring(
    desired: &crate::EthtoolRingConfig,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let mut desired = desired.clone();
    desired.canonicalize();
    if desired.is_empty() {
        return Ok(());
    }
    let observed = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.ring.as_ref())
        .ok_or_else(|| ethtool_dependency_error("ring", link.name))?;
    let mut changed = crate::EthtoolRingConfig::default();
    let mut previous = crate::EthtoolRingConfig::default();
    macro_rules! plan_field {
        ($field:ident, $name:literal) => {
            if let Some(value) = desired.$field {
                let old = observed.$field.ok_or_else(|| {
                    ethtool_field_unavailable_error("ring", $name, link.name)
                })?;
                if old != value {
                    changed.$field = Some(value);
                    previous.$field = Some(old);
                }
            }
        };
    }
    plan_field!(rx, "rx");
    plan_field!(rx_jumbo, "rx-jumbo");
    plan_field!(rx_mini, "rx-mini");
    plan_field!(tx, "tx");
    if !changed.is_empty() {
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetEthtoolRing {
                link: link.id,
                config: changed,
            },
            NetworkOperation::SetEthtoolRing {
                link: link.id,
                config: previous,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::EthtoolRing {
        link: link.id,
        config: desired,
    });
    Ok(())
}

fn plan_ethtool_fec(
    desired: &crate::EthtoolFecConfig,
    link: LiveLink<'_>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let mut desired = desired.clone();
    desired.canonicalize();
    if desired.is_empty() {
        return Ok(());
    }
    let observed = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.fec.as_ref())
        .ok_or_else(|| ethtool_dependency_error("fec", link.name))?;
    let mut changed = crate::EthtoolFecConfig::default();
    let mut previous = crate::EthtoolFecConfig::default();
    if let Some(auto) = desired.auto {
        let old = observed.auto.ok_or_else(|| {
            ethtool_field_unavailable_error("fec", "auto", link.name)
        })?;
        if old != auto {
            changed.auto = Some(auto);
            previous.auto = Some(old);
        }
    }
    if desired.auto != Some(true)
        && let Some(mode) = desired.mode
    {
        let old = observed.mode.ok_or_else(|| {
            ethtool_field_unavailable_error("fec", "mode", link.name)
        })?;
        if old != mode {
            changed.mode = Some(mode);
            previous.mode = Some(old);
        }
    }
    if !changed.is_empty() {
        previous.canonicalize();
        group.operations.push(PlannedOperation::new(
            NetworkOperation::SetEthtoolFec {
                link: link.id,
                config: changed,
            },
            NetworkOperation::SetEthtoolFec {
                link: link.id,
                config: previous,
            },
        ));
    }
    group.expectations.push(NetworkExpectation::EthtoolFec {
        link: link.id,
        config: desired,
    });
    Ok(())
}

fn ethtool_dependency_error(section: &str, name: &str) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!("cannot read current ethtool {section} on link {name:?}"),
        Retryability::AfterDelay,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("plan_ethtool")
            .with_interface(name),
    )
}

fn ethtool_field_unavailable_error(
    section: &str,
    field: &str,
    name: &str,
) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!(
            "cannot read current ethtool {section} {field} on link {name:?}"
        ),
        Retryability::AfterDelay,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("plan_ethtool")
            .with_interface(name),
    )
}

fn ethtool_coalesce_matches(
    observed: &crate::EthtoolCoalesceConfig,
    expected: &crate::EthtoolCoalesceConfig,
) -> bool {
    macro_rules! matches_field {
        ($field:ident) => {
            expected
                .$field
                .is_none_or(|value| observed.$field == Some(value))
        };
    }
    matches_field!(adaptive_rx)
        && matches_field!(adaptive_tx)
        && matches_field!(pkt_rate_high)
        && matches_field!(pkt_rate_low)
        && matches_field!(rx_frames)
        && matches_field!(rx_frames_high)
        && matches_field!(rx_frames_irq)
        && matches_field!(rx_frames_low)
        && matches_field!(rx_usecs)
        && matches_field!(rx_usecs_high)
        && matches_field!(rx_usecs_irq)
        && matches_field!(rx_usecs_low)
        && matches_field!(sample_interval)
        && matches_field!(stats_block_usecs)
        && matches_field!(tx_frames)
        && matches_field!(tx_frames_high)
        && matches_field!(tx_frames_irq)
        && matches_field!(tx_frames_low)
        && matches_field!(tx_usecs)
        && matches_field!(tx_usecs_high)
        && matches_field!(tx_usecs_irq)
        && matches_field!(tx_usecs_low)
}

fn ethtool_coalesce_match(
    observed: &NetworkState,
    link: LinkId,
    expected: &crate::EthtoolCoalesceConfig,
) -> bool {
    let Some(link) = link_by_id(observed, link) else {
        return false;
    };
    let Some(actual) = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.coalesce.as_ref())
    else {
        return false;
    };
    ethtool_coalesce_matches(actual, expected)
}

fn ethtool_ring_matches(
    observed: &crate::EthtoolRingConfig,
    expected: &crate::EthtoolRingConfig,
) -> bool {
    expected.rx.is_none_or(|value| observed.rx == Some(value))
        && expected
            .rx_jumbo
            .is_none_or(|value| observed.rx_jumbo == Some(value))
        && expected
            .rx_mini
            .is_none_or(|value| observed.rx_mini == Some(value))
        && expected.tx.is_none_or(|value| observed.tx == Some(value))
}

fn ethtool_ring_match(
    observed: &NetworkState,
    link: LinkId,
    expected: &crate::EthtoolRingConfig,
) -> bool {
    let Some(link) = link_by_id(observed, link) else {
        return false;
    };
    let Some(actual) = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.ring.as_ref())
    else {
        return false;
    };
    ethtool_ring_matches(actual, expected)
}

fn ethtool_fec_matches(
    observed: &crate::EthtoolFecConfig,
    expected: &crate::EthtoolFecConfig,
) -> bool {
    let auto_matches = expected
        .auto
        .is_none_or(|value| observed.auto == Some(value));
    let mode_matches = if expected.auto == Some(true) {
        true
    } else {
        expected
            .mode
            .is_none_or(|value| observed.mode == Some(value))
    };
    auto_matches && mode_matches
}

fn ethtool_fec_match(
    observed: &NetworkState,
    link: LinkId,
    expected: &crate::EthtoolFecConfig,
) -> bool {
    let Some(link) = link_by_id(observed, link) else {
        return false;
    };
    let Some(actual) = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.fec.as_ref())
    else {
        return false;
    };
    ethtool_fec_matches(actual, expected)
}

fn requested_link_name(profile: &Interface) -> Option<&str> {
    if profile.base().identifier != Some(crate::InterfaceIdentifier::MacAddress)
    {
        return None;
    }
    let name = profile.base().kernel_iface_name.trim();
    (!name.is_empty()).then_some(name)
}

fn plan_link_rename(
    link: LiveLink<'_>,
    new_name: &str,
    group: &mut ResourcePlan,
) {
    group.operations.push(PlannedOperation::new(
        NetworkOperation::SetLinkName {
            link: link.id,
            name: new_name.to_owned(),
        },
        NetworkOperation::SetLinkName {
            link: link.id,
            name: link.name.to_owned(),
        },
    ));
    group.expectations.push(NetworkExpectation::LinkName {
        link: link.id,
        name: new_name.to_owned(),
    });
}

fn plan_addresses(
    desired_addresses: &[IpPrefix],
    desired_profile: Option<&Interface>,
    previous_profile: Option<&Interface>,
    link: LiveLink<'_>,
    observed: &NetworkState,
    group: &mut ResourcePlan,
    include_additions: bool,
) {
    let desired_addresses =
        desired_addresses.iter().copied().collect::<HashSet<_>>();
    let previous_addresses = previous_profile
        .map(Interface::addresses)
        .unwrap_or_default();
    let desired_autoconf = desired_profile
        .and_then(|profile| profile.ipv6_config())
        .is_some_and(|config| config.ra);
    let previous_autoconf = previous_profile
        .and_then(|profile| profile.ipv6_config())
        .is_some_and(|config| config.ra);
    let mut removed = HashSet::new();

    // Match nipart: when switching between kernel autoconf and static IP,
    // purge non-link-local IPv6 addresses so the kernel can re-learn SLAAC
    // state from the next router advertisement.
    if include_additions
        && desired_autoconf != previous_autoconf
        && let Some(observed_link) = link_by_id(observed, link.id)
        && let Some(ipv6) = observed_link.interface.base().ipv6.as_ref()
    {
        for address in ipv6.addresses.as_deref().unwrap_or_default() {
            let IpAddr::V6(ip) = address.ip else {
                continue;
            };
            if ip.is_unicast_link_local() {
                continue;
            }
            let Some(prefix) =
                IpPrefix::new(address.ip, address.prefix_length).ok()
            else {
                continue;
            };
            if desired_addresses.contains(&prefix) {
                continue;
            }
            let id = AddressId {
                link: link.id,
                address: address.ip,
                prefix_len: address.prefix_length,
            };
            if !address_present(observed, &id) || !removed.insert(id.clone()) {
                continue;
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id.clone()),
            ));
            group
                .expectations
                .push(NetworkExpectation::Address { id, present: false });
        }
    }

    for old in &previous_addresses {
        if desired_addresses.contains(old) {
            continue;
        }
        let id = AddressId {
            link: link.id,
            address: old.address,
            prefix_len: old.prefix_len,
        };
        if address_present(observed, &id) && removed.insert(id.clone()) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveAddress(id.clone()),
                NetworkOperation::AddAddress(id.clone()),
            ));
            group
                .expectations
                .push(NetworkExpectation::Address { id, present: false });
        }
    }

    if !include_additions {
        return;
    }
    for desired in desired_addresses {
        let id = AddressId {
            link: link.id,
            address: desired.address,
            prefix_len: desired.prefix_len,
        };
        if !address_present(observed, &id) {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddAddress(id.clone()),
                NetworkOperation::RemoveAddress(id.clone()),
            ));
        }
        group
            .expectations
            .push(NetworkExpectation::Address { id, present: true });
    }
}

fn plan_previous_routes(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    profile: &Interface,
    link: LiveLink<'_>,
    observed: &NetworkState,
    route_metrics: &StaticRouteMetricPlan,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let desired_routes = resolved_profile_routes(
        desired,
        profile,
        link.interface,
        &route_metrics.desired,
    )?;
    let current_routes = desired_routes.iter().collect::<Vec<_>>();
    let previous_routes = previous
        .map(|state| {
            resolved_profile_routes(
                state,
                profile,
                link.interface,
                &route_metrics.previous,
            )
        })
        .transpose()?
        .unwrap_or_default();

    for old in &previous_routes {
        if current_routes.contains(&old)
            || route_metrics.previous_ecmp.contains(old)
        {
            continue;
        }
        let family = old.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.profile_id()
            ))
        })?;
        let managed =
            ManagedRoute::from_config(profile, link.id, link.name, old)?;
        let observed_route = running_routes(observed)
            .iter()
            .find(|route| managed.matches(route));
        if let Some(observed_route) = observed_route {
            let managed = ManagedRoute::from_observation(
                link.id,
                link.name,
                family,
                old,
                observed_route,
            );
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed.clone()),
                NetworkOperation::AddRoute(managed.clone()),
            ));
            group.expectations.push(NetworkExpectation::Route {
                route: managed,
                present: false,
            });
        }
    }
    Ok(())
}

fn plan_desired_routes(
    desired: &NetworkState,
    profile: &Interface,
    link: LiveLink<'_>,
    observed: &NetworkState,
    route_metrics: &StaticRouteMetricPlan,
    previous_routes: &[StaticRoute],
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    let current_routes = resolved_profile_routes(
        desired,
        profile,
        link.interface,
        &route_metrics.desired,
    )?;
    for route in &current_routes {
        if route_metrics.desired_ecmp.contains(route) {
            continue;
        }
        let managed =
            ManagedRoute::from_config(profile, link.id, link.name, route)?;
        if !running_routes(observed)
            .iter()
            .any(|item| managed.matches(item))
        {
            if running_routes(observed).iter().any(|item| {
                let is_replaced_previous = previous_routes.iter().any(|old| {
                    !current_routes.contains(old)
                        && ManagedRoute::from_config(
                            profile, link.id, link.name, old,
                        )
                        .is_ok_and(|old| old.matches(item))
                });
                !is_replaced_previous
                    && route_destination_matches(
                        managed.destination,
                        item.destination.as_deref(),
                        managed.family,
                    )
                    && item.table_id == Some(managed.table)
                    && item.metric == managed.metric.map(i64::from)
            }) {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "profile {:?} route conflicts with a pre-existing \
                         route in table {}",
                        profile.profile_id(),
                        route.table
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("plan_route")
                        .with_profile(profile.profile_id())
                        .with_interface(link.name),
                ));
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRoute(managed.clone()),
                NetworkOperation::RemoveRoute(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Route {
            route: managed.clone(),
            present: true,
        });
    }
    Ok(())
}

fn plan_all_previous_routes(
    previous: &NetworkState,
    profile: &Interface,
    link: LiveLink<'_>,
    observed: &NetworkState,
    route_metrics: &HashMap<StaticRoute, u32>,
    previous_ecmp: &HashSet<StaticRoute>,
    group: &mut ResourcePlan,
) -> Result<(), Error> {
    for route in resolved_profile_routes(
        previous,
        profile,
        link.interface,
        route_metrics,
    )? {
        if previous_ecmp.contains(&route) {
            continue;
        }
        let family = route.family().map_err(|_| {
            invalid(format!(
                "previous route on profile {:?} has no family",
                profile.profile_id()
            ))
        })?;
        let managed =
            ManagedRoute::from_config(profile, link.id, link.name, &route)?;
        let Some(observed_route) = running_routes(observed)
            .iter()
            .find(|item| managed.matches(item))
        else {
            continue;
        };
        let managed = ManagedRoute::from_observation(
            link.id,
            link.name,
            family,
            &route,
            observed_route,
        );
        group.operations.push(PlannedOperation::new(
            NetworkOperation::RemoveRoute(managed.clone()),
            NetworkOperation::AddRoute(managed.clone()),
        ));
        group.expectations.push(NetworkExpectation::Route {
            route: managed,
            present: false,
        });
    }
    Ok(())
}

fn plan_removed_profiles(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    claimed_links: &BTreeSet<LinkId>,
    route_metrics: &StaticRouteMetricPlan,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let Some(previous) = previous else {
        return Ok(());
    };
    for profile in previous.profiles() {
        if desired.profile(profile.profile_id()).is_some() {
            continue;
        }
        let Ok(link) = resolve_profile(profile, observed) else {
            continue;
        };
        if claimed_links.contains(&link.id) {
            continue;
        }
        let lease = ResourceLeaseKey::Link(link.id);
        let group = groups.entry(lease).or_insert_with(|| {
            ResourcePlan::new(lease, Some(profile.profile_id().to_owned()))
        });
        plan_previous_routes(
            desired,
            Some(previous),
            profile,
            link,
            observed,
            route_metrics,
            group,
        )?;
        plan_addresses(&[], None, Some(profile), link, observed, group, false);
    }
    Ok(())
}

fn global_static_routes(
    state: &NetworkState,
) -> Result<Vec<StaticRoute>, Error> {
    Ok(state
        .configured_routes()?
        .into_iter()
        .filter(|route| route.route_type.is_some() || route.profile.is_none())
        .collect())
}

fn global_route_link(
    route: &StaticRoute,
    observed: &NetworkState,
) -> (LinkId, String) {
    if route.profile.as_deref() == Some("lo")
        && let Some(interface) = observed.interface_by_name("lo")
    {
        return (interface.link_id(), interface.name().to_owned());
    }
    (LinkId::new(0), String::new())
}

#[derive(Debug, Clone)]
struct GlobalRouteUnit {
    route: ManagedRoute,
    expectations: Vec<ManagedRoute>,
    ready: bool,
}

impl GlobalRouteUnit {
    fn non_unicast(route: ManagedRoute) -> Self {
        let expectations = vec![route.clone()];
        Self {
            route,
            expectations,
            ready: true,
        }
    }

    fn ecmp(members: &[ResolvedStaticRoute]) -> Result<Self, Error> {
        let mut members = members.to_vec();
        members.sort_by_key(|item| {
            (
                item.link.ifindex,
                item.link_name.clone(),
                item.route.gateway,
                item.route.weight,
            )
        });
        let mut expectations = Vec::with_capacity(members.len());
        let mut hops = Vec::with_capacity(members.len());
        for member in &members {
            let individual = ManagedRoute::from_global_config(
                member.link,
                &member.link_name,
                &member.route,
            )?;
            hops.push(ManagedRouteNexthop {
                link: member.link,
                link_name: member.link_name.clone(),
                gateway: member.route.gateway,
                weight: Some(member.route.weight.unwrap_or(1)),
            });
            expectations.push(individual);
        }
        let mut route = expectations
            .first()
            .cloned()
            .expect("ECMP group has at least two members");
        route.weight = None;
        route.multipath = hops;
        let ready = members.iter().all(|member| member.ready);
        Ok(Self {
            route,
            expectations,
            ready,
        })
    }
}

fn global_route_units(
    state: &NetworkState,
    observed: &NetworkState,
    metrics: &HashMap<StaticRoute, u32>,
) -> Result<Vec<GlobalRouteUnit>, Error> {
    let mut units = Vec::new();
    for route in global_static_routes(state)? {
        let (link, link_name) = global_route_link(&route, observed);
        let managed =
            ManagedRoute::from_global_config(link, &link_name, &route)?;
        units.push(GlobalRouteUnit::non_unicast(managed));
    }
    let resolved = resolved_profile_static_routes(state, observed, metrics)?;
    for members in ecmp_groups(&resolved).into_values() {
        units.push(GlobalRouteUnit::ecmp(&members)?);
    }
    Ok(units)
}

fn plan_global_routes(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    route_metrics: &StaticRouteMetricPlan,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let desired_units =
        global_route_units(desired, observed, &route_metrics.desired)?;
    let previous_units = match previous {
        Some(previous) => {
            global_route_units(previous, observed, &route_metrics.previous)?
        }
        None => Vec::new(),
    };
    if desired_units.is_empty() && previous_units.is_empty() {
        return Ok(());
    }
    let lease = ResourceLeaseKey::GlobalRoutes;
    let group = groups
        .entry(lease)
        .or_insert_with(|| ResourcePlan::new(lease, None));
    for old in &previous_units {
        if desired_units
            .iter()
            .any(|desired| desired.route == old.route)
        {
            continue;
        }
        let mut managed = old.route.clone();
        if managed.multipath.is_empty()
            && let Some(observed_route) = running_routes(observed)
                .iter()
                .find(|route| managed.matches(route))
        {
            managed = managed.with_observed_facts(observed_route);
        }
        let present = running_routes(observed)
            .iter()
            .any(|route| managed.matches(route));
        if present {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRoute(managed.clone()),
                NetworkOperation::AddRoute(managed.clone()),
            ));
            group.expectations.push(NetworkExpectation::Route {
                route: managed,
                present: false,
            });
        }
    }
    for unit in desired_units.iter().filter(|unit| unit.ready) {
        let all_present = unit.expectations.iter().all(|expected| {
            running_routes(observed)
                .iter()
                .any(|item| expected.matches(item))
        });
        if !all_present {
            let previous_replaced = previous_units.iter().any(|old| {
                !desired_units
                    .iter()
                    .any(|desired| desired.route == old.route)
                    && old.expectations.iter().any(|expected| {
                        running_routes(observed)
                            .iter()
                            .any(|item| expected.matches(item))
                    })
            });
            let conflict = running_routes(observed).iter().any(|item| {
                route_destination_matches(
                    unit.route.destination,
                    item.destination.as_deref(),
                    unit.route.family,
                ) && item.table_id == Some(unit.route.table)
                    && item.metric == unit.route.metric.map(i64::from)
                    && !unit
                        .expectations
                        .iter()
                        .any(|expected| expected.matches(item))
                    && !previous_replaced
            });
            if conflict {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "global route conflicts with a pre-existing route in \
                         table {}",
                        unit.route.table
                    ),
                    Retryability::AfterExternalChange,
                )
                .with_context(
                    ErrorContext::default().with_operation("plan_route"),
                ));
            }
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRoute(unit.route.clone()),
                NetworkOperation::RemoveRoute(unit.route.clone()),
            ));
        }
        for expected in &unit.expectations {
            group.expectations.push(NetworkExpectation::Route {
                route: expected.clone(),
                present: true,
            });
        }
    }
    if group.operations.is_empty() && group.expectations.is_empty() {
        groups.remove(&lease);
    }
    Ok(())
}

fn plan_rule_changes(
    desired: &NetworkState,
    previous: Option<&NetworkState>,
    observed: &NetworkState,
    active_profiles: &BTreeSet<&str>,
    include_global: bool,
    groups: &mut BTreeMap<ResourceLeaseKey, ResourcePlan>,
) -> Result<(), Error> {
    let lease = ResourceLeaseKey::GlobalRules;
    let mut group = ResourcePlan::new(lease, None);
    let desired_rules = desired.configured_rules()?;
    let previous_rules = previous
        .map(NetworkState::configured_rules)
        .transpose()?
        .unwrap_or_default();

    for old in &previous_rules {
        if desired_rules.contains(old) {
            continue;
        }
        let managed = ManagedRule::from_config(old);
        if running_rules(observed)
            .iter()
            .any(|rule| managed.matches(rule))
        {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::RemoveRule(managed.clone()),
                NetworkOperation::AddRule(managed.clone()),
            ));
            group.expectations.push(NetworkExpectation::Rule {
                rule: managed,
                present: false,
            });
        }
    }
    for rule in &desired_rules {
        let _ = active_profiles;
        if !include_global {
            continue;
        }
        let managed = ManagedRule::from_config(rule);
        if !running_rules(observed)
            .iter()
            .any(|item| managed.matches(item))
        {
            group.operations.push(PlannedOperation::new(
                NetworkOperation::AddRule(managed.clone()),
                NetworkOperation::RemoveRule(managed.clone()),
            ));
        }
        group.expectations.push(NetworkExpectation::Rule {
            rule: managed,
            present: true,
        });
    }
    if !group.operations.is_empty() || !group.expectations.is_empty() {
        groups.insert(lease, group);
    }
    Ok(())
}

fn address_present(observed: &NetworkState, id: &AddressId) -> bool {
    let Some(link) = link_by_id(observed, id.link) else {
        return false;
    };
    let base = link.interface.base();
    base.ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.addresses.as_deref())
        .into_iter()
        .flatten()
        .chain(
            base.ipv6
                .as_ref()
                .and_then(|ipv6| ipv6.addresses.as_deref())
                .into_iter()
                .flatten(),
        )
        .any(|address| {
            address.ip == id.address && address.prefix_length == id.prefix_len
        })
}

fn conflict(message: impl Into<String>, profile: &Interface) -> Error {
    Error::new(
        ErrorCode::Conflict,
        message,
        Retryability::AfterExternalChange,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("plan")
            .with_profile(profile.profile_id()),
    )
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// One post-apply expectation that did not match the observed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationFailure {
    pub(crate) lease: ResourceLeaseKey,
    pub(crate) profile: Option<String>,
    pub(crate) expectation: NetworkExpectation,
}

/// Returns every post-apply expectation that does not match `observed`.
pub fn verify_plan_details(
    plan: &Plan,
    observed: &NetworkState,
) -> Vec<VerificationFailure> {
    plan.resources
        .iter()
        .flat_map(|resource| {
            resource
                .expectations
                .iter()
                .filter(|expectation| {
                    !expectation_matches(expectation, observed)
                })
                .map(|expectation| VerificationFailure {
                    lease: resource.lease,
                    profile: resource.profile.clone(),
                    expectation: expectation.clone(),
                })
        })
        .collect()
}

/// Builds one typed error containing every failed verification expectation.
pub fn verification_error(failures: &[VerificationFailure]) -> Error {
    let first = failures
        .first()
        .expect("verification failures are non-empty");
    let summary = failures
        .iter()
        .map(|failure| format!("{}: {:?}", failure.lease, failure.expectation))
        .collect::<Vec<_>>()
        .join("; ");
    Error::new(
        ErrorCode::Conflict,
        format!(
            "post-apply verification failed for {} expectation(s): {summary}",
            failures.len()
        ),
        Retryability::AfterExternalChange,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("verify")
            .with_profile(first.profile.as_deref().unwrap_or("namespace"))
            .with_resource_id(first.lease.to_string()),
    )
}

/// Verifies every expectation against one post-apply observed snapshot.
#[cfg(test)]
pub(crate) fn verify_plan(
    plan: &Plan,
    observed: &NetworkState,
) -> Result<(), Error> {
    let failures = verify_plan_details(plan, observed);
    if failures.is_empty() {
        Ok(())
    } else {
        Err(verification_error(&failures))
    }
}

fn expectation_matches(
    expectation: &NetworkExpectation,
    observed: &NetworkState,
) -> bool {
    match expectation {
        NetworkExpectation::LinkUp { link: id, up } => {
            link_by_id(observed, *id).is_some_and(|link| link.admin_up == *up)
        }
        NetworkExpectation::LinkMtu { link: id, mtu } => {
            link_by_id(observed, *id).is_some_and(|link| link.mtu == Some(*mtu))
        }
        NetworkExpectation::Ipv4Forwarding { link, forwarding } => {
            observed_ipv4_forwarding(observed, *link) == Some(*forwarding)
        }
        NetworkExpectation::LinkMac { link: id, address } => {
            link_by_id(observed, *id).is_some_and(|link| {
                link.interface
                    .base()
                    .mac_address
                    .as_deref()
                    .is_some_and(|actual| mac_equal(actual, address))
            })
        }
        NetworkExpectation::LinkName { link: id, name } => {
            link_by_id(observed, *id).is_some_and(|link| link.name == name)
        }
        NetworkExpectation::Address { id, present } => {
            address_present(observed, id) == *present
        }
        NetworkExpectation::LinkKind { name, kind } => {
            link_by_name(observed, name)
                .is_some_and(|link| observed_kind_matches(link, *kind))
        }
        NetworkExpectation::LinkAbsent { name } => {
            link_by_name(observed, name).is_none()
        }
        NetworkExpectation::Controller { port, controller } => {
            let Some(link) = link_by_id(observed, *port) else {
                return false;
            };
            let controller_name = controller
                .and_then(|id| link_by_id(observed, id))
                .map(|link| link.name);
            link.interface.base().controller.as_deref() == controller_name
        }
        NetworkExpectation::BondPort {
            port,
            priority,
            queue_id,
        } => bond_port_matches(observed, *port, *priority, *queue_id),
        NetworkExpectation::BridgePort {
            port,
            hairpin_mode,
            path_cost,
            priority,
        } => bridge_port_matches(
            observed,
            *port,
            *hairpin_mode,
            *path_cost,
            *priority,
        ),
        NetworkExpectation::BridgeVlan {
            link,
            self_entry,
            vlan,
        } => bridge_vlan_matches(observed, *link, *self_entry, vlan.as_ref()),
        NetworkExpectation::Route { route, present } => {
            running_routes(observed)
                .iter()
                .any(|item| route.matches(item))
                == *present
        }
        NetworkExpectation::Rule { rule, present } => {
            running_rules(observed)
                .iter()
                .any(|item| rule.matches(item))
                == *present
        }
        NetworkExpectation::EthtoolFeatures { link, features } => {
            ethtool_features_match(observed, *link, features)
        }
        NetworkExpectation::EthtoolCoalesce { link, config } => {
            ethtool_coalesce_match(observed, *link, config)
        }
        NetworkExpectation::EthtoolRing { link, config } => {
            ethtool_ring_match(observed, *link, config)
        }
        NetworkExpectation::EthtoolFec { link, config } => {
            ethtool_fec_match(observed, *link, config)
        }
    }
}

fn ethtool_features_match(
    observed: &NetworkState,
    link: LinkId,
    expected: &crate::EthtoolFeatureConfig,
) -> bool {
    let Some(link) = link_by_id(observed, link) else {
        return false;
    };
    let Some(actual) = link
        .interface
        .base()
        .ethtool
        .as_ref()
        .and_then(|config| config.feature.as_ref())
    else {
        return false;
    };
    expected
        .iter()
        .all(|(name, value)| actual.get(name) == Some(value))
}

/// Returns whether one operation's target state is present in an observation.
pub fn operation_is_satisfied(
    operation: &NetworkOperation,
    observed: &NetworkState,
) -> bool {
    match operation {
        NetworkOperation::SetAdminState { link, up } => {
            link_by_id(observed, *link).is_some_and(|item| item.admin_up == *up)
        }
        NetworkOperation::SetMtu { link, mtu } => link_by_id(observed, *link)
            .is_some_and(|item| item.mtu == Some(*mtu)),
        NetworkOperation::SetIpv4Forwarding {
            link, forwarding, ..
        } => observed_ipv4_forwarding(observed, *link) == Some(*forwarding),
        NetworkOperation::SetMacAddress { link, address } => {
            link_by_id(observed, *link)
                .and_then(|item| item.interface.base().mac_address.clone())
                .is_some_and(|actual| mac_equal(&actual, address))
        }
        NetworkOperation::SetLinkName { link, name } => {
            link_by_id(observed, *link).is_some_and(|item| item.name == name)
        }
        NetworkOperation::AddAddress(id) => address_present(observed, id),
        NetworkOperation::AddAddressWithLifetime(ManagedAddress {
            id, ..
        }) => address_present(observed, id),
        NetworkOperation::RemoveAddress(id) => !address_present(observed, id),
        NetworkOperation::AddRoute(route) => running_routes(observed)
            .iter()
            .any(|item| route.matches(item)),
        NetworkOperation::RemoveRoute(route) => !running_routes(observed)
            .iter()
            .any(|item| route.matches(item)),
        NetworkOperation::AddRule(rule) => running_rules(observed)
            .iter()
            .any(|item| rule.matches(item)),
        NetworkOperation::RemoveRule(rule) => !running_rules(observed)
            .iter()
            .any(|item| rule.matches(item)),
        NetworkOperation::CreateVirtualLink(link) => {
            let Ok(kind) = link.kind() else {
                return false;
            };
            link_by_name(observed, &link.name)
                .is_some_and(|item| observed_kind_matches(item, kind))
        }
        NetworkOperation::DeleteVirtualLink(link) => {
            link_by_name(observed, &link.name).is_none()
        }
        NetworkOperation::SetController { port, controller } => {
            let Some(item) = link_by_id(observed, *port) else {
                return false;
            };
            let controller_name = controller
                .and_then(|id| link_by_id(observed, id))
                .map(|link| link.name);
            item.interface.base().controller.as_deref() == controller_name
        }
        NetworkOperation::SetBondPort {
            port,
            priority,
            queue_id,
        } => bond_port_matches(observed, *port, *priority, *queue_id),
        NetworkOperation::SetBridgePort {
            port,
            hairpin_mode,
            path_cost,
            priority,
        } => bridge_port_matches(
            observed,
            *port,
            *hairpin_mode,
            *path_cost,
            *priority,
        ),
        NetworkOperation::SetBridgeVlan {
            link,
            self_entry,
            vlan,
        } => bridge_vlan_matches(observed, *link, *self_entry, vlan.as_ref()),
        NetworkOperation::SetWireguard { .. } => true,
        NetworkOperation::SetEthtoolFeatures { link, features } => {
            ethtool_features_match(observed, *link, features)
        }
        NetworkOperation::SetEthtoolCoalesce { link, config } => {
            ethtool_coalesce_match(observed, *link, config)
        }
        NetworkOperation::SetEthtoolRing { link, config } => {
            ethtool_ring_match(observed, *link, config)
        }
        NetworkOperation::SetEthtoolFec { link, config } => {
            ethtool_fec_match(observed, *link, config)
        }
    }
}

fn bond_port_matches(
    observed: &NetworkState,
    port: LinkId,
    priority: Option<i32>,
    queue_id: Option<u16>,
) -> bool {
    if priority.is_none() && queue_id.is_none() {
        return true;
    }
    let Some(link) = link_by_id(observed, port) else {
        return false;
    };
    let Some(controller_name) = link.interface.base().controller.as_deref()
    else {
        return false;
    };
    let Some(controller) = link_by_name(observed, controller_name) else {
        return false;
    };
    let Interface::Bond(bond) = &controller.interface else {
        return false;
    };
    let Some(port_config) = bond
        .bond
        .as_ref()
        .and_then(|config| config.ports.as_ref())
        .and_then(|ports| ports.iter().find(|item| item.name == link.name))
    else {
        return false;
    };
    if let Some(priority) = priority
        && port_config.priority != Some(priority)
    {
        return false;
    }
    if let Some(queue_id) = queue_id
        && port_config.queue_id != Some(queue_id)
    {
        return false;
    }
    true
}

fn bridge_port_matches(
    observed: &NetworkState,
    port: LinkId,
    hairpin_mode: Option<bool>,
    path_cost: Option<u32>,
    priority: Option<u16>,
) -> bool {
    if hairpin_mode.is_none() && path_cost.is_none() && priority.is_none() {
        return true;
    }
    let Some(link) = link_by_id(observed, port) else {
        return false;
    };
    let Some(controller_name) = link.interface.base().controller.as_deref()
    else {
        return false;
    };
    let Some(controller) = link_by_name(observed, controller_name) else {
        return false;
    };
    let Interface::LinuxBridge(bridge) = &controller.interface else {
        return false;
    };
    let Some(port_config) = bridge
        .bridge
        .as_ref()
        .and_then(|config| config.ports.as_ref())
        .and_then(|ports| ports.iter().find(|item| item.name == link.name))
    else {
        return false;
    };
    if let Some(hairpin_mode) = hairpin_mode
        && port_config.stp_hairpin_mode != Some(hairpin_mode)
    {
        return false;
    }
    if let Some(path_cost) = path_cost
        && port_config.stp_path_cost != Some(path_cost)
    {
        return false;
    }
    if let Some(priority) = priority
        && port_config.stp_priority != Some(priority)
    {
        return false;
    }
    true
}

fn bridge_vlan_matches(
    observed: &NetworkState,
    link: LinkId,
    self_entry: bool,
    expected: Option<&LinuxBridgePortVlan>,
) -> bool {
    let Some(live) = link_by_id(observed, link) else {
        return false;
    };
    if self_entry {
        let Interface::LinuxBridge(bridge) = &live.interface else {
            return false;
        };
        let observed_vlan = bridge
            .bridge
            .as_ref()
            .and_then(|config| config.vlan.as_ref());
        return bridge_vlan_config_equal(expected, observed_vlan);
    }
    let Some(controller_name) = live.interface.base().controller.as_deref()
    else {
        return false;
    };
    let Some(controller) = link_by_name(observed, controller_name) else {
        return false;
    };
    let Interface::LinuxBridge(bridge) = &controller.interface else {
        return false;
    };
    let observed_vlan = bridge
        .bridge
        .as_ref()
        .and_then(|config| config.ports.as_ref())
        .and_then(|ports| ports.iter().find(|port| port.name == live.name))
        .and_then(|port| port.vlan.as_ref());
    bridge_vlan_config_equal(expected, observed_vlan)
}

fn bridge_vlan_config_equal(
    left: Option<&LinuxBridgePortVlan>,
    right: Option<&LinuxBridgePortVlan>,
) -> bool {
    canonical_bridge_vlan(left) == canonical_bridge_vlan(right)
}

fn canonical_bridge_vlan(
    vlan: Option<&LinuxBridgePortVlan>,
) -> (
    crate::LinuxBridgeVlanMode,
    Option<u16>,
    bool,
    Vec<crate::LinuxBridgeVlanTrunkTag>,
) {
    let Some(vlan) = vlan else {
        return (crate::LinuxBridgeVlanMode::Access, None, false, Vec::new());
    };
    let mut vlan = vlan.clone();
    vlan.normalize();
    (
        vlan.effective_mode(),
        vlan.tag,
        vlan.enable_native.unwrap_or(false),
        vlan.trunk_tags.unwrap_or_default(),
    )
}

fn observed_kind_matches(link: LiveLink<'_>, kind: InterfaceKind) -> bool {
    link.interface.kind().ok() == Some(kind)
}

pub(crate) fn mac_equal(left: &str, right: &str) -> bool {
    left.chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .eq(right
            .chars()
            .filter(|character| character.is_ascii_hexdigit())
            .flat_map(char::to_lowercase))
}

#[cfg(test)]
#[path = "unit_tests/planner.rs"]
mod tests;

/// Plans one merged network state using its per-resource apply views.
///
/// Partial applies only resolve and touch resources affected by the desired
/// document. Saved profiles that were not mentioned are deliberately kept out
/// of the planning scope so an unplugged or otherwise unavailable unrelated
/// profile cannot fail this apply.
pub(crate) fn plan_merged(
    merged: &crate::MergedNetworkState,
) -> Result<Plan, Error> {
    let routes_changed = merged.routes.is_changed();
    let rules_changed = merged.route_rules.is_changed();
    let interface_changes = merged
        .ifaces
        .iter()
        .filter(|entry| entry.is_changed())
        .collect::<Vec<_>>();
    if interface_changes.is_empty() && !routes_changed && !rules_changed {
        return Ok(Plan::default());
    }

    let committed = merged.gen_state_for_save().without_absent_profiles();
    let mut removed_profiles = BTreeSet::new();
    for entry in &interface_changes {
        if !entry.is_absent() {
            continue;
        }
        let profile = entry
            .for_apply
            .as_ref()
            .or(entry.desired.as_ref())
            .or(entry.current.as_ref());
        let Some(profile) = profile else {
            continue;
        };
        removed_profiles.insert(profile.profile_id().to_owned());
        removed_profiles.insert(profile.name().to_owned());
        if !profile.base().kernel_iface_name.is_empty() {
            removed_profiles.insert(profile.base().kernel_iface_name.clone());
        }
    }
    let rules_need_cleanup = removed_profiles.iter().any(|profile| {
        merged
            .saved
            .as_ref()
            .and_then(|saved| saved.route_rules.as_ref())
            .and_then(|rules| rules.config.as_ref())
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| rule.iif.as_deref() == Some(profile.as_str()))
            })
    });
    let route_scope = routes_changed || !removed_profiles.is_empty();
    let rule_scope = rules_changed || rules_need_cleanup;
    let mut desired = NetworkState::empty();
    desired.version = committed.version;
    let mut previous = NetworkState::empty();
    previous.version = committed.version;
    let mut desired_profiles = BTreeSet::new();
    let mut previous_profiles = BTreeSet::new();
    let mut full_profiles = BTreeSet::new();

    for entry in &interface_changes {
        let Some(interface) =
            entry.for_apply.as_ref().or(entry.desired.as_ref())
        else {
            continue;
        };
        let profile = interface.profile_id().to_owned();
        if let Some(desired_interface) = committed.profile(&profile)
            && desired_profiles.insert(profile.clone())
        {
            full_profiles.insert(profile.clone());
            desired.interfaces.push(desired_interface.clone());
        }
        if let Some(saved_interface) = merged
            .saved
            .as_ref()
            .and_then(|saved| saved.profile(&profile))
            && previous_profiles.insert(profile)
        {
            previous.interfaces.push(saved_interface.clone());
        }
    }

    if route_scope {
        desired.routes = if routes_changed {
            merged.routes.gen_state_for_plan()
        } else {
            committed.routes.clone()
        };
        previous.routes = if routes_changed {
            merged.routes.gen_state_for_previous()
        } else {
            merged
                .saved
                .as_ref()
                .map_or_else(Routes::default, |saved| saved.routes.clone())
        };
        for target in merged.routes.changed_profiles() {
            let Some(profile) = profile_by_route_target(&committed, target)
            else {
                let positive_request =
                    merged.routes.for_apply.as_ref().is_some_and(|routes| {
                        routes.iter().any(|route| {
                            !route.state.is_some_and(|state| {
                                state == crate::RouteState::Absent
                            }) && route.next_hop_interface.as_deref()
                                == Some(target)
                        })
                    });
                if absent_profile_matches(&merged.desired, target)
                    && !positive_request
                {
                    // The profile is intentionally absent. Its saved routes
                    // were removed from the effective state and the saved
                    // profile is already in the previous scope, so
                    // `plan_removed_profiles` handles the cleanup.
                    continue;
                }
                if !positive_request
                    && let Some(current_profile) =
                        profile_by_route_target(&merged.current, target)
                {
                    // Removing a running route through an interface that is
                    // not managed by this document does not need a saved
                    // profile.
                    let profile_id = current_profile.profile_id().to_owned();
                    if desired_profiles.insert(profile_id.clone()) {
                        desired.interfaces.push(planning_context_profile(
                            current_profile,
                            &merged.current,
                        ));
                    }
                    continue;
                }
                return Err(invalid(format!(
                    "route references unknown or absent profile {target:?}"
                )));
            };
            let profile_id = profile.profile_id().to_owned();
            if desired.profile(&profile_id).is_none() {
                desired_profiles.insert(profile_id.clone());
                desired.interfaces.push(
                    if full_profiles.contains(&profile_id) {
                        profile.clone()
                    } else {
                        planning_context_profile(profile, &merged.current)
                    },
                );
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous.profile(&profile_id).is_none()
            {
                previous_profiles.insert(profile_id);
                previous.interfaces.push(planning_context_profile(
                    saved_interface,
                    &merged.current,
                ));
            }
        }
    }

    if rule_scope {
        desired.route_rules = if rules_changed {
            merged.route_rules.gen_state_for_plan()
        } else {
            committed.route_rules.clone()
        };
        previous.route_rules = if rules_changed {
            merged.route_rules.gen_state_for_previous()
        } else {
            merged
                .saved
                .as_ref()
                .and_then(|saved| saved.route_rules.clone())
        };
        let rule_targets = desired
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .into_iter()
            .flatten()
            .chain(
                previous
                    .route_rules
                    .as_ref()
                    .and_then(|rules| rules.config.as_ref())
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|rule| rule.iif.clone())
            .collect::<BTreeSet<_>>();
        for target in rule_targets {
            if desired.profile(&target).is_some() {
                continue;
            }
            let Some(profile) = profile_by_route_target(&committed, &target)
            else {
                continue;
            };
            let profile_id = profile.profile_id().to_owned();
            if desired_profiles.insert(profile_id.clone()) {
                desired.interfaces.push(
                    if full_profiles.contains(&profile_id) {
                        profile.clone()
                    } else {
                        planning_context_profile(profile, &merged.current)
                    },
                );
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous_profiles.insert(profile_id.clone())
            {
                previous.interfaces.push(planning_context_profile(
                    saved_interface,
                    &merged.current,
                ));
            }
        }
    }

    let mut wifi_context = desired
        .interfaces
        .iter()
        .filter_map(|interface| interface.wifi())
        .filter_map(|wifi| wifi.base_iface.clone())
        .collect::<BTreeSet<_>>();
    loop {
        let mut added = false;
        for profile in std::mem::take(&mut wifi_context) {
            if desired.profile(&profile).is_some() {
                continue;
            }
            let Some(interface) = profile_by_route_target(&committed, &profile)
            else {
                continue;
            };
            let profile_id = interface.profile_id().to_owned();
            if desired_profiles.insert(profile_id.clone()) {
                desired.interfaces.push(interface.clone());
                added = true;
            }
            if let Some(saved_interface) = merged
                .saved
                .as_ref()
                .and_then(|saved| saved.profile(&profile_id))
                && previous_profiles.insert(profile_id.clone())
            {
                previous.interfaces.push(saved_interface.clone());
            }
            if let Some(base) =
                interface.wifi().and_then(|wifi| wifi.base_iface.clone())
            {
                wifi_context.insert(base);
            }
        }
        if !added && wifi_context.is_empty() {
            break;
        }
    }

    extend_planned_dependencies(
        &committed,
        &mut desired,
        &mut desired_profiles,
        &mut full_profiles,
    );
    if let Some(saved) = merged.saved.as_ref() {
        extend_planned_previous_dependencies(
            saved,
            &mut previous,
            &mut previous_profiles,
        );
    }

    plan_apply(&desired, Some(&previous), &merged.current)
}

fn interface_dependencies(interface: &Interface) -> Vec<&str> {
    let mut dependencies = interface.dependencies();
    if let Some(base) =
        interface.wifi().and_then(|wifi| wifi.base_iface.as_deref())
    {
        dependencies.push(base);
    }
    dependencies
}

fn extend_planned_dependencies(
    committed: &NetworkState,
    desired: &mut NetworkState,
    desired_profiles: &mut BTreeSet<String>,
    full_profiles: &mut BTreeSet<String>,
) {
    let mut queue = desired_profiles.iter().cloned().collect::<Vec<_>>();
    while let Some(profile) = queue.pop() {
        let Some(interface) = profile_by_route_target(committed, &profile)
        else {
            continue;
        };
        for dependency in interface_dependencies(interface) {
            let Some(dependency_interface) =
                profile_by_route_target(committed, dependency)
            else {
                continue;
            };
            let profile_id = dependency_interface.profile_id().to_owned();
            if desired_profiles.insert(profile_id.clone()) {
                full_profiles.insert(profile_id.clone());
                desired.interfaces.push(dependency_interface.clone());
                queue.push(profile_id);
            }
        }
    }
}

fn extend_planned_previous_dependencies(
    saved: &NetworkState,
    previous: &mut NetworkState,
    previous_profiles: &mut BTreeSet<String>,
) {
    let mut queue = previous_profiles.iter().cloned().collect::<Vec<_>>();
    while let Some(profile) = queue.pop() {
        let Some(interface) = profile_by_route_target(saved, &profile) else {
            continue;
        };
        for dependency in interface_dependencies(interface) {
            let Some(dependency_interface) =
                profile_by_route_target(saved, dependency)
            else {
                continue;
            };
            let profile_id = dependency_interface.profile_id().to_owned();
            if previous_profiles.insert(profile_id.clone()) {
                previous.interfaces.push(dependency_interface.clone());
                queue.push(profile_id);
            }
        }
    }
}

fn absent_profile_matches(state: &NetworkState, target: &str) -> bool {
    state.profiles().any(|profile| {
        profile.base().state.is_absent()
            && (profile.profile_id() == target
                || profile.name() == target
                || profile.base().kernel_iface_name == target)
    })
}

fn profile_by_route_target<'a>(
    state: &'a NetworkState,
    target: &str,
) -> Option<&'a Interface> {
    state
        .profile(target)
        .or_else(|| {
            state.profiles().find(|profile| {
                profile.name() == target
                    || profile.base().kernel_iface_name == target
                    || profile.profile_id() == target
            })
        })
        .or_else(|| {
            // Routes may use a `wifi-cfg` profile name or SSID as their
            // next-hop target. Resolve it to the physical PHY profile the
            // userspace profile is bound to.
            let cfg = state.interfaces.wifi_profiles().find(|profile| {
                profile.name() == target
                    || profile.base().kernel_iface_name == target
                    || profile.profile_id() == target
                    || profile.base().profile_name.as_deref() == Some(target)
                    || profile.wifi().is_some_and(|wifi| wifi.ssid == target)
            })?;
            let base = cfg
                .wifi()
                .and_then(|wifi| wifi.base_iface.as_deref())
                .filter(|base| !base.is_empty())?;
            state.profile(base).filter(|profile| {
                profile.iface_type() == InterfaceType::WifiPhy
            })
        })
}

/// Builds an identity-only interface used to resolve a route target without
/// applying unrelated properties from the saved profile.
fn planning_context_profile(
    profile: &Interface,
    observed: &NetworkState,
) -> Interface {
    let mut context = profile.clone();
    let base = context.base_mut();
    if base.identifier == Some(crate::InterfaceIdentifier::MacAddress)
        && base.permanent_mac_address.is_none()
    {
        base.permanent_mac_address = base.mac_address.clone();
    }
    base.description = None;
    base.auto_connect = None;
    base.mtu = None;
    base.mac_address = None;
    base.ethtool = None;
    base.ipv4 = None;
    base.ipv6 = None;
    base.state = match resolve_profile(profile, observed) {
        Ok(link) if link.admin_up => crate::InterfaceState::Up,
        Ok(_) => crate::InterfaceState::Down,
        Err(_) => crate::InterfaceState::Up,
    };
    context
}
