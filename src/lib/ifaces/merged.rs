// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use serde_json::Value;

use super::{Interface, Interfaces};
use crate::{
    Error, LinkSelector, MergedDnsResolver, MergedRouteRules, MergedRoutes,
    NetworkState, NipartInterface, RadioConfig, merge_radio_config,
    planner::{Plan, plan_merged},
};

/// One interface together with all apply-time views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedInterface {
    pub(crate) desired: Option<Interface>,
    pub(crate) current: Option<Interface>,
    pub(crate) merged: Interface,
    pub(crate) for_apply: Option<Interface>,
    pub(crate) for_verify: Option<Interface>,
    pub(crate) for_save: Option<Interface>,
}

impl MergedInterface {
    /// Builds all per-resource views without mutating the kernel.
    pub(crate) fn new(
        desired: Option<Interface>,
        current: Option<Interface>,
        saved: Option<Interface>,
    ) -> Result<Self, Error> {
        let desired = match desired {
            Some(mut interface) => {
                sanitize_merged_interface(&mut interface)?;
                Some(interface)
            }
            None => None,
        };
        let for_save = match (saved.as_ref(), desired.as_ref()) {
            (Some(saved), Some(desired)) => {
                Some(merge_interface(saved, desired)?)
            }
            (_, Some(desired)) => Some(desired.clone()),
            (Some(saved), None) => Some(saved.clone()),
            (None, None) => None,
        };
        let mut for_verify = desired.clone();
        if let Some(interface) = for_verify.as_mut() {
            interface.base_mut().description = None;
        }
        let save_only = desired
            .as_ref()
            .is_some_and(|interface| interface.base().state.is_save_only());
        let comparison = current.as_ref().or_else(|| {
            desired
                .as_ref()
                .filter(|interface| {
                    interface.is_userspace()
                        || interface.iface_type() == crate::InterfaceType::Ipsec
                })
                .and(saved.as_ref())
        });
        let for_apply = if save_only {
            None
        } else {
            match (for_save.as_ref(), comparison, desired.as_ref()) {
                (_, _, None) => None,
                (Some(for_save), Some(comparison), Some(_)) => {
                    diff_interface(for_save, comparison)
                }
                (Some(for_save), None, Some(_)) => Some(for_save.clone()),
                (None, _, Some(desired)) => Some(desired.clone()),
            }
        };
        if save_only {
            for_verify = None;
        }
        let merged = match (current.as_ref(), desired.as_ref()) {
            (Some(current), Some(desired)) => {
                merge_interface(current, desired)?
            }
            (None, Some(desired)) => desired.clone(),
            (Some(current), None) => current.clone(),
            (None, None) => default_interface(),
        };
        Ok(Self {
            desired,
            current,
            merged,
            for_apply,
            for_verify,
            for_save,
        })
    }

    /// Returns whether this interface has kernel work.
    pub(crate) fn is_changed(&self) -> bool {
        self.for_apply.is_some()
    }

    /// Returns whether the interface should be removed.
    pub(crate) fn is_absent(&self) -> bool {
        self.for_apply
            .as_ref()
            .is_some_and(|interface| interface.base().state.is_absent())
    }
}

/// Interface views keyed by stable profile identifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedInterfaces {
    entries: Vec<MergedInterface>,
}

impl MergedInterfaces {
    /// Merges desired, current, and saved interfaces.
    pub(crate) fn new(
        desired: &NetworkState,
        current: &NetworkState,
        saved: Option<&NetworkState>,
    ) -> Result<Self, Error> {
        let current_profiles = current.profiles().collect::<Vec<_>>();
        let saved_profiles = saved
            .map(|saved| saved.interfaces.iter().collect::<Vec<_>>())
            .unwrap_or_default();
        let mut entries = Vec::new();
        let mut consumed_current = HashSet::new();
        let mut consumed_saved = HashSet::new();

        for desired_iface in desired.interfaces.iter() {
            let current_index =
                current_profiles.iter().position(|current_iface| {
                    interface_matches(desired_iface, current_iface)
                });
            let current_iface =
                current_index.map(|index| current_profiles[index]);
            if let Some(index) = current_index {
                consumed_current.insert(index);
            }
            let saved_index = saved_profiles.iter().position(|saved_iface| {
                interface_matches(desired_iface, saved_iface)
            });
            let saved_iface = saved_index.map(|index| saved_profiles[index]);
            if let Some(index) = saved_index {
                consumed_saved.insert(index);
            }
            entries.push(MergedInterface::new(
                Some(desired_iface.clone()),
                current_iface.cloned(),
                saved_iface.cloned(),
            )?);
        }

        for (index, current_iface) in current_profiles.iter().enumerate() {
            if consumed_current.contains(&index) {
                continue;
            }
            entries.push(MergedInterface::new(
                None,
                Some((*current_iface).clone()),
                None,
            )?);
        }

        for (index, saved_iface) in saved_profiles.iter().enumerate() {
            if consumed_saved.contains(&index) {
                continue;
            }
            entries.push(MergedInterface::new(
                None,
                None,
                Some((*saved_iface).clone()),
            )?);
        }

        Ok(Self { entries })
    }

    /// Iterates over merged interfaces.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &MergedInterface> {
        self.entries.iter()
    }

    /// Returns one merged interface by profile identifier.
    pub(crate) fn get(&self, profile: &str) -> Option<&MergedInterface> {
        self.entries.iter().find(|entry| {
            entry
                .desired
                .as_ref()
                .or(entry.current.as_ref())
                .or(entry.for_save.as_ref())
                .is_some_and(|interface| interface.profile_id() == profile)
        })
    }

    /// Generates the interfaces that should be sent to workers.
    pub(crate) fn gen_state_for_apply(&self) -> Interfaces {
        Interfaces::from_vec(
            self.entries
                .iter()
                .filter_map(|entry| entry.for_apply.clone())
                .collect(),
        )
    }

    /// Generates the durable interface configuration.
    pub(crate) fn gen_state_for_save(&self) -> Interfaces {
        Interfaces::from_vec(
            self.entries
                .iter()
                .filter_map(|entry| entry.for_save.clone())
                .collect(),
        )
    }
}

/// Partial apply delta. This is intentionally not a full [`NetworkState`] and
/// must not be validated as one: unchanged type-specific sections are omitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyDelta {
    state: NetworkState,
}

impl ApplyDelta {
    pub fn new(state: NetworkState) -> Self {
        Self { state }
    }

    /// Returns one changed interface by profile identifier.
    pub fn profile(&self, profile: &str) -> Option<&Interface> {
        self.state.profile(profile)
    }
}

/// Full and partial views used by the auxiliary apply phases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxiliaryApplyState {
    /// Full effective desired configuration for changed profiles and their
    /// dependencies.
    pub desired: NetworkState,
    /// Partial apply delta. Unchanged type-specific sections may be omitted.
    pub apply: ApplyDelta,
    /// Full previous configuration for profiles affected by this apply.
    pub previous: Option<NetworkState>,
}

/// Apply context for one network-state transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedNetworkState {
    pub(crate) desired: NetworkState,
    pub(crate) current: NetworkState,
    pub(crate) saved: Option<NetworkState>,
    pub(crate) ifaces: MergedInterfaces,
    pub(crate) routes: MergedRoutes,
    pub(crate) route_rules: MergedRouteRules,
    pub(crate) dns_resolver: MergedDnsResolver,
    pub(crate) radio: Option<RadioConfig>,
}

impl MergedNetworkState {
    /// Builds a merged state from desired, observed current, saved, and raw
    /// observation data.
    pub fn new(
        desired: NetworkState,
        current: NetworkState,
        saved: Option<NetworkState>,
    ) -> Result<Self, Error> {
        let mut desired = desired;
        let mut saved_for_ifaces = saved.clone();
        prepare_hsr_ports(&mut desired, &current, saved_for_ifaces.as_mut())?;
        let ifaces = MergedInterfaces::new(
            &desired,
            &current,
            saved_for_ifaces.as_ref(),
        )?;
        let routes =
            MergedRoutes::new(&desired.routes, &current, saved.as_ref());
        let route_rules = MergedRouteRules::new(
            &desired.route_rules,
            &current,
            saved.as_ref(),
        );
        let dns_resolver = MergedDnsResolver::new(
            desired.dns_resolver.as_ref(),
            saved.as_ref(),
        );
        let radio = merge_radio_config(
            saved.as_ref().and_then(|saved| saved.radio.as_ref()),
            desired.radio.as_ref(),
        );
        let merged = Self {
            desired,
            current,
            saved,
            ifaces,
            routes,
            route_rules,
            dns_resolver,
            radio,
        };
        let effective = merged.gen_state_for_save().without_absent_profiles();
        effective.validate()?;
        effective.validate_resource_references()?;
        Ok(merged)
    }

    /// Builds the merged state from desired, saved, and current running state.
    pub fn from_observed(
        desired: NetworkState,
        saved: Option<NetworkState>,
        current: NetworkState,
    ) -> Result<Self, Error> {
        Self::new(desired, current, saved)
    }

    /// Produces the ordered plan for applying this merged state.
    pub fn plan(&self) -> Result<Plan, Error> {
        plan_merged(self)
    }

    /// Generates the scoped states used by virtual-link, controller, and
    /// WireGuard auxiliary phases.
    ///
    /// Only interfaces changed by this apply and their dependency profiles are
    /// included. Saved profiles that merely happen to reference a missing link
    /// must not be created by an unrelated partial apply.
    ///
    /// `desired` is the complete effective configuration for those profiles
    /// and is suitable for validation. `apply` is the partial delta and may
    /// omit unchanged type-specific sections.
    pub fn gen_aux_state(&self) -> AuxiliaryApplyState {
        let apply = self.gen_state_for_apply().without_absent_profiles();
        let committed = self.gen_state_for_save().without_absent_profiles();
        let mut resolution = committed.clone();
        for interface in self.current.interfaces.iter() {
            if profile_by_any_name(&resolution, interface.profile_id())
                .is_none()
            {
                resolution.interfaces.push(interface.clone());
            }
        }
        let changed_profiles = self.aux_changed_profiles();
        let mut previous_profiles = changed_profiles.clone();
        if let Some(saved) = self.saved.as_ref() {
            extend_aux_dependencies(saved, &mut previous_profiles);
        }
        let mut desired_profiles = previous_profiles.clone();
        desired_profiles.extend(changed_profiles);
        extend_aux_dependencies(&resolution, &mut desired_profiles);

        let mut desired = NetworkState::empty();
        desired.version = self.desired.version;
        desired.description.clone_from(&self.desired.description);
        for profile in &desired_profiles {
            if self
                .ifaces
                .get(profile)
                .is_some_and(MergedInterface::is_absent)
            {
                continue;
            }
            if let Some(interface) = profile_by_any_name(&resolution, profile) {
                desired.interfaces.push(interface.clone());
            }
        }

        let mut scoped_apply = NetworkState::empty();
        scoped_apply.version = apply.version;
        for profile in &desired_profiles {
            if let Some(interface) = profile_by_any_name(&apply, profile) {
                scoped_apply.interfaces.push(interface.clone());
            }
        }

        let previous = self
            .saved
            .as_ref()
            .map(|saved| scope_interfaces(saved, &previous_profiles));

        AuxiliaryApplyState {
            desired,
            apply: ApplyDelta::new(scoped_apply),
            previous,
        }
    }

    /// Returns whether an affected interface uses MACsec.
    pub fn aux_touches_macsec(&self) -> bool {
        self.gen_aux_state()
            .desired
            .profiles()
            .any(|profile| profile.iface_type() == crate::InterfaceType::Macsec)
    }

    /// Returns whether an affected interface uses IPsec, including removal
    /// updates where the committed profile set no longer contains it.
    pub fn aux_touches_ipsec(&self) -> bool {
        self.ifaces
            .iter()
            .filter(|entry| entry.is_changed())
            .any(|entry| {
                entry
                    .for_apply
                    .as_ref()
                    .or(entry.desired.as_ref())
                    .or(entry.for_save.as_ref())
                    .or(entry.current.as_ref())
                    .is_some_and(|profile| {
                        profile.iface_type() == crate::InterfaceType::Ipsec
                    })
            })
    }

    fn aux_changed_profiles(&self) -> std::collections::BTreeSet<String> {
        self.ifaces
            .iter()
            .filter(|entry| entry.is_changed())
            .filter_map(|entry| {
                entry
                    .for_apply
                    .as_ref()
                    .or(entry.desired.as_ref())
                    .map(|interface| interface.profile_id().to_owned())
            })
            .collect()
    }

    /// Generates one full state containing only the changes to apply.
    pub fn gen_state_for_apply(&self) -> NetworkState {
        NetworkState {
            version: self.desired.version,
            description: None,
            wait_online: None,
            routes: self.routes.gen_state_for_apply(),
            route_rules: self.route_rules.gen_state_for_apply(),
            dns_resolver: self.dns_resolver.gen_state_for_apply(),
            radio: if self
                .desired
                .radio
                .as_ref()
                .is_some_and(|radio| !radio.is_empty())
                && self.radio
                    != self.saved.as_ref().and_then(|saved| saved.radio.clone())
            {
                self.radio.clone()
            } else {
                None
            },
            interfaces: self.ifaces.gen_state_for_apply(),
        }
    }

    /// Generates the durable state to save after a successful apply.
    pub fn gen_state_for_save(&self) -> NetworkState {
        NetworkState {
            version: self.desired.version,
            description: self.desired.description.clone().or_else(|| {
                self.saved
                    .as_ref()
                    .and_then(|saved| saved.description.clone())
            }),
            wait_online: self.desired.wait_online.clone().or_else(|| {
                self.saved
                    .as_ref()
                    .and_then(|saved| saved.wait_online.clone())
            }),
            routes: self.routes.for_save.clone(),
            route_rules: self.route_rules.for_save.clone(),
            dns_resolver: self.dns_resolver.gen_state_for_save(),
            radio: self.radio.clone(),
            interfaces: self.ifaces.gen_state_for_save(),
        }
    }

    /// Returns the generated diff.
    #[cfg(test)]
    pub(crate) fn gen_diff(&self) -> NetworkState {
        self.gen_state_for_apply()
    }
}

fn extend_aux_dependencies(
    state: &NetworkState,
    profiles: &mut std::collections::BTreeSet<String>,
) {
    loop {
        let mut added = false;
        for profile_id in profiles.clone() {
            let Some(interface) = profile_by_any_name(state, &profile_id)
            else {
                continue;
            };
            let mut dependencies = interface
                .dependencies()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if let Some(base) =
                interface.wifi().and_then(|wifi| wifi.base_iface.clone())
            {
                dependencies.push(base);
            }
            for dependency in dependencies {
                let Some(interface) = profile_by_any_name(state, &dependency)
                else {
                    continue;
                };
                if profiles.insert(interface.profile_id().to_owned()) {
                    added = true;
                }
            }
        }
        if !added {
            return;
        }
    }
}

fn scope_interfaces(
    state: &NetworkState,
    profiles: &std::collections::BTreeSet<String>,
) -> NetworkState {
    let mut scoped = NetworkState::empty();
    scoped.version = state.version;
    scoped.description = state.description.clone();
    let mut seen = std::collections::HashSet::new();
    for profile in profiles {
        if let Some(interface) = profile_by_any_name(state, profile)
            && seen.insert(interface.profile_id().to_owned())
        {
            scoped.interfaces.push(interface.clone());
        }
    }
    scoped
}

fn profile_by_any_name<'a>(
    state: &'a NetworkState,
    name: &str,
) -> Option<&'a Interface> {
    state.interfaces.iter().find(|profile| {
        profile.name() == name
            || profile.base().kernel_iface_name == name
            || profile.profile_id() == name
    })
}

fn default_interface() -> Interface {
    Interface::Unknown(crate::UnknownInterface::default())
}

fn interface_matches(desired: &Interface, candidate: &Interface) -> bool {
    if desired.iface_type() != candidate.iface_type() {
        return false;
    }
    match desired.selector() {
        Ok(LinkSelector::Name(name)) => {
            candidate.name() == name
                || candidate.base().kernel_iface_name == name
                || candidate.profile_id() == desired.profile_id()
        }
        Ok(LinkSelector::PermanentMac(mac)) => {
            let base = candidate.base();
            base.permanent_mac_address
                .as_deref()
                .is_some_and(|candidate| mac_equal(candidate, &mac))
                || base
                    .mac_address
                    .as_deref()
                    .is_some_and(|candidate| mac_equal(candidate, &mac))
        }
        Ok(LinkSelector::SysfsPath(_) | LinkSelector::AlternativeName(_))
        | Err(_) => candidate.profile_id() == desired.profile_id(),
    }
}

fn mac_equal(left: &str, right: &str) -> bool {
    left.chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .eq(right
            .chars()
            .filter(|character| character.is_ascii_hexdigit())
            .flat_map(char::to_lowercase))
}

fn merge_interface(
    saved: &Interface,
    desired: &Interface,
) -> Result<Interface, Error> {
    if saved.iface_type() != desired.iface_type() {
        return Ok(desired.clone());
    }
    let old = serde_json::to_value(saved).map_err(|error| {
        Error::new(
            crate::ErrorCode::Internal,
            format!("serialize saved interface: {error}"),
            crate::Retryability::Never,
        )
    })?;
    let new = serde_json::to_value(desired).map_err(|error| {
        Error::new(
            crate::ErrorCode::Internal,
            format!("serialize desired interface: {error}"),
            crate::Retryability::Never,
        )
    })?;
    let mut merged: Interface = serde_json::from_value(merge_json(old, new))
        .map_err(|error| {
            Error::new(
                crate::ErrorCode::Internal,
                format!("merge interface configuration: {error}"),
                crate::Retryability::Never,
            )
        })?;
    preserve_ipsec_required_fields(saved, desired, &mut merged);
    clear_cross_ssid_wifi_facts(saved, desired, &mut merged);
    preserve_wireguard_secrets(saved, desired, &mut merged);
    reset_bond_on_mode_change(saved, desired, &mut merged);
    crate::ifaces::linux_bridge::merge_linux_bridge_values(
        saved,
        desired,
        &mut merged,
    );
    sanitize_merged_interface(&mut merged)?;
    Ok(merged)
}

fn sanitize_merged_interface(interface: &mut Interface) -> Result<(), Error> {
    if let Interface::Ipsec(ipsec) = interface {
        ipsec.sanitize(true);
    } else if let Interface::Bond(bond) = interface {
        bond.normalize();
    } else if let Interface::LinuxBridge(bridge) = interface {
        bridge.sanitize_merged();
    } else if let Interface::Vlan(vlan) = interface
        && let Some(config) = vlan.vlan.as_mut()
    {
        config.normalize();
    } else if let Interface::Hsr(hsr) = interface {
        hsr.sanitize();
    } else if let Interface::IpTunnel(tunnel) = interface {
        tunnel.normalize();
    }
    if let Some(ethtool) = interface.base_mut().ethtool.as_mut() {
        ethtool.canonicalize()?;
    }
    if let Some(ipv4) = interface.base_mut().ipv4.as_mut()
        && ipv4.enabled == Some(false)
        && ipv4.forwarding == Some(true)
    {
        // Match nmstate: enabling IPv4 forwarding on a disabled IPv4 stack
        // is ignored. Observed query-only state does not pass through this
        // desired-state sanitizer.
        ipv4.forwarding = None;
    }
    Ok(())
}

fn preserve_ipsec_required_fields(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (
        Interface::Ipsec(saved),
        Interface::Ipsec(desired),
        Interface::Ipsec(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved), Some(desired), Some(merged)) = (
        saved.ipsec.as_ref(),
        desired.ipsec.as_ref(),
        merged.ipsec.as_mut(),
    ) else {
        return;
    };
    if desired.remote.is_empty() && !saved.remote.is_empty() {
        merged.remote.clone_from(&saved.remote);
    }
}

fn reset_bond_on_mode_change(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (
        Interface::Bond(saved),
        Interface::Bond(desired),
        Interface::Bond(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved_bond), Some(desired_bond), Some(merged_bond)) = (
        saved.bond.as_ref(),
        desired.bond.as_ref(),
        merged.bond.as_mut(),
    ) else {
        return;
    };
    let (Some(saved_mode), Some(desired_mode)) =
        (saved_bond.mode, desired_bond.mode)
    else {
        return;
    };
    if saved_mode == desired_mode {
        return;
    }
    merged_bond.options = desired_bond.options.clone();
    merged_bond.ports = desired_bond.ports.clone().or_else(|| {
        saved_bond.ports.as_ref().map(|ports| {
            ports
                .iter()
                .map(|port| crate::BondPortConfig {
                    name: port.name.clone(),
                    priority: None,
                    queue_id: None,
                })
                .collect()
        })
    });
}

/// A Wi-Fi passphrase and BSSID pin belong to one SSID. When a partial apply
/// changes the SSID, inheriting association-specific values from the saved
/// network can turn an open network into a stale WPA attempt or pin the new
/// SSID to the old access point.
fn clear_cross_ssid_wifi_facts(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (Some(saved), Some(desired)) = (saved.wifi(), desired.wifi()) else {
        return;
    };
    if saved.ssid == desired.ssid {
        return;
    }
    let Some(merged) = wifi_config_mut(merged) else {
        return;
    };
    merged.auth_type = desired.auth_type;
    merged.bssid.clone_from(&desired.bssid);
    merged.password.clone_from(&desired.password);
}

fn wifi_config_mut(
    interface: &mut Interface,
) -> Option<&mut crate::WifiConfig> {
    match interface {
        Interface::WifiPhy(interface) => interface.wifi.as_mut(),
        Interface::WifiCfg(interface) => interface.wifi.as_mut(),
        _ => None,
    }
}

fn preserve_wireguard_secrets(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (
        Interface::Wireguard(saved),
        Interface::Wireguard(desired),
        Interface::Wireguard(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved), Some(desired), Some(merged)) = (
        saved.wireguard.as_ref(),
        desired.wireguard.as_ref(),
        merged.wireguard.as_mut(),
    ) else {
        return;
    };
    if desired.private_key.is_none() {
        merged.private_key = saved.private_key.clone();
    }
    let (Some(desired_peers), Some(merged_peers)) =
        (desired.peers.as_ref(), merged.peers.as_mut())
    else {
        return;
    };
    for merged_peer in merged_peers {
        let desired_peer = desired_peers
            .iter()
            .find(|peer| peer.public_key == merged_peer.public_key);
        if !desired_peer.is_some_and(|peer| peer.preshared_key.is_none()) {
            continue;
        }
        if let Some(saved_peer) = saved.peers.as_ref().and_then(|peers| {
            peers
                .iter()
                .find(|peer| peer.public_key == merged_peer.public_key)
        }) {
            merged_peer.preshared_key = saved_peer.preshared_key.clone();
        }
    }
}

fn prepare_hsr_ports(
    desired: &mut NetworkState,
    current: &NetworkState,
    mut saved: Option<&mut NetworkState>,
) -> Result<(), Error> {
    let mut aliases = std::collections::BTreeMap::new();
    for profile in desired.interfaces.profiles() {
        record_profile_aliases(&mut aliases, profile);
    }
    if let Some(saved) = saved.as_deref() {
        for profile in saved.interfaces.profiles() {
            record_profile_aliases(&mut aliases, profile);
        }
    }
    for profile in current.interfaces.profiles() {
        record_profile_aliases(&mut aliases, profile);
    }

    let mut port_owners = std::collections::BTreeMap::<String, String>::new();
    for profile in desired.interfaces.profiles() {
        if profile.base().state.is_absent() {
            continue;
        }
        let Interface::Hsr(hsr) = profile else {
            continue;
        };
        let saved_hsr = saved.as_deref().and_then(|saved| {
            let saved_profile = saved.profile(profile.profile_id())?;
            let Interface::Hsr(saved_hsr) = saved_profile else {
                return None;
            };
            saved_hsr.hsr.as_ref()
        });
        let desired_hsr = hsr.hsr.as_ref();
        for port in [
            desired_hsr
                .and_then(|config| config.port1.as_deref())
                .or(saved_hsr.and_then(|config| config.port1.as_deref())),
            desired_hsr
                .and_then(|config| config.port2.as_deref())
                .or(saved_hsr.and_then(|config| config.port2.as_deref())),
        ]
        .into_iter()
        .flatten()
        {
            let port_id = aliases
                .get(port)
                .cloned()
                .unwrap_or_else(|| port.to_owned());
            port_owners
                .entry(port_id)
                .or_insert_with(|| profile.profile_id().to_owned());
        }
    }
    if port_owners.is_empty() {
        return Ok(());
    }

    for (port_id, hsr_id) in &port_owners {
        let Some(port_profile) = desired.profile(port_id) else {
            continue;
        };
        if requests_ip(port_profile) {
            return Err(Error::new(
                crate::ErrorCode::InvalidRequest,
                format!(
                    "interface {port_id:?} cannot have IP enabled because it \
                     is an HSR port of {hsr_id:?}"
                ),
                crate::Retryability::Never,
            ));
        }
    }

    let mut disable_ports = std::collections::BTreeSet::new();
    for port_id in port_owners.keys() {
        let has_ip = desired.profile(port_id).is_some_and(profile_has_ip)
            || saved
                .as_deref()
                .and_then(|saved| saved.profile(port_id))
                .is_some_and(profile_has_ip)
            || current.profile(port_id).is_some_and(profile_has_ip);
        if has_ip {
            disable_ports.insert(port_id.clone());
        }
    }
    for port_id in disable_ports {
        if let Some(profile) = desired.interfaces.get_mut(&port_id) {
            disable_profile_l3(profile);
        } else {
            let source = saved
                .as_deref()
                .and_then(|saved| saved.profile(&port_id))
                .or_else(|| current.profile(&port_id))
                .cloned();
            if let Some(mut profile) = source {
                disable_profile_l3(&mut profile);
                desired.interfaces.push(profile);
            }
        }
        if let Some(saved) = saved.as_deref_mut()
            && let Some(profile) = saved.interfaces.get_mut(&port_id)
        {
            disable_profile_l3(profile);
        }
    }
    Ok(())
}

fn record_profile_aliases(
    aliases: &mut std::collections::BTreeMap<String, String>,
    profile: &Interface,
) {
    let profile_id = profile.profile_id().to_owned();
    let mut names = vec![profile.name().to_owned(), profile_id.clone()];
    if !profile.base().kernel_iface_name.is_empty() {
        names.push(profile.base().kernel_iface_name.clone());
    }
    if let Some(profile_name) = profile.base().profile_name.as_ref() {
        names.push(profile_name.clone());
    }
    for name in names {
        aliases.entry(name).or_insert_with(|| profile_id.clone());
    }
}

fn requests_ip(profile: &Interface) -> bool {
    let base = profile.base();
    let ipv4_requested = base.ipv4.as_ref().is_some_and(|ipv4| {
        ipv4.enabled == Some(true)
            || ipv4.dhcp == Some(true)
            || ipv4
                .addresses
                .as_ref()
                .is_some_and(|items| !items.is_empty())
    });
    let ipv6_requested = base.ipv6.as_ref().is_some_and(|ipv6| {
        ipv6.enabled == Some(true)
            || ipv6.dhcp == Some(true)
            || ipv6.autoconf == Some(true)
            || ipv6
                .addresses
                .as_ref()
                .is_some_and(|items| !items.is_empty())
    });
    ipv4_requested || ipv6_requested
}

fn profile_has_ip(profile: &Interface) -> bool {
    if !profile.addresses().is_empty() {
        return true;
    }
    let base = profile.base();
    if base.ipv4.as_ref().is_some_and(|ipv4| {
        ipv4.enabled != Some(false) && ipv4.dhcp == Some(true)
    }) {
        return true;
    }
    base.ipv6.as_ref().is_some_and(|ipv6| {
        ipv6.enabled != Some(false)
            && (ipv6.dhcp == Some(true) || ipv6.autoconf == Some(true))
    })
}

fn disable_profile_l3(profile: &mut Interface) {
    let base = profile.base_mut();
    base.ipv4 = Some(crate::InterfaceIpv4 {
        enabled: Some(false),
        ..Default::default()
    });
    base.ipv6 = Some(crate::InterfaceIpv6 {
        enabled: Some(false),
        ..Default::default()
    });
}

fn merge_json(old: Value, new: Value) -> Value {
    match (old, new) {
        (Value::Object(mut old), Value::Object(new)) => {
            for (key, value) in new {
                let merged = match old.remove(&key) {
                    Some(old) => merge_json(old, value),
                    None => value,
                };
                old.insert(key, merged);
            }
            Value::Object(old)
        }
        (old, new) if new.as_str().is_some_and(crate::is_hide_secret_str) => {
            old
        }
        (_, new) => new,
    }
}

fn diff_interface(
    for_save: &Interface,
    current: &Interface,
) -> Option<Interface> {
    if for_save.iface_type() != current.iface_type() {
        return Some(for_save.clone());
    }
    let desired = serde_json::to_value(for_save).ok()?;
    let current_value = serde_json::to_value(current).ok()?;
    let Value::Object(desired) = desired else {
        return Some(for_save.clone());
    };
    let Value::Object(current_value) = current_value else {
        return Some(for_save.clone());
    };
    let mut diff = serde_json::Map::new();
    let mut changed = false;
    let mac_is_identity = desired.get("identifier").and_then(Value::as_str)
        == Some("mac-address");
    for (key, value) in &desired {
        if value.is_null() {
            continue;
        }
        let ignored_field = matches!(
            key.as_str(),
            "name"
                | "type"
                | "identifier"
                | "kernel-iface-name"
                | "profile-name"
                | "permanent-mac-address"
                | "link-state"
                | "iface-index"
                | "description"
                | "auto-connect"
        );
        if ignored_field || (key == "mac-address" && mac_is_identity) {
            continue;
        }
        // IP configuration is included as a whole so changing one field does
        // not discard the rest of the address list. Other type-specific
        // sections are omitted when unchanged; auxiliary planners consume the
        // full desired state for context and `ApplyDelta` for change triggers.
        let always_include = matches!(key.as_str(), "ipv4" | "ipv6");
        let matches_current = if key == "ip-tunnel"
            && let (Interface::IpTunnel(desired), Interface::IpTunnel(current)) =
                (for_save, current)
        {
            !desired.config_differs_from(current)
        } else if key == "bridge"
            && let (
                Interface::LinuxBridge(desired),
                Interface::LinuxBridge(current),
            ) = (for_save, current)
        {
            linux_bridge_matches_desired(desired, current)
        } else {
            current_value
                .get(key)
                .is_some_and(|current| json_values_match(value, current))
        };
        if !matches_current {
            changed = true;
            diff.insert(key.to_string(), value.clone());
        } else if always_include {
            diff.insert(key.to_string(), value.clone());
        }
    }
    if !changed {
        return None;
    }
    for key in [
        "name",
        "type",
        "state",
        "identifier",
        "kernel-iface-name",
        "profile-name",
        "mac-address",
        "permanent-mac-address",
    ] {
        if let Some(value) = desired.get(key) {
            diff.insert(key.to_string(), value.clone());
        }
    }
    serde_json::from_value(Value::Object(diff)).ok()
}

fn linux_bridge_matches_desired(
    desired: &crate::LinuxBridgeInterface,
    current: &crate::LinuxBridgeInterface,
) -> bool {
    let Some(desired_config) = desired.bridge.as_ref() else {
        return true;
    };
    let current_config = current.bridge.as_ref();
    if let Some(desired_options) = desired_config.options.as_ref() {
        let Some(current_options) =
            current_config.and_then(|config| config.options.as_ref())
        else {
            return false;
        };
        let (Ok(desired_value), Ok(current_value)) = (
            serde_json::to_value(desired_options),
            serde_json::to_value(current_options),
        ) else {
            return false;
        };
        if !json_subset_matches(&desired_value, &current_value) {
            return false;
        }
    }
    if let Some(desired_filtering) = desired.vlan_filtering_setting() {
        let current_filtering = current_config
            .and_then(|config| config.options.as_ref())
            .and_then(|options| options.vlan_filtering)
            .unwrap_or(false);
        if desired_filtering != current_filtering {
            return false;
        }
    }
    if let Some(desired_vlan) = desired_config.vlan.as_ref() {
        let current_vlan =
            current_config.and_then(|config| config.vlan.as_ref());
        if !crate::ifaces::linux_bridge::bridge_vlan_config_equal(
            Some(desired_vlan),
            current_vlan,
        ) {
            return false;
        }
    }
    if let Some(desired_ports) = desired_config.ports.as_ref() {
        let current_ports = current_config
            .and_then(|config| config.ports.as_ref())
            .map(Vec::as_slice)
            .unwrap_or_default();
        if desired_ports.len() != current_ports.len() {
            return false;
        }
        for desired_port in desired_ports {
            let Some(current_port) = current_ports
                .iter()
                .find(|port| port.name == desired_port.name)
            else {
                return false;
            };
            if let Some(hairpin_mode) = desired_port.stp_hairpin_mode
                && current_port.stp_hairpin_mode != Some(hairpin_mode)
            {
                return false;
            }
            if let Some(path_cost) = desired_port.stp_path_cost
                && current_port.stp_path_cost != Some(path_cost)
            {
                return false;
            }
            if let Some(priority) = desired_port.stp_priority
                && current_port.stp_priority != Some(priority)
            {
                return false;
            }
            if let Some(desired_vlan) = desired_port.vlan.as_ref()
                && !crate::ifaces::linux_bridge::bridge_vlan_config_equal(
                    Some(desired_vlan),
                    current_port.vlan.as_ref(),
                )
            {
                return false;
            }
        }
    }
    true
}

fn json_subset_matches(desired: &Value, current: &Value) -> bool {
    match (desired, current) {
        (Value::Object(desired), Value::Object(current)) => {
            desired.iter().all(|(key, desired)| {
                current.get(key).is_some_and(|current| {
                    json_subset_matches(desired, current)
                })
            })
        }
        (Value::Array(desired), Value::Array(current)) => {
            desired.len() == current.len()
                && desired.iter().zip(current).all(|(desired, current)| {
                    json_subset_matches(desired, current)
                })
        }
        (desired, current) => desired == current,
    }
}

fn json_values_match(desired: &Value, current: &Value) -> bool {
    match (desired, current) {
        (Value::Object(desired), Value::Object(current)) => {
            desired.iter().all(|(key, desired)| {
                current
                    .get(key)
                    .is_some_and(|current| json_values_match(desired, current))
            })
        }
        (Value::Array(desired), Value::Array(current)) => {
            desired.len() == current.len()
                && desired.iter().zip(current).all(|(desired, current)| {
                    json_values_match(desired, current)
                })
        }
        (Value::String(_), Value::String(current))
            if crate::is_hide_secret_str(current) =>
        {
            // Internal observations hide secret values. A non-empty desired
            // secret is considered satisfied unless the runtime changed it.
            true
        }
        (desired, current) => desired == current,
    }
}

#[cfg(test)]
#[path = "../unit_tests/ifaces/merged.rs"]
mod tests;
