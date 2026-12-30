// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashSet};

use crate::{
    Error, ErrorCode, Interface, IpPrefix, LinkSelector, NetworkState,
    NipartInterface, Retryability,
};

const MAX_PORTS_PER_CONTROLLER: usize = 128;
const MAX_LINK_NAME_BYTES: usize = 15;

/// Validates virtual-link ownership, ports, and controller cycles.
pub(crate) fn validate_virtual_links(
    state: &NetworkState,
) -> Result<(), Error> {
    let profiles = state
        .profiles()
        .map(|profile| (profile.profile_id(), profile))
        .collect::<BTreeMap<_, _>>();
    let mut seen = HashSet::new();
    let virtual_links = state.virtual_links();
    for link in &virtual_links {
        if !profiles.contains_key(link.profile_id()) {
            return Err(invalid(format!(
                "virtual link references unknown profile {:?}",
                link.profile_id()
            )));
        }
        validate_virtual_link(link)?;
        if !seen.insert(link.profile_id()) {
            return Err(invalid(format!(
                "duplicate virtual link for profile {:?}",
                link.profile_id()
            )));
        }
        if let Some(parent) = link.parent()
            && !profiles.contains_key(parent)
        {
            return Err(invalid(format!(
                "virtual link profile {:?} references missing parent profile \
                 {parent:?}",
                link.profile_id()
            )));
        }
        if let Some(ports) = link.ports() {
            for port in ports {
                let Some(port_profile) = profiles.get(port) else {
                    return Err(invalid(format!(
                        "virtual link profile {:?} references missing port \
                         profile {port:?}",
                        link.profile_id()
                    )));
                };
                if port_profile.profile_id() == link.profile_id() {
                    return Err(invalid(format!(
                        "virtual link profile {:?} cannot contain itself as a \
                         port",
                        link.profile_id()
                    )));
                }
            }
        }
        if let Interface::Hsr(iface) = link
            && let Some(interlink) = iface
                .hsr
                .as_ref()
                .and_then(|config| config.interlink.as_deref())
            && !profiles.contains_key(interlink)
        {
            return Err(invalid(format!(
                "virtual link profile {:?} references missing interlink \
                 profile {interlink:?}",
                link.profile_id()
            )));
        }
        if let Interface::Hsr(iface) = link {
            validate_hsr_mac_consistency(link, iface, &profiles)?;
        }
    }
    for profile in state.profiles() {
        if profile.is_virtual()
            && !profile.base().state.is_absent()
            && !seen.contains(profile.profile_id())
        {
            return Err(invalid(format!(
                "virtual profile {:?} has no virtual link configuration",
                profile.profile_id()
            )));
        }
    }
    validate_graph(&virtual_links)
}

pub(crate) fn validate_virtual_link(link: &Interface) -> Result<(), Error> {
    let LinkSelector::Name(name) = link.selector()? else {
        return Err(invalid(format!(
            "virtual link profile {:?} must use a name selector",
            link.profile_id()
        )));
    };
    validate_link_name(&name, "virtual link name")?;
    if link.base().state.is_absent() {
        return Ok(());
    }
    match link {
        Interface::Dummy(_) => {}
        Interface::Veth(iface) => {
            let veth = iface.veth.as_ref().ok_or_else(|| {
                invalid(format!(
                    "veth interface {:?} has no veth section",
                    iface.base.name
                ))
            })?;
            validate_link_name(&veth.peer, "veth peer name")?;
            if veth.peer == name {
                return Err(invalid(format!(
                    "veth link {name:?} cannot peer with itself"
                )));
            }
        }
        Interface::LinuxBridge(iface) => {
            let bridge = iface.bridge.as_ref();
            let port_configs = bridge
                .and_then(|bridge| bridge.ports.as_deref())
                .unwrap_or_default();
            let ports: Vec<&str> =
                port_configs.iter().map(|port| port.name.as_str()).collect();
            validate_ports(&ports)?;
            validate_bridge_ports(port_configs)?;
            if let Some(bridge) = bridge {
                if let Some(vlan) = bridge.vlan.as_ref() {
                    validate_bridge_vlan_config(vlan, "bridge")?;
                }
                if let Some(options) = bridge.options.as_ref() {
                    validate_bridge_options(options, iface)?;
                }
            }
        }
        Interface::Bond(iface) => {
            let bond = iface.bond.as_ref().ok_or_else(|| {
                invalid(format!(
                    "bond interface {:?} has no bond section",
                    iface.base.name
                ))
            })?;
            let mode = bond.mode.ok_or_else(|| {
                invalid(format!(
                    "bond interface {:?} has no mode",
                    iface.base.name
                ))
            })?;
            let port_configs = bond.ports.as_deref().unwrap_or_default();
            let ports: Vec<&str> =
                port_configs.iter().map(|port| port.name.as_str()).collect();
            validate_ports(&ports)?;
            validate_bond_ports(port_configs, mode)?;
            if let Some(options) = bond.options.as_ref() {
                validate_bond_options(options, mode, port_configs)?;
            }
        }
        Interface::Vlan(iface) => {
            let vlan = iface.vlan.as_ref().ok_or_else(|| {
                invalid(format!(
                    "VLAN interface {:?} has no vlan section",
                    iface.base.name
                ))
            })?;
            let id = vlan.id.ok_or_else(|| {
                invalid(format!(
                    "VLAN interface {:?} has no id",
                    iface.base.name
                ))
            })?;
            if id > 4094 {
                return Err(invalid(format!(
                    "VLAN ID {id} is outside the supported range 0..=4094"
                )));
            }
            if let Some(maps) = vlan.ingress_qos_map.as_ref() {
                for map in maps {
                    if map.from > 7 {
                        return Err(invalid(format!(
                            "VLAN ingress QoS map from value {} must be in \
                             the range 0..=7",
                            map.from
                        )));
                    }
                }
            }
            if let Some(maps) = vlan.egress_qos_map.as_ref() {
                for map in maps {
                    if map.to > 7 {
                        return Err(invalid(format!(
                            "VLAN egress QoS map to value {} must be in the \
                             range 0..=7",
                            map.to
                        )));
                    }
                }
            }
            let parent = vlan.base_iface.as_deref().ok_or_else(|| {
                invalid(format!(
                    "VLAN interface {:?} has no base-iface",
                    iface.base.name
                ))
            })?;
            validate_parent(parent)?;
        }
        Interface::IpVlan(iface) => {
            let ipvlan = iface.ipvlan.as_ref().ok_or_else(|| {
                invalid(format!(
                    "IPVLAN interface {:?} has no ipvlan section",
                    iface.base.name
                ))
            })?;
            let parent = ipvlan.base_iface.as_deref().ok_or_else(|| {
                invalid(format!(
                    "IPVLAN interface {:?} has no base-iface",
                    iface.base.name
                ))
            })?;
            validate_parent(parent)?;
        }
        Interface::Vrf(iface) => {
            let vrf = iface.vrf.as_ref().ok_or_else(|| {
                invalid(format!(
                    "VRF interface {:?} has no vrf section",
                    iface.base.name
                ))
            })?;
            if vrf.table_id == 0 || vrf.table_id == crate::MAIN_ROUTE_TABLE {
                return Err(invalid(format!(
                    "VRF table {} must be a non-zero non-main table",
                    vrf.table_id
                )));
            }
        }
        Interface::Vxlan(iface) => {
            let vxlan = iface.vxlan.as_ref().ok_or_else(|| {
                invalid(format!(
                    "VXLAN interface {:?} has no vxlan section",
                    iface.base.name
                ))
            })?;
            let id = vxlan.id.ok_or_else(|| {
                invalid(format!(
                    "VXLAN interface {:?} has no id",
                    iface.base.name
                ))
            })?;
            if id > 0x00ff_ffff {
                return Err(invalid(format!(
                    "VXLAN VNI {id} is outside the supported 24-bit range \
                     0..=16777215"
                )));
            }
            if vxlan.destination_port == Some(0) {
                return Err(invalid(
                    "VXLAN destination port must be greater than zero",
                ));
            }
            let parent = vxlan.base_iface.as_deref().ok_or_else(|| {
                invalid(format!(
                    "VXLAN interface {:?} has no base-iface",
                    iface.base.name
                ))
            })?;
            validate_parent(parent)?;
            if let (Some(local), Some(remote)) = (vxlan.local, vxlan.remote)
                && local.is_ipv6() != remote.is_ipv6()
            {
                return Err(invalid(
                    "VXLAN local and remote addresses use different families",
                ));
            }
            match (vxlan.src_port_min, vxlan.src_port_max) {
                (Some(min), Some(max)) if min > max => {
                    return Err(invalid(format!(
                        "VXLAN source port range {min}..={max} is invalid"
                    )));
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(invalid(
                        "VXLAN src-port-min and src-port-max must be set \
                         together",
                    ));
                }
                _ => {}
            }
            if let Some(label) = vxlan.label
                && label != 0
            {
                if label > 0x000f_ffff {
                    return Err(invalid(format!(
                        "VXLAN flow label {label} is outside the 20-bit range"
                    )));
                }
                let ipv6 = vxlan.local.is_some_and(|ip| ip.is_ipv6())
                    || vxlan.remote.is_some_and(|ip| ip.is_ipv6());
                if !ipv6 {
                    return Err(invalid(
                        "VXLAN flow label is only valid for IPv6 VXLAN tunnels",
                    ));
                }
            }
        }
        Interface::Wireguard(iface) => {
            let config = iface.wireguard.as_ref().ok_or_else(|| {
                invalid(format!(
                    "WireGuard interface {:?} has no wireguard section",
                    iface.base.name
                ))
            })?;
            if let Some(private_key) = config.private_key.as_deref()
                && !crate::is_hide_secret_str(private_key)
            {
                validate_wireguard_key(private_key)?;
            }
            if config.listen_port == Some(0) {
                return Err(invalid(
                    "WireGuard listen port must be greater than zero",
                ));
            }
            if let Some(peers) = config.peers.as_ref() {
                if peers.len() > 128 {
                    return Err(invalid(
                        "WireGuard interface has too many peers",
                    ));
                }
                let mut keys = HashSet::new();
                for peer in peers {
                    validate_wireguard_peer(peer)?;
                    if !keys.insert(peer.public_key.as_str()) {
                        return Err(invalid(format!(
                            "WireGuard interface has duplicate peer {:?}",
                            peer.public_key
                        )));
                    }
                }
            }
        }
        Interface::Macsec(iface) => {
            let config = iface.macsec.as_ref().ok_or_else(|| {
                invalid(format!(
                    "MACsec interface {:?} has no macsec section",
                    iface.base.name
                ))
            })?;
            let parent = config.base_iface.as_deref().ok_or_else(|| {
                invalid(format!(
                    "MACsec interface {:?} has no base-iface",
                    iface.base.name
                ))
            })?;
            validate_parent(parent)?;
            if !crate::is_hide_secret_str(&config.cak) {
                validate_macsec_cak(&config.cak)?;
            }
            if !crate::is_hide_secret_str(&config.ckn) {
                validate_macsec_ckn(&config.ckn)?;
            }
            if let Some(name) = config.macsec_iface.as_deref() {
                validate_link_name(name, "MACsec interface name")?;
            }
        }
        Interface::Hsr(iface) => {
            validate_hsr_config(iface)?;
        }
        Interface::IpTunnel(iface) => {
            iface.validate_ip_tunnel()?;
        }
        Interface::Loopback(_)
        | Interface::Ethernet(_)
        | Interface::WifiPhy(_)
        | Interface::WifiCfg(_)
        | Interface::Ipsec(_)
        | Interface::Tun(_)
        | Interface::Unknown(_) => {
            return Err(invalid(format!(
                "interface {:?} is not a virtual link",
                link.profile_id()
            )));
        }
    }
    Ok(())
}

fn validate_graph(virtual_links: &[Interface]) -> Result<(), Error> {
    let mut parent = BTreeMap::new();
    for link in virtual_links {
        if !matches!(
            link,
            Interface::LinuxBridge(_) | Interface::Bond(_) | Interface::Hsr(_)
        ) {
            continue;
        }
        for port in link.ports().into_iter().flatten() {
            if let Some(existing) =
                parent.insert(port.to_owned(), link.profile_id().to_owned())
            {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to both {existing:?} and \
                     {:?}",
                    link.profile_id()
                )));
            }
        }
    }
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for link in virtual_links {
        visit(link.profile_id(), &parent, &mut visiting, &mut visited)?;
    }
    Ok(())
}

fn visit(
    profile: &str,
    parents: &BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<(), Error> {
    if visited.contains(profile) {
        return Ok(());
    }
    if !visiting.insert(profile.to_owned()) {
        return Err(invalid(format!(
            "virtual link dependency cycle includes profile {profile:?}"
        )));
    }
    if let Some(parent) = parents.get(profile) {
        visit(parent, parents, visiting, visited)?;
    }
    visiting.remove(profile);
    visited.insert(profile.to_owned());
    Ok(())
}

fn validate_ports(ports: &[&str]) -> Result<(), Error> {
    if ports.len() > MAX_PORTS_PER_CONTROLLER {
        return Err(invalid(format!(
            "controller contains {} ports; maximum is \
             {MAX_PORTS_PER_CONTROLLER}",
            ports.len()
        )));
    }
    let mut seen = HashSet::new();
    for port in ports {
        if port.is_empty() || port.chars().any(char::is_control) {
            return Err(invalid(
                "controller port profile IDs must not be empty or contain \
                 control characters",
            ));
        }
        if !seen.insert(*port) {
            return Err(invalid(format!(
                "controller contains duplicate port profile {port:?}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_parent(parent: &str) -> Result<(), Error> {
    if parent.is_empty() || parent.chars().any(char::is_control) {
        return Err(invalid(
            "virtual link parent profile ID must not be empty or contain \
             control characters",
        ));
    }
    Ok(())
}

fn validate_hsr_config(iface: &crate::HsrInterface) -> Result<(), Error> {
    let config = iface.hsr.as_ref().ok_or_else(|| {
        invalid(format!(
            "HSR interface {:?} has no hsr section",
            iface.base.name
        ))
    })?;
    let port1 = config.port1.as_deref().ok_or_else(|| {
        invalid(format!("HSR interface {:?} has no port1", iface.base.name))
    })?;
    validate_link_name(port1, "HSR port1")?;
    let port2 = config.port2.as_deref().ok_or_else(|| {
        invalid(format!("HSR interface {:?} has no port2", iface.base.name))
    })?;
    validate_link_name(port2, "HSR port2")?;
    if port1 == port2 {
        return Err(invalid(format!(
            "HSR interface {:?} cannot use {port1:?} for both port1 and port2",
            iface.base.name
        )));
    }
    let protocol = config.protocol.ok_or_else(|| {
        invalid(format!(
            "HSR interface {:?} has no protocol",
            iface.base.name
        ))
    })?;
    if config.multicast_spec.is_none() {
        return Err(invalid(format!(
            "HSR interface {:?} has no multicast-spec",
            iface.base.name
        )));
    }
    if let Some(interlink) = config.interlink.as_deref() {
        validate_link_name(interlink, "HSR interlink")?;
        if interlink == port1 || interlink == port2 {
            return Err(invalid(format!(
                "HSR interface {:?} interlink {interlink:?} must be distinct \
                 from port1 and port2",
                iface.base.name
            )));
        }
        if protocol == crate::HsrProtocol::Prp {
            return Err(invalid(format!(
                "The interlink property is not supported on PRP interface {}",
                iface.base.name
            )));
        }
    }
    if let Some(address) = config.supervision_address.as_deref() {
        crate::HsrInterface::normalize_supervision_address(address)?;
    }
    Ok(())
}

fn validate_hsr_mac_consistency(
    link: &Interface,
    iface: &crate::HsrInterface,
    profiles: &BTreeMap<&str, &Interface>,
) -> Result<(), Error> {
    let Some(config) = iface.hsr.as_ref() else {
        return Ok(());
    };
    for port in [config.port1.as_deref(), config.port2.as_deref()]
        .into_iter()
        .flatten()
    {
        if profiles
            .get(port)
            .is_some_and(|profile| profile_requests_ip(profile))
        {
            return Err(invalid(format!(
                "interface {port:?} cannot have IP enabled because it is an \
                 HSR port of {:?}",
                link.profile_id()
            )));
        }
    }
    let mut macs = Vec::new();
    if let Some(mac) = iface.base.mac_address.as_deref() {
        macs.push(mac);
    }
    for port in [config.port1.as_deref(), config.port2.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some(mac) = profiles
            .get(port)
            .and_then(|profile| profile.base().mac_address.as_deref())
        {
            macs.push(mac);
        }
    }
    let mut normalized = Vec::new();
    for mac in macs {
        let normalized_mac = normalize_mac_string(mac)?;
        if normalized
            .iter()
            .any(|existing| existing != &normalized_mac)
        {
            return Err(invalid(format!(
                "HSR ports on interface {} cannot have different MAC addresses",
                link.name()
            )));
        }
        normalized.push(normalized_mac);
    }
    Ok(())
}

fn profile_requests_ip(profile: &Interface) -> bool {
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

fn normalize_mac_string(value: &str) -> Result<String, Error> {
    crate::parse_mac_address(value)
        .map(crate::format_mac_address)
        .map_err(|error| {
            invalid(format!(
                "HSR port MAC address {value:?} is invalid: {error}"
            ))
        })
}

fn validate_bridge_options(
    options: &crate::LinuxBridgeOptions,
    interface: &crate::LinuxBridgeInterface,
) -> Result<(), Error> {
    if let Some(address) = options.group_addr.as_deref() {
        validate_bridge_group_addr(address)?;
    }
    if let Some(hash_max) = options.hash_max
        && (hash_max == 0 || !hash_max.is_power_of_two())
    {
        return Err(invalid(format!(
            "bridge hash-max {hash_max} must be a power of 2"
        )));
    }
    if let Some(pvid) = options.vlan_default_pvid {
        if pvid > 4094 {
            return Err(invalid(format!(
                "bridge vlan-default-pvid {pvid} must be in 0..=4094"
            )));
        }
        if pvid != 1 && !interface.vlan_filtering_enabled() {
            return Err(invalid(
                "bridge vlan-default-pvid cannot be changed to a value                  other than 1 unless VLAN filtering is enabled",
            ));
        }
    }
    if let Some(stp) = options.stp.as_ref() {
        for (name, value, min, max) in [
            ("forward_delay", stp.forward_delay, 2, 30),
            ("hello_time", stp.hello_time, 1, 10),
            ("max_age", stp.max_age, 6, 40),
        ] {
            if let Some(value) = value
                && !(min..=max).contains(&value)
            {
                return Err(invalid(format!(
                    "bridge option {name} {value} is outside the supported \
                     range {min}..={max}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_bridge_ports(
    ports: &[crate::LinuxBridgePortConfig],
) -> Result<(), Error> {
    for port in ports {
        if let Some(priority) = port.stp_priority
            && priority > 63
        {
            return Err(invalid(format!(
                "bridge port {:?} stp-priority {priority} must be in the \
                 range 0..=63",
                port.name
            )));
        }
        if let Some(cost) = port.stp_path_cost
            && !(1..=65535).contains(&cost)
        {
            return Err(invalid(format!(
                "bridge port {:?} stp-path-cost {cost} must be in the range \
                 1..=65535",
                port.name
            )));
        }
        if let Some(vlan) = port.vlan.as_ref() {
            validate_bridge_vlan_config(
                vlan,
                &format!("port {:?}", port.name),
            )?;
        }
    }
    Ok(())
}

fn validate_bridge_vlan_config(
    vlan: &crate::LinuxBridgePortVlan,
    subject: &str,
) -> Result<(), Error> {
    let mode = vlan.effective_mode();
    if let Some(tag) = vlan.tag
        && !(1..=4094).contains(&tag)
    {
        return Err(invalid(format!(
            "bridge {subject} VLAN tag {tag} must be in the range 1..=4094"
        )));
    }
    if mode == crate::LinuxBridgeVlanMode::Access {
        if vlan.enable_native == Some(true) {
            return Err(invalid(format!(
                "bridge {subject} enable-native cannot be set in access mode"
            )));
        }
        if vlan
            .trunk_tags
            .as_ref()
            .is_some_and(|tags| !tags.is_empty())
        {
            return Err(invalid(format!(
                "bridge {subject} access mode cannot define trunk-tags"
            )));
        }
    } else {
        if vlan.trunk_tags.is_none() {
            return Err(invalid(format!(
                "bridge {subject} trunk mode requires trunk-tags"
            )));
        }
        if vlan.tag.is_some() && vlan.enable_native != Some(true) {
            return Err(invalid(format!(
                "bridge {subject} VLAN tag in trunk mode requires                  enable-native to be true"
            )));
        }
    }
    if let Some(tags) = vlan.trunk_tags.as_ref() {
        let mut seen = HashSet::new();
        for tag in tags {
            let ids = tag.vlan_ids().map_err(invalid)?;
            for id in ids {
                if !seen.insert(id) {
                    return Err(invalid(format!(
                        "bridge {subject} VLAN trunk tag {tag} overlaps with \
                         another trunk tag"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_bridge_group_addr(value: &str) -> Result<(), Error> {
    let components = value.split(':').collect::<Vec<_>>();
    if components.len() != 6
        || components.iter().any(|component| component.len() != 2)
    {
        return Err(invalid(format!(
            "bridge group-addr {value:?} must contain six two-digit \
             hexadecimal octets"
        )));
    }
    let mut octets = [0_u8; 6];
    for (index, component) in components.into_iter().enumerate() {
        octets[index] = u8::from_str_radix(component, 16).map_err(|_| {
            invalid(format!("bridge group-addr {value:?} is not hexadecimal"))
        })?;
    }
    if octets[..5] != [0x01, 0x80, 0xc2, 0x00, 0x00]
        || !(octets[5] == 0x00 || (0x04..=0x0f).contains(&octets[5]))
    {
        return Err(invalid(format!(
            "bridge group-addr {value:?} must be a link-local address of the \
             form 01:80:C2:00:00:0X with X in 0 or 4..=f"
        )));
    }
    Ok(())
}

fn validate_bond_ports(
    ports: &[crate::BondPortConfig],
    mode: crate::BondMode,
) -> Result<(), Error> {
    let supports_priority = matches!(
        mode,
        crate::BondMode::ActiveBackup
            | crate::BondMode::BalanceTlb
            | crate::BondMode::BalanceAlb
    );
    let mut queue_ids = BTreeMap::new();
    for port in ports {
        if port.priority.is_some() && !supports_priority {
            return Err(invalid(format!(
                "bond port {:?} priority is only valid in active-backup, \
                 balance-tlb, and balance-alb modes",
                port.name
            )));
        }
        if let Some(queue_id) = port.queue_id
            && queue_id != 0
            && let Some(existing) =
                queue_ids.insert(queue_id, port.name.as_str())
        {
            return Err(invalid(format!(
                "bond ports {existing:?} and {:?} share queue-id {queue_id}",
                port.name
            )));
        }
    }
    Ok(())
}

fn validate_bond_options(
    options: &crate::BondOptions,
    mode: crate::BondMode,
    ports: &[crate::BondPortConfig],
) -> Result<(), Error> {
    if options.ad_actor_sys_prio == Some(0) {
        return Err(invalid(
            "bond ad_actor_sys_prio must be in the range 1..=65535",
        ));
    }
    if let Some(value) = options.ad_user_port_key
        && value > 1023
    {
        return Err(invalid(
            "bond ad_user_port_key must be in the range 0..=1023",
        ));
    }
    if options.arp_missed_max == Some(0) {
        return Err(invalid(
            "bond arp_missed_max must be in the range 1..=255",
        ));
    }
    if let Some(value) = options.packets_per_port
        && value > 65535
    {
        return Err(invalid("bond packets_per_slave must not exceed 65535"));
    }
    if options.lp_interval == Some(0) {
        return Err(invalid("bond lp_interval must be at least 1"));
    }
    if let Some(value) = options.resend_igmp
        && value > 255
    {
        return Err(invalid("bond resend_igmp must not exceed 255"));
    }
    if let Some(value) = options.peer_notif_delay
        && value > 300_000
    {
        return Err(invalid("bond peer_notif_delay must not exceed 300000"));
    }
    if let Some(mac) = options.ad_actor_system.as_deref() {
        validate_bond_actor_mac(mac)?;
        if mode != crate::BondMode::Lacp {
            return Err(invalid(
                "bond ad_actor_system is only valid in 802.3ad mode",
            ));
        }
    }

    let arp_mode_unsupported = matches!(
        mode,
        crate::BondMode::Lacp
            | crate::BondMode::BalanceTlb
            | crate::BondMode::BalanceAlb
    );
    if arp_mode_unsupported {
        if options.arp_interval.is_some_and(|value| value > 0) {
            return Err(invalid(
                "bond arp_interval is invalid in 802.3ad, balance-tlb, and \
                 balance-alb modes",
            ));
        }
        if options.arp_validate.is_some() {
            return Err(invalid(
                "bond arp_validate is not valid in 802.3ad, balance-tlb, and \
                 balance-alb modes",
            ));
        }
        if options.arp_missed_max.is_some() {
            return Err(invalid(
                "bond arp_missed_max is not valid in 802.3ad, balance-tlb, \
                 and balance-alb modes",
            ));
        }
    }

    if mode != crate::BondMode::Lacp {
        for (name, present) in [
            ("lacp_rate", options.lacp_rate.is_some()),
            ("lacp_active", options.lacp_active.is_some()),
            ("ad_select", options.ad_select.is_some()),
            ("ad_actor_sys_prio", options.ad_actor_sys_prio.is_some()),
            ("ad_user_port_key", options.ad_user_port_key.is_some()),
        ] {
            if present {
                return Err(invalid(format!(
                    "bond {name} is only valid in 802.3ad mode"
                )));
            }
        }
    }

    if !matches!(
        mode,
        crate::BondMode::BalanceXor
            | crate::BondMode::Lacp
            | crate::BondMode::BalanceTlb
    ) && options.xmit_hash_policy.is_some()
    {
        return Err(invalid(
            "bond xmit_hash_policy is only valid in balance-xor, 802.3ad, and \
             balance-tlb modes",
        ));
    }

    if mode != crate::BondMode::BalanceRr && options.packets_per_port.is_some()
    {
        return Err(invalid(
            "bond packets_per_slave is only valid in balance-rr mode",
        ));
    }

    if !matches!(
        mode,
        crate::BondMode::BalanceTlb | crate::BondMode::BalanceAlb
    ) && options.tlb_dynamic_lb.is_some()
    {
        return Err(invalid(
            "bond tlb_dynamic_lb is only valid in balance-tlb and balance-alb \
             modes",
        ));
    }

    if mode != crate::BondMode::ActiveBackup
        && options
            .fail_over_mac
            .is_some_and(|value| value != crate::BondFailOverMac::None)
    {
        return Err(invalid(
            "bond fail_over_mac is only valid in active-backup mode",
        ));
    }

    let miimon = options.miimon.unwrap_or(0);
    let arp_interval = options.arp_interval.unwrap_or(0);
    if miimon > 0 && arp_interval > 0 {
        return Err(invalid(
            "bond miimon and arp_interval cannot be enabled together",
        ));
    }
    for (name, value) in [
        ("updelay", options.updelay),
        ("downdelay", options.downdelay),
        ("peer_notif_delay", options.peer_notif_delay),
    ] {
        let Some(value) = value else {
            continue;
        };
        if miimon == 0 {
            return Err(invalid(format!(
                "bond {name} requires a non-zero miimon"
            )));
        }
        if value % miimon != 0 {
            return Err(invalid(format!(
                "bond {name} must be a multiple of miimon"
            )));
        }
    }

    if let Some(targets) = options.arp_ip_target.as_deref()
        && !targets.is_empty()
    {
        if arp_interval == 0 {
            return Err(invalid(
                "bond arp_ip_target is only valid when arp_interval is \
                 greater than zero",
            ));
        }
        let mut count = 0;
        for target in targets.split(',') {
            let target = target.trim();
            if target.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(invalid(format!(
                    "bond arp_ip_target contains invalid IPv4 address \
                     {target:?}"
                )));
            }
            count += 1;
        }
        if count > 16 {
            return Err(invalid(
                "bond arp_ip_target supports at most 16 addresses",
            ));
        }
    }
    if let Some(targets) = options.ns_ip6_target.as_deref()
        && !targets.is_empty()
    {
        if arp_interval == 0 {
            return Err(invalid(
                "bond ns_ip6_target is only valid when arp_interval is \
                 greater than zero",
            ));
        }
        if targets.len() > 16 {
            return Err(invalid(
                "bond ns_ip6_target supports at most 16 addresses",
            ));
        }
    }

    if let (Some(grat_arp), Some(unsol_na)) =
        (options.num_grat_arp, options.num_unsol_na)
        && grat_arp != unsol_na
    {
        return Err(invalid(format!(
            "bond num_grat_arp ({grat_arp}) and num_unsol_na ({unsol_na}) \
             must be equal"
        )));
    }

    if let Some(primary) = options.primary.as_deref() {
        if !matches!(
            mode,
            crate::BondMode::ActiveBackup
                | crate::BondMode::BalanceTlb
                | crate::BondMode::BalanceAlb
        ) {
            return Err(invalid(
                "bond primary is only valid in active-backup, balance-tlb, \
                 and balance-alb modes",
            ));
        }
        validate_link_name(primary, "bond primary port")?;
        if !ports.is_empty() && !ports.iter().any(|port| port.name == primary) {
            return Err(invalid(format!(
                "bond primary port {primary:?} is not in the ports list"
            )));
        }
    }
    Ok(())
}

fn validate_bond_actor_mac(value: &str) -> Result<(), Error> {
    let components = value.split(':').collect::<Vec<_>>();
    if components.len() != 6
        || components.iter().any(|component| component.len() != 2)
    {
        return Err(invalid(format!(
            "bond ad_actor_system {value:?} must contain six two-digit \
             hexadecimal octets"
        )));
    }
    let mut octets = [0_u8; 6];
    for (index, component) in components.into_iter().enumerate() {
        octets[index] = u8::from_str_radix(component, 16).map_err(|_| {
            invalid(format!(
                "bond ad_actor_system {value:?} is not hexadecimal"
            ))
        })?;
    }
    if octets[0] & 1 != 0 {
        return Err(invalid(format!(
            "bond ad_actor_system {value:?} cannot be a multicast MAC address"
        )));
    }
    Ok(())
}

fn validate_wireguard_peer(
    peer: &crate::WireguardPeerConfig,
) -> Result<(), Error> {
    validate_wireguard_key(&peer.public_key)?;
    if peer.endpoint.is_none() {
        return Err(invalid("WireGuard peer endpoint is required"));
    }
    if let Some(key) = peer.preshared_key.as_deref()
        && !crate::is_hide_secret_str(key)
    {
        validate_wireguard_key(key)?;
    }
    let allowed_ips = peer.allowed_ips.as_deref().unwrap_or_default();
    if allowed_ips.len() > 256 {
        return Err(invalid("WireGuard peer has too many allowed IPs"));
    }
    for prefix in allowed_ips {
        IpPrefix::new(prefix.ip, prefix.prefix_length)
            .map_err(|_| invalid("WireGuard peer has an invalid allowed IP"))?;
    }
    Ok(())
}

fn validate_wireguard_key(value: &str) -> Result<(), Error> {
    if value.len() != 44
        || !value.ends_with('=')
        || value[..43].contains('=')
        || !value[..43].chars().all(|character| {
            character.is_ascii_alphanumeric()
                || character == '+'
                || character == '/'
        })
    {
        return Err(invalid(
            "WireGuard keys must be base64-encoded 32-byte values",
        ));
    }
    Ok(())
}

fn validate_macsec_cak(value: &str) -> Result<(), Error> {
    let value = normalize_hex(value, "MACsec CAK")?;
    if value.len() != 32 && value.len() != 64 {
        return Err(invalid("MACsec CAK must contain 16 or 32 octets"));
    }
    Ok(())
}

fn validate_macsec_ckn(value: &str) -> Result<(), Error> {
    let value = normalize_hex(value, "MACsec CKN")?;
    if value.is_empty() || value.len() > 64 {
        return Err(invalid("MACsec CKN must contain 1 to 32 octets"));
    }
    Ok(())
}

fn normalize_hex(value: &str, field: &str) -> Result<String, Error> {
    let cleaned = value
        .chars()
        .filter(|character| {
            !character.is_ascii_whitespace() && *character != ':'
        })
        .collect::<String>();
    if !cleaned.len().is_multiple_of(2)
        || !cleaned
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(invalid(format!(
            "{field} must contain an even number of hexadecimal characters"
        )));
    }
    Ok(cleaned)
}

fn validate_link_name(name: &str, field: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > MAX_LINK_NAME_BYTES
        || name.chars().any(|character| {
            character.is_control() || character.is_whitespace()
        })
    {
        return Err(invalid(format!(
            "{field} {name:?} must contain 1 to {MAX_LINK_NAME_BYTES} \
             printable bytes"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}
