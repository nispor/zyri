// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::TryStreamExt;
use rtnetlink::{
    Handle, new_connection,
    packet_route::{
        AddressFamily as RtAddressFamily, IpProtocol as RtIpProtocol,
        address::{AddressAttribute, AddressMessage},
        link::{
            AfSpecBridge, AfSpecInet6, AfSpecUnspec,
            BondAdSelect as KernelBondAdSelect,
            BondAllPortActive as KernelBondAllPortActive,
            BondArpAllTargets as KernelBondArpAllTargets,
            BondArpValidate as KernelBondArpValidate,
            BondFailOverMac as KernelBondFailOverMac,
            BondLacpRate as KernelBondLacpRate, BondMode as KernelBondMode,
            BondPrimaryReselect as KernelBondPrimaryReselect,
            BondXmitHashPolicy as KernelBondXmitHashPolicy,
            BridgeMulticastRouterType as KernelBridgeRouter,
            BridgeStpState as KernelBridgeStpState, BridgeVlanInfoFlags,
            Inet6IfaceFlags, InfoBond, InfoBondPort, InfoBridge,
            InfoBridgePort, InfoData, InfoHsr, InfoIpTunnel, InfoKind,
            InfoPortData, InfoVlan, InfoVxlan, Ip6TunnelFlags, LinkAttribute,
            LinkExtMask, LinkFlags, LinkInfo, LinkMessage, Prop, State,
            VlanFlags, VlanProtocol as KernelVlanProtocol,
            VlanQosMapping as KernelVlanQosMapping,
        },
        route::{
            RouteAddress, RouteAttribute, RouteMessage, RouteMetric,
            RouteMetricLock, RouteNextHop, RouteNextHopAttribute, RouteScope,
            RouteType, RouteVia,
        },
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
};
use zyri::{
    AddressFamily, BaseInterface, BondAdSelect, BondAllPortActive,
    BondArpAllTargets, BondArpValidate, BondConfig, BondFailOverMac,
    BondLacpRate, BondMode, BondOptions, BondPortConfig, BondPrimaryReselect,
    BondXmitHashPolicy, Error, ErrorCause, ErrorCode, EthernetInterface,
    EthtoolConfig, HsrConfig, HsrInterface, HsrProtocol, Interface,
    InterfaceIpAddr, InterfaceIpv4, InterfaceIpv6, InterfaceLinkState,
    InterfaceState, InterfaceType, Interfaces, Ip6TunnelFlag, IpFamily,
    IpPrefix, IpTunnelConfig, IpTunnelInterface, IpTunnelMode, IpVlanInterface,
    LinuxBridgeConfig, LinuxBridgeInterface, LinuxBridgeMulticastRouterType,
    LinuxBridgeOptions, LinuxBridgePortConfig, LinuxBridgePortVlan,
    LinuxBridgeStpOptions, LinuxBridgeVlanMode, LinuxBridgeVlanRange,
    LinuxBridgeVlanTrunkTag, LoopbackInterface, NetworkState, RouteEntry,
    RouteRuleAction, RouteRuleEntry, RouteRules, Routes, UnknownInterface,
    VethConfig, VethInterface, VlanConfig, VlanInterface, VlanProtocol,
    VlanQosMapping, VlanRegistrationProtocol, VrfInterface, VxlanConfig,
    VxlanInterface, WifiPhyInterface, WireguardConfig, WireguardInterface,
    WireguardIpAddress, WireguardPeerConfig,
};

use super::{Shared, lifecycle::ObservationPhase, udev};
use crate::linux::user_hz;

const MAX_LINKS: usize = 512;
const MAX_ADDRESSES: usize = 2048;
const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 512;
const MAX_WARNINGS: usize = 64;
const IFA_F_TENTATIVE: u32 = 0x40;
const IFA_F_DADFAILED: u32 = 0x08;

#[derive(Debug)]
struct SysfsLink {
    name: String,
    path: PathBuf,
}

#[derive(Debug)]
struct KernelLink {
    ifindex: u32,
    name: String,
    alternative_names: Vec<String>,
    kind: Option<String>,
    controller_index: Option<u32>,
    peer_ifindex: Option<u32>,
    mtu: Option<u32>,
    hardware_address: Option<String>,
    permanent_mac: Option<String>,
    sysfs_path: Option<String>,
    admin_up: bool,
    carrier: bool,
    oper_state: String,
    ipv4_forwarding: Option<bool>,
    ra_managed: bool,
    ra_otherconf: bool,
    udev_ready: Option<bool>,
    wifi_phy: bool,
    wireguard: Option<WireguardConfig>,
    bond: Option<KernelBond>,
    bond_port: Option<KernelBondPort>,
    bridge: Option<KernelBridge>,
    bridge_port: Option<KernelBridgePort>,
    bridge_vlans: Vec<KernelBridgeVlan>,
    vlan: Option<KernelVlan>,
    vxlan: Option<KernelVxlan>,
    hsr: Option<KernelHsr>,
    ip_tunnel: Option<KernelIpTunnel>,
    ethtool: Option<EthtoolConfig>,
}

#[derive(Debug, Clone, Default)]
struct KernelVlan {
    base_ifindex: Option<u32>,
    config: VlanConfig,
}

#[derive(Debug, Clone, Default)]
struct KernelVxlan {
    base_ifindex: Option<u32>,
    config: VxlanConfig,
}

#[derive(Debug, Clone, Default)]
struct KernelHsr {
    port1_ifindex: Option<u32>,
    port2_ifindex: Option<u32>,
    interlink_ifindex: Option<u32>,
    config: HsrConfig,
}

#[derive(Debug, Clone, Default)]
struct KernelIpTunnel {
    base_ifindex: Option<u32>,
    config: IpTunnelConfig,
}

#[derive(Debug, Clone, Default)]
struct KernelBond {
    mode: Option<BondMode>,
    options: BondOptions,
    primary_ifindex: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default)]
struct KernelBondPort {
    priority: Option<i32>,
    queue_id: Option<u16>,
}

#[derive(Debug, Clone, Default)]
struct KernelBridge {
    options: LinuxBridgeOptions,
}

#[derive(Debug, Clone, Copy, Default)]
struct KernelBridgePort {
    hairpin_mode: Option<bool>,
    path_cost: Option<u32>,
    priority: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KernelBridgeVlan {
    vid_start: u16,
    vid_end: u16,
    pvid: bool,
    untagged: bool,
}

#[derive(Debug)]
struct KernelAddress {
    ifindex: u32,
    family: IpFamily,
    address: IpAddr,
    prefix_len: u8,
    preferred_lifetime_seconds: Option<u32>,
    valid_lifetime_seconds: Option<u32>,
}

#[derive(Debug)]
struct KernelRoute {
    family: IpFamily,
    destination: Option<IpPrefix>,
    gateway: Option<IpAddr>,
    source: Option<IpAddr>,
    output_ifindex: Option<u32>,
    protocol: String,
    scope: String,
    kind: String,
    table: u32,
    priority: Option<u32>,
    weight: Option<u16>,
    cwnd: Option<u32>,
    initcwnd: Option<u32>,
    initrwnd: Option<u32>,
    mtu: Option<u32>,
    quickack: Option<bool>,
    advmss: Option<u32>,
}

#[derive(Debug)]
struct KernelRule {
    family: IpFamily,
    source: Option<IpPrefix>,
    destination: Option<IpPrefix>,
    priority: Option<u32>,
    table: u32,
    iifname: Option<String>,
    fwmark: Option<u32>,
    fwmask: Option<u32>,
    suppress_prefix_length: Option<u8>,
    action: String,
}

pub(crate) async fn read_snapshot(
    shared: &Shared,
    udev_available: bool,
    _facets: u8,
) -> Result<NetworkState, Error> {
    let (connection, handle, _) = new_connection()
        .map_err(|error| netlink_error("open rtnetlink query", error))?;
    let driver = tokio::spawn(connection);
    let result = read_with_handle(shared, udev_available, handle).await;
    driver.abort();
    result
}

struct ObservationPhaseGuard<'a>(&'a Shared);

impl Drop for ObservationPhaseGuard<'_> {
    fn drop(&mut self) {
        self.0.set_observation_phase(ObservationPhase::Idle);
    }
}

async fn read_with_handle(
    shared: &Shared,
    udev_available: bool,
    handle: Handle,
) -> Result<NetworkState, Error> {
    let mut warnings = Vec::new();
    let _phase_guard = ObservationPhaseGuard(shared);
    shared.set_observation_phase(ObservationPhase::Links);
    let (mut links, link_names) =
        read_links(&handle, udev_available, &mut warnings).await?;
    let ethtool_targets = links
        .iter()
        .map(|link| (link.ifindex, link.name.clone()))
        .collect::<Vec<_>>();
    let ethtool_configs =
        crate::linux::ethtool::read_configs(&ethtool_targets, &mut warnings)
            .await;
    for link in &mut links {
        link.ethtool = ethtool_configs.get(&link.ifindex).cloned();
    }
    shared.set_observation_phase(ObservationPhase::Wireguard);
    read_wireguard_configs(&mut links, &mut warnings).await;
    shared.set_observation_phase(ObservationPhase::Addresses);
    let addresses = read_addresses(&handle, &link_names, &mut warnings).await?;
    shared.set_observation_phase(ObservationPhase::Routes);
    let routes = read_routes(&handle, &link_names, &mut warnings).await?;
    shared.set_observation_phase(ObservationPhase::Rules);
    let rules = read_rules(&handle, &mut warnings).await?;

    links.truncate(MAX_LINKS);
    let state = build_network_state(&links, &addresses, &routes, &rules);
    for warning in warnings {
        log::warn!("network observation warning: {warning}");
    }
    Ok(state)
}

async fn read_links(
    handle: &Handle,
    udev_available: bool,
    warnings: &mut Vec<String>,
) -> Result<(Vec<KernelLink>, HashMap<u32, String>), Error> {
    let mut stream = handle
        .link()
        .dump()
        .set_filter_mask(RtAddressFamily::Unspec, LinkExtMask::SkipStats)
        .execute();
    let kernel_user_hz = user_hz();
    let mut links = Vec::new();
    let mut link_names = HashMap::new();
    while let Some(message) = stream
        .try_next()
        .await
        .map_err(|error| netlink_error("dump rtnetlink links", error))?
    {
        let index = message.header.index;
        let Some(netlink_name) = link_name(&message) else {
            push_warning(
                warnings,
                format!("link {index} has no readable interface name"),
            );
            continue;
        };
        // A link may be renamed between the rtnetlink dump and the sysfs
        // lookups below. Resolve the sysfs device by ifindex so a transient
        // name change cannot make a Wi-Fi PHY look like Ethernet.
        let sysfs = find_sysfs_link(index);
        let name = sysfs
            .as_ref()
            .map_or_else(|| netlink_name.clone(), |link| link.name.clone());
        let sysfs_path =
            sysfs.as_ref().map(|link| link.path.display().to_string());
        let mut hardware_address = link_address(&message);
        let mut permanent_mac = link_permanent_mac(&message);
        if hardware_address.is_none() {
            let address_path = sysfs.as_ref().map_or_else(
                || Path::new("/sys/class/net").join(&name).join("address"),
                |link| link.path.join("address"),
            );
            hardware_address = read_trimmed(&address_path);
        }
        if permanent_mac.is_none() {
            permanent_mac = hardware_address.clone();
        }
        let sysfs_device = sysfs.as_ref().map(|link| link.path.as_path());
        let kind = link_kind(sysfs_device, &message);
        let wifi_phy = is_wifi_phy(sysfs_device);
        let (bond, bond_port) = link_bond_attributes(&message);
        let (bridge, bridge_port) =
            link_bridge_attributes(&message, kernel_user_hz);
        let vlan = link_vlan_attributes(&message);
        let vxlan = link_vxlan_attributes(&message);
        let hsr = link_hsr_attributes(&message);
        let ip_tunnel = link_ip_tunnel_attributes(&message);
        let (ra_managed, ra_otherconf) = link_inet6_ra_flags(&message);
        let ipv4_forwarding = read_ipv4_forwarding(&name);
        let udev_ready = (wifi_phy
            || matches!(kind.as_deref(), Some("ethernet")))
        .then_some(udev::is_net_device_initialized(index, udev_available));
        links.push(KernelLink {
            ifindex: index,
            name: name.clone(),
            alternative_names: link_alternative_names(&message),
            kind,
            controller_index: link_controller(&message),
            peer_ifindex: link_peer_ifindex(&message),
            mtu: link_mtu(&message),
            hardware_address,
            permanent_mac,
            sysfs_path,
            admin_up: message.header.flags.contains(LinkFlags::Up),
            carrier: link_carrier(&message),
            oper_state: link_oper_state(&message),
            ipv4_forwarding,
            ra_managed,
            ra_otherconf,
            udev_ready,
            wifi_phy,
            wireguard: None,
            bond,
            bond_port,
            bridge,
            bridge_port,
            bridge_vlans: Vec::new(),
            vlan,
            vxlan,
            hsr,
            ip_tunnel,
            ethtool: None,
        });
        link_names.insert(index, name);
        if message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::Other(_)))
        {
            push_warning(
                warnings,
                format!("link {index} contains unsupported attributes"),
            );
        }
    }
    if links
        .iter()
        .any(|link| link.kind.as_deref() == Some("bridge"))
    {
        let bridge_vlans = read_bridge_vlans(handle, warnings).await;
        for link in &mut links {
            if let Some(entries) = bridge_vlans.get(&link.ifindex) {
                link.bridge_vlans.clone_from(entries);
            }
        }
    }
    Ok((links, link_names))
}

fn build_network_state(
    links: &[KernelLink],
    addresses: &[KernelAddress],
    routes: &[KernelRoute],
    rules: &[KernelRule],
) -> NetworkState {
    let mut interfaces = Vec::with_capacity(links.len());
    for link in links {
        interfaces.push(interface_from_link(link, links, addresses));
    }
    interfaces.sort_by(|left, right| left.name().cmp(right.name()));

    let mut running_routes = routes
        .iter()
        .filter_map(|route| route_from_kernel(route, links))
        .collect::<Vec<_>>();
    running_routes.sort_by(|left, right| {
        left.destination
            .cmp(&right.destination)
            .then_with(|| left.table_id.cmp(&right.table_id))
            .then_with(|| left.metric.cmp(&right.metric))
            .then_with(|| {
                left.next_hop_interface.cmp(&right.next_hop_interface)
            })
            .then_with(|| left.next_hop_address.cmp(&right.next_hop_address))
            .then_with(|| left.weight.cmp(&right.weight))
    });

    let mut running_rules = rules
        .iter()
        .filter_map(rule_from_kernel)
        .collect::<Vec<_>>();
    running_rules.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.priority.cmp(&right.priority))
            .then_with(|| left.table_id.cmp(&right.table_id))
    });

    NetworkState {
        routes: Routes {
            running: (!running_routes.is_empty()).then_some(running_routes),
            config: None,
        },
        route_rules: (!running_rules.is_empty()).then_some(RouteRules {
            running: Some(running_rules),
            config: None,
        }),
        interfaces: Interfaces::from_vec(interfaces),
        ..NetworkState::empty()
    }
}

fn interface_from_link(
    link: &KernelLink,
    links: &[KernelLink],
    addresses: &[KernelAddress],
) -> Interface {
    let iface_type = if link.wifi_phy {
        InterfaceType::WifiPhy
    } else {
        match link.kind.as_deref() {
            _ if link.name == "lo" => InterfaceType::Loopback,
            Some("bond") => InterfaceType::Bond,
            Some("bridge") => InterfaceType::LinuxBridge,
            Some("dummy") => InterfaceType::Dummy,
            Some("hsr") => InterfaceType::Hsr,
            Some("ipip") | Some("ip6tnl") | Some("sit") => {
                InterfaceType::IpTunnel
            }
            Some("ipvlan") => InterfaceType::IpVlan,
            Some("macsec") => InterfaceType::Macsec,
            Some("tun") => InterfaceType::Tun,
            Some("veth") => InterfaceType::Veth,
            Some("vlan") => InterfaceType::Vlan,
            Some("vrf") => InterfaceType::Vrf,
            Some("vxlan") => InterfaceType::Vxlan,
            Some("wireguard") => InterfaceType::Wireguard,
            _ => InterfaceType::Ethernet,
        }
    };
    let link_addresses = addresses
        .iter()
        .filter(|address| address.ifindex == link.ifindex)
        .collect::<Vec<_>>();
    let base = BaseInterface {
        name: link.name.clone(),
        state: if link.admin_up {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        },
        link_state: Some(link_state(&link.oper_state)),
        mtu: link.mtu.map(u64::from),
        mac_address: link.hardware_address.as_deref().map(uppercase_mac),
        permanent_mac_address: link.permanent_mac.as_deref().map(uppercase_mac),
        ethtool: link.ethtool.clone(),
        ipv4: Some(ipv4_from_kernel(&link_addresses, link.ipv4_forwarding)),
        ipv6: Some(ipv6_from_kernel(&link_addresses)),
        ipv6_ra_managed: link.ra_managed,
        ipv6_ra_otherconf: link.ra_otherconf,
        ifindex: link.ifindex,
        alternative_names: link.alternative_names.clone(),
        sysfs_path: link.sysfs_path.clone(),
        carrier: link.carrier,
        udev_ready: link.udev_ready,
        controller: link.controller_index.and_then(|ifindex| {
            links
                .iter()
                .find(|candidate| candidate.ifindex == ifindex)
                .map(|candidate| candidate.name.clone())
        }),
        ..BaseInterface::default()
    };
    match iface_type {
        InterfaceType::Loopback => {
            Interface::Loopback(LoopbackInterface { base })
        }
        InterfaceType::WifiPhy => {
            Interface::WifiPhy(WifiPhyInterface { base, wifi: None })
        }
        InterfaceType::Dummy => Interface::Dummy(zyri::DummyInterface { base }),
        InterfaceType::Veth => {
            let veth = link.peer_ifindex.and_then(|ifindex| {
                links
                    .iter()
                    .find(|item| item.ifindex == ifindex)
                    .map(|item| VethConfig {
                        peer: item.name.clone(),
                    })
            });
            Interface::Veth(VethInterface { base, veth })
        }
        InterfaceType::LinuxBridge => {
            let bridge_options =
                link.bridge.as_ref().map(|bridge| bridge.options.clone());
            let default_pvid = bridge_options
                .as_ref()
                .and_then(|options| options.vlan_default_pvid);
            let mut bridge_ports = links
                .iter()
                .filter(|item| item.controller_index == Some(link.ifindex))
                .map(|item| LinuxBridgePortConfig {
                    name: item.name.clone(),
                    stp_hairpin_mode: item
                        .bridge_port
                        .as_ref()
                        .and_then(|port| port.hairpin_mode),
                    stp_path_cost: item
                        .bridge_port
                        .as_ref()
                        .and_then(|port| port.path_cost),
                    stp_priority: item
                        .bridge_port
                        .as_ref()
                        .and_then(|port| port.priority),
                    vlan: parse_bridge_vlan_config(
                        &item.bridge_vlans,
                        default_pvid,
                    ),
                })
                .collect::<Vec<_>>();
            bridge_ports.sort_by(|left, right| left.name.cmp(&right.name));
            Interface::LinuxBridge(LinuxBridgeInterface {
                base,
                bridge: Some(LinuxBridgeConfig {
                    ports: Some(bridge_ports),
                    options: bridge_options,
                    vlan: parse_bridge_vlan_config(
                        &link.bridge_vlans,
                        default_pvid,
                    ),
                }),
            })
        }
        InterfaceType::Bond => {
            let kernel_bond = link.bond.as_ref();
            let mut options = kernel_bond.map(|bond| bond.options.clone());
            if let Some(primary_ifindex) =
                kernel_bond.and_then(|bond| bond.primary_ifindex)
                && let Some(primary) =
                    links.iter().find(|item| item.ifindex == primary_ifindex)
                && let Some(options) = options.as_mut()
            {
                options.primary = Some(primary.name.clone());
            }
            let mode = kernel_bond.and_then(|bond| bond.mode);
            let supports_priority = matches!(
                mode,
                Some(
                    BondMode::ActiveBackup
                        | BondMode::BalanceTlb
                        | BondMode::BalanceAlb
                )
            );
            let mut bond_ports = links
                .iter()
                .filter(|item| item.controller_index == Some(link.ifindex))
                .map(|item| BondPortConfig {
                    name: item.name.clone(),
                    priority: supports_priority
                        .then(|| {
                            item.bond_port
                                .as_ref()
                                .and_then(|port| port.priority)
                        })
                        .flatten(),
                    queue_id: item
                        .bond_port
                        .as_ref()
                        .and_then(|port| port.queue_id),
                })
                .collect::<Vec<_>>();
            bond_ports.sort_by(|left, right| left.name.cmp(&right.name));
            Interface::Bond(zyri::BondInterface {
                base,
                bond: Some(BondConfig {
                    mode,
                    ports: Some(bond_ports),
                    options,
                }),
            })
        }
        InterfaceType::Vlan => {
            let vlan = link.vlan.clone().map(|observed| {
                let mut config = observed.config;
                config.base_iface = observed.base_ifindex.and_then(|ifindex| {
                    links
                        .iter()
                        .find(|item| item.ifindex == ifindex)
                        .map(|item| item.name.clone())
                });
                config
            });
            Interface::Vlan(VlanInterface { base, vlan })
        }
        InterfaceType::IpVlan => {
            Interface::IpVlan(IpVlanInterface { base, ipvlan: None })
        }
        InterfaceType::Vrf => Interface::Vrf(VrfInterface { base, vrf: None }),
        InterfaceType::Vxlan => {
            let vxlan = link.vxlan.clone().map(|observed| {
                let mut config = observed.config;
                config.base_iface = observed.base_ifindex.and_then(|ifindex| {
                    links
                        .iter()
                        .find(|item| item.ifindex == ifindex)
                        .map(|item| item.name.clone())
                });
                config
            });
            Interface::Vxlan(VxlanInterface { base, vxlan })
        }
        InterfaceType::IpTunnel => {
            let ip_tunnel = link.ip_tunnel.as_ref().map(|observed| {
                let mut config = observed.config.clone();
                config.base_iface = observed.base_ifindex.and_then(|ifindex| {
                    links
                        .iter()
                        .find(|item| item.ifindex == ifindex)
                        .map(|item| item.name.clone())
                });
                config
            });
            Interface::IpTunnel(IpTunnelInterface { base, ip_tunnel })
        }
        InterfaceType::Wireguard => {
            let wireguard = link.wireguard.clone().map(|mut config| {
                config.hide_secrets();
                config
            });
            Interface::Wireguard(WireguardInterface { base, wireguard })
        }
        InterfaceType::Macsec => {
            Interface::Macsec(zyri::MacsecInterface { base, macsec: None })
        }
        InterfaceType::Hsr => {
            let hsr = link.hsr.as_ref().map(|observed| {
                let mut config = observed.config.clone();
                config.port1 = observed.port1_ifindex.and_then(|ifindex| {
                    links
                        .iter()
                        .find(|item| item.ifindex == ifindex)
                        .map(|item| item.name.clone())
                });
                config.port2 = observed.port2_ifindex.and_then(|ifindex| {
                    links
                        .iter()
                        .find(|item| item.ifindex == ifindex)
                        .map(|item| item.name.clone())
                });
                config.interlink =
                    observed.interlink_ifindex.and_then(|ifindex| {
                        links
                            .iter()
                            .find(|item| item.ifindex == ifindex)
                            .map(|item| item.name.clone())
                    });
                config
            });
            Interface::Hsr(HsrInterface { base, hsr })
        }
        InterfaceType::Ipsec => {
            Interface::Ipsec(Box::new(zyri::IpsecInterface {
                base,
                ipsec: None,
            }))
        }
        InterfaceType::Ethernet => {
            Interface::Ethernet(EthernetInterface { base })
        }
        InterfaceType::Tun => Interface::Tun(UnknownInterface { base }),
        InterfaceType::WifiCfg | InterfaceType::Unknown => {
            Interface::Unknown(UnknownInterface { base })
        }
    }
}

fn ipv4_from_kernel(
    addresses: &[&KernelAddress],
    forwarding: Option<bool>,
) -> InterfaceIpv4 {
    let addresses = addresses
        .iter()
        .filter(|address| address.family == IpFamily::Ipv4)
        .map(|address| ip_addr_from_kernel(address))
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return InterfaceIpv4 {
            enabled: Some(false),
            forwarding,
            ..InterfaceIpv4::default()
        };
    }
    InterfaceIpv4 {
        enabled: Some(true),
        dhcp: addresses
            .iter()
            .any(|address| address.valid_life_time.is_some())
            .then_some(true),
        addresses: Some(addresses),
        forwarding,
        ..InterfaceIpv4::default()
    }
}

fn ipv6_from_kernel(addresses: &[&KernelAddress]) -> InterfaceIpv6 {
    let mapped_addresses = addresses
        .iter()
        .filter(|address| address.family == IpFamily::Ipv6)
        .map(|address| ip_addr_from_kernel(address))
        .collect::<Vec<_>>();
    if mapped_addresses.is_empty() {
        return InterfaceIpv6 {
            enabled: Some(false),
            ..InterfaceIpv6::default()
        };
    }
    let dynamic = addresses.iter().filter(|address| {
        address.family == IpFamily::Ipv6
            && address
                .valid_lifetime_seconds
                .is_some_and(|value| value != u32::MAX)
    });
    let mut dhcp = false;
    let mut autoconf = false;
    for address in dynamic {
        if address.prefix_len == 128 {
            dhcp = true;
        } else {
            autoconf = true;
        }
    }
    InterfaceIpv6 {
        enabled: Some(true),
        dhcp: dhcp.then_some(true),
        autoconf: autoconf.then_some(true),
        addresses: Some(mapped_addresses),
        ..InterfaceIpv6::default()
    }
}

fn ip_addr_from_kernel(address: &KernelAddress) -> InterfaceIpAddr {
    InterfaceIpAddr {
        ip: address.address,
        prefix_length: address.prefix_len,
        valid_life_time: address
            .valid_lifetime_seconds
            .filter(|value| *value != u32::MAX)
            .map(|value| format!("{value}sec")),
        preferred_life_time: address
            .preferred_lifetime_seconds
            .filter(|value| *value != u32::MAX)
            .map(|value| format!("{value}sec")),
    }
}

fn route_from_kernel(
    route: &KernelRoute,
    links: &[KernelLink],
) -> Option<RouteEntry> {
    if !matches!(route.scope.as_str(), "universe" | "link")
        || !matches!(
            route.protocol.as_str(),
            "kernel"
                | "boot"
                | "static"
                | "ra"
                | "dhcp"
                | "multicast_daemon"
                | "keepalived_daemon"
                | "babel"
        )
    {
        return None;
    }
    let route_type = match route.kind.as_str() {
        "unicast" => None,
        "blackhole" => Some(zyri::RouteType::Blackhole),
        "unreachable" => Some(zyri::RouteType::Unreachable),
        "prohibit" => Some(zyri::RouteType::Prohibit),
        _ => return None,
    };
    let next_hop_interface = route.output_ifindex.and_then(|ifindex| {
        links
            .iter()
            .find(|link| link.ifindex == ifindex)
            .map(|link| link.name.clone())
    });
    if route_type.is_none() && next_hop_interface.is_none() {
        return None;
    }
    let empty_next_hop = match route.family {
        IpFamily::Ipv4 => "0.0.0.0",
        IpFamily::Ipv6 => "::",
    };
    Some(RouteEntry {
        state: None,
        destination: Some(route.destination.map_or_else(
            || match route.family {
                IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                IpFamily::Ipv6 => "::/0".to_owned(),
            },
            |destination| destination.to_string(),
        )),
        next_hop_interface,
        next_hop_address: route_type.is_none().then(|| {
            route.gateway.map_or_else(
                || empty_next_hop.to_owned(),
                |gateway| gateway.to_string(),
            )
        }),
        metric: route.priority.map(i64::from),
        table_id: Some(route.table),
        weight: route.weight,
        route_type,
        cwnd: route.cwnd,
        initcwnd: route.initcwnd,
        initrwnd: route.initrwnd,
        mtu: route.mtu,
        quickack: route.quickack,
        advmss: route.advmss,
        source: route.source.map(|source| source.to_string()),
    })
}

fn rule_from_kernel(rule: &KernelRule) -> Option<RouteRuleEntry> {
    let action = match rule.action.as_str() {
        "to_table" => None,
        "blackhole" => Some(RouteRuleAction::Blackhole),
        "unreachable" => Some(RouteRuleAction::Unreachable),
        "prohibit" => Some(RouteRuleAction::Prohibit),
        _ => return None,
    };
    Some(RouteRuleEntry {
        state: None,
        family: Some(match rule.family {
            IpFamily::Ipv4 => AddressFamily::Ipv4,
            IpFamily::Ipv6 => AddressFamily::Ipv6,
        }),
        source: rule.source.map(|source| source.to_string()),
        destination: rule
            .destination
            .map(|destination| destination.to_string()),
        priority: rule.priority.map(i64::from),
        table_id: action.is_none().then_some(rule.table),
        fwmark: rule.fwmark,
        fwmask: rule.fwmask.filter(|mask| *mask != u32::MAX),
        action,
        iif: rule.iifname.clone(),
        suppress_prefix_length: rule.suppress_prefix_length,
    })
}

fn link_state(oper_state: &str) -> InterfaceLinkState {
    match oper_state.trim().to_ascii_lowercase().as_str() {
        "up" => InterfaceLinkState::Up,
        "dormant" => InterfaceLinkState::Dormant,
        "down" => InterfaceLinkState::Down,
        "lowerlayerdown" | "lower-layer-down" => {
            InterfaceLinkState::LowerLayerDown
        }
        "testing" => InterfaceLinkState::Testing,
        _ => InterfaceLinkState::Unknown,
    }
}

fn uppercase_mac(value: &str) -> String {
    value.to_ascii_uppercase()
}

async fn read_wireguard_configs(
    links: &mut [KernelLink],
    warnings: &mut Vec<String>,
) {
    if !links
        .iter()
        .any(|link| link.kind.as_deref() == Some("wireguard"))
    {
        return;
    }
    let (connection, handle, _) = match nl_wireguard::new_connection() {
        Ok(value) => value,
        Err(error) => {
            push_warning(
                warnings,
                format!(
                    "open WireGuard generic netlink socket failed: {error}"
                ),
            );
            return;
        }
    };
    let driver = tokio::spawn(connection);
    for link in links
        .iter_mut()
        .filter(|link| link.kind.as_deref() == Some("wireguard"))
    {
        match handle.get_by_name(link.name.as_str()).await {
            Ok(parsed) => match wireguard_observation_from_parsed(parsed) {
                Ok(config) => link.wireguard = Some(config),
                Err(error) => push_warning(
                    warnings,
                    format!(
                        "ignore invalid WireGuard information on {:?}: {error}",
                        link.name
                    ),
                ),
            },
            Err(error) => push_warning(
                warnings,
                format!(
                    "query WireGuard information on {:?} failed: {error}",
                    link.name
                ),
            ),
        }
    }
    driver.abort();
}

fn wireguard_observation_from_parsed(
    parsed: nl_wireguard::WireguardParsed,
) -> Result<WireguardConfig, String> {
    let peers = parsed
        .peers
        .map(|peers| {
            peers
                .into_iter()
                .enumerate()
                .map(|(index, peer)| {
                    wireguard_peer_observation_from_parsed(peer)
                        .map_err(|error| format!("peer {index}: {error}"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let mut config = WireguardConfig {
        public_key: parsed.public_key,
        private_key: parsed.private_key,
        listen_port: parsed.listen_port,
        fwmark: parsed.fwmark,
        peers,
    };
    // Observations are exposed through non-root status replies.
    config.hide_secrets();
    Ok(config)
}

fn wireguard_peer_observation_from_parsed(
    peer: nl_wireguard::WireguardPeerParsed,
) -> Result<WireguardPeerConfig, String> {
    let public_key = peer
        .public_key
        .ok_or_else(|| "missing public key".to_owned())?;
    Ok(WireguardPeerConfig {
        public_key,
        preshared_key: peer.preshared_key,
        endpoint: peer.endpoint,
        allowed_ips: peer.allowed_ips.map(|ips| {
            ips.into_iter()
                .map(|ip| WireguardIpAddress {
                    ip: ip.ip_addr,
                    prefix_length: ip.prefix_length,
                })
                .collect()
        }),
        persistent_keepalive: peer.persistent_keepalive,
        last_handshake: peer
            .last_handshake
            .and_then(last_handshake_to_human_str),
        rx_bytes: peer.rx_bytes,
        tx_bytes: peer.tx_bytes,
        protocol_version: peer.protocol_version,
    })
}

fn last_handshake_to_human_str(last_handshake: Duration) -> Option<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    if last_handshake > now {
        None
    } else {
        Some(format!("{} seconds ago", (now - last_handshake).as_secs()))
    }
}

async fn read_addresses(
    handle: &Handle,
    links: &HashMap<u32, String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<KernelAddress>, Error> {
    let mut stream = handle.address().dump().execute();
    let mut addresses = Vec::new();
    while let Some(message) = stream
        .try_next()
        .await
        .map_err(|error| netlink_error("dump rtnetlink addresses", error))?
    {
        let ifindex = message.header.index;
        if !links.contains_key(&ifindex) {
            push_warning(
                warnings,
                format!("address references unknown link ifindex {ifindex}"),
            );
            continue;
        }
        let Some(address) = address_value(&message) else {
            push_warning(warnings, "address has no readable IP value");
            continue;
        };
        let prefix_len = message.header.prefix_len;
        if IpPrefix::new(address, prefix_len).is_err() {
            push_warning(
                warnings,
                format!(
                    "address {address} has invalid prefix length {prefix_len}"
                ),
            );
            continue;
        }
        let flags = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Flags(flags) => Some(flags.bits()),
                _ => None,
            })
            .unwrap_or_else(|| u32::from(message.header.flags.bits()));
        if flags & IFA_F_TENTATIVE != 0 || flags & IFA_F_DADFAILED != 0 {
            continue;
        }
        let (preferred_lifetime_seconds, valid_lifetime_seconds) = message
            .attributes
            .iter()
            .find_map(|attribute| {
                if let AddressAttribute::CacheInfo(info) = attribute {
                    Some((Some(info.ifa_preferred), Some(info.ifa_valid)))
                } else {
                    None
                }
            })
            .unwrap_or((None, None));
        addresses.push(KernelAddress {
            ifindex,
            family: IpFamily::of(address),
            address,
            prefix_len,
            preferred_lifetime_seconds,
            valid_lifetime_seconds,
        });
        if message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, AddressAttribute::Other(_)))
        {
            push_warning(warnings, "address contains unsupported attributes");
        }
    }
    addresses.truncate(MAX_ADDRESSES);
    Ok(addresses)
}

async fn read_routes(
    handle: &Handle,
    links: &HashMap<u32, String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<KernelRoute>, Error> {
    let mut routes = Vec::new();
    for family in [RtAddressFamily::Inet, RtAddressFamily::Inet6] {
        let mut stream = handle.route().dump().match_family(family).execute();
        while let Some(message) = stream
            .try_next()
            .await
            .map_err(|error| netlink_error("dump rtnetlink routes", error))?
        {
            routes.extend(normalize_routes(&message, links, warnings));
        }
    }
    routes.truncate(MAX_ROUTES);
    Ok(routes)
}

fn normalize_routes(
    message: &RouteMessage,
    links: &HashMap<u32, String>,
    warnings: &mut Vec<String>,
) -> Vec<KernelRoute> {
    let family = match message.header.address_family {
        RtAddressFamily::Inet => IpFamily::Ipv4,
        RtAddressFamily::Inet6 => IpFamily::Ipv6,
        _ => return Vec::new(),
    };
    let mut destination = None;
    let mut gateway = None;
    let mut source = None;
    let mut output_ifindex = None;
    let mut table = u32::from(message.header.table);
    let mut priority = None;
    let mut multipath: Vec<&RouteNextHop> = Vec::new();
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(address) => {
                destination = route_address_value(address).and_then(|value| {
                    IpPrefix::new(
                        value,
                        message.header.destination_prefix_length,
                    )
                    .ok()
                });
            }
            RouteAttribute::Gateway(address) => {
                gateway = route_address_value(address);
            }
            RouteAttribute::Via(RouteVia::Inet(address)) => {
                gateway = Some(IpAddr::V4(*address));
            }
            RouteAttribute::Via(RouteVia::Inet6(address)) => {
                gateway = Some(IpAddr::V6(*address));
            }
            RouteAttribute::PrefSource(address) => {
                source = route_address_value(address);
            }
            RouteAttribute::Oif(ifindex) => {
                if links.contains_key(ifindex) {
                    output_ifindex = Some(*ifindex);
                }
            }
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Priority(value) => priority = Some(*value),
            RouteAttribute::MultiPath(next_hops) => {
                multipath.extend(next_hops.iter());
            }
            _ => {}
        }
    }
    if message.header.destination_prefix_length > 0 && destination.is_none() {
        push_warning(warnings, "route has an unreadable destination prefix");
        return Vec::new();
    }
    let metrics = route_metrics(message);
    let protocol = message.header.protocol.to_string().to_ascii_lowercase();
    let scope = route_scope_name(message.header.scope);
    let kind = route_type_name(message.header.kind);
    let make_route = |output_ifindex: Option<u32>,
                      gateway: Option<IpAddr>,
                      weight: Option<u16>| KernelRoute {
        family,
        destination,
        gateway,
        source,
        output_ifindex,
        protocol: protocol.clone(),
        scope: scope.clone(),
        kind: kind.clone(),
        table,
        priority,
        weight,
        cwnd: metrics.cwnd,
        initcwnd: metrics.initcwnd,
        initrwnd: metrics.initrwnd,
        mtu: metrics.mtu,
        quickack: metrics.quickack,
        advmss: metrics.advmss,
    };
    let routes = if multipath.is_empty() {
        vec![make_route(output_ifindex, gateway, None)]
    } else {
        multipath
            .into_iter()
            .map(|next_hop| {
                let next_gateway = next_hop_gateway(next_hop);
                let next_ifindex = links
                    .contains_key(&next_hop.interface_index)
                    .then_some(next_hop.interface_index);
                let weight = (family == IpFamily::Ipv4)
                    .then(|| u16::from(next_hop.hops) + 1);
                make_route(next_ifindex, next_gateway, weight)
            })
            .collect()
    };
    if message
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, RouteAttribute::Other(_)))
    {
        push_warning(warnings, "route contains unsupported attributes");
    }
    routes
}

fn next_hop_gateway(next_hop: &RouteNextHop) -> Option<IpAddr> {
    for attribute in &next_hop.attributes {
        match attribute {
            RouteNextHopAttribute::Gateway(address) => {
                return route_address_value(address);
            }
            RouteNextHopAttribute::Via(RouteVia::Inet(address)) => {
                return Some(IpAddr::V4(*address));
            }
            RouteNextHopAttribute::Via(RouteVia::Inet6(address)) => {
                return Some(IpAddr::V6(*address));
            }
            _ => {}
        }
    }
    None
}

#[derive(Debug, Default)]
struct KernelRouteMetrics {
    cwnd_locked: bool,
    cwnd: Option<u32>,
    initcwnd: Option<u32>,
    initrwnd: Option<u32>,
    mtu: Option<u32>,
    quickack: Option<bool>,
    advmss: Option<u32>,
}

fn route_metrics(message: &RouteMessage) -> KernelRouteMetrics {
    let mut metrics = KernelRouteMetrics::default();
    let mut raw_cwnd = None;
    let mut raw_quickack = None;
    for attribute in &message.attributes {
        let RouteAttribute::Metrics(nlas) = attribute else {
            continue;
        };
        for nla in nlas {
            match nla {
                RouteMetric::Lock(flags) => {
                    metrics.cwnd_locked = flags.contains(RouteMetricLock::Cwnd);
                }
                RouteMetric::Cwnd(value) => raw_cwnd = Some(*value),
                RouteMetric::InitCwnd(value) => metrics.initcwnd = Some(*value),
                RouteMetric::InitRwnd(value) => metrics.initrwnd = Some(*value),
                RouteMetric::Mtu(value) => metrics.mtu = Some(*value),
                RouteMetric::QuickAck(value) => raw_quickack = Some(*value),
                RouteMetric::AdvMss(value) => metrics.advmss = Some(*value),
                _ => {}
            }
        }
    }
    if metrics.cwnd_locked {
        metrics.cwnd = raw_cwnd;
    }
    metrics.quickack = raw_quickack.map(|value| value > 0);
    metrics
}

async fn read_rules(
    handle: &Handle,
    warnings: &mut Vec<String>,
) -> Result<Vec<KernelRule>, Error> {
    let mut rules = Vec::new();
    for family in [RtAddressFamily::Inet, RtAddressFamily::Inet6] {
        let mut stream = handle.rule().dump().match_family(family).execute();
        while let Some(message) = stream
            .try_next()
            .await
            .map_err(|error| netlink_error("dump rtnetlink rules", error))?
        {
            let family = match message.header.family {
                RtAddressFamily::Inet => IpFamily::Ipv4,
                RtAddressFamily::Inet6 => IpFamily::Ipv6,
                _ => continue,
            };
            let source = rule_prefix(
                rule_address(&message, true),
                message.header.src_len,
            );
            let destination = rule_prefix(
                rule_address(&message, false),
                message.header.dst_len,
            );
            let mut table = u32::from(message.header.table);
            let mut priority = None;
            let mut iifname = None;
            let mut fwmark = None;
            let mut fwmask = None;
            let mut suppress_prefix_length = None;
            for attribute in &message.attributes {
                match attribute {
                    RuleAttribute::Table(value) => table = *value,
                    RuleAttribute::Priority(value) => priority = Some(*value),
                    RuleAttribute::IifName(value) => {
                        iifname = Some(value.clone())
                    }
                    RuleAttribute::FwMark(value) => fwmark = Some(*value),
                    RuleAttribute::FwMask(value) => fwmask = Some(*value),
                    RuleAttribute::SuppressPrefixLen(value)
                        if *value != u32::MAX =>
                    {
                        suppress_prefix_length = u8::try_from(*value).ok();
                    }
                    _ => {}
                }
            }
            let rule = KernelRule {
                family,
                source,
                destination,
                priority,
                table,
                iifname,
                fwmark,
                fwmask,
                suppress_prefix_length,
                action: rule_action_name(message.header.action),
            };
            if message
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, RuleAttribute::Other(_)))
            {
                push_warning(warnings, "rule contains unsupported attributes");
            }
            rules.push(rule);
        }
    }
    rules.truncate(MAX_RULES);
    Ok(rules)
}

fn address_value(message: &AddressMessage) -> Option<IpAddr> {
    let mut address = None;
    let mut local = None;
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Address(value) => address = Some(*value),
            AddressAttribute::Local(value) => local = Some(*value),
            _ => {}
        }
    }
    local.or(address)
}

fn route_address_value(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(value) => Some(IpAddr::V4(*value)),
        RouteAddress::Inet6(value) => Some(IpAddr::V6(*value)),
        _ => None,
    }
}

fn rule_address(message: &RuleMessage, source: bool) -> Option<IpAddr> {
    message
        .attributes
        .iter()
        .find_map(|attribute| match (source, attribute) {
            (true, RuleAttribute::Source(value)) => Some(*value),
            (false, RuleAttribute::Destination(value)) => Some(*value),
            _ => None,
        })
}

fn rule_prefix(address: Option<IpAddr>, prefix_len: u8) -> Option<IpPrefix> {
    address.and_then(|address| IpPrefix::new(address, prefix_len).ok())
}

async fn read_bridge_vlans(
    handle: &Handle,
    warnings: &mut Vec<String>,
) -> HashMap<u32, Vec<KernelBridgeVlan>> {
    let mut vlans = HashMap::new();
    let mut stream = handle
        .link()
        .dump()
        .set_filter_mask(
            RtAddressFamily::Bridge,
            LinkExtMask::BrVlanCompressed | LinkExtMask::SkipStats,
        )
        .execute();
    loop {
        match stream.try_next().await {
            Ok(Some(message)) => {
                let entries = parse_link_bridge_vlans(&message);
                if !entries.is_empty() {
                    vlans.insert(message.header.index, entries);
                }
            }
            Ok(None) => break,
            Err(error) => {
                push_warning(
                    warnings,
                    format!("dump bridge VLAN information failed: {error}"),
                );
                break;
            }
        }
    }
    vlans
}

fn parse_link_bridge_vlans(message: &LinkMessage) -> Vec<KernelBridgeVlan> {
    let mut entries = Vec::new();
    let mut range_start: Option<(u16, bool, bool)> = None;
    for attribute in &message.attributes {
        let LinkAttribute::AfSpecBridge(specs) = attribute else {
            continue;
        };
        for spec in specs {
            let AfSpecBridge::VlanInfo(info) = spec else {
                continue;
            };
            let pvid = info.flags.contains(BridgeVlanInfoFlags::Pvid);
            let untagged = info.flags.contains(BridgeVlanInfoFlags::Untagged);
            if info.flags.contains(BridgeVlanInfoFlags::RangeBegin) {
                range_start = Some((info.vid, pvid, untagged));
            } else if info.flags.contains(BridgeVlanInfoFlags::RangeEnd) {
                if let Some((start, start_pvid, start_untagged)) =
                    range_start.take()
                {
                    if start <= info.vid {
                        entries.push(KernelBridgeVlan {
                            vid_start: start,
                            vid_end: info.vid,
                            pvid: start_pvid,
                            untagged: start_untagged,
                        });
                    }
                } else {
                    entries.push(KernelBridgeVlan {
                        vid_start: info.vid,
                        vid_end: info.vid,
                        pvid,
                        untagged,
                    });
                }
            } else if range_start.is_none() {
                entries.push(KernelBridgeVlan {
                    vid_start: info.vid,
                    vid_end: info.vid,
                    pvid,
                    untagged,
                });
            }
        }
    }
    entries
}

fn parse_bridge_vlan_config(
    entries: &[KernelBridgeVlan],
    default_pvid: Option<u16>,
) -> Option<LinuxBridgePortVlan> {
    let default_pvid = default_pvid.unwrap_or(1);
    let mut filtered = Vec::new();
    for entry in entries {
        if default_pvid == 0
            || default_pvid < entry.vid_start
            || default_pvid > entry.vid_end
        {
            filtered.push(*entry);
            continue;
        }
        if entry.vid_start < default_pvid {
            filtered.push(KernelBridgeVlan {
                vid_end: default_pvid - 1,
                ..*entry
            });
        }
        if default_pvid < entry.vid_end {
            filtered.push(KernelBridgeVlan {
                vid_start: default_pvid + 1,
                ..*entry
            });
        }
    }
    if filtered.is_empty() {
        return None;
    }
    if filtered.len() == 1 {
        let entry = filtered[0];
        if entry.vid_start == entry.vid_end && entry.pvid && entry.untagged {
            return Some(LinuxBridgePortVlan {
                enable_native: None,
                mode: Some(LinuxBridgeVlanMode::Access),
                tag: Some(entry.vid_start),
                trunk_tags: None,
            });
        }
    }
    let mut tag = None;
    let mut is_native = false;
    let mut trunk_ids = std::collections::BTreeSet::new();
    for entry in filtered {
        if entry.pvid && entry.untagged {
            tag = Some(entry.vid_end);
            is_native = true;
        } else if entry.pvid {
            tag = Some(entry.vid_end);
        } else {
            for vid in entry.vid_start..=entry.vid_end {
                trunk_ids.insert(vid);
            }
        }
    }
    if tag.is_none() && trunk_ids.is_empty() {
        return None;
    }
    let trunk_tags = compress_bridge_vlan_ids(trunk_ids);
    Some(LinuxBridgePortVlan {
        enable_native: Some(is_native),
        mode: Some(LinuxBridgeVlanMode::Trunk),
        tag,
        trunk_tags: Some(trunk_tags),
    })
}

fn compress_bridge_vlan_ids(
    ids: std::collections::BTreeSet<u16>,
) -> Vec<LinuxBridgeVlanTrunkTag> {
    let mut tags = Vec::new();
    let mut start: Option<u16> = None;
    let mut previous: Option<u16> = None;
    for id in ids {
        match (start, previous) {
            (None, _) => {
                start = Some(id);
                previous = Some(id);
            }
            (Some(_), Some(prev)) if id == prev.saturating_add(1) => {
                previous = Some(id);
            }
            (Some(first), Some(prev)) => {
                push_bridge_vlan_range(&mut tags, first, prev);
                start = Some(id);
                previous = Some(id);
            }
            _ => {}
        }
    }
    if let (Some(first), Some(last)) = (start, previous) {
        push_bridge_vlan_range(&mut tags, first, last);
    }
    tags
}

fn push_bridge_vlan_range(
    target: &mut Vec<LinuxBridgeVlanTrunkTag>,
    first: u16,
    last: u16,
) {
    if first == last {
        target.push(LinuxBridgeVlanTrunkTag::Id(first));
    } else {
        target.push(LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
            min: first,
            max: last,
        }));
    }
}

fn link_bridge_attributes(
    message: &LinkMessage,
    kernel_user_hz: u32,
) -> (Option<KernelBridge>, Option<KernelBridgePort>) {
    let mut bridge_nlas = None;
    let mut port_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            match info {
                LinkInfo::Data(InfoData::Bridge(nlas)) => {
                    bridge_nlas = Some(nlas)
                }
                LinkInfo::PortData(InfoPortData::BridgePort(nlas)) => {
                    port_nlas = Some(nlas)
                }
                _ => {}
            }
        }
    }
    (
        bridge_nlas.map(|nlas| kernel_bridge_info(nlas, kernel_user_hz)),
        port_nlas.map(|nlas| kernel_bridge_port_info(nlas)),
    )
}

fn kernel_bridge_info(
    nlas: &[InfoBridge],
    kernel_user_hz: u32,
) -> KernelBridge {
    let mut options = LinuxBridgeOptions::default();
    let mut stp = LinuxBridgeStpOptions::default();
    for nla in nlas {
        match nla {
            InfoBridge::GroupAddr(bytes) => {
                options.group_addr =
                    format_mac(bytes).map(|value| value.to_ascii_uppercase());
            }
            InfoBridge::GroupFwdMask(mask) => {
                options.group_fwd_mask = Some(mask.bits());
            }
            InfoBridge::MulticastHashMax(value) => {
                options.hash_max = Some(*value);
            }
            InfoBridge::AgeingTime(value) => {
                options.mac_ageing_time =
                    Some(divide_by_user_hz(*value, kernel_user_hz));
            }
            InfoBridge::ForwardDelay(value) => {
                stp.forward_delay =
                    Some(divide_by_user_hz(*value, kernel_user_hz));
            }
            InfoBridge::HelloTime(value) => {
                stp.hello_time =
                    Some(divide_by_user_hz(*value, kernel_user_hz));
            }
            InfoBridge::MaxAge(value) => {
                stp.max_age = Some(divide_by_user_hz(*value, kernel_user_hz));
            }
            InfoBridge::StpState(state) => {
                stp.enabled = match state {
                    KernelBridgeStpState::Disabled => Some(false),
                    KernelBridgeStpState::KernelStp
                    | KernelBridgeStpState::UserStp => Some(true),
                    _ => None,
                };
            }
            InfoBridge::Priority(value) => stp.priority = Some(*value),
            InfoBridge::VlanFiltering(value) => {
                options.vlan_filtering = Some(*value);
            }
            InfoBridge::VlanProtocol(protocol) => {
                options.vlan_protocol = match protocol {
                    KernelVlanProtocol::Ieee8021Q => {
                        Some(VlanProtocol::Ieee8021Q)
                    }
                    KernelVlanProtocol::Ieee8021Ad => {
                        Some(VlanProtocol::Ieee8021Ad)
                    }
                    _ => None,
                };
            }
            InfoBridge::VlanDefaultPvid(value) => {
                options.vlan_default_pvid = Some(*value);
            }
            InfoBridge::MulticastLastMemberCount(value) => {
                options.multicast_last_member_count = Some(*value);
            }
            InfoBridge::MulticastLastMemberInterval(value) => {
                options.multicast_last_member_interval = Some(*value);
            }
            InfoBridge::MulticastMembershipInterval(value) => {
                options.multicast_membership_interval = Some(*value);
            }
            InfoBridge::MulticastQuerier(value) => {
                options.multicast_querier = Some(*value);
            }
            InfoBridge::MulticastQuerierInterval(value) => {
                options.multicast_querier_interval = Some(*value);
            }
            InfoBridge::MulticastQueryInterval(value) => {
                options.multicast_query_interval = Some(*value);
            }
            InfoBridge::MulticastQueryResponseInterval(value) => {
                options.multicast_query_response_interval = Some(*value);
            }
            InfoBridge::MulticastQueryUseIfaddr(value) => {
                options.multicast_query_use_ifaddr = Some(*value);
            }
            InfoBridge::MulticastRouter(router) => {
                options.multicast_router = match router {
                    KernelBridgeRouter::TempQuery => {
                        Some(LinuxBridgeMulticastRouterType::Auto)
                    }
                    KernelBridgeRouter::Disabled => {
                        Some(LinuxBridgeMulticastRouterType::Disabled)
                    }
                    KernelBridgeRouter::Permanent => {
                        Some(LinuxBridgeMulticastRouterType::Enabled)
                    }
                    _ => None,
                };
            }
            InfoBridge::MulticastSnooping(value) => {
                options.multicast_snooping = Some(*value);
            }
            InfoBridge::MulticastStartupQueryCount(value) => {
                options.multicast_startup_query_count = Some(*value);
            }
            InfoBridge::MulticastStartupQueryInterval(value) => {
                options.multicast_startup_query_interval = Some(*value);
            }
            _ => {}
        }
    }
    options.stp = Some(stp);
    KernelBridge { options }
}

fn kernel_bridge_port_info(nlas: &[InfoBridgePort]) -> KernelBridgePort {
    let mut port = KernelBridgePort::default();
    for nla in nlas {
        match nla {
            InfoBridgePort::HairpinMode(value) => {
                port.hairpin_mode = Some(*value);
            }
            InfoBridgePort::Cost(value) => port.path_cost = Some(*value),
            InfoBridgePort::Priority(value) => port.priority = Some(*value),
            _ => {}
        }
    }
    port
}

fn divide_by_user_hz(value: u32, kernel_user_hz: u32) -> u32 {
    if value == 0 || kernel_user_hz <= 1 {
        return value;
    }
    value.saturating_add(kernel_user_hz - 1) / kernel_user_hz
}

fn link_vlan_attributes(message: &LinkMessage) -> Option<KernelVlan> {
    let base_ifindex = message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Link(index) = attribute {
            Some(*index)
        } else {
            None
        }
    });
    let mut vlan_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            if let LinkInfo::Data(InfoData::Vlan(nlas)) = info {
                vlan_nlas = Some(nlas);
            }
        }
    }
    let vlan_nlas = vlan_nlas?;
    let mut id = None;
    let mut protocol = VlanProtocol::Ieee8021Q;
    let mut flags = VlanFlags::empty();
    let mut ingress_qos_map = Vec::new();
    let mut egress_qos_map = Vec::new();
    for nla in vlan_nlas {
        match nla {
            InfoVlan::Id(value) => id = Some(*value),
            InfoVlan::Protocol(value) => {
                protocol = match value {
                    KernelVlanProtocol::Ieee8021Q => VlanProtocol::Ieee8021Q,
                    KernelVlanProtocol::Ieee8021Ad => VlanProtocol::Ieee8021Ad,
                    _ => VlanProtocol::Ieee8021Q,
                };
            }
            InfoVlan::Flags(info) => flags = info.flags,
            InfoVlan::IngressQos(maps) => {
                ingress_qos_map = parse_vlan_qos_maps(maps);
            }
            InfoVlan::EgressQos(maps) => {
                egress_qos_map = parse_vlan_qos_maps(maps);
            }
            _ => {}
        }
    }
    ingress_qos_map.sort_unstable();
    ingress_qos_map.dedup();
    egress_qos_map.sort_unstable();
    egress_qos_map.dedup();
    let registration_protocol = if flags.contains(VlanFlags::Gvrp) {
        Some(VlanRegistrationProtocol::Gvrp)
    } else if flags.contains(VlanFlags::Mvrp) {
        Some(VlanRegistrationProtocol::Mvrp)
    } else {
        Some(VlanRegistrationProtocol::None)
    };
    Some(KernelVlan {
        base_ifindex,
        config: VlanConfig {
            base_iface: None,
            id,
            protocol: Some(protocol),
            registration_protocol,
            reorder_headers: Some(flags.contains(VlanFlags::ReorderHdr)),
            loose_binding: Some(flags.contains(VlanFlags::LooseBinding)),
            bridge_binding: Some(flags.contains(VlanFlags::BridgeBinding)),
            ingress_qos_map: (!ingress_qos_map.is_empty())
                .then_some(ingress_qos_map),
            egress_qos_map: (!egress_qos_map.is_empty())
                .then_some(egress_qos_map),
        },
    })
}

fn parse_vlan_qos_maps(maps: &[KernelVlanQosMapping]) -> Vec<VlanQosMapping> {
    maps.iter()
        .filter_map(|mapping| match mapping {
            KernelVlanQosMapping::Mapping(entry) => Some(VlanQosMapping {
                from: entry.from,
                to: entry.to,
            }),
            _ => None,
        })
        .collect()
}

fn link_vxlan_attributes(message: &LinkMessage) -> Option<KernelVxlan> {
    let mut vxlan_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            if let LinkInfo::Data(InfoData::Vxlan(nlas)) = info {
                vxlan_nlas = Some(nlas);
            }
        }
    }
    let vxlan_nlas = vxlan_nlas?;
    let mut base_ifindex = None;
    let mut config = VxlanConfig {
        gbp: Some(false),
        remote_check_sum_no_partial: Some(false),
        gpe: Some(false),
        ttl_inherit: Some(false),
        ..VxlanConfig::default()
    };
    for nla in vxlan_nlas {
        match nla {
            InfoVxlan::Id(value) => config.id = Some(*value),
            InfoVxlan::Group(value) => {
                config.remote = Some(IpAddr::V4(*value));
            }
            InfoVxlan::Group6(value) => {
                config.remote = Some(IpAddr::V6(*value));
            }
            InfoVxlan::Link(value) => base_ifindex = Some(*value),
            InfoVxlan::Local(value) => {
                config.local = Some(IpAddr::V4(*value));
            }
            InfoVxlan::Local6(value) => {
                config.local = Some(IpAddr::V6(*value));
            }
            InfoVxlan::Tos(value) => config.tos = Some(*value),
            InfoVxlan::Ttl(value) => config.ttl = Some(*value),
            InfoVxlan::Label(value) => config.label = Some(*value),
            InfoVxlan::Learning(value) => config.learning = Some(*value),
            InfoVxlan::Ageing(value) => config.ageing = Some(*value),
            InfoVxlan::Limit(value) => config.max_address = Some(*value),
            InfoVxlan::PortRange(range) => {
                config.src_port_min = Some(range.low);
                config.src_port_max = Some(range.high);
            }
            InfoVxlan::Port(value) => config.destination_port = Some(*value),
            InfoVxlan::Proxy(value) => config.proxy = Some(*value),
            InfoVxlan::Rsc(value) => config.rsc = Some(*value),
            InfoVxlan::L2Miss(value) => config.l2miss = Some(*value),
            InfoVxlan::L3Miss(value) => config.l3miss = Some(*value),
            InfoVxlan::CollectMetadata(value) => {
                config.collect_metadata = Some(*value);
            }
            InfoVxlan::UdpCsum(value) => config.udp_check_sum = Some(*value),
            InfoVxlan::UdpZeroCsumTx(value) => {
                config.udp6_zero_check_sum_tx = Some(*value);
            }
            InfoVxlan::UdpZeroCsumRx(value) => {
                config.udp6_zero_check_sum_rx = Some(*value);
            }
            InfoVxlan::RemCsumTx(value) => {
                config.remote_check_sum_tx = Some(*value);
            }
            InfoVxlan::RemCsumRx(value) => {
                config.remote_check_sum_rx = Some(*value);
            }
            InfoVxlan::Gbp => config.gbp = Some(true),
            InfoVxlan::Gpe => config.gpe = Some(true),
            InfoVxlan::RemCsumNoPartial => {
                config.remote_check_sum_no_partial = Some(true);
            }
            InfoVxlan::TtlInheritInfo(value) => {
                config.ttl_inherit = Some(*value);
            }
            InfoVxlan::TtlInheritRequest => config.ttl_inherit = Some(true),
            _ => {}
        }
    }
    Some(KernelVxlan {
        base_ifindex,
        config,
    })
}

fn link_hsr_attributes(message: &LinkMessage) -> Option<KernelHsr> {
    let mut hsr_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            if let LinkInfo::Data(InfoData::Hsr(nlas)) = info {
                hsr_nlas = Some(nlas);
            }
        }
    }
    let hsr_nlas = hsr_nlas?;
    let mut port1_ifindex = None;
    let mut port2_ifindex = None;
    let mut interlink_ifindex = None;
    let mut multicast_spec = None;
    let mut supervision_address = None;
    let mut protocol = None;
    let mut version = None;
    for nla in hsr_nlas {
        match nla {
            InfoHsr::Port1(value) => port1_ifindex = Some(*value),
            InfoHsr::Port2(value) => port2_ifindex = Some(*value),
            InfoHsr::Interlink(value) => interlink_ifindex = Some(*value),
            InfoHsr::MulticastSpec(value) => multicast_spec = Some(*value),
            InfoHsr::SupervisionAddr(bytes) => {
                supervision_address =
                    format_mac(bytes).map(|value| value.to_ascii_uppercase());
                multicast_spec = bytes.last().copied();
            }
            InfoHsr::Protocol(value) => {
                protocol = match u8::from(*value) {
                    0 => Some(HsrProtocol::Hsr),
                    1 => Some(HsrProtocol::Prp),
                    other => {
                        log::warn!("unknown HSR protocol {other}");
                        None
                    }
                };
            }
            InfoHsr::Version(value) => version = Some(u8::from(*value)),
            InfoHsr::SeqNr(_) | InfoHsr::Other(_) => {}
            _ => {}
        }
    }
    let protocol = match protocol.unwrap_or(HsrProtocol::Hsr) {
        HsrProtocol::Hsr if version == Some(1) => HsrProtocol::Hsr2012,
        other => other,
    };
    Some(KernelHsr {
        port1_ifindex,
        port2_ifindex,
        interlink_ifindex,
        config: HsrConfig {
            port1: None,
            port2: None,
            interlink: None,
            supervision_address,
            multicast_spec: Some(multicast_spec.unwrap_or(0)),
            protocol: Some(protocol),
        },
    })
}

fn link_ip_tunnel_attributes(message: &LinkMessage) -> Option<KernelIpTunnel> {
    let mut info_kind = None;
    let mut tunnel_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            match info {
                LinkInfo::Kind(kind) => info_kind = Some(kind.clone()),
                LinkInfo::Data(InfoData::IpTunnel(nlas)) => {
                    tunnel_nlas = Some(nlas);
                }
                _ => {}
            }
        }
    }
    let tunnel_nlas = tunnel_nlas?;
    let mut base_ifindex = None;
    let mut local = None;
    let mut remote = None;
    let mut ttl = None;
    let mut tos = None;
    let mut flow_info = None;
    let mut ipv6_flags = None;
    let mut protocol = None;
    let mut pmtu_disc = None;
    let mut encap_limit = None;
    let mut fwmark = None;
    for nla in tunnel_nlas {
        match nla {
            InfoIpTunnel::Link(value) => base_ifindex = Some(*value),
            InfoIpTunnel::Local(value) => {
                local = Some(std::net::IpAddr::V4(*value));
            }
            InfoIpTunnel::Local6(value) => {
                local = Some(std::net::IpAddr::V6(*value));
            }
            InfoIpTunnel::Remote(value) => {
                remote = Some(std::net::IpAddr::V4(*value));
            }
            InfoIpTunnel::Remote6(value) => {
                remote = Some(std::net::IpAddr::V6(*value));
            }
            InfoIpTunnel::Ttl(value) => ttl = Some(*value),
            InfoIpTunnel::Tos(value) => tos = Some(*value),
            InfoIpTunnel::FlowInfo(value) => flow_info = Some(*value),
            InfoIpTunnel::Ipv6Flags(value) => ipv6_flags = Some(*value),
            InfoIpTunnel::Protocol(value) => protocol = Some(*value),
            InfoIpTunnel::PmtuDisc(value) => pmtu_disc = Some(*value),
            InfoIpTunnel::EncapLimit(value) => encap_limit = Some(*value),
            InfoIpTunnel::FwMark(value) => fwmark = Some(*value),
            _ => {}
        }
    }
    let mode = match info_kind {
        Some(InfoKind::IpIp) => IpTunnelMode::Ipip,
        Some(InfoKind::SitTun) => IpTunnelMode::Sit,
        Some(InfoKind::Ip6Tnl) => match protocol {
            Some(RtIpProtocol::Ipip) => IpTunnelMode::Ipip6,
            Some(RtIpProtocol::Ipv6) => IpTunnelMode::Ip6ip6,
            _ => return None,
        },
        _ => return None,
    };
    let mut flow_label = None;
    if mode.is_ipv6()
        && let Some(flow_info) = flow_info
    {
        flow_label = Some(flow_info & 0x000f_ffff);
        if tos.is_none() {
            let tclass = ((flow_info >> 20) & 0xff) as u8;
            if tclass != 0 {
                tos = Some(tclass);
            }
        }
    }
    let ip6tun_flags = ipv6_flags.and_then(|bits| {
        let flags = ip6_tunnel_flags_from_kernel(bits);
        (!flags.is_empty()).then_some(flags)
    });
    Some(KernelIpTunnel {
        base_ifindex,
        config: IpTunnelConfig {
            mode: Some(mode),
            base_iface: None,
            local,
            remote,
            ttl,
            tos,
            flow_label,
            ip6tun_flags,
            pmtu_disc,
            encap_limit,
            fwmark,
        },
    })
}

fn ip6_tunnel_flags_from_kernel(bits: Ip6TunnelFlags) -> Vec<Ip6TunnelFlag> {
    let mut flags = Vec::new();
    for (flag, bit) in [
        (Ip6TunnelFlag::IgnEncapLimit, Ip6TunnelFlags::IgnEncapLimit),
        (Ip6TunnelFlag::UseOrigTclass, Ip6TunnelFlags::UseOrigTclass),
        (
            Ip6TunnelFlag::UseOrigFlowlabel,
            Ip6TunnelFlags::UseOrigFlowLabel,
        ),
        (Ip6TunnelFlag::Mip6Dev, Ip6TunnelFlags::Mip6Dev),
        (Ip6TunnelFlag::RcvDscpCopy, Ip6TunnelFlags::RcvDscpCopy),
        (Ip6TunnelFlag::UseOrigFwMark, Ip6TunnelFlags::UseOrigFwMark),
        (
            Ip6TunnelFlag::AllowLocalRemote,
            Ip6TunnelFlags::AllowLocalRemote,
        ),
        (Ip6TunnelFlag::CapXmit, Ip6TunnelFlags::CapXmit),
        (Ip6TunnelFlag::CapRcv, Ip6TunnelFlags::CapRcv),
        (Ip6TunnelFlag::CapPerPacket, Ip6TunnelFlags::CapPerPacket),
    ] {
        if bits.contains(bit) {
            flags.push(flag);
        }
    }
    flags
}

fn link_bond_attributes(
    message: &LinkMessage,
) -> (Option<KernelBond>, Option<KernelBondPort>) {
    let mut bond_nlas = None;
    let mut port_nlas = None;
    for attribute in &message.attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            match info {
                LinkInfo::Data(InfoData::Bond(nlas)) => bond_nlas = Some(nlas),
                LinkInfo::PortData(InfoPortData::BondPort(nlas)) => {
                    port_nlas = Some(nlas)
                }
                _ => {}
            }
        }
    }
    let bond = bond_nlas.map(|nlas| kernel_bond_info(nlas));
    let port = port_nlas.map(|nlas| kernel_bond_port_info(nlas));
    (bond, port)
}

fn kernel_bond_info(nlas: &[InfoBond]) -> KernelBond {
    let mode = nlas.iter().find_map(|nla| match nla {
        InfoBond::Mode(value) => kernel_bond_mode(*value),
        _ => None,
    });
    let mut options = BondOptions::default();
    let mut primary_ifindex = None;
    for nla in nlas {
        match nla {
            InfoBond::Mode(_)
            | InfoBond::ActivePort(_)
            | InfoBond::AdInfo(_)
            | InfoBond::Other(_) => {}
            InfoBond::MiiMon(value) => options.miimon = Some(*value),
            InfoBond::UpDelay(value) => options.updelay = Some(*value),
            InfoBond::DownDelay(value) => options.downdelay = Some(*value),
            InfoBond::UseCarrier(value) => options.use_carrier = Some(*value),
            InfoBond::ArpInterval(value) => options.arp_interval = Some(*value),
            InfoBond::ArpIpTarget(targets) if !targets.is_empty() => {
                options.arp_ip_target = Some(
                    targets
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                );
            }
            InfoBond::ArpIpTarget(_) => {}
            InfoBond::ArpValidate(value) => {
                if !matches!(
                    mode,
                    Some(
                        BondMode::Lacp
                            | BondMode::BalanceTlb
                            | BondMode::BalanceAlb
                    )
                ) && let Some(value) = kernel_bond_arp_validate(*value)
                {
                    options.arp_validate = Some(value);
                }
            }
            InfoBond::ArpAllTargets(value) => {
                if let Some(value) = kernel_bond_arp_all_targets(*value) {
                    options.arp_all_targets = Some(value);
                }
            }
            InfoBond::Primary(value) => {
                if matches!(
                    mode,
                    Some(
                        BondMode::ActiveBackup
                            | BondMode::BalanceTlb
                            | BondMode::BalanceAlb
                    )
                ) {
                    primary_ifindex = Some(*value);
                }
            }
            InfoBond::PrimaryReselect(value) => {
                if let Some(value) = kernel_bond_primary_reselect(*value) {
                    options.primary_reselect = Some(value);
                }
            }
            InfoBond::FailOverMac(value) => {
                if mode == Some(BondMode::ActiveBackup)
                    && let Some(value) = kernel_bond_fail_over_mac(*value)
                {
                    options.fail_over_mac = Some(value);
                }
            }
            InfoBond::XmitHashPolicy(value) => {
                if matches!(
                    mode,
                    Some(
                        BondMode::BalanceXor
                            | BondMode::Lacp
                            | BondMode::BalanceTlb
                    )
                ) && let Some(value) = kernel_bond_xmit_hash_policy(*value)
                {
                    options.xmit_hash_policy = Some(value);
                }
            }
            InfoBond::ResendIgmp(value) => options.resend_igmp = Some(*value),
            InfoBond::NumPeerNotif(value) => {
                options.num_grat_arp = Some(*value);
                options.num_unsol_na = Some(*value);
            }
            InfoBond::AllPortsActive(value) => {
                if let Some(value) = kernel_bond_all_ports_active(*value) {
                    options.all_ports_active = Some(value);
                }
            }
            InfoBond::MinLinks(value) => options.min_links = Some(*value),
            InfoBond::LpInterval(value) => options.lp_interval = Some(*value),
            InfoBond::PacketsPerPort(value) => {
                if mode == Some(BondMode::BalanceRr) {
                    options.packets_per_port = Some(*value);
                }
            }
            InfoBond::AdLacpRate(value) => {
                if mode == Some(BondMode::Lacp)
                    && let Some(value) = kernel_bond_lacp_rate(*value)
                {
                    options.lacp_rate = Some(value);
                }
            }
            InfoBond::AdSelect(value) => {
                if mode == Some(BondMode::Lacp)
                    && let Some(value) = kernel_bond_ad_select(*value)
                {
                    options.ad_select = Some(value);
                }
            }
            InfoBond::AdActorSysPrio(value) => {
                if mode == Some(BondMode::Lacp) {
                    options.ad_actor_sys_prio = Some(*value);
                }
            }
            InfoBond::AdUserPortKey(value) => {
                if mode == Some(BondMode::Lacp) {
                    options.ad_user_port_key = Some(*value);
                }
            }
            InfoBond::AdActorSystem(bytes) => {
                if mode == Some(BondMode::Lacp)
                    && let Some(value) = format_mac(bytes)
                {
                    options.ad_actor_system = Some(value.to_ascii_uppercase());
                }
            }
            InfoBond::TlbDynamicLb(value) => {
                if matches!(
                    mode,
                    Some(BondMode::BalanceTlb | BondMode::BalanceAlb)
                ) {
                    options.tlb_dynamic_lb = Some(*value);
                }
            }
            InfoBond::PeerNotifDelay(value) => {
                options.peer_notif_delay = Some(*value)
            }
            InfoBond::AdLacpActive(value) => {
                if mode == Some(BondMode::Lacp) {
                    options.lacp_active = Some(*value);
                }
            }
            InfoBond::MissedMax(value) => {
                if !matches!(
                    mode,
                    Some(
                        BondMode::Lacp
                            | BondMode::BalanceTlb
                            | BondMode::BalanceAlb
                    )
                ) {
                    options.arp_missed_max = Some(*value);
                }
            }
            InfoBond::NsIp6Target(targets) if !targets.is_empty() => {
                options.ns_ip6_target = Some(targets.clone());
            }
            InfoBond::NsIp6Target(_) => {}
            _ => {}
        }
    }
    if options.miimon.unwrap_or(0) == 0 {
        if options.updelay == Some(0) {
            options.updelay = None;
        }
        if options.downdelay == Some(0) {
            options.downdelay = None;
        }
        if options.peer_notif_delay == Some(0) {
            options.peer_notif_delay = None;
        }
    }
    KernelBond {
        mode,
        options,
        primary_ifindex,
    }
}

fn kernel_bond_port_info(nlas: &[InfoBondPort]) -> KernelBondPort {
    let mut port = KernelBondPort::default();
    for nla in nlas {
        match nla {
            InfoBondPort::Prio(value) => port.priority = Some(*value),
            InfoBondPort::QueueId(value) => port.queue_id = Some(*value),
            _ => {}
        }
    }
    port
}

fn kernel_bond_mode(value: KernelBondMode) -> Option<BondMode> {
    match value {
        KernelBondMode::BalanceRr => Some(BondMode::BalanceRr),
        KernelBondMode::ActiveBackup => Some(BondMode::ActiveBackup),
        KernelBondMode::BalanceXor => Some(BondMode::BalanceXor),
        KernelBondMode::Broadcast => Some(BondMode::Broadcast),
        KernelBondMode::Ieee8023Ad => Some(BondMode::Lacp),
        KernelBondMode::BalanceTlb => Some(BondMode::BalanceTlb),
        KernelBondMode::BalanceAlb => Some(BondMode::BalanceAlb),
        _ => None,
    }
}

fn kernel_bond_ad_select(value: KernelBondAdSelect) -> Option<BondAdSelect> {
    match value {
        KernelBondAdSelect::Stable => Some(BondAdSelect::Stable),
        KernelBondAdSelect::Bandwidth => Some(BondAdSelect::Bandwidth),
        KernelBondAdSelect::Count => Some(BondAdSelect::Count),
        KernelBondAdSelect::ActorPortPrio => Some(BondAdSelect::ActorPortPrio),
        _ => None,
    }
}

fn kernel_bond_all_ports_active(
    value: KernelBondAllPortActive,
) -> Option<BondAllPortActive> {
    match value {
        KernelBondAllPortActive::Dropped => Some(BondAllPortActive::Dropped),
        KernelBondAllPortActive::Delivered => {
            Some(BondAllPortActive::Delivered)
        }
        _ => None,
    }
}

fn kernel_bond_arp_all_targets(
    value: KernelBondArpAllTargets,
) -> Option<BondArpAllTargets> {
    match value {
        KernelBondArpAllTargets::Any => Some(BondArpAllTargets::Any),
        KernelBondArpAllTargets::All => Some(BondArpAllTargets::All),
        _ => None,
    }
}

fn kernel_bond_arp_validate(
    value: KernelBondArpValidate,
) -> Option<BondArpValidate> {
    match value {
        KernelBondArpValidate::None => Some(BondArpValidate::None),
        KernelBondArpValidate::Active => Some(BondArpValidate::Active),
        KernelBondArpValidate::Backup => Some(BondArpValidate::Backup),
        KernelBondArpValidate::All => Some(BondArpValidate::All),
        KernelBondArpValidate::Filter => Some(BondArpValidate::Filter),
        KernelBondArpValidate::FilterActive => {
            Some(BondArpValidate::FilterActive)
        }
        KernelBondArpValidate::FilterBackup => {
            Some(BondArpValidate::FilterBackup)
        }
        _ => None,
    }
}

fn kernel_bond_fail_over_mac(
    value: KernelBondFailOverMac,
) -> Option<BondFailOverMac> {
    match value {
        KernelBondFailOverMac::None => Some(BondFailOverMac::None),
        KernelBondFailOverMac::Active => Some(BondFailOverMac::Active),
        KernelBondFailOverMac::Follow => Some(BondFailOverMac::Follow),
        _ => None,
    }
}

fn kernel_bond_lacp_rate(value: KernelBondLacpRate) -> Option<BondLacpRate> {
    match value {
        KernelBondLacpRate::Slow => Some(BondLacpRate::Slow),
        KernelBondLacpRate::Fast => Some(BondLacpRate::Fast),
        _ => None,
    }
}

fn kernel_bond_primary_reselect(
    value: KernelBondPrimaryReselect,
) -> Option<BondPrimaryReselect> {
    match value {
        KernelBondPrimaryReselect::Always => Some(BondPrimaryReselect::Always),
        KernelBondPrimaryReselect::Better => Some(BondPrimaryReselect::Better),
        KernelBondPrimaryReselect::Failure => {
            Some(BondPrimaryReselect::Failure)
        }
        _ => None,
    }
}

fn kernel_bond_xmit_hash_policy(
    value: KernelBondXmitHashPolicy,
) -> Option<BondXmitHashPolicy> {
    match value {
        KernelBondXmitHashPolicy::Layer2 => Some(BondXmitHashPolicy::Layer2),
        KernelBondXmitHashPolicy::Layer34 => Some(BondXmitHashPolicy::Layer34),
        KernelBondXmitHashPolicy::Layer23 => Some(BondXmitHashPolicy::Layer23),
        KernelBondXmitHashPolicy::Encap23 => Some(BondXmitHashPolicy::Encap23),
        KernelBondXmitHashPolicy::Encap34 => Some(BondXmitHashPolicy::Encap34),
        KernelBondXmitHashPolicy::VlanSrcMac => {
            Some(BondXmitHashPolicy::VlanSrcMac)
        }
        _ => None,
    }
}

fn link_name(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::IfName(name) = attribute {
            Some(name.clone())
        } else {
            None
        }
    })
}

fn link_alternative_names(message: &LinkMessage) -> Vec<String> {
    let mut names = Vec::new();
    for attribute in &message.attributes {
        if let LinkAttribute::PropList(properties) = attribute {
            for property in properties {
                if let Prop::AltIfName(name) = property {
                    names.push(name.clone());
                }
            }
        }
    }
    names
}

fn link_address(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Address(address) = attribute {
            format_mac(address)
        } else {
            None
        }
    })
}

fn link_permanent_mac(message: &LinkMessage) -> Option<String> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::PermHwaddr(address) = attribute {
            format_mac(address)
        } else {
            None
        }
    })
}

fn link_mtu(message: &LinkMessage) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Mtu(mtu) = attribute {
            Some(*mtu)
        } else {
            None
        }
    })
}

fn link_carrier(message: &LinkMessage) -> bool {
    // Match nipart: lower-up is the primary carrier signal, and running is
    // accepted for notification-less drivers that only report operstate.
    message.header.flags.contains(LinkFlags::LowerUp)
        || message.header.flags.contains(LinkFlags::Running)
        || message
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::Carrier(true)))
}

fn link_peer_ifindex(message: &LinkMessage) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Link(index) = attribute {
            Some(*index)
        } else {
            None
        }
    })
}

fn link_controller(message: &LinkMessage) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::Controller(index) = attribute {
            Some(*index)
        } else {
            None
        }
    })
}

fn link_oper_state(message: &LinkMessage) -> String {
    message
        .attributes
        .iter()
        .find_map(|attribute| {
            if let LinkAttribute::OperState(state) = attribute {
                Some(state_name(*state))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "UNKNOWN".to_owned())
}

fn find_sysfs_link(ifindex: u32) -> Option<SysfsLink> {
    find_sysfs_link_in(Path::new("/sys/class/net"), ifindex)
}

fn find_sysfs_link_in(root: &Path, ifindex: u32) -> Option<SysfsLink> {
    for _ in 0..4 {
        if let Some(link) = scan_sysfs_links(root, ifindex) {
            return Some(link);
        }
        std::thread::yield_now();
    }
    None
}

fn scan_sysfs_links(root: &Path, ifindex: u32) -> Option<SysfsLink> {
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let index = read_trimmed(&path.join("ifindex"))
            .and_then(|value| value.parse::<u32>().ok());
        if index != Some(ifindex) {
            continue;
        }
        let name = entry.file_name().to_str()?.to_owned();
        let path = fs::canonicalize(path).ok()?;
        return Some(SysfsLink { name, path });
    }
    None
}

fn link_inet6_ra_flags(message: &LinkMessage) -> (bool, bool) {
    let mut managed = false;
    let mut otherconf = false;
    for attribute in &message.attributes {
        let LinkAttribute::AfSpecUnspec(families) = attribute else {
            continue;
        };
        for family in families {
            let AfSpecUnspec::Inet6(attributes) = family else {
                continue;
            };
            for attribute in attributes {
                let AfSpecInet6::Flags(flags) = attribute else {
                    continue;
                };
                managed |= flags.contains(Inet6IfaceFlags::RaManaged);
                otherconf |= flags.contains(Inet6IfaceFlags::OtherConf);
            }
        }
    }
    (managed, otherconf)
}

fn link_kind(
    sysfs_path: Option<&Path>,
    message: &LinkMessage,
) -> Option<String> {
    if let Some(kind) = message.attributes.iter().find_map(|attribute| {
        if let LinkAttribute::LinkInfo(infos) = attribute
            && let Some(LinkInfo::Kind(kind)) =
                infos.iter().find(|info| matches!(info, LinkInfo::Kind(_)))
        {
            Some(kind.to_string())
        } else {
            None
        }
    }) {
        return Some(kind);
    }
    let uevent = fs::read_to_string(sysfs_path?.join("uevent")).ok()?;
    let value = uevent.lines().find_map(|line| {
        line.strip_prefix("DEVTYPE=")
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })?;
    Some(match value {
        "wlan" => "wifi".to_owned(),
        other => other.to_owned(),
    })
}

fn is_wifi_phy(sysfs_path: Option<&Path>) -> bool {
    sysfs_path.is_some_and(|path| path.join("phy80211").exists())
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn read_ipv4_forwarding(link_name: &str) -> Option<bool> {
    read_ipv4_forwarding_in(Path::new("/proc/sys/net/ipv4/conf"), link_name)
}

fn read_ipv4_forwarding_in(root: &Path, link_name: &str) -> Option<bool> {
    match read_trimmed(&root.join(link_name).join("forwarding"))?.as_str() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn state_name(state: State) -> String {
    state.to_string()
}

fn route_scope_name(scope: RouteScope) -> String {
    scope.to_string()
}

fn route_type_name(kind: RouteType) -> String {
    match u8::from(kind) {
        0 => "unspec",
        1 => "unicast",
        2 => "local",
        3 => "broadcast",
        4 => "anycast",
        5 => "multicast",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        9 => "throw",
        10 => "nat",
        11 => "external_resolve",
        _ => return format!("other_{}", u8::from(kind)),
    }
    .to_owned()
}

fn rule_action_name(action: RuleAction) -> String {
    match u8::from(action) {
        0 => "unspec",
        1 => "to_table",
        2 => "goto",
        3 => "nop",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        _ => return format!("other_{}", u8::from(action)),
    }
    .to_owned()
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    }
}

fn netlink_error(operation: &str, error: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!("{operation} failed: {error}"),
        zyri::Retryability::AfterDelay,
    )
    .with_cause(ErrorCause::new(error.to_string()).with_code("netlink"))
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_dump.rs"]
mod tests;
