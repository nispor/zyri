// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use rtnetlink::packet_route::link::{
    AfSpecInet6, AfSpecUnspec, BondAdSelect as KernelBondAdSelect,
    BondAllPortActive as KernelBondAllPortActive,
    BondArpAllTargets as KernelBondArpAllTargets,
    BondArpValidate as KernelBondArpValidate,
    BondFailOverMac as KernelBondFailOverMac,
    BondLacpRate as KernelBondLacpRate, BondMode as KernelBondMode,
    BondPrimaryReselect as KernelBondPrimaryReselect,
    BondXmitHashPolicy as KernelBondXmitHashPolicy, Inet6IfaceFlags, InfoBond,
    InfoBondPort, InfoData, InfoHsr, InfoPortData, LinkAttribute, LinkInfo,
    LinkMessage,
};
use zyri::{HIDE_SECRET_STR, IpFamily, RouteType};

use super::{
    KernelAddress, KernelRoute, find_sysfs_link_in, ipv6_from_kernel,
    is_wifi_phy, link_inet6_ra_flags, link_peer_ifindex, route_from_kernel,
    wireguard_observation_from_parsed,
};

#[test]
fn link_peer_ifindex_reads_the_peer_attribute() {
    let mut message = LinkMessage::default();
    assert_eq!(link_peer_ifindex(&message), None);
    message.attributes.push(LinkAttribute::Link(7));
    assert_eq!(link_peer_ifindex(&message), Some(7));
}

#[test]
fn ipv6_dynamic_detection_ignores_ipv4_addresses() {
    let ipv4 = KernelAddress {
        ifindex: 7,
        family: IpFamily::Ipv4,
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        prefix_len: 24,
        preferred_lifetime_seconds: Some(3600),
        valid_lifetime_seconds: Some(3600),
    };
    let ipv6 = KernelAddress {
        ifindex: 7,
        family: IpFamily::Ipv6,
        address: IpAddr::V6("2001:db8::1".parse().expect("IPv6")),
        prefix_len: 64,
        preferred_lifetime_seconds: Some(u32::MAX),
        valid_lifetime_seconds: Some(u32::MAX),
    };
    let config = ipv6_from_kernel(&[&ipv4, &ipv6]);
    assert_eq!(config.enabled, Some(true));
    assert_eq!(config.dhcp, None);
    assert_eq!(config.autoconf, None);
}

#[test]
fn route_protocol_names_match_netlink_display() {
    let route = |protocol: &str| KernelRoute {
        family: IpFamily::Ipv4,
        destination: None,
        gateway: None,
        source: None,
        output_ifindex: None,
        protocol: protocol.to_owned(),
        scope: "universe".to_owned(),
        kind: "blackhole".to_owned(),
        table: 254,
        priority: None,
        weight: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
    };
    let links = Vec::new();
    assert_eq!(
        route_from_kernel(&route("multicast_daemon"), &links)
            .expect("mrouted route")
            .route_type,
        Some(RouteType::Blackhole)
    );
    assert_eq!(
        route_from_kernel(&route("keepalived_daemon"), &links)
            .expect("keepalived route")
            .route_type,
        Some(RouteType::Blackhole)
    );
    assert!(route_from_kernel(&route("mrouted"), &links).is_none());
}

#[test]
fn inet6_iface_flags_expose_ra_managed_and_otherconf() {
    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(
            Inet6IfaceFlags::RaManaged | Inet6IfaceFlags::OtherConf,
        )]),
    ]));

    assert_eq!(link_inet6_ra_flags(&message), (true, true));

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(Inet6IfaceFlags::Ready)]),
    ]));
    assert_eq!(link_inet6_ra_flags(&message), (false, false));
}

#[test]
fn wireguard_observation_reports_runtime_state_and_hides_keys() {
    let mut peer = nl_wireguard::WireguardPeerParsed::default();
    peer.endpoint = Some("198.51.100.20:51820".parse().expect("endpoint"));
    peer.public_key = Some("peer-public-key".to_owned());
    peer.preshared_key = Some("peer-preshared-key".to_owned());
    peer.persistent_keepalive = Some(25);
    peer.rx_bytes = Some(1024);
    peer.tx_bytes = Some(2048);
    peer.protocol_version = Some(1);
    peer.allowed_ips = Some(vec![
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
            flags: None,
        },
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
            flags: None,
        },
    ]);

    let mut parsed = nl_wireguard::WireguardParsed::default();
    parsed.public_key = Some("device-public-key".to_owned());
    parsed.private_key = Some("device-private-key".to_owned());
    parsed.listen_port = Some(51820);
    parsed.fwmark = Some(7);
    parsed.peers = Some(vec![peer]);

    let config =
        wireguard_observation_from_parsed(parsed).expect("WireGuard config");

    assert_eq!(config.public_key.as_deref(), Some("device-public-key"));
    assert_eq!(config.private_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(config.listen_port, Some(51820));
    assert_eq!(config.fwmark, Some(7));
    let peers = config.peers.expect("peers");
    assert_eq!(peers.len(), 1);
    let peer = &peers[0];
    assert_eq!(peer.public_key, "peer-public-key");
    assert_eq!(peer.preshared_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(
        peer.endpoint,
        Some("198.51.100.20:51820".parse().expect("endpoint"))
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(2048));
    assert_eq!(peer.protocol_version, Some(1));
    let allowed_ips = peer.allowed_ips.as_ref().expect("allowed IPs");
    assert_eq!(allowed_ips.len(), 2);
    assert_eq!(
        allowed_ips[0],
        zyri::WireguardIpAddress {
            ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
        }
    );
    assert_eq!(
        allowed_ips[1],
        zyri::WireguardIpAddress {
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
        }
    );
}

#[test]
fn ipv4_forwarding_sysctl_is_read_from_the_interface_directory() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-observer-forwarding-{}-{nonce}",
        std::process::id()
    ));
    let link = root.join("eth0");
    fs::create_dir_all(&link).expect("create fake forwarding sysctl");
    fs::write(link.join("forwarding"), "1\n").expect("write forwarding 1");
    assert_eq!(super::read_ipv4_forwarding_in(&root, "eth0"), Some(true));
    fs::write(link.join("forwarding"), "0\n").expect("write forwarding 0");
    assert_eq!(super::read_ipv4_forwarding_in(&root, "eth0"), Some(false));
    fs::write(link.join("forwarding"), "2\n").expect("write invalid value");
    assert_eq!(super::read_ipv4_forwarding_in(&root, "eth0"), None);
    assert_eq!(super::read_ipv4_forwarding_in(&root, "missing"), None);
    fs::remove_dir_all(&root).expect("remove fake forwarding sysctl");
}

#[test]
fn sysfs_link_lookup_follows_the_ifindex_across_a_rename() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-observer-sysfs-{}-{nonce}",
        std::process::id()
    ));
    let old = root.join("wlp194s0");
    fs::create_dir_all(old.join("phy80211")).expect("create fake sysfs link");
    fs::write(old.join("ifindex"), "3\n").expect("write ifindex");

    let found = find_sysfs_link_in(&root, 3).expect("lookup by ifindex");
    assert_eq!(found.name, "wlp194s0");
    assert!(is_wifi_phy(Some(&found.path)));

    let renamed = root.join("wlan0");
    fs::rename(&old, &renamed).expect("rename fake sysfs link");
    let found = find_sysfs_link_in(&root, 3).expect("lookup after rename");
    assert_eq!(found.name, "wlan0");
    assert_eq!(
        found.path.file_name().and_then(|name| name.to_str()),
        Some("wlan0")
    );
    assert!(is_wifi_phy(Some(&found.path)));

    fs::remove_dir_all(&root).expect("remove fake sysfs root");
}

#[test]
fn route_metrics_and_multipath_are_flattened() {
    use std::collections::HashMap;

    use rtnetlink::packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteMetric,
        RouteMetricLock, RouteNextHop, RouteNextHopAttribute,
        RouteNextHopFlags, RouteProtocol, RouteScope, RouteType,
    };

    use super::normalize_routes;

    let links =
        HashMap::from([(2, "dummy0".to_owned()), (3, "dummy1".to_owned())]);
    let mut warnings = Vec::new();

    let mut message = RouteMessage::default();
    message.header.address_family =
        rtnetlink::packet_route::AddressFamily::Inet;
    message.header.protocol = RouteProtocol::Static;
    message.header.scope = RouteScope::Universe;
    message.header.kind = RouteType::Unicast;
    message.header.destination_prefix_length = 24;
    message.attributes = vec![
        RouteAttribute::Destination(RouteAddress::from(Ipv4Addr::new(
            198, 51, 100, 0,
        ))),
        RouteAttribute::Oif(2),
        RouteAttribute::Priority(100),
        RouteAttribute::Metrics(vec![
            RouteMetric::Lock(RouteMetricLock::Cwnd),
            RouteMetric::Cwnd(20),
            RouteMetric::InitCwnd(10),
            RouteMetric::InitRwnd(30),
            RouteMetric::Mtu(1400),
            RouteMetric::QuickAck(1),
            RouteMetric::AdvMss(1360),
        ]),
    ];
    let routes = normalize_routes(&message, &links, &mut warnings);
    assert_eq!(routes.len(), 1);
    let route = &routes[0];
    assert_eq!(route.cwnd, Some(20));
    assert_eq!(route.initcwnd, Some(10));
    assert_eq!(route.initrwnd, Some(30));
    assert_eq!(route.mtu, Some(1400));
    assert_eq!(route.quickack, Some(true));
    assert_eq!(route.advmss, Some(1360));

    let mut multipath = RouteMessage::default();
    multipath.header.address_family =
        rtnetlink::packet_route::AddressFamily::Inet;
    multipath.header.protocol = RouteProtocol::Static;
    multipath.header.scope = RouteScope::Universe;
    multipath.header.kind = RouteType::Unicast;
    multipath.header.destination_prefix_length = 24;
    let next_hop = |ifindex, address, hops| {
        let mut next_hop = RouteNextHop::default();
        next_hop.flags = RouteNextHopFlags::default();
        next_hop.hops = hops;
        next_hop.interface_index = ifindex;
        next_hop.attributes =
            vec![RouteNextHopAttribute::Gateway(RouteAddress::from(address))];
        next_hop
    };
    multipath.attributes = vec![
        RouteAttribute::Destination(RouteAddress::from(Ipv4Addr::new(
            198, 51, 100, 0,
        ))),
        RouteAttribute::Priority(100),
        RouteAttribute::MultiPath(vec![
            next_hop(2, Ipv4Addr::new(192, 0, 2, 1), 1),
            next_hop(3, Ipv4Addr::new(192, 0, 2, 2), 3),
        ]),
    ];
    let routes = normalize_routes(&multipath, &links, &mut warnings);
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].output_ifindex, Some(2));
    assert_eq!(
        routes[0].gateway,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(routes[0].weight, Some(2));
    assert_eq!(routes[1].output_ifindex, Some(3));
    assert_eq!(
        routes[1].gateway,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(routes[1].weight, Some(4));
}

#[test]
fn bond_observation_reads_lacp_and_arp_options() {
    use super::link_bond_attributes;

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Bond(vec![
                InfoBond::Mode(KernelBondMode::Ieee8023Ad),
                InfoBond::MiiMon(100),
                InfoBond::UpDelay(200),
                InfoBond::DownDelay(300),
                InfoBond::PeerNotifDelay(100),
                InfoBond::UseCarrier(true),
                InfoBond::ArpInterval(0),
                InfoBond::ArpValidate(KernelBondArpValidate::Active),
                InfoBond::ArpAllTargets(KernelBondArpAllTargets::All),
                InfoBond::PrimaryReselect(KernelBondPrimaryReselect::Better),
                InfoBond::FailOverMac(KernelBondFailOverMac::Active),
                InfoBond::XmitHashPolicy(KernelBondXmitHashPolicy::Layer34),
                InfoBond::ResendIgmp(4),
                InfoBond::NumPeerNotif(2),
                InfoBond::AllPortsActive(KernelBondAllPortActive::Delivered),
                InfoBond::MinLinks(1),
                InfoBond::LpInterval(2),
                InfoBond::PacketsPerPort(3),
                InfoBond::AdLacpActive(true),
                InfoBond::AdLacpRate(KernelBondLacpRate::Fast),
                InfoBond::AdSelect(KernelBondAdSelect::ActorPortPrio),
                InfoBond::AdActorSysPrio(100),
                InfoBond::AdUserPortKey(5),
                InfoBond::AdActorSystem([2, 0, 0, 0, 0, 1]),
                InfoBond::TlbDynamicLb(false),
                InfoBond::MissedMax(2),
                InfoBond::NsIp6Target(vec![
                    "fd00::1".parse().expect("IPv6 target"),
                ]),
            ]),
        )]));
    let (bond, port) = link_bond_attributes(&message);
    assert!(port.is_none());
    let bond = bond.expect("bond observation");
    assert_eq!(bond.mode, Some(zyri::BondMode::Lacp));
    assert_eq!(bond.primary_ifindex, None);
    let options = &bond.options;
    assert_eq!(options.miimon, Some(100));
    assert_eq!(options.updelay, Some(200));
    assert_eq!(options.downdelay, Some(300));
    assert_eq!(options.peer_notif_delay, Some(100));
    assert_eq!(options.use_carrier, Some(true));
    assert_eq!(options.arp_interval, Some(0));
    assert_eq!(options.arp_validate, None);
    assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::All));
    assert_eq!(
        options.primary_reselect,
        Some(zyri::BondPrimaryReselect::Better)
    );
    assert_eq!(options.fail_over_mac, None);
    assert_eq!(
        options.xmit_hash_policy,
        Some(zyri::BondXmitHashPolicy::Layer34)
    );
    assert_eq!(options.resend_igmp, Some(4));
    assert_eq!(options.num_grat_arp, Some(2));
    assert_eq!(options.num_unsol_na, Some(2));
    assert_eq!(
        options.all_ports_active,
        Some(zyri::BondAllPortActive::Delivered)
    );
    assert_eq!(options.min_links, Some(1));
    assert_eq!(options.lp_interval, Some(2));
    assert_eq!(options.packets_per_port, None);
    assert_eq!(options.lacp_active, Some(true));
    assert_eq!(options.lacp_rate, Some(zyri::BondLacpRate::Fast));
    assert_eq!(options.ad_select, Some(zyri::BondAdSelect::ActorPortPrio));
    assert_eq!(options.ad_actor_sys_prio, Some(100));
    assert_eq!(options.ad_user_port_key, Some(5));
    assert_eq!(
        options.ad_actor_system.as_deref(),
        Some("02:00:00:00:00:01")
    );
    assert_eq!(options.tlb_dynamic_lb, None);
    assert_eq!(options.arp_missed_max, None);
    assert_eq!(
        options.ns_ip6_target.as_deref(),
        Some(["fd00::1".parse().expect("IPv6 target")].as_slice())
    );

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Data(InfoData::Bond(vec![
            InfoBond::Mode(KernelBondMode::ActiveBackup),
            InfoBond::MiiMon(0),
            InfoBond::UpDelay(0),
            InfoBond::DownDelay(0),
            InfoBond::PeerNotifDelay(0),
            InfoBond::ArpInterval(100),
            InfoBond::ArpIpTarget(vec![
                "192.0.2.1".parse().expect("IPv4 target"),
                "192.0.2.2".parse().expect("IPv4 target"),
            ]),
            InfoBond::ArpValidate(KernelBondArpValidate::FilterActive),
            InfoBond::ArpAllTargets(KernelBondArpAllTargets::All),
            InfoBond::MissedMax(5),
            InfoBond::FailOverMac(KernelBondFailOverMac::Follow),
            InfoBond::Primary(7),
            InfoBond::PrimaryReselect(KernelBondPrimaryReselect::Failure),
        ])),
        LinkInfo::PortData(InfoPortData::BondPort(vec![
            InfoBondPort::Prio(-5),
            InfoBondPort::QueueId(3),
        ])),
    ]));
    let (bond, port) = link_bond_attributes(&message);
    let bond = bond.expect("active-backup observation");
    assert_eq!(bond.mode, Some(zyri::BondMode::ActiveBackup));
    assert_eq!(bond.primary_ifindex, Some(7));
    let options = &bond.options;
    assert_eq!(options.miimon, Some(0));
    assert_eq!(options.updelay, None);
    assert_eq!(options.downdelay, None);
    assert_eq!(options.peer_notif_delay, None);
    assert_eq!(options.arp_interval, Some(100));
    assert_eq!(
        options.arp_ip_target.as_deref(),
        Some("192.0.2.1,192.0.2.2")
    );
    assert_eq!(
        options.arp_validate,
        Some(zyri::BondArpValidate::FilterActive)
    );
    assert_eq!(options.arp_missed_max, Some(5));
    assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::Follow));
    assert_eq!(
        options.primary_reselect,
        Some(zyri::BondPrimaryReselect::Failure)
    );
    let port = port.expect("bond port observation");
    assert_eq!(port.priority, Some(-5));
    assert_eq!(port.queue_id, Some(3));
}

#[test]
fn bridge_observation_covers_documented_options_and_port_parameters() {
    use rtnetlink::packet_route::link::{
        BridgeGroupFwdMask, BridgeMulticastRouterType as KernelBridgeRouter,
        BridgeStpState as KernelBridgeStpState, InfoBridge, InfoBridgePort,
        VlanProtocol as KernelVlanProtocol,
    };

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Data(InfoData::Bridge(vec![
            InfoBridge::GroupAddr([1, 0x80, 0xc2, 0, 0, 5]),
            InfoBridge::GroupFwdMask(BridgeGroupFwdMask::from_bits_retain(
                0x08,
            )),
            InfoBridge::MulticastHashMax(256),
            InfoBridge::AgeingTime(100000),
            InfoBridge::StpState(KernelBridgeStpState::KernelStp),
            InfoBridge::ForwardDelay(3000),
            InfoBridge::HelloTime(400),
            InfoBridge::MaxAge(4000),
            InfoBridge::Priority(10000),
            InfoBridge::VlanFiltering(true),
            InfoBridge::VlanDefaultPvid(2),
            InfoBridge::VlanProtocol(KernelVlanProtocol::Ieee8021Ad),
            InfoBridge::MulticastLastMemberCount(10),
            InfoBridge::MulticastLastMemberInterval(200),
            InfoBridge::MulticastMembershipInterval(30000),
            InfoBridge::MulticastQuerier(true),
            InfoBridge::MulticastQuerierInterval(26500),
            InfoBridge::MulticastQueryInterval(12800),
            InfoBridge::MulticastQueryResponseInterval(2000),
            InfoBridge::MulticastQueryUseIfaddr(true),
            InfoBridge::MulticastRouter(KernelBridgeRouter::Permanent),
            InfoBridge::MulticastSnooping(true),
            InfoBridge::MulticastStartupQueryCount(4),
            InfoBridge::MulticastStartupQueryInterval(4000),
        ])),
        LinkInfo::PortData(InfoPortData::BridgePort(vec![
            InfoBridgePort::Priority(20),
            InfoBridgePort::Cost(200),
            InfoBridgePort::HairpinMode(true),
        ])),
    ]));
    let (bridge, port) = super::link_bridge_attributes(&message, 100);
    let options = bridge.expect("bridge observation").options;
    assert_eq!(options.group_addr.as_deref(), Some("01:80:C2:00:00:05"));
    assert_eq!(options.group_fwd_mask, Some(0x08));
    assert_eq!(options.hash_max, Some(256));
    assert_eq!(options.mac_ageing_time, Some(1000));
    assert_eq!(options.multicast_last_member_count, Some(10));
    assert_eq!(options.multicast_last_member_interval, Some(200));
    assert_eq!(options.multicast_membership_interval, Some(30000));
    assert_eq!(options.multicast_querier, Some(true));
    assert_eq!(options.multicast_querier_interval, Some(26500));
    assert_eq!(options.multicast_query_interval, Some(12800));
    assert_eq!(options.multicast_query_response_interval, Some(2000));
    assert_eq!(options.multicast_query_use_ifaddr, Some(true));
    assert_eq!(
        options.multicast_router,
        Some(zyri::LinuxBridgeMulticastRouterType::Enabled)
    );
    assert_eq!(options.multicast_snooping, Some(true));
    assert_eq!(options.multicast_startup_query_count, Some(4));
    assert_eq!(options.multicast_startup_query_interval, Some(4000));
    assert_eq!(options.vlan_filtering, Some(true));
    assert_eq!(options.vlan_default_pvid, Some(2));
    assert_eq!(options.vlan_protocol, Some(zyri::VlanProtocol::Ieee8021Ad));
    let stp = options.stp.expect("stp observation");
    assert_eq!(stp.enabled, Some(true));
    assert_eq!(stp.forward_delay, Some(30));
    assert_eq!(stp.hello_time, Some(4));
    assert_eq!(stp.max_age, Some(40));
    assert_eq!(stp.priority, Some(10000));

    let port = port.expect("bridge port observation");
    assert_eq!(port.hairpin_mode, Some(true));
    assert_eq!(port.path_cost, Some(200));
    assert_eq!(port.priority, Some(20));
}

#[test]
fn bridge_vlan_observation_parses_access_trunk_and_ranges() {
    use rtnetlink::packet_route::link::{
        AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags,
    };
    use zyri::{
        LinuxBridgeVlanMode, LinuxBridgeVlanRange, LinuxBridgeVlanTrunkTag,
    };

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecBridge(vec![
        AfSpecBridge::VlanInfo(BridgeVlanInfo::new(
            BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
            100,
        )),
    ]));
    let entries = super::parse_link_bridge_vlans(&message);
    let vlan = super::parse_bridge_vlan_config(&entries, Some(1))
        .expect("access VLAN");
    assert_eq!(vlan.mode, Some(LinuxBridgeVlanMode::Access));
    assert_eq!(vlan.tag, Some(100));
    assert_eq!(vlan.trunk_tags, None);

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecBridge(vec![
        AfSpecBridge::VlanInfo(BridgeVlanInfo::new(
            BridgeVlanInfoFlags::RangeBegin,
            200,
        )),
        AfSpecBridge::VlanInfo(BridgeVlanInfo::new(
            BridgeVlanInfoFlags::RangeEnd,
            300,
        )),
    ]));
    let entries = super::parse_link_bridge_vlans(&message);
    assert_eq!(
        entries,
        vec![super::KernelBridgeVlan {
            vid_start: 200,
            vid_end: 300,
            pvid: false,
            untagged: false,
        }]
    );
    let vlan = super::parse_bridge_vlan_config(&entries, Some(1))
        .expect("trunk range VLAN");
    assert_eq!(vlan.mode, Some(LinuxBridgeVlanMode::Trunk));
    assert_eq!(vlan.enable_native, Some(false));
    assert_eq!(vlan.tag, None);
    assert_eq!(
        vlan.trunk_tags,
        Some(vec![LinuxBridgeVlanTrunkTag::IdRange(
            LinuxBridgeVlanRange { min: 200, max: 300 }
        )])
    );

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecBridge(vec![
        AfSpecBridge::VlanInfo(BridgeVlanInfo::new(
            BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
            1,
        )),
    ]));
    let entries = super::parse_link_bridge_vlans(&message);
    assert_eq!(super::parse_bridge_vlan_config(&entries, Some(1)), None);
}

#[test]
fn vlan_observation_covers_documented_options() {
    use rtnetlink::packet_route::link::{
        InfoData, InfoVlan, InfoVlanFlags, LinkAttribute, LinkInfo,
        LinkMessage, VlanFlags, VlanProtocol as KernelVlanProtocol,
        VlanQosMapping as KernelVlanQosMapping, VlanQosMappingEntry,
    };

    let flags =
        VlanFlags::Gvrp | VlanFlags::LooseBinding | VlanFlags::BridgeBinding;
    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::Link(7));
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Vlan(vec![
                InfoVlan::Id(100),
                InfoVlan::Protocol(KernelVlanProtocol::Ieee8021Ad),
                InfoVlan::Flags(InfoVlanFlags::new(
                    flags,
                    VlanFlags::from_bits_retain(u32::MAX),
                )),
                InfoVlan::IngressQos(vec![
                    KernelVlanQosMapping::Mapping(VlanQosMappingEntry::new(
                        3, 5,
                    )),
                    KernelVlanQosMapping::Mapping(VlanQosMappingEntry::new(
                        2, 4,
                    )),
                ]),
                InfoVlan::EgressQos(vec![
                    KernelVlanQosMapping::Mapping(VlanQosMappingEntry::new(
                        3, 6,
                    )),
                    KernelVlanQosMapping::Mapping(VlanQosMappingEntry::new(
                        1, 2,
                    )),
                ]),
            ]),
        )]));
    let observed =
        super::link_vlan_attributes(&message).expect("VLAN observation");
    assert_eq!(observed.base_ifindex, Some(7));
    let config = observed.config;
    assert_eq!(config.id, Some(100));
    assert_eq!(config.protocol, Some(zyri::VlanProtocol::Ieee8021Ad));
    assert_eq!(
        config.registration_protocol,
        Some(zyri::VlanRegistrationProtocol::Gvrp)
    );
    assert_eq!(config.reorder_headers, Some(false));
    assert_eq!(config.loose_binding, Some(true));
    assert_eq!(config.bridge_binding, Some(true));
    assert_eq!(
        config.ingress_qos_map,
        Some(vec![
            zyri::VlanQosMapping { from: 2, to: 4 },
            zyri::VlanQosMapping { from: 3, to: 5 },
        ])
    );
    assert_eq!(
        config.egress_qos_map,
        Some(vec![
            zyri::VlanQosMapping { from: 1, to: 2 },
            zyri::VlanQosMapping { from: 3, to: 6 },
        ])
    );

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Vlan(vec![
                InfoVlan::Id(10),
                InfoVlan::Protocol(KernelVlanProtocol::Ieee8021Q),
            ]),
        )]));
    let observed = super::link_vlan_attributes(&message).expect("default VLAN");
    let config = observed.config;
    assert_eq!(config.reorder_headers, Some(false));
    assert_eq!(config.loose_binding, Some(false));
    assert_eq!(config.bridge_binding, Some(false));
    assert_eq!(
        config.registration_protocol,
        Some(zyri::VlanRegistrationProtocol::None)
    );
    assert_eq!(config.ingress_qos_map, None);
    assert_eq!(config.egress_qos_map, None);
}

#[test]
fn vxlan_observation_covers_documented_options() {
    use rtnetlink::packet_route::link::{
        InfoData, InfoVxlan, LinkAttribute, LinkInfo, LinkMessage,
        VxlanPortRange,
    };

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Vxlan(vec![
                InfoVxlan::Id(100),
                InfoVxlan::Link(7),
                InfoVxlan::Group("198.51.100.10".parse().expect("remote")),
                InfoVxlan::Local("192.0.2.10".parse().expect("local")),
                InfoVxlan::Port(4789),
                InfoVxlan::Learning(false),
                InfoVxlan::Ttl(16),
                InfoVxlan::Tos(24),
                InfoVxlan::Ageing(300),
                InfoVxlan::Limit(512),
                InfoVxlan::PortRange(VxlanPortRange::new(1000, 2000)),
                InfoVxlan::Proxy(true),
                InfoVxlan::Rsc(true),
                InfoVxlan::L2Miss(true),
                InfoVxlan::L3Miss(true),
                InfoVxlan::CollectMetadata(true),
                InfoVxlan::UdpCsum(true),
                InfoVxlan::UdpZeroCsumTx(true),
                InfoVxlan::UdpZeroCsumRx(true),
                InfoVxlan::RemCsumTx(true),
                InfoVxlan::RemCsumRx(true),
                InfoVxlan::Gbp,
                InfoVxlan::Gpe,
                InfoVxlan::RemCsumNoPartial,
                InfoVxlan::Label(12345),
                InfoVxlan::TtlInheritInfo(true),
            ]),
        )]));
    let observed =
        super::link_vxlan_attributes(&message).expect("VXLAN observation");
    assert_eq!(observed.base_ifindex, Some(7));
    let config = observed.config;
    assert_eq!(config.id, Some(100));
    assert_eq!(
        config.remote,
        Some("198.51.100.10".parse().expect("remote"))
    );
    assert_eq!(config.local, Some("192.0.2.10".parse().expect("local")));
    assert_eq!(config.destination_port, Some(4789));
    assert_eq!(config.learning, Some(false));
    assert_eq!(config.ttl, Some(16));
    assert_eq!(config.tos, Some(24));
    assert_eq!(config.ageing, Some(300));
    assert_eq!(config.max_address, Some(512));
    assert_eq!(config.src_port_min, Some(1000));
    assert_eq!(config.src_port_max, Some(2000));
    assert_eq!(config.proxy, Some(true));
    assert_eq!(config.rsc, Some(true));
    assert_eq!(config.l2miss, Some(true));
    assert_eq!(config.l3miss, Some(true));
    assert_eq!(config.collect_metadata, Some(true));
    assert_eq!(config.udp_check_sum, Some(true));
    assert_eq!(config.udp6_zero_check_sum_tx, Some(true));
    assert_eq!(config.udp6_zero_check_sum_rx, Some(true));
    assert_eq!(config.remote_check_sum_tx, Some(true));
    assert_eq!(config.remote_check_sum_rx, Some(true));
    assert_eq!(config.gbp, Some(true));
    assert_eq!(config.gpe, Some(true));
    assert_eq!(config.remote_check_sum_no_partial, Some(true));
    assert_eq!(config.label, Some(12345));
    assert_eq!(config.ttl_inherit, Some(true));

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Vxlan(vec![
                InfoVxlan::Id(10),
                InfoVxlan::Link(8),
                InfoVxlan::Port(4789),
                InfoVxlan::Learning(true),
            ]),
        )]));
    let observed =
        super::link_vxlan_attributes(&message).expect("minimal VXLAN");
    assert_eq!(observed.base_ifindex, Some(8));
    let config = observed.config;
    assert_eq!(config.id, Some(10));
    assert_eq!(config.destination_port, Some(4789));
    assert_eq!(config.learning, Some(true));
    assert_eq!(config.gbp, Some(false));
    assert_eq!(config.gpe, Some(false));
    assert_eq!(config.remote_check_sum_no_partial, Some(false));
    assert_eq!(config.ttl_inherit, Some(false));
    assert_eq!(config.ttl, None);
    assert_eq!(config.tos, None);
}

#[test]
fn hsr_observation_reads_ports_protocol_version_and_supervision() {
    use rtnetlink::packet_route::link::{
        HsrProtocol as KernelHsrProtocol, HsrVersion as KernelHsrVersion,
    };

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Hsr(vec![
                InfoHsr::Port1(11),
                InfoHsr::Port2(12),
                InfoHsr::Interlink(13),
                InfoHsr::SupervisionAddr([1, 0x15, 0x4e, 0, 1, 0x28]),
                InfoHsr::Version(KernelHsrVersion::V1),
                InfoHsr::Protocol(KernelHsrProtocol::Hsr),
            ]),
        )]));
    let observed =
        super::link_hsr_attributes(&message).expect("HSR observation");
    assert_eq!(observed.port1_ifindex, Some(11));
    assert_eq!(observed.port2_ifindex, Some(12));
    assert_eq!(observed.interlink_ifindex, Some(13));
    assert_eq!(
        observed.config.supervision_address.as_deref(),
        Some("01:15:4E:00:01:28")
    );
    assert_eq!(observed.config.multicast_spec, Some(0x28));
    assert_eq!(observed.config.protocol, Some(zyri::HsrProtocol::Hsr2012));

    let mut prp_message = LinkMessage::default();
    prp_message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Hsr(vec![
                InfoHsr::Port1(21),
                InfoHsr::Port2(22),
                InfoHsr::Protocol(KernelHsrProtocol::Prp),
                InfoHsr::MulticastSpec(40),
            ]),
        )]));
    let prp =
        super::link_hsr_attributes(&prp_message).expect("PRP observation");
    assert_eq!(prp.config.protocol, Some(zyri::HsrProtocol::Prp));
    assert_eq!(prp.config.multicast_spec, Some(40));
    assert_eq!(prp.config.supervision_address, None);

    let mut hsr_2010_message = LinkMessage::default();
    hsr_2010_message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Hsr(vec![
                InfoHsr::Port1(31),
                InfoHsr::Port2(32),
                InfoHsr::Protocol(KernelHsrProtocol::Hsr),
                InfoHsr::Version(KernelHsrVersion::V0),
            ]),
        )]));
    let hsr_2010 = super::link_hsr_attributes(&hsr_2010_message)
        .expect("HSR 2010 observation");
    assert_eq!(hsr_2010.config.protocol, Some(zyri::HsrProtocol::Hsr));
}

#[test]
fn route_rule_observation_preserves_actions_and_prefix_suppression() {
    let kernel_rule = |action: &str| super::KernelRule {
        family: zyri::IpFamily::Ipv4,
        source: Some(
            zyri::IpPrefix::new("192.0.2.0".parse().expect("source"), 24)
                .expect("prefix"),
        ),
        destination: None,
        priority: Some(100),
        table: 254,
        iifname: None,
        fwmark: Some(16),
        fwmask: Some(u32::MAX),
        suppress_prefix_length: Some(24),
        action: action.to_owned(),
    };
    let table =
        super::rule_from_kernel(&kernel_rule("to_table")).expect("table rule");
    assert_eq!(table.action, None);
    assert_eq!(table.table_id, Some(254));
    assert_eq!(table.fwmark, Some(16));
    assert_eq!(table.fwmask, None);
    assert_eq!(table.suppress_prefix_length, Some(24));
    assert_eq!(table.source.as_deref(), Some("192.0.2.0/24"));

    for (name, expected) in [
        ("blackhole", zyri::RouteRuleAction::Blackhole),
        ("unreachable", zyri::RouteRuleAction::Unreachable),
        ("prohibit", zyri::RouteRuleAction::Prohibit),
    ] {
        let observed =
            super::rule_from_kernel(&kernel_rule(name)).expect("action rule");
        assert_eq!(observed.action, Some(expected));
        assert_eq!(observed.table_id, None);
    }

    assert!(super::rule_from_kernel(&kernel_rule("goto")).is_none());
}

#[test]
fn ip_tunnel_observation_reads_mode_endpoints_and_options() {
    use rtnetlink::packet_route::{
        IpProtocol,
        link::{
            InfoData, InfoIpTunnel, InfoKind, Ip6TunnelFlags, LinkAttribute,
            LinkInfo, LinkMessage,
        },
    };

    let mut ipip_message = LinkMessage::default();
    ipip_message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::IpIp),
        LinkInfo::Data(InfoData::IpTunnel(vec![
            InfoIpTunnel::Link(7),
            InfoIpTunnel::Local(Ipv4Addr::new(192, 0, 2, 1)),
            InfoIpTunnel::Remote(Ipv4Addr::new(192, 0, 2, 2)),
            InfoIpTunnel::Ttl(42),
            InfoIpTunnel::Tos(22),
            InfoIpTunnel::PmtuDisc(true),
            InfoIpTunnel::FwMark(7),
        ])),
    ]));
    let observed =
        super::link_ip_tunnel_attributes(&ipip_message).expect("IPIP");
    assert_eq!(observed.base_ifindex, Some(7));
    let config = observed.config;
    assert_eq!(config.mode, Some(zyri::IpTunnelMode::Ipip));
    assert_eq!(
        config.local,
        Some("192.0.2.1".parse().expect("local address"))
    );
    assert_eq!(
        config.remote,
        Some("192.0.2.2".parse().expect("remote address"))
    );
    assert_eq!(config.ttl, Some(42));
    assert_eq!(config.tos, Some(22));
    assert_eq!(config.pmtu_disc, Some(true));
    assert_eq!(config.fwmark, Some(7));

    let mut sit_message = LinkMessage::default();
    sit_message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::SitTun),
        LinkInfo::Data(InfoData::IpTunnel(vec![
            InfoIpTunnel::Local(Ipv4Addr::new(192, 0, 2, 3)),
            InfoIpTunnel::Remote(Ipv4Addr::new(192, 0, 2, 4)),
            InfoIpTunnel::Ttl(12),
            InfoIpTunnel::Tos(16),
            InfoIpTunnel::PmtuDisc(false),
        ])),
    ]));
    let observed = super::link_ip_tunnel_attributes(&sit_message).expect("SIT");
    assert_eq!(observed.config.mode, Some(zyri::IpTunnelMode::Sit));
    assert_eq!(observed.config.ttl, Some(12));
    assert_eq!(observed.config.tos, Some(16));
    assert_eq!(observed.config.pmtu_disc, Some(false));

    let mut ip6_message = LinkMessage::default();
    ip6_message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Ip6Tnl),
        LinkInfo::Data(InfoData::IpTunnel(vec![
            InfoIpTunnel::Link(8),
            InfoIpTunnel::Local6("2001:db8::1".parse().expect("local")),
            InfoIpTunnel::Remote6("2001:db8::2".parse().expect("remote")),
            InfoIpTunnel::Ttl(42),
            InfoIpTunnel::EncapLimit(4),
            InfoIpTunnel::FlowInfo((22 << 20) | 4224),
            InfoIpTunnel::Ipv6Flags(
                Ip6TunnelFlags::IgnEncapLimit
                    | Ip6TunnelFlags::CapXmit
                    | Ip6TunnelFlags::CapRcv,
            ),
            InfoIpTunnel::Protocol(IpProtocol::Ipv6),
            InfoIpTunnel::FwMark(9),
        ])),
    ]));
    let observed =
        super::link_ip_tunnel_attributes(&ip6_message).expect("IP6IP6");
    assert_eq!(observed.base_ifindex, Some(8));
    let config = observed.config;
    assert_eq!(config.mode, Some(zyri::IpTunnelMode::Ip6ip6));
    assert_eq!(
        config.local,
        Some("2001:db8::1".parse().expect("local address"))
    );
    assert_eq!(
        config.remote,
        Some("2001:db8::2".parse().expect("remote address"))
    );
    assert_eq!(config.ttl, Some(42));
    assert_eq!(config.tos, Some(22));
    assert_eq!(config.flow_label, Some(4224));
    assert_eq!(config.encap_limit, Some(4));
    assert_eq!(config.fwmark, Some(9));
    assert_eq!(
        config.ip6tun_flags,
        Some(vec![
            zyri::Ip6TunnelFlag::IgnEncapLimit,
            zyri::Ip6TunnelFlag::CapXmit,
            zyri::Ip6TunnelFlag::CapRcv,
        ])
    );

    let mut ipip6_message = LinkMessage::default();
    ipip6_message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Ip6Tnl),
        LinkInfo::Data(InfoData::IpTunnel(vec![
            InfoIpTunnel::Local6("2001:db8::3".parse().expect("local")),
            InfoIpTunnel::Remote6("2001:db8::4".parse().expect("remote")),
            InfoIpTunnel::FlowInfo(0),
            InfoIpTunnel::Protocol(IpProtocol::Ipip),
        ])),
    ]));
    let observed =
        super::link_ip_tunnel_attributes(&ipip6_message).expect("IPIP6");
    assert_eq!(observed.config.mode, Some(zyri::IpTunnelMode::Ipip6));
    assert_eq!(observed.config.flow_label, Some(0));
    assert_eq!(observed.config.tos, None);
}
