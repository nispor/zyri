// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv6Addr};

use zyri::{
    BaseInterface, Dhcp6Mode, EthernetInterface, Interface, InterfaceIpAddr,
    InterfaceIpv6, IpPrefix,
};

use super::{
    ADVERTISE, Dhcp6ExchangeRequest, Dhcp6Session, Dhcp6SessionConfig,
    OPTION_CLIENT_ID, OPTION_DNS_SERVERS, OPTION_DOMAIN_SEARCH,
    OPTION_IA_ADDRESS, OPTION_IA_NA, OPTION_IA_PD, OPTION_IA_PREFIX,
    OPTION_SERVER_ID, REPLY, decode_message, encode_message, ia_address_value,
    ia_na_value, ia_pd_value, ia_prefix_value, lease_from_message,
    mozim6_config, parse_proc_net_if_inet6,
};

const XID: [u8; 3] = [1, 2, 3];

fn link() -> Interface {
    let base = BaseInterface {
        name: "eth0".to_owned(),
        kernel_iface_name: "eth0".to_owned(),
        state: zyri::InterfaceState::Up,
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:07".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:07".to_owned()),
        ifindex: 7,
        carrier: true,
        ..BaseInterface::default()
    };
    Interface::Ethernet(EthernetInterface { base })
}

fn request<'a>(
    link: &'a Interface,
    onlink_prefixes: &'a [IpPrefix],
) -> Dhcp6ExchangeRequest<'a> {
    Dhcp6ExchangeRequest {
        profile: "lan",
        link,
        network_key: "wired:mac:020000000007",
        profile_generation: 1,
        iaid: 7,
        stateless: false,
        request_prefix_delegation: true,
        onlink_prefixes,
        previous: None,
    }
}

fn domain_search(domains: &[&str]) -> Vec<u8> {
    let mut value = Vec::new();
    for domain in domains {
        for label in domain.split('.') {
            value.push(label.len() as u8);
            value.extend_from_slice(label.as_bytes());
        }
        value.push(0);
    }
    value
}

fn reply(options: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
    let mut all = vec![
        (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
        (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
    ];
    all.extend(options);
    encode_message(REPLY, XID, &all)
}

#[test]
fn reply_parses_address_prefix_dns_and_domain_facts() {
    let address: Ipv6Addr = "2001:db8:1::100".parse().expect("address");
    let prefix = IpPrefix::new(
        IpAddr::V6("2001:db8:100::".parse().expect("prefix")),
        56,
    )
    .expect("prefix");
    let packet = reply(vec![
        (
            OPTION_IA_NA,
            ia_na_value(
                7,
                1_800,
                2_800,
                vec![(
                    OPTION_IA_ADDRESS,
                    ia_address_value(address, 1_800, 3_600),
                )],
            ),
        ),
        (
            OPTION_IA_PD,
            ia_pd_value(
                7,
                1_800,
                2_800,
                vec![(OPTION_IA_PREFIX, ia_prefix_value(prefix, 1_800, 3_600))],
            ),
        ),
        (
            OPTION_DNS_SERVERS,
            "2001:db8::53"
                .parse::<Ipv6Addr>()
                .expect("DNS")
                .octets()
                .to_vec(),
        ),
        (OPTION_DOMAIN_SEARCH, domain_search(&["example.test"])),
    ]);
    let message = decode_message(&packet, XID, REPLY).expect("decode reply");
    assert_eq!(message.ia_na.as_ref().expect("IA_NA").addresses.len(), 1);
    assert_eq!(message.ia_pd.as_ref().expect("IA_PD").prefixes.len(), 1);
    let link = link();
    let onlink = vec![
        IpPrefix::new(IpAddr::V6("2001:db8:1::".parse().expect("on-link")), 64)
            .expect("prefix"),
    ];
    let lease = lease_from_message(&request(&link, &onlink), &message, 1_000)
        .expect("lease");
    assert_eq!(lease.addresses.len(), 1);
    assert_eq!(lease.addresses[0].address.prefix_len, 64);
    assert_eq!(lease.delegated_prefixes.len(), 1);
    assert_eq!(lease.delegated_prefixes[0].prefix, prefix);
    assert_eq!(lease.dns_servers.len(), 1);
    assert_eq!(lease.search_domains, ["example.test"]);
    assert_eq!(lease.iaid, 7);
    assert_eq!(lease.server_duid, "00030001020000000001");
    assert!(lease.renew_at_unix_ms > 1_000);
    assert!(lease.rebind_at_unix_ms >= lease.renew_at_unix_ms);
    assert!(lease.expires_at_unix_ms >= lease.rebind_at_unix_ms);
}

#[test]
fn stateless_reply_without_ia_has_no_addresses() {
    let packet = reply(vec![(
        OPTION_DNS_SERVERS,
        "2001:db8::53"
            .parse::<Ipv6Addr>()
            .expect("DNS")
            .octets()
            .to_vec(),
    )]);
    let message = decode_message(&packet, XID, REPLY).expect("decode reply");
    let link = link();
    let mut request = request(&link, &[]);
    request.stateless = true;
    let lease = lease_from_message(&request, &message, 1_000).expect("lease");
    assert!(lease.addresses.is_empty());
    assert_eq!(lease.dns_servers.len(), 1);
    assert_eq!(lease.expires_at_unix_ms, 3_601_000);
}

#[test]
fn malformed_and_foreign_replies_are_rejected() {
    let packet = reply(Vec::new());
    assert!(decode_message(&packet, [9, 9, 9], REPLY).is_err());
    assert!(decode_message(&packet, XID, ADVERTISE).is_err());
    assert!(decode_message(&packet[..3], XID, REPLY).is_err());
    let bad_domain = reply(vec![(OPTION_DOMAIN_SEARCH, vec![0xc0, 0x00])]);
    assert!(decode_message(&bad_domain, XID, REPLY).is_err());
    let _ = Dhcp6Mode::Stateful;
}

#[test]
fn advertise_preference_and_ia_offer_are_parsed() {
    let packet = encode_message(
        ADVERTISE,
        XID,
        &[
            (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
            (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
            (7, vec![255]),
            (
                OPTION_IA_NA,
                ia_na_value(
                    7,
                    0,
                    0,
                    vec![(
                        OPTION_IA_ADDRESS,
                        ia_address_value(
                            "2001:db8:1::100".parse().expect("address"),
                            1_800,
                            3_600,
                        ),
                    )],
                ),
            ),
        ],
    );
    let message = decode_message(&packet, XID, ADVERTISE).expect("advertise");
    assert_eq!(message.preference, Some(255));
    assert_eq!(message.ia_na.expect("IA_NA").addresses.len(), 1);
}

#[tokio::test]
async fn stateless_session_does_not_require_a_mozim_stateful_client() {
    let link = link();
    let session = Dhcp6Session::start(Dhcp6SessionConfig {
        profile: "lan".to_owned(),
        link,
        network_key: "wired:mac:020000000007".to_owned(),
        profile_generation: 1,
        iaid: 7,
        stateless: true,
        request_prefix_delegation: false,
        previous: None,
        timeout_sec: 2,
    })
    .await
    .expect("stateless session starts");
    drop(session);
}

fn link_with_ipv6_addresses(addresses: &[&str]) -> Interface {
    let mut link = link();
    link.base_mut().ipv6 = Some(InterfaceIpv6 {
        enabled: Some(true),
        addresses: Some(
            addresses
                .iter()
                .map(|address| InterfaceIpAddr {
                    ip: address.parse().expect("IPv6 address"),
                    prefix_length: 64,
                    valid_life_time: None,
                    preferred_life_time: None,
                })
                .collect(),
        ),
        ..InterfaceIpv6::default()
    });
    link
}

fn stateful_config(link: Interface) -> Dhcp6SessionConfig {
    Dhcp6SessionConfig {
        profile: "lan".to_owned(),
        link,
        network_key: "wired:mac:020000000007".to_owned(),
        profile_generation: 1,
        iaid: 7,
        stateless: false,
        request_prefix_delegation: false,
        previous: None,
        timeout_sec: 2,
    }
}

#[test]
fn mozim_config_uses_the_observed_link_local_without_netlink_resolution() {
    let config =
        stateful_config(link_with_ipv6_addresses(&["2001:db8::10", "fe80::7"]));
    let mozim = mozim6_config(&config).expect("mozim DHCPv6 config");
    assert_eq!(mozim.iface_index, 7);
    assert_eq!(
        mozim.src_ip,
        "fe80::7".parse::<std::net::Ipv6Addr>().expect("link-local")
    );
    assert_eq!(mozim.iaid, 7);
}

#[test]
fn mozim_config_waits_for_an_ipv6_link_local_address() {
    let config = stateful_config(link_with_ipv6_addresses(&["2001:db8::10"]));
    let error = mozim6_config(&config).expect_err("missing link-local");
    assert_eq!(error.code(), zyri::ErrorCode::DependencyUnavailable);
    assert_eq!(error.retryability(), zyri::Retryability::AfterDelay);
}

#[test]
fn proc_net_if_inet6_parser_skips_tentative_and_other_links() {
    let content = "\
fe80000000000000000000fffe000000 32 40 20 40    wlan0
fe80000000000000000000fffe000000 32 40 20 80    wlan1
fe80000000000000000000fffe000000 32 40 20 80    wlan0
";
    assert_eq!(
        parse_proc_net_if_inet6(content, 0x32, "wlan0"),
        "fe80::ff:fe00:0".parse::<Ipv6Addr>().ok()
    );
    assert_eq!(parse_proc_net_if_inet6(content, 0x33, "wlan0"), None);
}
