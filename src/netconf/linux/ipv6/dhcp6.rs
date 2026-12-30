// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, Ipv6Addr, SocketAddrV6, UdpSocket},
    os::fd::AsFd,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use mozim::{
    DhcpV6Client, DhcpV6Config as MozimDhcp6Config, DhcpV6Duid, DhcpV6IaType,
    DhcpV6Lease, DhcpV6Mode as MozimDhcp6Mode, DhcpV6State,
    ErrorKind as MozimV6ErrorKind,
};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};
use socket2::{Domain, Protocol, Socket, Type};
use zyri::{
    Dhcp6Address, Dhcp6DelegatedPrefix, DhcpLease6, Error, ErrorCode,
    Interface, IpPrefix, Retryability,
};

const CLIENT_PORT: u16 = 546;
const SERVER_PORT: u16 = 547;
const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Addr =
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const MAX_PACKET_BYTES: usize = 2048;
const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);
const ADVERTISE_GATHER: Duration = Duration::from_millis(300);

const OPTION_CLIENT_ID: u16 = 1;
const OPTION_SERVER_ID: u16 = 2;
const OPTION_IA_NA: u16 = 3;
const OPTION_IA_ADDRESS: u16 = 5;
const OPTION_ORO: u16 = 6;
const OPTION_PREFERENCE: u16 = 7;
const OPTION_ELAPSED_TIME: u16 = 8;
const OPTION_STATUS_CODE: u16 = 13;
const OPTION_DNS_SERVERS: u16 = 23;
const OPTION_DOMAIN_SEARCH: u16 = 24;
const OPTION_IA_PD: u16 = 25;
const OPTION_IA_PREFIX: u16 = 26;

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const RELEASE: u8 = 8;
const DECLINE: u8 = 9;
const INFORMATION_REQUEST: u8 = 11;

const STATUS_SUCCESS: u16 = 0;
const STATUS_NO_BINDING: u16 = 3;

/// Complete input for one DHCPv6 exchange.
#[derive(Debug, Clone, Copy)]
pub struct Dhcp6ExchangeRequest<'a> {
    pub profile: &'a str,
    pub link: &'a Interface,
    pub network_key: &'a str,
    pub profile_generation: u64,
    pub iaid: u32,
    pub stateless: bool,
    pub request_prefix_delegation: bool,
    pub onlink_prefixes: &'a [IpPrefix],
    pub previous: Option<&'a DhcpLease6>,
}

/// Socket-level DHCPv6 client.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcp6Client;

impl Dhcp6Client {
    /// Creates a stateless DHCPv6 client.
    pub const fn new() -> Self {
        Self
    }

    /// Acquires, renews, or rebinds DHCPv6 configuration before the deadline.
    pub fn exchange<F>(
        &self,
        request: Dhcp6ExchangeRequest<'_>,
        deadline: Instant,
        cancelled: F,
    ) -> Result<DhcpLease6, Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 exchange"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(request.link)?;
        let client_duid = client_duid(request.link)?;
        let transaction_id = random_transaction_id()?;
        let context = ExchangeContext {
            socket: &socket,
            client_duid: client_duid.clone(),
            transaction_id,
            deadline,
            cancelled: &cancelled,
        };
        if request.stateless {
            return information_request(&context, &request);
        }
        let previous = request.previous.filter(|lease| {
            lease.profile == request.profile
                && lease.network_key == request.network_key
                && lease.profile_generation == request.profile_generation
                && !lease.is_expired_at(unix_time_ms())
        });
        if let Some(previous) = previous {
            let kind = if unix_time_ms() >= previous.rebind_at_unix_ms {
                REBIND
            } else {
                RENEW
            };
            match renew(&context, &request, previous, kind) {
                Ok(lease) => return Ok(lease),
                Err(error) if error.code() == ErrorCode::NotFound => {}
                Err(error) if error.code() == ErrorCode::Timeout => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }
        acquire(&context, &request)
    }

    /// Sends DHCPv6 Release for an active lease.
    pub fn release<F>(
        &self,
        link: &Interface,
        lease: &DhcpLease6,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 release"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(link)?;
        let client_duid = client_duid(link)?;
        let transaction_id = random_transaction_id()?;
        let options = release_options(&client_duid, lease, RELEASE);
        let packet = encode_message(RELEASE, transaction_id, &options);
        socket.send(&packet)
    }

    /// Declines one DHCPv6 address that failed duplicate-address detection.
    pub fn decline<F>(
        &self,
        link: &Interface,
        lease: &DhcpLease6,
        address: Ipv6Addr,
        deadline: Instant,
        cancelled: F,
    ) -> Result<(), Error>
    where
        F: Fn() -> bool,
    {
        if Instant::now() >= deadline {
            return Err(timeout("DHCPv6 decline"));
        }
        check_cancelled(&cancelled)?;
        let socket = Dhcp6Socket::new(link)?;
        let client_duid = client_duid(link)?;
        let transaction_id = random_transaction_id()?;
        let mut options = release_options(&client_duid, lease, DECLINE);
        let ia = ia_na_value(lease.iaid, 0, 0, {
            vec![(OPTION_IA_ADDRESS, ia_address_value(address, 0, 0))]
        });
        for (code, value) in &mut options {
            if *code == OPTION_IA_NA {
                *value = ia.clone();
            }
        }
        let packet = encode_message(DECLINE, transaction_id, &options);
        socket.send(&packet)
    }
}

struct ExchangeContext<'a, F> {
    socket: &'a Dhcp6Socket,
    client_duid: Vec<u8>,
    transaction_id: [u8; 3],
    deadline: Instant,
    cancelled: &'a F,
}

fn acquire<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let solicit_options = stateful_options(
        &context.client_duid,
        None,
        request.iaid,
        request.request_prefix_delegation,
        &[],
        &[],
        SOLICIT,
    );
    let solicit =
        encode_message(SOLICIT, context.transaction_id, &solicit_options);
    let advertisements = collect_messages(context, &solicit, ADVERTISE, true)?;
    let offer = advertisements
        .into_iter()
        .filter(|message| message.ia_na.is_some() || message.ia_pd.is_some())
        .max_by_key(|message| {
            (
                message.preference.unwrap_or(0),
                std::cmp::Reverse(message.server_duid.clone()),
            )
        })
        .ok_or_else(|| protocol_error("DHCPv6 server did not advertise"))?;
    let server_duid = offer
        .server_duid
        .clone()
        .ok_or_else(|| protocol_error("DHCPv6 Advertise has no server DUID"))?;
    let ia_addresses = offer
        .ia_na
        .as_ref()
        .map(|ia| {
            ia.addresses
                .iter()
                .map(|address| (address.address, 0, 0))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let ia_prefixes: Vec<IpPrefix> = offer
        .ia_pd
        .as_ref()
        .map(|ia| ia.prefixes.iter().map(|prefix| prefix.prefix).collect())
        .unwrap_or_default();
    let request_options = stateful_options(
        &context.client_duid,
        Some(&server_duid),
        request.iaid,
        request.request_prefix_delegation,
        &ia_addresses,
        &ia_prefixes,
        REQUEST,
    );
    let packet =
        encode_message(REQUEST, context.transaction_id, &request_options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let reply = replies
        .into_iter()
        .find(|message| message.server_duid.as_deref() == Some(&server_duid))
        .ok_or_else(|| protocol_error("DHCPv6 server did not reply"))?;
    lease_from_message(request, &reply, unix_time_ms())
}

fn renew<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
    previous: &DhcpLease6,
    kind: u8,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let addresses = previous
        .addresses
        .iter()
        .filter_map(|address| match address.address.address {
            std::net::IpAddr::V6(address) => Some((address, 0, 0)),
            std::net::IpAddr::V4(_) => None,
        })
        .collect::<Vec<_>>();
    let prefixes = previous
        .delegated_prefixes
        .iter()
        .map(|prefix| prefix.prefix)
        .collect::<Vec<_>>();
    let server_duid = (kind == RENEW)
        .then(|| decode_duid(&previous.server_duid))
        .transpose()?;
    let options = stateful_options(
        &context.client_duid,
        server_duid.as_deref(),
        previous.iaid,
        request.request_prefix_delegation,
        &addresses,
        &prefixes,
        kind,
    );
    let packet = encode_message(kind, context.transaction_id, &options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let Some(reply) = replies.into_iter().next() else {
        return Err(timeout("wait for DHCPv6 renewal"));
    };
    if reply.status == Some(STATUS_NO_BINDING) {
        return Err(Error::new(
            ErrorCode::NotFound,
            "DHCPv6 server has no binding for this lease",
            Retryability::AfterExternalChange,
        ));
    }
    let Some(message_server) = reply.server_duid.as_deref() else {
        return Err(protocol_error("DHCPv6 Reply has no server DUID"));
    };
    if server_duid
        .as_deref()
        .is_some_and(|expected| expected != message_server)
    {
        return Err(protocol_error(
            "DHCPv6 renewal reply came from another server",
        ));
    }
    lease_from_message(request, &reply, unix_time_ms())
}

fn information_request<F>(
    context: &ExchangeContext<'_, F>,
    request: &Dhcp6ExchangeRequest<'_>,
) -> Result<DhcpLease6, Error>
where
    F: Fn() -> bool,
{
    let options = vec![
        (OPTION_CLIENT_ID, context.client_duid.clone()),
        (
            OPTION_ORO,
            [
                OPTION_DNS_SERVERS.to_be_bytes(),
                OPTION_DOMAIN_SEARCH.to_be_bytes(),
            ]
            .concat(),
        ),
        (OPTION_ELAPSED_TIME, 0_u16.to_be_bytes().to_vec()),
    ];
    let packet =
        encode_message(INFORMATION_REQUEST, context.transaction_id, &options);
    let replies = collect_messages(context, &packet, REPLY, false)?;
    let reply = replies
        .into_iter()
        .next()
        .ok_or_else(|| protocol_error("DHCPv6 server did not reply"))?;
    let now = unix_time_ms();
    let mut lease = base_lease(request, &reply, now)?;
    lease.renew_at_unix_ms = now.saturating_add(30 * 60 * 1000);
    lease.rebind_at_unix_ms = now.saturating_add(40 * 60 * 1000);
    lease.expires_at_unix_ms = now.saturating_add(60 * 60 * 1000);
    lease.validate()?;
    Ok(lease)
}

fn collect_messages<F>(
    context: &ExchangeContext<'_, F>,
    packet: &[u8],
    message_type: u8,
    gather: bool,
) -> Result<Vec<Dhcp6Message>, Error>
where
    F: Fn() -> bool,
{
    let mut next_send = Instant::now();
    let mut first_received = None;
    let mut messages = Vec::new();
    let mut last_decode_error = None;
    loop {
        check_cancelled(context.cancelled)?;
        let now = Instant::now();
        if now >= context.deadline
            || first_received.is_some_and(|first: Instant| {
                !gather || now >= first + ADVERTISE_GATHER
            })
        {
            if messages.is_empty()
                && let Some(error) = last_decode_error
            {
                return Err(error);
            }
            return Ok(messages);
        }
        if now >= next_send {
            match context.socket.send(packet) {
                Ok(()) => next_send = now + RETRANSMIT_INTERVAL,
                Err(error)
                    if error.cause().and_then(zyri::ErrorCause::code)
                        == Some("io.address_unavailable") =>
                {
                    // The first send can race the automatic IPv6
                    // link-local address assignment after association.
                    // Retry shortly instead of failing the whole exchange
                    // and paying a daemon-level retry backoff.
                    next_send = now + Duration::from_millis(100);
                }
                Err(error) => return Err(error),
            }
        }
        let Some(payload) = context.socket.receive()? else {
            continue;
        };
        match decode_message(&payload, context.transaction_id, message_type) {
            Ok(message) => {
                if message.client_duid.as_deref()
                    != Some(context.client_duid.as_slice())
                {
                    last_decode_error = Some(protocol_error(
                        "DHCPv6 reply has another client DUID",
                    ));
                    continue;
                }
                first_received.get_or_insert(Instant::now());
                messages.push(message);
            }
            Err(error) => {
                last_decode_error = Some(error);
            }
        }
    }
}

fn base_lease(
    request: &Dhcp6ExchangeRequest<'_>,
    message: &Dhcp6Message,
    now: u64,
) -> Result<DhcpLease6, Error> {
    if let Some(status) =
        message.status.filter(|status| *status != STATUS_SUCCESS)
    {
        return Err(status_error(status));
    }
    let server_duid = message
        .server_duid
        .as_ref()
        .ok_or_else(|| protocol_error("DHCPv6 Reply has no server DUID"))?;
    let mut addresses = Vec::new();
    if let Some(ia) = message.ia_na.as_ref() {
        if let Some(status) =
            ia.status.filter(|status| *status != STATUS_SUCCESS)
        {
            return Err(status_error(status));
        }
        for address in &ia.addresses {
            let prefix = zyri::dhcp6_address_prefix(
                address.address,
                request.onlink_prefixes,
            );
            addresses.push(Dhcp6Address {
                address: prefix,
                preferred_until_unix_ms: deadline_from_seconds(
                    now,
                    address.preferred,
                ),
                valid_until_unix_ms: deadline_from_seconds(now, address.valid),
            });
        }
    }
    let mut delegated_prefixes = Vec::new();
    if let Some(ia) = message.ia_pd.as_ref() {
        if let Some(status) =
            ia.status.filter(|status| *status != STATUS_SUCCESS)
        {
            return Err(status_error(status));
        }
        for prefix in &ia.prefixes {
            delegated_prefixes.push(Dhcp6DelegatedPrefix {
                prefix: prefix.prefix,
                preferred_until_unix_ms: prefix.preferred_until_unix_ms(now),
                valid_until_unix_ms: prefix.valid_until_unix_ms(now),
            });
        }
    }
    let min_valid = addresses
        .iter()
        .map(|address| address.valid_until_unix_ms)
        .min()
        .or_else(|| {
            delegated_prefixes
                .iter()
                .map(|prefix| prefix.valid_until_unix_ms)
                .min()
        });
    let now_plus_hour = now.saturating_add(60 * 60 * 1000);
    let expires = min_valid.unwrap_or(now_plus_hour);
    let ia_t1 = message.ia_na.as_ref().map(|ia| ia.t1).unwrap_or(0);
    let ia_t2 = message.ia_na.as_ref().map(|ia| ia.t2).unwrap_or(0);
    let lifetime = expires.saturating_sub(now);
    let renew = if ia_t1 == 0 {
        now.saturating_add(lifetime / 2)
    } else {
        now.saturating_add(u64::from(ia_t1).saturating_mul(1000))
            .min(expires)
    };
    let rebind = if ia_t2 == 0 {
        now.saturating_add(lifetime.saturating_mul(4) / 5)
    } else {
        now.saturating_add(u64::from(ia_t2).saturating_mul(1000))
            .min(expires)
    }
    .max(renew);
    let lease = DhcpLease6 {
        profile: request.profile.to_owned(),
        link: request.link.link_id(),
        network_key: request.network_key.to_owned(),
        profile_generation: request.profile_generation,
        iaid: message
            .ia_na
            .as_ref()
            .map_or(request.iaid, |ia| ia.iaid)
            .max(1),
        server_duid: encode_hex(server_duid),
        addresses,
        delegated_prefixes,
        dns_servers: message.dns_servers.clone(),
        search_domains: message.search_domains.clone(),
        renewed_at_unix_ms: now,
        renew_at_unix_ms: renew.max(now),
        rebind_at_unix_ms: rebind,
        expires_at_unix_ms: expires.max(rebind),
    };
    lease.validate()?;
    Ok(lease)
}

fn lease_from_message(
    request: &Dhcp6ExchangeRequest<'_>,
    message: &Dhcp6Message,
    now: u64,
) -> Result<DhcpLease6, Error> {
    let lease = base_lease(request, message, now)?;
    if !request.stateless
        && lease.addresses.is_empty()
        && lease.delegated_prefixes.is_empty()
    {
        return Err(protocol_error(
            "DHCPv6 Reply assigned neither an address nor a prefix",
        ));
    }
    Ok(lease)
}

fn stateful_options(
    client_duid: &[u8],
    server_duid: Option<&[u8]>,
    iaid: u32,
    request_prefix_delegation: bool,
    addresses: &[(Ipv6Addr, u32, u32)],
    prefixes: &[IpPrefix],
    _message_type: u8,
) -> Vec<(u16, Vec<u8>)> {
    let mut options = vec![(OPTION_CLIENT_ID, client_duid.to_vec())];
    if let Some(server_duid) = server_duid {
        options.push((OPTION_SERVER_ID, server_duid.to_vec()));
    }
    let ia_addresses = addresses
        .iter()
        .map(|(address, preferred, valid)| {
            (
                OPTION_IA_ADDRESS,
                ia_address_value(*address, *preferred, *valid),
            )
        })
        .collect::<Vec<_>>();
    options.push((OPTION_IA_NA, ia_na_value(iaid, 0, 0, ia_addresses)));
    if request_prefix_delegation {
        let ia_prefixes = prefixes
            .iter()
            .map(|prefix| (OPTION_IA_PREFIX, ia_prefix_value(*prefix, 0, 0)))
            .collect::<Vec<_>>();
        options.push((OPTION_IA_PD, ia_pd_value(iaid, 0, 0, ia_prefixes)));
    }
    options.push((
        OPTION_ORO,
        [
            OPTION_DNS_SERVERS.to_be_bytes(),
            OPTION_DOMAIN_SEARCH.to_be_bytes(),
        ]
        .concat(),
    ));
    options.push((OPTION_ELAPSED_TIME, 0_u16.to_be_bytes().to_vec()));
    options
}

fn release_options(
    client_duid: &[u8],
    lease: &DhcpLease6,
    _message_type: u8,
) -> Vec<(u16, Vec<u8>)> {
    let server_duid = decode_duid(&lease.server_duid).unwrap_or_default();
    let addresses = lease
        .addresses
        .iter()
        .filter_map(|address| match address.address.address {
            std::net::IpAddr::V6(address) => Some((address, 0, 0)),
            std::net::IpAddr::V4(_) => None,
        })
        .collect::<Vec<_>>();
    let ia_addresses = addresses
        .iter()
        .map(|(address, preferred, valid)| {
            (
                OPTION_IA_ADDRESS,
                ia_address_value(*address, *preferred, *valid),
            )
        })
        .collect();
    vec![
        (OPTION_CLIENT_ID, client_duid.to_vec()),
        (OPTION_SERVER_ID, server_duid),
        (OPTION_IA_NA, ia_na_value(lease.iaid, 0, 0, ia_addresses)),
    ]
}

fn ia_na_value(
    iaid: u32,
    t1: u32,
    t2: u32,
    options: Vec<(u16, Vec<u8>)>,
) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&iaid.to_be_bytes());
    value.extend_from_slice(&t1.to_be_bytes());
    value.extend_from_slice(&t2.to_be_bytes());
    encode_options(&mut value, &options);
    value
}

fn ia_pd_value(
    iaid: u32,
    t1: u32,
    t2: u32,
    options: Vec<(u16, Vec<u8>)>,
) -> Vec<u8> {
    ia_na_value(iaid, t1, t2, options)
}

fn ia_address_value(address: Ipv6Addr, preferred: u32, valid: u32) -> Vec<u8> {
    let mut value = Vec::with_capacity(24);
    value.extend_from_slice(&address.octets());
    value.extend_from_slice(&preferred.to_be_bytes());
    value.extend_from_slice(&valid.to_be_bytes());
    value
}

fn ia_prefix_value(prefix: IpPrefix, preferred: u32, valid: u32) -> Vec<u8> {
    let mut value = Vec::with_capacity(25);
    value.extend_from_slice(&preferred.to_be_bytes());
    value.extend_from_slice(&valid.to_be_bytes());
    value.push(prefix.prefix_len);
    match prefix.address {
        std::net::IpAddr::V6(address) => {
            value.extend_from_slice(&address.octets())
        }
        std::net::IpAddr::V4(_) => value.extend_from_slice(&[0; 16]),
    }
    value
}

fn encode_message(
    message_type: u8,
    transaction_id: [u8; 3],
    options: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.push(message_type);
    packet.extend_from_slice(&transaction_id);
    encode_options(&mut packet, options);
    packet
}

fn encode_options(output: &mut Vec<u8>, options: &[(u16, Vec<u8>)]) {
    for (code, value) in options {
        output.extend_from_slice(&code.to_be_bytes());
        output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        output.extend_from_slice(value);
    }
}

fn parse_options(bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, Error> {
    let mut options = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let Some(header) = bytes.get(index..index + 4) else {
            return Err(protocol_error("truncated DHCPv6 option header"));
        };
        let code = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let start = index + 4;
        let end = start + length;
        let Some(value) = bytes.get(start..end) else {
            return Err(protocol_error("truncated DHCPv6 option value"));
        };
        options.push((code, value.to_vec()));
        index = end;
    }
    Ok(options)
}

fn decode_message(
    payload: &[u8],
    transaction_id: [u8; 3],
    expected_type: u8,
) -> Result<Dhcp6Message, Error> {
    if payload.len() < 4 {
        return Err(protocol_error("truncated DHCPv6 message"));
    }
    let message_type = payload[0];
    if message_type != expected_type {
        return Err(protocol_error("unexpected DHCPv6 message type"));
    }
    if payload[1..4] != transaction_id {
        return Err(protocol_error(
            "DHCPv6 message belongs to another transaction",
        ));
    }
    let options = parse_options(&payload[4..])?;
    let mut message = Dhcp6Message {
        server_duid: None,
        client_duid: None,
        preference: None,
        status: None,
        ia_na: None,
        ia_pd: None,
        dns_servers: Vec::new(),
        search_domains: Vec::new(),
    };
    for (code, value) in options {
        match code {
            OPTION_CLIENT_ID => message.client_duid = Some(value),
            OPTION_SERVER_ID => message.server_duid = Some(value),
            OPTION_PREFERENCE => {
                message.preference = value.first().copied();
            }
            OPTION_STATUS_CODE => message.status = parse_status(&value)?,
            OPTION_IA_NA => message.ia_na = Some(parse_ia_na(&value)?),
            OPTION_IA_PD => message.ia_pd = Some(parse_ia_pd(&value)?),
            OPTION_DNS_SERVERS => {
                if !value.len().is_multiple_of(16) {
                    return Err(protocol_error(
                        "DHCPv6 DNS server option has an invalid length",
                    ));
                }
                for bytes in value.as_chunks::<16>().0 {
                    message.dns_servers.push(Ipv6Addr::from(*bytes));
                }
            }
            OPTION_DOMAIN_SEARCH => {
                message.search_domains = parse_domain_search(&value)?;
            }
            _ => {}
        }
    }
    Ok(message)
}

fn parse_ia_na(value: &[u8]) -> Result<IaReply, Error> {
    if value.len() < 12 {
        return Err(protocol_error("truncated DHCPv6 IA_NA"));
    }
    let mut reply = IaReply {
        iaid: u32::from_be_bytes(value[0..4].try_into().expect("IAID")),
        t1: u32::from_be_bytes(value[4..8].try_into().expect("T1")),
        t2: u32::from_be_bytes(value[8..12].try_into().expect("T2")),
        addresses: Vec::new(),
        prefixes: Vec::new(),
        status: None,
    };
    for (code, nested) in parse_options(&value[12..])? {
        match code {
            OPTION_IA_ADDRESS => {
                if nested.len() < 24 {
                    return Err(protocol_error("truncated DHCPv6 IA address"));
                }
                reply.addresses.push(IaAddress {
                    address: Ipv6Addr::from(
                        <[u8; 16]>::try_from(&nested[..16])
                            .expect("DHCPv6 address"),
                    ),
                    preferred: u32::from_be_bytes(
                        nested[16..20].try_into().expect("preferred"),
                    ),
                    valid: u32::from_be_bytes(
                        nested[20..24].try_into().expect("valid"),
                    ),
                });
            }
            OPTION_STATUS_CODE => reply.status = parse_status(&nested)?,
            _ => {}
        }
    }
    Ok(reply)
}

fn parse_ia_pd(value: &[u8]) -> Result<IaReply, Error> {
    if value.len() < 12 {
        return Err(protocol_error("truncated DHCPv6 IA_PD"));
    }
    let mut reply = IaReply {
        iaid: u32::from_be_bytes(value[0..4].try_into().expect("IAID")),
        t1: u32::from_be_bytes(value[4..8].try_into().expect("T1")),
        t2: u32::from_be_bytes(value[8..12].try_into().expect("T2")),
        addresses: Vec::new(),
        prefixes: Vec::new(),
        status: None,
    };
    for (code, nested) in parse_options(&value[12..])? {
        match code {
            OPTION_IA_PREFIX => {
                if nested.len() < 25 {
                    return Err(protocol_error("truncated DHCPv6 IA prefix"));
                }
                let preferred =
                    u32::from_be_bytes(nested[0..4].try_into().expect("pref"));
                let valid =
                    u32::from_be_bytes(nested[4..8].try_into().expect("valid"));
                let prefix_len = nested[8];
                let address = Ipv6Addr::from(
                    <[u8; 16]>::try_from(&nested[9..25])
                        .expect("DHCPv6 prefix"),
                );
                let prefix =
                    IpPrefix::new(std::net::IpAddr::V6(address), prefix_len)?;
                reply.prefixes.push(PrefixLifetime {
                    prefix,
                    preferred_seconds: preferred,
                    valid_seconds: valid,
                });
            }
            OPTION_STATUS_CODE => reply.status = parse_status(&nested)?,
            _ => {}
        }
    }
    Ok(reply)
}

fn parse_status(value: &[u8]) -> Result<Option<u16>, Error> {
    if value.len() < 2 {
        return Err(protocol_error("truncated DHCPv6 status option"));
    }
    Ok(Some(u16::from_be_bytes([value[0], value[1]])))
}

fn parse_domain_search(value: &[u8]) -> Result<Vec<String>, Error> {
    let mut domains = Vec::new();
    let mut index = 0;
    while index < value.len() {
        let (domain, next) = decode_domain(value, index)?;
        if !domain.is_empty() {
            domains.push(domain);
        }
        if next == index {
            break;
        }
        index = next;
    }
    Ok(domains)
}

fn decode_domain(value: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut labels = Vec::new();
    let mut index = start;
    loop {
        let Some(length) = value.get(index).copied() else {
            return Err(protocol_error("truncated DHCPv6 domain"));
        };
        if length & 0xc0 != 0 {
            return Err(protocol_error(
                "DHCPv6 domain compression is not allowed",
            ));
        }
        index += 1;
        if length == 0 {
            break;
        }
        let end = index + usize::from(length);
        let Some(label) = value.get(index..end) else {
            return Err(protocol_error("truncated DHCPv6 domain label"));
        };
        let label = std::str::from_utf8(label)
            .map_err(|_| protocol_error("DHCPv6 domain label is not UTF-8"))?;
        labels.push(label.to_owned());
        index = end;
    }
    Ok((labels.join("."), index))
}

fn status_error(status: u16) -> Error {
    let message = match status {
        0 => "success",
        2 => "no addresses available",
        3 => "no binding",
        4 => "address not on link",
        5 => "use multicast",
        6 => "no prefixes available",
        _ => "server rejected the request",
    };
    Error::new(
        if status == STATUS_NO_BINDING {
            ErrorCode::NotFound
        } else {
            ErrorCode::Protocol
        },
        format!("DHCPv6 status {status}: {message}"),
        Retryability::AfterDelay,
    )
}

struct Dhcp6Message {
    server_duid: Option<Vec<u8>>,
    client_duid: Option<Vec<u8>>,
    preference: Option<u8>,
    status: Option<u16>,
    ia_na: Option<IaReply>,
    ia_pd: Option<IaReply>,
    dns_servers: Vec<Ipv6Addr>,
    search_domains: Vec<String>,
}

struct IaReply {
    iaid: u32,
    t1: u32,
    t2: u32,
    addresses: Vec<IaAddress>,
    prefixes: Vec<PrefixLifetime>,
    status: Option<u16>,
}

struct IaAddress {
    address: Ipv6Addr,
    preferred: u32,
    valid: u32,
}

#[derive(Clone)]
struct PrefixLifetime {
    prefix: IpPrefix,
    preferred_seconds: u32,
    valid_seconds: u32,
}

impl PrefixLifetime {
    fn preferred_until_unix_ms(&self, now: u64) -> u64 {
        deadline_from_seconds(now, self.preferred_seconds)
    }

    fn valid_until_unix_ms(&self, now: u64) -> u64 {
        deadline_from_seconds(now, self.valid_seconds)
    }
}

struct Dhcp6Socket {
    udp: UdpSocket,
    ifindex: u32,
}

impl Dhcp6Socket {
    fn new(link: &Interface) -> Result<Self, Error> {
        let socket =
            Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|error| io_error("create DHCPv6 socket", &error))?;
        socket.set_only_v6(true).map_err(|error| {
            io_error("enable IPv6-only DHCPv6 socket", &error)
        })?;
        socket
            .set_reuse_address(true)
            .map_err(|error| io_error("enable DHCPv6 address reuse", &error))?;
        socket
            .bind_device(Some(link.name().as_bytes()))
            .map_err(|error| io_error("bind DHCPv6 socket to link", &error))?;
        socket
            .set_multicast_if_v6(link.base().ifindex)
            .map_err(|error| {
                io_error("select DHCPv6 multicast interface", &error)
            })?;
        socket.set_multicast_hops_v6(1).map_err(|error| {
            io_error("set DHCPv6 multicast hop limit", &error)
        })?;
        socket.set_unicast_hops_v6(1).map_err(|error| {
            io_error("set DHCPv6 unicast hop limit", &error)
        })?;
        socket
            .bind(
                &SocketAddrV6::new(
                    Ipv6Addr::UNSPECIFIED,
                    CLIENT_PORT,
                    0,
                    link.base().ifindex,
                )
                .into(),
            )
            .map_err(|error| io_error("bind DHCPv6 client port", &error))?;
        socket
            .join_multicast_v6(
                &ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                link.base().ifindex,
            )
            .map_err(|error| io_error("join DHCPv6 multicast group", &error))?;
        let udp: UdpSocket = socket.into();
        udp.set_nonblocking(true).map_err(|error| {
            io_error("make DHCPv6 socket non-blocking", &error)
        })?;
        Ok(Self {
            udp,
            ifindex: link.base().ifindex,
        })
    }

    fn send(&self, payload: &[u8]) -> Result<(), Error> {
        self.udp
            .send_to(
                payload,
                SocketAddrV6::new(
                    ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                    SERVER_PORT,
                    0,
                    self.ifindex,
                ),
            )
            .map(|_| ())
            .map_err(|error| io_error("send DHCPv6 message", &error))
    }

    fn receive(&self) -> Result<Option<Vec<u8>>, Error> {
        let mut descriptors = [PollFd::new(
            self.udp.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLERR,
        )];
        match poll(&mut descriptors, PollTimeout::from(100_u16)) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(Errno::EINTR) => return Ok(None),
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!("poll DHCPv6 socket failed: {error}"),
                    Retryability::AfterDelay,
                ));
            }
        }
        let mut buffer = [0_u8; MAX_PACKET_BYTES];
        match self.udp.recv_from(&mut buffer) {
            Ok((length, _)) => Ok(Some(buffer[..length].to_vec())),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(io_error("receive DHCPv6 message", &error)),
        }
    }
}

fn client_duid(link: &Interface) -> Result<Vec<u8>, Error> {
    let address =
        link.base().mac_address.as_deref().ok_or_else(|| {
            protocol_error("DHCPv6 link has no hardware address")
        })?;
    let mac = zyri::parse_mac_address(address)?;
    let mut duid = vec![0, 3, 0, 1];
    duid.extend_from_slice(&mac);
    Ok(duid)
}

fn decode_duid(hex: &str) -> Result<Vec<u8>, Error> {
    if !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(protocol_error("invalid stored DHCPv6 server DUID"));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let text = std::str::from_utf8(pair)
            .map_err(|_| protocol_error("invalid DHCPv6 DUID text"))?;
        bytes.push(
            u8::from_str_radix(text, 16)
                .map_err(|_| protocol_error("invalid DHCPv6 DUID hex"))?,
        );
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn random_transaction_id() -> Result<[u8; 3], Error> {
    let mut bytes = [0_u8; 3];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| {
            io_error("read DHCPv6 transaction randomness", &error)
        })?;
    if bytes == [0, 0, 0] {
        bytes[2] = 1;
    }
    Ok(bytes)
}

fn deadline_from_seconds(now_unix_ms: u64, seconds: u32) -> u64 {
    if seconds == u32::MAX {
        now_unix_ms.saturating_add(100 * 365 * 24 * 60 * 60 * 1000)
    } else {
        now_unix_ms.saturating_add(u64::from(seconds).saturating_mul(1000))
    }
}

fn check_cancelled<F>(cancelled: &F) -> Result<(), Error>
where
    F: Fn() -> bool,
{
    if cancelled() {
        Err(Error::new(
            ErrorCode::Cancelled,
            "DHCPv6 worker was cancelled",
            Retryability::Never,
        ))
    } else {
        Ok(())
    }
}

fn timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} exceeded its deadline"),
        Retryability::AfterDelay,
    )
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Protocol, message, Retryability::AfterDelay)
}

fn io_error(operation: &str, error: &io::Error) -> Error {
    Error::from_io(operation, error)
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Owned input for one long-lived DHCPv6 session.
#[derive(Debug, Clone)]
pub struct Dhcp6SessionConfig {
    pub profile: String,
    pub link: Interface,
    pub network_key: String,
    pub profile_generation: u64,
    pub iaid: u32,
    pub stateless: bool,
    pub request_prefix_delegation: bool,
    pub previous: Option<DhcpLease6>,
    pub timeout_sec: u32,
}

/// One long-lived DHCPv6 client session.
///
/// Stateful sessions are driven by mozim. Stateless sessions use the
/// socket-level Information-Request client because the pinned mozim release
/// has no stateless mode.
pub struct Dhcp6Session {
    config: Dhcp6SessionConfig,
    backend: Dhcp6SessionBackend,
}

enum Dhcp6SessionBackend {
    Mozim {
        client: Box<DhcpV6Client>,
        last_lease: Option<DhcpV6Lease>,
    },
    Stateless {
        last_lease: Option<DhcpLease6>,
    },
}

impl Dhcp6Session {
    pub async fn start(config: Dhcp6SessionConfig) -> Result<Self, Error> {
        if config.stateless {
            return Ok(Self {
                config,
                backend: Dhcp6SessionBackend::Stateless { last_lease: None },
            });
        }
        let mut config = config;
        if ipv6_link_local_address(&config.link).is_none() {
            refresh_ipv6_link_local_address(&mut config.link);
        }
        let mozim = mozim6_config(&config)?;
        let previous = config
            .previous
            .as_ref()
            .map(|lease| mozim6_lease_from_saved(lease, &config))
            .transpose()?;
        let client = DhcpV6Client::init(mozim, previous)
            .await
            .map_err(|error| mozim6_error("start DHCPv6 session", error))?;
        Ok(Self {
            config,
            backend: Dhcp6SessionBackend::Mozim {
                client: Box::new(client),
                last_lease: None,
            },
        })
    }

    pub async fn next(&mut self) -> Result<DhcpLease6, Error> {
        match &mut self.backend {
            Dhcp6SessionBackend::Mozim { client, last_lease } => loop {
                if let DhcpV6State::Done(lease) =
                    client.run().await.map_err(|error| {
                        mozim6_error("run DHCPv6 session", error)
                    })?
                {
                    *last_lease = Some(lease.as_ref().clone());
                    return lease6_from_mozim(&self.config, &lease);
                }
            },
            Dhcp6SessionBackend::Stateless { last_lease } => {
                stateless_next(&self.config, last_lease).await
            }
        }
    }

    pub async fn release(&mut self) -> Result<(), Error> {
        let Dhcp6SessionBackend::Mozim { client, last_lease } =
            &mut self.backend
        else {
            return Ok(());
        };
        let Some(lease) = last_lease.as_ref() else {
            return Ok(());
        };
        client
            .release(lease)
            .await
            .map_err(|error| mozim6_error("release DHCPv6 lease", error))
    }
}

async fn stateless_next(
    config: &Dhcp6SessionConfig,
    last_lease: &mut Option<DhcpLease6>,
) -> Result<DhcpLease6, Error> {
    if let Some(previous) = last_lease.as_ref() {
        let now = unix_time_ms();
        if previous.renew_at_unix_ms > now {
            tokio::time::sleep(Duration::from_millis(
                previous.renew_at_unix_ms - now,
            ))
            .await;
        }
    }
    let owned = config.clone();
    let previous = last_lease.clone();
    let timeout = Duration::from_secs(u64::from(config.timeout_sec.min(2)));
    let lease = tokio::task::spawn_blocking(move || {
        let request = Dhcp6ExchangeRequest {
            profile: &owned.profile,
            link: &owned.link,
            network_key: &owned.network_key,
            profile_generation: owned.profile_generation,
            iaid: owned.iaid,
            stateless: true,
            request_prefix_delegation: false,
            onlink_prefixes: &[],
            previous: previous.as_ref(),
        };
        Dhcp6Client::new().exchange(request, Instant::now() + timeout, || false)
    })
    .await
    .map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("DHCPv6 stateless worker failed: {error}"),
            Retryability::Never,
        )
    })??;
    *last_lease = Some(lease.clone());
    Ok(lease)
}

/// Returns the interface's IPv6 link-local address, if one is present.
pub fn ipv6_link_local_address(link: &Interface) -> Option<Ipv6Addr> {
    link.base()
        .ipv6
        .as_ref()?
        .addresses
        .as_deref()?
        .iter()
        .find_map(|address| match address.ip {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => Some(ip),
            _ => None,
        })
}

fn refresh_ipv6_link_local_address(link: &mut Interface) -> Option<Ipv6Addr> {
    let address = live_ipv6_link_local_address(link)?;
    let ipv6 =
        link.base_mut()
            .ipv6
            .get_or_insert_with(|| zyri::InterfaceIpv6 {
                enabled: Some(true),
                ..zyri::InterfaceIpv6::default()
            });
    ipv6.addresses
        .get_or_insert_with(Vec::new)
        .push(zyri::InterfaceIpAddr {
            ip: IpAddr::V6(address),
            prefix_length: 64,
            valid_life_time: None,
            preferred_life_time: None,
        });
    Some(address)
}

fn live_ipv6_link_local_address(link: &Interface) -> Option<Ipv6Addr> {
    let content = fs::read_to_string("/proc/net/if_inet6").ok()?;
    parse_proc_net_if_inet6(&content, link.base().ifindex, link.name())
}

fn parse_proc_net_if_inet6(
    content: &str,
    ifindex: u32,
    name: &str,
) -> Option<Ipv6Addr> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (
            Some(raw_address),
            Some(raw_index),
            Some(_),
            Some(scope),
            Some(flags),
            Some(device),
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            continue;
        };
        if device != name
            || u32::from_str_radix(raw_index, 16).ok() != Some(ifindex)
            || scope != "20"
        {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            continue;
        };
        // IFA_F_TENTATIVE and IFA_F_DADFAILED addresses are not usable yet.
        if flags & 0x40 != 0 || flags & 0x08 != 0 {
            continue;
        }
        let Some(address) = parse_proc_ipv6(raw_address) else {
            continue;
        };
        if address.is_unicast_link_local() {
            return Some(address);
        }
    }
    None
}

fn parse_proc_ipv6(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }
    let mut octets = [0_u8; 16];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate()
    {
        let value = std::str::from_utf8(chunk).ok()?;
        octets[index] = u8::from_str_radix(value, 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
}

fn mozim6_config(
    config: &Dhcp6SessionConfig,
) -> Result<MozimDhcp6Config, Error> {
    if config.link.base().ifindex == 0 {
        return Err(invalid("DHCPv6 cannot use an interface with index zero"));
    }
    let Some(link_local) = ipv6_link_local_address(&config.link) else {
        return Err(Error::new(
            ErrorCode::DependencyUnavailable,
            format!(
                "DHCPv6 requires an IPv6 link-local address on {}",
                config.link.name()
            ),
            Retryability::AfterDelay,
        ));
    };
    let mode = if config.request_prefix_delegation {
        MozimDhcp6Mode::PrefixDelegation(0)
    } else {
        MozimDhcp6Mode::NonTemporaryAddresses
    };
    let mut mozim = MozimDhcp6Config::new(config.link.name(), mode);
    mozim
        .set_iface_index(config.link.base().ifindex)
        .set_link_local_ip(link_local)
        .set_iaid(config.iaid)
        .set_timeout_sec(config.timeout_sec);
    if let Some(mac) = config.link.base().mac_address.as_deref() {
        let mac = zyri::parse_mac_address(mac)?;
        mozim.set_duid_by_iface_mac(&mac);
    }
    Ok(mozim)
}

fn lease6_from_mozim(
    config: &Dhcp6SessionConfig,
    lease: &DhcpV6Lease,
) -> Result<DhcpLease6, Error> {
    let now = unix_time_ms();
    let duration = lease.valid_time_sec.max(1);
    let t1 = lease.t1_sec.clamp(1, duration);
    let t2 = lease.t2_sec.clamp(t1, duration);
    let preferred_until = now.saturating_add(
        u64::from(lease.preferred_time_sec).saturating_mul(1000),
    );
    let valid_until =
        now.saturating_add(u64::from(duration).saturating_mul(1000));
    let prefix = IpPrefix::new(IpAddr::V6(lease.address), lease.prefix_len)?;
    let (addresses, delegated_prefixes) =
        if lease.ia_type == Some(DhcpV6IaType::PrefixDelegation) {
            (
                Vec::new(),
                vec![Dhcp6DelegatedPrefix {
                    prefix,
                    preferred_until_unix_ms: preferred_until,
                    valid_until_unix_ms: valid_until,
                }],
            )
        } else {
            (
                vec![Dhcp6Address {
                    address: prefix,
                    preferred_until_unix_ms: preferred_until,
                    valid_until_unix_ms: valid_until,
                }],
                Vec::new(),
            )
        };
    let lease = DhcpLease6 {
        profile: config.profile.clone(),
        link: config.link.link_id(),
        network_key: config.network_key.clone(),
        profile_generation: config.profile_generation,
        iaid: config.iaid,
        server_duid: hex(&lease.srv_duid.to_bytes()),
        addresses,
        delegated_prefixes,
        dns_servers: lease.dns_srvs.clone(),
        search_domains: lease.domain_list.clone(),
        renewed_at_unix_ms: now,
        renew_at_unix_ms: now.saturating_add(u64::from(t1) * 1000),
        rebind_at_unix_ms: now.saturating_add(u64::from(t2) * 1000),
        expires_at_unix_ms: now.saturating_add(u64::from(duration) * 1000),
    };
    lease.validate()?;
    Ok(lease)
}

fn mozim6_lease_from_saved(
    lease: &DhcpLease6,
    config: &Dhcp6SessionConfig,
) -> Result<DhcpV6Lease, Error> {
    lease.validate()?;
    let (address, prefix_len, ia_type) =
        if let Some(prefix) = lease.delegated_prefixes.first() {
            (
                ipv6(prefix.prefix.address)?,
                prefix.prefix.prefix_len,
                DhcpV6IaType::PrefixDelegation,
            )
        } else if let Some(address) = lease.addresses.first() {
            (
                ipv6(address.address.address)?,
                address.address.prefix_len,
                DhcpV6IaType::NonTemporaryAddresses,
            )
        } else {
            return Err(invalid("DHCPv6 lease has no address or prefix"));
        };
    let mut saved = DhcpV6Lease::default();
    saved.address = address;
    saved.prefix_len = prefix_len;
    saved.iaid = config.iaid;
    saved.ia_type = Some(ia_type);
    saved.t1_sec = u32::try_from(
        lease
            .renew_at_unix_ms
            .saturating_sub(lease.renewed_at_unix_ms)
            / 1000,
    )
    .unwrap_or(u32::MAX)
    .max(1);
    saved.t2_sec = u32::try_from(
        lease
            .rebind_at_unix_ms
            .saturating_sub(lease.renewed_at_unix_ms)
            / 1000,
    )
    .unwrap_or(u32::MAX)
    .max(saved.t1_sec.saturating_add(1));
    saved.valid_time_sec = u32::try_from(
        lease
            .expires_at_unix_ms
            .saturating_sub(lease.renewed_at_unix_ms)
            / 1000,
    )
    .unwrap_or(u32::MAX)
    .max(saved.t2_sec.saturating_add(1));
    saved.preferred_time_sec = saved.valid_time_sec;
    saved.srv_duid = DhcpV6Duid::from_bytes(&unhex(&lease.server_duid)?);
    saved.cli_duid = DhcpV6Duid::from_bytes(&[]);
    saved.dns_srvs = lease.dns_servers.clone();
    saved.domain_list = lease.search_domains.clone();
    Ok(saved)
}

fn mozim6_error(operation: &str, error: mozim::DhcpError) -> Error {
    let code = match error.kind() {
        MozimV6ErrorKind::Timeout => ErrorCode::Timeout,
        MozimV6ErrorKind::InvalidArgument
        | MozimV6ErrorKind::InvalidDhcpMessage => ErrorCode::InvalidRequest,
        _ => ErrorCode::DependencyUnavailable,
    };
    Error::new(
        code,
        format!("{operation}: {error}"),
        Retryability::AfterDelay,
    )
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn ipv6(address: IpAddr) -> Result<Ipv6Addr, Error> {
    match address {
        IpAddr::V6(address) => Ok(address),
        IpAddr::V4(_) => Err(invalid("expected an IPv6 address")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Result<Vec<u8>, Error> {
    if !value.len().is_multiple_of(2) {
        return Err(invalid("invalid hexadecimal DUID"));
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| {
            std::str::from_utf8(chunk)
                .ok()
                .and_then(|text| u8::from_str_radix(text, 16).ok())
                .ok_or_else(|| invalid("invalid hexadecimal DUID"))
        })
        .collect()
}

#[cfg(test)]
#[path = "../../unit_tests/linux/ipv6_dhcp6.rs"]
mod tests;
