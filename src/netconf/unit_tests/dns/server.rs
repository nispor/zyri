// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use mudz::{DnsClass, DnsPacket, DnsResourceRecord, DnsResponseCode, DnsType};
use zyri::{
    DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, Error, ErrorCode,
    IpFamily, NetworkState, RoutePathStatus,
};

use super::{DnsServer, DnsServerOptions};
use crate::dns::route::{DnsEnvironment, RoutePath};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    Udp,
    Tcp,
}

type Handler = Arc<dyn Fn(&[u8], Wire) -> Vec<u8> + Send + Sync>;

struct TestUpstream {
    address: SocketAddr,
    udp_queries: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl TestUpstream {
    fn start(handler: Handler) -> Self {
        Self::start_on(Ipv4Addr::LOCALHOST, handler)
    }

    fn start_on(ip: Ipv4Addr, handler: Handler) -> Self {
        let (udp, tcp) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind((ip, 0)).expect("bind upstream UDP");
                let address = udp.local_addr().expect("upstream address");
                match TcpListener::bind(address) {
                    Ok(tcp) => Some((udp, tcp)),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AddrInUse =>
                    {
                        None
                    }
                    Err(error) => panic!("bind upstream TCP: {error}"),
                }
            })
            .expect("find a shared upstream UDP/TCP port");
        Self::start_with_sockets(udp, tcp, handler)
    }

    fn start_at(address: SocketAddr, handler: Handler) -> Self {
        let udp = UdpSocket::bind(address).expect("bind upstream UDP address");
        let tcp =
            TcpListener::bind(address).expect("bind upstream TCP address");
        Self::start_with_sockets(udp, tcp, handler)
    }

    fn start_with_sockets(
        udp: UdpSocket,
        tcp: TcpListener,
        handler: Handler,
    ) -> Self {
        udp.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set upstream UDP timeout");
        let address = udp.local_addr().expect("upstream address");
        tcp.set_nonblocking(true).expect("nonblocking upstream TCP");
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let udp_queries_task = Arc::clone(&udp_queries);
        let udp_stop = Arc::clone(&stop);
        let udp_handler = Arc::clone(&handler);
        let udp_handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            while !udp_stop.load(Ordering::Acquire) {
                match udp.recv_from(&mut buffer) {
                    Ok((length, peer)) => {
                        udp_queries_task.fetch_add(1, Ordering::AcqRel);
                        let response =
                            udp_handler(&buffer[..length], Wire::Udp);
                        if !response.is_empty() {
                            let _ = udp.send_to(&response, peer);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });

        let tcp_queries_task = Arc::clone(&tcp_queries);
        let tcp_stop = Arc::clone(&stop);
        let tcp_handler = Arc::clone(&handler);
        let tcp_handle = thread::spawn(move || {
            while !tcp_stop.load(Ordering::Acquire) {
                let (mut stream, _) = match tcp.accept() {
                    Ok(connection) => connection,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let mut length = [0_u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut packet =
                    vec![0_u8; usize::from(u16::from_be_bytes(length))];
                if packet.is_empty() || stream.read_exact(&mut packet).is_err()
                {
                    continue;
                }
                tcp_queries_task.fetch_add(1, Ordering::AcqRel);
                let response = tcp_handler(&packet, Wire::Tcp);
                if let Ok(length) = u16::try_from(response.len())
                    && stream.write_all(&length.to_be_bytes()).is_ok()
                {
                    let _ = stream.write_all(&response);
                }
            }
        });

        Self {
            address,
            udp_queries,
            tcp_queries,
            stop,
            handles: vec![udp_handle, tcp_handle],
        }
    }

    fn queries(&self) -> usize {
        self.udp_queries.load(Ordering::Acquire)
            + self.tcp_queries.load(Ordering::Acquire)
    }
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

struct FakeEnvironment {
    paths: Mutex<HashMap<IpAddr, RoutePath>>,
    default_path: RoutePath,
    interface: Mutex<Option<String>>,
}

impl FakeEnvironment {
    fn new() -> Self {
        Self {
            paths: Mutex::new(HashMap::new()),
            default_path: unicast_path(None),
            interface: Mutex::new(Some("eth0".to_owned())),
        }
    }

    fn set_path(&self, address: IpAddr, path: RoutePath) {
        self.paths.lock().expect("paths").insert(address, path);
    }
}

impl DnsEnvironment for FakeEnvironment {
    fn resolve_interface(
        &self,
        _profile: &str,
        _observed: Option<&NetworkState>,
    ) -> Option<String> {
        self.interface.lock().expect("interface").clone()
    }

    fn route_path(
        &self,
        address: IpAddr,
        _interface: Option<&str>,
        _mark: Option<u32>,
        _observed: Option<&NetworkState>,
    ) -> Result<RoutePath, Error> {
        Ok(self
            .paths
            .lock()
            .expect("paths")
            .get(&address)
            .cloned()
            .unwrap_or_else(|| self.default_path.clone()))
    }
}

fn unicast_path(gateway: Option<Ipv4Addr>) -> RoutePath {
    RoutePath::Unicast {
        family: IpFamily::Ipv4,
        table: 254,
        output_interface: None,
        source: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        gateway: gateway.map(IpAddr::V4),
        metric: Some(100),
        kind: "unicast".to_owned(),
    }
}

fn group(id: &str, domains: &[&str], upstream: SocketAddr) -> DnsGroupDesired {
    DnsGroupDesired {
        id: id.to_owned(),
        domains: domains.iter().map(|value| (*value).to_owned()).collect(),
        upstreams: vec![DnsUpstreamDesired {
            address: upstream.ip(),
            port: upstream.port(),
            interface: None,
            mark: None,
        }],
        disable_ipv6: false,
        from_dhcp: false,
    }
}

fn desired(
    default_group: &str,
    groups: Vec<DnsGroupDesired>,
    max_entries: usize,
) -> DnsCacheDesired {
    DnsCacheDesired {
        default_group: default_group.to_owned(),
        groups,
        max_entries,
        ..DnsCacheDesired::default()
    }
}

fn free_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind temporary UDP socket")
        .local_addr()
        .expect("temporary UDP address")
        .port()
}

fn free_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind temporary TCP socket")
        .local_addr()
        .expect("temporary TCP address")
        .port()
}

fn free_shared_address() -> SocketAddr {
    for _ in 0..50 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind temporary UDP socket");
        let address = udp.local_addr().expect("temporary UDP address");
        if TcpListener::bind(address).is_ok() {
            return address;
        }
    }
    panic!("could not find a free shared UDP/TCP address");
}

fn start_server(
    desired: &DnsCacheDesired,
    environment: Arc<FakeEnvironment>,
) -> DnsServer {
    for _ in 0..16 {
        let options = DnsServerOptions {
            udp_bind: Some((Ipv4Addr::LOCALHOST, free_udp_port()).into()),
            tcp_bind: Some((Ipv4Addr::LOCALHOST, free_tcp_port()).into()),
        };
        match DnsServer::start_with_options(
            desired,
            Arc::clone(&environment) as Arc<dyn DnsEnvironment>,
            None,
            options,
        ) {
            Ok(server) => return server,
            Err(error) if error.code() == ErrorCode::AlreadyExists => continue,
            Err(error) => panic!("start DNS server: {error}"),
        }
    }
    panic!("could not allocate DNS listener ports");
}

fn query(name: &str, id: u16) -> Vec<u8> {
    query_type(name, id, DnsType::A)
}

fn query_type(name: &str, id: u16, kind: DnsType) -> Vec<u8> {
    let mut packet = DnsPacket::new_query(name, kind).expect("build DNS query");
    packet.header.id = id;
    packet.to_bytes()
}

fn answer_response(query: &[u8], ttl: u32, answers: u16) -> Vec<u8> {
    let query = DnsPacket::parse(query).expect("parse query");
    let question = query.first_question().expect("question").clone();
    let mut response = DnsPacket::new_reply(
        query.header.id,
        DnsResponseCode::NoError,
        question.domain.clone(),
        question.kind,
        question.class,
        query.header.rd,
    );
    response.header.ancount = answers;
    for index in 0..answers {
        response.answers.push(DnsResourceRecord::new(
            question.domain.clone(),
            DnsType::A,
            DnsClass::IN,
            ttl,
            vec![192, 0, 2, u8::try_from(index % 250).expect("octet")],
        ));
    }
    response.to_bytes()
}

fn negative_response(query: &[u8]) -> Vec<u8> {
    let query = DnsPacket::parse(query).expect("parse query");
    let question = query.first_question().expect("question").clone();
    DnsPacket::new_reply(
        query.header.id,
        DnsResponseCode::NxDomain,
        question.domain.clone(),
        question.kind,
        question.class,
        query.header.rd,
    )
    .to_bytes()
}

fn truncated_response(query: &[u8]) -> Vec<u8> {
    let query = DnsPacket::parse(query).expect("parse query");
    let question = query.first_question().expect("question").clone();
    let mut response = DnsPacket::new_reply(
        query.header.id,
        DnsResponseCode::NoError,
        question.domain.clone(),
        question.kind,
        question.class,
        query.header.rd,
    );
    response.header.tc = true;
    response.to_bytes()
}

fn udp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let socket =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client UDP");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    socket.send_to(packet, address).expect("send query");
    let mut buffer = vec![0_u8; 65_535];
    let length = socket.recv(&mut buffer).expect("receive reply");
    buffer.truncate(length);
    buffer
}

fn tcp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("connect TCP");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("TCP timeout");
    stream
        .write_all(
            &u16::try_from(packet.len())
                .expect("query length")
                .to_be_bytes(),
        )
        .expect("write length");
    stream.write_all(packet).expect("write query");
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).expect("read length");
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut response).expect("read reply");
    response
}

fn rcode(response: &[u8]) -> DnsResponseCode {
    DnsPacket::parse(response)
        .expect("parse response")
        .header
        .rcode
}

fn answer_handler(ttl: u32) -> Handler {
    Arc::new(move |query: &[u8], _wire: Wire| answer_response(query, ttl, 1))
}

#[test]
fn cache_hits_group_matching_and_network_change_keep_cached_replies() {
    let default = TestUpstream::start(answer_handler(300));
    let corp = TestUpstream::start_on(
        Ipv4Addr::new(127, 0, 0, 2),
        answer_handler(300),
    );
    let environment = Arc::new(FakeEnvironment::new());
    let mut server = start_server(
        &desired(
            "default",
            vec![
                group("default", &[], default.address),
                group("corp", &["example.test"], corp.address),
            ],
            64,
        ),
        Arc::clone(&environment),
    );
    let (udp, _tcp) = server.bound_addresses();

    let first = udp_query(udp, &query("host.example.test", 1));
    assert_eq!(rcode(&first), DnsResponseCode::NoError);
    assert_eq!(corp.queries(), 1);
    assert_eq!(default.queries(), 0);

    let _ = udp_query(udp, &query("host.example.test", 2));
    assert_eq!(corp.queries(), 1, "cache hit must not reach upstream");
    let _ = udp_query(udp, &query("other.test", 3));
    assert_eq!(default.queries(), 1);
    let _ = udp_query(udp, &query("host.example.test.evil", 4));
    assert_eq!(default.queries(), 2, "suffix must be label-aligned");

    server.reconcile(None);
    let _ = udp_query(udp, &query("host.example.test", 5));
    assert_eq!(corp.queries(), 1, "unchanged paths keep the cache");

    environment.set_path(
        corp.address.ip(),
        unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
    );
    server.reconcile(None);
    let _ = udp_query(udp, &query("host.example.test", 6));
    assert_eq!(
        corp.queries(),
        1,
        "a network change must keep cached replies"
    );
    let _ = udp_query(udp, &query("other.test", 7));
    assert_eq!(default.queries(), 2, "default cache must survive");

    let status = server.status();
    assert!(status.enabled);
    assert_eq!(status.groups.len(), 2);
    assert!(status.groups[1].path_generation >= 3);
    assert!(!status.groups[1].dirty);
    assert!(status.groups[1].upstreams[0].path.is_some());
}

#[test]
fn negative_and_zero_ttl_responses_are_cached_by_mudz() {
    let negative =
        TestUpstream::start(Arc::new(|query: &[u8], _wire: Wire| {
            negative_response(query)
        }));
    let server = start_server(
        &desired("default", vec![group("default", &[], negative.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, _tcp) = server.bound_addresses();
    let first = udp_query(udp, &query("missing.test", 1));
    assert_eq!(rcode(&first), DnsResponseCode::NxDomain);
    let _ = udp_query(udp, &query("missing.test", 2));
    assert_eq!(negative.queries(), 1, "negative response was not cached");

    let zero = TestUpstream::start(answer_handler(0));
    let server = start_server(
        &desired("default", vec![group("default", &[], zero.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, _tcp) = server.bound_addresses();
    let _ = udp_query(udp, &query("zero.test", 1));
    let _ = udp_query(udp, &query("zero.test", 2));
    assert_eq!(
        zero.queries(),
        1,
        "mudz clamps zero TTLs to its minimum cache lifetime"
    );
}

#[test]
fn truncated_udp_uses_tcp_and_respects_client_payload_size() {
    let upstream = TestUpstream::start(Arc::new(|query: &[u8], wire: Wire| {
        if wire == Wire::Udp {
            truncated_response(query)
        } else {
            answer_response(query, 300, 40)
        }
    }));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, tcp) = server.bound_addresses();

    let response = tcp_query(tcp, &query("large.test", 1));
    let parsed = DnsPacket::parse(&response).expect("TCP response");
    assert!(!parsed.header.tc);
    assert_eq!(parsed.answers.len(), 40);

    let response = udp_query(udp, &query("large.test", 2));
    let parsed = DnsPacket::parse(&response).expect("UDP response");
    assert!(parsed.header.tc, "UDP reply must be truncated");
}

#[test]
fn malformed_packets_do_not_terminate_the_server() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, _tcp) = server.bound_addresses();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    socket.send_to(&[0xff; 3], udp).expect("malformed send");
    socket
        .send_to(&[0xc0, 0x0c, 0, 0], udp)
        .expect("second malformed send");
    let response = udp_query(udp, &query("example.test", 1));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
}

#[test]
fn disabled_cache_forwards_every_query() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 0),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, _tcp) = server.bound_addresses();
    let _ = udp_query(udp, &query("example.test", 1));
    let _ = udp_query(udp, &query("example.test", 2));
    assert_eq!(upstream.queries(), 2);
    assert_eq!(server.status().max_entries, 0);
}

#[test]
fn bind_conflict_returns_actionable_error() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, tcp) = server.bound_addresses();
    let error = DnsServer::start_with_options(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()) as Arc<dyn DnsEnvironment>,
        None,
        DnsServerOptions {
            udp_bind: Some(udp),
            tcp_bind: Some(tcp),
        },
    )
    .expect_err("bind conflict");
    assert_eq!(error.code(), ErrorCode::AlreadyExists);
    assert!(error.message().contains(&udp.to_string()));
}

#[test]
fn status_exposes_route_paths_and_interface_failures() {
    let upstream = TestUpstream::start(answer_handler(300));
    let environment = Arc::new(FakeEnvironment::new());
    *environment.interface.lock().expect("interface") = None;
    let mut group = group("default", &[], upstream.address);
    group.upstreams[0].interface = Some("wan".to_owned());
    let mut server = start_server(
        &desired("default", vec![group], 64),
        Arc::clone(&environment),
    );
    let status = server.status();
    let path = status.groups[0].upstreams[0]
        .path
        .as_ref()
        .expect("path status");
    assert!(matches!(path, RoutePathStatus::Unreachable { .. }));
    assert!(status.groups[0].upstreams[0].error.is_some());
    assert!(!status.groups[0].dirty);

    *environment.interface.lock().expect("interface") = Some("eth0".to_owned());
    server.reconcile(None);
    let status = server.status();
    assert!(matches!(
        status.groups[0].upstreams[0].path,
        Some(RoutePathStatus::Unicast { .. })
    ));
    assert!(status.groups[0].upstreams[0].error.is_none());
}

#[test]
fn reconcile_retries_after_a_stopped_server_fails_to_restart() {
    let upstream = TestUpstream::start(answer_handler(300));
    let mut server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, tcp) = server.bound_addresses();
    server.running = None;
    let blocker = UdpSocket::bind(udp).expect("block server UDP port");
    server.reconcile(None);
    assert!(server.running.is_none());
    assert!(!server.status().enabled);
    drop(blocker);
    server.reconcile(None);
    assert!(server.running.is_some());
    assert!(server.status().enabled);
    assert_eq!(server.bound_addresses(), (udp, tcp));
    drop(server);
}

#[test]
fn shutdown_releases_listeners() {
    let upstream = TestUpstream::start(answer_handler(300));
    let server = start_server(
        &desired("default", vec![group("default", &[], upstream.address)], 64),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, tcp) = server.bound_addresses();
    let _ = udp_query(udp, &query("example.test", 1));
    server.shutdown();

    let udp_free = UdpSocket::bind(udp).is_ok();
    let tcp_free = TcpListener::bind(tcp).is_ok();
    assert!(udp_free, "UDP listener {udp} still bound after shutdown");
    assert!(tcp_free, "TCP listener {tcp} still bound after shutdown");
}

#[test]
fn upstream_mark_is_rejected() {
    let upstream = TestUpstream::start(answer_handler(300));
    let mut group = group("default", &[], upstream.address);
    group.upstreams[0].mark = Some(42);
    let error = DnsServer::start_with_options(
        &desired("default", vec![group], 64),
        Arc::new(FakeEnvironment::new()) as Arc<dyn DnsEnvironment>,
        None,
        DnsServerOptions::default(),
    )
    .expect_err("unsupported mark");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
}

#[test]
fn disable_ipv6_blocks_aaaa_queries_for_fallback_and_groups() {
    let default = TestUpstream::start(answer_handler(300));
    let corp = TestUpstream::start_on(
        Ipv4Addr::new(127, 0, 0, 2),
        answer_handler(300),
    );
    let mut corp_group = group("corp", &["example.test"], corp.address);
    corp_group.disable_ipv6 = true;
    let mut config = desired(
        "default",
        vec![group("default", &[], default.address), corp_group],
        64,
    );
    config.fallback_disable_ipv6 = true;
    let server = start_server(&config, Arc::new(FakeEnvironment::new()));
    let (udp, _tcp) = server.bound_addresses();

    let response = udp_query(udp, &query("host.example.test", 1));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(corp.queries(), 1);

    let response =
        udp_query(udp, &query_type("host.example.test", 2, DnsType::AAAA));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(
        corp.queries(),
        1,
        "AAAA query must not reach a disable-ipv6 group upstream"
    );

    let response = udp_query(udp, &query("other.test", 3));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(default.queries(), 1);

    let response = udp_query(udp, &query_type("other.test", 4, DnsType::AAAA));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(
        default.queries(),
        1,
        "AAAA query must not reach a disable-ipv6 fallback upstream"
    );
}

#[test]
fn empty_group_nameservers_block_matching_domains() {
    let default = TestUpstream::start(answer_handler(300));
    let mut blocked = group("blocked", &["ads.example"], default.address);
    blocked.upstreams.clear();
    let server = start_server(
        &desired(
            "default",
            vec![group("default", &[], default.address), blocked],
            64,
        ),
        Arc::new(FakeEnvironment::new()),
    );
    let (udp, _tcp) = server.bound_addresses();

    let response = udp_query(udp, &query("tracker.ads.example", 1));
    assert_eq!(rcode(&response), DnsResponseCode::NxDomain);
    assert_eq!(default.queries(), 0);

    let response = udp_query(udp, &query("other.test", 2));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(default.queries(), 1);
}

#[test]
fn load_etc_hosts_answers_local_names_before_upstream() {
    let upstream = TestUpstream::start(answer_handler(300));
    let mut config =
        desired("default", vec![group("default", &[], upstream.address)], 64);
    config.load_etc_hosts = true;
    let server = start_server(&config, Arc::new(FakeEnvironment::new()));
    let (udp, _tcp) = server.bound_addresses();
    let response = udp_query(udp, &query("localhost", 1));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(upstream.queries(), 0);

    config.load_etc_hosts = false;
    let server = start_server(&config, Arc::new(FakeEnvironment::new()));
    let (udp, _tcp) = server.bound_addresses();
    let response = udp_query(udp, &query("localhost", 2));
    assert_eq!(rcode(&response), DnsResponseCode::NoError);
    assert_eq!(upstream.queries(), 1);
}

#[test]
fn network_change_retries_previously_failed_upstream() {
    let address = free_shared_address();
    let environment = Arc::new(FakeEnvironment::new());
    let mut server = start_server(
        &desired("default", vec![group("default", &[], address)], 64),
        Arc::clone(&environment),
    );
    let (udp, _tcp) = server.bound_addresses();

    let failed = udp_query(udp, &query("retry.test", 1));
    assert_eq!(rcode(&failed), DnsResponseCode::ServFail);

    let upstream = TestUpstream::start_at(address, answer_handler(300));
    environment.set_path(
        address.ip(),
        unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
    );
    server.reconcile(None);
    std::thread::sleep(Duration::from_millis(50));

    let response = udp_query(udp, &query("retry.test", 2));
    assert_eq!(
        rcode(&response),
        DnsResponseCode::NoError,
        "network change must clear the failed upstream state"
    );
    assert_eq!(upstream.queries(), 1);
}
