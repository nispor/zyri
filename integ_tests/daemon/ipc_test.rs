// SPDX-License-Identifier: Apache-2.0

use std::{
    io::Write,
    os::unix::net::{UnixDatagram, UnixStream},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::ErrorCode;
use zyri_integ_tests::support::{Binary, TestDirectory, test_directory};
use zyri_ipc::{
    Client, ClientHello, Command, ConnectionFailure, MAX_FRAME_BYTES,
    ReplyPayload, ReplyResult, Request, RequestId, ServerFrame, ServerHello,
    read_frame, write_frame,
};
use zyrid::{Daemon, DaemonConfig};

struct RunningDaemon {
    _directory: TestDirectory,
    socket: PathBuf,
    stop: zyrid::StopHandle,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningDaemon {
    fn start(socket: PathBuf, directory: TestDirectory) -> Self {
        Self::start_with_client_limit(socket, directory, 8)
    }

    fn start_with_client_limit(
        socket: PathBuf,
        directory: TestDirectory,
        max_clients: usize,
    ) -> Self {
        let state_directory = directory.join("state");
        let daemon = Daemon::bind(
            DaemonConfig {
                socket_path: socket.clone(),
                state_directory: state_directory.clone(),
                config_directory: Some(
                    state_directory.with_file_name("config"),
                ),
                resolver_path: directory.join("resolv.conf"),
                restore_policy: zyri_ipc::RestorePolicy::Degraded,
                max_clients,
            },
            vec!["test".to_owned()],
        )
        .expect("bind daemon");
        let stop = daemon.stop_handle();
        let ready = daemon.readiness_handle();
        let thread = thread::spawn(move || daemon.run().expect("run daemon"));
        wait_for_path(&socket, Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.is_ready() {
            assert!(
                Instant::now() < deadline,
                "daemon did not become API-ready"
            );
            thread::sleep(Duration::from_millis(10));
        }
        Self {
            _directory: directory,
            socket,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("join daemon");
        }
    }
}

fn start_daemon(directory: TestDirectory) -> RunningDaemon {
    let socket = directory.socket();
    RunningDaemon::start(socket, directory)
}

fn start_daemon_with_client_limit(
    directory: TestDirectory,
    max_clients: usize,
) -> RunningDaemon {
    let socket = directory.socket();
    RunningDaemon::start_with_client_limit(socket, directory, max_clients)
}

fn wait_for_path(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[rstest]
fn client_commands_and_non_root_redaction_work(test_directory: TestDirectory) {
    let daemon = start_daemon(test_directory);
    let mut client = Client::connect(&daemon.socket).expect("connect");

    assert!(matches!(
        client.execute(Command::Ping, 1_000).expect("ping"),
        ReplyPayload::Pong { .. }
    ));
    let status = client
        .execute(
            Command::Status {
                include_secrets: false,
            },
            1_000,
        )
        .expect("status");
    let ReplyPayload::Status { status } = status else {
        panic!("unexpected status payload");
    };
    assert!(!status.access.privileged);
    assert_eq!(status.secret_material.serialized(), "[redacted]");
    let observed = status.observed.expect("observed network state");
    assert!(!observed.interfaces.is_empty());
    let health = status.observation.expect("observation health");
    assert!(
        !health.monitor_connected,
        "idle daemon must release the rtnetlink monitor"
    );

    let secret_error = client
        .execute(
            Command::Status {
                include_secrets: true,
            },
            1_000,
        )
        .expect_err("non-root secret query must fail");
    assert_eq!(secret_error.code(), ErrorCode::PermissionDenied);

    assert!(matches!(
        client
            .execute(Command::Capabilities, 1_000)
            .expect("capabilities"),
        ReplyPayload::Capabilities { .. }
    ));

    let running = client
        .execute(Command::ShowRunning, 1_000)
        .expect("running state");
    let ReplyPayload::RunningState { link_metadata, .. } = running else {
        panic!("unexpected running state payload");
    };
    assert!(!link_metadata.is_empty());
    assert!(
        link_metadata.iter().all(|link| link.ifindex != 0),
        "running-state metadata must include kernel ifindexes"
    );
}

#[rstest]
fn network_state_version_mismatch_is_typed_and_connection_is_closed(
    test_directory: TestDirectory,
) {
    let daemon = start_daemon(test_directory);
    let error = Client::connect_with_hello(
        &daemon.socket,
        ClientHello {
            network_state_version: zyri::NETWORK_STATE_VERSION + 1,
        },
    )
    .expect_err("incompatible client must be rejected");

    assert_eq!(error.code(), ErrorCode::Protocol);
    assert!(error.message().contains("incompatible handshake"));
    let mut client =
        Client::connect(&daemon.socket).expect("daemon remains live");
    client.execute(Command::Ping, 1_000).expect("ping");
}

#[rstest]
fn saturated_client_limit_returns_a_typed_handshake_error(
    test_directory: TestDirectory,
) {
    let daemon = start_daemon_with_client_limit(test_directory, 1);
    let _idle_client =
        UnixStream::connect(&daemon.socket).expect("hold client slot");

    let error = Client::connect(&daemon.socket)
        .expect_err("second client must be rejected");
    assert_eq!(error.code(), ErrorCode::TooManyConnection);
}

#[rstest]
fn oversized_malformed_and_truncated_frames_fail_cleanly(
    test_directory: TestDirectory,
) {
    let daemon = start_daemon(test_directory);

    let mut oversized = UnixStream::connect(&daemon.socket).expect("connect");
    oversized
        .write_all(
            &(u32::try_from(MAX_FRAME_BYTES + 1).expect("frame size"))
                .to_be_bytes(),
        )
        .expect("write oversized header");
    let failure: ConnectionFailure =
        read_frame(&mut oversized).expect("typed oversized failure");
    assert_eq!(failure.error.code(), ErrorCode::Protocol);

    let mut malformed = UnixStream::connect(&daemon.socket).expect("connect");
    malformed.write_all(&1_u32.to_be_bytes()).expect("header");
    malformed.write_all(b"{").expect("malformed body");
    let failure: ConnectionFailure =
        read_frame(&mut malformed).expect("typed malformed failure");
    assert_eq!(failure.error.code(), ErrorCode::Protocol);

    let mut truncated = UnixStream::connect(&daemon.socket).expect("connect");
    truncated.write_all(&100_u32.to_be_bytes()).expect("header");
    truncated.write_all(b"short").expect("partial body");
    drop(truncated);
    thread::sleep(Duration::from_millis(20));

    let mut client =
        Client::connect(&daemon.socket).expect("daemon remains live");
    client.execute(Command::Ping, 1_000).expect("ping");
}

#[rstest]
fn raw_request_ids_are_echoed_and_zero_is_rejected(
    test_directory: TestDirectory,
) {
    let daemon = start_daemon(test_directory);
    let mut stream = UnixStream::connect(&daemon.socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("timeout");
    write_frame(&mut stream, &ClientHello::current()).expect("hello");
    let hello: ServerHello = read_frame(&mut stream).expect("server hello");
    assert_eq!(hello, ServerHello::accepted());

    write_frame(
        &mut stream,
        &Request {
            request_id: RequestId::new(0),
            deadline_ms: 100,
            command: Command::Ping,
        },
    )
    .expect("request");
    let frame: ServerFrame = read_frame(&mut stream).expect("reply");
    let ServerFrame::Reply { reply } = frame else {
        panic!("expected a terminal reply frame");
    };
    assert_eq!(reply.request_id, RequestId::new(0));
    let ReplyResult::Error { error } = reply.result else {
        panic!("zero request ID must fail");
    };
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[rstest]
#[case(libc::SIGTERM, "SIGTERM")]
#[case(libc::SIGINT, "SIGINT")]
fn shutdown_signal_stops_foreground_daemon_and_removes_socket(
    test_directory: TestDirectory,
    #[case] signal: libc::c_int,
    #[case] signal_name: &str,
) {
    let directory = test_directory;
    let socket = directory.socket();
    let state_directory = directory.join("state");
    let config_directory = directory.join("config");
    let binary = Binary::Zyrid.path();
    let notify_path = directory.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).expect("bind notify socket");
    notify
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set notify timeout");
    let mut child = ProcessCommand::new(binary)
        .args([
            "--socket",
            socket.to_str().expect("UTF-8 socket"),
            "--state-dir",
            state_directory.to_str().expect("UTF-8 state directory"),
            "--config-dir",
            config_directory.to_str().expect("UTF-8 config directory"),
        ])
        .env("NOTIFY_SOCKET", &notify_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zyrid");
    let mut ready = [0_u8; 64];
    let length = notify.recv(&mut ready).expect("receive READY=1");
    assert_eq!(&ready[..length], b"READY=1");
    wait_for_path(&socket, Duration::from_secs(3));

    // SAFETY: the PID belongs to the child process created above and the
    // signal only requests its graceful foreground shutdown.
    let result = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
    assert_eq!(
        result,
        0,
        "send {signal_name}: {}",
        std::io::Error::last_os_error()
    );
    let status = child.wait().expect("wait for zyrid");
    assert!(status.success(), "zyrid did not exit successfully");
    assert!(!socket.exists(), "daemon did not remove its socket");
}

#[rstest]
fn root_peer_probe_child() {
    let Ok(socket) = std::env::var("ZYRI_ROOT_PEER_SOCKET") else {
        return;
    };
    let mut client = Client::connect(socket).expect("root child connect");
    let status = client
        .execute(
            Command::Status {
                include_secrets: true,
            },
            1_000,
        )
        .expect("root secret status");
    let ReplyPayload::Status { status } = status else {
        panic!("unexpected status payload");
    };
    assert!(status.access.privileged);
    assert!(status.secret_material.is_revealed());
    assert_ne!(status.secret_material.serialized(), "[redacted]");
    assert_eq!(status.secret_material.serialized().len(), 64);

    assert!(matches!(
        client
            .execute(Command::Capabilities, 1_000)
            .expect("root caps"),
        ReplyPayload::Capabilities { .. }
    ));
}

#[rstest]
fn actual_root_peer_credentials_authorize_secrets_and_mutation(
    test_directory: TestDirectory,
) {
    if std::env::var_os("ZYRI_ROOT_PEER_SOCKET").is_some() {
        return;
    }
    if !is_effective_root() {
        let available = ProcessCommand::new("sudo")
            .args(["-n", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        assert!(
            available,
            "root peer coverage requires UID 0 or passwordless sudo"
        );
    }

    let daemon = start_daemon(test_directory);
    let executable = std::env::current_exe().expect("current test executable");
    let mut command = if is_effective_root() {
        ProcessCommand::new(executable)
    } else {
        let mut command = ProcessCommand::new("sudo");
        command.args(["-n", "env"]);
        command.arg(format!(
            "ZYRI_ROOT_PEER_SOCKET={}",
            Path::new(&daemon.socket).display()
        ));
        command.arg(executable);
        command
    };
    if is_effective_root() {
        command.env(
            "ZYRI_ROOT_PEER_SOCKET",
            Path::new(&daemon.socket).display().to_string(),
        );
    }
    let status = command
        .args(["--exact", "root_peer_probe_child", "--nocapture"])
        .status()
        .expect("run root peer probe");
    assert!(status.success(), "root peer probe failed");
}

fn is_effective_root() -> bool {
    nix::unistd::geteuid().is_root()
}
