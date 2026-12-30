// SPDX-License-Identifier: Apache-2.0

use std::{path::PathBuf, process::ExitCode, sync::atomic::Ordering};

use tokio::signal::unix::{Signal, SignalKind, signal};
use zyri_ipc::{DEFAULT_SOCKET_PATH, RestorePolicy};
use zyrid::{Daemon, DaemonConfig};

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::error!(target: "zyrid", "zyrid: {error}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filters = std::env::var("RUST_LOG")
        .ok()
        .filter(|filters| !filters.trim().is_empty())
        .unwrap_or_else(|| "debug".to_owned());
    let mut builder = env_logger::Builder::new();
    builder.parse_filters(&filters);
    // The YAML parser traces raw input before zyri can redact it.
    builder.filter_module("rmsd_yaml", log::LevelFilter::Off);
    builder.target(env_logger::Target::Stderr).init();
}

async fn run() -> Result<(), zyri::Error> {
    let mut socket_path = std::env::var_os("ZYRI_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let defaults = DaemonConfig::default();
    let mut state_directory = defaults.state_directory.clone();
    let mut config_directory = nix::unistd::geteuid()
        .is_root()
        .then(|| PathBuf::from(zyrid::DEFAULT_CONFIG_DIRECTORY));
    let mut resolver_path = defaults.resolver_path.clone();
    let mut restore_policy = defaults.restore_policy;
    let mut args = std::env::args_os().skip(1);
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--version") | Some("-V") => {
                println!("{}", zyrid::version_summary());
                return Ok(());
            }
            Some("--help") | Some("-h") => {
                println!(
                    "Usage: zyrid [--socket PATH] [--state-dir PATH] \
                     [--config-dir PATH] [--resolver-path PATH] \
                     [--restore-policy degraded|fail-closed]\n\nRun the Zyri \
                     control daemon in the foreground."
                );
                return Ok(());
            }
            Some("--socket") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument("--socket requires a path"));
                };
                socket_path = PathBuf::from(path);
            }
            Some("--state-dir") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument(
                        "--state-dir requires a path",
                    ));
                };
                state_directory = PathBuf::from(path);
            }
            Some("--config-dir") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument(
                        "--config-dir requires a path",
                    ));
                };
                config_directory = Some(PathBuf::from(path));
            }
            Some("--resolver-path") => {
                let Some(path) = args.next() else {
                    return Err(invalid_argument(
                        "--resolver-path requires a path",
                    ));
                };
                resolver_path = PathBuf::from(path);
            }
            Some("--restore-policy") => {
                let Some(value) = args.next() else {
                    return Err(invalid_argument(
                        "--restore-policy requires degraded or fail-closed",
                    ));
                };
                restore_policy = match value.to_str() {
                    Some("degraded") => RestorePolicy::Degraded,
                    Some("fail-closed") => RestorePolicy::FailClosed,
                    _ => {
                        return Err(invalid_argument(format!(
                            "invalid restore policy {value:?}"
                        )));
                    }
                };
            }
            _ => {
                return Err(invalid_argument(format!(
                    "unknown argument {argument:?}"
                )));
            }
        }
    }

    let (mut sigterm, mut sigint) = install_shutdown_signal_handlers()?;
    let daemon = Daemon::bind(
        DaemonConfig {
            socket_path: socket_path.clone(),
            state_directory,
            config_directory,
            resolver_path,
            restore_policy,
            ..DaemonConfig::default()
        },
        zyrid::enabled_features(),
    )?;
    log::info!(
        target: "zyrid",
        "{} listening on {}",
        zyrid::version_summary(),
        socket_path.display()
    );
    let stop = daemon.stop_handle();
    let shutdown = tokio::spawn(async move {
        tokio::select! {
            _ = sigterm.recv() => {
                log::info!(target: "zyrid", "SIGTERM requested shutdown");
            }
            _ = sigint.recv() => {
                log::info!(target: "zyrid", "SIGINT requested shutdown");
            }
        }
        stop.store(true, Ordering::Release);
    });
    let join_result = daemon.run_async().await;
    shutdown.abort();
    let _ = shutdown.await;
    let result = join_result;
    zyrid::notify_stopping();
    result
}

fn install_shutdown_signal_handlers() -> Result<(Signal, Signal), zyri::Error> {
    // SIGKILL cannot be caught or handled. The service manager escalates to
    // SIGKILL only after the configured stop timeout; startup recovery owns
    // cleanup for that case.
    let sigterm = signal(SignalKind::terminate()).map_err(|error| {
        zyri::Error::from_io("install SIGTERM handler", &error)
    })?;
    let sigint = signal(SignalKind::interrupt()).map_err(|error| {
        zyri::Error::from_io("install SIGINT handler", &error)
    })?;
    Ok((sigterm, sigint))
}

fn invalid_argument(message: impl Into<String>) -> zyri::Error {
    zyri::Error::new(
        zyri::ErrorCode::InvalidRequest,
        message,
        zyri::Retryability::Never,
    )
}
