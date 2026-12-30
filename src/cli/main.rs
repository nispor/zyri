// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use zyri::{
    BaseInterface, BondMode, Error, ErrorCode, ErrorContext, Interface,
    InterfaceIdentifier, InterfaceIpAddr, InterfaceLinkState, InterfaceState,
    InterfaceType, Interfaces, IpVlanMode, NetworkState, NetworkStateSection,
    NipartWaitOnline, RadioConfig, RadioPower, RadioSubsystem, Retryability,
    RouteEntry, RouteRuleEntry, RouteRules, WifiConfig, merge_network_states,
};
use zyri_ipc::{
    ApplyOptions, Client, Command, DEFAULT_REQUEST_DEADLINE_MS,
    InterfaceMetadata, MAX_FRAME_BYTES, MAX_REQUEST_DEADLINE_MS, ReplyPayload,
};

const DEFAULT_TASK_DEADLINE_MS: u64 = 30_000;
// Activation may wait for Wi-Fi association, so allow the same budget as an
// interactive Wi-Fi connect operation.
const DEFAULT_IFACE_ACTION_DEADLINE_MS: u64 = 120_000;
const DEFAULT_WIFI_CONNECT_DEADLINE_MS: u64 = 120_000;
const WAIT_ONLINE_POLL_INTERVAL: Duration = Duration::from_secs(1);
const BRIEF_INDENT: &str = "    ";
const MAIN_ROUTE_TABLE: u32 = 254;

static EDIT_TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn main() -> ExitCode {
    init_logging();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::error!(target: "zyri", "zyri: {error}");
            if error.code() == ErrorCode::Timeout
                && error.context().operation() == Some("wait_online")
            {
                ExitCode::from(124)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn init_logging() {
    let filters = std::env::var("RUST_LOG")
        .ok()
        .filter(|filters| !filters.trim().is_empty())
        .unwrap_or_else(|| "info".to_owned());
    let mut builder = env_logger::Builder::new();
    builder.parse_filters(&filters);
    // The YAML parser traces raw input before zyri can redact it.
    builder.filter_module("rmsd_yaml", log::LevelFilter::Off);
    builder.target(env_logger::Target::Stderr).init();
}

fn run() -> Result<(), Error> {
    let Some(options) = parse_args(std::env::args_os().skip(1))? else {
        return Ok(());
    };
    let Options {
        socket,
        deadline_ms,
        command,
        output_mode,
    } = options;
    let mut client = Client::connect(&socket)?;
    let apply_state_saved = match &output_mode {
        OutputMode::Apply { memory_only } => Some(!memory_only),
        _ => None,
    };
    let pre_apply_state = match apply_state_saved {
        Some(saved) => Some(query_state(&mut client, deadline_ms, saved)?),
        None => None,
    };
    let pre_action_state = match &output_mode {
        OutputMode::Up { .. } | OutputMode::Down { .. } => {
            Some(query_state(&mut client, deadline_ms, false)?)
        }
        _ => None,
    };
    let payload = client.execute(command, deadline_ms)?;
    match output_mode {
        OutputMode::Json => {
            let json = zyri_ipc::to_json_pretty(&payload).map_err(|error| {
                invalid_argument(format!("serialize reply: {error}"))
            })?;
            println!("{json}");
            Ok(())
        }
        OutputMode::Brief => render_brief(&mut client, payload, deadline_ms),
        OutputMode::Show(query) => {
            render_show(&query, &mut client, payload, deadline_ms)
        }
        OutputMode::Apply { memory_only } => {
            if !matches!(payload, ReplyPayload::Applied { .. }) {
                return Err(invalid_argument(
                    "daemon returned an unexpected apply reply",
                ));
            }
            let post = query_state(&mut client, deadline_ms, !memory_only)?;
            render_diff(
                post.diff(
                    pre_apply_state
                        .as_ref()
                        .expect("apply pre-state was captured"),
                ),
            )
        }
        OutputMode::Up { name } => render_iface_action(
            "up",
            &name,
            &mut client,
            payload,
            deadline_ms,
            pre_action_state.as_ref(),
        ),
        OutputMode::Down { name } => render_iface_action(
            "down",
            &name,
            &mut client,
            payload,
            deadline_ms,
            pre_action_state.as_ref(),
        ),
        OutputMode::Edit {
            name,
            task_deadline_ms,
        } => render_edit(
            &name,
            &mut client,
            &socket,
            payload,
            deadline_ms,
            task_deadline_ms,
        ),
        OutputMode::WifiScan { yaml } => {
            let ReplyPayload::WifiScan {
                results,
                active_ssids,
            } = payload
            else {
                return Err(invalid_argument(
                    "daemon returned an unexpected Wi-Fi scan reply",
                ));
            };
            if yaml {
                print!("{}", zyri_ipc::wifi_scan_results_to_yaml(&results)?);
            } else {
                print!(
                    "{}",
                    zyri_ipc::format_wifi_scan_table(&results, &active_ssids,)
                );
            }
            Ok(())
        }
        OutputMode::Radio => render_radio(payload, &mut client, deadline_ms),
        OutputMode::WifiConnect => {
            if !matches!(payload, ReplyPayload::WifiConnectCompleted { .. }) {
                return Err(invalid_argument(
                    "daemon returned an unexpected Wi-Fi connect reply",
                ));
            }
            Ok(())
        }
        OutputMode::WaitOnline => {
            wait_online(&mut client, payload, deadline_ms)
        }
    }
}

fn wait_online(
    client: &mut Client,
    payload: ReplyPayload,
    request_deadline_ms: u64,
) -> Result<(), Error> {
    let ReplyPayload::DesiredConfiguration {
        configuration_yaml, ..
    } = payload
    else {
        return Err(invalid_argument(
            "daemon returned an unexpected saved configuration reply",
        ));
    };
    let config = match configuration_yaml {
        Some(configuration_yaml) => {
            let state: NetworkState =
                NetworkState::from_yaml(configuration_yaml.as_bytes())
                    .map_err(|error| {
                        invalid_argument(format!(
                            "parse saved configuration for wait-online: \
                             {error}"
                        ))
                    })?;
            state.wait_online.unwrap_or_default()
        }
        None => NipartWaitOnline::default(),
    };

    let started = Instant::now();
    let budget = Duration::from_secs(u64::from(config.timeout_sec));
    let mut first_check = true;
    loop {
        let remaining = budget.saturating_sub(started.elapsed());
        if !first_check && remaining.is_zero() {
            return Err(wait_online_timeout(config.timeout_sec));
        }
        let request_deadline = if first_check && remaining.is_zero() {
            request_deadline_ms
        } else {
            wait_online_request_deadline(remaining, request_deadline_ms)
        };
        let reply = client
            .execute(Command::ShowRunning, request_deadline)
            .map_err(|error| {
                wait_online_poll_error(error, config.timeout_sec)
            })?;
        let ReplyPayload::RunningState { state_yaml, .. } = reply else {
            return Err(invalid_argument(
                "daemon returned an unexpected running state reply",
            ));
        };
        let state: NetworkState = NetworkState::from_yaml(
            state_yaml.as_bytes(),
        )
        .map_err(|error| {
            invalid_argument(format!(
                "parse running state for wait-online: {error}"
            ))
        })?;
        if config.is_met(&state) {
            println!("Network is online");
            return Ok(());
        }
        first_check = false;

        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(wait_online_timeout(config.timeout_sec));
        }
        std::thread::sleep(WAIT_ONLINE_POLL_INTERVAL.min(remaining));
    }
}

fn wait_online_request_deadline(
    remaining: Duration,
    request_deadline_ms: u64,
) -> u64 {
    let remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
    remaining_ms.clamp(1, request_deadline_ms.max(1))
}

fn wait_online_timeout(timeout_sec: u32) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("network did not become online within {timeout_sec} seconds"),
        Retryability::AfterExternalChange,
    )
    .with_context(ErrorContext::default().with_operation("wait_online"))
}

fn wait_online_poll_error(error: Error, timeout_sec: u32) -> Error {
    if error.code() == ErrorCode::Timeout {
        wait_online_timeout(timeout_sec)
    } else {
        error
    }
}

#[derive(Debug)]
struct Options {
    socket: PathBuf,
    deadline_ms: u64,
    command: Command,
    output_mode: OutputMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputMode {
    Json,
    Brief,
    Show(ShowQuery),
    Apply { memory_only: bool },
    Up { name: String },
    Down { name: String },
    Edit { name: String, task_deadline_ms: u64 },
    WifiScan { yaml: bool },
    Radio,
    WifiConnect,
    WaitOnline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShowQuery {
    saved: bool,
    all: bool,
    selection: ShowSelection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShowSelection {
    All,
    Iface(String),
    Section(ShowSection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShowSection {
    Dns,
    Radio,
    Route,
    RouteRules,
}

fn parse_args(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<Options>, Error> {
    let mut arguments = Vec::new();
    arguments.push(std::ffi::OsString::from("zyri"));
    arguments.extend(args);
    let matches = match cli().try_get_matches_from(arguments) {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            let _ = error.print();
            return Ok(None);
        }
        Err(error) => return Err(invalid_argument(error.to_string())),
    };
    let socket = matches
        .get_one::<PathBuf>("socket")
        .cloned()
        .unwrap_or_else(Client::default_socket_path);
    let deadline_explicit = matches.value_source("timeout-ms")
        == Some(clap::parser::ValueSource::CommandLine);
    let mut deadline_ms = matches
        .get_one::<u64>("timeout-ms")
        .copied()
        .unwrap_or(DEFAULT_REQUEST_DEADLINE_MS);
    let mut output_mode = OutputMode::Json;

    let Some((name, matches)) = matches.subcommand() else {
        return Ok(Some(Options {
            socket,
            deadline_ms,
            command: Command::ShowConfig {
                include_secrets: false,
            },
            output_mode: OutputMode::Brief,
        }));
    };
    let command = match name {
        "ping" => Command::Ping,
        "wait-online" => {
            output_mode = OutputMode::WaitOnline;
            Command::ShowConfig {
                include_secrets: false,
            }
        }
        "capabilities" => Command::Capabilities,
        "apply" => {
            let mut files = matches
                .get_many::<PathBuf>("file")
                .map(|values| values.cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            if let Some(legacy) = matches.get_many::<PathBuf>("file-opt") {
                files.extend(legacy.cloned());
            }
            let task_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .or_else(|| matches.get_one::<u64>("task-timeout-ms").copied())
                .unwrap_or(DEFAULT_TASK_DEADLINE_MS);
            let (configuration, task_deadline_ms) =
                load_apply_configuration(&files, task_deadline_ms)?;
            let memory_only = matches.get_flag("memory-only");
            output_mode = OutputMode::Apply { memory_only };
            Command::Apply {
                configuration_yaml: configuration,
                task_deadline_ms,
                options: ApplyOptions {
                    no_verify: matches.get_flag("no-verify"),
                    memory_only,
                },
            }
        }
        "up" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            let task_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .unwrap_or(DEFAULT_IFACE_ACTION_DEADLINE_MS);
            output_mode = OutputMode::Up { name: name.clone() };
            Command::Up {
                name,
                task_deadline_ms,
            }
        }
        "down" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            let task_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .unwrap_or(DEFAULT_IFACE_ACTION_DEADLINE_MS);
            output_mode = OutputMode::Down { name: name.clone() };
            Command::Down {
                name,
                task_deadline_ms,
            }
        }
        "show" => {
            let selection = if let Some(iface) =
                matches.get_one::<String>("iface")
            {
                ShowSelection::Iface(iface.clone())
            } else {
                match matches.get_one::<String>("name").map(String::as_str) {
                    Some("dns") => ShowSelection::Section(ShowSection::Dns),
                    Some("radio") => ShowSelection::Section(ShowSection::Radio),
                    Some("route") => ShowSelection::Section(ShowSection::Route),
                    Some("route-rule" | "route-rules") => {
                        ShowSelection::Section(ShowSection::RouteRules)
                    }
                    Some(name) => ShowSelection::Iface(name.to_owned()),
                    None => ShowSelection::All,
                }
            };
            let show_secrets = matches.get_flag("show-secrets");
            let saved = matches.get_flag("saved") || show_secrets;
            let include_secrets = matches.get_flag("secrets") || show_secrets;
            output_mode = OutputMode::Show(ShowQuery {
                saved,
                all: matches.get_flag("all"),
                selection,
            });
            if saved {
                Command::ShowConfig { include_secrets }
            } else {
                Command::ShowRunning
            }
        }
        "edit" => {
            let name = matches
                .get_one::<String>("ifname-or-profile")
                .expect("clap requires interface or profile name")
                .clone();
            let task_deadline_ms = matches
                .get_one::<u64>("timeout")
                .copied()
                .unwrap_or(DEFAULT_TASK_DEADLINE_MS);
            output_mode = OutputMode::Edit {
                name,
                task_deadline_ms,
            };
            Command::ShowConfig {
                include_secrets: false,
            }
        }
        "radio" => {
            output_mode = OutputMode::Radio;
            if let Some(target) = matches.get_one::<String>("subsystem") {
                let action = matches
                    .get_one::<String>("action")
                    .expect("clap requires radio action");
                let power = match action.as_str() {
                    "on" => RadioPower::On,
                    "off" => RadioPower::Off,
                    _ => {
                        return Err(invalid_argument(format!(
                            "invalid radio action {action:?}"
                        )));
                    }
                };
                let radio = if target == "all" {
                    RadioConfig::with_all(power)
                } else {
                    let subsystem =
                        RadioSubsystem::parse(target).ok_or_else(|| {
                            invalid_argument(format!(
                                "unknown radio subsystem {target:?}"
                            ))
                        })?;
                    RadioConfig::with_subsystem(subsystem, power)
                };
                let mut state = NetworkState::empty();
                state.radio = Some(radio);
                Command::Apply {
                    configuration_yaml: state.to_yaml()?,
                    task_deadline_ms: DEFAULT_TASK_DEADLINE_MS,
                    options: ApplyOptions {
                        memory_only: true,
                        no_verify: false,
                    },
                }
            } else {
                Command::ShowRunning
            }
        }
        "wifi" => match matches.subcommand() {
            None => {
                output_mode = OutputMode::WifiScan { yaml: false };
                Command::WifiScan {
                    interface: None,
                    hidden_ssids: Vec::new(),
                    dump: true,
                }
            }
            Some(("scan", matches)) => {
                output_mode = OutputMode::WifiScan {
                    yaml: matches.get_flag("yaml"),
                };
                Command::WifiScan {
                    interface: matches.get_one::<String>("interface").cloned(),
                    hidden_ssids: matches
                        .get_many::<String>("with-hidden")
                        .map(|values| values.cloned().collect())
                        .unwrap_or_default(),
                    dump: false,
                }
            }
            Some(("connect", matches)) => {
                let task_deadline_ms = matches
                    .get_one::<u64>("task-timeout-ms")
                    .copied()
                    .unwrap_or(DEFAULT_WIFI_CONNECT_DEADLINE_MS);
                let ssid = matches
                    .get_one::<String>("ssid")
                    .expect("clap requires SSID")
                    .clone();
                let password = if matches.get_flag("no-pass") {
                    None
                } else {
                    Some(getpass()?)
                };
                output_mode = OutputMode::WifiConnect;
                Command::WifiConnect {
                    ssid,
                    password,
                    hidden: matches.get_flag("hidden"),
                    task_deadline_ms,
                }
            }
            Some((name, _)) => {
                return Err(invalid_argument(format!(
                    "unknown wifi subcommand {name:?}"
                )));
            }
        },
        name => {
            return Err(invalid_argument(format!(
                "unknown command {name:?}; run `zyri --help`"
            )));
        }
    };
    if !deadline_explicit {
        deadline_ms = default_request_deadline(&command, &output_mode);
    }
    Ok(Some(Options {
        socket,
        deadline_ms,
        command,
        output_mode,
    }))
}

fn default_request_deadline(
    command: &Command,
    output_mode: &OutputMode,
) -> u64 {
    let task_deadline_ms = match command {
        Command::Apply {
            task_deadline_ms, ..
        }
        | Command::Up {
            task_deadline_ms, ..
        }
        | Command::Down {
            task_deadline_ms, ..
        }
        | Command::WifiConnect {
            task_deadline_ms, ..
        } => Some(*task_deadline_ms),
        Command::ShowConfig { .. } => match output_mode {
            OutputMode::Edit {
                task_deadline_ms, ..
            } => Some(*task_deadline_ms),
            _ => None,
        },
        _ => None,
    };
    if let Some(task_deadline_ms) = task_deadline_ms {
        return task_deadline_ms.clamp(1, MAX_REQUEST_DEADLINE_MS);
    }
    if matches!(command, Command::WifiScan { dump: false, .. }) {
        return MAX_REQUEST_DEADLINE_MS;
    }
    DEFAULT_REQUEST_DEADLINE_MS
}

fn cli() -> clap::Command {
    clap::Command::new("zyri")
        .about("Zyri network management CLI")
        .version(cli_version())
        .after_help(
            "Without a subcommand, show brief information for configured \
             interfaces",
        )
        .arg(
            clap::Arg::new("socket")
                .long("socket")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Control socket path"),
        )
        .arg(
            clap::Arg::new("timeout-ms")
                .long("timeout-ms")
                .value_name("N")
                .value_parser(clap::value_parser!(u64))
                .global(true)
                .help("Request deadline in milliseconds"),
        )
        .subcommand(clap::Command::new("ping").about("Check daemon connection"))
        .subcommand(
            clap::Command::new("wait-online")
                .visible_alias("w")
                .about("Wait for the network to reach online state"),
        )
        .subcommand(
            clap::Command::new("capabilities")
                .about("Show compiled and API capabilities"),
        )
        .subcommand(
            clap::Command::new("apply")
                .visible_alias("a")
                .about("Apply a YAML network configuration")
                .arg(
                    clap::Arg::new("file")
                        .value_name("FILE")
                        .num_args(1..)
                        .action(clap::ArgAction::Append)
                        .value_parser(clap::value_parser!(PathBuf))
                        .help(
                            "Network state YAML files combined into one apply",
                        )
                        .required_unless_present("file-opt"),
                )
                .arg(
                    clap::Arg::new("file-opt")
                        .long("file")
                        .value_name("PATH")
                        .action(clap::ArgAction::Append)
                        .value_parser(clap::value_parser!(PathBuf))
                        .hide(true)
                        .help("Network state YAML file"),
                )
                .arg(
                    clap::Arg::new("no-verify")
                        .long("no-verify")
                        .action(clap::ArgAction::SetTrue)
                        .help("Skip post-apply verification"),
                )
                .arg(
                    clap::Arg::new("memory-only")
                        .long("memory-only")
                        .action(clap::ArgAction::SetTrue)
                        .help("Apply without persisting the desired state"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the apply operation, for example 60s or 2m",
                        ),
                )
                .arg(
                    clap::Arg::new("task-timeout-ms")
                        .long("task-timeout-ms")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .hide(true)
                        .help("Apply task deadline in milliseconds"),
                ),
        )
        .subcommand(
            clap::Command::new("up")
                .about("Activate a saved interface or profile")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help("Saved interface or profile name"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the activation operation, for example 60s \
                             or 2m",
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("down")
                .about("Deactivate a saved interface or profile")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help("Saved interface or profile name"),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the deactivation operation, for example \
                             60s or 2m",
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("edit")
                .about("Edit an interface or profile and apply it")
                .arg(
                    clap::Arg::new("ifname-or-profile")
                        .value_name("IFNAME_OR_PROFILE")
                        .index(1)
                        .required(true)
                        .help(
                            "Interface or profile name; uses the saved \
                             configuration when present, otherwise current \
                             running state",
                        ),
                )
                .arg(
                    clap::Arg::new("timeout")
                        .long("timeout")
                        .value_name("DURATION")
                        .value_parser(parse_duration_value)
                        .help(
                            "Bound the apply operation, for example 60s or 2m",
                        ),
                ),
        )
        .subcommand(
            clap::Command::new("show")
                .visible_alias("s")
                .about("Show network state")
                .arg(
                    clap::Arg::new("name")
                        .value_name("IFNAME_OR_SECTION")
                        .index(1)
                        .help(
                            "Show one interface/profile, or the `dns`, \
                             `radio`, `route`, or `route-rules` section",
                        ),
                )
                .arg(
                    clap::Arg::new("iface")
                        .long("iface")
                        .value_name("IFNAME")
                        .conflicts_with("name")
                        .help(
                            "Show one interface/profile even when its name is \
                             a section keyword",
                        ),
                )
                .arg(
                    clap::Arg::new("all")
                        .long("all")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("saved")
                        .conflicts_with("name")
                        .conflicts_with("iface")
                        .help("Show the complete running state"),
                )
                .arg(
                    clap::Arg::new("running")
                        .long("running")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("saved")
                        .hide(true)
                        .help("Show running state (default)"),
                )
                .arg(
                    clap::Arg::new("saved")
                        .short('s')
                        .long("saved")
                        .visible_alias("config")
                        .action(clap::ArgAction::SetTrue)
                        .help("Show the durable saved configuration"),
                )
                .arg(
                    clap::Arg::new("secrets")
                        .long("secrets")
                        .action(clap::ArgAction::SetTrue)
                        .requires("saved")
                        .hide(true)
                        .help(
                            "Include authorized secret material with --saved",
                        ),
                )
                .arg(
                    clap::Arg::new("show-secrets")
                        .long("show-secrets")
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("all")
                        .conflicts_with("running")
                        .help(
                            "Show saved configuration with authorized secret \
                             material",
                        ),
                ),
        )
        .subcommand(radio_command())
        .subcommand(wifi_command())
}

fn render_edit(
    name: &str,
    client: &mut Client,
    socket: &Path,
    payload: ReplyPayload,
    deadline_ms: u64,
    task_deadline_ms: u64,
) -> Result<(), Error> {
    let saved_state = desired_state(payload)?;
    let capabilities = client.execute(Command::Capabilities, deadline_ms)?;
    let ReplyPayload::Capabilities { capabilities } = capabilities else {
        return Err(invalid_argument(
            "daemon returned an unexpected capabilities reply",
        ));
    };
    if !capabilities
        .commands
        .iter()
        .any(|command| command == "apply")
    {
        return Err(invalid_argument("zyri edit requires root permission"));
    }

    let edit_state = select_edit_state(&saved_state, name, || {
        query_state(client, deadline_ms, false)
    })?
    .redacted();
    let original_yaml = edit_state.to_yaml()?;
    let edit_path = create_edit_file(&original_yaml)?;
    let editor = select_editor();
    let editor_name = editor.to_string_lossy();

    let status = std::process::Command::new(&editor)
        .arg(&edit_path)
        .status()
        .map_err(|error| {
            preserve_edit_file(
                &edit_path,
                &format!("Failed to launch editor '{editor_name}'"),
                &error,
            );
            Error::from_io(format!("launch editor '{editor_name}'"), &error)
        })?;
    if !status.success() {
        std::fs::remove_file(&edit_path).ok();
        return Err(invalid_argument(format!(
            "Editor '{editor_name}' exited with error"
        )));
    }

    let edited_content = fs::read_to_string(&edit_path).map_err(|error| {
        preserve_edit_file(
            &edit_path,
            "Failed to read edited configuration",
            &error,
        );
        Error::from_io("read edited configuration", &error)
    })?;
    if edited_content.trim().is_empty() {
        std::fs::remove_file(&edit_path).ok();
        println!("Nothing changed");
        return Ok(());
    }

    let edited_state = match NetworkState::from_yaml(edited_content.as_bytes())
    {
        Ok(state) => state,
        Err(error) => {
            log::error!(target: "zyri", "Failed to parse YAML: {error}");
            log::info!(
                target: "zyri",
                "Your edited configuration is preserved at: {}",
                edit_path.display()
            );
            return Err(invalid_argument(format!(
                "invalid edited YAML: {error}"
            )));
        }
    };
    if edited_state == edit_state || edited_state.is_empty() {
        std::fs::remove_file(&edit_path).ok();
        println!("Nothing changed");
        return Ok(());
    }

    let configuration_yaml = match edited_state.to_yaml() {
        Ok(yaml) => yaml,
        Err(error) => {
            preserve_edit_file(
                &edit_path,
                "Failed to serialize edited state",
                &error,
            );
            return Err(error);
        }
    };
    // The daemon closes idle control connections. Editing can take longer
    // than that timeout, so reconnect before submitting the apply request.
    let mut apply_client = Client::connect(socket).inspect_err(|error| {
        preserve_edit_file(&edit_path, "Failed to reconnect to zyri", error);
    })?;
    let reply = apply_client
        .execute(
            Command::Apply {
                configuration_yaml,
                task_deadline_ms,
                options: ApplyOptions::default(),
            },
            deadline_ms,
        )
        .inspect_err(|error| {
            preserve_edit_file(
                &edit_path,
                "Failed to apply network state",
                error,
            );
        })?;
    if !matches!(reply, ReplyPayload::Applied { .. }) {
        std::fs::remove_file(&edit_path).ok();
        return Err(invalid_argument(
            "daemon returned an unexpected apply reply",
        ));
    }

    let post_state = query_state(&mut apply_client, deadline_ms, true)?;
    render_diff(post_state.diff(&saved_state))?;
    std::fs::remove_file(&edit_path).ok();
    Ok(())
}

fn query_state(
    client: &mut Client,
    deadline_ms: u64,
    saved: bool,
) -> Result<NetworkState, Error> {
    let payload = if saved {
        client.execute(
            Command::ShowConfig {
                include_secrets: false,
            },
            deadline_ms,
        )?
    } else {
        client.execute(Command::ShowRunning, deadline_ms)?
    };
    if saved {
        desired_state(payload)
    } else {
        running_state(payload)
    }
}

fn render_brief(
    client: &mut Client,
    payload: ReplyPayload,
    deadline_ms: u64,
) -> Result<(), Error> {
    let saved = desired_state(payload)?;
    let configured = configured_interfaces(&saved);
    if configured.is_empty() {
        return Ok(());
    }
    let running_payload = client.execute(Command::ShowRunning, deadline_ms)?;
    let (running, link_metadata) =
        running_state_with_metadata(running_payload)?;
    let briefs = CliIfaceBrief::from_net_state(
        &running,
        Some(configured.as_slice()),
        &link_metadata,
    );
    if !briefs.is_empty() {
        println!("{}", CliIfaceBrief::list_show(&briefs));
    }
    Ok(())
}

fn configured_interfaces(state: &NetworkState) -> Vec<&Interface> {
    state
        .interfaces
        .iter()
        .filter(|interface| interface.base().state != InterfaceState::Absent)
        .collect()
}

#[derive(Default)]
struct CliIfaceBrief {
    index: u32,
    name: String,
    iface_type: String,
    controller: Option<String>,
    link_info: String,
    state: String,
    mac: String,
    permanent_mac: String,
    mtu: u64,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
    gw4: Vec<String>,
    gw6: Vec<String>,
    alt_names: Vec<String>,
}

impl CliIfaceBrief {
    fn list_show(briefs: &[CliIfaceBrief]) -> String {
        let mut lines = Vec::new();
        for brief in briefs {
            lines.push(format!(
                "{: >2}: {}: state {} mtu {}",
                brief.index, brief.name, brief.state, brief.mtu,
            ));

            let mut link_line =
                format!("{BRIEF_INDENT}link {}", brief.iface_type);
            if !brief.link_info.is_empty() {
                write!(link_line, " {}", brief.link_info).ok();
            }
            if let Some(controller) = brief.controller.as_deref() {
                write!(link_line, " controller {controller}").ok();
            }
            lines.push(link_line);

            if !brief.alt_names.is_empty() {
                lines.push(format!(
                    "{BRIEF_INDENT}altname {}",
                    brief.alt_names.join(",")
                ));
            }

            if !brief.mac.is_empty() {
                let mut mac_line = format!("{BRIEF_INDENT}mac {}", brief.mac);
                if !brief.permanent_mac.is_empty() {
                    write!(mac_line, " permanent_mac {}", brief.permanent_mac)
                        .ok();
                }
                lines.push(mac_line);
            }

            for address in &brief.ipv4 {
                lines.push(format!("{BRIEF_INDENT}ipv4 {address}"));
            }
            for gateway in &brief.gw4 {
                lines.push(format!("{BRIEF_INDENT}gw4 {gateway}"));
            }
            for address in &brief.ipv6 {
                lines.push(format!("{BRIEF_INDENT}ipv6 {address}"));
            }
            for gateway in &brief.gw6 {
                lines.push(format!("{BRIEF_INDENT}gw6 {gateway}"));
            }
        }
        lines.join("\n")
    }

    fn from_net_state(
        state: &NetworkState,
        saved_interfaces: Option<&[&Interface]>,
        link_metadata: &[InterfaceMetadata],
    ) -> Vec<Self> {
        let mut briefs = Vec::new();
        let mut gateways4: HashMap<String, Vec<String>> = HashMap::new();
        let mut gateways6: HashMap<String, Vec<String>> = HashMap::new();
        let metadata = link_metadata
            .iter()
            .map(|metadata| (metadata.name.as_str(), metadata))
            .collect::<HashMap<_, _>>();

        for route in state.routes.running.iter().flatten() {
            if route.table_id != Some(MAIN_ROUTE_TABLE)
                || !is_default_route(route)
            {
                continue;
            }
            let Some(gateway) = route.next_hop_address.as_deref() else {
                continue;
            };
            if gateway == "0.0.0.0" || gateway == "::" {
                continue;
            }
            let Some(interface) = route.next_hop_interface.as_deref() else {
                continue;
            };
            let gateways = if gateway.contains(':') {
                &mut gateways6
            } else {
                &mut gateways4
            };
            gateways
                .entry(interface.to_owned())
                .or_default()
                .push(gateway.to_owned());
        }

        for interface in state.interfaces.iter() {
            if matches!(interface, Interface::WifiCfg(_)) {
                continue;
            }
            if saved_interfaces
                .is_some_and(|saved| !is_configured_iface(saved, interface))
            {
                continue;
            }
            let base = interface.base();
            let link = metadata.get(interface.name()).copied();
            briefs.push(CliIfaceBrief {
                index: link.map_or(base.ifindex, |link| link.ifindex),
                name: interface.name().to_owned(),
                iface_type: iface_type_str(interface.iface_type()).to_owned(),
                controller: link
                    .and_then(|link| link.controller.clone())
                    .or_else(|| base.controller.clone()),
                link_info: link_info(interface),
                state: iface_state_str(base),
                mac: base.mac_address.clone().unwrap_or_default(),
                permanent_mac: base
                    .permanent_mac_address
                    .clone()
                    .unwrap_or_default(),
                mtu: base.mtu.unwrap_or_default(),
                ipv4: base.ipv4.as_ref().map_or_else(Vec::new, |ipv4| {
                    address_strings(ipv4.addresses.as_deref())
                }),
                ipv6: base.ipv6.as_ref().map_or_else(Vec::new, |ipv6| {
                    address_strings(ipv6.addresses.as_deref())
                }),
                gw4: gateways4
                    .get(interface.name())
                    .cloned()
                    .unwrap_or_default(),
                gw6: gateways6
                    .get(interface.name())
                    .cloned()
                    .unwrap_or_default(),
                alt_names: link
                    .map(|link| link.alt_names.clone())
                    .unwrap_or_else(|| base.alternative_names.clone()),
            });
        }
        briefs.sort_by_key(|brief| brief.index);
        briefs
    }
}

fn address_strings(addresses: Option<&[InterfaceIpAddr]>) -> Vec<String> {
    addresses
        .unwrap_or_default()
        .iter()
        .map(|address| {
            format!(
                "{}/{} valid_lft {} preferred_lft {}",
                address.ip,
                address.prefix_length,
                address.valid_life_time.as_deref().unwrap_or("forever"),
                address.preferred_life_time.as_deref().unwrap_or("forever"),
            )
        })
        .collect()
}

fn is_configured_iface(
    saved_interfaces: &[&Interface],
    iface: &Interface,
) -> bool {
    saved_interfaces.iter().any(|saved| match saved {
        Interface::WifiCfg(wifi_cfg) => {
            if let Some(base_iface) = wifi_cfg
                .wifi
                .as_ref()
                .and_then(|wifi| wifi.base_iface.as_deref())
            {
                base_iface == iface.name()
            } else if let Some(ssid) = wifi_cfg
                .wifi
                .as_ref()
                .map(|wifi| wifi.ssid.as_str())
                .filter(|ssid| !ssid.is_empty())
            {
                matches!(
                    iface,
                    Interface::WifiPhy(phy)
                        if phy.wifi.as_ref().is_some_and(
                            |wifi| wifi.ssid == ssid
                        )
                )
            } else {
                false
            }
        }
        _ => match saved.base().identifier {
            Some(InterfaceIdentifier::MacAddress) => {
                let Some(saved_mac) = saved.base().mac_address.as_deref()
                else {
                    return false;
                };
                base_iface_matches_mac(
                    iface.base(),
                    &saved_mac.to_ascii_uppercase(),
                )
            }
            _ => {
                let saved_name = if saved.base().kernel_iface_name.is_empty() {
                    saved.name()
                } else {
                    saved.base().kernel_iface_name.as_str()
                };
                saved_name == iface.name()
                    || saved_name == iface.base().kernel_iface_name
            }
        },
    })
}

fn base_iface_matches_mac(base: &BaseInterface, saved_mac: &str) -> bool {
    base.mac_address
        .as_deref()
        .is_some_and(|mac| mac.to_ascii_uppercase() == saved_mac)
        || base
            .permanent_mac_address
            .as_deref()
            .is_some_and(|mac| mac.to_ascii_uppercase() == saved_mac)
}

fn link_info(interface: &Interface) -> String {
    match interface {
        Interface::Bond(bond) => {
            let Some(config) = bond.bond.as_ref() else {
                return String::new();
            };
            let ports = config
                .ports
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|port| port.name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            format!("mode {} ports {ports}", bond_mode_str(config.mode))
        }
        Interface::LinuxBridge(bridge) => bridge
            .bridge
            .as_ref()
            .and_then(|bridge| bridge.ports.as_deref())
            .map(|ports| {
                format!(
                    "ports {}",
                    ports
                        .iter()
                        .map(|port| port.name.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
            .unwrap_or_default(),
        Interface::Vrf(vrf) => vrf
            .vrf
            .as_ref()
            .map(|vrf| format!("table {}", vrf.table_id))
            .unwrap_or_default(),
        Interface::Veth(veth) => veth
            .veth
            .as_ref()
            .map(|veth| format!("peer {}", veth.peer))
            .unwrap_or_default(),
        Interface::Vlan(vlan) => vlan
            .vlan
            .as_ref()
            .map(|vlan| {
                format!(
                    "parent {} id {}",
                    vlan.base_iface.as_deref().unwrap_or_default(),
                    vlan.id.unwrap_or_default()
                )
            })
            .unwrap_or_default(),
        Interface::IpVlan(ipvlan) => ipvlan
            .ipvlan
            .as_ref()
            .map(|ipvlan| {
                format!(
                    "parent {} mode {}",
                    ipvlan.base_iface.as_deref().unwrap_or_default(),
                    ipvlan_mode_str(ipvlan.mode)
                )
            })
            .unwrap_or_default(),
        Interface::Vxlan(vxlan) => vxlan
            .vxlan
            .as_ref()
            .map(|vxlan| {
                format!(
                    "parent {} id {} remote {} dst_port {} local {}",
                    vxlan.base_iface.as_deref().unwrap_or_default(),
                    vxlan.id.unwrap_or_default(),
                    vxlan
                        .remote
                        .map(|remote| remote.to_string())
                        .unwrap_or_default(),
                    vxlan.destination_port.unwrap_or_default(),
                    vxlan
                        .local
                        .map(|local| local.to_string())
                        .unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        Interface::IpTunnel(tunnel) => tunnel
            .ip_tunnel
            .as_ref()
            .map(|config| {
                format!(
                    "mode {} local {} remote {}",
                    config
                        .mode
                        .map(|mode| mode.to_string())
                        .unwrap_or_default(),
                    config
                        .local
                        .map(|local| local.to_string())
                        .unwrap_or_default(),
                    config
                        .remote
                        .map(|remote| remote.to_string())
                        .unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        Interface::Hsr(hsr) => hsr
            .hsr
            .as_ref()
            .map(|config| {
                format!(
                    "port1 {} port2 {} interlink {} protocol {}",
                    config.port1.as_deref().unwrap_or_default(),
                    config.port2.as_deref().unwrap_or_default(),
                    config.interlink.as_deref().unwrap_or_default(),
                    config
                        .protocol
                        .map(|protocol| protocol.to_string())
                        .unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        Interface::WifiPhy(phy) => {
            let Some(wifi) = phy.wifi.as_ref() else {
                return String::new();
            };
            let mut info = String::new();
            if !wifi.ssid.is_empty() {
                write!(info, "ssid {}", wifi.ssid).ok();
            }
            if let Some(generation) = wifi.generation {
                write!(info, " gen {generation}").ok();
            }
            if let Some(frequency) = wifi.frequency_mhz {
                write!(info, " freq {frequency}").ok();
            }
            if let Some(signal) = wifi.signal_dbm {
                let percent = wifi.signal_percent.unwrap_or_else(|| {
                    WifiConfig::signal_dbm_to_percent(signal)
                });
                write!(info, " signal {signal}dBm({percent}%)").ok();
            }
            if let Some(rate) = wifi.rx_bitrate_mb {
                write!(info, " rx {rate}Mb/s").ok();
            }
            info
        }
        _ => String::new(),
    }
}

fn iface_type_str(iface_type: InterfaceType) -> &'static str {
    match iface_type {
        InterfaceType::Loopback => "loopback",
        InterfaceType::Ethernet => "ethernet",
        InterfaceType::WifiPhy => "wifi",
        InterfaceType::WifiCfg => "wifi-cfg",
        InterfaceType::Dummy => "dummy",
        InterfaceType::Veth => "veth",
        InterfaceType::LinuxBridge => "linux-bridge",
        InterfaceType::Bond => "bond",
        InterfaceType::Vlan => "vlan",
        InterfaceType::IpVlan => "ipvlan",
        InterfaceType::Vrf => "vrf",
        InterfaceType::Vxlan => "vxlan",
        InterfaceType::IpTunnel => "ip-tunnel",
        InterfaceType::Wireguard => "wireguard",
        InterfaceType::Macsec => "macsec",
        InterfaceType::Hsr => "hsr",
        InterfaceType::Ipsec => "ipsec",
        InterfaceType::Tun => "tun",
        InterfaceType::Unknown => "unknown",
    }
}

fn iface_state_str(base: &BaseInterface) -> String {
    match base.link_state {
        Some(InterfaceLinkState::Up) => "up",
        Some(InterfaceLinkState::Dormant) => "dormant",
        Some(InterfaceLinkState::Down) => "down",
        Some(InterfaceLinkState::LowerLayerDown) => "lower-layer-down",
        Some(InterfaceLinkState::Testing) => "testing",
        Some(InterfaceLinkState::Unknown) | None => match base.state {
            InterfaceState::Up => "up",
            InterfaceState::Down => "down",
            InterfaceState::Absent => "absent",
            InterfaceState::Ignore => "ignore",
            InterfaceState::UpIgnore => "up-ignore",
            InterfaceState::DownIgnore => "down-ignore",
        },
    }
    .to_owned()
}

fn is_default_route(route: &RouteEntry) -> bool {
    matches!(
        route.destination.as_deref(),
        Some("0.0.0.0/0") | Some("::/0")
    )
}

fn bond_mode_str(mode: Option<BondMode>) -> &'static str {
    match mode {
        Some(BondMode::BalanceRr) => "balance-rr",
        Some(BondMode::ActiveBackup) => "active-backup",
        Some(BondMode::BalanceXor) => "balance-xor",
        Some(BondMode::Broadcast) => "broadcast",
        Some(BondMode::Lacp) => "802.3ad",
        Some(BondMode::BalanceTlb) => "balance-tlb",
        Some(BondMode::BalanceAlb) => "balance-alb",
        None => "unknown",
    }
}

fn ipvlan_mode_str(mode: IpVlanMode) -> &'static str {
    match mode {
        IpVlanMode::L2 => "l2",
        IpVlanMode::L3 => "l3",
        IpVlanMode::L3s => "l3s",
    }
}

fn render_diff(mut diff: NetworkState) -> Result<(), Error> {
    diff.hide_secrets();
    if diff.is_diff_empty() {
        println!("Nothing changed");
    } else {
        println!("Changed state:\n---\n{}", diff.to_yaml()?);
    }
    Ok(())
}

fn render_iface_action(
    action: &str,
    name: &str,
    client: &mut Client,
    payload: ReplyPayload,
    deadline_ms: u64,
    pre_state: Option<&NetworkState>,
) -> Result<(), Error> {
    let completed = match &payload {
        ReplyPayload::UpCompleted { .. } => action == "up",
        ReplyPayload::DownCompleted { .. } => action == "down",
        _ => false,
    };
    if !completed {
        return Err(invalid_argument(format!(
            "daemon returned an unexpected {action} reply"
        )));
    }
    let post = query_state(client, deadline_ms, false)?;
    let mut diff =
        post.diff(pre_state.expect("interface-action pre-state was captured"));
    diff.hide_secrets();
    if diff.is_diff_empty() {
        println!("Interface {name} is {action}");
    } else {
        println!("Interface {name} is {action}:\n---\n{}", diff.to_yaml()?);
    }
    Ok(())
}

fn select_edit_state(
    saved_state: &NetworkState,
    name: &str,
    load_running_state: impl FnOnce() -> Result<NetworkState, Error>,
) -> Result<NetworkState, Error> {
    match filter_edit_state(saved_state, name, "saved") {
        Ok(state) => Ok(state),
        Err(_) => {
            let running_state = load_running_state()?;
            let mut state = filter_edit_state(&running_state, name, "running")
                .map_err(|_| {
                    invalid_argument(format!(
                        "No interface or profile '{name}' found in saved or \
                         running state"
                    ))
                })?;
            sanitize_running_edit_state(&mut state);
            Ok(state)
        }
    }
}

fn sanitize_running_edit_state(state: &mut NetworkState) {
    for interface in state.interfaces.iter_mut() {
        let base = interface.base_mut();
        if let Some(ipv4) = base.ipv4.as_mut() {
            sanitize_edit_addresses(&mut ipv4.addresses);
            if ipv4.addresses.is_none() && ipv4.dhcp != Some(true) {
                ipv4.enabled = Some(false);
            }
        }
        if let Some(ipv6) = base.ipv6.as_mut() {
            sanitize_edit_addresses(&mut ipv6.addresses);
            if ipv6.addresses.is_none()
                && ipv6.dhcp != Some(true)
                && ipv6.autoconf != Some(true)
            {
                ipv6.enabled = Some(false);
            }
        }
    }
}

fn sanitize_edit_addresses(addresses: &mut Option<Vec<InterfaceIpAddr>>) {
    let Some(items) = addresses else {
        return;
    };
    items.retain(InterfaceIpAddr::is_static);
    if items.is_empty() {
        *addresses = None;
    }
}

fn filter_edit_state(
    state: &NetworkState,
    name: &str,
    source: &str,
) -> Result<NetworkState, Error> {
    let mut interfaces = state
        .interfaces
        .iter()
        .filter(|interface| interface_matches(interface, name))
        .cloned()
        .collect::<Vec<_>>();
    if interfaces.is_empty() {
        interfaces = state
            .interfaces
            .iter()
            .filter(|interface| wifi_cfg_base_iface(interface) == Some(name))
            .cloned()
            .collect::<Vec<_>>();
        if interfaces.is_empty() {
            return Err(invalid_argument(format!(
                "No interface or profile '{name}' found in {source} state"
            )));
        }
        return Ok(filter_state_with_interfaces(state, interfaces, &[name]));
    }

    let wifi_phys = interfaces
        .iter()
        .filter(|interface| matches!(interface, Interface::WifiPhy(_)))
        .cloned()
        .collect::<Vec<_>>();
    if !wifi_phys.is_empty() {
        for wifi_cfg in state
            .interfaces
            .iter()
            .filter(|interface| matches!(interface, Interface::WifiCfg(_)))
        {
            if wifi_phys
                .iter()
                .any(|phy| wifi_cfg_applies_to_iface(wifi_cfg, phy))
                && !interfaces.contains(wifi_cfg)
            {
                interfaces.push(wifi_cfg.clone());
            }
        }
    }

    Ok(filter_state_with_interfaces(state, interfaces, &[name]))
}

fn wifi_cfg_base_iface(interface: &Interface) -> Option<&str> {
    let Interface::WifiCfg(wifi_cfg) = interface else {
        return None;
    };
    wifi_cfg
        .wifi
        .as_ref()
        .and_then(|wifi| wifi.base_iface.as_deref())
        .filter(|base_iface| !base_iface.is_empty())
}

fn wifi_cfg_applies_to_iface(
    wifi_cfg: &Interface,
    phy_iface: &Interface,
) -> bool {
    let Some(base_iface) = wifi_cfg_base_iface(wifi_cfg) else {
        return matches!(wifi_cfg, Interface::WifiCfg(_));
    };
    base_iface == phy_iface.name()
        || base_iface == phy_iface.base().kernel_iface_name
        || phy_iface.base().profile_name.as_deref() == Some(base_iface)
        || phy_iface.profile_id() == base_iface
}

fn create_edit_file(content: &str) -> Result<PathBuf, Error> {
    for _ in 0..128 {
        let counter = EDIT_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zyri-edit-{}-{timestamp}-{counter}.yml",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(content.as_bytes()) {
                    std::fs::remove_file(&path).ok();
                    return Err(Error::from_io(
                        "write temporary edit configuration",
                        &error,
                    ));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(Error::from_io(
                    "create temporary edit configuration",
                    &error,
                ));
            }
        }
    }
    Err(invalid_argument(
        "failed to create a unique temporary edit configuration",
    ))
}

fn select_editor() -> OsString {
    ["VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|name| {
            std::env::var_os(name).filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| OsString::from("vim"))
}

fn preserve_edit_file(
    path: &std::path::Path,
    message: &str,
    error: &dyn std::fmt::Display,
) {
    log::error!(target: "zyri", "{message}: {error}");
    log::info!(
        target: "zyri",
        "Your edited configuration is preserved at: {}",
        path.display()
    );
}

fn radio_command() -> clap::Command {
    clap::Command::new("radio")
        .visible_alias("r")
        .about("Show or control radio subsystems")
        .arg(
            clap::Arg::new("subsystem")
                .value_name("SUBSYSTEM")
                .index(1)
                .value_parser([
                    "all",
                    "wifi",
                    "bluetooth",
                    "bth",
                    "wwan",
                    "gps",
                    "fm",
                    "nfc",
                    "uwb",
                ])
                .requires("action")
                .help(
                    "Subsystem to control: all, wifi, bluetooth|bth, wwan, \
                     gps, fm, nfc, or uwb",
                ),
        )
        .arg(
            clap::Arg::new("action")
                .value_name("ACTION")
                .index(2)
                .value_parser(["on", "off"])
                .requires("subsystem")
                .help("Turn the selected radio on or off"),
        )
}

fn wifi_command() -> clap::Command {
    clap::Command::new("wifi")
        .about("Query or connect to Wi-Fi")
        .subcommand(
            clap::Command::new("scan")
                .visible_alias("s")
                .about("Actively scan Wi-Fi networks")
                .arg(
                    clap::Arg::new("interface")
                        .value_name("IFACE")
                        .help("Wi-Fi interface to scan"),
                )
                .arg(
                    clap::Arg::new("yaml")
                        .short('y')
                        .long("yaml")
                        .action(clap::ArgAction::SetTrue)
                        .help("Emit YAML instead of a table"),
                )
                .arg(
                    clap::Arg::new("with-hidden")
                        .long("with-hidden")
                        .value_name("SSID")
                        .action(clap::ArgAction::Append)
                        .help("Also probe a hidden SSID"),
                ),
        )
        .subcommand(
            clap::Command::new("connect")
                .visible_alias("c")
                .about("Connect to a Wi-Fi network")
                .arg(clap::Arg::new("ssid").required(true).help("Wi-Fi SSID"))
                .arg(
                    clap::Arg::new("no-pass")
                        .long("no-pass")
                        .action(clap::ArgAction::SetTrue)
                        .help("Do not prompt for a password"),
                )
                .arg(
                    clap::Arg::new("hidden")
                        .long("hidden")
                        .action(clap::ArgAction::SetTrue)
                        .help("Mark the SSID as hidden"),
                )
                .arg(
                    clap::Arg::new("task-timeout-ms")
                        .long("task-timeout-ms")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Connection task deadline in milliseconds"),
                ),
        )
}

fn cli_version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        format!(
            "{} (network state {})",
            env!("CARGO_PKG_VERSION"),
            zyri::NETWORK_STATE_VERSION
        )
    })
}

fn render_show(
    query: &ShowQuery,
    client: &mut Client,
    payload: ReplyPayload,
    deadline_ms: u64,
) -> Result<(), Error> {
    let state = if query.saved {
        desired_state(payload)?
    } else {
        let running = running_state(payload)?;
        if query.all || !matches!(query.selection, ShowSelection::All) {
            running
        } else {
            let saved = desired_state(client.execute(
                Command::ShowConfig {
                    include_secrets: false,
                },
                deadline_ms,
            )?)?;
            brief_state(&saved, &running)
        }
    };
    match &query.selection {
        ShowSelection::All => print_state_yaml(&state),
        ShowSelection::Iface(name) => {
            print_state_yaml(&filter_state(&state, name))
        }
        ShowSelection::Section(section) => print_section(&state, *section),
    }
}

fn running_state(payload: ReplyPayload) -> Result<NetworkState, Error> {
    running_state_with_metadata(payload).map(|(state, _)| state)
}

fn running_state_with_metadata(
    payload: ReplyPayload,
) -> Result<(NetworkState, Vec<InterfaceMetadata>), Error> {
    let ReplyPayload::RunningState {
        state_yaml,
        link_metadata,
    } = payload
    else {
        return Err(invalid_argument(
            "daemon returned an unexpected running-state reply",
        ));
    };
    Ok((
        parse_state_yaml(&state_yaml, "running state")?,
        link_metadata,
    ))
}

fn desired_state(payload: ReplyPayload) -> Result<NetworkState, Error> {
    let ReplyPayload::DesiredConfiguration {
        configuration_yaml, ..
    } = payload
    else {
        return Err(invalid_argument(
            "daemon returned an unexpected configuration reply",
        ));
    };
    match configuration_yaml {
        Some(yaml) => parse_state_yaml(&yaml, "desired configuration"),
        None => Ok(NetworkState::empty()),
    }
}

fn parse_state_yaml(yaml: &str, what: &str) -> Result<NetworkState, Error> {
    NetworkState::from_yaml(yaml.as_bytes()).map_err(|error| {
        invalid_argument(format!("parse daemon {what} YAML: {error}"))
    })
}

fn print_state_yaml(state: &NetworkState) -> Result<(), Error> {
    print!("{}", state.to_yaml()?);
    Ok(())
}

fn print_section(
    state: &NetworkState,
    section: ShowSection,
) -> Result<(), Error> {
    let section = match section {
        ShowSection::Dns => NetworkStateSection::Dns,
        ShowSection::Radio => return print_radio(state),
        ShowSection::Route => NetworkStateSection::Route,
        ShowSection::RouteRules => NetworkStateSection::RouteRules,
    };
    print!("{}", state.section_to_yaml(section)?);
    Ok(())
}

fn print_radio(state: &NetworkState) -> Result<(), Error> {
    if state.radio.is_none() {
        println!("radio: {{}}");
        return Ok(());
    }
    print!("{}", state.section_to_yaml(NetworkStateSection::Radio)?);
    Ok(())
}

fn render_radio(
    payload: ReplyPayload,
    client: &mut Client,
    deadline_ms: u64,
) -> Result<(), Error> {
    let state = match payload {
        ReplyPayload::RunningState { .. } => running_state(payload)?,
        ReplyPayload::Applied { .. } => {
            let reply = client.execute(Command::ShowRunning, deadline_ms)?;
            running_state(reply)?
        }
        _ => {
            return Err(invalid_argument(
                "daemon returned an unexpected radio reply",
            ));
        }
    };
    print_radio(&state)
}

fn filter_state(state: &NetworkState, name: &str) -> NetworkState {
    let interfaces = state
        .interfaces
        .iter()
        .filter(|interface| interface_matches(interface, name))
        .cloned()
        .collect::<Vec<_>>();
    filter_state_with_interfaces(state, interfaces, &[name])
}

fn filter_state_with_interfaces(
    state: &NetworkState,
    interfaces: Vec<Interface>,
    extra_names: &[&str],
) -> NetworkState {
    let names = interfaces
        .iter()
        .flat_map(|interface| {
            [
                Some(interface.name().to_owned()),
                (!interface.base().kernel_iface_name.is_empty())
                    .then(|| interface.base().kernel_iface_name.clone()),
                interface.base().profile_name.clone(),
            ]
        })
        .flatten()
        .chain(extra_names.iter().map(|name| (*name).to_owned()))
        .collect::<std::collections::BTreeSet<_>>();
    let route_matches = |route: &RouteEntry| {
        route
            .next_hop_interface
            .as_deref()
            .is_some_and(|next_hop| names.contains(next_hop))
    };
    let mut routes = state.routes.clone();
    routes.running = filter_routes(routes.running, &route_matches);
    routes.config = filter_routes(routes.config, &route_matches);

    let route_rules = state.route_rules.as_ref().and_then(|rules| {
        filter_rules(rules.config.as_deref(), &names).map(|config| RouteRules {
            running: None,
            config: Some(config),
        })
    });

    NetworkState {
        version: state.version,
        description: state.description.clone(),
        wait_online: None,
        routes,
        route_rules,
        dns_resolver: None,
        radio: None,
        interfaces: Interfaces::from_vec(interfaces),
    }
}

fn filter_routes(
    routes: Option<Vec<RouteEntry>>,
    matches: &impl Fn(&RouteEntry) -> bool,
) -> Option<Vec<RouteEntry>> {
    let routes = routes?
        .into_iter()
        .filter(|route| matches(route))
        .collect::<Vec<_>>();
    (!routes.is_empty()).then_some(routes)
}

fn filter_rules(
    rules: Option<&[RouteRuleEntry]>,
    names: &std::collections::BTreeSet<String>,
) -> Option<Vec<RouteRuleEntry>> {
    let rules = rules?
        .iter()
        .filter(|rule| {
            rule.iif.as_deref().is_some_and(|iif| names.contains(iif))
        })
        .cloned()
        .collect::<Vec<_>>();
    (!rules.is_empty()).then_some(rules)
}

fn interface_matches(interface: &Interface, name: &str) -> bool {
    interface.name() == name
        || interface.base().kernel_iface_name == name
        || interface.base().profile_name.as_deref() == Some(name)
}

fn brief_state(saved: &NetworkState, running: &NetworkState) -> NetworkState {
    let mut state = saved.clone();
    state.radio = running.radio.clone();
    for running_interface in &running.interfaces {
        if let Some(interface) = state
            .interfaces
            .iter_mut()
            .find(|interface| same_interface(interface, running_interface))
        {
            merge_running_interface(interface, running_interface);
        } else {
            state.interfaces.push(running_interface.clone());
        }
    }
    state.routes.running = None;
    state
}

fn same_interface(left: &Interface, right: &Interface) -> bool {
    left.name() == right.name()
        || (!left.base().kernel_iface_name.is_empty()
            && left.base().kernel_iface_name == right.name())
        || (!right.base().kernel_iface_name.is_empty()
            && left.name() == right.base().kernel_iface_name)
        || left
            .base()
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == right.name())
        || right
            .base()
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == left.name())
}

fn merge_running_interface(interface: &mut Interface, running: &Interface) {
    interface.base_mut().state = running.base().state;
    if running.base().link_state.is_some() {
        interface.base_mut().link_state = running.base().link_state;
    }
    if running.base().mtu.is_some() {
        interface.base_mut().mtu = running.base().mtu;
    }
    if running.base().mac_address.is_some() {
        interface.base_mut().mac_address = running.base().mac_address.clone();
    }
    if running.base().permanent_mac_address.is_some() {
        interface.base_mut().permanent_mac_address =
            running.base().permanent_mac_address.clone();
    }
    if running.base().ipv4.is_some() {
        interface.base_mut().ipv4 = running.base().ipv4.clone();
    }
    if running.base().ipv6.is_some() {
        interface.base_mut().ipv6 = running.base().ipv6.clone();
    }
    match (interface, running) {
        (Interface::WifiPhy(target), Interface::WifiPhy(source))
            if source.wifi.is_some() =>
        {
            target.wifi = source.wifi.clone();
        }
        (Interface::WifiCfg(target), Interface::WifiCfg(source)) => {
            if source.wifi.is_some() {
                target.wifi = source.wifi.clone();
            }
        }
        (Interface::WifiPhy(target), Interface::WifiCfg(source))
            if source.wifi.is_some() =>
        {
            target.wifi = source.wifi.clone();
        }
        (Interface::WifiCfg(target), Interface::WifiPhy(source))
            if source.wifi.is_some() =>
        {
            target.wifi = source.wifi.clone();
        }
        _ => {}
    }
}

fn parse_duration_value(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("duration cannot be empty".to_owned());
    }
    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60_000)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 3_600_000)
    } else {
        (value, 1_000)
    };
    let amount = number
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid duration {value:?}"))?;
    if amount == 0 {
        return Err("duration must be greater than zero".to_owned());
    }
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration {value:?} is too large"))
}

fn load_apply_configuration(
    files: &[PathBuf],
    task_deadline_ms: u64,
) -> Result<(String, u64), Error> {
    if files.is_empty() {
        return Err(invalid_argument("apply requires a YAML file"));
    }
    let mut total_bytes = 0_u64;
    let mut configurations = Vec::with_capacity(files.len());
    for file in files {
        let metadata = fs::metadata(file).map_err(|error| {
            Error::from_io(
                format!("inspect configuration {}", file.display()),
                &error,
            )
        })?;
        if metadata.len() > MAX_FRAME_BYTES as u64 {
            return Err(invalid_argument(format!(
                "configuration {} exceeds the {MAX_FRAME_BYTES}-byte limit",
                file.display()
            )));
        }
        total_bytes = total_bytes.saturating_add(metadata.len());
        if total_bytes > MAX_FRAME_BYTES as u64 {
            return Err(invalid_argument(format!(
                "combined configuration exceeds the {MAX_FRAME_BYTES}-byte \
                 limit"
            )));
        }
        let bytes = fs::read(file).map_err(|error| {
            Error::from_io(
                format!("read configuration {}", file.display()),
                &error,
            )
        })?;
        let configuration = String::from_utf8(bytes).map_err(|error| {
            invalid_argument(format!(
                "configuration {} is not UTF-8 YAML: {error}",
                file.display()
            ))
        })?;
        configurations.push((file.clone(), configuration));
    }
    if configurations.len() == 1 {
        return Ok((
            configurations.pop().expect("one configuration").1,
            task_deadline_ms,
        ));
    }
    let mut merged = None;
    for (file, configuration) in configurations {
        let state = NetworkState::from_yaml(configuration.as_bytes()).map_err(
            |error| {
                invalid_argument(format!(
                    "parse configuration {}: {error}",
                    file.display()
                ))
            },
        )?;
        merged = Some(match merged {
            Some(base) => merge_network_states(base, state)?,
            None => state,
        });
    }
    let merged = merged.expect("at least one configuration");
    Ok((merged.to_yaml()?, task_deadline_ms))
}

fn getpass() -> Result<String, Error> {
    let terminal = io::stdin().is_terminal();
    if terminal {
        let _ = std::process::Command::new("stty")
            .args(["-echo", "echonl"])
            .status();
    }
    let result = (|| {
        print!("Please input password: ");
        io::stdout()
            .flush()
            .map_err(|error| Error::from_io("write password prompt", &error))?;
        let mut password = String::new();
        io::stdin()
            .read_line(&mut password)
            .map_err(|error| Error::from_io("read password", &error))?;
        if password.ends_with('\n') {
            password.pop();
        }
        if password.ends_with('\r') {
            password.pop();
        }
        Ok(password)
    })();
    if terminal {
        let _ = std::process::Command::new("stty").arg("echo").status();
    }
    result
}

fn invalid_argument(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/main.rs"]
mod tests;
