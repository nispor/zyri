// SPDX-License-Identifier: Apache-2.0

use std::{ffi::OsString, os::unix::fs::PermissionsExt};

use zyri::{
    HIDE_SECRET_STR, NetworkState, RadioConfig, RadioPower, RadioSubsystem,
};
use zyri_ipc::{Command, InterfaceMetadata, MAX_REQUEST_DEADLINE_MS};

use super::{
    CliIfaceBrief, DEFAULT_TASK_DEADLINE_MS, OutputMode, ShowQuery,
    ShowSection, ShowSelection, brief_state, configured_interfaces,
    create_edit_file, filter_edit_state, is_configured_iface, parse_args,
    parse_duration_value, select_edit_state, wait_online_poll_error,
    wait_online_request_deadline, wait_online_timeout,
};

fn options(arguments: &[&str]) -> super::Options {
    parse_args(arguments.iter().map(OsString::from))
        .expect("parse arguments")
        .expect("command options")
}

#[test]
fn status_command_is_removed() {
    let error = parse_args([OsString::from("status")].into_iter())
        .expect_err("status must not be accepted");
    assert!(
        error.to_string().contains("unrecognized subcommand"),
        "{error}"
    );
}

#[test]
fn no_arguments_select_brief_configured_interfaces() {
    let options = options(&[]);
    assert_eq!(
        options.command,
        Command::ShowConfig {
            include_secrets: false,
        }
    );
    assert_eq!(options.output_mode, OutputMode::Brief);
}

#[test]
fn brief_lists_only_non_absent_configured_running_interfaces() {
    let saved = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
- name: gone0
  type: dummy
  state: absent
"#,
    )
    .expect("parse saved state");
    let configured = configured_interfaces(&saved);
    assert_eq!(
        configured
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["eth0"]
    );

    let running = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  mtu: 9000
- name: eth0
  type: ethernet
  state: up
  mtu: 1500
  mac-address: 00:11:22:33:44:55
  ipv4:
    enabled: true
    address:
    - ip: 192.0.2.10
      prefix-length: 24
routes:
  running:
  - destination: 0.0.0.0/0
    next-hop-interface: eth0
    next-hop-address: 192.0.2.1
    table-id: 254
"#,
    )
    .expect("parse running state");
    let metadata = vec![
        InterfaceMetadata {
            name: "eth0".to_owned(),
            ifindex: 2,
            controller: None,
            alt_names: Vec::new(),
        },
        InterfaceMetadata {
            name: "eth1".to_owned(),
            ifindex: 8,
            controller: None,
            alt_names: Vec::new(),
        },
    ];

    let briefs = CliIfaceBrief::from_net_state(
        &running,
        Some(configured.as_slice()),
        &metadata,
    );
    assert_eq!(briefs.len(), 1);
    assert_eq!(briefs[0].name, "eth0");
    assert_eq!(briefs[0].index, 2);
    assert_eq!(briefs[0].iface_type, "ethernet");

    let output = CliIfaceBrief::list_show(&briefs);
    assert!(output.contains(" 2: eth0: state up mtu 1500"), "{output}");
    assert!(output.contains("    link ethernet"), "{output}");
    assert!(output.contains("    mac 00:11:22:33:44:55"), "{output}");
    assert!(
        output.contains("    ipv4 192.0.2.10/24 valid_lft forever"),
        "{output}"
    );
    assert!(output.contains("    gw4 192.0.2.1"), "{output}");
}

#[test]
fn brief_matches_saved_profiles_by_mac_and_wifi_base_interface() {
    let saved_mac = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: lan
  type: ethernet
  state: up
  identifier: mac-address
  mac-address: 00:11:22:33:44:55
"#,
    )
    .expect("parse MAC-identified saved state");
    let running_mac = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  mac-address: 00:11:22:33:44:55
"#,
    )
    .expect("parse running state");
    assert!(is_configured_iface(
        &[saved_mac.interfaces.iter().next().expect("saved interface")],
        running_mac
            .interfaces
            .iter()
            .next()
            .expect("running interface"),
    ));

    let saved_wifi = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: Home
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    base-iface: wlan0
"#,
    )
    .expect("parse saved Wi-Fi state");
    let running_wifi = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
"#,
    )
    .expect("parse running Wi-Fi state");
    assert!(is_configured_iface(
        &[saved_wifi
            .interfaces
            .iter()
            .next()
            .expect("saved Wi-Fi interface")],
        running_wifi
            .interfaces
            .iter()
            .next()
            .expect("running Wi-Fi interface"),
    ));
}

#[test]
fn wait_online_reads_saved_configuration_before_polling() {
    let parsed = options(&["wait-online"]);
    assert_eq!(
        parsed.command,
        Command::ShowConfig {
            include_secrets: false,
        }
    );
    assert_eq!(parsed.output_mode, OutputMode::WaitOnline);

    assert_eq!(
        options(&["w"]).output_mode,
        OutputMode::WaitOnline,
        "wait-online alias must be accepted"
    );
}

#[test]
fn wait_online_deadline_and_timeout_are_bounded() {
    assert_eq!(
        wait_online_request_deadline(std::time::Duration::ZERO, 5_000),
        1
    );
    assert_eq!(
        wait_online_request_deadline(
            std::time::Duration::from_millis(500),
            5_000
        ),
        500
    );
    assert_eq!(
        wait_online_request_deadline(std::time::Duration::from_secs(10), 5_000),
        5_000
    );

    let error = wait_online_timeout(30);
    assert_eq!(error.code(), zyri::ErrorCode::Timeout);
    assert_eq!(error.context().operation(), Some("wait_online"));

    let poll_timeout = zyri::Error::new(
        zyri::ErrorCode::Timeout,
        "poll timed out",
        zyri::Retryability::AfterExternalChange,
    );
    let mapped = wait_online_poll_error(poll_timeout, 30);
    assert_eq!(mapped.code(), zyri::ErrorCode::Timeout);
    assert_eq!(mapped.context().operation(), Some("wait_online"));
}

#[test]
fn show_defaults_to_brief_running_yaml() {
    let options = options(&["show"]);
    assert_eq!(options.command, Command::ShowRunning);
    assert_eq!(
        options.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::All,
        })
    );
}

#[test]
fn show_all_selects_full_running_state() {
    let options = options(&["show", "--all"]);
    assert_eq!(options.command, Command::ShowRunning);
    assert_eq!(
        options.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: true,
            selection: ShowSelection::All,
        })
    );
}

#[test]
fn show_saved_accepts_short_and_legacy_flags() {
    for arguments in [
        &["show", "-s"][..],
        &["show", "--saved"],
        &["show", "--config"],
    ] {
        let options = options(arguments);
        assert_eq!(
            options.command,
            Command::ShowConfig {
                include_secrets: false,
            }
        );
        assert_eq!(
            options.output_mode,
            OutputMode::Show(ShowQuery {
                saved: true,
                all: false,
                selection: ShowSelection::All,
            })
        );
    }
}

#[test]
fn show_saved_can_request_secret_material() {
    let legacy = options(&["show", "--saved", "--secrets"]);
    assert_eq!(
        legacy.command,
        Command::ShowConfig {
            include_secrets: true,
        }
    );

    let show_secrets = options(&["show", "--show-secrets"]);
    assert_eq!(
        show_secrets.command,
        Command::ShowConfig {
            include_secrets: true,
        }
    );
    assert_eq!(
        show_secrets.output_mode,
        OutputMode::Show(ShowQuery {
            saved: true,
            all: false,
            selection: ShowSelection::All,
        })
    );
}

#[test]
fn show_parses_interface_and_section_selection() {
    let iface = options(&["show", "eth1"]);
    assert_eq!(
        iface.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Iface("eth1".to_owned()),
        })
    );

    let dns = options(&["show", "dns"]);
    assert_eq!(
        dns.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Section(ShowSection::Dns),
        })
    );

    let route = options(&["show", "--iface", "route"]);
    assert_eq!(
        route.output_mode,
        OutputMode::Show(ShowQuery {
            saved: false,
            all: false,
            selection: ShowSelection::Iface("route".to_owned()),
        })
    );

    let saved = options(&["show", "eth1", "-s"]);
    assert_eq!(
        saved.command,
        Command::ShowConfig {
            include_secrets: false,
        }
    );
    assert_eq!(
        saved.output_mode,
        OutputMode::Show(ShowQuery {
            saved: true,
            all: false,
            selection: ShowSelection::Iface("eth1".to_owned()),
        })
    );
}

#[test]
fn edit_requires_a_name_and_reads_redacted_saved_config() {
    let options = options(&["edit", "eth1"]);
    assert_eq!(
        options.command,
        Command::ShowConfig {
            include_secrets: false,
        }
    );
    assert_eq!(
        options.output_mode,
        OutputMode::Edit {
            name: "eth1".to_owned(),
            task_deadline_ms: DEFAULT_TASK_DEADLINE_MS,
        }
    );

    let error = parse_args([OsString::from("edit")].into_iter())
        .expect_err("edit without a name must fail");
    assert!(error.to_string().contains("IFNAME_OR_PROFILE"), "{error}");
}

#[test]
fn up_requires_a_name_and_starts_an_activation_operation() {
    let options = options(&["up", "eth1", "--timeout", "2m"]);
    assert_eq!(
        options.command,
        Command::Up {
            name: "eth1".to_owned(),
            task_deadline_ms: 120_000,
        }
    );
    assert_eq!(
        options.output_mode,
        OutputMode::Up {
            name: "eth1".to_owned(),
        }
    );

    let error = parse_args([OsString::from("up")].into_iter())
        .expect_err("up without a name must fail");
    assert!(error.to_string().contains("IFNAME_OR_PROFILE"), "{error}");
}

#[test]
fn down_requires_a_name_and_starts_a_deactivation_operation() {
    let options = options(&["down", "eth1", "--timeout", "30s"]);
    assert_eq!(
        options.command,
        Command::Down {
            name: "eth1".to_owned(),
            task_deadline_ms: 30_000,
        }
    );
    assert_eq!(
        options.output_mode,
        OutputMode::Down {
            name: "eth1".to_owned(),
        }
    );

    let error = parse_args([OsString::from("down")].into_iter())
        .expect_err("down without a name must fail");
    assert!(error.to_string().contains("IFNAME_OR_PROFILE"), "{error}");
}

#[test]
fn edit_filter_keeps_selected_interface_routes_and_rules() {
    let state = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: dummy
  state: up
- name: eth1
  type: dummy
  state: up
routes:
  config:
  - destination: 192.0.2.0/24
    next-hop-interface: eth0
  - destination: 198.51.100.0/24
    next-hop-interface: eth1
route-rules:
  config:
  - family: ipv4
    iif: eth0
    priority: 100
    route-table: 100
  - family: ipv4
    iif: eth1
    priority: 200
    route-table: 200
"#,
    )
    .expect("parse state");

    let filtered =
        filter_edit_state(&state, "eth0", "saved").expect("filtered state");
    assert_eq!(
        filtered
            .interfaces
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["eth0"]
    );
    assert_eq!(
        filtered
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|route| route.destination.as_deref())
            .collect::<Vec<_>>(),
        ["192.0.2.0/24"]
    );
    assert_eq!(
        filtered
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default()
            .iter()
            .filter_map(|rule| rule.iif.as_deref())
            .collect::<Vec<_>>(),
        ["eth0"]
    );
}

#[test]
fn edit_falls_back_to_running_state_when_saved_config_is_missing() {
    let saved = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: dummy
  state: up
"#,
    )
    .expect("parse saved state");
    let running = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: dummy
  state: up
- name: eth1
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.10
      prefix-length: 24
"#,
    )
    .expect("parse running state");

    let mut queried_running = false;
    let saved_selected = select_edit_state(&saved, "eth0", || {
        queried_running = true;
        Ok(running.clone())
    })
    .expect("saved state selected");
    assert!(
        !queried_running,
        "a saved match must not query running state"
    );
    assert_eq!(
        saved_selected
            .interfaces
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["eth0"]
    );

    let running_selected =
        select_edit_state(&saved, "eth1", || Ok(running.clone()))
            .expect("running state selected");
    assert_eq!(
        running_selected
            .interfaces
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["eth1"]
    );
    assert_eq!(
        running_selected
            .interfaces
            .iter()
            .next()
            .expect("selected interface")
            .addresses()
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>(),
        ["198.51.100.10/24"]
    );

    let error = select_edit_state(&saved, "missing", || Ok(running.clone()))
        .expect_err("missing interface must fail");
    assert!(
        error.to_string().contains(
            "No interface or profile 'missing' found in saved or running state"
        ),
        "{error}"
    );

    let error = select_edit_state(&saved, "missing", || {
        Err(super::invalid_argument("running state unavailable"))
    })
    .expect_err("running-state query failure must propagate");
    assert!(
        error.to_string().contains("running state unavailable"),
        "{error}"
    );
}

#[test]
fn edit_running_fallback_keeps_only_static_addresses() {
    let saved = NetworkState::from_yaml(b"version: 1\ninterfaces: []\n")
        .expect("parse saved state");
    let running = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth1
  type: dummy
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.10
      prefix-length: 24
  ipv6:
    enabled: true
    address:
    - ip: fe80::1
      prefix-length: 64
    - ip: 2001:db8::abcd
      prefix-length: 64
      valid-life-time: 600sec
"#,
    )
    .expect("parse running state");

    let selected = select_edit_state(&saved, "eth1", || Ok(running))
        .expect("running state selected");
    let eth1 = selected.interfaces.get("eth1").expect("selected interface");
    assert_eq!(
        eth1.addresses()
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>(),
        ["198.51.100.10/24"]
    );
    assert_eq!(
        eth1.base().ipv6.as_ref().and_then(|ipv6| ipv6.enabled),
        Some(false)
    );
    let yaml = selected.to_yaml().expect("serialize edit state");
    assert!(!yaml.contains("fe80::1"), "{yaml}");
    assert!(!yaml.contains("2001:db8::abcd"), "{yaml}");
}

#[test]
fn edit_filter_matches_profile_name_and_rejects_missing_names() {
    let state = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: eth0
  type: dummy
  state: up
  profile-name: office
"#,
    )
    .expect("parse state");

    let filtered = filter_edit_state(&state, "office", "saved")
        .expect("profile should match");
    assert_eq!(filtered.interfaces.len(), 1);
    assert_eq!(filtered.interfaces.iter().next().unwrap().name(), "eth0");

    let error = filter_edit_state(&state, "missing", "saved")
        .expect_err("missing profile must fail");
    assert!(
        error
            .to_string()
            .contains("No interface or profile 'missing' found in saved state"),
        "{error}"
    );
}

#[test]
fn edit_filter_includes_wifi_profiles_for_a_phy() {
    let state = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
- name: HomeWiFi
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    base-iface: wlan0
- name: GuestWiFi
  type: wifi-cfg
  state: up
  wifi:
    ssid: Guest
    base-iface: wlan1
- name: AnyWiFi
  type: wifi-cfg
  state: up
  wifi:
    ssid: Any
"#,
    )
    .expect("parse state");

    let filtered =
        filter_edit_state(&state, "wlan0", "saved").expect("filtered state");
    assert_eq!(
        filtered
            .interfaces
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["wlan0", "HomeWiFi", "AnyWiFi"]
    );
}

#[test]
fn edit_yaml_never_contains_a_saved_wifi_password() {
    let secret = "correct horse battery staple";
    let state = NetworkState::from_yaml(
        format!(
            r#"version: 1
interfaces:
- name: HomeWiFi
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    password: {secret}
"#
        )
        .as_bytes(),
    )
    .expect("parse state");
    let edit_state = filter_edit_state(&state, "HomeWiFi", "saved")
        .expect("filtered state")
        .redacted();
    let yaml = edit_state.to_yaml().expect("serialize edit state");

    assert!(!yaml.contains(secret), "{yaml}");
    assert!(yaml.contains(HIDE_SECRET_STR), "{yaml}");
}

#[test]
fn edit_filter_falls_back_to_wifi_profiles_bound_to_a_phy() {
    let state = NetworkState::from_yaml(
        br#"version: 1
interfaces:
- name: HomeWiFi
  type: wifi-cfg
  state: up
  wifi:
    ssid: Home
    base-iface: wlan0
routes:
  config:
  - destination: 192.0.2.0/24
    next-hop-interface: wlan0
"#,
    )
    .expect("parse state");

    let filtered =
        filter_edit_state(&state, "wlan0", "saved").expect("filtered state");
    assert_eq!(
        filtered
            .interfaces
            .iter()
            .map(|interface| interface.name())
            .collect::<Vec<_>>(),
        ["HomeWiFi"]
    );
    assert_eq!(
        filtered
            .routes
            .config
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|route| route.destination.as_deref())
            .collect::<Vec<_>>(),
        ["192.0.2.0/24"]
    );
}

#[test]
fn edit_temp_file_is_owner_only() {
    let path = create_edit_file("version: 1\ninterfaces: []\n")
        .expect("create edit file");
    let mode = std::fs::metadata(&path)
        .expect("edit file metadata")
        .permissions()
        .mode()
        & 0o777;
    std::fs::remove_file(path).expect("remove edit file");
    assert_eq!(mode, 0o600);
}

#[test]
fn apply_options_and_timeout_are_parsed() {
    let path = std::env::temp_dir()
        .join(format!("zyri-cli-unit-{}-apply.yml", std::process::id()));
    std::fs::write(&path, "version: 1\ninterfaces: []\n")
        .expect("write configuration");
    let options = options(&[
        "apply",
        path.to_str().expect("UTF-8 path"),
        "--timeout",
        "60s",
        "--no-verify",
        "--memory-only",
    ]);
    std::fs::remove_file(&path).expect("remove configuration");
    assert_eq!(options.output_mode, OutputMode::Apply { memory_only: true });
    let Command::Apply {
        task_deadline_ms,
        options,
        ..
    } = options.command
    else {
        panic!("apply did not map to Apply command");
    };
    assert_eq!(task_deadline_ms, 60_000);
    assert!(options.no_verify);
    assert!(options.memory_only);
}

#[test]
fn duration_values_accept_documented_units() {
    assert_eq!(parse_duration_value("60s").expect("seconds"), 60_000);
    assert_eq!(parse_duration_value("2m").expect("minutes"), 120_000);
    assert_eq!(parse_duration_value("500ms").expect("milliseconds"), 500);
    assert_eq!(parse_duration_value("60").expect("plain seconds"), 60_000);
    assert!(parse_duration_value("0s").is_err());
    assert!(parse_duration_value("nope").is_err());
}

#[test]
fn wifi_without_subcommand_dumps_kernel_scan_results() {
    let options = options(&["wifi"]);
    assert_eq!(
        options.command,
        Command::WifiScan {
            interface: None,
            hidden_ssids: Vec::new(),
            dump: true,
        }
    );
    assert_eq!(options.output_mode, OutputMode::WifiScan { yaml: false });
}

#[test]
fn wifi_scan_accepts_yaml_and_interface() {
    let options = options(&["wifi", "scan", "wlan0", "-y"]);
    assert_eq!(
        options.command,
        Command::WifiScan {
            interface: Some("wlan0".to_owned()),
            hidden_ssids: Vec::new(),
            dump: false,
        }
    );
    assert_eq!(options.output_mode, OutputMode::WifiScan { yaml: true });
    assert_eq!(options.deadline_ms, MAX_REQUEST_DEADLINE_MS);
}

fn applied_radio(options: &super::Options) -> (NetworkState, bool) {
    let Command::Apply {
        configuration_yaml,
        options: apply_options,
        ..
    } = &options.command
    else {
        panic!("expected apply command, got {:?}", options.command);
    };
    let state = NetworkState::from_yaml(configuration_yaml.as_bytes())
        .expect("radio YAML");
    (state, apply_options.memory_only)
}

#[test]
fn radio_without_arguments_shows_state() {
    let radio = options(&["radio"]);
    assert_eq!(radio.command, Command::ShowRunning);
    assert_eq!(radio.output_mode, OutputMode::Radio);

    let alias = options(&["r"]);
    assert_eq!(alias.command, Command::ShowRunning);
    assert_eq!(alias.output_mode, OutputMode::Radio);
}

#[test]
fn radio_control_maps_to_memory_only_apply() {
    let all = options(&["radio", "all", "off"]);
    assert_eq!(all.output_mode, OutputMode::Radio);
    let (state, memory_only) = applied_radio(&all);
    assert!(memory_only);
    let radio = state.radio.expect("radio");
    assert_eq!(radio.all, Some(RadioPower::Off));
    assert!(radio.wifi.is_none());

    let wifi = options(&["r", "wifi", "on"]);
    let (state, memory_only) = applied_radio(&wifi);
    assert!(memory_only);
    let radio = state.radio.expect("radio");
    assert_eq!(radio.wifi, Some(RadioPower::On));
    assert!(radio.all.is_none());

    let bth = options(&["radio", "bth", "off"]);
    let (state, _) = applied_radio(&bth);
    assert_eq!(
        state
            .radio
            .expect("radio")
            .subsystem(RadioSubsystem::Bluetooth),
        Some(RadioPower::Off)
    );

    let bluetooth = options(&["radio", "bluetooth", "on"]);
    let (state, _) = applied_radio(&bluetooth);
    assert_eq!(state.radio.expect("radio").bluetooth, Some(RadioPower::On));
}

#[test]
fn show_radio_selects_top_level_radio_section() {
    let show = options(&["show", "radio"]);
    let OutputMode::Show(query) = show.output_mode else {
        panic!("expected show mode");
    };
    assert_eq!(query.selection, ShowSelection::Section(ShowSection::Radio));
}

#[test]
fn radio_requires_action_and_rejects_deprecated_wimax() {
    assert!(
        parse_args(["radio", "wifi"].into_iter().map(OsString::from)).is_err()
    );
    assert!(
        parse_args(["radio", "wimax", "on"].into_iter().map(OsString::from))
            .is_err()
    );
    assert!(
        parse_args(["radio", "on"].into_iter().map(OsString::from)).is_err()
    );
    assert_eq!(
        options(&["radio", "all", "on"]).deadline_ms,
        DEFAULT_TASK_DEADLINE_MS
    );
}

#[test]
fn task_commands_use_their_task_deadline_as_request_deadline() {
    let path = std::env::temp_dir()
        .join(format!("zyri-cli-unit-{}-deadline.yml", std::process::id()));
    std::fs::write(&path, "version: 1\ninterfaces: []\n")
        .expect("write configuration");
    let apply = options(&[
        "apply",
        path.to_str().expect("UTF-8 path"),
        "--timeout",
        "60s",
    ]);
    std::fs::remove_file(&path).expect("remove configuration");
    assert_eq!(apply.deadline_ms, 60_000);

    let up = options(&["up", "eth1"]);
    assert_eq!(up.deadline_ms, 120_000);

    let down = options(&["down", "eth1", "--timeout", "45s"]);
    assert_eq!(down.deadline_ms, 45_000);

    let wifi = options(&["wifi", "connect", "Example", "--no-pass"]);
    assert_eq!(wifi.deadline_ms, 120_000);

    let explicit =
        options(&["up", "eth1", "--timeout", "60s", "--timeout-ms", "1000"]);
    assert_eq!(explicit.deadline_ms, 1000);

    let edit = options(&["edit", "eth1", "--timeout", "45s"]);
    assert_eq!(edit.deadline_ms, 45_000);
    assert_eq!(
        edit.output_mode,
        OutputMode::Edit {
            name: "eth1".to_owned(),
            task_deadline_ms: 45_000,
        }
    );
}

#[test]
fn wifi_on_and_off_are_removed() {
    assert!(
        parse_args(["wifi", "on"].into_iter().map(OsString::from)).is_err()
    );
    assert!(
        parse_args(["wifi", "off"].into_iter().map(OsString::from)).is_err()
    );
}

#[test]
fn brief_show_uses_running_radio_state_at_top_level() {
    let mut saved = NetworkState::empty();
    saved.radio = Some(RadioConfig::with_all(RadioPower::Off));
    let mut running = NetworkState::empty();
    running.radio = Some(RadioConfig {
        all: Some(RadioPower::On),
        wifi: Some(RadioPower::On),
        bluetooth: Some(RadioPower::On),
        ..RadioConfig::default()
    });

    let brief = brief_state(&saved, &running);
    assert_eq!(brief.radio, running.radio);
}
