## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Reconciliation

- [ ] Derive the reconciliation desired view once per pass.
      `reconcile_snapshot()` calls `reconciler_desired()` from six steps and
      re-reads `show()`/`show_saved()` elsewhere, cloning the full
      `NetworkState` more than a dozen times per pass. Compute one view
      before `overlay_wifi()` and one after it (the overlay mutates the
      snapshot) and pass them down by reference. Keep the views scoped to the
      pass; do not retain them between passes. Preserve the existing
      revision/generation checks on spawned work.

- [ ] Remove the duplicate monitor/reconciler fresh observation without
      sharing state. While a link wait is pending, one coalesced source
      event makes both `MonitorEndpoint::refresh_and_check_waits()` and the
      reconcile worker dump the kernel. Sharing the result would be a cache
      or carry `NetworkState` in events. Instead consider a link-only
      `ObserveMode` for the monitor and implement the ignored `_facets`
      argument in `dump::read_snapshot()`, or remove the dead `FACET_*`
      plumbing.

- [ ] Remove the retained `NetworkState` from `DnsServer`: the `observed`
      field in `netconf/dns/server.rs` is only used inside `reconcile()`;
      pass `&NetworkState` to `reconcile_paths()` instead. Reuse one
      rtnetlink connection for a path-reconciliation batch instead of
      opening one per upstream in `lookup_route_path()`. Keep MACsec sync
      (`MacsecService::configure()` reaps and restarts dead workers) and the
      resolver-file read (foreign-edit check).

## Background Work

- [ ] Replace the per-deadline `zyri-wifi-wake-*` OS threads with Tokio
      timers, and drive boot retry deadlines from the same timer, so
      deadline wakes do not sleep an OS thread.

## Code Review Findings

- [ ] Propagate the CLI task deadline into the request deadline.
      `zyri apply --timeout 60s`, `up`, `down`, and `wifi connect`
      tasks are capped by the 5 s default request deadline (and the 30 s
      `MAX_REQUEST_DEADLINE_MS`), timing out before their task deadline.
      Raise the request cap to cover the 120 s task defaults, derive the
      default request deadline from the task deadline, add an `edit`
      timeout, and map `wait-online` polling timeouts to exit code 124.

- [ ] Isolate and clean up the benchmark and soak harnesses.
      `benchmark.py`/`soak.py` use a temporary state directory but leave
      `--config-dir` at `/etc/zyri`, so root runs can load or overwrite
      host configuration, and they use `/etc/resolv.conf`. `soak.py`
      builds only `zyri-daemon` but runs `zyri`; both capture daemon
      stderr in an unread pipe; cleanup lacks a kill fallback. Add a
      `--resolver-path` daemon option, pass temporary config/resolver
      paths, build both binaries, drain or redirect stderr, and kill the
      daemon on shutdown timeout.

- [ ] Fix the udev monitor reopen retry hot spin.
      In `netconf/linux/observer/udev.rs`, after the monitor is inactive
      and reopened, `open_monitor()` failure sleeps 100 ms and then falls
      through to `let Some(active_monitor) = monitor.as_mut() else
      { continue; }` while active is true and `monitor` is `None`,
      spinning at full CPU. Retry `open_monitor()` with backoff instead
      of polling a missing monitor.

- [ ] Restart the DNS server after a stopped task or failed restart.
      `DnsServer::reconcile()` only restarts when bindings change or the
      existing handle is finished (`is_some_and`). If a restart fails,
      `running` becomes `None` and later reconciles never retry, while
      `bound_addresses()` then panics. Treat `running == None` as
      needing a restart and ensure retries can recover.

- [ ] Correct observer dump address-family and route protocol handling.
      `ipv6_from_kernel()` classifies dynamic addresses from all
      families, so DHCPv4 addresses can set IPv6 `autoconf`/`dhcp`.
      `route_from_kernel()` allows `"mrouted"`/`"keepalived"` while the
      netlink crate renders `"multicast_daemon"`/`"keepalived_daemon"`,
      dropping those routes. Filter IPv6 dynamic facts by family, match
      the actual protocol names, and reset the observation phase on every
      dump exit path.

- [ ] Restore only rfkill switches modified by a radio apply.
      `RadioApplyRecord.original` records every switch and `restore()`
      writes all of them, clobbering concurrent changes to unrelated
      subsystems. Record and restore only targeted switches actually
      written, and add a regression test.

- [ ] Harden persistence recovery and secret sidecar permissions.
      `quarantine_file()` renames state files from `/var/lib/zyri` into
      `/run/zyri/quarantine`; cross-filesystem `EXDEV` failures abort
      degraded lease loading. Fall back to copy+fsync+unlink on `EXDEV`.
      Applied secrets load with `validate_public_file()`, which accepts
      world-readable modes; validate the sidecar with private
      permissions (`mode & 0o077 == 0`) and add tests.

- [ ] Fix DAD failure address selection.
      `find_dad_failed()` returns an address that IS present in the
      observation, while `wait_dad()` fails because an address is missing
      (DADFAILED/tentative addresses are omitted from dumps). Select the
      missing address instead and add regression coverage.

- [ ] Limit route-rule conflict detection to matching selectors.
      `plan_rules()` treats any pre-existing rule with the same family,
      priority, and action/table as a conflict, rejecting valid sibling
      rules with different source, destination, interface, or mark
      selectors. Compare selector fields and add a planner test.

- [ ] Match either permanent or current MAC for MAC-identified profiles.
      `LinkSelector::matches()` and `interface_matches()` use
      `permanent_mac_address.or(mac_address)`, so a changed current MAC
      never matches when a different permanent MAC exists. Check both
      normalized MACs and add unit coverage.

## Needs Maintainer Feedback

- DHCP lease/session event ordering: `LeaseChanged`/`LeaseExpired`
  spawn independent apply-gate tasks, so later notifications can commit
  before earlier ones; choose an ordered queue or sequence numbers.

- Monitor link-wait cancellation: waits are never removed for stopped
  or replaced DHCP sessions or dropped revisions; requires a cancellation
  event design.

- DHCPv6 DAD failure rollback/retry policy after the kernel plan and
  persisted lease have already committed.

- Crash-safe publication scheme for the applied configuration and secret
  sidecar pair.

- Documentation/schema mismatches for MACsec, `wifi-ap`, base interface
  properties, and MAC-identifier behavior need decisions on whether to
  implement the documented nmstate fields or rewrite the pages.
