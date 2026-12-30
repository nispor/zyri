// SPDX-License-Identifier: Apache-2.0

use std::{path::Path, sync::Arc, time::Duration};

use nl_udev::{UdevError, UdevMonitor};
use zyri::{Error, ErrorCode, ObservationSource, Retryability};

use super::Shared;

const UDEV_DATA_DIR: &str = "/run/udev/data";

pub(crate) fn open_monitor() -> Result<UdevMonitor, UdevError> {
    let mut monitor = UdevMonitor::new();
    monitor.effective_receive_buffer_size()?;
    Ok(monitor)
}

pub(super) async fn watch(shared: Arc<Shared>, monitor: UdevMonitor) {
    let mut monitor = Some(monitor);
    loop {
        if shared.stop_requested() {
            return;
        }
        if !shared.udev_monitor_active() {
            // Release the udev netlink socket while no link-up wait can be
            // waiting for a new device. Readiness probes read the udev
            // database directly and do not need the event stream.
            monitor = None;
            while !shared.udev_monitor_active() {
                tokio::select! {
                    _ = shared.wait_for_shutdown() => return,
                    _ = shared.udev_monitor_wake.notified() => {}
                }
            }
        }
        let Some(active_monitor) = monitor.as_mut() else {
            match open_monitor() {
                Ok(next) => {
                    monitor = Some(next);
                    shared.set_udev_available(true);
                }
                Err(error) => {
                    shared.set_udev_available(false);
                    shared.fail(Error::new(
                        ErrorCode::DependencyUnavailable,
                        format!("reopen udev monitor failed: {error}"),
                        Retryability::AfterDelay,
                    ));
                    tokio::select! {
                        _ = shared.wait_for_shutdown() => return,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
            continue;
        };
        let event = tokio::select! {
            _ = shared.wait_for_shutdown() => return,
            _ = shared.udev_monitor_wake.notified() => {
                if !shared.udev_monitor_active() {
                    continue;
                }
                continue;
            }
            event = active_monitor.poll() => event,
        };
        match event {
            Ok(event) => {
                let events_lost = event.is_events_lost();
                if events_lost {
                    shared.fail(Error::new(
                        ErrorCode::DependencyUnavailable,
                        "udev monitor reported event loss",
                        Retryability::AfterDelay,
                    ));
                }
                if event_requires_refresh(events_lost, event.subsystem()) {
                    shared.observation(ObservationSource::Udev);
                }
            }
            Err(error) if error.is_recoverable() => {
                shared.fail(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("udev monitor rejected an event: {error}"),
                    Retryability::Immediate,
                ));
            }
            Err(error) => {
                shared.set_udev_available(false);
                shared.fail(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("udev monitor failed: {error}"),
                    Retryability::AfterDelay,
                ));
                return;
            }
        }
    }
}

fn event_requires_refresh(
    is_events_lost: bool,
    subsystem: Option<&str>,
) -> bool {
    is_events_lost || subsystem == Some("net")
}

pub(crate) fn is_net_device_initialized(ifindex: u32, available: bool) -> bool {
    if !available {
        return true;
    }

    is_net_device_initialized_in(Path::new(UDEV_DATA_DIR), ifindex)
}

fn is_net_device_initialized_in(root: &Path, ifindex: u32) -> bool {
    // systemd-udevd records initialized network devices as n<ifindex> in its
    // database. Reading the entry directly avoids a libudev build dependency.
    root.join(format!("n{ifindex}")).exists()
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_udev.rs"]
mod tests;
