// SPDX-License-Identifier: Apache-2.0

//! Monitor endpoint: link readiness waits and the low-frequency link audit.
//!
//! The monitor does not own desired or protocol state. It answers wait
//! requests from any endpoint and emits explicit link observations only when
//! that endpoint asked for them.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use tokio::task::JoinHandle;
use zyri::{
    Interface, InterfaceState, InterfaceType, LinkId, LinkSelector,
    NetworkState,
};

use crate::{
    event::{EventReceiver, EventSender},
    observation::ObservationClient,
    switch::{Endpoint, Event, EventId, EventPayload, LinkEvent, TaskId},
};

const UDEV_INITIALIZATION_RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Up { hold_for: Option<Duration> },
    Down { hold_for: Duration },
}

struct WaitEntry {
    src: Endpoint,
    task_id: TaskId,
    event_id: EventId,
    generation: u64,
    selector: LinkSelector,
    kind: WaitKind,
    since: Option<Instant>,
}

impl WaitEntry {
    fn new(
        src: Endpoint,
        task_id: TaskId,
        event_id: EventId,
        generation: u64,
        selector: LinkSelector,
        kind: WaitKind,
    ) -> Self {
        Self {
            src,
            task_id,
            event_id,
            generation,
            selector,
            kind,
            since: None,
        }
    }

    /// Evaluates the wait against one observed link.
    fn evaluate(
        &mut self,
        interface: Option<&Interface>,
        now: Instant,
    ) -> Option<Satisfied> {
        let up = interface.is_some_and(link_is_up);
        match self.kind {
            WaitKind::Up { hold_for } => {
                if !up {
                    self.since = None;
                    return None;
                }
                let since = *self.since.get_or_insert(now);
                let hold = hold_for.unwrap_or(Duration::ZERO);
                if now.saturating_duration_since(since) >= hold {
                    Some(Satisfied {
                        link: interface.map(Interface::link_id),
                        name: interface.map_or_else(String::new, |link| {
                            link.name().to_owned()
                        }),
                        up: true,
                    })
                } else {
                    None
                }
            }
            WaitKind::Down { hold_for } => {
                if up {
                    self.since = None;
                    return None;
                }
                let since = *self.since.get_or_insert(now);
                if now.saturating_duration_since(since) >= hold_for {
                    Some(Satisfied {
                        link: interface.map(Interface::link_id),
                        name: interface.map_or_else(String::new, |link| {
                            link.name().to_owned()
                        }),
                        up: false,
                    })
                } else {
                    None
                }
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match (self.kind, self.since) {
            (
                WaitKind::Up {
                    hold_for: Some(hold),
                },
                Some(since),
            )
            | (WaitKind::Down { hold_for: hold }, Some(since)) => {
                Some(since + hold)
            }
            _ => None,
        }
    }
}

struct Satisfied {
    link: Option<LinkId>,
    name: String,
    up: bool,
}

fn waits_waiting_for_udev(
    snapshot: &NetworkState,
    waits: &BTreeMap<TaskId, WaitEntry>,
) -> bool {
    waits.values().any(|wait| {
        snapshot
            .interfaces
            .iter()
            .find(|interface| wait.selector.matches(interface))
            .is_some_and(|interface| interface.base().udev_ready == Some(false))
    })
}

struct MonitorEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    observation: ObservationClient,
    waits: BTreeMap<TaskId, WaitEntry>,
    active: bool,
    udev_retry_deadline: Option<Instant>,
}

impl MonitorEndpoint {
    fn new(
        events: EventReceiver,
        to_switch: EventSender,
        observation: ObservationClient,
    ) -> Self {
        Self {
            events,
            to_switch,
            observation,
            waits: BTreeMap::new(),
            active: false,
            udev_retry_deadline: None,
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let wait_deadline = self
            .waits
            .values()
            .filter_map(WaitEntry::next_deadline)
            .min();
        match (wait_deadline, self.udev_retry_deadline) {
            (Some(wait), Some(retry)) => Some(wait.min(retry)),
            (Some(wait), None) => Some(wait),
            (None, Some(retry)) => Some(retry),
            (None, None) => None,
        }
    }

    async fn run(mut self) {
        self.observation.set_link_monitor_active(false);
        loop {
            let deadline = self.next_deadline();
            tokio::select! {
                event = self.events.recv_event() => {
                    let Some(event) = event else { return };
                    if !self.handle_event(event).await {
                        return;
                    }
                }
                _ = wait_until(deadline) => {
                    self.refresh_and_check_waits().await;
                }
            }
        }
    }

    /// Returns false when the endpoint should stop.
    async fn handle_event(&mut self, event: Event) -> bool {
        let Event {
            event_id,
            task_id,
            src,
            generation,
            payload,
            ..
        } = event;
        match payload {
            EventPayload::Shutdown => {
                self.to_switch.notify_stopped();
                return false;
            }
            EventPayload::Link(LinkEvent::Observation { .. }) => {
                self.refresh_and_check_waits().await;
            }
            EventPayload::Link(LinkEvent::WaitUp { selector, hold_for }) => {
                self.waits.insert(
                    task_id,
                    WaitEntry::new(
                        src,
                        task_id,
                        event_id,
                        generation,
                        selector,
                        WaitKind::Up { hold_for },
                    ),
                );
                self.sync_link_monitor_activity();
                self.refresh_and_check_waits().await;
            }
            EventPayload::Link(LinkEvent::WaitDown { selector, hold_for }) => {
                self.waits.insert(
                    task_id,
                    WaitEntry::new(
                        src,
                        task_id,
                        event_id,
                        generation,
                        selector,
                        WaitKind::Down { hold_for },
                    ),
                );
                self.sync_link_monitor_activity();
                self.refresh_and_check_waits().await;
            }
            EventPayload::Link(LinkEvent::Satisfied { .. })
            | EventPayload::Api(_)
            | EventPayload::Dhcp4(_)
            | EventPayload::Dhcp6(_)
            | EventPayload::Wifi(_)
            | EventPayload::Macsec(_)
            | EventPayload::Ipsec(_)
            | EventPayload::Observe(_)
            | EventPayload::Operation(_)
            | EventPayload::Apply(_)
            | EventPayload::Log(_)
            | EventPayload::Reconcile(_)
            | EventPayload::Ping { .. }
            | EventPayload::Pong { .. }
            | EventPayload::EndpointStopped(_)
            | EventPayload::StopSwitch => {}
        }
        true
    }

    /// Matches the rtnetlink monitor to the registered waits.
    fn sync_link_monitor_activity(&mut self) {
        let active = !self.waits.is_empty();
        if active != self.active {
            self.active = active;
            self.observation.set_link_monitor_active(active);
        }
    }

    async fn refresh_and_check_waits(&mut self) {
        if self.waits.is_empty() {
            self.udev_retry_deadline = None;
            self.sync_link_monitor_activity();
            return;
        }
        match self
            .observation
            .fresh_for_reconcile_async(Duration::from_secs(2))
            .await
        {
            Ok((snapshot, _)) => self.check_waits_in(&snapshot, Instant::now()),
            Err(error) => {
                if self.udev_retry_deadline.is_some() {
                    self.udev_retry_deadline =
                        Some(Instant::now() + UDEV_INITIALIZATION_RETRY);
                }
                log::warn!(
                    target: "zyrid",
                    "monitor observation failed: {error}"
                );
            }
        }
    }

    fn check_waits_in(&mut self, snapshot: &NetworkState, now: Instant) {
        let mut satisfied = Vec::new();
        for (task_id, wait) in &mut self.waits {
            let interface = snapshot
                .interfaces
                .iter()
                .find(|interface| wait.selector.matches(interface));
            if let Some(result) = wait.evaluate(interface, now) {
                satisfied.push((*task_id, result));
            }
        }
        for (task_id, result) in satisfied {
            let Some(wait) = self.waits.remove(&task_id) else {
                continue;
            };
            self.to_switch.log(
                Endpoint::Commander,
                TaskId::nil(),
                wait.generation,
                log::Level::Debug,
                "zyrid",
                format!(
                    "monitor satisfied wait {} for {}: up={}",
                    wait.event_id, result.name, result.up
                ),
            );
            self.to_switch.wait_satisfied(
                wait.src,
                wait.task_id,
                wait.generation,
                result.link,
                result.name,
                result.up,
            );
        }
        self.udev_retry_deadline =
            waits_waiting_for_udev(snapshot, &self.waits)
                .then(|| now + UDEV_INITIALIZATION_RETRY);
        self.sync_link_monitor_activity();
    }
}

async fn wait_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
            .await;
    } else {
        std::future::pending::<()>().await;
    }
}

/// Starts the monitor endpoint on the current Tokio runtime.
pub(crate) fn start_monitor(
    events: EventReceiver,
    to_switch: EventSender,
    observation: ObservationClient,
) -> JoinHandle<()> {
    tokio::spawn(MonitorEndpoint::new(events, to_switch, observation).run())
}

/// The link-up predicate shared by waits and activation.
///
/// A Wi-Fi PHY is associated and brought to carrier by shuli, which publishes
/// its own link events. Waiting for kernel carrier here would keep the boot
/// wait pending whenever no Wi-Fi network is associated, so a Wi-Fi PHY is
/// considered ready once it exists and udev has initialized it.
pub(crate) fn link_is_up(interface: &Interface) -> bool {
    if interface.base().udev_ready == Some(false) {
        return false;
    }
    if interface.iface_type() == InterfaceType::WifiPhy {
        true
    } else if interface.iface_type().is_physical() {
        interface.base().state == InterfaceState::Up && interface.base().carrier
    } else {
        interface.base().state == InterfaceState::Up
    }
}

#[cfg(test)]
#[path = "unit_tests/monitor.rs"]
mod tests;
