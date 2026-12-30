// SPDX-License-Identifier: Apache-2.0

//! DHCPv4 endpoint.
//!
//! One OS thread owns every DHCPv4 client. Each client runs as a long-lived
//! task on a current-thread runtime and reports lease changes as one-way
//! notification tasks.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};
use zyri::{DhcpLease4, LinkId};
use zyri_ipc::{Dhcp4SessionState, Dhcp4SessionStatus, Dhcp4Status};
use zyri_netconf::{Dhcp4Session, Dhcp4SessionConfig};

use crate::{
    dhcp_session::link_down_selector,
    event::{EventReceiver, EventSender},
    switch::{
        Dhcp4Event, Dhcp4SessionSpec, Endpoint, EventClass, EventPayload,
        LinkEvent, TaskId,
    },
};

const LINK_DOWN_HOLD: Duration = Duration::from_secs(5);
const DHCP4_TIMEOUT_SEC: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionKey {
    link: LinkId,
    link_name: String,
    network_key: String,
    profile_generation: u64,
    route_metric: u32,
}

impl SessionKey {
    fn new(spec: &Dhcp4SessionSpec) -> Self {
        Self {
            link: spec.link.link_id(),
            link_name: spec.link.name().to_owned(),
            network_key: spec.network_key.clone(),
            profile_generation: spec.profile_generation,
            route_metric: spec.route_metric,
        }
    }

    fn only_link_name_changed(&self, other: &Self) -> bool {
        self.link == other.link
            && self.network_key == other.network_key
            && self.profile_generation == other.profile_generation
            && self.route_metric == other.route_metric
            && self.link_name != other.link_name
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelReason {
    Stop,
    Release,
    Replace,
}

#[derive(Debug)]
struct SessionSnapshot {
    session_generation: u64,
    state: Dhcp4SessionState,
    lease: Option<DhcpLease4>,
    error: Option<zyri::Error>,
    attempts: u32,
}

impl Default for SessionSnapshot {
    fn default() -> Self {
        Self {
            session_generation: 0,
            state: Dhcp4SessionState::Discovering,
            lease: None,
            error: None,
            attempts: 0,
        }
    }
}

struct ManagedSession {
    profile: String,
    key: SessionKey,
    link: LinkId,
    wait_task: TaskId,
    cancel: mpsc::UnboundedSender<CancelReason>,
    snapshot: Arc<Mutex<SessionSnapshot>>,
    task: JoinHandle<()>,
}

struct Dhcp4Endpoint {
    events: EventReceiver,
    to_switch: EventSender,
    sessions: BTreeMap<String, ManagedSession>,
}

impl Dhcp4Endpoint {
    fn new(events: EventReceiver, to_switch: EventSender) -> Self {
        Self {
            events,
            to_switch,
            sessions: BTreeMap::new(),
        }
    }

    async fn run(mut self) {
        loop {
            let Some(event) = self.events.recv_event().await else {
                break;
            };
            match event.payload {
                EventPayload::Shutdown => break,
                EventPayload::Dhcp4(Dhcp4Event::Sync { sessions }) => {
                    self.sync(sessions);
                }
                EventPayload::Dhcp4(Dhcp4Event::Release { profile }) => {
                    self.release(&profile);
                }
                EventPayload::Dhcp4(Dhcp4Event::Query) => {
                    let status = self.status();
                    self.to_switch.notify_dhcp4(
                        event.src,
                        event.task_id,
                        event.generation,
                        EventClass::Reply,
                        Dhcp4Event::Status(Box::new(status)),
                    );
                }
                EventPayload::Link(LinkEvent::Satisfied { .. }) => {
                    self.link_down(event.task_id);
                }
                _ => {}
            }
        }
        self.shutdown().await;
        self.to_switch.notify_stopped();
    }

    fn sync(&mut self, desired: Vec<Dhcp4SessionSpec>) {
        let desired = desired
            .into_iter()
            .map(|spec| (spec.profile.clone(), spec))
            .collect::<BTreeMap<_, _>>();

        let stale = self
            .sessions
            .iter()
            .filter_map(|(profile, session)| match desired.get(profile) {
                Some(spec) => {
                    let next_key = SessionKey::new(spec);
                    if next_key == session.key {
                        None
                    } else if session.key.only_link_name_changed(&next_key) {
                        Some((profile.clone(), CancelReason::Replace))
                    } else {
                        Some((profile.clone(), CancelReason::Stop))
                    }
                }
                None => Some((profile.clone(), CancelReason::Stop)),
            })
            .collect::<Vec<_>>();
        for (profile, reason) in stale {
            self.stop(&profile, reason);
        }

        for (profile, spec) in desired {
            if self.sessions.contains_key(&profile) {
                continue;
            }
            self.start(profile, spec);
        }
    }

    fn start(&mut self, profile: String, spec: Dhcp4SessionSpec) {
        let wait_task = TaskId::new();
        self.to_switch.wait_link_down(
            wait_task,
            spec.generation,
            link_down_selector(&spec.link),
            LINK_DOWN_HOLD,
        );
        let generation = spec.generation;
        let (cancel, cancel_rx) = mpsc::unbounded_channel();
        let initial = SessionSnapshot {
            session_generation: spec.generation,
            ..SessionSnapshot::default()
        };
        let snapshot = Arc::new(Mutex::new(initial));
        let to_switch = self.to_switch.clone();
        let task = tokio::spawn(run_session(
            spec.clone(),
            generation,
            cancel_rx,
            Arc::clone(&snapshot),
            to_switch,
        ));
        self.sessions.insert(
            profile.clone(),
            ManagedSession {
                profile,
                key: SessionKey::new(&spec),
                link: spec.link.link_id(),
                wait_task,
                cancel,
                snapshot,
                task,
            },
        );
    }

    fn stop(&mut self, profile: &str, reason: CancelReason) {
        if let Some(session) = self.sessions.remove(profile) {
            let _ = session.cancel.send(reason);
            // The task owns its terminal notification. Keep it alive until
            // it reports SessionStopped.
            tokio::spawn(async move {
                let _ = session.task.await;
            });
        }
    }

    fn release(&mut self, profile: &str) {
        self.stop(profile, CancelReason::Release);
    }

    fn link_down(&mut self, wait_task: TaskId) {
        let profile = self.sessions.iter().find_map(|(profile, session)| {
            (session.wait_task == wait_task).then(|| profile.clone())
        });
        if let Some(profile) = profile {
            self.stop(&profile, CancelReason::Stop);
        }
    }

    fn status(&self) -> Dhcp4Status {
        let sessions = self
            .sessions
            .values()
            .map(|session| {
                let snapshot = session
                    .snapshot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Dhcp4SessionStatus {
                    profile: session.profile.clone(),
                    link: session.link,
                    network_key: session.key.network_key.clone(),
                    profile_generation: session.key.profile_generation,
                    generation: snapshot.session_generation,
                    state: snapshot.state,
                    lease: snapshot.lease.clone(),
                    attempts: snapshot.attempts,
                    next_retry_at_unix_ms: None,
                    error: snapshot.error.clone(),
                }
            })
            .collect();
        Dhcp4Status { sessions }
    }

    async fn shutdown(&mut self) {
        let sessions = std::mem::take(&mut self.sessions);
        let mut tasks = JoinSet::new();
        for (_, session) in sessions {
            let _ = session.cancel.send(CancelReason::Stop);
            tasks.spawn(async move {
                let _ = session.task.await;
            });
        }
        let wait = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }
}

async fn run_session(
    spec: Dhcp4SessionSpec,
    generation: u64,
    mut cancel: mpsc::UnboundedReceiver<CancelReason>,
    snapshot: Arc<Mutex<SessionSnapshot>>,
    to_switch: EventSender,
) {
    let profile = spec.profile.clone();
    let link = spec.link.link_id();
    let mut previous = spec.previous_lease.clone();
    loop {
        let config = Dhcp4SessionConfig {
            profile: spec.profile.clone(),
            link: spec.link.clone(),
            config: spec.config.clone(),
            route_metric: spec.route_metric,
            network_key: spec.network_key.clone(),
            profile_generation: spec.profile_generation,
            previous: previous.clone(),
            timeout_sec: DHCP4_TIMEOUT_SEC,
        };
        let start = Dhcp4Session::start(config);
        let mut session = tokio::select! {
            reason = cancel.recv() => {
                finish_session(
                    &to_switch,
                    generation,
                    &profile,
                    link,
                    reason.unwrap_or(CancelReason::Stop),
                    &snapshot,
                    previous.as_ref(),
                )
                .await;
                return;
            }
            result = start => match result {
                Ok(session) => session,
                Err(error) => {
                    {
                        let mut snapshot = snapshot.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        snapshot.state = Dhcp4SessionState::Failed;
                        snapshot.error = Some(error.clone());
                        snapshot.attempts = snapshot.attempts.saturating_add(1);
                    }
                    to_switch.notify_dhcp4(
                        Endpoint::Commander,
                        TaskId::new(),
                        generation,
                        EventClass::Notification,
                        Dhcp4Event::Failed {
                            profile: profile.clone(),
                            link,
                            error,
                        },
                    );
                    if let Some(reason) =
                        sleep_or_cancel(&mut cancel, retry_delay(attempts(&snapshot))).await
                    {
                        finish_session(&to_switch, generation, &profile, link, reason, &snapshot, previous.as_ref()).await;
                        return;
                    }
                    continue;
                }
            }
        };
        {
            let mut state = snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.state = Dhcp4SessionState::Discovering;
            state.error = None;
        }
        to_switch.notify_dhcp4(
            Endpoint::Commander,
            TaskId::new(),
            generation,
            EventClass::Notification,
            Dhcp4Event::SessionStarted {
                profile: profile.clone(),
                link,
            },
        );
        loop {
            tokio::select! {
                reason = cancel.recv() => {
                    if reason == Some(CancelReason::Release) {
                        let _ = session.release().await;
                    }
                    finish_session(&to_switch, generation, &profile, link, reason.unwrap_or(CancelReason::Stop), &snapshot, previous.as_ref()).await;
                    return;
                }
                result = session.next() => match result {
                    Ok(lease) => {
                        let old = previous.replace(lease.clone());
                        {
                            let mut state = snapshot.lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state.state = Dhcp4SessionState::Bound;
                            state.lease = Some(lease.clone());
                            state.error = None;
                            state.attempts = 0;
                        }
                        to_switch.notify_dhcp4(
                            Endpoint::Commander,
                            TaskId::new(),
                            generation,
                            EventClass::Notification,
                            Dhcp4Event::LeaseChanged {
                                previous: old.map(Box::new),
                                lease: Box::new(lease),
                            },
                        );
                    }
                    Err(error) => {
                        {
                            let mut state = snapshot.lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state.state = Dhcp4SessionState::Failed;
                            state.error = Some(error.clone());
                            state.attempts = state.attempts.saturating_add(1);
                        }
                        to_switch.notify_dhcp4(
                            Endpoint::Commander,
                            TaskId::new(),
                            generation,
                            EventClass::Notification,
                            Dhcp4Event::Failed {
                                profile: profile.clone(),
                                link,
                                error,
                            },
                        );
                        break;
                    }
                }
            }
        }
        let delay = retry_delay(attempts(&snapshot));
        if let Some(reason) = sleep_or_cancel(&mut cancel, delay).await {
            finish_session(
                &to_switch,
                generation,
                &profile,
                link,
                reason,
                &snapshot,
                previous.as_ref(),
            )
            .await;
            return;
        }
    }
}

fn attempts(snapshot: &Arc<Mutex<SessionSnapshot>>) -> u32 {
    snapshot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .attempts
}

fn retry_delay(attempts: u32) -> Duration {
    let exponent = attempts.min(6);
    Duration::from_millis(
        1_000_u64.saturating_mul(1_u64 << exponent).min(60_000),
    )
}

async fn sleep_or_cancel(
    cancel: &mut mpsc::UnboundedReceiver<CancelReason>,
    delay: Duration,
) -> Option<CancelReason> {
    tokio::select! {
        reason = cancel.recv() => reason,
        _ = tokio::time::sleep(delay) => None,
    }
}

async fn finish_session(
    to_switch: &EventSender,
    generation: u64,
    profile: &str,
    link: LinkId,
    reason: CancelReason,
    snapshot: &Arc<Mutex<SessionSnapshot>>,
    previous: Option<&DhcpLease4>,
) {
    if reason == CancelReason::Replace {
        return;
    }
    let lease = snapshot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .lease
        .clone()
        .or_else(|| previous.cloned());
    if reason == CancelReason::Stop
        && let Some(lease) = lease
    {
        to_switch.notify_dhcp4(
            Endpoint::Commander,
            TaskId::new(),
            generation,
            EventClass::Notification,
            Dhcp4Event::LeaseExpired {
                profile: profile.to_owned(),
                link,
                lease: Box::new(lease),
            },
        );
    }
    to_switch.notify_dhcp4(
        Endpoint::Commander,
        TaskId::new(),
        generation,
        EventClass::Notification,
        Dhcp4Event::SessionStopped {
            profile: profile.to_owned(),
            link,
        },
    );
}

/// Starts the DHCPv4 endpoint in a dedicated OS thread.
pub(crate) fn start_dhcp4_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("zyri-dhcp4".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    log::error!(
                        target: "zyrid",
                        "failed to create DHCPv4 runtime: {error}"
                    );
                    return;
                }
            };
            runtime.block_on(Dhcp4Endpoint::new(events, to_switch).run());
        })
        .expect("spawn DHCPv4 endpoint")
}

#[cfg(test)]
#[path = "unit_tests/dhcp4_endpoint.rs"]
mod tests;
