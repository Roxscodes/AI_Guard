pub mod network;
pub mod persistence;
pub mod process;
pub mod routes;

use chrono::{DateTime, Utc};
use network::{ConnectionInfo, NetworkWatcher};
use persistence::{PersistenceChange, PersistenceEntry, PersistenceWatcher};
use process::{ProcessInfo, ProcessWatcher};
use routes::{RouteChange, RouteEntry, RouteWatcher};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuardEvent {
    ProcessSpawned {
        timestamp: DateTime<Utc>,
        process: ProcessInfo,
    },
    NewConnection {
        timestamp: DateTime<Utc>,
        connection: ConnectionInfo,
        process: Option<ProcessInfo>,
    },
    RouteChanged {
        timestamp: DateTime<Utc>,
        change: RouteChange,
    },
    PersistenceChanged {
        timestamp: DateTime<Utc>,
        change: PersistenceChange,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorSnapshot {
    pub captured_at: DateTime<Utc>,
    pub processes: Vec<ProcessInfo>,
    pub connections: Vec<ConnectionInfo>,
    pub routes: Vec<RouteEntry>,
    pub persistence: Vec<PersistenceEntry>,
}

pub struct CollectorManager {
    process_watcher: ProcessWatcher,
    network_watcher: NetworkWatcher,
    route_watcher: RouteWatcher,
    persistence_watcher: PersistenceWatcher,
    last_slow_poll: Option<Instant>,
    slow_poll_interval: Duration,
}

impl CollectorManager {
    pub fn new() -> Self {
        Self {
            process_watcher: ProcessWatcher::new(),
            network_watcher: NetworkWatcher::new(),
            route_watcher: RouteWatcher::new(),
            persistence_watcher: PersistenceWatcher::new(),
            last_slow_poll: None,
            slow_poll_interval: Duration::from_secs(30),
        }
    }

    /// Take an initial baseline snapshot without emitting noisy startup alerts.
    pub fn initialize(&mut self) -> CollectorSnapshot {
        let processes = self.process_watcher.poll_initial();
        let pid_map = build_pid_map(&processes);
        let connections = self.network_watcher.poll_initial(&pid_map);
        let routes = self.route_watcher.poll_initial();
        let persistence = self.persistence_watcher.poll_initial();
        self.last_slow_poll = Some(Instant::now());

        CollectorSnapshot {
            captured_at: Utc::now(),
            processes,
            connections,
            routes,
            persistence,
        }
    }

    /// Poll all watchers and return newly observed events.
    /// Routes and persistence run on a slower cadence to keep idle CPU near zero.
    pub fn poll(&mut self) -> Vec<GuardEvent> {
        let now = Utc::now();
        let mut events = Vec::new();

        let (new_procs, current_procs) = self.process_watcher.poll();
        let pid_map = build_pid_map(&current_procs);

        for proc_info in new_procs {
            events.push(GuardEvent::ProcessSpawned {
                timestamp: now,
                process: proc_info,
            });
        }

        let new_conns = self.network_watcher.poll(&pid_map);
        for conn in new_conns {
            let proc_info = pid_map.get(&conn.pid).cloned();
            events.push(GuardEvent::NewConnection {
                timestamp: now,
                connection: conn,
                process: proc_info,
            });
        }

        let should_poll_slow = self
            .last_slow_poll
            .map(|t| t.elapsed() >= self.slow_poll_interval)
            .unwrap_or(true);

        if should_poll_slow {
            self.last_slow_poll = Some(Instant::now());

            for change in self.route_watcher.poll() {
                events.push(GuardEvent::RouteChanged {
                    timestamp: now,
                    change,
                });
            }

            for change in self.persistence_watcher.poll() {
                events.push(GuardEvent::PersistenceChanged {
                    timestamp: now,
                    change,
                });
            }
        }

        events
    }

    #[allow(dead_code)]
    pub fn current_snapshot(&self) -> CollectorSnapshot {
        CollectorSnapshot {
            captured_at: Utc::now(),
            processes: self.process_watcher.current_processes(),
            connections: self.network_watcher.current_connections(),
            routes: self.route_watcher.current_routes(),
            persistence: self.persistence_watcher.current_entries(),
        }
    }
}

fn build_pid_map(processes: &[ProcessInfo]) -> HashMap<u32, ProcessInfo> {
    processes.iter().map(|p| (p.pid, p.clone())).collect()
}
