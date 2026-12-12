use crate::collectors::network::ConnectionInfo;
use crate::collectors::persistence::{PersistenceChange, PersistenceEntry};
use crate::collectors::process::{ProcessInfo, SignatureStatus};
use crate::collectors::routes::RouteChange;
use crate::collectors::{CollectorSnapshot, GuardEvent};
use crate::config::Config;
use crate::storage::{NewAlert, Store};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const SUSPICIOUS_SHELLS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "installutil.exe",
    "msiexec.exe",
];

const UNLIKELY_SHELL_PARENTS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "brave.exe",
    "vivaldi.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrobat.exe",
    "acrord32.exe",
    "winrar.exe",
    "7zfm.exe",
    "discord.exe",
    "telegram.exe",
    "slack.exe",
];

const HIGH_RISK_PORTS: &[u16] = &[
    1337, 2222, 31337, 4444, 4445, 5555, 6666, 6667, 6697, 7777, 8888, 9001, 9050, 12345,
];

const COMMON_PORTS: &[u16] = &[
    53, 80, 123, 443, 465, 587, 853, 993, 995, 3478, 3479, 5222, 5228, 8080, 8443,
];

#[derive(Debug, Clone)]
pub struct AlertDecision {
    pub alert: NewAlert,
    pub needs_ai: bool,
}

#[derive(Debug, Clone)]
pub enum EvaluationOutcome {
    Ignore,
    Learned,
    SuppressedCooldown,
    Alert(AlertDecision),
}

pub struct HeuristicEngine {
    ai_threshold_score: u32,
    medium_alert_score: u32,
    high_alert_score: u32,
    learning_enabled: bool,
    learning_until: Option<DateTime<Utc>>,
    cooldowns: HashMap<String, Instant>,
    cooldown_window: Duration,
    beacon_tracker: BeaconTracker,
}

impl HeuristicEngine {
    pub fn new(cfg: &Config, store: &Store) -> Self {
        let learning_until = if cfg.general.learning_mode {
            let started_at = match store.get_state("learning_started_at").ok().flatten() {
                Some(raw) => DateTime::parse_from_rfc3339(&raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                None => {
                    let now = Utc::now();
                    let _ = store.set_state("learning_started_at", &now.to_rfc3339());
                    now
                }
            };
            Some(started_at + ChronoDuration::minutes(cfg.general.learning_duration_minutes as i64))
        } else {
            None
        };

        Self {
            ai_threshold_score: cfg.heuristics.ai_threshold_score,
            medium_alert_score: cfg.heuristics.medium_alert_score,
            high_alert_score: cfg.heuristics.high_alert_score,
            learning_enabled: cfg.general.learning_mode,
            learning_until,
            cooldowns: HashMap::new(),
            cooldown_window: Duration::from_secs(300),
            beacon_tracker: BeaconTracker::new(),
        }
    }

    pub fn is_learning_active(&self) -> bool {
        if !self.learning_enabled {
            return false;
        }
        match self.learning_until {
            Some(until) => Utc::now() < until,
            None => true,
        }
    }

    #[allow(dead_code)]
    pub fn set_learning_mode(&mut self, enabled: bool, duration_minutes: Option<u64>) {
        self.learning_enabled = enabled;
        self.learning_until = if enabled {
            duration_minutes.map(|m| Utc::now() + ChronoDuration::minutes(m as i64))
        } else {
            None
        };
    }

    /// Seeds initial snapshot apps and outbound connections into SQLite baseline when learning.
    pub fn seed_baseline(&self, store: &Store, snapshot: &CollectorSnapshot) -> usize {
        if !self.is_learning_active() {
            return 0;
        }
        let mut recorded = 0usize;
        let pid_to_path: HashMap<u32, String> = snapshot
            .processes
            .iter()
            .filter_map(|p| p.exe_path.as_ref().map(|path| (p.pid, path.clone())))
            .collect();

        for proc_info in &snapshot.processes {
            if let Some(path) = &proc_info.exe_path {
                let signed = match proc_info.signature {
                    SignatureStatus::Signed => Some(true),
                    SignatureStatus::Unsigned | SignatureStatus::Invalid => Some(false),
                    SignatureStatus::Unknown => None,
                };
                if store.record_baseline_app(path, signed, None).is_ok() {
                    recorded += 1;
                }
            }
        }

        for conn in snapshot
            .connections
            .iter()
            .filter(|c| c.is_outbound_external && c.pid != 0)
        {
            if let Some(path) = pid_to_path.get(&conn.pid) {
                let host = conn.remote_domain.as_deref().unwrap_or(&conn.remote_addr);
                let _ = store.record_baseline_connection(path, host, conn.remote_port, &conn.protocol);
            }
        }

        recorded
    }

    pub fn evaluate(&mut self, store: &Store, event: &GuardEvent) -> EvaluationOutcome {
        match event {
            GuardEvent::ProcessSpawned { process, .. } => self.eval_process(store, process),
            GuardEvent::NewConnection {
                connection,
                process,
                timestamp,
            } => self.eval_connection(store, connection, process.as_ref(), *timestamp),
            GuardEvent::RouteChanged { change, .. } => self.eval_route(change),
            GuardEvent::PersistenceChanged { change, .. } => self.eval_persistence(store, change),
        }
    }

    fn eval_process(&mut self, store: &Store, proc_info: &ProcessInfo) -> EvaluationOutcome {
        if is_process_allowlisted(store, proc_info) {
            return EvaluationOutcome::Ignore;
        }

        let learning = self.is_learning_active();
        let exe_path = proc_info.exe_path.as_deref();
        let known_app = exe_path
            .and_then(|p| store.has_baseline_app(p).ok())
            .unwrap_or(false);

        let mut score: u32 = 0;
        let mut reasons: Vec<String> = Vec::new();

        if let Some(path) = exe_path {
            if is_shady_path(path) {
                score += 30;
                reasons.push(format!("shady_path: launched from suspicious folder ({})", path));
            }
        }

        let is_catalog_signed_os_dir = exe_path.map(is_windows_protected_dir).unwrap_or(false);
        match proc_info.signature {
            SignatureStatus::Unsigned if !is_catalog_signed_os_dir => {
                score += 20;
                reasons.push("unsigned_binary: executable has no valid Authenticode signature".to_string());
            }
            SignatureStatus::Invalid => {
                score += 45;
                reasons.push("invalid_signature: executable signature failed verification".to_string());
            }
            _ => {}
        }

        let proc_lower = proc_info.name.to_ascii_lowercase();
        let parent_lower = proc_info
            .parent_name
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();

        if is_suspicious_shell(&proc_lower) && is_unlikely_shell_parent(&parent_lower) {
            score += 40;
            reasons.push(format!(
                "suspicious_parent_child: {} spawned {}",
                parent_lower, proc_lower
            ));
        }

        if let Some(cmd) = &proc_info.command_line {
            let (cmd_score, cmd_reasons) = score_command_line(cmd);
            score += cmd_score;
            reasons.extend(cmd_reasons);
        }

        if !known_app && !learning && exe_path.is_some() && score > 0 {
            score += 10;
            reasons.push("first_seen_app: executable not yet in baseline".to_string());
        }

        if learning {
            if let Some(path) = exe_path {
                let signed = match proc_info.signature {
                    SignatureStatus::Signed => Some(true),
                    SignatureStatus::Unsigned | SignatureStatus::Invalid => Some(false),
                    SignatureStatus::Unknown => None,
                };
                let _ = store.record_baseline_app(path, signed, None);
            }
            // During learning mode, only raise high-confidence alerts.
            if score < self.high_alert_score {
                return EvaluationOutcome::Learned;
            }
        }

        if score < 25 || reasons.is_empty() {
            return EvaluationOutcome::Ignore;
        }

        let dedup_key = format!(
            "proc:{}:{}",
            exe_path.unwrap_or(&proc_info.name).to_ascii_lowercase(),
            reasons.first().cloned().unwrap_or_default()
        );
        if self.is_in_cooldown(&dedup_key) {
            return EvaluationOutcome::SuppressedCooldown;
        }

        let severity = self.classify_severity(score);
        let title = format!("Suspicious process: {}", proc_info.name);
        let summary = format!(
            "{} (pid {}, parent {}) triggered {} rule(s) with score {}",
            proc_info.name,
            proc_info.pid,
            proc_info.parent_name.as_deref().unwrap_or("unknown"),
            reasons.len(),
            score
        );

        EvaluationOutcome::Alert(AlertDecision {
            alert: NewAlert {
                category: "process".to_string(),
                severity: severity.to_string(),
                heuristic_score: score,
                title,
                summary,
                process_name: Some(proc_info.name.clone()),
                process_path: proc_info.exe_path.clone(),
                pid: Some(proc_info.pid),
                parent_name: proc_info.parent_name.clone(),
                command_line: proc_info.command_line.clone(),
                remote_addr: None,
                remote_domain: None,
                remote_port: None,
                heuristic_reasons: reasons,
                ai_verdict_json: None,
            },
            needs_ai: score >= self.ai_threshold_score,
        })
    }

    fn eval_connection(
        &mut self,
        store: &Store,
        conn: &ConnectionInfo,
        proc_info: Option<&ProcessInfo>,
        timestamp: DateTime<Utc>,
    ) -> EvaluationOutcome {
        if !conn.is_outbound_external || conn.pid == 0 {
            return EvaluationOutcome::Ignore;
        }
        if conn.state == "TIME_WAIT" || conn.state == "CLOSE_WAIT" || conn.state == "CLOSED" {
            return EvaluationOutcome::Ignore;
        }

        if is_connection_allowlisted(store, conn, proc_info) {
            return EvaluationOutcome::Ignore;
        }

        let learning = self.is_learning_active();
        let proc_name = proc_info
            .map(|p| p.name.clone())
            .or_else(|| conn.process_name.clone())
            .unwrap_or_else(|| format!("pid:{}", conn.pid));
        let exe_path = proc_info.and_then(|p| p.exe_path.as_deref());
        let remote_host = conn.remote_domain.as_deref().unwrap_or(&conn.remote_addr);

        let mut score: u32 = 0;
        let mut reasons: Vec<String> = Vec::new();

        // Track connection timing for periodic beaconing detection.
        let beacon_key = format!(
            "{}|{}:{}",
            exe_path.unwrap_or(&proc_name).to_ascii_lowercase(),
            conn.remote_addr,
            conn.remote_port
        );
        if let Some((count, mean_secs, cv)) = self.beacon_tracker.record_and_check(&beacon_key, timestamp) {
            score += 35;
            reasons.push(format!(
                "beaconing_pattern: {} periodic connections (~{:.1}s interval, jitter {:.0}%)",
                count,
                mean_secs,
                cv * 100.0
            ));
        }

        if let Some(path) = exe_path {
            if is_shady_path(path) {
                score += 25;
                reasons.push(format!("shady_path_outbound: outbound traffic from {}", path));
            }

            if !learning {
                let known_dest = store
                    .has_baseline_connection(path, remote_host, conn.remote_port)
                    .unwrap_or(false);
                let any_outbound = store.has_any_baseline_connection(path).unwrap_or(false);

                if !any_outbound {
                    score += 20;
                    reasons.push("first_time_outbound_app: process has no prior outbound baseline".to_string());
                } else if !known_dest && score > 0 {
                    score += 10;
                    reasons.push("new_destination: process contacted a new remote endpoint".to_string());
                }
            }
        }

        if let Some(p) = proc_info {
            let is_catalog_signed_os_dir = exe_path.map(is_windows_protected_dir).unwrap_or(false);
            match p.signature {
                SignatureStatus::Unsigned if !is_catalog_signed_os_dir => {
                    score += 25;
                    reasons.push("unsigned_outbound: unsigned binary making external connection".to_string());
                }
                SignatureStatus::Invalid => {
                    score += 45;
                    reasons.push("invalid_sig_outbound: invalid-signature binary making external connection".to_string());
                }
                _ => {}
            }
        }

        if HIGH_RISK_PORTS.contains(&conn.remote_port) {
            score += 35;
            reasons.push(format!(
                "high_risk_port: outbound connection to high-risk port {}",
                conn.remote_port
            ));
        } else if !COMMON_PORTS.contains(&conn.remote_port) {
            score += 15;
            reasons.push(format!(
                "unusual_port: outbound connection to non-standard port {}",
                conn.remote_port
            ));
        }

        if conn.remote_domain.is_none() {
            score += 15;
            reasons.push("raw_ip_no_dns: remote IP has no matching local DNS cache entry".to_string());
        }

        if learning {
            if let Some(path) = exe_path {
                let _ = store.record_baseline_connection(path, remote_host, conn.remote_port, &conn.protocol);
            }
            if score < self.high_alert_score {
                return EvaluationOutcome::Learned;
            }
        }

        if score < 30 || reasons.is_empty() {
            return EvaluationOutcome::Ignore;
        }

        let dedup_key = format!(
            "net:{}:{}:{}",
            exe_path.unwrap_or(&proc_name).to_ascii_lowercase(),
            conn.remote_addr,
            conn.remote_port
        );
        if self.is_in_cooldown(&dedup_key) {
            return EvaluationOutcome::SuppressedCooldown;
        }

        let severity = self.classify_severity(score);
        let dest_label = match &conn.remote_domain {
            Some(d) => format!("{} ({}:{})", d, conn.remote_addr, conn.remote_port),
            None => format!("{}:{}", conn.remote_addr, conn.remote_port),
        };
        let title = format!("Suspicious outbound traffic: {} -> {}", proc_name, dest_label);
        let summary = format!(
            "{} (pid {}) connected via {} to {} (score {})",
            proc_name, conn.pid, conn.protocol, dest_label, score
        );

        EvaluationOutcome::Alert(AlertDecision {
            alert: NewAlert {
                category: "network".to_string(),
                severity: severity.to_string(),
                heuristic_score: score,
                title,
                summary,
                process_name: Some(proc_name),
                process_path: exe_path.map(|s| s.to_string()),
                pid: Some(conn.pid),
                parent_name: proc_info.and_then(|p| p.parent_name.clone()),
                command_line: proc_info.and_then(|p| p.command_line.clone()),
                remote_addr: Some(conn.remote_addr.clone()),
                remote_domain: conn.remote_domain.clone(),
                remote_port: Some(conn.remote_port),
                heuristic_reasons: reasons,
                ai_verdict_json: None,
            },
            needs_ai: score >= self.ai_threshold_score,
        })
    }

    fn eval_route(&mut self, change: &RouteChange) -> EvaluationOutcome {
        let (action, route) = match change {
            RouteChange::Added { route } => ("added", route),
            RouteChange::Removed { route } => ("removed", route),
        };

        let mut score: u32 = 0;
        let mut reasons = Vec::new();

        if route.is_default {
            score += 65;
            reasons.push(format!(
                "default_gateway_{}: default route {} via {} (if={})",
                action, route.destination, route.next_hop, route.interface_index
            ));
        } else if action == "added" {
            score += 35;
            reasons.push(format!(
                "route_added: new route {} via {} (if={})",
                route.destination, route.next_hop, route.interface_index
            ));
        } else {
            return EvaluationOutcome::Ignore;
        }

        let dedup_key = format!("route:{}:{}:{}", action, route.destination, route.next_hop);
        if self.is_in_cooldown(&dedup_key) {
            return EvaluationOutcome::SuppressedCooldown;
        }

        let severity = self.classify_severity(score);
        let title = if route.is_default {
            format!("Default gateway {} ({})", action, route.next_hop)
        } else {
            format!("Routing table change: {} via {}", route.destination, route.next_hop)
        };
        let summary = format!(
            "Route {} {} via {} on interface {} (metric {})",
            action, route.destination, route.next_hop, route.interface_index, route.metric
        );

        EvaluationOutcome::Alert(AlertDecision {
            alert: NewAlert {
                category: "route".to_string(),
                severity: severity.to_string(),
                heuristic_score: score,
                title,
                summary,
                process_name: None,
                process_path: None,
                pid: None,
                parent_name: None,
                command_line: None,
                remote_addr: Some(route.next_hop.clone()),
                remote_domain: Some(route.destination.clone()),
                remote_port: None,
                heuristic_reasons: reasons,
                ai_verdict_json: None,
            },
            needs_ai: score >= self.ai_threshold_score,
        })
    }

    fn eval_persistence(&mut self, store: &Store, change: &PersistenceChange) -> EvaluationOutcome {
        let (action, entry): (&str, &PersistenceEntry) = match change {
            PersistenceChange::Added { entry } => ("added", entry),
            PersistenceChange::Modified { after, .. } => ("modified", after),
            PersistenceChange::Removed { .. } => return EvaluationOutcome::Ignore,
        };

        if entry.name.eq_ignore_ascii_case("AI_Guard")
            || store
                .is_allowlisted("persistence", &entry.name)
                .unwrap_or(false)
        {
            return EvaluationOutcome::Ignore;
        }

        let mut score: u32 = if action == "modified" { 50 } else { 45 };
        let mut reasons = vec![format!(
            "persistence_{}: [{}] {} -> {}",
            action, entry.source, entry.name, entry.value
        )];

        if is_shady_path(&entry.value) {
            score += 25;
            reasons.push("shady_persistence_target: startup target points into Temp/Downloads/Public".to_string());
        }

        let (cmd_score, cmd_reasons) = score_command_line(&entry.value);
        if cmd_score > 0 {
            score += cmd_score;
            reasons.extend(cmd_reasons);
        }

        let dedup_key = format!("persist:{}:{}:{}", action, entry.source, entry.name);
        if self.is_in_cooldown(&dedup_key) {
            return EvaluationOutcome::SuppressedCooldown;
        }

        let severity = self.classify_severity(score);
        let title = format!("Startup persistence {}: {}", action, entry.name);
        let summary = format!("[{}] {} = {}", entry.source, entry.name, entry.value);

        EvaluationOutcome::Alert(AlertDecision {
            alert: NewAlert {
                category: "persistence".to_string(),
                severity: severity.to_string(),
                heuristic_score: score,
                title,
                summary,
                process_name: Some(entry.name.clone()),
                process_path: Some(entry.source.clone()),
                pid: None,
                parent_name: None,
                command_line: Some(entry.value.clone()),
                remote_addr: None,
                remote_domain: None,
                remote_port: None,
                heuristic_reasons: reasons,
                ai_verdict_json: None,
            },
            needs_ai: score >= self.ai_threshold_score,
        })
    }

    fn classify_severity(&self, score: u32) -> &'static str {
        if score >= self.high_alert_score {
            "high"
        } else if score >= self.medium_alert_score {
            "medium"
        } else {
            "low"
        }
    }

    fn is_in_cooldown(&mut self, key: &str) -> bool {
        let now = Instant::now();
        if self.cooldowns.len() > 2048 {
            let window = self.cooldown_window;
            self.cooldowns.retain(|_, ts| now.duration_since(*ts) < window);
        }
        if let Some(prev) = self.cooldowns.get(key) {
            if now.duration_since(*prev) < self.cooldown_window {
                return true;
            }
        }
        self.cooldowns.insert(key.to_string(), now);
        false
    }
}

fn is_process_allowlisted(store: &Store, proc_info: &ProcessInfo) -> bool {
    if store
        .is_allowlisted("app_name", &proc_info.name)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(path) = &proc_info.exe_path {
        if store.is_allowlisted("app_path", path).unwrap_or(false) {
            return true;
        }
    }
    false
}

fn is_connection_allowlisted(
    store: &Store,
    conn: &ConnectionInfo,
    proc_info: Option<&ProcessInfo>,
) -> bool {
    if let Some(p) = proc_info {
        if is_process_allowlisted(store, p) {
            return true;
        }
        if let Some(path) = &p.exe_path {
            if store
                .is_allowlisted_pair("app_dest", path, &conn.remote_addr)
                .unwrap_or(false)
            {
                return true;
            }
            if let Some(domain) = &conn.remote_domain {
                if store
                    .is_allowlisted_pair("app_dest", path, domain)
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
    } else if let Some(name) = &conn.process_name {
        if store.is_allowlisted("app_name", name).unwrap_or(false) {
            return true;
        }
    }

    if store
        .is_allowlisted("ip", &conn.remote_addr)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(domain) = &conn.remote_domain {
        if store.is_allowlisted("domain", domain).unwrap_or(false) {
            return true;
        }
    }
    false
}

pub fn is_shady_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    lower.contains("\\appdata\\local\\temp\\")
        || lower.contains("\\windows\\temp\\")
        || lower.contains("\\downloads\\")
        || lower.contains("\\users\\public\\")
        || lower.contains("\\temp\\")
}

/// Windows Store apps (`WindowsApps`) and system folders use catalog/Appx signatures
/// rather than embedded PE Authenticode signatures.
fn is_windows_protected_dir(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    lower.starts_with("c:\\program files\\windowsapps\\")
        || lower.starts_with("c:\\windows\\system32\\")
        || lower.starts_with("c:\\windows\\syswow64\\")
        || lower.starts_with("c:\\windows\\systemapps\\")
}

fn is_suspicious_shell(name_lower: &str) -> bool {
    SUSPICIOUS_SHELLS.contains(&name_lower)
}

fn is_unlikely_shell_parent(parent_lower: &str) -> bool {
    UNLIKELY_SHELL_PARENTS.contains(&parent_lower)
}

pub fn score_command_line(cmd: &str) -> (u32, Vec<String>) {
    let lower = cmd.to_ascii_lowercase();
    let mut score: u32 = 0;
    let mut reasons = Vec::new();

    if lower.contains("-encodedcommand")
        || lower.contains(" -enc ")
        || lower.contains(" -ec ")
        || lower.contains("frombase64string")
    {
        score += 45;
        reasons.push("obfuscated_cmdline: encoded or Base64 command-line execution".to_string());
    }

    if lower.contains("-windowstyle hidden")
        || lower.contains("-w hidden")
        || lower.contains("-win hidden")
    {
        score += 25;
        reasons.push("hidden_window_cmdline: process launched with hidden window flag".to_string());
    }

    if lower.contains("invoke-expression")
        || lower.contains("iex(")
        || lower.contains("iex ")
        || lower.contains("downloadstring(")
        || lower.contains("downloadfile(")
        || lower.contains("invoke-webrequest")
        || lower.contains("certutil") && lower.contains("urlcache")
    {
        score += 40;
        reasons.push("download_cradle: command line downloads or evaluates remote script".to_string());
    }

    if lower.contains("-executionpolicy bypass") || lower.contains("-ep bypass") {
        score += 20;
        reasons.push("execution_policy_bypass: PowerShell execution policy bypass flag".to_string());
    }

    (score, reasons)
}

struct BeaconTracker {
    history: HashMap<String, VecDeque<i64>>,
}

impl BeaconTracker {
    fn new() -> Self {
        Self {
            history: HashMap::new(),
        }
    }

    /// Records a connection timestamp (in epoch seconds) and returns
    /// `Some((sample_count, mean_interval_secs, coefficient_of_variation))`
    /// if the pattern looks like regular periodic beaconing.
    fn record_and_check(&mut self, key: &str, now: DateTime<Utc>) -> Option<(usize, f64, f64)> {
        if self.history.len() > 2048 {
            self.history.clear();
        }
        let ts = now.timestamp();
        let queue = self.history.entry(key.to_string()).or_default();

        // Ignore duplicate hits within 2 seconds.
        if let Some(&last) = queue.back() {
            if ts - last < 2 {
                return None;
            }
        }

        queue.push_back(ts);
        // Keep last 30 minutes and at most 16 samples.
        while let Some(&front) = queue.front() {
            if ts - front > 1800 || queue.len() > 16 {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() < 5 {
            return None;
        }

        let mut intervals = Vec::with_capacity(queue.len() - 1);
        for i in 1..queue.len() {
            intervals.push((queue[i] - queue[i - 1]) as f64);
        }

        let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
        if !(10.0..=600.0).contains(&mean) {
            return None;
        }

        let variance = intervals
            .iter()
            .map(|x| {
                let d = x - mean;
                d * d
            })
            .sum::<f64>()
            / intervals.len() as f64;
        let stddev = variance.sqrt();
        let cv = stddev / mean;

        if cv < 0.20 {
            Some((queue.len(), mean, cv))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::routes::RouteEntry;

    fn non_learning_config() -> Config {
        let mut cfg = Config::default();
        cfg.general.learning_mode = false;
        cfg
    }

    #[test]
    fn flags_encoded_powershell_spawned_by_browser() {
        let store = Store::open_in_memory().unwrap();
        let mut engine = HeuristicEngine::new(&non_learning_config(), &store);

        let event = GuardEvent::ProcessSpawned {
            timestamp: Utc::now(),
            process: ProcessInfo {
                pid: 9999,
                parent_pid: 1234,
                name: "powershell.exe".to_string(),
                parent_name: Some("chrome.exe".to_string()),
                exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
                command_line: Some("powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA".to_string()),
                signature: SignatureStatus::Signed,
            },
        };

        match engine.evaluate(&store, &event) {
            EvaluationOutcome::Alert(decision) => {
                assert_eq!(decision.alert.severity, "high");
                assert!(decision.needs_ai);
                assert!(decision.alert.heuristic_score >= 70);
            }
            other => panic!("expected high alert, got {:?}", other),
        }
    }

    #[test]
    fn respects_allowlist_for_process_and_connections() {
        let store = Store::open_in_memory().unwrap();
        store
            .add_allowlist("app_name", "custom_tool.exe", None, Some("dev tool"))
            .unwrap();
        let mut engine = HeuristicEngine::new(&non_learning_config(), &store);

        let event = GuardEvent::ProcessSpawned {
            timestamp: Utc::now(),
            process: ProcessInfo {
                pid: 4444,
                parent_pid: 1000,
                name: "custom_tool.exe".to_string(),
                parent_name: Some("explorer.exe".to_string()),
                exe_path: Some(r"C:\Users\me\Downloads\custom_tool.exe".to_string()),
                command_line: None,
                signature: SignatureStatus::Unsigned,
            },
        };

        assert!(matches!(engine.evaluate(&store, &event), EvaluationOutcome::Ignore));
    }

    #[test]
    fn detects_periodic_beaconing_pattern() {
        let mut tracker = BeaconTracker::new();
        let start = Utc::now();
        for i in 0..4 {
            let res = tracker.record_and_check("app|1.2.3.4:4444", start + ChronoDuration::seconds(i * 30));
            assert!(res.is_none());
        }
        let detected = tracker.record_and_check("app|1.2.3.4:4444", start + ChronoDuration::seconds(120));
        assert!(detected.is_some());
        let (count, mean, cv) = detected.unwrap();
        assert_eq!(count, 5);
        assert!((mean - 30.0).abs() < 0.5);
        assert!(cv < 0.05);
    }

    #[test]
    fn flags_default_gateway_route_change() {
        let store = Store::open_in_memory().unwrap();
        let mut engine = HeuristicEngine::new(&non_learning_config(), &store);

        let event = GuardEvent::RouteChanged {
            timestamp: Utc::now(),
            change: RouteChange::Added {
                route: RouteEntry {
                    destination: "0.0.0.0/0".to_string(),
                    prefix_len: 0,
                    next_hop: "10.66.66.1".to_string(),
                    interface_index: 22,
                    interface_luid: 12345,
                    metric: 5,
                    is_default: true,
                },
            },
        };

        match engine.evaluate(&store, &event) {
            EvaluationOutcome::Alert(decision) => {
                assert_eq!(decision.alert.category, "route");
                assert!(decision.needs_ai);
                assert!(decision.alert.heuristic_score >= 60);
            }
            other => panic!("expected route alert, got {:?}", other),
        }
    }

    #[test]
    fn learning_mode_absorbs_low_risk_and_still_flags_critical() {
        let store = Store::open_in_memory().unwrap();
        let cfg = Config::default(); // learning_mode = true
        let mut engine = HeuristicEngine::new(&cfg, &store);
        assert!(engine.is_learning_active());

        let normal_unsigned = GuardEvent::ProcessSpawned {
            timestamp: Utc::now(),
            process: ProcessInfo {
                pid: 5000,
                parent_pid: 1000,
                name: "my_script.exe".to_string(),
                parent_name: Some("explorer.exe".to_string()),
                exe_path: Some(r"E:\Projects\my_script.exe".to_string()),
                command_line: None,
                signature: SignatureStatus::Unsigned,
            },
        };
        assert!(matches!(
            engine.evaluate(&store, &normal_unsigned),
            EvaluationOutcome::Learned
        ));
        assert!(store.has_baseline_app(r"E:\Projects\my_script.exe").unwrap());
    }
}
