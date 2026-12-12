#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod actions;
mod ai;
mod collectors;
mod config;
mod heuristics;
mod state;
mod storage;
mod tray;
mod web;

use ai::{AiAnalyst, AiVerdict, AiWorkerHandle};
use anyhow::{bail, Result};
use collectors::{CollectorManager, GuardEvent};
use config::Config;
use heuristics::{EvaluationOutcome, HeuristicEngine};
use state::AppState;
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use storage::{NewAlert, Store};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use windows_sys::Win32::System::Console::{AttachConsole, FreeConsole, ATTACH_PARENT_PROCESS};

fn resolve_base_dir() -> PathBuf {
    if let Ok(cwd) = env::current_dir() {
        if cwd.join("config.toml").exists() {
            return cwd;
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("config.toml").exists() {
                return dir.to_path_buf();
            }
            // Support running from target\release or target\debug inside the repo.
            if let Some(repo_dir) = dir.parent().and_then(|p| p.parent()) {
                if repo_dir.join("config.toml").exists() {
                    return repo_dir.to_path_buf();
                }
            }
            return dir.to_path_buf();
        }
    }
    PathBuf::from(".")
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let is_cli_mode = args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--snapshot" | "--alerts" | "--test-ai" | "--analyze" | "--allow" | "--headless"
        )
    });
    if is_cli_mode {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    } else if args.iter().any(|a| a == "--silent") {
        unsafe {
            FreeConsole();
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let base_dir = resolve_base_dir();
    let config_path = base_dir.join("config.toml");
    let cfg = Config::load_or_create(&config_path)?;
    let db_path = cfg.db_path(&base_dir);
    let store = Store::open(&db_path)?;

    if args.iter().any(|a| a == "--alerts") {
        return print_recent_alerts(&store);
    }

    if args.iter().any(|a| a == "--test-ai") {
        return run_ai_self_test(&cfg);
    }

    if let Some(pos) = args.iter().position(|a| a == "--analyze") {
        let Some(id_str) = args.get(pos + 1) else {
            bail!("Usage: ai-guard --analyze <alert_id>");
        };
        let alert_id: i64 = id_str.parse()?;
        return analyze_stored_alert(&cfg, &store, alert_id);
    }

    if let Some(pos) = args.iter().position(|a| a == "--allow") {
        let kind = args.get(pos + 1).map(|s| s.as_str());
        let target = args.get(pos + 2).map(|s| s.as_str());
        let note = args.get(pos + 3).map(|s| s.as_str());
        match (kind, target) {
            (Some(k), Some(t)) => {
                store.add_allowlist(k, t, None, note)?;
                println!("Added allowlist entry: [{}] {}", k, t);
                return Ok(());
            }
            _ => bail!("Usage: ai-guard --allow <app_name|app_path|domain|ip|persistence> <target> [note]"),
        }
    }

    let snapshot_only = args.iter().any(|a| a == "--snapshot");
    let headless = args.iter().any(|a| a == "--headless");
    let silent = args.iter().any(|a| a == "--silent");
    let open_browser = args.iter().any(|a| a == "--open") || (!silent && !headless && !snapshot_only);

    // If double-clicked while AI Guard is already running, just open the existing dashboard and exit.
    if !snapshot_only && !headless && is_dashboard_already_running(&cfg.dashboard.bind_addr) {
        if open_browser {
            tray::open_url(&format!("http://{}", cfg.dashboard.bind_addr));
        }
        return Ok(());
    }

    let stats = store.stats()?;
    let engine = HeuristicEngine::new(&cfg, &store);
    let analyst_check = AiAnalyst::new(cfg.ai.clone());
    let ollama_online = analyst_check.is_available();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        db = %db_path.display(),
        learning_active = engine.is_learning_active(),
        ai_enabled = cfg.ai.enabled,
        ai_model = %cfg.ai.model,
        ai_keep_alive = %cfg.ai.keep_alive,
        ollama_online,
        dashboard = %cfg.dashboard.bind_addr,
        poll_interval_ms = cfg.general.poll_interval_ms,
        open_alerts = stats.open_alerts,
        baseline_apps = stats.baseline_apps,
        allowlist_entries = stats.allowlist_entries,
        "AI Guard starting"
    );

    let mut manager = CollectorManager::new();
    let initial = manager.initialize();
    let seeded = engine.seed_baseline(&store, &initial);
    if seeded > 0 {
        info!(seeded_apps = seeded, "Seeded baseline from initial system snapshot");
    }

    let outbound_count = initial
        .connections
        .iter()
        .filter(|c| c.is_outbound_external)
        .count();
    let default_routes: Vec<String> = initial
        .routes
        .iter()
        .filter(|r| r.is_default)
        .map(|r| format!("{} via {} (if={})", r.destination, r.next_hop, r.interface_index))
        .collect();

    info!(
        processes = initial.processes.len(),
        connections = initial.connections.len(),
        outbound_external = outbound_count,
        routes = initial.routes.len(),
        persistence_entries = initial.persistence.len(),
        "Initial system snapshot captured"
    );

    if snapshot_only {
        let updated_stats = store.stats()?;
        println!("\n=== AI Guard Live Snapshot ===");
        println!("Learning Mode Active: {}", engine.is_learning_active());
        println!(
            "Local AI (Ollama):    {} (model={}, keep_alive={})",
            if ollama_online { "online" } else { "offline" },
            cfg.ai.model,
            cfg.ai.keep_alive
        );
        println!("Processes:            {}", initial.processes.len());
        println!("Total Sockets:        {}", initial.connections.len());
        println!("Outbound External:    {}", outbound_count);
        println!("Routes:               {}", initial.routes.len());
        println!("Persistence Entries:  {}", initial.persistence.len());
        println!(
            "Baseline DB:          {} apps, {} connections, {} allowlist rules",
            updated_stats.baseline_apps,
            updated_stats.baseline_connections,
            updated_stats.allowlist_entries
        );

        println!("\nDefault Routes:");
        for r in &default_routes {
            println!("  - {}", r);
        }

        println!("\nUnique Outbound External Destinations (up to 15):");
        let mut seen_dest = std::collections::HashSet::new();
        for conn in initial
            .connections
            .iter()
            .filter(|c| c.is_outbound_external)
            .filter(|c| seen_dest.insert((c.pid, c.remote_addr.clone(), c.remote_port)))
            .take(15)
        {
            let proc_name = conn.process_name.as_deref().unwrap_or("<unknown>");
            let domain = conn
                .remote_domain
                .as_deref()
                .map(|d| format!(" ({})", d))
                .unwrap_or_default();
            println!(
                "  - [{}] {} (pid {}) -> {}:{}{} [{}]",
                conn.protocol,
                proc_name,
                conn.pid,
                conn.remote_addr,
                conn.remote_port,
                domain,
                conn.state
            );
        }

        let reg_startup: Vec<_> = initial
            .persistence
            .iter()
            .filter(|p| p.source.starts_with("registry:") || p.source.starts_with("startup_folder:"))
            .collect();
        println!("\nStartup Registry & Folder Entries ({}):", reg_startup.len());
        for entry in reg_startup.iter().take(15) {
            println!("  - [{}] {} = {}", entry.source, entry.name, entry.value);
        }

        let tasks: Vec<_> = initial
            .persistence
            .iter()
            .filter(|p| p.source == "scheduled_task")
            .collect();
        println!("\nNon-Windows Scheduled Tasks ({}):", tasks.len());
        for task in tasks.iter().take(10) {
            println!("  - {} ({})", task.name, task.value);
        }

        return Ok(());
    }

    let shared_store = Arc::new(Mutex::new(store));
    let ai_status = Arc::new(Mutex::new(HashMap::new()));
    let ollama_online_flag = Arc::new(AtomicBool::new(ollama_online));
    let ai_worker = AiWorkerHandle::spawn(
        cfg.ai.clone(),
        Arc::clone(&shared_store),
        Arc::clone(&ai_status),
        Arc::clone(&ollama_online_flag),
    );
    let app_state = AppState::new(
        cfg.clone(),
        shared_store,
        engine.is_learning_active(),
        ollama_online_flag,
        initial,
        ai_worker,
        ai_status,
    );

    let ctrlc_state = Arc::clone(&app_state);
    if let Err(err) = ctrlc::set_handler(move || {
        ctrlc_state.stop();
    }) {
        warn!(error = %err, "failed to install Ctrl+C handler");
    }

    // Start local embedded web dashboard server (127.0.0.1 only).
    web::spawn_dashboard_server(Arc::clone(&app_state));

    if open_browser {
        tray::open_url(&app_state.dashboard_url());
    }

    // Run collector & heuristic loop on a dedicated background thread.
    let worker_state = Arc::clone(&app_state);
    let collector_thread = thread::Builder::new()
        .name("ai-guard-collectors".to_string())
        .spawn(move || {
            run_collector_loop(worker_state, manager, engine);
        })?;

    if headless {
        info!(
            dashboard = %app_state.dashboard_url(),
            "Running in headless mode (press Ctrl+C to stop)"
        );
        while app_state.is_running() {
            thread::sleep(Duration::from_millis(250));
        }
    } else {
        // Run native Windows system tray + toast notification loop on the main thread.
        tray::run_tray_loop(Arc::clone(&app_state));
    }

    app_state.stop();
    let _ = collector_thread.join();
    info!("AI Guard stopped cleanly");
    Ok(())
}

fn is_dashboard_already_running(bind_addr: &str) -> bool {
    let url = format!("http://{}/api/status", bind_addr);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(500))
        .build();
    agent.get(&url).call().is_ok()
}

fn run_collector_loop(
    state: Arc<AppState>,
    mut manager: CollectorManager,
    mut engine: HeuristicEngine,
) {
    let poll_interval = Duration::from_millis(state.config.general.poll_interval_ms.max(500));
    let mut last_learning_flag = state.is_learning();
    let mut last_ollama_check = Instant::now();
    let ollama_probe = AiAnalyst::new(state.config.ai.clone());

    while state.is_running() {
        thread::sleep(poll_interval);
        if !state.is_running() {
            break;
        }

        // Sync live Learning Mode toggles from tray/dashboard into the heuristic engine,
        // and reflect automatic timer expiration back into the UI.
        let desired_learning = state.is_learning();
        if desired_learning != last_learning_flag {
            engine.set_learning_mode(desired_learning, None);
            last_learning_flag = desired_learning;
        } else if engine.is_learning_active() != desired_learning {
            let active = engine.is_learning_active();
            state.set_learning(active);
            last_learning_flag = active;
        }

        // Refresh Ollama reachability status every 15s.
        if last_ollama_check.elapsed() >= Duration::from_secs(15) {
            last_ollama_check = Instant::now();
            state
                .ollama_online
                .store(ollama_probe.is_available(), Ordering::SeqCst);
        }

        if state.is_paused() {
            continue;
        }

        let events = manager.poll();
        let snapshot = manager.current_snapshot();
        if let Ok(mut guard) = state.snapshot.write() {
            *guard = snapshot;
        }

        for event in events {
            let outcome = {
                let Ok(store) = state.store.lock() else {
                    continue;
                };
                engine.evaluate(&store, &event)
            };
            match outcome {
                EvaluationOutcome::Alert(decision) => {
                    let insert_res = {
                        let Ok(store) = state.store.lock() else {
                            continue;
                        };
                        store.insert_alert(&decision.alert)
                    };
                    match insert_res {
                        Ok(alert_id) => {
                            warn!(
                                alert_id,
                                category = %decision.alert.category,
                                severity = %decision.alert.severity,
                                score = decision.alert.heuristic_score,
                                needs_ai = decision.needs_ai,
                                title = %decision.alert.title,
                                reasons = ?decision.alert.heuristic_reasons,
                                "FLAGGED SUSPICIOUS EVENT"
                            );
                            if decision.alert.severity == "high"
                                || decision.alert.severity == "medium"
                            {
                                state.notify_alert(
                                    &decision.alert.title,
                                    &decision.alert.summary,
                                    &decision.alert.severity,
                                );
                            }
                            if decision.needs_ai && state.config.ai.enabled {
                                state.set_ai_status(alert_id, "queued");
                                state.ai_worker.enqueue(alert_id, decision.alert);
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to save alert to SQLite");
                        }
                    }
                }
                EvaluationOutcome::Learned => log_debug_event(&event, "learned"),
                EvaluationOutcome::SuppressedCooldown | EvaluationOutcome::Ignore => {}
            }
        }
    }
}

fn analyze_stored_alert(cfg: &Config, store: &Store, alert_id: i64) -> Result<()> {
    let Some(record) = store.get_alert_by_id(alert_id)? else {
        bail!("Alert #{} not found", alert_id);
    };
    let analyst = AiAnalyst::new(cfg.ai.clone());
    let started = Instant::now();
    let verdict = analyst.analyze_record(&record)?;
    let elapsed = started.elapsed();

    let json_str = serde_json::to_string(&verdict)?;
    store.update_alert_ai_verdict(alert_id, &json_str, Some(&verdict.risk_level))?;

    println!(
        "Analyzed Alert #{} with {} in {:.2}s:",
        alert_id,
        verdict.model,
        elapsed.as_secs_f32()
    );
    print_verdict(&verdict);
    Ok(())
}

fn run_ai_self_test(cfg: &Config) -> Result<()> {
    let analyst = AiAnalyst::new(cfg.ai.clone());
    println!(
        "Testing local Ollama AI Analyst at {} using model '{}' (keep_alive='{}')...",
        cfg.ai.ollama_url, cfg.ai.model, cfg.ai.keep_alive
    );
    if !analyst.is_available() {
        bail!(
            "Local Ollama server is not reachable at {}. Start Ollama and try again.",
            cfg.ai.ollama_url
        );
    }

    let sample = NewAlert {
        category: "process".to_string(),
        severity: "high".to_string(),
        heuristic_score: 110,
        title: "Suspicious process: powershell.exe".to_string(),
        summary: "powershell.exe spawned by chrome.exe with hidden encoded command".to_string(),
        process_name: Some("powershell.exe".to_string()),
        process_path: Some(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
        ),
        pid: Some(13370),
        parent_name: Some("chrome.exe".to_string()),
        command_line: Some(
            "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA4ADUALgAyADIAMAAuADEAMAAxAC4ANAA6ADQANAA0ADQALwBwAC4AcABzADEAJwApAA=="
                .to_string(),
        ),
        remote_addr: Some("185.220.101.4".to_string()),
        remote_domain: None,
        remote_port: Some(4444),
        heuristic_reasons: vec![
            "suspicious_parent_child: chrome.exe spawned powershell.exe".to_string(),
            "obfuscated_cmdline: encoded or Base64 command-line execution".to_string(),
            "hidden_window_cmdline: process launched with hidden window flag".to_string(),
            "high_risk_port: outbound connection to high-risk port 4444".to_string(),
        ],
        ai_verdict_json: None,
    };

    let started = Instant::now();
    let verdict = analyst.analyze_alert(&sample)?;
    let elapsed = started.elapsed();

    println!(
        "\n=== Local AI Verdict ({:.2}s, model={}) ===",
        elapsed.as_secs_f32(),
        verdict.model
    );
    print_verdict(&verdict);
    Ok(())
}

fn print_verdict(v: &AiVerdict) {
    println!(
        "  Risk Level:       {} ({}% confidence)",
        v.risk_level.to_uppercase(),
        v.confidence
    );
    println!("  Summary:          {}", v.summary);
    println!("  Why Suspicious:   {}", v.why_suspicious);
    println!(
        "  Suggested Action: {} — {}",
        v.suggested_action, v.action_details
    );
}

fn print_recent_alerts(store: &Store) -> Result<()> {
    let alerts = store.list_recent_alerts(25)?;
    if alerts.is_empty() {
        println!("No alerts recorded yet.");
        return Ok(());
    }
    println!("=== Recent AI Guard Alerts ({}) ===", alerts.len());
    for a in alerts {
        println!(
            "#{} [{} | score {} | {}] {} ({})",
            a.id,
            a.severity.to_uppercase(),
            a.heuristic_score,
            a.status,
            a.title,
            a.created_at
        );
        println!("   Summary: {}", a.summary);
        for r in &a.heuristic_reasons {
            println!("   - {}", r);
        }
        if let Some(raw_ai) = &a.ai_verdict_json {
            if let Ok(verdict) = serde_json::from_str::<AiVerdict>(raw_ai) {
                println!(
                    "   AI ({} | {}%): {} -> {} ({})",
                    verdict.risk_level.to_uppercase(),
                    verdict.confidence,
                    verdict.summary,
                    verdict.suggested_action,
                    verdict.action_details
                );
            }
        }
    }
    Ok(())
}

fn log_debug_event(event: &GuardEvent, action: &str) {
    match event {
        GuardEvent::ProcessSpawned { process, .. } => {
            tracing::debug!(action, pid = process.pid, name = %process.name, "process event");
        }
        GuardEvent::NewConnection { connection, .. } => {
            tracing::debug!(
                action,
                pid = connection.pid,
                remote = format!("{}:{}", connection.remote_addr, connection.remote_port),
                "connection event"
            );
        }
        GuardEvent::RouteChanged { .. } | GuardEvent::PersistenceChanged { .. } => {}
    }
}
