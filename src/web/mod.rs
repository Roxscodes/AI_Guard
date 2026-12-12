use crate::actions;
use crate::ai::AiVerdict;
use crate::collectors::process::SignatureStatus;
use crate::state::AppState;
use crate::storage::{AlertRecord, NewAlert, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use tracing::{info, warn};

const INDEX_HTML: &str = include_str!("index.html");

#[derive(Debug, Deserialize)]
struct AddAllowlistBody {
    kind: String,
    target: String,
    secondary_target: Option<String>,
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateSettingsBody {
    learning_mode: Option<bool>,
    paused: Option<bool>,
    autostart: Option<bool>,
}

#[derive(Debug, Serialize)]
struct EnrichedAlert {
    #[serde(flatten)]
    record: AlertRecord,
    ai_verdict: Option<AiVerdict>,
    ai_status: Option<String>,
}

#[derive(Debug, Serialize)]
struct EnrichedConnection {
    protocol: String,
    pid: u32,
    process_name: String,
    exe_path: Option<String>,
    signature: SignatureStatus,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
    remote_domain: Option<String>,
    state: String,
    is_outbound_external: bool,
}

pub fn spawn_dashboard_server(state: Arc<AppState>) {
    let bind_addr = state.config.dashboard.bind_addr.clone();
    thread::Builder::new()
        .name("ai-guard-web".to_string())
        .spawn(move || {
            let server = match Server::http(&bind_addr) {
                Ok(s) => s,
                Err(err) => {
                    warn!(bind = %bind_addr, error = %err, "failed to bind local dashboard HTTP server");
                    return;
                }
            };
            info!(url = format!("http://{}", bind_addr), "Local dashboard server listening");

            while state.is_running() {
                match server.recv_timeout(Duration::from_millis(250)) {
                    Ok(Some(req)) => handle_request(req, &state),
                    Ok(None) => {}
                    Err(err) => {
                        warn!(error = %err, "dashboard HTTP accept error");
                    }
                }
            }
        })
        .ok();
}

fn handle_request(req: Request, state: &AppState) {
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("/");
    let method = req.method().clone();

    match (method, path) {
        (Method::Get, "/") | (Method::Get, "/index.html") => {
            respond_html(req, INDEX_HTML);
        }
        (Method::Get, "/api/status") => handle_status(req, state),
        (Method::Get, "/api/alerts") => handle_list_alerts(req, state),
        (Method::Get, "/api/snapshot") => handle_snapshot(req, state),
        (Method::Get, "/api/allowlist") => handle_list_allowlist(req, state),
        (Method::Post, "/api/allowlist") => handle_add_allowlist(req, state),
        (Method::Post, "/api/settings") => handle_update_settings(req, state),
        (Method::Post, "/api/test-alert") => handle_test_alert(req, state),
        (Method::Post, p) if p.starts_with("/api/alerts/") => {
            handle_alert_action(req, state, p);
        }
        (Method::Delete, p) if p.starts_with("/api/allowlist/") => {
            handle_delete_allowlist(req, state, p);
        }
        _ => respond_json(req, 404, &json!({ "error": "not found" })),
    }
}

fn handle_status(req: Request, state: &AppState) {
    let stats = Store::open(&state.db_path)
        .and_then(|s| s.stats())
        .unwrap_or_default();

    let (proc_count, outbound_count, route_count, persist_count, default_gateways) =
        match state.snapshot.read() {
            Ok(snap) => {
                let outbound = snap
                    .connections
                    .iter()
                    .filter(|c| c.is_outbound_external && c.pid != 0)
                    .count();
                let defaults: Vec<String> = snap
                    .routes
                    .iter()
                    .filter(|r| r.is_default)
                    .map(|r| format!("{} via {}", r.destination, r.next_hop))
                    .collect();
                (
                    snap.processes.len(),
                    outbound,
                    snap.routes.len(),
                    snap.persistence.len(),
                    defaults,
                )
            }
            Err(_) => (0, 0, 0, 0, Vec::new()),
        };

    respond_json(
        req,
        200,
        &json!({
            "version": env!("CARGO_PKG_VERSION"),
            "paused": state.is_paused(),
            "learning_mode": state.is_learning(),
            "autostart": actions::is_autostart_enabled(),
            "ai_enabled": state.config.ai.enabled,
            "ai_model": state.config.ai.model,
            "ai_keep_alive": state.config.ai.keep_alive,
            "ollama_online": state.is_ollama_online(),
            "dashboard_url": state.dashboard_url(),
            "stats": stats,
            "live": {
                "processes": proc_count,
                "outbound_connections": outbound_count,
                "routes": route_count,
                "persistence": persist_count,
                "default_gateways": default_gateways,
            }
        }),
    );
}

fn handle_list_alerts(req: Request, state: &AppState) {
    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            respond_json(req, 500, &json!({ "error": err.to_string() }));
            return;
        }
    };

    match store.list_recent_alerts(100) {
        Ok(alerts) => {
            let enriched: Vec<EnrichedAlert> = alerts
                .into_iter()
                .map(|record| {
                    let ai_verdict = record
                        .ai_verdict_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<AiVerdict>(raw).ok());
                    let ai_status = state.get_ai_status(record.id);
                    EnrichedAlert {
                        record,
                        ai_verdict,
                        ai_status,
                    }
                })
                .collect();
            respond_json(req, 200, &json!({ "alerts": enriched }));
        }
        Err(err) => respond_json(req, 500, &json!({ "error": err.to_string() })),
    }
}

fn handle_alert_action(req: Request, state: &AppState, path: &str) {
    // Expected: /api/alerts/{id}/{dismiss|trust|analyze}
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() != 4 {
        respond_json(req, 400, &json!({ "error": "invalid alert route" }));
        return;
    }
    let Ok(alert_id) = parts[2].parse::<i64>() else {
        respond_json(req, 400, &json!({ "error": "invalid alert id" }));
        return;
    };
    let action = parts[3];

    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            respond_json(req, 500, &json!({ "error": err.to_string() }));
            return;
        }
    };

    let Ok(Some(record)) = store.get_alert_by_id(alert_id) else {
        respond_json(req, 404, &json!({ "error": "alert not found" }));
        return;
    };

    match action {
        "dismiss" => {
            let _ = store.update_alert_status(alert_id, "dismissed");
            respond_json(req, 200, &json!({ "ok": true, "status": "dismissed" }));
        }
        "trust" => {
            let rule_desc = add_trust_rule_for_alert(&store, &record);
            let _ = store.update_alert_status(alert_id, "trusted");
            respond_json(
                req,
                200,
                &json!({ "ok": true, "status": "trusted", "rule": rule_desc }),
            );
        }
        "analyze" => {
            let as_new = NewAlert {
                category: record.category.clone(),
                severity: record.severity.clone(),
                heuristic_score: record.heuristic_score,
                title: record.title.clone(),
                summary: record.summary.clone(),
                process_name: record.process_name.clone(),
                process_path: record.process_path.clone(),
                pid: record.pid,
                parent_name: record.parent_name.clone(),
                command_line: record.command_line.clone(),
                remote_addr: record.remote_addr.clone(),
                remote_domain: record.remote_domain.clone(),
                remote_port: record.remote_port,
                heuristic_reasons: record.heuristic_reasons.clone(),
                ai_verdict_json: None,
            };
            state.set_ai_status(alert_id, "queued");
            state.ai_worker.enqueue(alert_id, as_new);
            let msg = if state.is_ollama_online() {
                "Queued local AI analysis — verdict will appear shortly"
            } else {
                "Starting local Ollama & analyzing — verdict will appear in ~20s"
            };
            respond_json(req, 202, &json!({ "ok": true, "queued": true, "message": msg }));
        }
        "open-location" => {
            let Some(path) = record.process_path.as_deref() else {
                respond_json(req, 400, &json!({ "error": "Alert has no executable path" }));
                return;
            };
            match actions::open_file_location(path) {
                Ok(()) => respond_json(req, 200, &json!({ "ok": true, "message": format!("Opened Explorer for {}", path) })),
                Err(err) => respond_json(req, 400, &json!({ "error": err.to_string() })),
            }
        }
        "kill" => {
            let Some(pid) = record.pid else {
                respond_json(req, 400, &json!({ "error": "Alert has no PID" }));
                return;
            };
            match actions::kill_process(pid, record.process_name.as_deref()) {
                Ok(msg) => {
                    info!(alert_id, pid, message = %msg, "Manual process termination executed");
                    respond_json(req, 200, &json!({ "ok": true, "message": msg }));
                }
                Err(err) => respond_json(req, 400, &json!({ "error": err.to_string() })),
            }
        }
        "block-ip" => {
            let Some(ip) = record.remote_addr.as_deref() else {
                respond_json(req, 400, &json!({ "error": "Alert has no remote IP address" }));
                return;
            };
            match actions::block_remote_ip(ip) {
                Ok(msg) => {
                    info!(alert_id, ip, message = %msg, "Manual Windows Firewall block rule added");
                    respond_json(req, 200, &json!({ "ok": true, "message": msg }));
                }
                Err(err) => respond_json(req, 400, &json!({ "error": err.to_string() })),
            }
        }
        _ => respond_json(req, 400, &json!({ "error": "unknown alert action" })),
    }
}

fn add_trust_rule_for_alert(store: &Store, record: &AlertRecord) -> String {
    if record.category == "persistence" {
        if let Some(name) = &record.process_name {
            let _ = store.add_allowlist("persistence", name, None, Some("Trusted from dashboard"));
            return format!("persistence:{}", name);
        }
    }
    if let Some(path) = &record.process_path {
        if !path.starts_with("registry:") && !path.starts_with("startup_folder:") {
            let _ = store.add_allowlist("app_path", path, None, Some("Trusted from dashboard"));
            return format!("app_path:{}", path);
        }
    }
    if let Some(name) = &record.process_name {
        let _ = store.add_allowlist("app_name", name, None, Some("Trusted from dashboard"));
        return format!("app_name:{}", name);
    }
    if let Some(domain) = &record.remote_domain {
        let _ = store.add_allowlist("domain", domain, None, Some("Trusted from dashboard"));
        return format!("domain:{}", domain);
    }
    if let Some(ip) = &record.remote_addr {
        let _ = store.add_allowlist("ip", ip, None, Some("Trusted from dashboard"));
        return format!("ip:{}", ip);
    }
    "none".to_string()
}

fn handle_snapshot(req: Request, state: &AppState) {
    let Ok(snap) = state.snapshot.read() else {
        respond_json(req, 500, &json!({ "error": "snapshot lock error" }));
        return;
    };

    let proc_map: HashMap<u32, (&str, Option<&str>, SignatureStatus)> = snap
        .processes
        .iter()
        .map(|p| (p.pid, (p.name.as_str(), p.exe_path.as_deref(), p.signature)))
        .collect();

    let connections: Vec<EnrichedConnection> = snap
        .connections
        .iter()
        .filter(|c| c.is_outbound_external && c.pid != 0)
        .map(|c| {
            let (name, exe, sig) = proc_map
                .get(&c.pid)
                .copied()
                .unwrap_or(("<unknown>", None, SignatureStatus::Unknown));
            EnrichedConnection {
                protocol: c.protocol.clone(),
                pid: c.pid,
                process_name: c
                    .process_name
                    .clone()
                    .unwrap_or_else(|| name.to_string()),
                exe_path: exe.map(|s| s.to_string()),
                signature: sig,
                local_addr: c.local_addr.clone(),
                local_port: c.local_port,
                remote_addr: c.remote_addr.clone(),
                remote_port: c.remote_port,
                remote_domain: c.remote_domain.clone(),
                state: c.state.clone(),
                is_outbound_external: c.is_outbound_external,
            }
        })
        .collect();

    respond_json(
        req,
        200,
        &json!({
            "captured_at": snap.captured_at,
            "outbound_connections": connections,
            "routes": snap.routes,
            "persistence": snap.persistence,
            "process_count": snap.processes.len(),
        }),
    );
}

fn handle_list_allowlist(req: Request, state: &AppState) {
    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            respond_json(req, 500, &json!({ "error": err.to_string() }));
            return;
        }
    };
    match store.list_allowlist() {
        Ok(entries) => respond_json(req, 200, &json!({ "entries": entries })),
        Err(err) => respond_json(req, 500, &json!({ "error": err.to_string() })),
    }
}

fn handle_add_allowlist(mut req: Request, state: &AppState) {
    let mut body_str = String::new();
    if req.as_reader().read_to_string(&mut body_str).is_err() {
        let _ = req.respond(json_response(400, &json!({ "error": "invalid body" })));
        return;
    }
    let parsed: AddAllowlistBody = match serde_json::from_str(&body_str) {
        Ok(p) => p,
        Err(err) => {
            let _ = req.respond(json_response(400, &json!({ "error": err.to_string() })));
            return;
        }
    };

    let target = parsed.target.trim();
    if target.is_empty() {
        let _ = req.respond(json_response(400, &json!({ "error": "target required" })));
        return;
    }

    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            let _ = req.respond(json_response(500, &json!({ "error": err.to_string() })));
            return;
        }
    };

    match store.add_allowlist(
        parsed.kind.trim(),
        target,
        parsed.secondary_target.as_deref(),
        parsed.note.as_deref(),
    ) {
        Ok(()) => {
            let _ = req.respond(json_response(200, &json!({ "ok": true })));
        }
        Err(err) => {
            let _ = req.respond(json_response(500, &json!({ "error": err.to_string() })));
        }
    }
}

fn handle_delete_allowlist(req: Request, state: &AppState, path: &str) {
    let id_str = path.trim_start_matches("/api/allowlist/");
    let Ok(id) = id_str.parse::<i64>() else {
        respond_json(req, 400, &json!({ "error": "invalid allowlist id" }));
        return;
    };
    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            respond_json(req, 500, &json!({ "error": err.to_string() }));
            return;
        }
    };
    match store.remove_allowlist(id) {
        Ok(removed) => respond_json(req, 200, &json!({ "ok": removed })),
        Err(err) => respond_json(req, 500, &json!({ "error": err.to_string() })),
    }
}

fn handle_update_settings(mut req: Request, state: &AppState) {
    let mut body_str = String::new();
    if req.as_reader().read_to_string(&mut body_str).is_err() {
        let _ = req.respond(json_response(400, &json!({ "error": "invalid body" })));
        return;
    }
    let parsed: UpdateSettingsBody = match serde_json::from_str(&body_str) {
        Ok(p) => p,
        Err(err) => {
            let _ = req.respond(json_response(400, &json!({ "error": err.to_string() })));
            return;
        }
    };

    if let Some(learning) = parsed.learning_mode {
        state.set_learning(learning);
        info!(learning_mode = learning, "Learning mode updated via dashboard");
    }
    if let Some(paused) = parsed.paused {
        state.set_paused(paused);
        info!(paused, "Monitoring pause updated via dashboard");
    }
    if let Some(autostart) = parsed.autostart {
        if let Err(err) = actions::set_autostart(autostart) {
            let _ = req.respond(json_response(500, &json!({ "error": err.to_string() })));
            return;
        }
        info!(autostart, "Start with Windows updated via dashboard");
    }

    let _ = req.respond(json_response(
        200,
        &json!({
            "ok": true,
            "learning_mode": state.is_learning(),
            "paused": state.is_paused(),
            "autostart": actions::is_autostart_enabled(),
        }),
    ));
}

fn handle_test_alert(req: Request, state: &AppState) {
    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(err) => {
            respond_json(req, 500, &json!({ "error": err.to_string() }));
            return;
        }
    };

    let sample = NewAlert {
        category: "network".to_string(),
        severity: "high".to_string(),
        heuristic_score: 85,
        title: "[TEST] Unsigned binary in Temp contacting port 4444".to_string(),
        summary: "Simulated alert: updater_tmp.exe (pid 4242) connected to 198.51.100.77:4444".to_string(),
        process_name: Some("updater_tmp.exe".to_string()),
        process_path: Some(r"C:\Users\Public\Temp\updater_tmp.exe".to_string()),
        pid: Some(4242),
        parent_name: Some("cmd.exe".to_string()),
        command_line: Some(r"C:\Users\Public\Temp\updater_tmp.exe --silent --beacon 30".to_string()),
        remote_addr: Some("198.51.100.77".to_string()),
        remote_domain: None,
        remote_port: Some(4444),
        heuristic_reasons: vec![
            "shady_path_outbound: launched from C:\\Users\\Public\\Temp".to_string(),
            "unsigned_outbound: unsigned binary making external connection".to_string(),
            "high_risk_port: outbound connection to high-risk port 4444".to_string(),
            "raw_ip_no_dns: remote IP has no matching local DNS cache entry".to_string(),
        ],
        ai_verdict_json: None,
    };

    match store.insert_alert(&sample) {
        Ok(alert_id) => {
            state.notify_alert(&sample.title, &sample.summary, &sample.severity);
            if state.config.ai.enabled {
                state.ai_worker.enqueue(alert_id, sample);
            }
            respond_json(req, 201, &json!({ "ok": true, "alert_id": alert_id }));
        }
        Err(err) => respond_json(req, 500, &json!({ "error": err.to_string() })),
    }
}

fn respond_html(req: Request, body: &str) {
    let mut resp = Response::from_string(body.to_string()).with_status_code(StatusCode(200));
    if let Ok(h) = Header::from_bytes("Content-Type", "text/html; charset=utf-8") {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

fn respond_json<T: Serialize>(req: Request, status: u16, value: &T) {
    let _ = req.respond(json_response(status, value));
}

fn json_response<T: Serialize>(status: u16, value: &T) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    let mut resp = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes("Content-Type", "application/json; charset=utf-8") {
        resp.add_header(h);
    }
    resp
}
