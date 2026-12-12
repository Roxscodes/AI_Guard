use crate::config::AiConfig;
use crate::storage::{AlertRecord, NewAlert, Store};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiVerdict {
    pub risk_level: String,
    pub confidence: u8,
    pub summary: String,
    pub why_suspicious: String,
    pub suggested_action: String,
    pub action_details: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub analyzed_at: String,
}

#[derive(Debug, Deserialize)]
struct RawAiResponse {
    risk_level: String,
    confidence: u8,
    summary: String,
    why_suspicious: String,
    suggested_action: String,
    action_details: String,
}

#[derive(Debug, Clone)]
pub struct AiAnalyst {
    cfg: AiConfig,
}

impl AiAnalyst {
    pub fn new(cfg: AiConfig) -> Self {
        Self { cfg }
    }

    /// Checks whether the local Ollama HTTP endpoint is reachable.
    pub fn is_available(&self) -> bool {
        if !self.cfg.enabled {
            return false;
        }
        let url = format!("{}/api/tags", self.cfg.ollama_url.trim_end_matches('/'));
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(3))
            .build();
        agent.get(&url).call().is_ok()
    }

    /// Sends a structured alert snapshot to local Ollama and returns a validated `AiVerdict`.
    /// Uses `keep_alive` so Ollama automatically unloads the model from VRAM/RAM when idle.
    pub fn analyze_alert(&self, alert: &NewAlert) -> Result<AiVerdict> {
        if !self.cfg.enabled {
            return Err(anyhow!("AI analysis is disabled in config.toml"));
        }

        let endpoint = format!("{}/api/chat", self.cfg.ollama_url.trim_end_matches('/'));
        let prompt = build_user_prompt(alert);
        let payload = build_ollama_payload(&self.cfg, &prompt);

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(self.cfg.timeout_secs.max(5)))
            .build();

        let response = agent
            .post(&endpoint)
            .set("Content-Type", "application/json")
            .send_json(payload)
            .with_context(|| {
                format!(
                    "failed to connect to local Ollama at {} (is Ollama running?)",
                    endpoint
                )
            })?;

        let body: serde_json::Value = response
            .into_json()
            .context("failed to decode Ollama JSON response")?;

        let content = body
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .ok_or_else(|| anyhow!("Ollama response missing message.content"))?;

        parse_verdict_json(content, &self.cfg.model)
    }

    pub fn analyze_record(&self, record: &AlertRecord) -> Result<AiVerdict> {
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
        self.analyze_alert(&as_new)
    }
}

pub struct AiWorkerHandle {
    tx: Option<Sender<(i64, NewAlert)>>,
}

impl AiWorkerHandle {
    /// Spawns a single background thread so local LLM inference never stalls collectors.
    pub fn spawn(cfg: AiConfig, db_path: PathBuf) -> Self {
        if !cfg.enabled {
            return Self { tx: None };
        }

        let (tx, rx) = mpsc::channel::<(i64, NewAlert)>();
        let analyst = AiAnalyst::new(cfg);

        thread::Builder::new()
            .name("ai-guard-analyst".to_string())
            .spawn(move || {
                while let Ok((alert_id, alert)) = rx.recv() {
                    match analyst.analyze_alert(&alert) {
                        Ok(verdict) => {
                            let serialized = match serde_json::to_string(&verdict) {
                                Ok(s) => s,
                                Err(err) => {
                                    warn!(alert_id, error = %err, "failed to serialize AI verdict");
                                    continue;
                                }
                            };
                            match Store::open(&db_path) {
                                Ok(store) => {
                                    let _ = store.update_alert_ai_verdict(
                                        alert_id,
                                        &serialized,
                                        Some(&verdict.risk_level),
                                    );
                                }
                                Err(err) => {
                                    warn!(alert_id, error = %err, "failed to open store for AI verdict");
                                }
                            }
                            info!(
                                alert_id,
                                risk = %verdict.risk_level,
                                confidence = verdict.confidence,
                                action = %verdict.suggested_action,
                                summary = %verdict.summary,
                                "AI Analyst completed triage"
                            );
                        }
                        Err(err) => {
                            warn!(
                                alert_id,
                                error = %err,
                                "AI analysis skipped (Ollama unavailable or timed out); alert saved with heuristics only"
                            );
                        }
                    }
                }
            })
            .ok();

        Self { tx: Some(tx) }
    }

    pub fn enqueue(&self, alert_id: i64, alert: NewAlert) {
        if let Some(tx) = &self.tx {
            let _ = tx.send((alert_id, alert));
        }
    }
}

fn build_ollama_payload(cfg: &AiConfig, user_prompt: &str) -> serde_json::Value {
    let system_prompt = concat!(
        "You are AI Guard, a calm, accurate local Windows endpoint security analyst. ",
        "Given a structured snapshot of a process, network connection, routing change, or startup persistence event ",
        "flagged by local heuristics, assess whether it is benign/normal software behavior or genuinely suspicious. ",
        "Be concise, practical, and write in plain English for a PC owner. ",
        "Respond strictly with JSON matching the requested schema."
    );

    let schema = json!({
        "type": "object",
        "properties": {
            "risk_level": { "type": "string", "enum": ["low", "medium", "high"] },
            "confidence": { "type": "integer", "minimum": 0, "maximum": 100 },
            "summary": { "type": "string" },
            "why_suspicious": { "type": "string" },
            "suggested_action": {
                "type": "string",
                "enum": ["allowlist", "monitor", "investigate", "terminate_and_block"]
            },
            "action_details": { "type": "string" }
        },
        "required": [
            "risk_level",
            "confidence",
            "summary",
            "why_suspicious",
            "suggested_action",
            "action_details"
        ]
    });

    let mut options = json!({
        "temperature": 0.1,
        "num_ctx": 2048,
        "num_predict": 256
    });
    if cfg.num_gpu >= 0 {
        options["num_gpu"] = json!(cfg.num_gpu);
    }

    json!({
        "model": cfg.model,
        "stream": false,
        "keep_alive": cfg.keep_alive,
        "format": schema,
        "options": options,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    })
}

fn build_user_prompt(alert: &NewAlert) -> String {
    let snapshot = json!({
        "category": alert.category,
        "heuristic_severity": alert.severity,
        "heuristic_score": alert.heuristic_score,
        "title": alert.title,
        "summary": alert.summary,
        "process_name": alert.process_name,
        "process_path": alert.process_path,
        "pid": alert.pid,
        "parent_name": alert.parent_name,
        "command_line": alert.command_line,
        "remote_addr": alert.remote_addr,
        "remote_domain": alert.remote_domain,
        "remote_port": alert.remote_port,
        "heuristic_reasons": alert.heuristic_reasons,
    });

    format!(
        "Analyze this Windows security event flagged by local heuristics:\n{}",
        serde_json::to_string_pretty(&snapshot).unwrap_or_default()
    )
}

pub fn parse_verdict_json(raw: &str, model: &str) -> Result<AiVerdict> {
    let trimmed = raw.trim();
    let cleaned = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(|s| s.trim().trim_end_matches("```").trim())
        .unwrap_or(trimmed);

    let parsed: RawAiResponse = serde_json::from_str(cleaned)
        .with_context(|| format!("invalid AI JSON verdict: {}", cleaned))?;

    let normalized_risk = match parsed.risk_level.to_ascii_lowercase().as_str() {
        "high" => "high",
        "medium" => "medium",
        _ => "low",
    }
    .to_string();

    let normalized_action = match parsed.suggested_action.to_ascii_lowercase().as_str() {
        "allowlist" => "allowlist",
        "monitor" => "monitor",
        "terminate_and_block" => "terminate_and_block",
        _ => "investigate",
    }
    .to_string();

    Ok(AiVerdict {
        risk_level: normalized_risk,
        confidence: parsed.confidence.min(100),
        summary: parsed.summary.trim().to_string(),
        why_suspicious: parsed.why_suspicious.trim().to_string(),
        suggested_action: normalized_action,
        action_details: parsed.action_details.trim().to_string(),
        model: model.to_string(),
        analyzed_at: Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ai_verdict_and_normalizes_fields() {
        let raw = r#"{
            "risk_level": "HIGH",
            "confidence": 92,
            "summary": "Chrome spawned a hidden encoded PowerShell command.",
            "why_suspicious": "Browsers should not launch encoded PowerShell scripts.",
            "suggested_action": "terminate_and_block",
            "action_details": "Inspect the decoded payload and terminate the PowerShell process."
        }"#;

        let verdict = parse_verdict_json(raw, "qwen2.5:3b").expect("should parse");
        assert_eq!(verdict.risk_level, "high");
        assert_eq!(verdict.confidence, 92);
        assert_eq!(verdict.suggested_action, "terminate_and_block");
        assert_eq!(verdict.model, "qwen2.5:3b");
    }

    #[test]
    fn parses_markdown_fenced_verdict() {
        let raw = "```json\n{\"risk_level\":\"low\",\"confidence\":80,\"summary\":\"ok\",\"why_suspicious\":\"benign\",\"suggested_action\":\"allowlist\",\"action_details\":\"trust it\"}\n```";
        let verdict = parse_verdict_json(raw, "qwen2.5:3b").expect("should strip fences");
        assert_eq!(verdict.risk_level, "low");
        assert_eq!(verdict.suggested_action, "allowlist");
    }
}
