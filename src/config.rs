use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub heuristics: HeuristicsConfig,
    pub ai: AiConfig,
    pub dashboard: DashboardConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub data_dir: PathBuf,
    pub learning_mode: bool,
    pub learning_duration_minutes: u64,
    pub poll_interval_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HeuristicsConfig {
    pub ai_threshold_score: u32,
    pub medium_alert_score: u32,
    pub high_alert_score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub enabled: bool,
    pub ollama_url: String,
    pub model: String,
    pub keep_alive: String,
    pub timeout_secs: u64,
    pub num_gpu: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DashboardConfig {
    pub bind_addr: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            heuristics: HeuristicsConfig::default(),
            ai: AiConfig::default(),
            dashboard: DashboardConfig::default(),
        }
    }
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            learning_mode: true,
            learning_duration_minutes: 60,
            poll_interval_ms: 2000,
        }
    }
}

impl Default for HeuristicsConfig {
    fn default() -> Self {
        Self {
            ai_threshold_score: 40,
            medium_alert_score: 40,
            high_alert_score: 70,
        }
    }
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ollama_url: "http://127.0.0.1:11434".to_string(),
            model: "qwen2.5:3b".to_string(),
            keep_alive: "2m".to_string(),
            timeout_secs: 60,
            num_gpu: 0,
        }
    }
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".to_string(),
        }
    }
}

impl Config {
    /// Load configuration from `path`, creating a default config file if it does not exist.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            let default_cfg = Self::default();
            let serialized = toml::to_string_pretty(&default_cfg)
                .context("failed to serialize default config")?;
            fs::write(path, serialized)
                .with_context(|| format!("failed to write default config to {}", path.display()))?;
            return Ok(default_cfg);
        }

        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        let parsed: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config from {}", path.display()))?;
        Ok(parsed)
    }

    pub fn db_path(&self, base_dir: &Path) -> PathBuf {
        if self.general.data_dir.is_absolute() {
            self.general.data_dir.join("ai_guard.db")
        } else {
            base_dir.join(&self.general.data_dir).join("ai_guard.db")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_toml_with_defaults() {
        let raw = r#"
[ai]
model = "gemma3:4b"
"#;
        let cfg: Config = toml::from_str(raw).expect("valid toml");
        assert_eq!(cfg.ai.model, "gemma3:4b");
        assert_eq!(cfg.ai.keep_alive, "2m");
        assert_eq!(cfg.general.poll_interval_ms, 2000);
        assert_eq!(cfg.dashboard.bind_addr, "127.0.0.1:8787");
    }
}
