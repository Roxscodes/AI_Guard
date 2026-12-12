use crate::ai::AiWorkerHandle;
use crate::collectors::CollectorSnapshot;
use crate::config::Config;
use crate::storage::Store;
use crate::tray::TrayHandle;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub struct AppState {
    pub config: Config,
    pub store: Arc<Mutex<Store>>,
    pub running: AtomicBool,
    pub paused: AtomicBool,
    pub learning_mode: AtomicBool,
    pub ollama_online: Arc<AtomicBool>,
    pub snapshot: RwLock<CollectorSnapshot>,
    pub ai_worker: AiWorkerHandle,
    pub ai_status: Arc<Mutex<HashMap<i64, String>>>,
    pub tray: Mutex<Option<TrayHandle>>,
}

impl AppState {
    pub fn new(
        config: Config,
        store: Arc<Mutex<Store>>,
        learning_active: bool,
        ollama_online: Arc<AtomicBool>,
        initial_snapshot: CollectorSnapshot,
        ai_worker: AiWorkerHandle,
        ai_status: Arc<Mutex<HashMap<i64, String>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            store,
            running: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            learning_mode: AtomicBool::new(learning_active),
            ollama_online,
            snapshot: RwLock::new(initial_snapshot),
            ai_worker,
            ai_status,
            tray: Mutex::new(None),
        })
    }

    pub fn set_ai_status(&self, alert_id: i64, status: impl Into<String>) {
        if let Ok(mut guard) = self.ai_status.lock() {
            guard.insert(alert_id, status.into());
        }
    }

    pub fn get_ai_status(&self, alert_id: i64) -> Option<String> {
        self.ai_status
            .lock()
            .ok()
            .and_then(|guard| guard.get(&alert_id).cloned())
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(guard) = self.tray.lock() {
            if let Some(tray) = guard.as_ref() {
                tray.request_quit();
            }
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
    }

    pub fn is_learning(&self) -> bool {
        self.learning_mode.load(Ordering::SeqCst)
    }

    pub fn set_learning(&self, learning: bool) {
        self.learning_mode.store(learning, Ordering::SeqCst);
    }

    pub fn is_ollama_online(&self) -> bool {
        self.ollama_online.load(Ordering::SeqCst)
    }

    pub fn dashboard_url(&self) -> String {
        format!("http://{}", self.config.dashboard.bind_addr)
    }

    pub fn notify_alert(&self, title: &str, body: &str, severity: &str) {
        if let Ok(guard) = self.tray.lock() {
            if let Some(tray) = guard.as_ref() {
                tray.show_notification(title, body, severity);
            }
        }
    }
}
