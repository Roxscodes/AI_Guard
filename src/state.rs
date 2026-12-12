use crate::ai::AiWorkerHandle;
use crate::collectors::CollectorSnapshot;
use crate::config::Config;
use crate::tray::TrayHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub struct AppState {
    pub config: Config,
    pub db_path: PathBuf,
    pub running: AtomicBool,
    pub paused: AtomicBool,
    pub learning_mode: AtomicBool,
    pub ollama_online: AtomicBool,
    pub snapshot: RwLock<CollectorSnapshot>,
    pub ai_worker: AiWorkerHandle,
    pub tray: Mutex<Option<TrayHandle>>,
}

impl AppState {
    pub fn new(
        config: Config,
        db_path: PathBuf,
        learning_active: bool,
        ollama_online: bool,
        initial_snapshot: CollectorSnapshot,
        ai_worker: AiWorkerHandle,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            db_path,
            running: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            learning_mode: AtomicBool::new(learning_active),
            ollama_online: AtomicBool::new(ollama_online),
            snapshot: RwLock::new(initial_snapshot),
            ai_worker,
            tray: Mutex::new(None),
        })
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
