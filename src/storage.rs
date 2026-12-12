#![allow(dead_code)]

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAlert {
    pub category: String,
    pub severity: String,
    pub heuristic_score: u32,
    pub title: String,
    pub summary: String,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub pid: Option<u32>,
    pub parent_name: Option<String>,
    pub command_line: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub heuristic_reasons: Vec<String>,
    pub ai_verdict_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: i64,
    pub created_at: String,
    pub category: String,
    pub severity: String,
    pub heuristic_score: u32,
    pub title: String,
    pub summary: String,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub pid: Option<u32>,
    pub parent_name: Option<String>,
    pub command_line: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub heuristic_reasons: Vec<String>,
    pub ai_verdict_json: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub id: i64,
    pub kind: String,
    pub target: String,
    pub secondary_target: Option<String>,
    pub note: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StoreStats {
    pub open_alerts: i64,
    pub total_alerts: i64,
    pub baseline_apps: i64,
    pub baseline_connections: i64,
    pub allowlist_entries: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create data directory {}", parent.display())
                })?;
            }
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
        let store = Self { conn };
        if let Err(err) = store.configure_and_migrate() {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("malformed") || msg.contains("corrupt") || msg.contains("not a database") {
                drop(store);
                let backup = db_path.with_extension(format!("db.corrupt.{}", Utc::now().timestamp()));
                let _ = fs::rename(db_path, &backup);
                let _ = fs::remove_file(format!("{}-wal", db_path.display()));
                let _ = fs::remove_file(format!("{}-shm", db_path.display()));
                let fresh_conn = Connection::open(db_path)?;
                let fresh = Self { conn: fresh_conn };
                fresh.configure_and_migrate()?;
                return Ok(fresh);
            }
            return Err(err);
        }
        Ok(store)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_migrate()?;
        Ok(store)
    }

    fn configure_and_migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                heuristic_score INTEGER NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                process_name TEXT,
                process_path TEXT,
                pid INTEGER,
                parent_name TEXT,
                command_line TEXT,
                remote_addr TEXT,
                remote_domain TEXT,
                remote_port INTEGER,
                heuristic_reasons_json TEXT NOT NULL,
                ai_verdict_json TEXT,
                status TEXT NOT NULL DEFAULT 'open'
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_status_created
                ON alerts(status, created_at DESC);

            CREATE TABLE IF NOT EXISTS baseline_apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                exe_path TEXT NOT NULL UNIQUE,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                signed INTEGER,
                publisher TEXT,
                times_seen INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS baseline_connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                exe_path TEXT NOT NULL,
                remote_host TEXT NOT NULL,
                remote_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1,
                UNIQUE(exe_path, remote_host, remote_port, protocol)
            );

            CREATE TABLE IF NOT EXISTS allowlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                secondary_target TEXT,
                note TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(kind, target, secondary_target)
            );

            CREATE TABLE IF NOT EXISTS route_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recorded_at TEXT NOT NULL,
                destination TEXT NOT NULL,
                next_hop TEXT NOT NULL,
                interface_luid INTEGER NOT NULL,
                metric INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    pub fn insert_alert(&self, alert: &NewAlert) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let reasons_json = serde_json::to_string(&alert.heuristic_reasons)?;
        self.conn.execute(
            r#"
            INSERT INTO alerts (
                created_at, category, severity, heuristic_score, title, summary,
                process_name, process_path, pid, parent_name, command_line,
                remote_addr, remote_domain, remote_port,
                heuristic_reasons_json, ai_verdict_json, status
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14,
                ?15, ?16, 'open'
            )
            "#,
            params![
                now,
                alert.category,
                alert.severity,
                alert.heuristic_score,
                alert.title,
                alert.summary,
                alert.process_name,
                alert.process_path,
                alert.pid,
                alert.parent_name,
                alert.command_line,
                alert.remote_addr,
                alert.remote_domain,
                alert.remote_port,
                reasons_json,
                alert.ai_verdict_json,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_recent_alerts(&self, limit: usize) -> Result<Vec<AlertRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                id, created_at, category, severity, heuristic_score, title, summary,
                process_name, process_path, pid, parent_name, command_line,
                remote_addr, remote_domain, remote_port,
                heuristic_reasons_json, ai_verdict_json, status
            FROM alerts
            ORDER BY id DESC
            LIMIT ?1
            "#,
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let reasons_raw: String = row.get(15)?;
            let heuristic_reasons: Vec<String> =
                serde_json::from_str(&reasons_raw).unwrap_or_default();
            Ok(AlertRecord {
                id: row.get(0)?,
                created_at: row.get(1)?,
                category: row.get(2)?,
                severity: row.get(3)?,
                heuristic_score: row.get(4)?,
                title: row.get(5)?,
                summary: row.get(6)?,
                process_name: row.get(7)?,
                process_path: row.get(8)?,
                pid: row.get(9)?,
                parent_name: row.get(10)?,
                command_line: row.get(11)?,
                remote_addr: row.get(12)?,
                remote_domain: row.get(13)?,
                remote_port: row.get(14)?,
                heuristic_reasons,
                ai_verdict_json: row.get(16)?,
                status: row.get(17)?,
            })
        })?;

        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        Ok(results)
    }

    pub fn get_alert_by_id(&self, id: i64) -> Result<Option<AlertRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                id, created_at, category, severity, heuristic_score, title, summary,
                process_name, process_path, pid, parent_name, command_line,
                remote_addr, remote_domain, remote_port,
                heuristic_reasons_json, ai_verdict_json, status
            FROM alerts
            WHERE id = ?1
            "#,
        )?;
        let mut rows = stmt.query_map(params![id], |row| {
            let reasons_raw: String = row.get(15)?;
            let heuristic_reasons: Vec<String> =
                serde_json::from_str(&reasons_raw).unwrap_or_default();
            Ok(AlertRecord {
                id: row.get(0)?,
                created_at: row.get(1)?,
                category: row.get(2)?,
                severity: row.get(3)?,
                heuristic_score: row.get(4)?,
                title: row.get(5)?,
                summary: row.get(6)?,
                process_name: row.get(7)?,
                process_path: row.get(8)?,
                pid: row.get(9)?,
                parent_name: row.get(10)?,
                command_line: row.get(11)?,
                remote_addr: row.get(12)?,
                remote_domain: row.get(13)?,
                remote_port: row.get(14)?,
                heuristic_reasons,
                ai_verdict_json: row.get(16)?,
                status: row.get(17)?,
            })
        })?;

        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    pub fn record_baseline_app(
        &self,
        exe_path: &str,
        signed: Option<bool>,
        publisher: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let signed_int = signed.map(|b| if b { 1 } else { 0 });
        self.conn.execute(
            r#"
            INSERT INTO baseline_apps (exe_path, first_seen, last_seen, signed, publisher, times_seen)
            VALUES (?1, ?2, ?2, ?3, ?4, 1)
            ON CONFLICT(exe_path) DO UPDATE SET
                last_seen = excluded.last_seen,
                signed = COALESCE(excluded.signed, baseline_apps.signed),
                publisher = COALESCE(excluded.publisher, baseline_apps.publisher),
                times_seen = baseline_apps.times_seen + 1
            "#,
            params![exe_path, now, signed_int, publisher],
        )?;
        Ok(())
    }

    pub fn add_allowlist(
        &self,
        kind: &str,
        target: &str,
        secondary_target: Option<&str>,
        note: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            r#"
            INSERT OR IGNORE INTO allowlist (kind, target, secondary_target, note, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![kind, target, secondary_target, note, now],
        )?;
        Ok(())
    }

    pub fn is_allowlisted(&self, kind: &str, target: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM allowlist WHERE kind = ?1 AND lower(target) = lower(?2)",
            params![kind, target],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn is_allowlisted_pair(&self, kind: &str, target: &str, secondary: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM allowlist WHERE kind = ?1 AND lower(target) = lower(?2) AND lower(COALESCE(secondary_target, '')) = lower(?3)",
            params![kind, target, secondary],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn list_allowlist(&self) -> Result<Vec<AllowlistEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, target, secondary_target, note, created_at FROM allowlist ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AllowlistEntry {
                id: row.get(0)?,
                kind: row.get(1)?,
                target: row.get(2)?,
                secondary_target: row.get(3)?,
                note: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_allowlist(&self, id: i64) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM allowlist WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn has_baseline_app(&self, exe_path: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baseline_apps WHERE lower(exe_path) = lower(?1)",
            params![exe_path],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn record_baseline_connection(
        &self,
        exe_path: &str,
        remote_host: &str,
        remote_port: u16,
        protocol: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            r#"
            INSERT INTO baseline_connections (
                exe_path, remote_host, remote_port, protocol, first_seen, last_seen, hit_count
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 1)
            ON CONFLICT(exe_path, remote_host, remote_port, protocol) DO UPDATE SET
                last_seen = excluded.last_seen,
                hit_count = baseline_connections.hit_count + 1
            "#,
            params![exe_path, remote_host, remote_port, protocol, now],
        )?;
        Ok(())
    }

    pub fn has_any_baseline_connection(&self, exe_path: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baseline_connections WHERE lower(exe_path) = lower(?1)",
            params![exe_path],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn has_baseline_connection(
        &self,
        exe_path: &str,
        remote_host: &str,
        remote_port: u16,
    ) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baseline_connections WHERE lower(exe_path) = lower(?1) AND lower(remote_host) = lower(?2) AND remote_port = ?3",
            params![exe_path, remote_host, remote_port],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn update_alert_status(&self, id: i64, status: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE alerts SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        Ok(affected > 0)
    }

    pub fn update_alert_ai_verdict(
        &self,
        id: i64,
        ai_verdict_json: &str,
        severity: Option<&str>,
    ) -> Result<bool> {
        let affected = if let Some(sev) = severity {
            self.conn.execute(
                "UPDATE alerts SET ai_verdict_json = ?1, severity = ?2 WHERE id = ?3",
                params![ai_verdict_json, sev, id],
            )?
        } else {
            self.conn.execute(
                "UPDATE alerts SET ai_verdict_json = ?1 WHERE id = ?2",
                params![ai_verdict_json, id],
            )?
        };
        Ok(affected > 0)
    }

    pub fn get_state(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM kv_state WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn set_state(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO kv_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let open_alerts: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE status = 'open'",
            [],
            |r| r.get(0),
        )?;
        let total_alerts: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
        let baseline_apps: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM baseline_apps", [], |r| r.get(0))?;
        let baseline_connections: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baseline_connections",
            [],
            |r| r.get(0),
        )?;
        let allowlist_entries: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM allowlist", [], |r| r.get(0))?;

        Ok(StoreStats {
            open_alerts,
            total_alerts,
            baseline_apps,
            baseline_connections,
            allowlist_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reads_alerts_baseline_and_allowlist() {
        let store = Store::open_in_memory().expect("in-memory store");

        let alert_id = store
            .insert_alert(&NewAlert {
                category: "process".to_string(),
                severity: "medium".to_string(),
                heuristic_score: 55,
                title: "Unsigned binary from Temp".to_string(),
                summary: "unknown.exe spawned from %TEMP%".to_string(),
                process_name: Some("unknown.exe".to_string()),
                process_path: Some(r"C:\Users\test\AppData\Local\Temp\unknown.exe".to_string()),
                pid: Some(4242),
                parent_name: Some("explorer.exe".to_string()),
                command_line: None,
                remote_addr: None,
                remote_domain: None,
                remote_port: None,
                heuristic_reasons: vec!["temp_path".to_string(), "unsigned".to_string()],
                ai_verdict_json: None,
            })
            .expect("insert alert");
        assert!(alert_id > 0);

        let recent = store.list_recent_alerts(10).expect("list alerts");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].heuristic_reasons.len(), 2);

        store
            .record_baseline_app(r"C:\Windows\System32\svchost.exe", Some(true), Some("Microsoft"))
            .expect("baseline app");
        store
            .add_allowlist("app_name", "code.exe", None, Some("VS Code"))
            .expect("allowlist");
        assert!(store.is_allowlisted("app_name", "CODE.EXE").expect("check"));

        let stats = store.stats().expect("stats");
        assert_eq!(stats.open_alerts, 1);
        assert_eq!(stats.baseline_apps, 1);
        assert_eq!(stats.allowlist_entries, 1);
    }
}
