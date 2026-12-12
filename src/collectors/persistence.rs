use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::UNIX_EPOCH;

const CREATE_NO_WINDOW: u32 = 0x08000000;

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub source: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PersistenceChange {
    Added {
        entry: PersistenceEntry,
    },
    Modified {
        before: PersistenceEntry,
        after: PersistenceEntry,
    },
    Removed {
        entry: PersistenceEntry,
    },
}

pub struct PersistenceWatcher {
    known: HashMap<(String, String), PersistenceEntry>,
}

impl PersistenceWatcher {
    pub fn new() -> Self {
        Self {
            known: HashMap::new(),
        }
    }

    pub fn poll_initial(&mut self) -> Vec<PersistenceEntry> {
        let entries = enumerate_persistence_entries();
        self.known = entries
            .iter()
            .map(|e| ((e.source.clone(), e.name.clone()), e.clone()))
            .collect();
        entries
    }

    pub fn poll(&mut self) -> Vec<PersistenceChange> {
        let current_vec = enumerate_persistence_entries();
        let current: HashMap<(String, String), PersistenceEntry> = current_vec
            .into_iter()
            .map(|e| ((e.source.clone(), e.name.clone()), e))
            .collect();

        let mut changes = Vec::new();
        for (key, after) in &current {
            match self.known.get(key) {
                None => changes.push(PersistenceChange::Added {
                    entry: after.clone(),
                }),
                Some(before) if before.value != after.value => {
                    changes.push(PersistenceChange::Modified {
                        before: before.clone(),
                        after: after.clone(),
                    });
                }
                _ => {}
            }
        }

        for (key, before) in &self.known {
            if !current.contains_key(key) {
                changes.push(PersistenceChange::Removed {
                    entry: before.clone(),
                });
            }
        }

        self.known = current;
        changes
    }

    #[allow(dead_code)]
    pub fn current_entries(&self) -> Vec<PersistenceEntry> {
        self.known.values().cloned().collect()
    }
}

pub fn enumerate_persistence_entries() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();

    let reg_targets: &[(HKEY, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "registry:HKCU\\Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "registry:HKCU\\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "registry:HKLM\\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "registry:HKLM\\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "registry:HKLM\\WOW6432\\Run",
        ),
    ];

    for (hive, subkey, label) in reg_targets {
        entries.extend(read_registry_run_key(*hive, subkey, label));
    }

    if let Ok(appdata) = env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        entries.extend(read_startup_folder(&dir, "startup_folder:user"));
    }
    if let Ok(programdata) = env::var("ProgramData") {
        let dir = PathBuf::from(programdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        entries.extend(read_startup_folder(&dir, "startup_folder:common"));
    }

    let before_tasks = entries.len();
    let tasks_dir = Path::new(r"C:\Windows\System32\Tasks");
    if tasks_dir.exists() {
        scan_scheduled_tasks_dir(tasks_dir, tasks_dir, &mut entries);
    }
    // Non-elevated accounts cannot read C:\Windows\System32\Tasks directly; fall back to schtasks.exe.
    if entries.len() == before_tasks {
        entries.extend(read_scheduled_tasks_cli());
    }

    entries
}

fn read_registry_run_key(hive: HKEY, subkey: &str, label: &str) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(hive, subkey_wide.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return entries;
        }

        let mut index: u32 = 0;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut value_type: u32 = 0;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;

            let status = RegEnumValueW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut value_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            index += 1;

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }

            let name = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .into_owned();

            let value = if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
                let u16_slice = std::slice::from_raw_parts(
                    data_buf.as_ptr() as *const u16,
                    (data_len as usize) / 2,
                );
                let trimmed_len = u16_slice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(u16_slice.len());
                OsString::from_wide(&u16_slice[..trimmed_len])
                    .to_string_lossy()
                    .into_owned()
            } else {
                format!("<type:{}, {} bytes>", value_type, data_len)
            };

            entries.push(PersistenceEntry {
                source: label.to_string(),
                name,
                value,
            });
        }

        RegCloseKey(hkey);
    }

    entries
}

fn read_startup_folder(dir: &Path, label: &str) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let Ok(read_dir) = fs::read_dir(dir) else {
        return entries;
    };

    for item in read_dir.flatten() {
        let path = item.path();
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        entries.push(PersistenceEntry {
            source: label.to_string(),
            name: file_name.to_string(),
            value: path.display().to_string(),
        });
    }

    entries
}

fn scan_scheduled_tasks_dir(root: &Path, dir: &Path, out: &mut Vec<PersistenceEntry>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };

    for item in read_dir.flatten() {
        let path = item.path();
        if path.is_dir() {
            scan_scheduled_tasks_dir(root, &path, out);
        } else if let Ok(meta) = item.metadata() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            out.push(PersistenceEntry {
                source: "scheduled_task".to_string(),
                name: rel,
                value: format!("size={};mtime={}", meta.len(), modified),
            });
        }
    }
}

fn read_scheduled_tasks_cli() -> Vec<PersistenceEntry> {
    let Ok(output) = Command::new("schtasks.exe")
        .args(["/Query", "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let cols = parse_csv_line(line);
        if cols.len() >= 3 {
            let name = cols[0].trim();
            let status = cols[2].trim();
            if name.is_empty() || name == "TaskName" {
                continue;
            }
            // Skip built-in Microsoft OS tasks to focus on user & third-party persistence.
            if name.starts_with(r"\Microsoft\Windows\") {
                continue;
            }
            entries.push(PersistenceEntry {
                source: "scheduled_task".to_string(),
                name: name.to_string(),
                value: format!("status={}", status),
            });
        }
    }
    entries
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    out.push(current);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_windows_persistence_entries() {
        let entries = enumerate_persistence_entries();
        assert!(!entries.is_empty(), "expected startup/task entries");
    }
}
