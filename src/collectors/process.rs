use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{c_void, OsString};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::UNIX_EPOCH;
use tracing::debug;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Signed,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub parent_name: Option<String>,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
    pub signature: SignatureStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SigCacheKey {
    path: String,
    len: u64,
    modified_secs: u64,
}

pub struct ProcessWatcher {
    known: HashMap<u32, ProcessInfo>,
    sig_cache: HashMap<SigCacheKey, SignatureStatus>,
}

impl ProcessWatcher {
    pub fn new() -> Self {
        Self {
            known: HashMap::new(),
            sig_cache: HashMap::new(),
        }
    }

    pub fn poll_initial(&mut self) -> Vec<ProcessInfo> {
        let snapshot = self.enumerate_processes();
        self.known = snapshot.iter().map(|p| (p.pid, p.clone())).collect();
        snapshot
    }

    /// Returns `(newly_spawned, all_current)`.
    pub fn poll(&mut self) -> (Vec<ProcessInfo>, Vec<ProcessInfo>) {
        let current = self.enumerate_processes();
        let mut newly_spawned = Vec::new();

        for proc_info in &current {
            let is_new = match self.known.get(&proc_info.pid) {
                None => true,
                Some(prev) => prev.name != proc_info.name || prev.exe_path != proc_info.exe_path,
            };
            if is_new {
                newly_spawned.push(proc_info.clone());
            }
        }

        self.known = current.iter().map(|p| (p.pid, p.clone())).collect();
        (newly_spawned, current)
    }

    #[allow(dead_code)]
    pub fn current_processes(&self) -> Vec<ProcessInfo> {
        self.known.values().cloned().collect()
    }

    fn enumerate_processes(&mut self) -> Vec<ProcessInfo> {
        let raw = enumerate_raw_processes();
        let name_by_pid: HashMap<u32, String> =
            raw.iter().map(|r| (r.pid, r.name.clone())).collect();

        let mut out = Vec::with_capacity(raw.len());
        for entry in raw {
            // Reuse cached metadata for already-known PIDs with the same process name.
            if let Some(existing) = self.known.get(&entry.pid) {
                if existing.name == entry.name && existing.parent_pid == entry.parent_pid {
                    out.push(existing.clone());
                    continue;
                }
            }

            let parent_name = name_by_pid.get(&entry.parent_pid).cloned();
            let (exe_path, command_line) = query_process_details(entry.pid);
            let signature = match exe_path.as_deref() {
                Some(path) => self.check_signature_cached(path),
                None => SignatureStatus::Unknown,
            };

            out.push(ProcessInfo {
                pid: entry.pid,
                parent_pid: entry.parent_pid,
                name: entry.name,
                parent_name,
                exe_path,
                command_line,
                signature,
            });
        }

        out
    }

    fn check_signature_cached(&mut self, exe_path: &str) -> SignatureStatus {
        let meta = match fs::metadata(exe_path) {
            Ok(m) => m,
            Err(_) => return SignatureStatus::Unknown,
        };
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let key = SigCacheKey {
            path: exe_path.to_ascii_lowercase(),
            len: meta.len(),
            modified_secs,
        };

        if let Some(&cached) = self.sig_cache.get(&key) {
            return cached;
        }

        let status = verify_authenticode_signature(Path::new(exe_path));
        if self.sig_cache.len() > 2048 {
            self.sig_cache.clear();
        }
        self.sig_cache.insert(key, status);
        status
    }
}

struct RawProcessEntry {
    pid: u32,
    parent_pid: u32,
    name: String,
}

fn enumerate_raw_processes() -> Vec<RawProcessEntry> {
    let mut results = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return results;
        }

        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..len])
                    .to_string_lossy()
                    .into_owned();

                results.push(RawProcessEntry {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                });

                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
    }
    results
}

fn query_process_details(pid: u32) -> (Option<String>, Option<String>) {
    if pid == 0 || pid == 4 {
        return (None, None);
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return (None, None);
        }

        let exe_path = query_image_path(handle);
        let command_line = query_command_line(handle);

        CloseHandle(handle);
        (exe_path, command_line)
    }
}

unsafe fn query_image_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; MAX_PATH as usize * 4];
    let mut size = buf.len() as u32;
    let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
    if ok == 0 || size == 0 {
        return None;
    }
    let path = OsString::from_wide(&buf[..size as usize])
        .to_string_lossy()
        .into_owned();
    Some(path)
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_BUFFER_OVERFLOW: i32 = 0x80000005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC0000023u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

unsafe fn query_command_line(handle: HANDLE) -> Option<String> {
    let ntdll_wide: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    let module = GetModuleHandleW(ntdll_wide.as_ptr());
    if module.is_null() {
        return None;
    }

    let proc_addr = GetProcAddress(module, b"NtQueryInformationProcess\0".as_ptr())?;
    let nt_query: NtQueryInformationProcessFn = std::mem::transmute(proc_addr);

    let mut needed: u32 = 0;
    let mut buf = vec![0u8; 512];
    let mut status = nt_query(
        handle,
        PROCESS_COMMAND_LINE_INFORMATION,
        buf.as_mut_ptr() as *mut c_void,
        buf.len() as u32,
        &mut needed,
    );

    if (status == STATUS_BUFFER_OVERFLOW
        || status == STATUS_BUFFER_TOO_SMALL
        || status == STATUS_INFO_LENGTH_MISMATCH)
        && needed > buf.len() as u32
        && needed <= 65_536
    {
        buf.resize(needed as usize, 0);
        status = nt_query(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut needed,
        );
    }

    if status < 0 || buf.len() < size_of::<UnicodeString>() {
        return None;
    }

    let ustr = &*(buf.as_ptr() as *const UnicodeString);
    if ustr.length == 0 || ustr.buffer.is_null() {
        return None;
    }

    let wide_len = (ustr.length / 2) as usize;
    let slice = std::slice::from_raw_parts(ustr.buffer, wide_len);
    let cmd = OsString::from_wide(slice)
        .to_string_lossy()
        .trim()
        .to_string();
    if cmd.is_empty() {
        None
    } else {
        Some(cmd)
    }
}

/// Checks Windows Authenticode signature offline (no revocation network call).
pub fn verify_authenticode_signature(path: &Path) -> SignatureStatus {
    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = zeroed();
        file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();

        let mut trust_data: WINTRUST_DATA = zeroed();
        trust_data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        trust_data.dwUIChoice = WTD_UI_NONE;
        trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust_data.dwUnionChoice = WTD_CHOICE_FILE;
        trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
        trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        trust_data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };

        let mut action_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        );

        // Release WinVerifyTrust state handle.
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        );

        const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
        const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
        const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;

        match status {
            0 => SignatureStatus::Signed,
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                SignatureStatus::Unsigned
            }
            other => {
                debug!(path = %path.display(), status = format_args!("0x{:08X}", other as u32), "signature verification returned non-zero");
                SignatureStatus::Invalid
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_live_processes_including_self() {
        let mut watcher = ProcessWatcher::new();
        let procs = watcher.poll_initial();
        assert!(!procs.is_empty());

        let my_pid = std::process::id();
        let me = procs
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current process should be present");
        assert!(me.exe_path.is_some());
    }
}
