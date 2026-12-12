use anyhow::{anyhow, bail, Context, Result};
use std::ffi::OsString;
use std::net::IpAddr;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, MAX_PATH};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "AI_Guard";

const PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "ai-guard.exe",
];

/// Opens Windows File Explorer highlighting the given file path.
pub fn open_file_location(path: &str) -> Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("registry:")
        || trimmed.starts_with("startup_folder:")
    {
        bail!("Path is not a local file on disk");
    }
    let p = Path::new(trimmed);
    if !p.exists() {
        bail!("File no longer exists on disk: {}", trimmed);
    }

    Command::new("explorer.exe")
        .arg(format!("/select,{}", trimmed))
        .spawn()
        .with_context(|| format!("failed to open Explorer for {}", trimmed))?;
    Ok(())
}

/// Manually terminates a process by PID with safety checks against critical Windows processes and PID reuse.
pub fn kill_process(pid: u32, expected_name: Option<&str>) -> Result<String> {
    if pid <= 4 {
        bail!("Refusing to terminate kernel/system PID {}", pid);
    }
    if pid == std::process::id() {
        bail!("Refusing to terminate AI Guard itself");
    }

    let live_name = query_live_process_name(pid)?;
    let live_lower = live_name.to_ascii_lowercase();

    if PROTECTED_PROCESSES.contains(&live_lower.as_str()) {
        bail!(
            "Refusing to terminate protected Windows process '{}'",
            live_name
        );
    }

    if let Some(expected) = expected_name {
        if !expected.is_empty() && !live_lower.eq_ignore_ascii_case(expected) {
            bail!(
                "PID {} is now '{}' instead of '{}' (PID was reused); aborted for safety",
                pid,
                live_name,
                expected
            );
        }
    }

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            bail!(
                "Could not open PID {} ({}) for termination (try running AI Guard as Administrator)",
                pid,
                live_name
            );
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        if ok == 0 {
            bail!("Windows failed to terminate PID {} ({})", pid, live_name);
        }
    }

    Ok(format!("Terminated {} (pid {})", live_name, pid))
}

fn query_live_process_name(pid: u32) -> Result<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            bail!("Process PID {} is not running or access is denied", pid);
        }
        let mut buf = vec![0u16; MAX_PATH as usize * 4];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);

        if ok == 0 || size == 0 {
            bail!("Unable to verify image name for PID {}", pid);
        }
        let full_path = OsString::from_wide(&buf[..size as usize])
            .to_string_lossy()
            .into_owned();
        let file_name = Path::new(&full_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&full_path)
            .to_string();
        Ok(file_name)
    }
}

/// Validates an external IP address and adds an outbound Windows Firewall block rule via `netsh`.
pub fn block_remote_ip(ip_str: &str) -> Result<String> {
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| anyhow!("Invalid IP address: '{}'", ip_str))?;

    if !is_safe_to_block(ip) {
        bail!(
            "Refusing to block local, loopback, or private network IP ({})",
            ip
        );
    }

    let rule_name = format!("AI_Guard_Block_{}", ip.to_string().replace(':', "_"));
    let output = Command::new("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={}", rule_name),
            "dir=out",
            "action=block",
            &format!("remoteip={}", ip),
            "profile=any",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("failed to execute netsh.exe")?;

    if output.status.success() {
        return Ok(format!(
            "Added Windows Firewall outbound block rule '{}' for {}",
            rule_name, ip
        ));
    }

    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if combined.to_ascii_lowercase().contains("elevation")
        || combined.to_ascii_lowercase().contains("administrator")
        || combined.to_ascii_lowercase().contains("access is denied")
    {
        bail!("Adding Windows Firewall rules requires Administrator privileges. Relaunch AI Guard as Administrator to block IPs.");
    }

    bail!("netsh failed: {}", combined.trim())
}

pub fn is_safe_to_block(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) != 0xfc00
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Checks if AI Guard is registered under HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
pub fn is_autostart_enabled() -> bool {
    let subkey: Vec<u16> = RUN_SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return false;
        }
        let mut size: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut size,
        );
        RegCloseKey(hkey);
        status == ERROR_SUCCESS && size > 0
    }
}

/// Enables or disables "Start with Windows" for the current user (no Admin required).
pub fn set_autostart(enabled: bool) -> Result<()> {
    let subkey: Vec<u16> = RUN_SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut hkey: HKEY = null_mut();
        let open_status =
            RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if open_status != ERROR_SUCCESS {
            bail!("Failed to open HKCU Run registry key (code {})", open_status);
        }

        let result = if enabled {
            let exe = std::env::current_exe().context("failed to determine ai-guard.exe path")?;
            let command = format!("\"{}\" --silent", exe.display());
            let data: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = (data.len() * 2) as u32;
            let status = RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                byte_len,
            );
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(anyhow!("RegSetValueExW failed (code {})", status))
            }
        } else {
            let status = RegDeleteValueW(hkey, val_name.as_ptr());
            // ERROR_FILE_NOT_FOUND (2) is fine when already disabled.
            if status == ERROR_SUCCESS || status == 2 {
                Ok(())
            } else {
                Err(anyhow!("RegDeleteValueW failed (code {})", status))
            }
        };

        RegCloseKey(hkey);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn refuses_blocking_private_or_loopback_ips() {
        assert!(!is_safe_to_block(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_safe_to_block(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))));
        assert!(!is_safe_to_block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_safe_to_block(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))));
    }

    #[test]
    fn refuses_killing_self_or_system_pids() {
        assert!(kill_process(0, None).is_err());
        assert!(kill_process(4, None).is_err());
        assert!(kill_process(std::process::id(), None).is_err());
    }
}
