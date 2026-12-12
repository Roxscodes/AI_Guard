use crate::actions;
use crate::state::AppState;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{info, warn};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR,
    NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK,
    NOTIFYICONDATAW, NOTIFYICONDATAW_0,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, PostMessageW,
    PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON,
    MF_CHECKED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SW_SHOWNORMAL, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP,
    WNDCLASSW,
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const WM_TRAY_NOTIFY: u32 = WM_APP + 2;
const WM_TRAY_QUIT: u32 = WM_APP + 3;

const ID_OPEN_DASHBOARD: usize = 1001;
const ID_TOGGLE_LEARNING: usize = 1002;
const ID_TOGGLE_PAUSE: usize = 1003;
const ID_TOGGLE_AUTOSTART: usize = 1004;
const ID_QUIT: usize = 1005;

const TRAY_ICON_ID: u32 = 1;

struct PendingNotification {
    title: String,
    body: String,
    severity: String,
}

static GLOBAL_STATE: OnceLock<Arc<AppState>> = OnceLock::new();
static PENDING_NOTIFS: OnceLock<Mutex<Vec<PendingNotification>>> = OnceLock::new();

#[derive(Clone)]
pub struct TrayHandle {
    hwnd_raw: isize,
}

impl TrayHandle {
    pub fn show_notification(&self, title: &str, body: &str, severity: &str) {
        let queue = PENDING_NOTIFS.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = queue.lock() {
            if guard.len() < 16 {
                guard.push(PendingNotification {
                    title: title.to_string(),
                    body: body.to_string(),
                    severity: severity.to_string(),
                });
            }
        }
        unsafe {
            PostMessageW(self.hwnd_raw as HWND, WM_TRAY_NOTIFY, 0, 0);
        }
    }

    pub fn request_quit(&self) {
        unsafe {
            PostMessageW(self.hwnd_raw as HWND, WM_TRAY_QUIT, 0, 0);
        }
    }
}

/// Runs the native Win32 system tray icon message loop on the current thread.
pub fn run_tray_loop(state: Arc<AppState>) {
    let _ = GLOBAL_STATE.set(Arc::clone(&state));
    let _ = PENDING_NOTIFS.get_or_init(|| Mutex::new(Vec::new()));

    unsafe {
        let hinstance = GetModuleHandleW(null());
        let class_name: Vec<u16> = "AIGuardTrayWindowClass\0".encode_utf16().collect();

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }

        let icon = create_shield_icon();
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = icon;
        write_wide_fixed(&mut nid.szTip, "AI Guard — Local Security Monitor");

        Shell_NotifyIconW(NIM_ADD, &nid);

        if let Ok(mut guard) = state.tray.lock() {
            *guard = Some(TrayHandle {
                hwnd_raw: hwnd as isize,
            });
        }

        info!(
            dashboard = %state.dashboard_url(),
            "System tray icon active (right-click for menu, left-click to open dashboard)"
        );

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Clean up tray icon & resources on exit so no ghost icon lingers.
        let mut del_nid: NOTIFYICONDATAW = zeroed();
        del_nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        del_nid.hWnd = hwnd;
        del_nid.uID = TRAY_ICON_ID;
        Shell_NotifyIconW(NIM_DELETE, &del_nid);

        if !icon.is_null() {
            DestroyIcon(icon);
        }
        DestroyWindow(hwnd);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let event = (lparam & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK => {
                    if let Some(state) = GLOBAL_STATE.get() {
                        open_url(&state.dashboard_url());
                    }
                }
                WM_RBUTTONUP => {
                    show_context_menu(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_TRAY_NOTIFY => {
            flush_notifications(hwnd);
            0
        }
        WM_TRAY_QUIT => {
            PostQuitMessage(0);
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xFFFF;
            if let Some(state) = GLOBAL_STATE.get() {
                match cmd {
                    ID_OPEN_DASHBOARD => open_url(&state.dashboard_url()),
                    ID_TOGGLE_LEARNING => {
                        let next = !state.is_learning();
                        state.set_learning(next);
                        info!(learning_mode = next, "Toggled learning mode from tray");
                    }
                    ID_TOGGLE_PAUSE => {
                        let next = !state.is_paused();
                        state.set_paused(next);
                        info!(paused = next, "Toggled monitoring pause from tray");
                    }
                    ID_TOGGLE_AUTOSTART => {
                        let next = !actions::is_autostart_enabled();
                        match actions::set_autostart(next) {
                            Ok(()) => info!(autostart = next, "Toggled Start with Windows from tray"),
                            Err(err) => warn!(error = %err, "Failed to toggle Start with Windows"),
                        }
                    }
                    ID_QUIT => {
                        state.stop();
                        PostQuitMessage(0);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Some(state) = GLOBAL_STATE.get() else {
        return;
    };
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }

    let open_label: Vec<u16> = "Open Dashboard\0".encode_utf16().collect();
    let learning_label: Vec<u16> = "Learning Mode\0".encode_utf16().collect();
    let pause_label: Vec<u16> = if state.is_paused() {
        "Resume Monitoring\0".encode_utf16().collect()
    } else {
        "Pause Monitoring\0".encode_utf16().collect()
    };
    let autostart_label: Vec<u16> = "Start with Windows\0".encode_utf16().collect();
    let quit_label: Vec<u16> = "Quit AI Guard\0".encode_utf16().collect();

    AppendMenuW(menu, MF_STRING, ID_OPEN_DASHBOARD, open_label.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, null());

    let learning_flags = MF_STRING
        | if state.is_learning() {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
    AppendMenuW(menu, learning_flags, ID_TOGGLE_LEARNING, learning_label.as_ptr());
    AppendMenuW(menu, MF_STRING, ID_TOGGLE_PAUSE, pause_label.as_ptr());

    let autostart_flags = MF_STRING
        | if actions::is_autostart_enabled() {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
    AppendMenuW(menu, autostart_flags, ID_TOGGLE_AUTOSTART, autostart_label.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, null());
    AppendMenuW(menu, MF_STRING, ID_QUIT, quit_label.as_ptr());

    let mut pt: POINT = zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        null(),
    );
    DestroyMenu(menu);
}

unsafe fn flush_notifications(hwnd: HWND) {
    let Some(queue) = PENDING_NOTIFS.get() else {
        return;
    };
    let latest = {
        let Ok(mut guard) = queue.lock() else {
            return;
        };
        let last = guard.pop();
        guard.clear();
        last
    };

    let Some(notif) = latest else {
        return;
    };

    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_INFO;
    nid.Anonymous = NOTIFYICONDATAW_0 { uTimeout: 8000 };
    nid.dwInfoFlags = match notif.severity.as_str() {
        "high" => NIIF_ERROR,
        "medium" => NIIF_WARNING,
        _ => NIIF_INFO,
    };
    write_wide_fixed(&mut nid.szInfoTitle, &notif.title);
    write_wide_fixed(&mut nid.szInfo, &notif.body);

    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

pub fn open_url(url: &str) {
    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        ShellExecuteW(
            null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

fn write_wide_fixed(buf: &mut [u16], text: &str) {
    buf.fill(0);
    let max_chars = buf.len().saturating_sub(1);
    for (i, ch) in text.encode_utf16().take(max_chars).enumerate() {
        buf[i] = ch;
    }
}

/// Draws a crisp 16x16 emerald shield icon in memory so the single `.exe` needs no external assets.
unsafe fn create_shield_icon() -> HICON {
    const W: usize = 16;
    const H: usize = 16;
    // BGRA pixels (32-bit)
    let mut color = vec![0u8; W * H * 4];
    let mut mask = vec![0xFFu8; (W / 8) * H];

    for y in 0..H {
        for x in 0..W {
            let dx = (x as f32 - 7.5).abs();
            let inside = if y <= 1 {
                false
            } else if y <= 8 {
                dx <= 5.6
            } else {
                let taper = ((y - 8) as f32) * 0.85;
                dx <= (5.6 - taper).max(0.0)
            };

            if inside {
                let border = y == 2
                    || (y <= 8 && dx >= 4.4)
                    || (y > 8 && dx >= (4.4 - ((y - 8) as f32) * 0.85).max(0.0));
                let idx = (y * W + x) * 4;
                if border {
                    // Bright emerald border (#34D399 -> BGRA)
                    color[idx] = 0x99;
                    color[idx + 1] = 0xD3;
                    color[idx + 2] = 0x34;
                    color[idx + 3] = 0xFF;
                } else {
                    // Deep teal shield fill (#0F766E -> BGRA)
                    color[idx] = 0x6E;
                    color[idx + 1] = 0x76;
                    color[idx + 2] = 0x0F;
                    color[idx + 3] = 0xFF;
                }
                let mask_idx = y * (W / 8) + (x / 8);
                mask[mask_idx] &= !(1 << (7 - (x % 8)));
            }
        }
    }

    CreateIcon(
        null_mut(),
        W as i32,
        H as i32,
        1,
        32,
        mask.as_ptr(),
        color.as_ptr(),
    )
}
