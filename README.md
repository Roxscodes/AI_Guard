# AI Guard

A lightweight, 100% local, Rust-based Windows background monitor that watches processes, outbound network traffic, routing table changes, and startup persistence — flagging suspicious activity with fast local heuristics and explaining alerts in plain English using a local Ollama LLM (`qwen2.5:3b`) that auto-unloads when idle.

## Features
- **Zero-bloat Rust binary:** Native Win32 APIs, bundled SQLite, embedded dark-mode web dashboard (`127.0.0.1:8787`), native system tray shield icon & Windows toast notifications.
- **4 Live Collectors:**
  - **Processes:** PID, parent process chain, full executable path, command-line arguments (`NtQueryInformationProcess`), and offline cached Authenticode signatures (`WinVerifyTrust`).
  - **Network + DNS:** Active IPv4/IPv6 TCP & UDP sockets mapped to owning PID/process (`GetExtendedTcpTable` / `GetExtendedUdpTable`) + zero-packet Windows DNS cache resolution.
  - **Routing Table:** Monitors `GetIpForwardTable2` for unexpected new routes and default-gateway changes.
  - **Startup Persistence:** Watches `HKCU`/`HKLM` `Run` & `RunOnce` keys, Startup folders, and non-Windows Scheduled Tasks.
- **Fast Local Filter (0% AI cost):** Baseline learning mode, one-click allowlisting, suspicious path/parent-child/cmdline scoring, unusual port & raw-IP detection, and periodic beaconing detection.
- **On-Demand Local AI Analyst:** Connects to local Ollama (`http://127.0.0.1:11434`) only when an event crosses the suspicion threshold, runs in CPU-only mode (`num_gpu = 0`) by default for **0 MB VRAM impact**, and auto-unloads (`keep_alive = "2m"`).
- **Manual-Only Defense Controls:** Never auto-kills or auto-blocks. From the dashboard, you can manually **Open File Location**, **Kill Process** (with core Windows process & PID-reuse safeguards), or **Block IP** via Windows Firewall (requires Admin).

## Quick Start

### Option 1 — Pre-Built Binary (Releases)
Download `ai-guard.exe` from the **Releases** tab (or copy it from `target\release\ai-guard.exe` after building) and double-click it:
- Starts silently with **no terminal window** and places the green shield icon in your Windows system tray.
- Opens the local dashboard automatically at `http://127.0.0.1:8787` (if AI Guard is already running, double-clicking just opens the existing dashboard).
- **Left-click** the tray shield anytime to open the dashboard.
- **Right-click** the tray icon to toggle **Learning Mode**, **Pause/Resume**, **Start with Windows**, or **Quit**.
- Click **`+ Simulate Alert`** in the dashboard header to test Windows notifications, local AI triage, Trust/Allowlist, and Dismiss!

### Option 2 — Build from Source (Windows)
Requires [Rust](https://rustup.rs/) (MSVC toolchain) and [Ollama](https://ollama.com/) (`ollama pull qwen2.5:3b`):
```powershell
cargo build --release
.\target\release\ai-guard.exe
```

### Useful CLI Flags
| Flag | Description |
| :--- | :--- |
| `--open` | Start AI Guard in the system tray and immediately open the dashboard in your browser |
| `--silent` | Detach console window on startup (used automatically by **Start with Windows**) |
| `--headless` | Run collectors + local web dashboard without a system tray icon |
| `--snapshot` | Print a one-time snapshot of processes, outbound connections, routes, and persistence |
| `--alerts` | Print recent alerts stored in SQLite |
| `--allow <kind> <target> [note]` | Add an allowlist rule (`app_name`, `app_path`, `domain`, `ip`, `persistence`) |
| `--test-ai` | Run a live self-test against your local Ollama model |
| `--analyze <alert_id>` | Re-run local AI triage on a saved alert by ID |

## Configuration (`config.toml`)
- `general.learning_mode` — Quietly learns normal apps & destinations during the initial window (`learning_duration_minutes = 60`).
- `heuristics.ai_threshold_score` — Minimum score (`40`) before waking up the local LLM.
- `ai.model` — Local Ollama model (`qwen2.5:3b`).
- `ai.keep_alive` — How long Ollama keeps the model loaded after an alert (`"2m"`, or `"0"` for immediate unload).
- `ai.num_gpu` — `0` for CPU-only (zero GPU/VRAM impact while gaming/working); `-1` for auto GPU offload.
- `dashboard.bind_addr` — Local-only web UI address (`127.0.0.1:8787`).

## Credits
Built in collaboration with **Antigravity** (Google DeepMind).
