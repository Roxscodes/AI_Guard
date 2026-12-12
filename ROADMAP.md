# AI Guard — Project Roadmap

A lightweight, 100% local, Rust-based Windows background monitor that watches processes, network connections, traffic routes, and startup persistence, flags suspicious behavior with fast local heuristics, and uses an on-demand local LLM (Ollama) to explain what is happening.

## Design Principles
- **Ultra-lightweight:** Single Rust binary (~5–20 MB RAM idle, <1% CPU), no Electron.
- **100% Local & Private:** No telemetry or cloud APIs; local Ollama model auto-unloads (`keep_alive`) when idle so it uses 0% GPU/RAM between alerts.
- **Observe-first:** Never auto-kills processes or auto-blocks traffic; user stays in control.
- **Low noise:** Baseline learning mode + one-click allowlisting to prevent alert fatigue.

---

## Phase 0 — Environment & Project Skeleton
- [x] Verify Rust toolchain (`rustc`, `cargo`) and Windows MSVC Build Tools.
- [x] Verify **Ollama** installation (`v0.40.21` installed; `qwen2.5:3b` configured, model pull ready for Phase 3).
- [x] Initialize Rust project in `e:\AI_Guard`.
- [x] Set up configuration loading (`config.toml`) and local SQLite database (`rusqlite`) for alerts, baseline records, and allowlist rules.

## Phase 1 — The Eyes (Collectors)
- [x] **Process Watcher:** Track new process spawns, PID, parent PID chain, executable path, command-line arguments, and Windows Authenticode signature status.
- [x] **Network Watcher:** Poll active TCP/UDP connections mapped to owning PID/executable (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and resolve domains via Windows DNS cache.
- [x] **Route Watcher:** Monitor the Windows routing table (`GetIpForwardTable2`) for unexpected new routes, interface changes, or default-gateway modifications.
- [x] **Persistence Watcher:** Monitor Windows Startup Registry keys (`Run` / `RunOnce`), Startup folders, and Scheduled Tasks for newly added entries.

## Phase 2 — The Filter (Baseline & Heuristics)
- [x] **Learning / Baseline Mode:** Quietly record normal applications and their typical destinations to reduce false positives.
- [x] **Fast Local Scoring Engine:** Assign suspicion scores for:
  - Executables running from `%TEMP%`, `%APPDATA%`, `Downloads`, or `C:\Users\Public`
  - Unsigned binaries making outbound connections
  - Suspicious parent → child process chains (e.g., browser or unknown binary spawning `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`, `certutil.exe`)
  - Suspicious command-line flags (`-EncodedCommand`, `-WindowStyle Hidden`, download cradles)
  - First-time outbound applications, unusual ports, raw-IP connections without DNS, and periodic beaconing patterns
  - Unexpected routing table or default-gateway changes
- [x] **Allowlist System:** Trust specific executables, paths, or `app → domain/IP` pairs.

## Phase 3 — The Brain (Local AI Analyst)
- [x] Integrate with local Ollama HTTP API (`http://127.0.0.1:11434`) using `keep_alive` auto-unload (CPU mode `num_gpu = 0` by default for 0 MB VRAM impact).
- [x] Trigger AI analysis only when events exceed the heuristic suspicion threshold (non-blocking background worker thread).
- [x] Enforce structured JSON output:
  - Risk level (`Low` / `Medium` / `High`)
  - Plain-English summary of what happened and why it was flagged
  - Suggested next action
- [x] Graceful fallback when Ollama is stopped (still record heuristic alert and allow on-demand `--analyze <id>` / dashboard re-analysis later).

## Phase 4 — The Interface (Tray + Local Dashboard)
- [x] **System Tray Icon:** Native Win32 shield tray icon (`Shell_NotifyIconW`) with Open Dashboard, Learning Mode toggle, Pause/Resume, and Quit.
- [x] **Windows Toast Notifications** (`NIF_INFO`) for Medium and High severity alerts (clicking opens the dashboard).
- [x] **Embedded Local Web Dashboard (`127.0.0.1:8787` via `tiny_http`):**
  - Alert feed with full process tree, network details, heuristic reasons, AI explanation, and `+ Simulate Alert` test button
  - Live active outbound connections, routing table, and startup/task inspectors
  - One-click **Analyze with AI**, **Trust / Allowlist**, and **Dismiss** actions
  - Allowlist & live Settings management

## Phase 5 — Polish & Optional Manual Controls
- [x] Optional manual-only actions on alert cards: **Open File Location**, **Kill Process** (with core Windows process & PID-reuse safeguards), **Block IP (Windows Firewall)**.
- [x] Optional **Start with Windows** toggle (`HKCU\...\Run` with `--silent` console-detach mode, available in both tray menu and dashboard).
- [x] Resource profiling & tuning: stripped LTO release binary is **3.19 MB**, **5.7 MB private RAM** (18.4 MB working set), **0.26% CPU**, and **0 MB VRAM** idle.
