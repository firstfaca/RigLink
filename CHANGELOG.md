# Changelog

All notable changes to RigLink will be documented in this file.

## [v0.3.6] - 2026-12-29

### Fixed
- **Defeat Proxy TUN Fake TCP SYN-ACKs (`EOF` / `context deadline exceeded` under Bettbox / Clash / Mihomo TUN)**:
  - Upgraded direct candidate probing in [dialer.go](internal/transport/dialer.go) from raw TCP connect to **pinned end-to-end TLS handshake verification** (measuring real TLS round-trip latency). Proxy TUN virtual TCP stacks (Wintun/gVisor) that locally ACK unreachable LAN IPv4 addresses in `<1 ms` before dropping or timing out the TLS handshake are now immediately rejected instead of beating real campus IPv6 direct paths.
  - Suppressed the synthetic `"riglink.peer"` TLS SNI extension in [tls.go](internal/security/tls.go) (RFC 6066 IP-literal `ServerName`) so proxy TUN SNI sniffers never mistake RigLink's logical HTTP URL host for an external domain.

## [v0.3.5] - 2026-12-28

### Added & Fixed
- **Windows Physical-NIC TUN Bypass Racing & Localized Smart Diagnostics**:
  - Added Winsock2 socket-level interface pinning (`IP_UNICAST_IF` / `IPV6_UNICAST_IF` + matching source IP in [bypass_windows.go](internal/transport/bypass_windows.go)) and dual-path racing in [dialer.go](internal/transport/dialer.go): when a global Fake-IP proxy TUN adapter (such as Bettbox / Clash / Mihomo Wintun) is active, RigLink races a direct physical-NIC path against the system default route, automatically bypassing TUN for full native LAN/campus throughput while still preserving intentional Tailscale/ZeroTier VPN routes.
  - Filtered proxy TUN, Fake-IP (`198.18.0.0/15`), and hypervisor virtual adapters out of host candidate announcements ([lan.go](internal/discovery/lan.go)).
  - Added real egress NIC detection (`DetectEgressInterface`), suppressed false-alarm TUN banners on healthy physical-NIC connections and the Connect home page ([server.go](internal/webui/server.go)), and localized all Link Check TUN/RTT/proxy warnings into Chinese and English ([app.js](internal/webui/static/app.js), [i18n.js](internal/webui/static/i18n.js)).
- **Single-Instance Desktop Guard & Tray Window Wake-Up**:
  - Added a per-`BaseDir` Windows named mutex and `RegisterWindowMessageW` activation path ([singleinstance_windows.go](internal/desktop/singleinstance_windows.go), [window_windows.go](internal/desktop/window_windows.go), [app.go](internal/cli/app.go)): double-clicking `riglink.exe` while already running in the system tray now restores and focuses the existing window instead of spawning a duplicate process and duplicate tray icon, while cleanly releasing the lock and tray icon before auto-update relaunch ([updates.go](internal/webui/updates.go)).
- **New File Transfer Directory Tree Popover & Show Hidden Toggle**:
  - Replaced the native `<select>` quick-jump dropdowns in the File Transfer tab with a warm custom floating directory tree popover featuring **Home / Drives** (or **Allowed Roots** in `scoped` mode) tabs, lazy-loaded expandable subfolders, and a **`Show hidden items`** (`显示隐藏项`) toggle synced across both the tree and file list ([index.html](internal/webui/static/index.html), [styles.css](internal/webui/static/styles.css), [app.js](internal/webui/static/app.js), [transfer.go](internal/webui/transfer.go), [hidden_windows.go](internal/fsops/hidden_windows.go)).

## [v0.3.4] - 2026-12-26

### Fixed & Improved
- **Windows ReadOnly Overwrite Support (`.git` Folders & Protected Objects)**:
  - Added `config.RenameOverwrite` ([config.go](internal/config/config.go)) and applied it across upload commits ([server.go](internal/server/server.go)), download commits ([client/transfer.go](internal/client/transfer.go)), atomic writes, and `fs_manage` move/copy ([fsops.go](internal/fsops/fsops.go)). When overwriting an existing Windows `ReadOnly` file (such as `.git/objects/*`), RigLink now clears the ReadOnly attribute and completes the atomic rename cleanly without `Access is denied`.
- **On-Demand File Transfer Conflict Prompt Modal**:
  - Removed the static conflict-policy dropdown from the File Transfer queue toolbar ([index.html](internal/webui/static/index.html), [app.js](internal/webui/static/app.js), [i18n.js](internal/webui/static/i18n.js)) and replaced it with a clean on-demand prompt dialog whenever sending items whose names already exist at the destination — allowing per-item or batch (`Apply to all files`) choice of **Skip**, **Overwrite**, or **Auto Rename**, backed by per-item conflict support in `/ui/api/transfers/start` ([webui/transfer.go](internal/webui/transfer.go)).
- **Upload Failure Audit Logging**:
  - Recorded failed upload errors (`ok: false` with detailed reason) in the host security audit log ([server.go](internal/server/server.go)) while keeping transfer queue rows clean and compact.

## [v0.3.3] - 2026-12-26

### Fixed & Improved
- **Windows WDDM GPU Compute Process Visibility**:
  - Under Windows 11 WDDM drivers where `nvidia-smi --query-compute-apps` reports `[N/A]` VRAM for active CUDA workloads, RigLink ([sysinfo.go](internal/sysinfo/sysinfo.go), [scheduler.go](internal/scheduler/scheduler.go), [app.js](internal/webui/static/app.js)) now filters only known Windows desktop/GUI/browser/overlay processes into `desktop_process_count`, keeping real training/inference processes (such as `python.exe`) visible in `host_info`, scheduler wait reasons, and Workstation GPU cards (`PID <n> · WDDM`).
- **Clean Resumable Upload `.part` Lifecycle**:
  - In-flight resumable `.riglink-up-*.part` files on Windows are marked hidden while transferring and restored to normal visibility before atomic rename commit ([hidden_windows.go](internal/server/hidden_windows.go), [server.go](internal/server/server.go)).
  - Cancelling an upload now immediately calls `DELETE /api/v1/fs/upload` ([transfer.go](internal/client/transfer.go), [webui/transfer.go](internal/webui/transfer.go)) to remove the remote `.part` file instead of leaving orphaned partial files on the remote Desktop, backed by automatic 24-hour stale `.part` cleanup on the host.
- **Zero-Pollution Centralized Edit/Write Backups**:
  - Host runtime now stores `fs_write` / `fs_edit` single-step rollback backups centrally under `<RigLink BaseDir>/backups/` ([paths.go](internal/paths/paths.go), [fsops.go](internal/fsops/fsops.go), [runtime.go](internal/server/runtime.go)) with a 50 MB total cap instead of dropping `.riglink_bak/` folders inside user Git repositories or Desktop directories.
- **Exact PowerShell Exit Codes & Safer Default `cwd`**:
  - PowerShell `exec_cmd` / `job_start` invocations ([engine.go](internal/execengine/engine.go)) now propagate exact native process exit codes (`$LASTEXITCODE`) while preserving cmdlet failure semantics and trailing comments, and default to `user_home` (instead of RigLink's install directory) when `cwd` is omitted in `full_host` mode.
- **Endpoint Bloat & Loopback Pruning + Host Version Telemetry**:
  - Capped per-prefix IPv6 SLAAC candidates ([lan.go](internal/discovery/lan.go)), prioritized live reachable endpoints ([dialer.go](internal/transport/dialer.go)), and normalized saved `peers.json` endpoints to at most 8 diverse entries while stripping extraneous `127.0.0.1` entries from remote peers ([peers.go](internal/config/peers.go), [client.go](internal/client/client.go)).
  - Added host `version` to `host_info` and `/api/v1/ping` (and Workstation UI subtitle) to make controller/host version checks immediate.

## [v0.3.2] - 2026-12-26

### Added
- **Unified Multi-Hunk Atomic `fs_edit` (`edits[]`)**:
  - Upgraded `fs_edit` ([fsops.go](internal/fsops/fsops.go), [server.go](internal/mcp/server.go)) to a single unified atomic path accepting either single `old_text`/`new_text` OR a multi-hunk `edits[]` array — validating every hunk against the original file content, rejecting overlaps or partial failures without touching disk, preserving UTF-8 BOM & CRLF/LF, and saving a single `.riglink_bak/` backup.
- **Safe Remote Windows Recycle Bin Deletion (`fs_manage` & File Transfer UI)**:
  - Upgraded remote `fs_manage(op="delete")` on Windows ([recycle_windows.go](internal/fsops/recycle_windows.go)) to always move files and folders safely into the remote host's **Windows Recycle Bin** (`SHFileOperationW` + `FOF_ALLOWUNDO`, with no permanent-delete flag exposed to AI agents to prevent accidental irreversible wipes).
  - Unified local and remote delete confirmation copy and context menus in the File Transfer tab ([i18n.js](internal/webui/static/i18n.js), [app.js](internal/webui/static/app.js)).
- **Self-Healing MCP Ergonomics**:
  - `fs_read` now returns an explicit self-healing hint when encountering remote images or PDFs (`call fs_transfer(direction="download") ... inspect with local read_file`), and MCP `initialize` `instructions` highlight multi-GPU `gpu_index`, batch `fs_edit`, non-interactive CLI flags, and streaming image inspection.

## [v0.3.1] - 2026-12-26

### Added
- **Multi-NVIDIA GPU Telemetry, Per-GPU Scheduling & `CUDA_VISIBLE_DEVICES` Isolation**:
  - Upgraded `nvidia-smi` probing ([sysinfo.go](internal/sysinfo/sysinfo.go)) to query `index,uuid,name,memory.used,memory.free,memory.total,utilization.gpu` and `gpu_uuid,pid,process_name,used_memory`, mapping every CUDA compute process and folded WDDM desktop process count to its exact NVIDIA GPU.
  - Added optional `gpu_index` parameter to `job_start` (REST, MCP, and Desktop UI) and upgraded the scheduler ([scheduler.go](internal/scheduler/scheduler.go)) to independent per-GPU locks (`exclusive` jobs on GPU 0 and GPU 1 now run in parallel), auto-picking the eligible GPU with the most free VRAM when omitted, automatically injecting `CUDA_VISIBLE_DEVICES=<gpu_index>`, and reporting the released GPU's free VRAM after `job_kill`.
- **Live Host CPU Utilization (`cpu_percent`)**:
  - Added zero-subprocess Win32 `GetSystemTimes` CPU utilization sampling ([sysinfo_windows.go](internal/sysinfo/sysinfo_windows.go)) exposed via `host_info` and displayed live on the Workstation page.
- **Redesigned Workstation Page**:
  - Rebuilt the **Workstation** tab into a crisp 3-band telemetry workspace: (1) **CPU Usage % + RAM + Storage & Collapsible Toolchains** strip, (2) adaptive **Multi-GPU Compute Grid** showing individual VRAM bars, utilization, and per-card CUDA processes for every NVIDIA GPU (with aggregate free VRAM summary on multi-GPU hosts), and (3) a cleaner 2-row **Async Job Queue** bar with an automatic GPU picker dropdown on multi-GPU hosts and `GPU N` tags on running/queued jobs.

## [v0.3.0] - 2026-12-26

### Added
- **Single-MCP Native Multi-Workstation Concurrent Control (14 MCP Tools)**:
  - Added hot-reloading `client.Pool` ([pool.go](internal/client/pool.go)) backed by `peers.json` (with automatic `peer.json` compatibility): maintains isolated pinned-TLS clients per paired workstation and automatically picks up newly paired, renamed, or switched workstations on disk without restarting your AI IDE or `riglink.exe mcp`.
  - Added `peers_list` MCP tool (optional `probe: true` for live concurrent online/RTT probing) and an optional `target` parameter (`alias` | `host_name` | `device_id`) across all 13 existing MCP tools so AI coding agents can operate multiple paired workstations concurrently through a single `mcpServers` entry.
  - Upgraded `stdio` MCP dispatch ([server.go](internal/mcp/server.go)) to bounded concurrent `tools/call` execution (up to 8 in-flight calls with mutex-protected `stdout` framing), strict ambiguity and wildcard (`*` / `all`) rejection for safety, and `_target`/`_target_id` response tagging when working across multiple workstations (preserving compact single-machine output when only one workstation is paired).
- **Single-Window Multi-Workstation Desktop UI, Devices Tab & Parallel Transfers**:
  - Added a dedicated **Devices** tab (`设备`) with warm multi-workstation cards, search & filters (`All` / `Enabled` / `Online`), default-star selection, live RTT status, and **per-workstation Enable/Disable pill switches** (`disabled` flag in `peers.json`) that dim paused devices and immediately gate both UI target dropdowns and MCP `client.Pool` access without erasing pairing credentials.
  - Simplified **Connect** into a clean, clutter-free Pairing + Local Host workspace (removing redundant hero/book strips) and removed the redundant top-bar `EN` button now that Display Language lives cleanly in Settings.
  - Added lightweight per-tab workstation selectors on the **Workstation**, **File Transfer**, and **Link Check** tabs (automatically listing enabled workstations and hiding when only 1 is enabled), allowing you to inspect GPU/jobs, browse files, or run link diagnostics on any enabled machine without changing the default workstation.
  - Upgraded the File Transfer queue ([transfer.go](internal/webui/transfer.go)) to per-target parallel workers so uploads/downloads to different workstations run simultaneously, with target badges on queue rows and target-labeled confirmation prompts before remote deletions.
  - Added silent non-blocking online/RTT probing on startup for enabled workstations.

### Changed
- **Redesigned Compact Single-Column Settings Page**:
  - Reorganized **Security & Settings** into a clean, centered single-column card flow with warm Morandi **pill toggle switches** across all boolean settings and instant auto-saving for desktop preferences (while keeping an explicit in-card **Save & Apply** button for `config.json` host policy).
  - Split startup preferences into two independent toggles: **Start RigLink on Windows Sign-In** (`launch_at_login`, HKCU Run) and **Start Local Host Service on Launch** (`autostart_host`), alongside a clean **Minimize to System Tray on Close** switch and **Follow System / 简体中文 / English** display language selector.
  - Auto-hides the `scoped` Allowed Roots editor when `full_host` is selected, and merges Host Security Audit Log & Host Runtime Logs into one compact segmented-tab card.
- **Link Check Button Clarity**: Renamed the 3rd Link Check action from **Check + Smoke Test** (`检测 + 冒烟测试`) to **Full Check** (`全面检测`) with an explanatory tooltip clarifying that it runs network checks plus an end-to-end read-only command and queue verification.

## [v0.2.2] - 2026-12-26

### Fixed
- **Zero-Popup Installer Upgrades While MCP or Tray Is Active**:
  - Handled `WM_QUERYENDSESSION` / `WM_ENDSESSION` in the Windows desktop window ([window_windows.go](internal/desktop/window_windows.go)) so installers and OS shutdown cleanly remove the system tray icon and exit without getting intercepted by minimize-to-tray.
  - Updated the Inno Setup installer ([riglink.iss](packaging/windows/riglink.iss)) and updater launch arguments ([updater.go](internal/updater/updater.go)) to disable Windows Restart Manager popups (`CloseApplications=no`), gracefully close open RigLink GUI windows, and atomically rename any still-locked `riglink.exe` (such as an active AI IDE `riglink.exe mcp` child process) to `riglink.old*.exe` before writing the new binary, then automatically relaunch RigLink after silent updates.
  - Startup cleanup now removes all leftover `riglink.old*.exe` files once old MCP sessions exit.

## [v0.2.1] - 2026-12-26

### Fixed
- **Automatic Windows System Proxy Support for Auto-Updates**: The built-in updater (`internal/updater/`) now automatically reads the Windows System Proxy (`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` — `ProxyEnable`, `ProxyServer`, `ProxyOverride`) when `HTTPS_PROXY`/`HTTP_PROXY` environment variables are not set, allowing one-click in-app GitHub Releases updates to work seamlessly behind local desktop proxies without affecting direct LAN/IPv6 workstation connections.

## [v0.2.0] - 2026-12-26

### Added
- **File Transfer Power-Ups (Right-Click Menu, Safe Delete, Resumable Pause/Resume & Byte-Unit Speed)**:
  - Custom warm-themed right-click context menu on both Local and Remote panes (`Send / Download`, `Rename`, `Copy Path`, `Reveal in Explorer` for local, and `Delete...`).
  - Safe two-step confirmation modal for deletion (default focus on **Cancel**): Local deletes move files/folders reversibly to the **Windows Recycle Bin** (`SHFileOperationW` + `FOF_ALLOWUNDO`, with drive-root & OS-directory guards); Remote deletes invoke `fs_manage(delete)` with explicit irreversible warnings.
  - Real offset-based **Pause / Resume / Retry** transfers (`Pause All` / `Resume All` + per-task controls): chunked resumable uploads (`upload_id` + `offset` + `final` with full-file SHA-256 verification), resumable offset downloads (`offset` + `X-Range-SHA256` trailer), directory completed-file skipping, and seamless backward fallback on v0.1.0 hosts.
  - Sliding-window instantaneous transfer speed formatted cleanly in pure byte units (`GB/s` → `MB/s` → `KB/s` → `B/s`), removing ambiguous `M/s`.
  - Transfer pane usability: clickable column sorting (Name / Modified / Type / Size), per-pane live filename filter, conflict policy selector (`Overwrite` / `Skip` / `Auto-Rename`), and drag-and-drop between Local and Remote panes.
- **Bidirectional Link Speedtest & Jitter Diagnostics**:
  - Zero-disk in-memory speedtest endpoints (`GET /api/v1/net/speedtest/download`, `POST /api/v1/net/speedtest/upload`) and **Speed Test** action on the Link Check tab reporting download/upload throughput (`GB/s`–`B/s`) plus Min / Avg / P95 RTT and Jitter (ms).
  - Multi-path route racing automatically promotes winning reachable endpoints and refreshes saved workstation endpoints on reconnect.
- **Desktop Residency & Multi-Workstation Management**:
  - Configurable **Close Window Behavior** in Settings: choose between **Minimize to System Tray** and **Exit Application Directly** (effective immediately without restart), plus bilingual tray menu.
  - Optional **Start at Windows Sign-In** toggle (`HKCU\...\Run`, no admin privileges needed) launching `riglink.exe ui --tray --autostart-host`.
  - **Saved Workstations Book (`peers.json`)**: store multiple paired workstations with custom aliases, live online probing, and one-click switching (automatically syncing `peer.json` for `riglink.exe mcp` and CLI).
- **Host Security Audit Log & Temporary Device Pause**:
  - Persistent bounded host audit log (`audit.jsonl`) recording pairing, file mutations, transfers, command/job execution, speedtests, and blocked access attempts, viewable & clearable in Settings.
  - Temporarily **Pause / Resume** individual paired clients (`devices.json` `suspended` flag → `403 device_suspended`) without revoking their credentials.

### Fixed
- Fixed Windows `cmd.exe` UTF-8 output on non-CJK Windows locales (e.g. en-US CP437 CI runners) by switching the headless console to CP 65001 before invoking a nested `cmd.exe /D /S /C` with strict outer-cmd metacharacter escaping.

## [v0.1.0] - 2026-12-25

### Added
- **Single-File Portable & Windows Installer Distribution**:
  - Single portable Windows x64 binary (`RigLink-0.1.0-portable.exe`) anchoring all state (`config.json`, `identity.pem`, `devices.json`, `peer.json`, `ui-prefs.json`, `jobs/`, `.webview2/`) strictly to the executable's directory without writing to `%AppData%` or Windows Registry.
  - Inno Setup 6 Windows Installer (`RigLink-0.1.0-setup.exe`) with custom icon (`packaging/windows/riglink.ico`), Start Menu / Desktop shortcuts, optional startup, and non-destructive upgrade/uninstall preserving all user config and keys.
  - Native Windows 11 light desktop window (WebView2, `-H=windowsgui` zero console flash, HiDPI Per-Monitor V2 scaling, Windows System Tray background hosting) + instant **English / 简体中文** bilingual UI switcher.
  - Full headless CLI compatibility (`serve`, `pair`, `status [--smoke]`, `mcp`, `print-mcp`, `update [--apply]`, `cli`, `ui --browser`, `--version`).
- **Built-In SHA-256 Verified Auto-Update Engine (`internal/updater/`)**:
  - Checks GitHub Releases `release-manifest.json` (rate-limit-free), auto-detects Installed vs. Portable mode, enforces strict GitHub HTTPS host allowlist and SHA-256 checksum verification, and performs either silent installer upgrades or atomic in-place portable binary swaps with one-click relaunch.
- **Networking & Security**:
  - Dual-stack IPv4 + Global Campus IPv6 listening and parallel endpoint racing.
  - ECDSA P-256 self-signed TLS identity with strict leaf SHA-256 fingerprint pinning (`VerifyPeerCertificate`).
  - One-time 6-digit pairing codes (10-min TTL, single-use, 5-attempt lockout) + one-click `riglink://pair?...` invite tickets.
  - Optional private `coord/` signaling server (Go + Dockerfile + Cloudflare Worker reference) and decoupled Stage-2 P2P UDP punch / self-hosted blind-forwarding Relay (`allow_public_relay` strictly `false`).
  - Link Check diagnostics with RTT/loss measurement, cross-subnet mismatch warnings, and local proxy/TUN interference detection.
- **13 Context-Optimized MCP Tools (`stdio` JSON-RPC 2.0)**:
  - `host_info`: Hardware/disk telemetry, `user_home`/`desktop_dir`/`base_dir`, `nvidia-smi` GPU VRAM with 4s timeout + backoff and WDDM 0 MB process folding, and cached Python/Conda (zero-subprocess Python versions via `conda-meta`)/venv/uv/Git/Node/FFmpeg discovery.
  - `fs_list`, `fs_read`, `fs_write`, `fs_edit`, `fs_search`, `fs_manage`: Compact MCP `fs_list` payloads, NTFS-hardened `scoped` (empty default `allowed_roots: []`) and `full_host` (pre- and post-`EvalSymlinks` OS path protection) modes, binary rejection, UTF-8 BOM & CRLF/LF preservation, atomic writes with `.riglink_bak/` single-step backups.
  - `fs_transfer`: Raw binary HTTP streaming upload/download with end-to-end SHA-256 verification (HTTP Trailer `X-Content-SHA256` on download), transient auto-reconnect, and 4-worker parallel directory transfers + dual-pane File Transfer UI tab.
  - `exec_cmd`: Stateless short commands with `conda_env` activation, UTF-8/GBK auto-decoding, zero-race `CREATE_SUSPENDED` + `CREATE_NO_WINDOW` Windows Job Object containment, and 25% head / 75% tail log truncation.
  - `job_start`, `job_status`, `job_logs`, `job_kill`: 3-tier single-GPU VRAM scheduler (`exclusive` / `shared` / `cpu_only`), `idempotency_key` deduplication, optional `wait_s` (0–10s) fast feedback, crash recovery, `tail`/`head`/`range` log paging, and post-kill GPU VRAM re-sampling.
