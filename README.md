# RigLink

[![CI](https://github.com/firstfaca/RigLink/actions/workflows/ci.yml/badge.svg)](https://github.com/firstfaca/RigLink/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/firstfaca/RigLink)](https://github.com/firstfaca/RigLink/releases)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows&logoColor=white)](#quick-start-windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

A lightweight, single-file, portable Windows remote workstation and MCP bridge built for AI coding agents.

Drop the exact same `riglink.exe` onto your desktop GPU workstation (e.g. Windows 11 with an RTX 4070 Ti 12 GB) and your thin-and-light laptop running an AI Agent (Antigravity, Cursor, Claude Desktop, Windsurf). After one-time pairing and TLS leaf-certificate SHA-256 pinning, your AI controls the remote Windows machine directly over standard `stdio` MCP — browsing and editing files, streaming binary transfers, discovering Python/Conda/uv toolchains, executing UTF-8 commands, and queuing long GPU training jobs under a 3-tier VRAM lock.

No cloud accounts, no built-in public relays, no external runtimes — everything stays strictly local, encrypted end-to-end, and under your control.

![RigLink English Interface (Devices & Multi-Workstation Control)](assets/preview-en.png)

---

## Architecture

![RigLink Architecture](assets/architecture-en.png)

---

## Highlights

### Native Desktop Experience, Bilingual UI & Auto-Updates
- **Compact Native Windows 11 Window & Multi-Workstation Devices Tab**: Zero console flash (`-H=windowsgui`), Per-Monitor V2 HiDPI scaling, dedicated **Devices** tab with live RTT badges and **per-workstation Enable/Disable pill switches** (instantly gating UI target selectors and MCP access without erasing credentials), lightweight per-tab workstation selectors across **Workstation**, **Transfer**, and **Link**, and a clean single-column **Settings** page with warm pill toggles (independent **Launch on Sign-In** `HKCU\Run`, **Auto-Start Host on Launch**, **Minimize to System Tray**, and **Follow System / 简体中文 / English** language selector).
- **Resumable Dual-Pane File Transfer (Multi-Target Parallel)**: Direct P2P streaming with per-target parallel workers (upload/download to multiple workstations simultaneously), **Pause / Resume / Retry** (offset-based chunked resume + SHA-256 verification), right-click context menu with two-step modal confirmation (**Windows Recycle Bin** for local deletes, target-labeled policy-guarded remote delete & rename), column sorting, live search filter, conflict policies (`Overwrite` / `Skip` / `Auto-Rename`), drag-and-drop across panes, and sliding-window byte speeds (`GB/s` → `MB/s` → `KB/s` → `B/s`).
- **Bilingual UI (`Follow System` / `English` / `简体中文`) & SHA-256 Auto-Updates**: Instant language switching in Settings plus rate-limit-free GitHub Releases updates (`release-manifest.json`) with automatic Windows System Proxy support, zero-popup silent installer upgrades (even while `riglink.exe mcp` is running), and atomic portable swaps.

### Dual-Stack Networking, Speedtest & Zero-Trust Pinning
- **IPv4 + Global Campus IPv6 Racing & Bidirectional Speedtest**: Automatically listens on dual-stack TCP, races candidate endpoints in parallel with automatic endpoint promotion, and includes **Link Check** diagnostics with Min/Avg/P95 RTT, **Jitter**, packet loss, **zero-disk in-memory upload/download speedtest**, cross-subnet warnings, and proxy/TUN interference detection.
- **Strict Cryptographic Pinning & Host Audit**: Generates an ECDSA P-256 certificate (`identity.pem`) on first launch, pairs with a 6-digit single-use code (10-min TTL, 5-attempt lockout), enforces leaf certificate SHA-256 pinning (`VerifyPeerCertificate`) + hashed 256-bit Bearer tokens, and provides **temporary per-device Pause/Resume** plus a bounded **Host Security Audit Log (`audit.jsonl`)**.
- **Zero Built-In Public Relays**: `allow_public_relay` is permanently enforced to `false`. Works purely over LAN/campus IPv6, or with your own optional self-hosted `coord/` signaling server / blind relay.

### Built for Windows & Single/Multi-GPU Workstations
- **Zero-Race Process Tree Reaping**: Spawns commands via `CREATE_SUSPENDED` → `AssignProcessToJobObject` → `ResumeThread` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `taskkill /T /F` fallback, all subprocesses hidden with `CREATE_NO_WINDOW`) so PyTorch DataLoader trees are cleanly terminated on timeout/cancel/exit, followed by post-kill GPU VRAM re-sampling.
- **Per-GPU 3-Tier VRAM Scheduler & Live CPU Telemetry**: `exclusive` / `shared` / `cpu_only` admission locked independently per NVIDIA GPU (`gpu_index` optional, auto-picks the GPU with the most free VRAM and injects `CUDA_VISIBLE_DEVICES`), UUID-mapped per-card CUDA process tracking + 4-second `nvidia-smi` timeout/backoff + 0 MB WDDM process folding, zero-subprocess Win32 `GetSystemTimes` live CPU %, `idempotency_key` deduplication, and optional `wait_s` (0–10s) fast-feedback capture.
- **Context-Efficient MCP & NTFS Hardening**: Compact JSON MCP responses, zero-subprocess Conda Python version detection (`conda-meta/python-*.json`), 25% head + 75% tail UTF-8-safe log truncation, raw binary streaming `fs_transfer` with HTTP Trailer SHA-256 verification and 4-worker parallel directory transfers, and strict NTFS boundary checks (`allowed_roots` defaults to empty `[]`).

---

## Screenshots

### Simplified Chinese Interface (Instant Switch)
![RigLink Simplified Chinese Interface](assets/preview-zh.png)

### Remote Workstation Telemetry, GPU VRAM & Async Job Queue
![RigLink Workstation GPU and Async Jobs](assets/preview-workstation.png)

### Dual-Pane File Transfer (Multi-Target Parallel Streaming, Zero Relay)
![RigLink Dual-Pane File Transfer](assets/preview-transfer.png)

### Compact Single-Column Settings & Security Policy
![RigLink Settings and Host Policy](assets/preview-settings.png)

---

## Quick Start (Windows)

Download either Windows release package from the [Releases](https://github.com/firstfaca/RigLink/releases) page (no Python, Node.js, or Docker required):

- **Installer (`RigLink-x.x.x-setup.exe`, recommended for daily desktop use)**
  - Guided Windows installer with custom install directory, Start Menu & optional Desktop shortcuts, optional launch at Windows startup, and clean uninstaller.
  - Your configuration, TLS identity, pairing tokens, and job logs (`config.json`, `peer.json`, `identity.pem`, `devices.json`, `ui-prefs.json`, `jobs/`) are **never deleted during upgrades or uninstalls**.
  - Built-in **auto & manual update checks** against GitHub Releases with strict SHA-256 verification.
- **Portable (`RigLink-x.x.x-portable.exe`)**
  - Drop it into any folder (or USB drive) and double-click to launch directly — never writes to `%AppData%` or the Windows Registry.
  - Supports SHA-256 verified atomic in-place self-updates right from the app.
  - All state lives strictly alongside the executable:

```text
your-riglink-folder/
├─ riglink.exe
├─ config.json          # Host settings (auto-created with empty allowed_roots: [])
├─ identity.pem         # Host ECDSA P-256 TLS certificate & private key
├─ devices.json         # Paired controller records (SHA-256 token hashes & suspend state)
├─ peer.json            # Active workstation pinned endpoint, fingerprint & Bearer token (used by MCP/CLI)
├─ peers.json           # Saved multi-workstation book with custom aliases
├─ audit.jsonl          # Bounded host security audit log
├─ ui-prefs.json        # Bilingual language, close-to-tray, autostart & conflict preferences
├─ jobs/<job_id>/       # Async job metadata (meta.json) & full output.log
├─ .riglink_bak/        # Automatic single-step backups before file overwrites
└─ .webview2/           # Portable WebView2 runtime cache
```

### Pairing in 30 Seconds
1. **Desktop (Host)**: Double-click `riglink.exe` → click **Start Host** → configure allowed directories under **Security & Settings** (or enable `full_host`) → click **Copy Invite Ticket** (`riglink://pair?...`). Closing the window hides RigLink to the system tray while hosting remains active.
2. **Laptop (Controller)**: Paste the `riglink://...` ticket → click **Pair & Self-Check**.
3. **Connect Your AI Agent**: Open **MCP Setup** → click **Copy JSON** and paste into Antigravity, Cursor, Windsurf, or Claude Desktop:

```json
{
  "mcpServers": {
    "riglink": {
      "command": "C:\\Tools\\RigLink\\riglink.exe",
      "args": [
        "mcp"
      ]
    }
  }
}
```

### Headless CLI Subcommands

All headless commands remain 100% supported alongside the desktop window:

```powershell
.\riglink.exe serve            # Run desktop host headlessly
.\riglink.exe pair             # Interactive pairing + automatic end-to-end self-check
.\riglink.exe status --smoke   # Diagnose path, RTT/loss, proxy/TUN, TLS pin, GPU & smoke test
.\riglink.exe print-mcp        # Print ready-to-paste mcpServers JSON
.\riglink.exe update --apply   # Check GitHub Releases and apply SHA-256 verified update
.\riglink.exe --version        # Print current version
```

---

## 14 MCP Tools (Single-MCP Multi-Workstation Concurrent Control)

Every tool below (except `peers_list`) accepts an optional `target` (`alias` | `host_name` | `device_id`) so your AI Agent can inspect and operate multiple paired workstations concurrently through a single `riglink` MCP entry — omitting `target` routes to the active default workstation, while wildcard broadcasts (`*`/`all`) and ambiguous names are safely rejected.

| Category | Tool | Summary |
|---|---|---|
| Multi-Rig | `peers_list` | List all paired workstations in `peers.json` (aliases, active default, short cert fingerprints, endpoints); set `probe=true` to check live online status & RTT concurrently |
| Host & GPU | `host_info` | Live CPU % (`cpu_percent`), RAM/disks, `user_home`/`desktop_dir`/`base_dir`, per-GPU NVIDIA VRAM & UUID-mapped CUDA processes (0 MB WDDM folded), and cached Python/Conda (with zero-subprocess Python versions)/venv/uv/Git/Node/FFmpeg discovery |
| Filesystem | `fs_list` | Compact noise-filtered directory listing (`depth` 1–4, `glob`, `include_hidden`); skips `.git`, `node_modules`, `__pycache__`, `.venv`, `.riglink_bak` by default |
| Filesystem | `fs_read` | Line-numbered text read (`start_line`/`end_line`) with truncation flags and binary rejection |
| Filesystem | `fs_write` | Atomic text write preserving UTF-8 BOM & CRLF/LF with `.riglink_bak/` single-step backup |
| Filesystem | `fs_edit` | Unified atomic single (`old_text`/`new_text`) or multi-hunk (`edits[]`) exact replacement with overlap rejection, BOM & line-ending preservation, and `.riglink_bak/` backup |
| Filesystem | `fs_search` | Fast recursive text/regex search skipping noise dirs, >2 MB files, and weight/binary extensions (`.pt`, `.safetensors`, `.onnx`, etc.) |
| Filesystem | `fs_manage` | `mkdir`, `move`, `copy`, `delete` (`recursive` optional; on Windows `delete` safely moves items to the remote Windows Recycle Bin) |
| Transfer | `fs_transfer` | Raw binary HTTP streaming `upload`/`download` with end-to-end SHA-256 verification (HTTP Trailer on download), auto-reconnect, and 4-worker parallel directory sync (zero base64 in MCP context) |
| Execution | `exec_cmd` | Stateless short commands (`powershell`/`cmd`, optional `conda_env`, up to 120s) under zero-race Job Object with 25%/75% cleaned output |
| Async Jobs | `job_start` | Queue long compute/GPU jobs (`exclusive`/`shared`/`cpu_only`, optional `gpu_index` with auto `CUDA_VISIBLE_DEVICES`, `required_vram_mb`, `conda_env`, `idempotency_key`, optional `wait_s` 0–10s) |
| Async Jobs | `job_status` | Query one job or list recent jobs with state machine, exit code, elapsed time, and `waiting_gpu` blocker details |
| Async Jobs | `job_logs` | Cleaned log viewer with `mode` (`tail`/`head`/`range`), `lines`, `offset_line`, `limit_lines` |
| Async Jobs | `job_kill` | Cancel queued job or terminate full process tree via Job Object and return freshly sampled free GPU VRAM |

---

## Security & OS Isolation

See [SECURITY.md](SECURITY.md) for the full cryptographic architecture and threat model.

- `fs_*` tools strictly enforce `access_mode` (`scoped` with empty `allowed_roots: []` by default, or opt-in `full_host` with pre- and post-`EvalSymlinks` protection for critical Windows system paths).
- When `enable_shell: true`, `exec_cmd` and `job_start` inherit the OS privileges of the Windows user running Host Mode. For strict isolation from personal files, run Host Mode under a dedicated Windows Standard User (`riglink-agent`).
- **Campus Firewall & Proxy/TUN Tip**: Allow inbound TCP `8787` / UDP `8788` on the desktop if needed, and add local/campus IPv4 & IPv6 CIDRs to your VPN/TUN bypass (`DIRECT`) rules.

---

## Optional Private `Coord` Signaling & Self-Hosted Relay

For dynamic campus DHCP or cross-network setups, deploy the included private `coord/` service (enforces `X-Coord-Secret`; never stores Bearer tokens, commands, files, or logs):

```bash
docker build -f coord/Dockerfile -t riglink-coord .
docker run -d --name riglink-coord --restart unless-stopped \
  -p 8790:8790 \
  -e COORD_SECRET="replace-with-strong-random-secret" \
  -e COORD_ENABLE_RELAY=false \
  riglink-coord
```

A minimal Cloudflare Worker variant for dynamic address sync is also included in [`coord/cloudflare-worker.js`](coord/cloudflare-worker.js).

---

## Build & Release

Requires Go 1.22+ (and [Inno Setup 6](https://jrsoftware.org/isinfo.php) if building `setup.exe` locally; pre-installed on GitHub Actions `windows-latest`):

```powershell
# Run go vet, full test suite, package Portable + Installer + Coord, and generate SHA256SUMS.txt & release-manifest.json
.\scripts\build.ps1 -Version v0.3.5

# Or run tests / build riglink.exe directly
go test -count=1 ./...
go build -trimpath -ldflags="-s -w -H=windowsgui" -o riglink.exe .
```

GitHub Actions workflows are preconfigured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/release.yml`](.github/workflows/release.yml) — pushing any `v*` tag automatically builds and publishes `RigLink-x.x.x-setup.exe`, `RigLink-x.x.x-portable.exe`, `riglink-coord-*`, `release-manifest.json`, and `SHA256SUMS.txt`.

---

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Licensed under the [MIT License](LICENSE)
