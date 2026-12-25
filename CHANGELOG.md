# Changelog

All notable changes to RigLink will be documented in this file.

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
