# Security Policy

RigLink bridges an AI Agent on a controller machine directly to a remote Windows GPU workstation. Because remote code and file access carry real security implications, RigLink enforces strict cryptographic and architectural defaults while remaining transparent about OS-level boundaries.

## Core Security Guarantees

1. **End-to-End TLS Leaf Certificate SHA-256 Pinning**
   - On first run, the host generates a local ECDSA P-256 certificate (`identity.pem`).
   - Every authenticated request enforces exact leaf certificate SHA-256 verification via `tls.Config.VerifyPeerCertificate`.
   - Even when using an optional self-hosted blind relay (`relay_url`), TLS terminates strictly at the desktop host — the relay never sees plaintext, Bearer tokens, commands, files, or logs.
2. **One-Time Pairing & Hashed Tokens**
   - Pairing uses a 6-digit CSPRNG one-time code (10-minute TTL, single-use burn, 5 consecutive wrong attempts trigger lockout and code invalidation).
   - Post-pairing authentication uses a 256-bit random Bearer token. The host persists only its SHA-256 hash in `devices.json` and verifies requests with `crypto/subtle.ConstantTimeCompare`.
3. **Zero Built-in Public Relays**
   - `allow_public_relay` is strictly enforced to `false`. RigLink never connects to third-party public relays.
4. **Local Web Console Hardening**
   - The embedded desktop UI binds strictly to `127.0.0.1`, injects a per-session 192-bit random `X-RigLink-UI-Token`, and rejects non-loopback `Origin` headers to prevent CSRF and DNS rebinding.
5. **Windows Path & NTFS Boundary Enforcement (`scoped` mode)**
   - In default `scoped` mode, `allowed_roots` defaults to empty `[]`.
   - Path validation is case-insensitive with separator boundary checks (`C:\Work` never matches `C:\Worker`), blocks unnormalized `..`, NTFS Alternate Data Streams (`:`), trailing spaces/dots, Windows reserved DOS device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), unsafe `\\?\` prefixes, and evaluates nearest existing ancestor symlinks/junctions via `EvalSymlinks`.

## Honest Threat-Model Boundary (Shell Execution)

`fs_*` tools strictly enforce `access_mode` and `allowed_roots`. However, when `enable_shell` is `true`, commands executed via `exec_cmd` and `job_start` run with the **Windows OS permissions of the user account running RigLink Host Mode**.

If you want to grant AI shell/GPU access while strictly isolating personal documents, browser profiles, or credentials:

1. Create a dedicated Windows Standard User (non-administrator) account, e.g. `riglink-agent`.
2. Grant NTFS modify permissions only to the workspace directories you want the agent to use.
3. Run RigLink Host Mode under that dedicated standard account.

## Never Commit Runtime Files

Never commit or share:
- `peer.json` (contains your controller Bearer token)
- `identity.pem` (contains your host TLS private key)
- `devices.json` / `config.json` (contains paired device records and optional `coord_secret`)

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories (do not open a public issue with exploit details before a fix is available).
