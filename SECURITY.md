# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |
| < 0.1.0 | No        |

## Security Architecture & Boundaries

Claude Watchdog is a **strictly local, non-intrusive** auditing and runtime monitoring utility for Claude Desktop across Windows, macOS, and Linux:

- **Zero Telemetry & Offline Background Daemon**: The resident background daemon (`claude-watchdog-daemon`) makes zero outbound network connections (not even reverse-DNS `PTR` lookups), installs no TLS root certificates or MITM proxies, and transmits no baseline, log, or alert data off your device.
- **Manual-Only Update Check (No Silent Auto-Update)**: `claude-watchdog-daemon` never performs background update polling or self-updates. Version checks (`claude-watchdog check-update` and the GUI **“检查更新”** button) are strictly user-initiated, perform a single read-only HTTPS query against the official GitHub Releases API, validate release URLs against `https://github.com/rime187/claude-watchdog/`, and never download, overwrite, or execute binaries automatically.
- **Local-Only Artifact Storage**: Baselines (`baseline.json`), runtime logs (`logs/watchdog.log`), daemon state (`state/daemon.pid`), and alert reports (`alerts/*.md`, `alerts/*.json`) stay on your local disk (`baseline.json` and runtime directories are excluded via `.gitignore`).
- **Process Termination Precaution (`autoKillOnCritical`)**: By default (`"autoKillOnCritical": true` in `config.json`), confirmed `CRITICAL` detections immediately terminate verified Claude Desktop processes (never Claude Code CLI). Because abrupt termination can interrupt unsaved chat drafts or active local MCP tool sessions, users who prefer alert-only operation can set `"autoKillOnCritical": false` in `config.json` (or via the GUI **策略与设置** tab) or run `claude-watchdog scan --dry-run`.

## Reporting a Vulnerability

If you discover a security vulnerability in Claude Watchdog (for example: command/script injection in platform notification bridges, memory exhaustion or path traversal in ASAR archive parsing, unsafe PID/process matching, or privilege/autostart weaknesses):

1. **Do not open a public GitHub issue** with exploit details before a fix is released.
2. Report the issue privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Report a vulnerability` in this repository).
3. Include affected OS/version, reproduction steps or proof-of-concept input (e.g., synthetic `.asar` / log payload), and impact assessment.

Maintainers aim to acknowledge reports within **72 hours** and publish a coordinated patch and advisory once verified.
