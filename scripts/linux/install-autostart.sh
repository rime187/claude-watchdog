#!/usr/bin/env bash
set -euo pipefail

systemd_quote() {
  local escaped
  escaped="$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
  printf '"%s"' "$escaped"
}

desktop_quote() {
  local escaped
  escaped="$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\$/\\$/g' -e 's/`/\\`/g')"
  printf '"%s"' "$escaped"
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_ROOT="$SCRIPT_DIR"
if [ ! -f "$APP_ROOT/claude-watchdog-daemon" ] && [ -f "$APP_ROOT/../../target/release/claude-watchdog-daemon" ]; then
  APP_ROOT="$(cd "$APP_ROOT/../.." && pwd)"
fi

DAEMON_BIN="$APP_ROOT/claude-watchdog-daemon"
if [ ! -f "$DAEMON_BIN" ]; then
  DAEMON_BIN="$APP_ROOT/target/release/claude-watchdog-daemon"
fi
GUI_BIN="$APP_ROOT/claude-watchdog-gui"
if [ ! -f "$GUI_BIN" ]; then
  GUI_BIN="$APP_ROOT/target/release/claude-watchdog-gui"
fi
CLI_BIN="$APP_ROOT/claude-watchdog"
if [ ! -f "$CLI_BIN" ]; then
  CLI_BIN="$APP_ROOT/target/release/claude-watchdog"
fi
if [ ! -f "$DAEMON_BIN" ]; then
  echo "Error: claude-watchdog-daemon not found. Run 'cargo build --release --locked' first." >&2
  exit 1
fi

if [ -x "$CLI_BIN" ]; then
  CLAUDE_WATCHDOG_HOME="$APP_ROOT" "$CLI_BIN" stop >/dev/null 2>&1 || true
fi

ICON_PATH="$APP_ROOT/claude-watchdog.png"
if [ ! -f "$ICON_PATH" ] && [ -x "$CLI_BIN" ]; then
  "$CLI_BIN" generate-icon "$ICON_PATH" 256 >/dev/null 2>&1 || true
fi

if [ -x "$GUI_BIN" ]; then
  APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  mkdir -p "$APPS_DIR"
  DESKTOP_FILE="$APPS_DIR/claude-watchdog.desktop"
  QUOTED_GUI_EXEC="$(desktop_quote "$GUI_BIN")"
  cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Claude Watchdog
Comment=Claude Desktop 反隐蔽监测本地哨兵
Exec=$QUOTED_GUI_EXEC
Path=$APP_ROOT
Icon=$ICON_PATH
Terminal=false
Categories=System;Security;Utility;
EOF
  echo "Installed desktop launcher: $DESKTOP_FILE"
fi

if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  UNIT_FILE="$UNIT_DIR/claude-watchdog.service"
  mkdir -p "$UNIT_DIR"
  SD_WORK_DIR="$(systemd_quote "$APP_ROOT")"
  SD_ENV="$(systemd_quote "CLAUDE_WATCHDOG_HOME=$APP_ROOT")"
  SD_EXEC="$(systemd_quote "$DAEMON_BIN")"
  cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Claude Watchdog Anti-Surveillance Daemon
After=graphical-session.target

[Service]
Type=simple
WorkingDirectory=$SD_WORK_DIR
Environment=$SD_ENV
ExecStart=$SD_EXEC
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now claude-watchdog.service
  echo "Installed and started systemd user service: $UNIT_FILE"
else
  AUTO_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
  AUTO_FILE="$AUTO_DIR/claude-watchdog-daemon.desktop"
  mkdir -p "$AUTO_DIR"
  QUOTED_ENV_ARG="$(desktop_quote "CLAUDE_WATCHDOG_HOME=$APP_ROOT")"
  QUOTED_DAEMON_EXEC="$(desktop_quote "$DAEMON_BIN")"
  cat > "$AUTO_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Claude Watchdog Daemon
Comment=Local anti-surveillance watchdog for Claude Desktop
Exec=/usr/bin/env $QUOTED_ENV_ARG $QUOTED_DAEMON_EXEC
Path=$APP_ROOT
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
  (
    cd "$APP_ROOT"
    CLAUDE_WATCHDOG_HOME="$APP_ROOT" nohup "$DAEMON_BIN" >/dev/null 2>&1 &
  )
  echo "Installed XDG autostart entry and started daemon: $AUTO_FILE"
fi
