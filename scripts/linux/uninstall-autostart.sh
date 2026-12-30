#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_ROOT="$SCRIPT_DIR"
if [ ! -f "$APP_ROOT/claude-watchdog" ] && [ -f "$APP_ROOT/../../target/release/claude-watchdog" ]; then
  APP_ROOT="$(cd "$APP_ROOT/../.." && pwd)"
fi

CLI_BIN="$APP_ROOT/claude-watchdog"
if [ ! -f "$CLI_BIN" ]; then
  CLI_BIN="$APP_ROOT/target/release/claude-watchdog"
fi

UNIT_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/claude-watchdog.service"
AUTO_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/claude-watchdog-daemon.desktop"
DESKTOP_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/applications/claude-watchdog.desktop"

if command -v systemctl >/dev/null 2>&1 && [ -f "$UNIT_FILE" ]; then
  systemctl --user disable --now claude-watchdog.service 2>/dev/null || true
  rm -f "$UNIT_FILE"
  systemctl --user daemon-reload 2>/dev/null || true
  echo "Removed systemd user service: $UNIT_FILE"
fi
if [ -f "$AUTO_FILE" ]; then
  rm -f "$AUTO_FILE"
  echo "Removed XDG autostart entry: $AUTO_FILE"
fi
if [ -f "$DESKTOP_FILE" ]; then
  rm -f "$DESKTOP_FILE"
  echo "Removed desktop launcher: $DESKTOP_FILE"
fi

if [ -x "$CLI_BIN" ]; then
  CLAUDE_WATCHDOG_HOME="$APP_ROOT" "$CLI_BIN" stop >/dev/null 2>&1 || true
fi
pkill -x "claude-watchdog-daemon" 2>/dev/null || true
echo "Claude Watchdog auto-start and launcher removed."
