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

case "$SCRIPT_DIR" in
  *.app/Contents/MacOS|*.app/Contents/MacOS/*)
    WORK_DIR="$HOME/Library/Application Support/ClaudeWatchdog"
    ;;
  *)
    WORK_DIR="$APP_ROOT"
    ;;
esac

for plist in \
  "$HOME/Library/LaunchAgents/io.github.claude-watchdog.app.plist" \
  "$HOME/Library/LaunchAgents/com.claude.watchdog.plist"; do
  if [ -f "$plist" ]; then
    launchctl unload -w "$plist" 2>/dev/null || true
    rm -f "$plist"
    echo "Removed macOS LaunchAgent: $plist"
  fi
done

if [ -x "$CLI_BIN" ]; then
  CLAUDE_WATCHDOG_HOME="$WORK_DIR" "$CLI_BIN" stop >/dev/null 2>&1 || true
fi
pkill -x "claude-watchdog-daemon" 2>/dev/null || true
echo "Claude Watchdog auto-start removed."
