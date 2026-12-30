#!/usr/bin/env bash
set -euo pipefail

xml_escape() {
  printf '%s' "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&apos;/g"
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_ROOT="$SCRIPT_DIR"
# Support running inside ClaudeWatchdog.app/Contents/MacOS or from repo root
if [ ! -f "$APP_ROOT/claude-watchdog-daemon" ] && [ -f "$APP_ROOT/../../target/release/claude-watchdog-daemon" ]; then
  APP_ROOT="$(cd "$APP_ROOT/../.." && pwd)"
fi

DAEMON_BIN="$APP_ROOT/claude-watchdog-daemon"
if [ ! -f "$DAEMON_BIN" ]; then
  DAEMON_BIN="$APP_ROOT/target/release/claude-watchdog-daemon"
fi
CLI_BIN="$APP_ROOT/claude-watchdog"
if [ ! -f "$CLI_BIN" ]; then
  CLI_BIN="$APP_ROOT/target/release/claude-watchdog"
fi
if [ ! -f "$DAEMON_BIN" ]; then
  echo "Error: claude-watchdog-daemon not found. Run 'cargo build --release --locked' first." >&2
  exit 1
fi

case "$DAEMON_BIN" in
  *.app/Contents/MacOS/*)
    WORK_DIR="$HOME/Library/Application Support/ClaudeWatchdog"
    mkdir -p "$WORK_DIR"
    if [ ! -f "$WORK_DIR/config.json" ] && [ -f "$APP_ROOT/config.json" ]; then
      cp "$APP_ROOT/config.json" "$WORK_DIR/config.json"
    fi
    ;;
  *)
    WORK_DIR="$APP_ROOT"
    ;;
esac

PLIST_DIR="$HOME/Library/LaunchAgents"
PLIST_PATH="$PLIST_DIR/io.github.claude-watchdog.app.plist"
LEGACY_PLIST_PATH="$PLIST_DIR/com.claude.watchdog.plist"
mkdir -p "$PLIST_DIR"

if [ -f "$LEGACY_PLIST_PATH" ]; then
  launchctl unload -w "$LEGACY_PLIST_PATH" 2>/dev/null || true
  rm -f "$LEGACY_PLIST_PATH"
fi
launchctl unload "$PLIST_PATH" 2>/dev/null || true
if [ -x "$CLI_BIN" ]; then
  CLAUDE_WATCHDOG_HOME="$WORK_DIR" "$CLI_BIN" stop >/dev/null 2>&1 || true
fi

ESCAPED_DAEMON_BIN="$(xml_escape "$DAEMON_BIN")"
ESCAPED_WORK_DIR="$(xml_escape "$WORK_DIR")"

cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.github.claude-watchdog.app</string>
  <key>ProgramArguments</key>
  <array>
    <string>$ESCAPED_DAEMON_BIN</string>
  </array>
  <key>WorkingDirectory</key>
  <string>$ESCAPED_WORK_DIR</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>CLAUDE_WATCHDOG_HOME</key>
    <string>$ESCAPED_WORK_DIR</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
</dict>
</plist>
EOF

launchctl load -w "$PLIST_PATH"
echo "Installed and started macOS LaunchAgent: $PLIST_PATH -> $DAEMON_BIN (home: $WORK_DIR)"
