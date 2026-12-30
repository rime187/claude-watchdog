#!/usr/bin/env bash
set -euo pipefail

INSTALL_AFTER=0
if [ "${1:-}" = "--install" ]; then
  INSTALL_AFTER=1
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RELEASE_DIR="$REPO_ROOT/target/release"
DIST_DIR="$REPO_ROOT/dist/claude-watchdog-linux"

cd "$REPO_ROOT"
cargo build --release --locked

# Clean staging directory completely so stale logs/alerts/state/baseline never leak into archives
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR" "$DIST_DIR/alerts" "$DIST_DIR/logs" "$DIST_DIR/state"

cp "$RELEASE_DIR/claude-watchdog-gui" "$DIST_DIR/claude-watchdog-gui"
cp "$RELEASE_DIR/claude-watchdog-daemon" "$DIST_DIR/claude-watchdog-daemon"
cp "$RELEASE_DIR/claude-watchdog" "$DIST_DIR/claude-watchdog"
chmod +x "$DIST_DIR/claude-watchdog-gui" "$DIST_DIR/claude-watchdog-daemon" "$DIST_DIR/claude-watchdog"

cp "$REPO_ROOT/config.json" "$DIST_DIR/config.json"
cp "$REPO_ROOT/scripts/linux/install-autostart.sh" "$DIST_DIR/install-autostart.sh"
cp "$REPO_ROOT/scripts/linux/uninstall-autostart.sh" "$DIST_DIR/uninstall-autostart.sh"
cp "$REPO_ROOT/README.md" "$DIST_DIR/README.md"
cp "$REPO_ROOT/LICENSE" "$DIST_DIR/LICENSE"
chmod +x "$DIST_DIR/install-autostart.sh" "$DIST_DIR/uninstall-autostart.sh"

# Generate crisp 256x256 PNG shield icon
ICON_PATH="$DIST_DIR/claude-watchdog.png"
"$DIST_DIR/claude-watchdog" generate-icon "$ICON_PATH" 256

# Detect host architecture for portable tar.gz archive naming
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH_TAG="x64" ;;
  aarch64|arm64) ARCH_TAG="arm64" ;;
  *) ARCH_TAG="$RAW_ARCH" ;;
esac
TAR_NAME="${ARCHIVE_NAME:-claude-watchdog-linux-${ARCH_TAG}.tar.gz}"
TAR_PATH="$REPO_ROOT/dist/$TAR_NAME"
rm -f "$TAR_PATH"
tar -czf "$TAR_PATH" -C "$REPO_ROOT/dist" "claude-watchdog-linux"

echo "Packaged Linux standalone app: $DIST_DIR"
echo "Created portable archive: $TAR_PATH"
if [ "$INSTALL_AFTER" -eq 1 ]; then
  "$DIST_DIR/install-autostart.sh"
else
  echo "Run '$DIST_DIR/install-autostart.sh' (or pass --install) to register desktop launcher and login auto-start."
fi
