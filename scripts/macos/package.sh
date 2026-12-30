#!/usr/bin/env bash
set -euo pipefail

INSTALL_AFTER=0
if [ "${1:-}" = "--install" ]; then
  INSTALL_AFTER=1
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RELEASE_DIR="$REPO_ROOT/target/release"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/ClaudeWatchdog.app"
MACOS_DIR="$APP_BUNDLE/Contents/MacOS"
RES_DIR="$APP_BUNDLE/Contents/Resources"
ICONSET_DIR="$DIST_DIR/AppIcon.iconset"
DMG_STAGE_DIR="$DIST_DIR/dmg-staging"
DMG_PATH="$DIST_DIR/claude-watchdog-macos.dmg"

cd "$REPO_ROOT"

rm -rf "$APP_BUNDLE" "$ICONSET_DIR" "$DMG_STAGE_DIR" "$DMG_PATH"
mkdir -p "$MACOS_DIR" "$RES_DIR"

INSTALLED_TARGETS=""
if command -v rustup >/dev/null 2>&1; then
  INSTALLED_TARGETS="$(rustup target list --installed 2>/dev/null || true)"
fi

BINS=("claude-watchdog-gui" "claude-watchdog-daemon" "claude-watchdog")

if printf '%s\n' "$INSTALLED_TARGETS" | grep -qx "aarch64-apple-darwin" && \
   printf '%s\n' "$INSTALLED_TARGETS" | grep -qx "x86_64-apple-darwin" && \
   command -v lipo >/dev/null 2>&1; then
  echo "Building Universal2 macOS binaries (aarch64-apple-darwin + x86_64-apple-darwin)..."
  cargo build --release --locked --target aarch64-apple-darwin
  cargo build --release --locked --target x86_64-apple-darwin
  for bin in "${BINS[@]}"; do
    lipo -create \
      "$REPO_ROOT/target/aarch64-apple-darwin/release/$bin" \
      "$REPO_ROOT/target/x86_64-apple-darwin/release/$bin" \
      -output "$MACOS_DIR/$bin"
    chmod +x "$MACOS_DIR/$bin"
  done
else
  cargo build --release --locked
  for bin in "${BINS[@]}"; do
    cp "$RELEASE_DIR/$bin" "$MACOS_DIR/$bin"
    chmod +x "$MACOS_DIR/$bin"
  done
fi

# Bundle immutable default config template, autostart scripts, and open-source docs/license
cp "$REPO_ROOT/config.json" "$MACOS_DIR/config.json"
cp "$REPO_ROOT/scripts/macos/install-autostart.sh" "$MACOS_DIR/install-autostart.sh"
cp "$REPO_ROOT/scripts/macos/uninstall-autostart.sh" "$MACOS_DIR/uninstall-autostart.sh"
chmod +x "$MACOS_DIR/install-autostart.sh" "$MACOS_DIR/uninstall-autostart.sh"
cp "$REPO_ROOT/LICENSE" "$RES_DIR/LICENSE"
cp "$REPO_ROOT/README.md" "$RES_DIR/README.md"

# Generate PNG + .icns shield icon (using host-runnable binary inside MACOS_DIR)
mkdir -p "$ICONSET_DIR"
for sz in 16 32 64 128 256 512; do
  "$MACOS_DIR/claude-watchdog" generate-icon "$ICONSET_DIR/icon_${sz}x${sz}.png" "$sz" >/dev/null
done
cp "$ICONSET_DIR/icon_32x32.png" "$ICONSET_DIR/icon_16x16@2x.png"
cp "$ICONSET_DIR/icon_64x64.png" "$ICONSET_DIR/icon_32x32@2x.png"
cp "$ICONSET_DIR/icon_256x256.png" "$ICONSET_DIR/icon_128x128@2x.png"
cp "$ICONSET_DIR/icon_512x512.png" "$ICONSET_DIR/icon_256x256@2x.png"
if command -v iconutil >/dev/null 2>&1; then
  iconutil -c icns "$ICONSET_DIR" -o "$RES_DIR/AppIcon.icns"
fi
rm -rf "$ICONSET_DIR"

APP_VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
APP_VERSION="${APP_VERSION:-0.1.0}"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Claude Watchdog</string>
  <key>CFBundleDisplayName</key>
  <string>Claude Watchdog</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.claude-watchdog.app</string>
  <key>CFBundleVersion</key>
  <string>$APP_VERSION</string>
  <key>CFBundleShortVersionString</key>
  <string>$APP_VERSION</string>
  <key>CFBundleExecutable</key>
  <string>claude-watchdog-gui</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Ad-hoc sign the .app bundle so macOS Gatekeeper verifies bundle seal integrity
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_BUNDLE"
fi

# Build distributable DMG including ClaudeWatchdog.app, LICENSE, and README.md
if command -v hdiutil >/dev/null 2>&1; then
  mkdir -p "$DMG_STAGE_DIR"
  cp -R "$APP_BUNDLE" "$DMG_STAGE_DIR/ClaudeWatchdog.app"
  cp "$REPO_ROOT/LICENSE" "$DMG_STAGE_DIR/LICENSE"
  cp "$REPO_ROOT/README.md" "$DMG_STAGE_DIR/README.md"
  hdiutil create -volname "Claude Watchdog" -srcfolder "$DMG_STAGE_DIR" -ov -format UDZO "$DMG_PATH" >/dev/null
  rm -rf "$DMG_STAGE_DIR"
  echo "Created macOS DMG: $DMG_PATH"
fi

echo "Packaged macOS app bundle: $APP_BUNDLE"
if [ "$INSTALL_AFTER" -eq 1 ]; then
  "$MACOS_DIR/install-autostart.sh"
else
  echo "Run '$MACOS_DIR/install-autostart.sh' (or open the app -> 策略与设置) to enable login auto-start."
fi
