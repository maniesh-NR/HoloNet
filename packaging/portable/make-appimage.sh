#!/usr/bin/env bash
# Build a portable AppImage (all current Linux Mint variants: 20/21/22).
set -euo pipefail
cd "$(dirname "$0")/../../engine"
cargo build --release -p holonetd -p holonetctl
APP=dist/HoloNet.AppDir
mkdir -p "$APP/usr/bin" "$APP/usr/share/icons/hicolor/256x256/apps"
cp target/release/holonetd target/release/holonetctl "$APP/usr/bin/"
cat > "$APP/usr/bin/holonet-launcher" <<LAUNCHER
#!/bin/sh
DIR="\$(dirname "\$(readlink -f "\$0")")"
"\$DIR/holonetd" &
exec "\$DIR/holonetctl" "\$@"
LAUNCHER
chmod +x "$APP/usr/bin/holonet-launcher"
cat > "$APP/holonet.desktop" <<DESKTOP
[Desktop Entry]
Name=HoloNet
Exec=holonet-launcher
Icon=holonet
Type=Application
Categories=Network;
DESKTOP
touch "$APP/usr/share/icons/hicolor/256x256/apps/holonet.png"
# appimagetool if available; otherwise ship the AppDir
if command -v appimagetool >/dev/null 2>&1; then
  appimagetool "$APP" HoloNet-x86_64.AppImage
  echo "[appimage] built HoloNet-x86_64.AppImage"
else
  echo "[appimage] appimagetool not found — AppDir staged at $APP"
fi
