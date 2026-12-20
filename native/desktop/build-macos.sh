#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export MACOSX_DEPLOYMENT_TARGET=15.0
export CARGO_PROFILE_DEV_DEBUG=0
cargo build --locked --lib -p cfw-tauri-shell
target="${CARGO_TARGET_DIR:-target}"
out="$target/native-dev/Clash for Mac.app/Contents"
mkdir -p "$out/MacOS" "$out/Resources"
cp apps/cfw-tauri-shell/icons/icon.icns "$out/Resources/"
python3 native/desktop/localize.py "$out/Resources/"
cp native/desktop/Info.plist "$out/"
extra=()
if [[ "${1:-}" == --verify-ui ]]; then
  extra=(-D DESKTOP_VALIDATION native/desktop/tests/MacValidation.swift)
fi
swiftc -swift-version 6 -target arm64-apple-macosx15.0 -warnings-as-errors -O -whole-module-optimization \
  -import-objc-header native/desktop/include/cfw.h native/desktop/macos/*.swift "${extra[@]}" \
  "$target/debug/libcfw_desktop.a" -framework SystemConfiguration -framework Security -framework CoreWLAN \
  -framework CoreLocation -framework ServiceManagement -framework Carbon -framework Network -framework SecurityInterface \
  -o "$out/MacOS/clash-for-mac"
if otool -L "$out/MacOS/clash-for-mac" | grep -E 'WebKit|WebView'; then
  echo 'unexpected browser dependency' >&2
  exit 1
fi
