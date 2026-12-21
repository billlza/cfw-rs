#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export MACOSX_DEPLOYMENT_TARGET=15.0
export CARGO_PROFILE_DEV_DEBUG=0
target="${CARGO_TARGET_DIR:-target}"
variant=native-dev
sources=(native/desktop/macos/*.swift)
case "$#" in
  0) ;;
  1)
    if [[ "$1" != --verify-ui ]]; then
      echo 'usage: build-macos.sh [--verify-ui]' >&2
      exit 64
    fi
    variant=native-ui-validation
    sources+=(-D DESKTOP_VALIDATION native/desktop/tests/MacValidation.swift)
    ;;
  *) echo 'usage: build-macos.sh [--verify-ui]' >&2; exit 64 ;;
esac
cargo build --locked --lib -p cfw-tauri-shell
out="$target/$variant/Clash for Mac.app/Contents"
mkdir -p "$out/MacOS" "$out/Resources"
cp apps/cfw-tauri-shell/icons/icon.icns "$out/Resources/"
for service in Claude ChatGPT Anthropic Cloudflare; do
  cp "native/desktop/service-icons/$service.png" "$out/Resources/Service-$service.png"
done
python3 native/desktop/localize.py "$out/Resources/"
cp native/desktop/Info.plist "$out/"
swiftc -swift-version 6 -target arm64-apple-macosx15.0 -warnings-as-errors -Xlinker -fatal_warnings -O -whole-module-optimization \
  -import-objc-header native/desktop/include/cfw.h "${sources[@]}" \
  "$target/debug/libcfw_desktop.a" -framework SystemConfiguration -framework Security -framework CoreWLAN \
  -framework CoreLocation -framework ServiceManagement -framework Carbon -framework Network -framework SecurityInterface \
  -o "$out/MacOS/clash-for-mac"
if otool -L "$out/MacOS/clash-for-mac" | grep -E 'WebKit|WebView'; then
  echo 'unexpected browser dependency' >&2
  exit 1
fi
