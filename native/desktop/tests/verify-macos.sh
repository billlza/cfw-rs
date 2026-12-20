#!/bin/bash
# Real SwiftUI windows in a dedicated, unbundled development host.
set -euo pipefail
cd "$(dirname "$0")/../../.."
bash native/desktop/build-macos.sh --verify-ui
app="${CARGO_TARGET_DIR:-target}/native-dev/Clash for Mac.app"
if [[ -d "$app/Contents/Frameworks" || "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" != com.bill.clashformac.development ]]; then
  echo 'Validation expects a separate unbundled development application.' >&2
  exit 1
fi
out="$(mktemp -d "$PWD/target/native-validation.XXXXXX")"
mkdir "$out/home" "$out/screens"
HOME="$out/home" CFFIXED_USER_HOME="$out/home" CFW_CAPTURE_DIR="$out/screens" \
  "$app/Contents/MacOS/clash-for-mac" | tee "$out/result.log"
grep -Fx 'Rejected missing native bridge before initializing network services' "$out/result.log"
grep -Fx 'Navigation and restoration passed' "$out/result.log"
for page in general general-dark general-settings proxies profiles providers logs connections diagnostics rules settings feedback compact component-states; do
  test -s "$out/screens/$page.png"
done
echo "Captured native UI in $out/screens"
