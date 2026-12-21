#!/bin/bash
# Real SwiftUI windows in a dedicated, unbundled development host.
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Exercise the regular compiler invocation too. The default Bash on macOS
# treats an expansion of an empty optional-arguments array as unbound.
bash native/desktop/build-macos.sh
regular="${CARGO_TARGET_DIR:-target}/native-dev/Clash for Mac.app/Contents/MacOS/clash-for-mac"
before="$(shasum -a 256 "$regular")"
bash native/desktop/build-macos.sh --verify-ui
[[ "$before" == "$(shasum -a 256 "$regular")" ]]
app="${CARGO_TARGET_DIR:-target}/native-ui-validation/Clash for Mac.app"
if [[ -d "$app/Contents/Frameworks" || "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" != com.bill.clashformac.development ]]; then
  echo 'Validation expects a separate unbundled development application.' >&2
  exit 1
fi
for service in Claude ChatGPT Anthropic Cloudflare; do
  for contents in "${regular%/MacOS/*}" "$app/Contents"; do
    cmp "native/desktop/service-icons/$service.png" "$contents/Resources/Service-$service.png"
  done
done
out="$(mktemp -d "$PWD/target/native-validation.XXXXXX")"
mkdir "$out/home" "$out/screens"
check_admission() {
  expected=$1
  message=$2
  shift 2
  result=0
  HOME="$out/home" CFFIXED_USER_HOME="$out/home" "$regular" "$@" >"$out/args.log" 2>&1 || result=$?
  test "$result" -eq "$expected"
  grep -F "$message" "$out/args.log"
}
check_admission 64 'canonical transaction identifier' --finish-update-v1 invalid
check_admission 78 'must run from the installed application' --finish-update-v1 83e63d5a-83dd-4bbc-a0c4-7bf0dfcd7331
check_admission 64 'startup argument admission failed' --service-maintenance-v2 invalid
HOME="$out/home" CFFIXED_USER_HOME="$out/home" CFW_CAPTURE_DIR="$out/screens" \
  "$app/Contents/MacOS/clash-for-mac" | tee "$out/result.log"
grep -Fx 'Rendered all four bundled service icons' "$out/result.log"
grep -Fx 'Rejected missing native bridge before initializing network services' "$out/result.log"
grep -Fx 'Maintenance challenge, recovery routing and receipt expiry passed' "$out/result.log"
grep -Fx 'Partial UDP, complete, changed and unavailable HTTPS comparisons passed' "$out/result.log"
grep -Fx 'Six navigation shortcuts, overview and unavailable-network controls passed' "$out/result.log"
grep -Fx 'Dropped file admission, update progress and routing freshness passed' "$out/result.log"
grep -Fx 'Automation edits and revision round trip passed' "$out/result.log"
grep -Fx 'Native expression search, connection ordering and process filtering passed' "$out/result.log"
grep -Fx 'Session filters and connection cleanup binding passed' "$out/result.log"
grep -Fx 'Navigation and restoration passed' "$out/result.log"
grep -Fx 'Mounted proxy picker survived group replacement and page changes' "$out/result.log"
for page in general general-dark general-settings proxies profiles providers logs connections diagnostics diagnostics-light rules settings feedback compact component-states; do
  test -s "$out/screens/$page.png"
  grep -Eq "^Checked native view tree $page [1-9][0-9]*$" "$out/result.log"
done
echo "Captured native UI in $out/screens"
