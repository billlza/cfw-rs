#!/bin/bash -p
# Compile the SwiftUI host under the existing candidate admission contract.
# There is no signing step here. Both callers verify the resulting bundle.
set -euo pipefail
unset CDPATH
umask 022
repo_root="$(cd "$(/usr/bin/dirname "${BASH_SOURCE[0]}")/.." && /bin/pwd -P)"
if [[ $# -ne 8 || "$1" != build || "$2" != --bundles || "$3" != app || "$4" != --ci ||
      "$5" != --features || "$7" != --config ||
      "$(/bin/pwd -P)" != "$repo_root/apps/cfw-tauri-shell" ||
      "${CARGO_HOME:-}" != /* || "${CARGO_NET_OFFLINE:-}" != true ||
      "${CARGO_TARGET_DIR:-}" != /* || "${CFW_NATIVE_PRODUCTS_OUTPUT:-}" != /* ||
      "${MACOSX_DEPLOYMENT_TARGET:-}" != 15.0 ||
      -n "${APPLE_SIGNING_IDENTITY+x}${APPLE_CERTIFICATE+x}${APPLE_CERTIFICATE_PASSWORD+x}" ]]; then
  echo "error: expected the isolated macOS host build contract" >&2
  exit 1
fi
cd "$repo_root"
# shellcheck source=scripts/release_python_launcher.sh
source "$repo_root/scripts/release_python_launcher.sh"
cfw_run_release_python_script "$repo_root" "$repo_root/scripts/assemble_native_host.py" check "$6" "$8"
cargo build --locked --offline --release --lib --features physical-release-evidence -p cfw-tauri-shell
archive="$CARGO_TARGET_DIR/release/libcfw_desktop.a"
[[ -f "$archive" && ! -L "$archive" ]] || { echo "error: missing desktop archive" >&2; exit 1; }
link=(-F "$CFW_NATIVE_PRODUCTS_OUTPUT" -Xlinker -needed_framework -Xlinker CFWNativeBridge)
if [[ "$6" == physical-release-evidence,native-ui ]]; then
  link+=(-Xlinker -needed_library -Xlinker "$CFW_NATIVE_PRODUCTS_OUTPUT/libCFMNativeDashboard.dylib")
fi
swiftc -swift-version 6 -target arm64-apple-macosx15.0 -warnings-as-errors -Xlinker -fatal_warnings -O -whole-module-optimization \
  -import-objc-header native/desktop/include/cfw.h native/desktop/macos/*.swift \
  "$archive" "${link[@]}" -Xlinker -rpath -Xlinker @executable_path/../Frameworks \
  -framework SystemConfiguration -framework Security -framework CoreWLAN -framework CoreLocation \
  -framework ServiceManagement -framework Carbon -framework Network -framework SecurityInterface \
  -o "$CARGO_TARGET_DIR/release/clash-for-mac"
cfw_run_release_python_script "$repo_root" "$repo_root/scripts/assemble_native_host.py" assemble "$6" "$8"
