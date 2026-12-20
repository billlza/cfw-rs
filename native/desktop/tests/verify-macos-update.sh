#!/bin/bash
# Usage: pass the parent containing v0.5.1{,-build.51006}/ and the original
# GitHub .app.tar.gz and .sig pairs. No authority or launcher is called.
set -euo pipefail
export CFW_TEST_RELEASE_ARCHIVES="$(cd "${1:?expected historical release archive directory}" && pwd -P)"
cd "$(dirname "$0")/../../.."
export CARGO_PROFILE_DEV_DEBUG=0 MACOSX_DEPLOYMENT_TARGET=15.0
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
export CFM_TEST_ALONE=updater::finisher::tests::signed_archives::real_signed_archives
cargo test --locked -p cfw-tauri-shell --lib "$CFM_TEST_ALONE" -- --exact --test-threads=1 --nocapture 2>&1 | tee "$log"
grep -F 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$log"
