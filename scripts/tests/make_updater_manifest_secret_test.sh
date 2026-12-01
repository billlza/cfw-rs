#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=scripts/release_identity.env
source "$repo_root/scripts/release_identity.env"
trusted_python="${CFW_RELEASE_PYTHON_EXECUTABLE:-}"
[[ -x "$trusted_python" ]] || {
  echo "error: updater-secret fixture requires closed Python" >&2
  exit 1
}

run_clean_environment() {
  /usr/bin/env -i \
    "HOME=$HOME" \
    PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    LANG=C \
    LC_ALL=C \
    "$@"
}

temporary_root="$(mktemp -d "${TMPDIR:-/tmp}/cfw-updater-secret.XXXXXX")"
temporary_root="$(cd "$temporary_root" && /bin/pwd -P)"
trap '/bin/rm -rf "$temporary_root"' EXIT

trace_log="$temporary_root/xtrace.log"
if run_clean_environment \
  TAURI_PRIVATE_KEY_PATH=/outside/updater.key \
  TAURI_PRIVATE_KEY_PASSWORD=trace-secret-must-not-appear \
  /bin/bash -p -x "$repo_root/scripts/make_updater_manifest.sh" \
  >"$trace_log" 2>&1; then
  echo "error: xtrace entry unexpectedly passed updater release creation" >&2
  exit 1
fi
/usr/bin/grep -Fq "refuses shell xtrace" "$trace_log"
if /usr/bin/grep -Fq "trace-secret-must-not-appear" "$trace_log"; then
  echo "error: updater password was expanded into xtrace output" >&2
  exit 1
fi

for secret_name in \
  TAURI_PRIVATE_KEY \
  TAURI_PRIVATE_KEY_PATH \
  TAURI_PRIVATE_KEY_PASSWORD \
  TAURI_SIGNING_PRIVATE_KEY \
  TAURI_SIGNING_PRIVATE_KEY_PATH \
  TAURI_SIGNING_PRIVATE_KEY_PASSWORD
do
  secret_value="forbidden-${secret_name}"
  secret_log="$temporary_root/${secret_name}.log"
  if run_clean_environment "$secret_name=$secret_value" \
    "$repo_root/scripts/make_updater_manifest.sh" \
    >"$secret_log" 2>&1; then
    echo "error: $secret_name unexpectedly passed updater release creation" >&2
    exit 1
  fi
  /usr/bin/grep -Fq "caller-supplied Tauri signing secrets are forbidden" \
    "$secret_log"
  if /usr/bin/grep -Fq "$secret_value" "$secret_log"; then
    echo "error: $secret_name value appeared in updater release output" >&2
    exit 1
  fi
done

startup_hook="$temporary_root/startup-hook.sh"
startup_marker="$temporary_root/startup-hook-ran"
printf '%s\n' "printf '%s\\n' ran >'$startup_marker'; unset BASH_ENV ENV" \
  >"$startup_hook"
for hook_name in BASH_ENV ENV; do
  hook_log="$temporary_root/${hook_name}.log"
  if run_clean_environment "$hook_name=$startup_hook" \
    "$repo_root/scripts/make_updater_manifest.sh" \
    >"$hook_log" 2>&1; then
    echo "error: $hook_name unexpectedly passed updater release creation" >&2
    exit 1
  fi
  /usr/bin/grep -Fq "refuses shell startup hooks" "$hook_log"
  [[ ! -e "$startup_marker" ]] || {
    echo "error: privileged updater entrypoint executed $hook_name" >&2
    exit 1
  }
done

ordinary_bash_log="$temporary_root/ordinary-bash.log"
if run_clean_environment \
  /bin/bash "$repo_root/scripts/make_updater_manifest.sh" \
  >"$ordinary_bash_log" 2>&1; then
  echo "error: ordinary bash bypassed the privileged updater entrypoint" >&2
  exit 1
fi
/usr/bin/grep -Fq "requires its /bin/bash -p entrypoint" "$ordinary_bash_log"

exported_options_log="$temporary_root/exported-options.log"
if run_clean_environment BASHOPTS=extdebug \
  "$repo_root/scripts/make_updater_manifest.sh" \
  >"$exported_options_log" 2>&1; then
  echo "error: exported BASHOPTS unexpectedly passed updater creation" >&2
  exit 1
fi
/usr/bin/grep -Fq "refuses exported shell option state" "$exported_options_log"

hijack_bin="$temporary_root/hijack-bin"
hijack_marker="$temporary_root/hijacked-python-ran"
mkdir -p "$hijack_bin"
cat >"$hijack_bin/python3" <<SH
#!/bin/bash
printf '%s\n' ran >"$hijack_marker"
exec "$trusted_python" "\$@"
SH
chmod 755 "$hijack_bin/python3"
hijack_log="$temporary_root/path-hijack.log"
if run_clean_environment PATH="$hijack_bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  "$repo_root/scripts/make_updater_manifest.sh" /nonexistent \
  >"$hijack_log" 2>&1; then
  echo "error: PATH-hijack fixture unexpectedly passed updater creation" >&2
  exit 1
fi
[[ ! -e "$hijack_marker" ]] || {
  echo "error: caller-controlled PATH executed a fake Python interpreter" >&2
  exit 1
}

python_injection="$temporary_root/python-injection"
python_injection_marker="$temporary_root/python-injection-ran"
mkdir -p "$python_injection"
cat >"$python_injection/sitecustomize.py" <<PY
from pathlib import Path
Path("$python_injection_marker").write_text("ran\n", encoding="utf-8")
PY
unsafe_environment_log="$temporary_root/unsafe-environment.log"
if run_clean_environment PYTHONPATH="$python_injection" \
  "$repo_root/scripts/make_updater_manifest.sh" /nonexistent \
  >"$unsafe_environment_log" 2>&1; then
  echo "error: unsafe Python environment unexpectedly passed" >&2
  exit 1
fi
/usr/bin/grep -Fq "refuses unsafe exported environment state" \
  "$unsafe_environment_log"
[[ ! -e "$python_injection_marker" ]] || {
  echo "error: caller Python import path executed before custody checks" >&2
  exit 1
}

python_bytecode_log="$temporary_root/python-bytecode.log"
if run_clean_environment PYTHONDONTWRITEBYTECODE=1 \
  "$repo_root/scripts/make_updater_manifest.sh" /nonexistent \
  >"$python_bytecode_log" 2>&1; then
  echo "error: caller PYTHONDONTWRITEBYTECODE unexpectedly passed" >&2
  exit 1
fi
/usr/bin/grep -Fq "refuses unsafe exported environment state" \
  "$python_bytecode_log"

python_userbase="$temporary_root/python-userbase"
python_userbase_marker="$temporary_root/python-userbase-ran"
python_version="$(PYTHONDONTWRITEBYTECODE=1 "$trusted_python" -I -S -B -W error -c \
  'import sys; print(f"python{sys.version_info.major}.{sys.version_info.minor}")')"
python_user_site="$python_userbase/lib/$python_version/site-packages"
mkdir -p "$python_user_site"
cat >"$python_user_site/usercustomize.py" <<PY
from pathlib import Path
Path("$python_userbase_marker").write_text("ran\n", encoding="utf-8")
PY
python_userbase_log="$temporary_root/python-userbase.log"
if run_clean_environment PYTHONUSERBASE="$python_userbase" \
  "$repo_root/scripts/make_updater_manifest.sh" /nonexistent \
  >"$python_userbase_log" 2>&1; then
  echo "error: PYTHONUSERBASE unexpectedly passed updater creation" >&2
  exit 1
fi
/usr/bin/grep -Fq "refuses unsafe exported environment state" \
  "$python_userbase_log"
[[ ! -e "$python_userbase_marker" ]] || {
  echo "error: caller usercustomize executed before custody checks" >&2
  exit 1
}

fixture_repo="$temporary_root/repository"
fixture_artifact_repository="$fixture_repo/target/release-worktrees/$CFW_GA_BUILD"
ga_root="$fixture_artifact_repository/target/candidates/$CFW_PRODUCT_VERSION/ga/$CFW_GA_BUILD"
app_path="$ga_root/signed/Clash for Mac.app"
native_products="$ga_root/signing-output/signed-native-products"
mkdir -p "$fixture_repo/scripts" "$fixture_artifact_repository/scripts" "$native_products" \
  "$app_path/Contents"
/bin/cp "$repo_root/scripts/make_updater_manifest.sh" \
  "$repo_root/scripts/release_identity.env" "$fixture_repo/scripts/"

cat >"$fixture_repo/scripts/dependency_pins.env" <<'SH'
TAURI_CLI_VERSION=2.11.4
SH

cat >"$fixture_repo/scripts/release_toolchain_contract.sh" <<'SH'
cfw_require_supported_python() {
  "$1" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))'
}

cfw_verify_tauri_toolchain_tree() {
  [[ "$1" == /* && "$2" == /* ]]
}
SH

# The production gate validates the pinned Xcode and exports its Developer
# directory. The release CI gate hands this test that same selection.
fixture_developer_directory="${DEVELOPER_DIR:-$(/usr/bin/xcode-select -p)}"
cat >"$fixture_repo/scripts/release_publication_gate.sh" <<SH
export LANG=C
export LC_ALL=C
CFW_RELEASE_PYTHON_EXECUTABLE="$trusted_python"
export CFW_RELEASE_PYTHON_EXECUTABLE
export DEVELOPER_DIR="$fixture_developer_directory"
readonly publication_artifact_repository="$fixture_artifact_repository"

cfw_run_release_python_script() {
  local repository="\$1"
  local script="\$2"
  shift 2
  PYTHONDONTWRITEBYTECODE=1 "\$CFW_RELEASE_PYTHON_EXECUTABLE" \
    -I -S -B -W error "\$script" "\$@"
}

release_native_products_root_for_app() {
  [[ "\$1" == "\$publication_artifact_repository/target/candidates/$CFW_PRODUCT_VERSION/ga/$CFW_GA_BUILD/signed/Clash for Mac.app" ]]
  printf '%s\n' "\$publication_artifact_repository/target/candidates/$CFW_PRODUCT_VERSION/ga/$CFW_GA_BUILD/signing-output/signed-native-products"
}

verify_release_prepackage_evidence() {
  [[ "\$#" -eq 1 && "\$1" == "\$publication_artifact_repository/target/candidates/$CFW_PRODUCT_VERSION/ga/$CFW_GA_BUILD/signed/Clash for Mac.app" ]]
  [[ "\$(declare -p LANG)" == 'declare -rx LANG="C"' ]]
  [[ "\$(declare -p LC_ALL)" == 'declare -rx LC_ALL="C"' ]]
}
SH

{
  printf '%s\n' '#!/bin/bash' 'set -euo pipefail'
  printf 'fixture_product_version=%q\n' "$CFW_PRODUCT_VERSION"
  printf 'fixture_ga_build=%q\n' "$CFW_GA_BUILD"
  cat <<'SH'
repo_root="${BASH_SOURCE[0]%/scripts/verify_release_app.sh}"
[[ "$#" -eq 4 ]]
[[ "$1" == "$repo_root/target/candidates/$fixture_product_version/ga/$fixture_ga_build/signed/Clash for Mac.app" ]]
[[ "$2" == "$repo_root/target/candidates/$fixture_product_version/ga/$fixture_ga_build/signing-output/signed-native-products" ]]
[[ "$3" == "--context" ]]
[[ "$4" == "canonical-native-content" ]]
SH
} >"$fixture_artifact_repository/scripts/verify_release_app.sh"
chmod 755 "$fixture_artifact_repository/scripts/verify_release_app.sh"

cat >"$fixture_repo/scripts/validate_updater_archive.py" <<'PY'
from __future__ import annotations

import os
from pathlib import Path
import sys

if sys.flags.no_site != 1:
    raise SystemExit("archive validator loaded Python site customization")
if len(sys.argv) != 3 or not Path(sys.argv[1]).is_absolute():
    raise SystemExit("unexpected archive validator invocation")
if any(
    name.startswith("TAURI_PRIVATE_KEY")
    or name.startswith("TAURI_SIGNING_PRIVATE_KEY")
    for name in os.environ
):
    raise SystemExit("caller signing secret reached archive validation")
PY

cat >"$fixture_artifact_repository/scripts/updater_signing_launcher.py" <<'PY'
from __future__ import annotations

import os
from pathlib import Path
import sys

if sys.flags.no_site != 1 or sys.flags.isolated != 1:
    raise SystemExit("updater launcher loaded Python site customization")
if len(sys.argv) != 2:
    raise SystemExit("updater launcher must receive only one archive path")
if any(
    name.startswith("TAURI_PRIVATE_KEY")
    or name.startswith("TAURI_SIGNING_PRIVATE_KEY")
    for name in os.environ
):
    raise SystemExit("caller signing secret reached source-pinned launcher")
archive = Path(sys.argv[1])
if not archive.is_absolute() or not archive.is_file():
    raise SystemExit("updater archive is unavailable")
if Path(__file__).with_name("fail-signing").exists():
    raise SystemExit("synthetic signer failure")
archive.with_name(f"{archive.name}.sig").write_text(
    "fixture-signature\n",
    encoding="utf-8",
)
PY

fixture_configuration="$fixture_artifact_repository/apps/cfw-tauri-shell/tauri.conf.json"
/bin/mkdir -p "$fixture_artifact_repository/apps/cfw-tauri-shell"
printf '%s\n' '{}' >"$fixture_configuration"
{
  printf '%s\n' 'import Foundation' ''
  printf 'let expectedConfiguration = "%s"\n' "$fixture_configuration"
  printf 'let expectedDeveloperDirectory = "%s"\n' "$fixture_developer_directory"
  cat <<'SWIFT'

func refuse(_ message: String) -> Never {
  FileHandle.standardError.write(Data("fixture ML-DSA-65 signer: \(message)\n".utf8))
  exit(1)
}

let arguments = CommandLine.arguments
guard arguments.count == 3, arguments[1] == expectedConfiguration else {
  refuse("it must receive the frozen configuration and one archive path")
}
let environment = ProcessInfo.processInfo.environment
guard
  environment["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin", environment["HOME"] == nil,
  environment["DEVELOPER_DIR"] == expectedDeveloperDirectory
else {
  refuse("it did not run in the closed environment of the selected Xcode")
}
guard !environment.keys.contains(where: { name in name.hasPrefix("TAURI_") }) else {
  refuse("a caller signing secret reached it")
}
let archive = arguments[2]
let signature = archive + ".sig"
guard
  archive.hasPrefix("/"), FileManager.default.fileExists(atPath: archive),
  FileManager.default.fileExists(atPath: expectedConfiguration)
else {
  refuse("the archive or the configuration is unavailable")
}
guard
  let minisign = try? String(contentsOfFile: signature, encoding: .utf8),
  minisign == "fixture-signature\n"
else {
  refuse("the signature of the Tauri signer is unavailable")
}
let scripts = URL(fileURLWithPath: arguments[0]).deletingLastPathComponent()
let failure = scripts.appendingPathComponent("fail-ml-dsa-signing").path
guard !FileManager.default.fileExists(atPath: failure) else {
  refuse("synthetic failure")
}
do {
  try "fixture-signature+ml-dsa-65\n".write(
    toFile: signature, atomically: true, encoding: .utf8)
} catch {
  refuse("the signature file cannot be replaced")
}
SWIFT
} >"$fixture_artifact_repository/scripts/updater_ml_dsa_sign.swift"

{
  printf '%s\n' 'from __future__ import annotations' ''
  printf 'FIXTURE_GA_BUILD = "%s"\n' "$CFW_GA_BUILD"
  cat <<'PY'

import os
from pathlib import Path
import shutil
import sys

if sys.flags.no_site != 1:
    raise SystemExit("release-set sealer loaded Python site customization")
if any(
    name.startswith("TAURI_PRIVATE_KEY")
    or name.startswith("TAURI_SIGNING_PRIVATE_KEY")
    for name in os.environ
):
    raise SystemExit("caller signing secret reached release-set sealing")
arguments = sys.argv[1:]
if not arguments or arguments[0] != "seal-updater":
    raise SystemExit("unexpected release-artifact-set invocation")
staging = Path(arguments[arguments.index("--staging") + 1])
destination = Path(arguments[arguments.index("--destination") + 1])
repository = Path(arguments[arguments.index("--repository") + 1])
expected_repository = (
    Path(__file__).resolve().parents[1] / "target/release-worktrees" / FIXTURE_GA_BUILD
)
if repository != expected_repository:
    raise SystemExit("release-set sealer received executor source instead of artifact source")
shutil.copytree(staging, destination)
(destination / "updater-set.seal.json").write_text("{}\n", encoding="utf-8")
PY
} >"$fixture_repo/scripts/release_artifact_set_cli.py"

cat >"$app_path/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleShortVersionString</key>
  <string>$CFW_PRODUCT_VERSION</string>
  <key>CFBundleVersion</key>
  <string>$CFW_GA_BUILD</string>
</dict>
</plist>
PLIST
printf '%s\n' "fixture app" >"$app_path/Contents/fixture.txt"
/bin/mkdir -p "$fixture_artifact_repository/docs/release"
/bin/cp "$repo_root/docs/release/macos-legacy-latest.json" \
  "$fixture_artifact_repository/docs/release/macos-legacy-latest.json"

run_fixture() {
  run_clean_environment \
    CFW_TOOLCHAIN_ROOT="$fixture_artifact_repository/target/toolchains" \
    "$fixture_repo/scripts/make_updater_manifest.sh"
}

positive_log="$temporary_root/positive.log"
if ! run_fixture >"$positive_log" 2>&1; then
  /bin/cat "$positive_log" >&2
  echo "error: updater custody positive fixture failed" >&2
  exit 1
fi
final_set="$ga_root/packages/updater/v$CFW_PRODUCT_VERSION"
for required in \
  "Clash.for.Mac_${CFW_PRODUCT_VERSION}-build.${CFW_GA_BUILD}_aarch64.app.tar.gz" \
  "Clash.for.Mac_${CFW_PRODUCT_VERSION}-build.${CFW_GA_BUILD}_aarch64.app.tar.gz.sig" \
  latest-macos.json \
  latest.json \
  updater-set.seal.json
do
  [[ -f "$final_set/$required" ]] || {
    echo "error: positive fixture omitted $required" >&2
    exit 1
  }
done
# The manifest is written from the signature file as the second signer left it.
PYTHONDONTWRITEBYTECODE=1 "$trusted_python" -I -S -B -W error - \
  "$final_set" \
  "Clash.for.Mac_${CFW_PRODUCT_VERSION}-build.${CFW_GA_BUILD}_aarch64.app.tar.gz.sig" \
  <<'PY'
import json
from pathlib import Path
import sys

final_set = Path(sys.argv[1])
expected = "fixture-signature+ml-dsa-65"
if (final_set / sys.argv[2]).read_text(encoding="utf-8") != f"{expected}\n":
    raise SystemExit("error: published signature lacks the ML-DSA-65 signature")
manifest = json.loads((final_set / "latest-macos.json").read_text(encoding="utf-8"))
signatures = {name: entry["signature"] for name, entry in manifest["platforms"].items()}
if signatures != {"darwin-aarch64": expected, "darwin-arm64": expected}:
    raise SystemExit("error: update manifest lacks the ML-DSA-65 signature")
PY

/bin/rm -rf "$final_set"
touch "$fixture_artifact_repository/scripts/fail-signing"
failure_log="$temporary_root/failure.log"
if run_fixture >"$failure_log" 2>&1; then
  echo "error: synthetic signer failure unexpectedly passed" >&2
  exit 1
fi
if find "$ga_root/packages/updater" -name 'updater-stage.*' -print -quit 2>/dev/null | \
  /usr/bin/grep -q .; then
  echo "error: failed signer left updater staging material" >&2
  exit 1
fi
[[ ! -e "$final_set" ]] || {
  echo "error: failed signer published a final updater set" >&2
  exit 1
}

/bin/rm "$fixture_artifact_repository/scripts/fail-signing"
touch "$fixture_artifact_repository/scripts/fail-ml-dsa-signing"
ml_dsa_failure_log="$temporary_root/ml-dsa-failure.log"
if run_fixture >"$ml_dsa_failure_log" 2>&1; then
  echo "error: synthetic ML-DSA-65 signer failure unexpectedly passed" >&2
  exit 1
fi
/usr/bin/grep -Fq "fixture ML-DSA-65 signer: synthetic failure" "$ml_dsa_failure_log"
if find "$ga_root/packages/updater" -name 'updater-stage.*' -print -quit 2>/dev/null | \
  /usr/bin/grep -q .; then
  echo "error: failed ML-DSA-65 signer left updater staging material" >&2
  exit 1
fi
[[ ! -e "$final_set" ]] || {
  echo "error: failed ML-DSA-65 signer published a final updater set" >&2
  exit 1
}

echo "updater signing secret custody fails closed"
