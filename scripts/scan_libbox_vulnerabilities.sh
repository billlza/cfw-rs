#!/usr/bin/env bash
# Scan exactly the macOS/arm64 libbox source graph with the pinned Go scanner.
# Module resolution stays offline; only the explicit official vulnerability DB
# is networked during this release-preparation gate.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/dependency_pins.env
source "$repo_root/scripts/dependency_pins.env"
# shellcheck source=scripts/go_release_environment.sh
source "$repo_root/scripts/go_release_environment.sh"
# shellcheck source=scripts/libbox_source_contract.sh
source "$repo_root/scripts/libbox_source_contract.sh"
# shellcheck source=scripts/release_toolchain_contract.sh
source "$repo_root/scripts/release_toolchain_contract.sh"

source_input="${SING_BOX_SOURCE:-}"
if [[ -z "$source_input" ]]; then
  echo "error: set SING_BOX_SOURCE to the materialized patched sing-box checkout" >&2
  exit 1
fi
if [[ ! -d "$source_input" || -L "$source_input" ]]; then
  echo "error: SING_BOX_SOURCE must be a real directory, not a symlink" >&2
  exit 1
fi
source_root="$(cd "$source_input" && pwd -P)"
toolchain_root="${CFW_TOOLCHAIN_ROOT:-$repo_root/target/toolchains}"
go_bin="$toolchain_root/go-$GO_VERSION/bin/go"
scanner="$toolchain_root/go-workspace/bin/govulncheck"

libbox_validate_patched_source "$repo_root" "$source_root"
cfw_verify_go_toolchain_tree "$repo_root" "$toolchain_root"
cfw_verify_go_release_tools_tree "$repo_root" "$toolchain_root"
cfw_verify_go_module_cache_tree "$repo_root" "$toolchain_root"
if [[ "$($go_bin version)" != "go version go$GO_VERSION darwin/arm64" ]]; then
  echo "error: pinned Go toolchain identity mismatch" >&2
  exit 1
fi
if [[ ! -x "$scanner" ]]; then
  echo "error: missing pinned govulncheck; run scripts/bootstrap_release_toolchain.sh" >&2
  exit 1
fi
"$go_bin" version -m "$scanner" | awk \
  -v version="$GOVULNCHECK_VERSION" \
  -v module_sum="$GOVULNCHECK_MODULE_SUM" \
  '$1 == "mod" && $2 == "golang.org/x/vuln" && $3 == version && $4 == module_sum { found = 1 } END { exit !found }'

gopath="$toolchain_root/go-workspace"
export GOBIN="$gopath/bin"
export GOPATH="$gopath"
export GOMODCACHE="$gopath/pkg/mod"
mkdir -p "$repo_root/target/release-build-cache"
go_build_cache="$(mktemp -d "$repo_root/target/release-build-cache/vulnerability-scan.XXXXXX")"
trap '/bin/rm -rf -- "$go_build_cache"' EXIT
export GOCACHE="$go_build_cache"
export PATH="$toolchain_root/go-$GO_VERSION/bin:/usr/bin:/bin:/usr/sbin:/sbin"
configure_offline_go_environment
build_source_root="$(prepare_libbox_build_workspace "$source_root" "$go_bin" "$go_build_cache/workspace")"

# Scan the official module under its upstream advisory identity as well as both
# engine graphs. The downstream module carries CFM's routing changes.
upstream_view="$go_build_cache/upstream-tailscale"
cfw_run_release_python_script "$repo_root" "$repo_root/scripts/embedded_tailscale.py" \
  upstream-view "$source_root" "$upstream_view"
"$scanner" -C "$upstream_view" -db https://vuln.go.dev -mode source -scan symbol \
  -show verbose -tags "$LIBBOX_BUILD_TAGS" tailscale.com/tsnet tailscale.com/derp/derpserver
for scan_source in "$source_root" "$build_source_root"; do
  "$scanner" \
  -C "$scan_source" \
  -db https://vuln.go.dev \
  -mode source \
  -scan symbol \
  -show verbose \
  -tags "$LIBBOX_BUILD_TAGS" \
  ./experimental/libbox
done
cfw_verify_go_toolchain_tree "$repo_root" "$toolchain_root"
cfw_verify_go_release_tools_tree "$repo_root" "$toolchain_root"
cfw_verify_go_module_cache_tree "$repo_root" "$toolchain_root"
