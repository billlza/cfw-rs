# shellcheck shell=bash
# Apply one digest-bound change to an upstream tool's Cargo.lock in private staging.
cfw_patch_tool_cargo_lock() {
  local tool_source_dir="$1" tool_patch_file="$2" tool_patch_digest="$3" tool_upstream_digest="$4" tool_reviewed_digest="$5"
  local tool_lock_file="$tool_source_dir/Cargo.lock" tool_git_ceiling
  [[ -f "$tool_lock_file" && ! -L "$tool_lock_file" && -f "$tool_patch_file" && ! -L "$tool_patch_file" ]] || return 1
  tool_git_ceiling="$(/usr/bin/dirname "$tool_source_dir")" || return 1
  printf '%s  %s\n' "$tool_upstream_digest" "$tool_lock_file" "$tool_patch_digest" "$tool_patch_file" |
    /usr/bin/shasum -a 256 --check >/dev/null || return 1
  GIT_CEILING_DIRECTORIES="$tool_git_ceiling" /usr/bin/git -C "$tool_source_dir" \
    apply --unidiff-zero --include=Cargo.lock --check "$tool_patch_file" || return 1
  GIT_CEILING_DIRECTORIES="$tool_git_ceiling" /usr/bin/git -C "$tool_source_dir" \
    apply --unidiff-zero --include=Cargo.lock "$tool_patch_file" || return 1
  printf '%s  %s\n' "$tool_reviewed_digest" "$tool_lock_file" | /usr/bin/shasum -a 256 --check >/dev/null
}

# Both installers extract the authenticated registry archive into fresh private staging.
cfw_unpack_tool_crate() {
  PYTHONDONTWRITEBYTECODE=1 "$CFW_RELEASE_PYTHON_EXECUTABLE" -I -S -B -W error - \
    "$1" "$2" "$3" "$4" <<'PY'
import hashlib
import os
import sys
import tarfile
from pathlib import Path, PurePosixPath

archive_path, expected_root, staging, expected_digest = sys.argv[1:]
if os.path.lexists(Path(staging) / expected_root):
    raise SystemExit("error: tool crate staging already contains its source")
with open(archive_path, "rb") as source:
    if hashlib.file_digest(source, "sha256").hexdigest() != expected_digest:
        raise SystemExit("error: tool crate archive digest mismatch")
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r:gz") as archive:
        members = archive.getmembers()
        if not members:
            raise SystemExit("error: empty tool crate archive")
        seen = set()
        for member in members:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or not path.parts or path.parts[0] != expected_root
                    or ".." in path.parts or path in seen or not (member.isfile() or member.isdir())):
                raise SystemExit("error: unsafe tool crate archive entry")
            seen.add(path)
        archive.extractall(staging, members=members, filter="data")
    source.seek(0)
    if hashlib.file_digest(source, "sha256").hexdigest() != expected_digest:
        raise SystemExit("error: tool crate archive changed during extraction")
PY
}
