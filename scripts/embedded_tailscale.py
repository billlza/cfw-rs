"""Materialize CFM's embedded Tailscale module from the signed-off source inputs.

The small file proxy is private to this invocation. Go verifies the derived
module against the engine's go.sum. Ordinary builds then use the sealed Go
module cache, including on Windows. No module is published to a registry.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import zipfile


UPSTREAM = "tailscale.com"
VERSION = "v1.106.4"
MODULE = "cfm.invalid/tailscale"
REVISION = "v1.106.4-cfm.3"
WIREGUARD_VERSION = "v0.0.0-20261204003109-5d2f71d36889"
REPLACEMENT = f"replace {UPSTREAM} {VERSION} => {MODULE} {REVISION}"
UPSTREAM_ZIP_SHA256 = "61262f747652b73e8d392e1820c8c0c6ad36ae4d81d531aae409945afa138e05"
UPSTREAM_PACKAGES = ("tailscale.com/tsnet", "tailscale.com/derp/derpserver")


def upstream_view(source: Path, destination: Path) -> None:
    """Keep the engine's selected versions for a scan under the upstream advisory identity."""
    go_mod = (source / "go.mod").read_bytes()
    line = b"\n" + REPLACEMENT.encode() + b"\n"
    if go_mod.count(line) != 1:
        raise ValueError("expected the locked Tailscale replacement in the engine go.mod")
    destination.mkdir()
    (destination / "go.mod").write_bytes(go_mod.replace(line, b"\n"))
    shutil.copyfile(source / "go.sum", destination / "go.sum")


def download(go: Path, directory: Path, module: str, version: str, environment: dict[str, str]) -> dict:
    sum_file = directory / "go.sum"
    locked = sum_file.read_bytes()
    result = subprocess.run([str(go), "mod", "download", "-json", f"{module}@{version}"],
                            cwd=directory, env=environment, capture_output=True, text=True, timeout=300)
    if result.returncode:
        raise RuntimeError(f"Go could not verify {module}@{version}: {result.stdout} {result.stderr}")
    record = json.loads(result.stdout)
    if record.get("Path") != module or record.get("Version") != version or record.get("Error"):
        raise ValueError(f"unexpected Go download identity for {module}@{version}")
    if sum_file.read_bytes() != locked:
        raise ValueError(f"Go changed locked checksums for {module}@{version}")
    sums = locked.decode("utf-8").splitlines()
    for suffix, field in (("", "Sum"), ("/go.mod", "GoModSum")):
        if f"{module} {version}{suffix} {record[field]}" not in sums:
            raise ValueError(f"{module}@{version}{suffix} differs from go.sum")
    return record


def write_module(tree: Path, directory: Path, expected: str) -> None:
    """Go's h1 covers the sorted member names and contents, including the module prefix."""
    go_mod = (tree / "go.mod").read_bytes()
    declarations = [line for line in go_mod.splitlines() if line.startswith(b"module ")]
    if declarations != [f"module {MODULE}".encode()]:
        raise ValueError("adapted Tailscale go.mod must declare its distribution module identity")
    directory.mkdir(parents=True)
    checksum = hashlib.sha256()
    with zipfile.ZipFile(directory / f"{REVISION}.zip", "x") as archive:
        for path in sorted(tree.rglob("*"), key=lambda p: p.relative_to(tree).as_posix()):
            if path.is_symlink():
                raise ValueError("refusing a symlink in the adapted Tailscale module")
            if path.is_dir():
                continue
            data = path.read_bytes()
            name = f"{MODULE}@{REVISION}/{path.relative_to(tree).as_posix()}"
            member = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member, data)
            checksum.update(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
    observed = "h1:" + base64.b64encode(checksum.digest()).decode("ascii")
    if observed != expected:
        raise ValueError(f"adapted Tailscale source differs from go.sum: {observed}")
    (directory / f"{REVISION}.mod").write_bytes(go_mod)
    (directory / f"{REVISION}.info").write_text(
        json.dumps({"Version": REVISION, "Time": "2026-12-04T05:58:52Z"}) + "\n", encoding="utf-8")


def prepare(go: Path, source: Path, patch: Path, patch_sha256: str, tags: str,
            environment: dict[str, str]) -> None:
    if patch.is_symlink() or hashlib.sha256(patch.read_bytes()).hexdigest() != patch_sha256:
        raise ValueError("Tailscale embedding patch SHA-256 mismatch")
    entries = [line.split() for line in (source / "go.sum").read_text(encoding="utf-8").splitlines()]
    hashes = [digest for name, version, digest in entries if (name, version) == (MODULE, REVISION)]
    if len(hashes) != 1:
        raise ValueError("expected exactly one checksum for the adapted Tailscale module")
    with tempfile.TemporaryDirectory(prefix="cfm-tailscale-") as temporary:
        root = Path(temporary).resolve()
        audit = root / "upstream"
        upstream_view(source, audit)
        record = download(go, audit, UPSTREAM, VERSION, environment)
        subprocess.run([str(go), "list", "-mod=readonly", "-deps", "-tags", tags, *UPSTREAM_PACKAGES],
                       cwd=audit, env=environment, stdout=subprocess.DEVNULL, check=True, timeout=900)
        archive = Path(record["Zip"])
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != UPSTREAM_ZIP_SHA256:
                raise ValueError("official Tailscale module ZIP SHA-256 mismatch")
        tree = root / "src"
        tree.mkdir()
        prefix = f"{UPSTREAM}@{VERSION}/"
        with zipfile.ZipFile(archive) as bundle:
            for item in bundle.infolist():
                name = item.filename.removeprefix(prefix)
                path = PurePosixPath(name)
                if (not item.filename.startswith(prefix) or not path.parts or path.is_absolute()
                        or ".." in path.parts or "\\" in name or ":" in name or item.is_dir()):
                    raise ValueError("invalid source member in the official Tailscale archive")
                output = tree / path
                output.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(item) as original, output.open("xb") as copied:
                    shutil.copyfileobj(original, copied)
        git_env = {k: v for k, v in environment.items() if not k.upper().startswith("GIT_")}
        git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_CEILING_DIRECTORIES=str(root), GIT_TERMINAL_PROMPT="0")
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index",
                        "--whitespace=error-all", "--unidiff-zero", str(patch.resolve())],
                       cwd=tree, env=git_env, check=True, timeout=90)
        proxy = root / "proxy"
        write_module(tree, proxy / MODULE / "@v", hashes[0])
        result = download(go, source, MODULE, REVISION, {**environment, "GOPROXY": proxy.as_uri()})
        if result["Sum"] != hashes[0]:
            raise ValueError("Go resolved a different Tailscale module")


def verify_linked(go: Path, source: Path, tags: str, packages: tuple[str, ...], environment: dict[str, str]) -> dict:
    """Verify the packages reachable from the production binary with its real build tags."""
    template = ('{{if or (eq .ImportPath "tailscale.com/tsnet") (eq .ImportPath "github.com/tailscale/wireguard-go/device")}}'
                '{{.ImportPath}} {{.Module.Path}} {{.Module.Version}} '
                '{{with .Module.Replace}}{{.Path}} {{.Version}} {{.Sum}}{{else}}{{.Module.Sum}}{{end}}{{end}}')
    result = subprocess.run([str(go), "list", "-mod=readonly", "-deps", "-tags", tags, "-f", template, *packages],
                            cwd=source, env=environment, text=True, stdout=subprocess.PIPE, check=True, timeout=300)
    rows = [line.split() for line in result.stdout.splitlines() if line.strip()]
    components = {row[0]: row[1:] for row in rows}
    client = components.get("tailscale.com/tsnet", [])
    engine = components.get("github.com/tailscale/wireguard-go/device", [])
    sums = set((source / "go.sum").read_text(encoding="utf-8").splitlines())
    if (len(rows) != 2 or len(client) != 5 or client[:4] != [UPSTREAM, VERSION, MODULE, REVISION]
            or " ".join(client[2:]) not in sums):
        raise ValueError("the linked Tailscale client differs from the locked embedded module")
    if (len(engine) != 3 or engine[:2] != ["github.com/tailscale/wireguard-go", WIREGUARD_VERSION]
            or " ".join(engine) not in sums):
        raise ValueError("the embedded Tailscale WireGuard engine differs from its upstream pin")
    return {"upstream": f"{UPSTREAM}@{VERSION}", "source": f"{MODULE}@{REVISION}", "sum": client[-1],
            "wireguard": f"{engine[0]}@{engine[1]}", "wireguard_sum": engine[2]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    build = commands.add_parser("prepare")
    build.add_argument("go", type=Path)
    build.add_argument("source", type=Path)
    build.add_argument("patch", type=Path)
    build.add_argument("patch_sha256")
    build.add_argument("tags")
    linked = commands.add_parser("verify-linked")
    linked.add_argument("go", type=Path)
    linked.add_argument("source", type=Path)
    linked.add_argument("tags")
    linked.add_argument("packages", nargs="+")
    audit = commands.add_parser("upstream-view")
    audit.add_argument("source", type=Path)
    audit.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.go.resolve(), args.source.resolve(), args.patch, args.patch_sha256, args.tags, dict(os.environ))
    elif args.action == "verify-linked":
        print(json.dumps(verify_linked(args.go, args.source, args.tags, tuple(args.packages), dict(os.environ))))
    else:
        upstream_view(args.source, args.destination)


if __name__ == "__main__":
    main()
