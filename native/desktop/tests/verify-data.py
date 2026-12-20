"""Use two independent real storage libraries, never the account's settings."""
import hashlib
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PREVIOUS = "7a3ba4f18eaa50a1e8601b042a7b6b151ca9e375"


def build(repo: Path, out: Path, candidate: bool) -> Path:
    target = repo / "target"
    dev = target / "debug"
    libs = ("cfw-core", "cfw-profiles", "cfw-singbox-config")
    if candidate and os.name == "nt":
        libs += ("cfw-windows-storage",)
    env = dict(os.environ, CARGO_PROFILE_DEV_DEBUG="0", CARGO_TARGET_DIR=str(target))
    subprocess.run(["cargo", "build", "--locked", *[arg for lib in libs for arg in ("-p", lib)]],
                   check=True, cwd=repo, env=env)
    binary = out / ("candidate" if candidate else "previous")
    if os.name == "nt":
        binary = binary.with_suffix(".exe")
    flags = ["rustc", "--edition=2024", "-Dwarnings", "-L", f"dependency={dev / 'deps'}"]
    for lib in libs:
        name = lib.replace("-", "_")
        flags.extend(["--extern", f"{name}={dev / ('lib' + name + '.rlib')}"])
    if candidate:
        flags.extend(["--cfg", "candidate"])
    subprocess.run([*flags, Path(__file__).with_name("version_data.rs").resolve(), "-o", binary],
                   cwd=repo, env=env, check=True)
    return binary


def hashes(home: Path) -> dict[Path, bytes]:
    return {file.relative_to(home): hashlib.sha256(file.read_bytes()).digest()
            for file in home.rglob("*") if file.is_file()}


def main() -> None:
    previous = Path(sys.argv[1]).resolve(strict=True)
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=previous, text=True).strip() != PREVIOUS:
        raise ValueError("Expected the exact source checkout of v0.5.1-build.51006")
    subprocess.run(["git", "diff", "--exit-code", "--quiet", "HEAD", "--", "crates", "Cargo.toml",
                    "Cargo.lock"], cwd=previous, check=True)
    with tempfile.TemporaryDirectory(prefix="native-version-data-") as tmp:
        out = Path(tmp).resolve()
        home = out / "compatibility-only"
        old = build(previous, out, False)
        new = build(ROOT, out, True)
        def check(exe: Path, action: str, root: Path = home, *extra: Path) -> None:
            before = hashes(root)
            version = "0.5.1" if exe == old else "0.6.0"
            subprocess.run([exe, version, action, root, *extra], cwd=out, check=True, timeout=30)
            writes = {"seed", "layout", "edit", "extend", "tcp-only", "restore-compatible"}
            if action not in writes and before != hashes(root):
                raise ValueError(f"Read-only {version} {action} changed the repository")

        def copy_private(source: Path, destination: Path) -> None:
            before = hashes(source)
            if os.name == "nt":
                check(new, "layout", destination, source)
            else:
                check(new, "layout", destination)
                for entry in source.rglob("*"):
                    target = destination / entry.relative_to(source)
                    if entry.is_symlink() or target.is_symlink():
                        raise ValueError("Unexpected link in compatibility data")
                    if entry.is_dir() and target.is_dir():
                        continue
                    if not entry.is_file() or not target.parent.is_dir() or target.exists():
                        raise ValueError("Unexpected entry in private data layout")
                    shutil.copy2(entry, target)
            if hashes(source) != before or hashes(destination) != before:
                raise ValueError("Backup is not an exact copy of the stored data")

        check(old, "seed")
        backup = out / "backup" / "compatibility-only"
        baseline = hashes(home)
        copy_private(home, backup)
        for exe, action in [(new, "read"), (old, "read"), (new, "edit"),
                            (old, "reopen"), (new, "reopen"), (new, "extend"),
                            (old, "refuse-new-schema"), (new, "reopen-extended")]:
            check(exe, action)
        # Restore a separate copy without replacing or changing the newer data.
        extended = hashes(home)
        restored = out / "restored" / "compatibility-only"
        copy_private(backup, restored)
        check(old, "read", restored)
        check(new, "read", restored)
        if hashes(restored) != baseline or hashes(home) != extended:
            raise ValueError("Backup recovery changed the original or the restored files")
        print("Isolated pre-upgrade backup read by both versions without changing newer data")
        for exe, action in [(new, "tcp-only"), (old, "refuse-tcp"),
                            (new, "restore-compatible"), (old, "reopen"), (new, "reopen")]:
            check(exe, action)
        print("Two-version preference, profile and runtime round trip verified")


if __name__ == "__main__":
    main()
