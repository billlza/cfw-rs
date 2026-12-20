"""Use two independent real storage libraries, never the account's settings."""
import hashlib
import os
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
        for exe, action in [(old, "seed"), (new, "read"), (old, "read"), (new, "edit"),
                            (old, "reopen"), (new, "reopen"), (new, "extend"),
                            (old, "refuse-new-schema"), (new, "reopen-extended")]:
            before = hashes(home)
            version = "0.5.1" if exe == old else "0.6.0"
            subprocess.run([exe, version, action, home], cwd=out, check=True, timeout=30)
            if action not in ("seed", "edit", "extend") and before != hashes(home):
                raise ValueError(f"Read-only {version} {action} changed the repository")
        print("Two-version preference, profile and runtime round trip verified")


if __name__ == "__main__":
    main()
