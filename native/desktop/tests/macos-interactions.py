"""Build a separate validation app against this checkout's locked dependencies."""
import json
import os
import plistlib
import subprocess
from pathlib import Path

TARGET = "aarch64-apple-darwin"
LIBRARIES = frozenset(
    "cfw_core cfw_platform tokio futures_util reqwest rustls serde serde_json thiserror uuid".split()
)


def build(executable: Path) -> None:
    # Explicit target separates host-only build scripts (and their serde
    # versions/features) from the exact dependencies of the application.
    env = dict(os.environ, MACOSX_DEPLOYMENT_TARGET="15.0")
    target = Path(env.get("CARGO_TARGET_DIR", "target"))
    flags = [
        "rustc", "-D", "warnings", "--edition=2024", "--target", TARGET,
        "-L", f"dependency={target / 'debug/deps'}",
        "-L", f"dependency={target / TARGET / 'debug/deps'}",
    ]
    output = subprocess.run(
        ["cargo", "build", "--target", TARGET, "--locked", "--lib", "-p",
         "cfw-tauri-shell", "--message-format=json-render-diagnostics"],
        env=env, text=True, check=True, stdout=subprocess.PIPE,
    )
    files = {name: set() for name in LIBRARIES}
    for line in output.stdout.splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if name == "cfw_desktop":
            env["CARGO_PKG_VERSION"] = item["package_id"].rsplit("#", 1)[1]
        if name in files:
            for path in item["filenames"]:
                if TARGET in Path(path).parts and path.endswith(".rlib"):
                    files[name].add(path)
    for name, candidates in sorted(files.items()):
        if len(candidates) != 1:
            raise RuntimeError(f"Missing or ambiguous target library for {name}")
        flags.extend(["--extern", f"{name}={next(iter(candidates))}"])
    source = Path(__file__).with_name("macos_interactions.rs")
    subprocess.run([*flags, source, "-o", executable], env=env, check=True)


def main() -> None:
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("CFW_HOSTED_INTERACTIONS") != "1"
            or os.uname().machine != "arm64"):
        raise RuntimeError("A disposable Apple Silicon runner is required")
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    bundle = root / "DesktopInteraction.app"
    bundle.mkdir()
    executable = bundle / "Contents/MacOS/observe"
    executable.parent.mkdir(parents=True)
    build(executable)
    with (bundle / "Contents/Info.plist").open("xb") as file:
        plistlib.dump({
            "CFBundleExecutable": executable.name,
            "CFBundleIdentifier": "com.bill.clashformac.validation.interactions",
            "CFBundleName": "DesktopInteraction",
            "CFBundlePackageType": "APPL",
            "CFBundleVersion": "1",
            "CFBundleShortVersionString": "1.0",
        }, file)
    subprocess.run(["codesign", "--force", "--sign", "-", bundle], check=True)
    subprocess.run(["codesign", "--verify", "--strict", bundle], check=True)
    subprocess.run([executable], timeout=115, check=True)


if __name__ == "__main__":
    main()
