"""Stage an unsigned SwiftUI application with the verified candidate products."""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

from .release_build_identity import ACTIVE_RELEASE_IDENTITY

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps/cfw-tauri-shell"
DESKTOP = ROOT / "native/desktop"
CONFIG = ROOT / "native/macos/Config"
PRODUCTS = {
    "Frameworks/CFWNativeBridge.framework": "CFWNativeBridge.framework",
    "Library/HelperTools/CFWGlobalAuthority": "CFWGlobalAuthority",
    "Library/HelperTools/cfw-helper-tombstone": "CFWLegacyTombstone/cfw-helper-tombstone",
    "Library/LoginItems/CFWProxyAgent.app": "CFWProxyAgent.app",
    "Library/SystemExtensions/com.bill.clashformac.packet-tunnel.systemextension":
        "com.bill.clashformac.packet-tunnel.systemextension",
}
COMPONENTS = {
    "Frameworks/libCFMNativeDashboard.dylib": "libCFMNativeDashboard.dylib",
    "Resources/CFMNativeDashboard_CFMNativeDashboard.bundle": "CFMNativeDashboard_CFMNativeDashboard.bundle",
}
STATIC = {
    "Library/LaunchDaemons/com.bill.clashformac.global-authority.plist":
        CONFIG / "com.bill.clashformac.global-authority.plist",
    "Library/LaunchDaemons/com.bill.clashformac.helper.plist":
        APP / "macos/legacy-tombstone/com.bill.clashformac.helper.plist",
    "Library/LaunchAgents/com.bill.clashformac.proxy-agent.plist":
        CONFIG / "com.bill.clashformac.proxy-agent.plist",
    "Resources/icon.icns": APP / "icons/icon.icns",
    **{f"Resources/Service-{name}.png": DESKTOP / "service-icons" / f"{name}.png"
       for name in ("Claude", "ChatGPT", "Anthropic", "Cloudflare")},
}


def unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key in application metadata")
    return result


def lane(build: str, features: str) -> Path:
    base = ROOT / "target/candidates" / ACTIVE_RELEASE_IDENTITY.product_version
    if (build, features) == ("40000", "physical-release-evidence"):
        return base / "unsigned"
    if features == "physical-release-evidence,native-ui":
        if build == "50000":
            return base / "unsigned/50000"
        if build == ACTIVE_RELEASE_IDENTITY.ga_build:
            return base / "ga-preflight" / build
    raise ValueError("candidate identity and host features disagree")


def inputs(build: str, features: str, override: str) -> tuple[Path, dict[str, Path]]:
    root = lane(build, features)
    products = root / "native-products"
    target = root / "cargo"
    if (os.environ["CFW_NATIVE_PRODUCTS_OUTPUT"] != str(products)
            or os.environ["CARGO_TARGET_DIR"] != str(target)
            or products.resolve(strict=True) != products or not products.is_dir()
            or target.resolve() != target):
        raise ValueError("native and Cargo products must belong to the same candidate")
    included = PRODUCTS.copy()
    if build != "40000":
        included.update(COMPONENTS)
    sources = {dest: products / source for dest, source in included.items()}
    expected = {dest: str(path) for dest, path in sources.items()}
    if build == "40000":
        expected.update(dict.fromkeys(COMPONENTS))
    if json.loads(override, object_pairs_hook=unique) != {
        "bundle": {"macOS": {"bundleVersion": build, "files": expected}}
    }:
        raise ValueError("candidate override does not match the closed native layout")
    for path in (*sources.values(), *STATIC.values()):
        if path.resolve(strict=True) != path or not (path.is_dir() or path.is_file()):
            raise ValueError(f"noncanonical candidate input {path.name}")
    return target / "release", sources | STATIC


def info_plist(build: str) -> bytes:
    config = json.loads((APP / "tauri.conf.json").read_text(encoding="utf-8"), object_pairs_hook=unique)
    info = plistlib.loads((DESKTOP / "Info.plist").read_bytes())
    usage = plistlib.loads((APP / "macos/Info.plist").read_bytes())
    if (config["identifier"] != "com.bill.clashformac"
            or config["version"] != ACTIVE_RELEASE_IDENTITY.product_version
            or config["version"] != info["CFBundleShortVersionString"]
            or config["productName"] != info["CFBundleName"] or config["productName"] != "Clash for Mac"
            or info["CFBundleExecutable"] != "clash-for-mac"
            or info["CFBundleIconFile"] != "icon.icns"
            or set(usage) != {"NSLocationUsageDescription", "NSLocationWhenInUseUsageDescription"}):
        raise ValueError("native application identity does not match candidate metadata")
    info.update(usage)
    info.update(CFBundleIdentifier=config["identifier"], CFBundleVersion=build)
    return plistlib.dumps(info)


def assemble(release: Path, sources: dict[str, Path], info: bytes) -> None:
    binary = release / "clash-for-mac"
    if (binary.resolve(strict=True) != binary or not binary.is_file()
            or not os.access(binary, os.X_OK) or binary.stat().st_nlink != 1):
        raise ValueError("expected a single regular host executable")
    links = subprocess.check_output(["/usr/bin/otool", "-L", binary], text=True)
    if ("WebKit" in links or "WebView" in links or
            "@rpath/CFWNativeBridge.framework/Versions/A/CFWNativeBridge" not in links):
        raise ValueError("unexpected host library dependencies")
    parent = release / "bundle/macos"
    if parent.resolve() != parent:
        raise ValueError("unsafe bundle parent")
    parent.mkdir(parents=True, exist_ok=True)
    app = parent / "Clash for Mac.app"
    if os.path.lexists(app):
        raise FileExistsError("candidate host already exists")
    with tempfile.TemporaryDirectory(dir=parent) as directory:
        staged = Path(directory) / app.name
        contents = staged / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        shutil.copy2(binary, contents / "MacOS/clash-for-mac")
        (contents / "Info.plist").write_bytes(info)
        for relative, source in sources.items():
            destination = contents / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["/usr/bin/ditto", "--noqtn", source, destination], check=True)
        subprocess.run([sys.executable, "-I", "-S", "-B", "-W", "error", DESKTOP / "localize.py",
                        contents / "Resources"], check=True)
        staged.rename(app)


def main(operation: str, features: str, override: str) -> None:
    build = os.environ["CFW_BUILD_NUMBER"]
    release, sources = inputs(build, features, override)
    info = info_plist(build)
    if operation == "assemble":
        assemble(release, sources, info)
    elif operation != "check":
        raise ValueError("unknown host packaging operation")


if __name__ == "__main__":
    main(*sys.argv[1:])
