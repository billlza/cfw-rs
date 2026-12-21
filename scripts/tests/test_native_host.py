from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch

from scripts import assemble_native_host as host
from scripts import verify_physical_capture_readiness as readiness
from scripts.release_build_identity import ACTIVE_RELEASE_IDENTITY


class NativeCandidateTests(unittest.TestCase):
    def test_service_icon_sources(self) -> None:
        # Digests of the unmodified images linked by the service homepages.
        icons = {
            "Claude": "733f24f4c52acb15eb0fbded1cf40eb42b4ba8e62b882acac70b6234b50919a8",
            "ChatGPT": "c450a1e3c375bf5c6d1db10327b59a58f5bd6e4990ffdbf6f292e3d161c668de",
            "Anthropic": "40e3900fcb3ad237af6869dbd40e77efc8eb23549c478125b40e563ac74423cb",
            "Cloudflare": "ab6a89b3d8f2a70726480652ab213d5518b4d9825c89f12bb4caa9b275173ce9",
        }
        for name, digest in icons.items():
            with self.subTest(service=name):
                source = host.STATIC[f"Resources/Service-{name}.png"]
                self.assertEqual(source, host.DESKTOP / "service-icons" / f"{name}.png")
                self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), digest)

    def test_frozen_metadata(self) -> None:
        build = ACTIVE_RELEASE_IDENTITY.ga_build
        info = plistlib.loads(host.info_plist(build))
        self.assertEqual(info["CFBundleIdentifier"], "com.bill.clashformac")
        self.assertEqual(info["CFBundleVersion"], build)
        self.assertEqual(info["CFBundleShortVersionString"], ACTIVE_RELEASE_IDENTITY.product_version)
        self.assertIn("NSLocationWhenInUseUsageDescription", info)
        self.assertNotEqual(info["CFBundleIdentifier"], plistlib.loads(
            (host.DESKTOP / "Info.plist").read_bytes())["CFBundleIdentifier"])

    def test_candidate_scopes_and_rejected_overrides(self) -> None:
        base = "physical-release-evidence"
        preview = base + ",native-ui"
        for build, features in (("40000", base), ("50000", preview),
                                (ACTIVE_RELEASE_IDENTITY.ga_build, preview)):
            with self.subTest(build=build), tempfile.TemporaryDirectory() as directory, \
                    patch.object(host, "ROOT", Path(directory).resolve()):
                root = host.lane(build, features)
                native = root / "native-products"
                files = {}
                for key, relative in (host.PRODUCTS | host.COMPONENTS).items():
                    source = native / relative
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.touch()
                    files[key] = None if features == base and key in host.COMPONENTS else str(source)
                override = {"bundle": {"macOS": {"bundleVersion": build, "files": files}}}
                with patch.dict(os.environ, CFW_NATIVE_PRODUCTS_OUTPUT=str(native),
                                CARGO_TARGET_DIR=str(root / "cargo")):
                    encoded = json.dumps(override)
                    release, sources = host.inputs(build, features, encoded)
                    self.assertEqual(release, root / "cargo/release")
                    self.assertEqual(set(sources), set(host.STATIC) | set(host.PRODUCTS)
                                     | (set(host.COMPONENTS) if features == preview else set()))
                    with self.assertRaises(ValueError):
                        host.inputs(build, features, '{"bundle":null,' + encoded[1:])
                    files["Resources/extra.js"] = "/tmp/extra.js"
                    with self.assertRaises(ValueError):
                        host.inputs(build, features, json.dumps(override))
                    with patch.dict(os.environ, CARGO_TARGET_DIR=str(root / "other")):
                        with self.assertRaises(ValueError):
                            host.inputs(build, features, encoded)
                    bridge = native / "CFWNativeBridge.framework"
                    bridge.unlink()
                    bridge.symlink_to(native / "CFWGlobalAuthority")
                    with self.assertRaises(ValueError):
                        host.inputs(build, features, encoded)
        for pair in (("40000", preview), ("50000", base), ("60000", preview), ("50000", "native-ui")):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                host.lane(*pair)


class NativeSourceReadinessTests(unittest.TestCase):
    def test_ffi_export_must_be_unconditional_and_unambiguous(self) -> None:
        source = '#[unsafe(no_mangle)] pub extern "C" fn cfw_start() { startup::start(); }'
        self.assertIn("startup::start", readiness._exported_start_calls(source))
        for decoy in ("#[cfg(test)] " + source, "mod other {" + source + "}", source * 2,
                      "//" + source, source.replace('"C"', '"Rust"'), source.replace("no_mangle", "test")):
            with self.subTest(decoy=decoy):
                self.assertFalse(readiness._exported_start_calls(decoy))

    def test_build_and_swift_decoys(self) -> None:
        root = host.ROOT
        read = readiness._read_text
        self.assertTrue(readiness._native_invocation_ready(root))
        for path, token in (
            (readiness.SWIFT_MAIN_PATH, "cfw_prepare_launch()"),
            (readiness.C_HEADER_PATH, "void cfw_prepare_launch(void);"),
            (readiness.SWIFT_MAIN_PATH, "guard try bridge.claimWindow() else {"),
            (readiness.SWIFT_BRIDGE_PATH, "switch Int(cfw_start(receiveNative, schedule))"),
            (readiness.C_HEADER_PATH, "uint8_t cfw_start("),
            (readiness.NATIVE_BUILD_PATH, "--features physical-release-evidence"),
            (readiness.NATIVE_BUILD_PATH, "native/desktop/macos/*.swift"),
            (readiness.NATIVE_BUILD_PATH, "libcfw_desktop.a"),
            ("scripts/build_unsigned_candidate.sh", "scripts/build_native_host.sh"),
            ("scripts/build_signed_candidate.sh", "scripts/build_native_host.sh"),
        ):
            def omit(root: Path, name: str) -> str:
                source = read(root, name)
                if name == path:
                    self.assertIn(token, source)
                    comment = "#" if path.endswith(".sh") else "//"
                    return source.replace(token, "removed") + "\n" + comment + " " + token
                return source
            with self.subTest(token=token), patch.object(readiness, "_read_text", side_effect=omit):
                self.assertFalse(readiness._native_invocation_ready(root))

    def test_native_cannot_be_authorized_by_a_spare_binary(self) -> None:
        root = host.ROOT
        read = readiness._read_text
        sources = {path: read(root, path) for path in (
            readiness.HOST_LIB_PATH, readiness.HOST_DESKTOP_PATH, readiness.HOST_STARTUP_PATH,
            readiness.HOST_PACKET_TRANSPORT_PATH, readiness.HOST_PACKET_ENGINE_PATH)}
        sources[readiness.HOST_MAIN_PATH] = "fn main() { packet_evidence_transport::run_packet_evidence_transaction(); }"
        cargo = read(root, readiness.HOST_CARGO_PATH)
        build = read(root, readiness.HOST_BUILD_PATH)
        for name, text in ((readiness.HOST_LIB_PATH, "mod desktop;"), (readiness.HOST_DESKTOP_PATH, "startup::start(app)"),
                           (readiness.HOST_DESKTOP_PATH, "Some(launch_context())"),
                           (readiness.HOST_LIB_PATH, "run_packet_evidence_proxy()"),
                           (readiness.HOST_STARTUP_PATH, "run_packet_evidence_transaction(worker)")):
            self.assertIn(text, sources[name])
            broken = {**sources, name: sources[name].replace(text, "removed")}
            with self.subTest(text=text):
                self.assertFalse(readiness._host_control_path_ready(broken, native=True))
        issues = readiness._host_issues(cargo.replace("staticlib", "cdylib"), build, sources,
                                        repository=root)[1]
        self.assertTrue(any("static library" in issue for issue in issues))
