from pathlib import Path
import tempfile
import tomllib
import unittest

from scripts.tests.release_identity_fixture import next_patch
from scripts.release_artifact_set import (
    ArtifactSetError,
    RELEASE_VERIFIER_ISOLATED_WORKSPACE,
    _validate_isolated_release_verifier_lock,
)


class ReleaseVerifierLockTests(unittest.TestCase):
    def test_product_and_isolated_verifier_share_the_workspace_rust_version(self) -> None:
        root = Path(__file__).resolve().parents[2]
        workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        isolated = tomllib.loads(RELEASE_VERIFIER_ISOLATED_WORKSPACE)["workspace"]
        self.assertEqual(isolated["package"]["rust-version"], workspace["package"]["rust-version"])
        for member in workspace["members"]:
            with self.subTest(member=member):
                manifest = (root / member / "Cargo.toml").read_text(encoding="utf-8")
                self.assertEqual(tomllib.loads(manifest)["package"].get("rust-version"), {"workspace": True})

    def test_isolated_verifier_uses_the_product_ml_dsa_dependency(self) -> None:
        root = Path(__file__).resolve().parents[2]
        product = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        isolated = tomllib.loads(RELEASE_VERIFIER_ISOLATED_WORKSPACE)["workspace"]
        self.assertEqual(isolated["dependencies"]["fips204"], product["dependencies"]["fips204"])

    def test_interoperability_and_product_lock_the_same_ml_dsa_source(self) -> None:
        root = Path(__file__).resolve().parents[2]

        def identity(path: Path) -> tuple[str, str, str]:
            packages = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
            matches = [package for package in packages if package["name"] == "fips204"]
            self.assertEqual(len(matches), 1, path)
            package = matches[0]
            return package["version"], package["source"], package["checksum"]

        product = identity(root / "Cargo.lock")
        interop = identity(root / "tools" / "update-signature-interop" / "Cargo.lock")
        self.assertEqual(interop, product)

    def test_isolated_local_package_must_match_the_source_owned_identity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Cargo.lock"
            for version in ("0.4.0", "0.5.0"):
                with self.subTest(version=version):
                    path.write_text(
                        'version = 4\n[[package]]\nname = "cfw-release-verifier"\n'
                        f'version = "{version}"\n', encoding="utf-8"
                    )
                    expected = ("cfw-release-verifier", version)
                    digest = _validate_isolated_release_verifier_lock(path, {"crates": []}, expected)
                    self.assertRegex(digest, "^[0-9a-f]{64}$")
                    for wrong in (("different", version), ("cfw-release-verifier", next_patch(version))):
                        with self.assertRaisesRegex(ArtifactSetError, "unexpected local package"):
                            _validate_isolated_release_verifier_lock(path, {"crates": []}, wrong)
                    with path.open("a", encoding="utf-8") as stream:
                        stream.write('[[package]]\nname = "extra-local-package"\nversion = "1.0.0"\n')
                    with self.assertRaisesRegex(ArtifactSetError, "unexpected local package"):
                        _validate_isolated_release_verifier_lock(path, {"crates": []}, expected)


if __name__ == "__main__":
    unittest.main()
