"""The ML-DSA-65 update tools, run for real against a stand-in Keychain."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest

from scripts import updater_production_signers as signers
from scripts.tests.updater_ml_dsa_tool_fixture import (
    ACCOUNT,
    KEYGEN_TOOL,
    SERVICE,
    SIGN_TOOL,
    MlDsaToolFixture,
)
from scripts.tests.updater_signature_vectors import (
    LEGACY_COMMENT,
    MINISIGN_PUBLIC_KEY_ENVELOPE,
    MINISIGN_SIGNED_LINES,
    ML_DSA_COMMENT_PREFIX,
    ML_DSA_PUBLIC_KEY,
    ML_DSA_SEED,
    RELEASE_MINISIGN_SIGNED_LINES,
    signature_envelope,
)


REFUSAL = "production ML-DSA-65 updater signer failed or emitted diagnostics: "
ITEM = f"the Keychain item {SERVICE} / {ACCOUNT}"
NO_ITEM = f"{ITEM} is missing, duplicated or synchronized"
NO_SEED = "the Keychain item does not hold a 32-byte seed"
NO_PUBLIC_KEY = "plugins.updater.mlDsa65Pubkey is missing or not an ML-DSA-65 public key"
SEED = ML_DSA_SEED.hex()


def encoded(envelope: str) -> bytes:
    return base64.b64encode(envelope.encode("utf-8"))


class MlDsaToolTestCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="cfw-updater-ml-dsa.")
        self.addCleanup(temporary.cleanup)
        self.fixture = MlDsaToolFixture(Path(temporary.name).resolve(strict=True))
        self.lookup = f"find-generic-password -s {SERVICE} -a {ACCOUNT}"
        self.keychain = str(self.fixture.keychain)


class SigningToolTests(MlDsaToolTestCase):
    def assert_refused(self, reason: str, archive: Path | None = None) -> None:
        with self.assertRaises(signers.ProductionSignerError) as raised:
            self.fixture.sign(archive)
        self.assertEqual(str(raised.exception), REFUSAL + reason)
        self.assertEqual(self.fixture.leftovers(), [])

    def test_it_adds_its_signature_and_keeps_the_minisign_lines(self) -> None:
        result = self.fixture.run_tool(
            SIGN_TOOL, str(self.fixture.configuration), str(self.fixture.archive)
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))

        signed = self.fixture.signature.read_bytes()
        comment, minisign_lines = (
            base64.b64decode(signed, validate=True).decode("utf-8").split("\n", 1)
        )
        self.assertEqual(minisign_lines, MINISIGN_SIGNED_LINES)
        self.assertTrue(comment.startswith(ML_DSA_COMMENT_PREFIX))
        signature = comment.removeprefix(ML_DSA_COMMENT_PREFIX)
        self.assertEqual(len(signature), 4412)
        self.assertEqual(len(base64.b64decode(signature, validate=True)), 3309)
        metadata = self.fixture.signature.lstat()
        self.assertTrue(stat.S_ISREG(metadata.st_mode))
        self.assertEqual((stat.S_IMODE(metadata.st_mode), metadata.st_nlink), (0o600, 1))
        self.assertEqual(self.fixture.leftovers(), [])
        # The item is looked up by its attributes before its secret is requested,
        # both times in the login Keychain alone, and the seed is on no command line.
        self.assertEqual(
            self.fixture.calls(),
            [f"{self.lookup} {self.keychain}", f"{self.lookup} -w {self.keychain}"],
        )

        self.fixture.set_keychain(item=SEED)
        self.assert_refused("the signature file already carries an ML-DSA-65 signature")
        self.assertEqual(self.fixture.signature.read_bytes(), signed)
        self.assertEqual(self.fixture.calls(), [])

    def test_it_signs_an_archive_under_a_release_name(self) -> None:
        archive = self.fixture.stage_release_archive()

        self.fixture.sign(archive)

        signed = Path(f"{archive}.sig").read_bytes()
        comment, minisign_lines = (
            base64.b64decode(signed, validate=True).decode("utf-8").split("\n", 1)
        )
        self.assertEqual(minisign_lines, RELEASE_MINISIGN_SIGNED_LINES)
        self.assertEqual(len(comment.removeprefix(ML_DSA_COMMENT_PREFIX)), 4412)
        self.assertEqual(
            self.fixture.signature.read_bytes(), self.fixture.legacy_signature
        )

    def test_keychain_faults_refuse_and_leave_the_signature_file_alone(self) -> None:
        for item, fault, reason, secret_requested in (
            (None, None, NO_ITEM, False),
            (SEED, "lookup-error", NO_ITEM, False),
            (SEED, "synchronized", NO_ITEM, False),
            (SEED, "duplicate", NO_ITEM, False),
            (SEED, "other-keychain", NO_ITEM, False),
            (SEED, "other-account", NO_ITEM, False),
            (SEED, "other-service", NO_ITEM, False),
            (SEED, "refused", "the Keychain did not release the key seed", True),
            (
                "11" * 32,
                None,
                "the Keychain key is not the key in plugins.updater.mlDsa65Pubkey",
                True,
            ),
            (SEED[:62], None, NO_SEED, True),
            (SEED + "2e", None, NO_SEED, True),
            (SEED.upper(), None, NO_SEED, True),
            ("g" * 64, None, NO_SEED, True),
        ):
            with self.subTest(item=item, fault=fault):
                self.fixture.set_keychain(item=item, fault=fault)
                self.assert_refused(reason)
                self.assertEqual(
                    self.fixture.signature.read_bytes(), self.fixture.legacy_signature
                )
                self.assertEqual(
                    any(" -w " in call for call in self.fixture.calls()),
                    secret_requested,
                )

    def test_a_signature_file_replaced_during_the_read_is_not_overwritten(self) -> None:
        replacement = self.fixture.legacy_signature + b"\n"
        self.fixture.replace_signature_during_the_read(replacement)
        self.assert_refused("the signature file changed while it was signed")
        self.assertEqual(self.fixture.signature.read_bytes(), replacement)

    def test_unsuitable_signature_files_are_refused_before_any_keychain_call(self) -> None:
        signature = self.fixture.signature
        blank_line = "\n" + MINISIGN_SIGNED_LINES.split("\n", 1)[1]
        legacy = signature_envelope(LEGACY_COMMENT)
        another_archive = "the minisign signature does not name this archive"
        for name, contents, reason in (
            ("garbage", b"%%%", "the signature file is not a base64 minisign signature"),
            (
                "one line",
                encoded(LEGACY_COMMENT),
                "the signature file is not a base64 minisign signature",
            ),
            (
                "two lines",
                encoded(f"{LEGACY_COMMENT}\nabc\n"),
                "the signature file is not a four-line minisign signature",
            ),
            (
                "a blank line",
                encoded(f"{LEGACY_COMMENT}\n{blank_line}"),
                "the signature file is not a four-line minisign signature",
            ),
            (
                "no untrusted comment",
                encoded(signature_envelope("comment: signature")),
                "the signature file is not a four-line minisign signature",
            ),
            (
                "four signed lines",
                encoded(f"{legacy}\nextra"),
                "the signature file is not a four-line minisign signature",
            ),
            ("another archive", encoded(legacy.replace("file:test", "file:tesu")), another_archive),
            ("no timestamp", encoded(legacy.replace("timestamp:", "time:")), another_archive),
            ("a third field", encoded(legacy.replace("file:test", "file:test\tx")), another_archive),
            (
                "too large",
                b"A" * (16 * 1024 + 1),
                f"the signature file size is outside 1...16384 bytes: {signature}",
            ),
            ("empty", b"", f"the signature file size is outside 1...16384 bytes: {signature}"),
        ):
            with self.subTest(signature=name):
                self.fixture.write_signature(contents)
                self.fixture.set_keychain(item=SEED)
                self.assert_refused(reason)
                self.assertEqual(signature.read_bytes(), contents)
                self.assertEqual(self.fixture.calls(), [])

        real = self.fixture.stage / "elsewhere.sig"
        real.write_bytes(self.fixture.legacy_signature)
        for name, prepare in (
            ("missing", lambda: None),
            ("symbolic link", lambda: signature.symlink_to(real)),
        ):
            with self.subTest(signature=name):
                signature.unlink(missing_ok=True)
                prepare()
                with self.assertRaises(signers.ProductionSignerError) as raised:
                    self.fixture.sign()
                self.assertEqual(
                    str(raised.exception),
                    f"{REFUSAL}the signature file is not a regular file: {signature}",
                )
                self.assertEqual(real.read_bytes(), self.fixture.legacy_signature)
                self.assertEqual(self.fixture.calls(), [])

    def test_a_stale_temporary_file_is_neither_reused_nor_removed(self) -> None:
        stale = self.fixture.stage / "test.sig.ml-dsa.tmp"
        stale.write_bytes(b"stale")
        with self.assertRaises(signers.ProductionSignerError) as raised:
            self.fixture.sign()
        self.assertEqual(
            str(raised.exception),
            f"{REFUSAL}the new signature file cannot be created beside "
            f"{self.fixture.signature}",
        )
        self.assertEqual(stale.read_bytes(), b"stale")
        self.assertEqual(
            self.fixture.signature.read_bytes(), self.fixture.legacy_signature
        )

    def test_unsuitable_archives_and_keys_are_refused_before_any_keychain_call(self) -> None:
        stage = self.fixture.stage
        minisign_key = base64.b64encode(MINISIGN_PUBLIC_KEY_ENVELOPE.encode()).decode()
        for name, public_key in (
            ("absent", None),
            ("truncated", ML_DSA_PUBLIC_KEY[:2600]),
            ("the minisign key", minisign_key),
        ):
            with self.subTest(public_key=name):
                self.fixture.write_configuration(public_key)
                self.assert_refused(NO_PUBLIC_KEY)
                self.assertEqual(self.fixture.calls(), [])
        self.fixture.write_configuration(ML_DSA_PUBLIC_KEY)

        self.assert_refused("the archive name is not a safe file name", stage / "te:st")
        other = stage / "tesu"
        other.write_bytes(b"test")
        (stage / "tesu.sig").write_bytes(self.fixture.legacy_signature)
        with self.assertRaises(signers.ProductionSignerError) as raised:
            self.fixture.sign(other)
        self.assertEqual(
            str(raised.exception),
            f"{REFUSAL}the minisign signature does not name this archive",
        )
        for name, prepare in (
            ("empty", lambda: self.fixture.archive.write_bytes(b"")),
            ("missing", self.fixture.archive.unlink),
        ):
            with self.subTest(archive=name):
                prepare()
                with self.assertRaises(signers.ProductionSignerError) as raised:
                    self.fixture.sign()
                self.assertEqual(
                    str(raised.exception),
                    f"{REFUSAL}the archive is not a non-empty regular file: "
                    f"{self.fixture.archive}",
                )
        self.assertEqual(self.fixture.calls(), [])
        self.assertEqual(
            self.fixture.signature.read_bytes(), self.fixture.legacy_signature
        )

    def test_the_login_keychain_must_be_a_regular_file(self) -> None:
        reason = f"the login Keychain is not a regular file at {self.keychain}"
        elsewhere = self.fixture.home / "elsewhere.keychain-db"
        self.fixture.keychain.rename(elsewhere)
        self.assert_refused(reason)
        self.fixture.keychain.symlink_to(elsewhere)
        self.assert_refused(reason)
        self.assertEqual(self.fixture.calls(), [])

    def test_it_takes_exactly_the_configuration_and_the_archive(self) -> None:
        usage = b"error: usage: updater_ml_dsa_sign.swift <tauri.conf.json> <archive>\n"
        configuration, archive = str(self.fixture.configuration), str(self.fixture.archive)
        for arguments in ((configuration,), (configuration, archive, f"{archive}.sig")):
            with self.subTest(arguments=len(arguments)):
                result = self.fixture.run_tool(SIGN_TOOL, *arguments)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertEqual(result.stderr, usage)
        self.assertEqual(self.fixture.calls(), [])


class KeyGenerationToolTests(MlDsaToolTestCase):
    def generate(self, *arguments: str) -> tuple[int, str, str]:
        result = self.fixture.run_tool(KEYGEN_TOOL, *arguments)
        return result.returncode, result.stdout.decode(), result.stderr.decode()

    def test_it_stores_a_new_seed_and_prints_only_the_public_key(self) -> None:
        self.fixture.set_keychain(item=None)

        status, output, diagnostics = self.generate()

        self.assertEqual((status, diagnostics), (0, ""))
        created, heading, public_key, digest = output.splitlines()
        self.assertEqual(created, f"Created {SERVICE} / {ACCOUNT} in {self.keychain}.")
        self.assertEqual(heading, "Public key for plugins.updater.mlDsa65Pubkey:")
        self.assertEqual(len(public_key), 2604)
        raw_public_key = base64.b64decode(public_key, validate=True)
        self.assertEqual(len(raw_public_key), 1952)
        self.assertEqual(
            digest,
            f"SHA-256 of the public key: {hashlib.sha256(raw_public_key).hexdigest()}",
        )
        # The seed reaches the Keychain through a pipe and nothing else sees it.
        stored = re.fullmatch(
            rf'add-generic-password -s "{re.escape(SERVICE)}" -a "{ACCOUNT}" '
            r'-l "Clash for Mac updater ML-DSA-65 key" -T "" '
            rf'-w "([0-9a-f]{{64}})" "{re.escape(self.keychain)}"\n',
            self.fixture.stored_command() or "",
        )
        self.assertIsNotNone(stored)
        seed = stored.group(1)
        lookup = f"{self.lookup} {self.keychain}"
        self.assertEqual(self.fixture.calls(), [lookup, "-i", lookup])
        self.assertNotIn(seed, output)
        self.assertEqual(self.fixture.stored_seed(), seed)

        # The signing tool derives the printed key from the stored seed.
        self.fixture.write_configuration(public_key)
        self.fixture.sign()
        self.fixture.write_signature(self.fixture.legacy_signature)
        self.fixture.write_configuration(ML_DSA_PUBLIC_KEY)
        with self.assertRaisesRegex(
            signers.ProductionSignerError, "is not the key in plugins.updater"
        ):
            self.fixture.sign()

    def test_an_existing_item_is_left_alone(self) -> None:
        status, output, diagnostics = self.generate()

        self.assertEqual((status, output), (1, ""))
        self.assertEqual(
            diagnostics,
            f"error: {SERVICE} / {ACCOUNT} already exists in the login Keychain; "
            "it was left alone\n",
        )
        self.assertEqual(self.fixture.calls(), [f"{self.lookup} {self.keychain}"])
        self.assertIsNone(self.fixture.stored_command())
        self.assertEqual(self.fixture.stored_seed(), SEED)

    def test_keychain_faults_print_no_public_key(self) -> None:
        unconfirmed = (
            f"error: the new item could not be confirmed in {self.keychain}; open "
            f"Keychain Access, look for {SERVICE} / {ACCOUNT} in every keychain, and "
            "delete it before running this again\n"
        )
        for fault, diagnostics, stored in (
            (
                "lookup-error",
                "error: the Keychain lookup failed: security: the lookup broke\n\n",
                False,
            ),
            (
                "add-refused",
                "error: the Keychain refused the new item: security: the item was "
                "refused\n\n",
                True,
            ),
            ("add-lost", unconfirmed, True),
            ("other-keychain", unconfirmed, True),
            ("other-account", unconfirmed, True),
            ("other-service", unconfirmed, True),
            ("synchronized", unconfirmed, True),
            ("duplicate", unconfirmed, True),
        ):
            with self.subTest(fault=fault):
                self.fixture.set_keychain(item=None, fault=fault)
                self.assertEqual(self.generate(), (1, "", diagnostics))
                self.assertEqual(self.fixture.stored_command() is not None, stored)

    def test_it_refuses_arguments_and_a_missing_login_keychain(self) -> None:
        self.fixture.set_keychain(item=None)
        self.assertEqual(
            self.generate("extra"),
            (1, "", "error: usage: xcrun swift scripts/updater_ml_dsa_keygen.swift\n"),
        )
        refusal = f"error: the login Keychain is not a regular file at {self.keychain}\n"
        elsewhere = self.fixture.home / "elsewhere.keychain-db"
        self.fixture.keychain.rename(elsewhere)
        self.assertEqual(self.generate(), (1, "", refusal))
        self.fixture.keychain.symlink_to(elsewhere)
        self.assertEqual(self.generate(), (1, "", refusal))
        self.assertEqual(self.fixture.calls(), [])


if __name__ == "__main__":
    unittest.main()
