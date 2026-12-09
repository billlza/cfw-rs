"""The fixed boundaries of the two production update signers."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts import updater_production_signers as signers
from scripts.publication.bounded_process import BoundedProcessError


REPOSITORY = Path("/fixture/repository")
TARGET = Path("/fixture/private/challenge.json")
DEVELOPER_DIRECTORY = "/fixture/Xcode.app/Contents/Developer"
# What a release shell holds besides the selected Xcode must not reach a signer.
SHELL_ENVIRONMENT = {
    "DEVELOPER_DIR": DEVELOPER_DIRECTORY,
    "HOME": "/fixture/home",
    "PATH": "/fixture/sealed/bin:/usr/bin",
    "TAURI_SIGNING_PRIVATE_KEY_PASSWORD": "fixture-must-not-be-handed-on",
}
MINISIGN_FAILURE = "production updater signer failed or emitted diagnostics"
ML_DSA_FAILURE = "production ML-DSA-65 updater signer failed or emitted diagnostics"

Call = tuple[list[str], Path, dict[str, str], int, int]
Outcome = subprocess.CompletedProcess[bytes] | BaseException


class RecordingRunner:
    """Answers each signer in turn and records how it was started."""

    def __init__(self, *outcomes: Outcome) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[Call] = []

    def __call__(
        self,
        command: list[str],
        *,
        cwd: Path,
        environment: dict[str, str],
        timeout: int,
        output_limit: int,
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((command, cwd, environment, timeout, output_limit))
        outcome = self.outcomes.pop(0) if self.outcomes else completed()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def completed(
    returncode: int = 0, stdout: object = b"", stderr: object = b""
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(["fixture"], returncode, stdout, stderr)


def sign(runner: RecordingRunner) -> None:
    signers.run_production_signers(
        REPOSITORY, TARGET, process_runner=runner, environment=SHELL_ENVIRONMENT
    )


class ProductionSignerBoundaryTests(unittest.TestCase):
    def assert_refused(self, runner: RecordingRunner, message: str) -> None:
        with self.assertRaises(signers.ProductionSignerError) as raised:
            sign(runner)
        self.assertEqual(str(raised.exception), message)

    def test_both_signers_run_in_order_inside_their_fixed_boundaries(self) -> None:
        runner = RecordingRunner(completed(stdout=b"signed\n"), completed())

        sign(runner)

        self.assertEqual(
            runner.calls,
            [
                (
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-B",
                        "-W",
                        "error",
                        "/fixture/repository/scripts/updater_signing_launcher.py",
                        "/fixture/private/challenge.json",
                    ],
                    REPOSITORY,
                    {
                        "LANG": "C",
                        "LC_ALL": "C",
                        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                        "PYTHONDONTWRITEBYTECODE": "1",
                    },
                    600,
                    256 * 1024,
                ),
                (
                    [
                        "/usr/bin/xcrun",
                        "swift",
                        "/fixture/repository/scripts/updater_ml_dsa_sign.swift",
                        "/fixture/repository/apps/cfw-tauri-shell/tauri.conf.json",
                        "/fixture/private/challenge.json",
                    ],
                    REPOSITORY,
                    {
                        "DEVELOPER_DIR": DEVELOPER_DIRECTORY,
                        "LANG": "C",
                        "LC_ALL": "C",
                        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                    },
                    600,
                    256 * 1024,
                ),
            ],
        )
        for _command, _cwd, environment, _timeout, _limit in runner.calls:
            self.assertFalse(
                any("KEY" in name or "PASSWORD" in name for name in environment)
            )

    def test_the_selected_xcode_comes_from_the_process_environment(self) -> None:
        runner = RecordingRunner()
        with patch.dict(os.environ, {"DEVELOPER_DIR": DEVELOPER_DIRECTORY}):
            signers.run_production_signers(REPOSITORY, TARGET, process_runner=runner)
        self.assertEqual(runner.calls[1][2]["DEVELOPER_DIR"], DEVELOPER_DIRECTORY)

        runner = RecordingRunner()
        with patch.dict(os.environ), self.assertRaisesRegex(
            signers.ProductionSignerError, "selected no Xcode Developer directory"
        ):
            os.environ.pop("DEVELOPER_DIR", None)
            signers.run_production_signers(REPOSITORY, TARGET, process_runner=runner)
        self.assertEqual(runner.calls, [])

    def test_no_signer_starts_without_a_selected_xcode(self) -> None:
        for selection in (
            None,
            "",
            "Xcode.app/Contents/Developer",
            "/Applications/Xcode.app",
            "/Applications/Xcode.app/Contents/Developer/",
            "/Applications/Xcode.app/Contents/Developer/usr",
        ):
            environment = {} if selection is None else {"DEVELOPER_DIR": selection}
            runner = RecordingRunner()
            with self.subTest(selection=selection), self.assertRaisesRegex(
                signers.ProductionSignerError,
                "^the release environment selected no Xcode Developer directory$",
            ):
                signers.run_production_signers(
                    REPOSITORY, TARGET, process_runner=runner, environment=environment
                )
            self.assertEqual(runner.calls, [])

    def test_a_failed_minisign_signer_stops_before_the_second_signer(self) -> None:
        # Whatever the Tauri signer wrote is never relayed.
        for outcome in (
            completed(returncode=9),
            completed(returncode=1, stderr=b"error: a reason of its own\n"),
            completed(stderr=b"error: a reason of its own\n"),
            completed(stderr=b"warning\n"),
            completed(stdout="text"),
            completed(stderr=None),
        ):
            runner = RecordingRunner(outcome)
            with self.subTest(outcome=outcome):
                self.assert_refused(runner, MINISIGN_FAILURE)
                self.assertEqual(len(runner.calls), 1)

    def test_a_failed_ml_dsa_signer_gives_the_reason_the_tool_stated(self) -> None:
        reason = "the Keychain did not release the key seed"
        for outcome in (
            completed(returncode=1, stderr=f"error: {reason}\n".encode()),
            completed(returncode=1, stderr=f"error: {reason}".encode()),
            # A stated reason is a failure even when the tool exits successfully.
            completed(stderr=f"error: {reason}\n".encode()),
        ):
            runner = RecordingRunner(completed(), outcome)
            with self.subTest(outcome=outcome):
                self.assert_refused(runner, f"{ML_DSA_FAILURE}: {reason}")
                self.assertEqual(len(runner.calls), 2)

    def test_only_one_printable_line_of_the_ml_dsa_signer_is_relayed(self) -> None:
        longest = b"error: " + b"r" * (signers.MAX_RELAYED_REASON_BYTES - 7)
        runner = RecordingRunner(completed(), completed(returncode=1, stderr=longest))
        self.assert_refused(runner, f"{ML_DSA_FAILURE}: {'r' * 505}")

        for stderr in (
            b"",
            b"warning: deprecated\n",
            b"the Keychain did not release the key seed\n",
            b"error: first\nerror: second\n",
            b"error: first\n\n",
            b"error: caf\xc3\xa9\n",
            b"error: \x1b[31mred\n",
            b"error: tab\there\n",
            b"error: delete\x7fhere\n",
            longest + b"r",
            "error: text\n",
            None,
        ):
            for returncode in (0, 1):
                if returncode == 0 and stderr == b"":
                    continue  # That is the signer succeeding.
                outcome = completed(returncode=returncode, stderr=stderr)
                runner = RecordingRunner(completed(), outcome)
                with self.subTest(stderr=stderr, returncode=returncode):
                    self.assert_refused(runner, ML_DSA_FAILURE)

    def test_a_signer_that_does_not_complete_fails_closed(self) -> None:
        for failure in (
            BoundedProcessError("timeout", "bounded command timed out"),
            OSError("fixture"),
        ):
            with self.subTest(signer="minisign", failure=failure):
                runner = RecordingRunner(failure)
                self.assert_refused(
                    runner,
                    "production updater signer did not complete inside its "
                    "fixed boundary",
                )
                self.assertEqual(len(runner.calls), 1)
            with self.subTest(signer="ML-DSA-65", failure=failure):
                runner = RecordingRunner(completed(), failure)
                self.assert_refused(
                    runner,
                    "production ML-DSA-65 updater signer did not complete inside "
                    "its fixed boundary",
                )

    def test_unexpected_runner_failures_are_not_absorbed(self) -> None:
        runner = RecordingRunner(completed(), ValueError("fixture"))
        with self.assertRaisesRegex(ValueError, "^fixture$"):
            sign(runner)


if __name__ == "__main__":
    unittest.main()
