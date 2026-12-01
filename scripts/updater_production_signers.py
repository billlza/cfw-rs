"""Sign one file with both production update keys.

An update is accepted only with two signatures.  ``updater_signing_launcher.py``
has the pinned Tauri signer write the minisign signature, and
``updater_ml_dsa_sign.swift`` then adds the ML-DSA-65 signature to the same
signature file.  Each signer acquires its own key from the login Keychain; this
module opens neither key and hands no secret on.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Callable, Final, Mapping

if __package__:
    from .publication.bounded_process import BoundedProcessError, run_bounded_process
else:
    from publication.bounded_process import BoundedProcessError, run_bounded_process


SYSTEM_PATH: Final = "/usr/bin:/bin:/usr/sbin:/sbin"
XCRUN: Final = "/usr/bin/xcrun"
MAX_SIGNER_OUTPUT_BYTES: Final = 256 * 1024
MAX_RELAYED_REASON_BYTES: Final = 512
SIGNER_TIMEOUT_SECONDS: Final = 600

ProcessRunner = Callable[..., subprocess.CompletedProcess[bytes]]


class ProductionSignerError(RuntimeError):
    """A production update signer was unavailable or did not sign."""


def selected_developer_directory(environment: Mapping[str, str]) -> str:
    """The Developer directory of the Xcode the release shell validated."""

    value = environment.get("DEVELOPER_DIR", "")
    if not value.startswith("/") or not value.endswith("/Contents/Developer"):
        raise ProductionSignerError(
            "the release environment selected no Xcode Developer directory"
        )
    return value


def _stated_reason(stderr: bytes) -> str:
    """The reason updater_ml_dsa_sign.swift gave, if one line is all it wrote."""

    line = stderr.removesuffix(b"\n")
    if (
        line.startswith(b"error: ")
        and len(line) <= MAX_RELAYED_REASON_BYTES
        and all(0x20 <= byte < 0x7F for byte in line)
    ):
        return line.removeprefix(b"error: ").decode("ascii")
    return ""


def _run_signer(
    label: str,
    command: list[str],
    environment: dict[str, str],
    *,
    repository: Path,
    process_runner: ProcessRunner,
    relays_reason: bool,
) -> None:
    try:
        result = process_runner(
            command,
            cwd=repository,
            environment=environment,
            timeout=SIGNER_TIMEOUT_SECONDS,
            output_limit=MAX_SIGNER_OUTPUT_BYTES,
        )
    except (OSError, BoundedProcessError) as error:
        raise ProductionSignerError(
            f"{label} did not complete inside its fixed boundary"
        ) from error
    if not isinstance(result.stdout, bytes) or not isinstance(result.stderr, bytes):
        raise ProductionSignerError(f"{label} failed or emitted diagnostics")
    if result.returncode != 0 or result.stderr:
        reason = _stated_reason(result.stderr) if relays_reason else ""
        raise ProductionSignerError(
            f"{label} failed or emitted diagnostics" + (f": {reason}" if reason else "")
        )


def run_minisign_signer(
    repository: Path,
    target: Path,
    *,
    process_runner: ProcessRunner = run_bounded_process,
) -> None:
    """Have the pinned Tauri signer write ``<target>.sig``."""

    _run_signer(
        "production updater signer",
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-W",
            "error",
            str(repository / "scripts/updater_signing_launcher.py"),
            str(target),
        ],
        {
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": SYSTEM_PATH,
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        repository=repository,
        process_runner=process_runner,
        relays_reason=False,
    )


def run_ml_dsa_signer(
    repository: Path,
    target: Path,
    *,
    developer_directory: str,
    process_runner: ProcessRunner = run_bounded_process,
) -> None:
    """Have updater_ml_dsa_sign.swift add its signature to ``<target>.sig``."""

    _run_signer(
        "production ML-DSA-65 updater signer",
        [
            XCRUN,
            "swift",
            str(repository / "scripts/updater_ml_dsa_sign.swift"),
            str(repository / "apps/cfw-tauri-shell/tauri.conf.json"),
            str(target),
        ],
        {
            "DEVELOPER_DIR": developer_directory,
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": SYSTEM_PATH,
        },
        repository=repository,
        process_runner=process_runner,
        relays_reason=True,
    )


def run_production_signers(
    repository: Path,
    target: Path,
    *,
    process_runner: ProcessRunner = run_bounded_process,
    environment: Mapping[str, str] | None = None,
) -> None:
    """Leave ``<target>.sig`` carrying both production signatures of ``target``."""

    developer_directory = selected_developer_directory(
        os.environ if environment is None else environment
    )
    run_minisign_signer(repository, target, process_runner=process_runner)
    run_ml_dsa_signer(
        repository,
        target,
        developer_directory=developer_directory,
        process_runner=process_runner,
    )


__all__ = [
    "MAX_SIGNER_OUTPUT_BYTES",
    "SIGNER_TIMEOUT_SECONDS",
    "SYSTEM_PATH",
    "ProcessRunner",
    "ProductionSignerError",
    "run_minisign_signer",
    "run_ml_dsa_signer",
    "run_production_signers",
    "selected_developer_directory",
]
