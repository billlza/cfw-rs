"""Run the reviewed ML-DSA-65 update tools without a Keychain.

A fixture repository holds copies of the two Swift tools that differ from the
reviewed sources in exactly the two lines that name the machine: the path of
the security tool and the home directory.  A stand-in takes the place of
/usr/bin/security.  It never touches a Keychain: the files beside it are its
whole state, and it records every command line and its input.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
import subprocess

from scripts import updater_production_signers as signers
from scripts.publication.bounded_process import run_bounded_process
from scripts.tests.updater_signature_vectors import (
    ARCHIVE,
    ARCHIVE_NAME,
    LEGACY_COMMENT,
    MINISIGN_PUBLIC_KEY_ENVELOPE,
    ML_DSA_PUBLIC_KEY,
    ML_DSA_SEED,
    RELEASE_ARCHIVE,
    RELEASE_ARCHIVE_NAME,
    RELEASE_MINISIGN_SIGNED_LINES,
    signature_envelope,
    tauri_configuration,
)


REPOSITORY = Path(__file__).resolve().parents[2]
SECURITY_LINE = 'let securityTool = "/usr/bin/security"\n'
HOME_LINE = (
    "let userHome = getpwuid(getuid())"
    ".flatMap { $0.pointee.pw_dir }.map { String(cString: $0) }\n"
)
SIGN_TOOL = "scripts/updater_ml_dsa_sign.swift"
KEYGEN_TOOL = "scripts/updater_ml_dsa_keygen.swift"
SERVICE = "com.bill.clashformac.release.updater"
ACCOUNT = "updater-mldsa65-v1"
TOOL_TIMEOUT_SECONDS = 300

# The stand-in models one keychain that holds at most one item.  ``item`` is
# that item's secret, ``fault`` names what goes wrong, ``calls.log`` and
# ``stdin.txt`` record how the tool used it.
SECURITY_STAND_IN = r"""#!/bin/bash
set -u
here="$(cd "$(/usr/bin/dirname "$0")" && /bin/pwd -P)"
fault="$(/bin/cat "$here/fault" 2>/dev/null || true)"
printf '%s\n' "$*" >>"$here/calls.log"
case "${1:-}" in
  find-generic-password)
    keychain="${!#}"
    if [[ "$fault" == lookup-error ]]; then
      echo "security: the lookup broke" >&2
      exit 51
    fi
    [[ -f "$here/item" ]] || exit 44
    for argument in "$@"; do
      if [[ "$argument" == -w ]]; then
        [[ "$fault" == refused ]] && exit 128
        if [[ "$fault" == replace-signature ]]; then
          /bin/cp "$here/replacement" "$(/bin/cat "$here/replacement-target")"
        fi
        /bin/cat "$here/item"
        exit 0
      fi
    done
    [[ "$fault" == other-keychain ]] && keychain="/elsewhere/other.keychain-db"
    printf 'keychain: "%s"\nversion: 512\nclass: "genp"\nattributes:\n' "$keychain"
    account="updater-mldsa65-v1"
    service="com.bill.clashformac.release.updater"
    [[ "$fault" == other-account ]] && account="another-account"
    [[ "$fault" == other-service ]] && service="com.example.another"
    printf '    "acct"<blob>="%s"\n' "$account"
    printf '    "svce"<blob>="%s"\n' "$service"
    [[ "$fault" == synchronized ]] && printf '    "sync"<blob>="1"\n'
    [[ "$fault" == duplicate ]] && printf 'class: "genp"\n'
    exit 0
    ;;
  -i)
    /bin/cat >"$here/stdin.txt"
    if [[ "$fault" == add-refused ]]; then
      echo "security: the item was refused" >&2
      exit 45
    fi
    if [[ "$fault" != add-lost &&
      "$(/bin/cat "$here/stdin.txt")" =~ -w\ \"([0-9a-f]{64})\" ]]; then
      printf '%s\n' "${BASH_REMATCH[1]}" >"$here/item"
    fi
    exit 0
    ;;
esac
echo "unexpected call: $*" >&2
exit 99
"""


class MlDsaToolFixture:
    """Patched tool copies, their stand-in Keychain and one staged archive."""

    def __init__(self, root: Path) -> None:
        self.developer_directory = signers.selected_developer_directory(os.environ)
        self.repository = root / "repository"
        self.home = root / "home"
        self.state = root / "security"
        self.stage = root / "stage"
        self.keychain = self.home / "Library/Keychains/login.keychain-db"
        self.configuration = self.repository / "apps/cfw-tauri-shell/tauri.conf.json"
        for directory in (
            self.repository / "scripts",
            self.configuration.parent,
            self.keychain.parent,
            self.state,
            self.stage,
        ):
            directory.mkdir(parents=True, mode=0o700)
        self.keychain.write_bytes(b"not a keychain\n")
        self.security = self.state / "security"
        self.security.write_text(SECURITY_STAND_IN, encoding="utf-8")
        self.security.chmod(0o700)
        for tool in (SIGN_TOOL, KEYGEN_TOOL):
            source = (REPOSITORY / tool).read_text(encoding="utf-8")
            if source.count(SECURITY_LINE) != 1 or source.count(HOME_LINE) != 1:
                raise AssertionError(f"{tool} no longer names the machine in two lines")
            patched = source.replace(
                SECURITY_LINE, f'let securityTool = "{self.security}"\n'
            ).replace(HOME_LINE, f'let userHome: String? = "{self.home}"\n')
            (self.repository / tool).write_text(patched, encoding="utf-8")
        self.write_configuration(ML_DSA_PUBLIC_KEY)
        self.archive = self.stage / ARCHIVE_NAME
        self.signature = self.stage / f"{ARCHIVE_NAME}.sig"
        self.legacy_signature = base64.b64encode(
            signature_envelope(LEGACY_COMMENT).encode("utf-8")
        )
        self.archive.write_bytes(ARCHIVE)
        self.write_signature(self.legacy_signature)
        self.set_keychain(item=ML_DSA_SEED.hex())

    def write_configuration(
        self,
        ml_dsa_public_key: str | None,
        minisign_public_key_envelope: str = MINISIGN_PUBLIC_KEY_ENVELOPE,
    ) -> None:
        self.configuration.write_bytes(
            tauri_configuration(ml_dsa_public_key, minisign_public_key_envelope)
        )

    def stage_release_archive(self) -> Path:
        """Stage the archive that is named as a release names its archive."""

        archive = self.stage / RELEASE_ARCHIVE_NAME
        archive.write_bytes(RELEASE_ARCHIVE)
        signature = self.stage / f"{RELEASE_ARCHIVE_NAME}.sig"
        signature.write_bytes(
            base64.b64encode(
                signature_envelope(
                    LEGACY_COMMENT, RELEASE_MINISIGN_SIGNED_LINES
                ).encode("utf-8")
            )
        )
        signature.chmod(0o600)
        return archive

    def write_signature(self, contents: bytes) -> None:
        self.signature.write_bytes(contents)
        self.signature.chmod(0o600)

    def set_keychain(self, *, item: str | None, fault: str | None = None) -> None:
        """Reset the stand-in: the secret it holds, what fails, and its records."""

        for name, value in (("item", item), ("fault", fault)):
            path = self.state / name
            path.unlink(missing_ok=True)
            if value is not None:
                path.write_text(f"{value}\n", encoding="ascii")
        for record in ("calls.log", "stdin.txt"):
            (self.state / record).unlink(missing_ok=True)

    def replace_signature_during_the_read(self, contents: bytes) -> None:
        """Have the stand-in swap the signature file while it releases the seed."""

        (self.state / "replacement").write_bytes(contents)
        (self.state / "replacement-target").write_text(
            f"{self.signature}\n", encoding="utf-8"
        )
        self.set_keychain(item=ML_DSA_SEED.hex(), fault="replace-signature")

    def calls(self) -> list[str]:
        """The stand-in's command lines so far, oldest first."""

        log = self.state / "calls.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def stored_command(self) -> str | None:
        """What the key generator sent to ``security -i``, if anything."""

        record = self.state / "stdin.txt"
        return record.read_text(encoding="utf-8") if record.exists() else None

    def stored_seed(self) -> str | None:
        item = self.state / "item"
        return item.read_text(encoding="ascii").strip() if item.exists() else None

    def sign(self, archive: Path | None = None) -> None:
        """Run the signing tool as the production signer boundary runs it."""

        signers.run_ml_dsa_signer(
            self.repository,
            self.archive if archive is None else archive,
            developer_directory=self.developer_directory,
            process_runner=run_bounded_process,
        )

    def run_tool(self, tool: str, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        """Run one tool directly in the closed environment of the signer."""

        return run_bounded_process(
            [signers.XCRUN, "swift", str(self.repository / tool), *arguments],
            cwd=self.repository,
            environment={
                "DEVELOPER_DIR": self.developer_directory,
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": signers.SYSTEM_PATH,
            },
            timeout=TOOL_TIMEOUT_SECONDS,
            output_limit=signers.MAX_SIGNER_OUTPUT_BYTES,
        )

    def leftovers(self) -> list[str]:
        """Files in the staging directory besides the archive and its signature."""

        expected = {self.archive.name, self.signature.name}
        return sorted(
            path.name for path in self.stage.iterdir() if path.name not in expected
        )
