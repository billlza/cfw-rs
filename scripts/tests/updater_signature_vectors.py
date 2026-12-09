"""Update signature vectors shared by the release tool tests.

The minisign half is the published minisign pre-hashed test vector: it signs
the four bytes "test" and names the archive "test".  The ML-DSA-65 half
belongs to the key the public seed ``ML_DSA_SEED`` derives.  Apple CryptoKit,
which signs releases, made ``ML_DSA_SIGNATURE`` over the statement for that
archive; the verifiers check it with another implementation.

A second archive carries the name a release gives its archive, because a
statement made for a fixed name would pass every vector named "test".  It is
the minisign vector of crates/cfw-release-verifier/src/fixture.rs, whose key's
secret half was discarded after signing.
"""

from __future__ import annotations

import base64
import json


ARCHIVE_NAME = "test"
ARCHIVE = b"test"
MINISIGN_PUBLIC_KEY_ENVELOPE = (
    "untrusted comment: minisign public key E7620F1842B4E81F\n"
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
)
# What follows the untrusted comment in the minisign signature file.
MINISIGN_SIGNED_LINES = (
    "RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/"
    "z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n"
    "trusted comment: timestamp:1556193335\tfile:test\n"
    "y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1"
    "FkZZSNCisQbuQY+bHwhEBg=="
)
RELEASE_ARCHIVE_NAME = "Clash.for.Mac_9.9.9_aarch64.app.tar.gz"
RELEASE_ARCHIVE = b"cfw-release-verifier fixture archive\n"
RELEASE_MINISIGN_PUBLIC_KEY_ENVELOPE = (
    "untrusted comment: minisign public key: 267919DCF0F75EF3\n"
    "RWTzXvfw3Bl5Jmr5VgMZl1SrlE8Ed/CMnpJvBdnW+HbGUd0zbuG5+Sd2"
)
RELEASE_MINISIGN_SIGNED_LINES = (
    "RUTzXvfw3Bl5JtJ4aq2USTGz+AJux0iiBRpGbfv5GzaMuigjHSAw9WVZ5b79opDobMzh/"
    "h9l/8XzM13mCBv2y2LPKZEsCiOKiwg=\n"
    "trusted comment: timestamp:1793655264\tfile:Clash.for.Mac_9.9.9_aarch64.app.tar.gz\n"
    "obCFLa64TcxSRzgJ2zj1q6OqaEBkVUmuV4FklWfvnch9eMsmxsEyemXctk+h1rHiKa3HEXNV"
    "2xhyTtKwRDUCCA=="
)
# The untrusted comment of a signature file that has no ML-DSA-65 half yet.
LEGACY_COMMENT = "untrusted comment: signature from minisign secret key"
ML_DSA_COMMENT_PREFIX = "untrusted comment: cfw-rs ml-dsa-65 v1 "
# Not a secret: this key exists only for tests.
ML_DSA_SEED = b"cfw-rs ML-DSA-65 test key seed.."
ML_DSA_PUBLIC_KEY = (
    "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"
    "dVuEK6K7pWVNSRNc+1Q="
)
ML_DSA_SIGNATURE = (
    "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"
    "GSEl"
)


def signature_envelope(
    comment: str, minisign_signed_lines: str = MINISIGN_SIGNED_LINES
) -> str:
    """The four signature lines whose untrusted comment line is ``comment``."""

    return f"{comment}\n{minisign_signed_lines}"


def tauri_configuration(
    ml_dsa_public_key: str | None = ML_DSA_PUBLIC_KEY,
    minisign_public_key_envelope: str = MINISIGN_PUBLIC_KEY_ENVELOPE,
) -> bytes:
    """A Tauri configuration embedding these keys."""

    updater = {
        "pubkey": base64.b64encode(
            minisign_public_key_envelope.encode("utf-8")
        ).decode("ascii")
    }
    if ml_dsa_public_key is not None:
        updater["mlDsa65Pubkey"] = ml_dsa_public_key
    return json.dumps(
        {"plugins": {"updater": updater}},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
