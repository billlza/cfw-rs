//! Keys and signature files for the download tests.
//!
//! The minisign half is the published minisign pre-hashed test vector, also
//! used by scripts/tests/test_release_verifier_reproducibility.py: it signs
//! the four bytes "test" and names the archive "test". The ML-DSA-65 half
//! belongs to the key that `ML_DSA_SEED` derives. `CRYPTOKIT_SIGNATURE` is that
//! key's signature as Apple CryptoKit made it, the implementation that signs
//! releases; the application checks it with an independent one.
//!
//! A second archive carries the name a release gives its archive, because a
//! check made for a fixed name would pass every vector named "test".

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, Signer as _};
use minisign_verify::PublicKey;
use sha2::{Digest as _, Sha512};

use super::super::UpdateKeys;
use super::super::ml_dsa::{COMMENT_PREFIX, CONTEXT, statement};
use crate::updater::contract::UpdateAuthorization;

pub(super) const VERSION: &str = "9.9.9";
pub(super) const ARCHIVE_NAME: &str = "test";
pub(super) const ARCHIVE: &[u8] = b"test";

const MINISIGN_PUBLIC_KEY: &str = concat!(
    "untrusted comment: minisign public key E7620F1842B4E81F\n",
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
);
/// What follows the untrusted comment in the minisign signature file.
const MINISIGN_SIGNATURE: &str = concat!(
    "RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/",
    "z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n",
    "trusted comment: timestamp:1556193335\tfile:test\n",
    "y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1",
    "FkZZSNCisQbuQY+bHwhEBg==",
);
/// A second archive under a release's archive name: the minisign vector of
/// crates/cfw-release-verifier/src/fixture.rs, whose key's secret half was
/// discarded after signing.
pub(super) const RELEASE_ARCHIVE_NAME: &str = "Clash.for.Mac_9.9.9_aarch64.app.tar.gz";
pub(super) const RELEASE_ARCHIVE: &[u8] = b"cfw-release-verifier fixture archive\n";
const RELEASE_MINISIGN_PUBLIC_KEY: &str = concat!(
    "untrusted comment: minisign public key: 267919DCF0F75EF3\n",
    "RWTzXvfw3Bl5Jmr5VgMZl1SrlE8Ed/CMnpJvBdnW+HbGUd0zbuG5+Sd2",
);
const RELEASE_MINISIGN_SIGNATURE: &str = concat!(
    "RUTzXvfw3Bl5JtJ4aq2USTGz+AJux0iiBRpGbfv5GzaMuigjHSAw9WVZ5b79opDobMzh/",
    "h9l/8XzM13mCBv2y2LPKZEsCiOKiwg=\n",
    "trusted comment: timestamp:1793655264\tfile:Clash.for.Mac_9.9.9_aarch64.app.tar.gz\n",
    "obCFLa64TcxSRzgJ2zj1q6OqaEBkVUmuV4FklWfvnch9eMsmxsEyemXctk+h1rHiKa3HEXNV",
    "2xhyTtKwRDUCCA==",
);
/// The untrusted comment of a signature file made before 0.5.2.
pub(super) const LEGACY_COMMENT: &str = "untrusted comment: signature from minisign secret key";

/// Not a secret: this key exists only for these tests.
pub(super) const ML_DSA_SEED: [u8; 32] = *b"cfw-rs ML-DSA-65 test key seed..";
/// The SHA-256 of the public key CryptoKit derives from `ML_DSA_SEED`.
pub(super) const CRYPTOKIT_PUBLIC_KEY_SHA256: &str =
    "b72b56129a716ee57a65531c02e5acdaea34f2561bf713dc2b91eb358d651ce8";
/// The SHA-512 of `ARCHIVE`, as the statement spells it.
pub(super) const ARCHIVE_SHA512_HEX: &str = concat!(
    "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db2",
    "7ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
);
/// CryptoKit's signature, by that key, of the statement for `ARCHIVE_NAME`
/// and `ARCHIVE`.
pub(super) const CRYPTOKIT_SIGNATURE: &str = concat!(
    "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",
    "GSEl",
);

pub(super) fn keys() -> UpdateKeys {
    UpdateKeys {
        minisign: PublicKey::decode(MINISIGN_PUBLIC_KEY).expect("test minisign key"),
        ml_dsa: ml_dsa_65::KG::keygen_from_seed(&ML_DSA_SEED).0,
    }
}

pub(super) fn archive_sha512(archive: &[u8]) -> [u8; 64] {
    Sha512::digest(archive).into()
}

/// The base64 ML-DSA-65 signature of `message` under `context` by the key
/// that `seed` derives, made by the implementation the application verifies
/// with.
pub(super) fn ml_dsa_sign(seed: &[u8; 32], message: &[u8], context: &[u8]) -> String {
    let (_, secret_key) = ml_dsa_65::KG::keygen_from_seed(seed);
    let signature = secret_key
        .try_sign_with_seed(&[0x5a; 32], message, context)
        .expect("test signature");
    STANDARD.encode(signature)
}

/// The test key's signature of the statement for this name and archive.
pub(super) fn sign_statement(archive_name: &str, archive: &[u8]) -> String {
    ml_dsa_sign(
        &ML_DSA_SEED,
        statement(archive_name, &archive_sha512(archive)).as_bytes(),
        CONTEXT,
    )
}

pub(super) fn hybrid_comment(encoded_ml_dsa_signature: &str) -> String {
    format!("{COMMENT_PREFIX}{encoded_ml_dsa_signature}")
}

/// The base64 signature file whose untrusted comment line is `comment`.
pub(super) fn signature_file(comment: &str) -> String {
    STANDARD.encode(format!("{comment}\n{MINISIGN_SIGNATURE}"))
}

/// An authorization for `VERSION` whose signature file carries `comment`.
pub(super) fn authorization_with(archive_name: &str, comment: &str) -> UpdateAuthorization {
    UpdateAuthorization {
        version: VERSION.into(),
        archive_name: archive_name.into(),
        download_url: "https://github.com/billlza/cfw-rs/releases/download/v9.9.9/test".into(),
        signature: signature_file(comment),
    }
}

/// The keys `RELEASE_ARCHIVE` is signed with.
pub(super) fn release_archive_keys() -> UpdateKeys {
    UpdateKeys {
        minisign: PublicKey::decode(RELEASE_MINISIGN_PUBLIC_KEY).expect("test minisign key"),
        ..keys()
    }
}

/// An authorization for `RELEASE_ARCHIVE` under its own name whose
/// ML-DSA-65 half is this base64 signature.
pub(super) fn release_archive_authorization(encoded_ml_dsa_signature: &str) -> UpdateAuthorization {
    let comment = hybrid_comment(encoded_ml_dsa_signature);
    UpdateAuthorization {
        version: VERSION.into(),
        archive_name: RELEASE_ARCHIVE_NAME.into(),
        download_url: format!(
            "https://github.com/billlza/cfw-rs/releases/download/v9.9.9/{RELEASE_ARCHIVE_NAME}"
        ),
        signature: STANDARD.encode(format!("{comment}\n{RELEASE_MINISIGN_SIGNATURE}")),
    }
}

/// An authorization carrying both release signatures of `ARCHIVE`.
pub(super) fn authorization(archive_name: &str) -> UpdateAuthorization {
    authorization_with(archive_name, &hybrid_comment(CRYPTOKIT_SIGNATURE))
}
