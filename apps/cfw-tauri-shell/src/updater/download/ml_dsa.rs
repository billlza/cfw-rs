//! The ML-DSA-65 (FIPS 204) half of the update signature.
//!
//! An update is signed twice. The minisign signature file keeps its four
//! lines; its first line, the untrusted comment that minisign does not
//! authenticate and that releases up to 0.5.1 ignore, carries an ML-DSA-65
//! signature of a statement naming the archive and the SHA-512 of its bytes.
//! An update installs only when both signatures verify. Keep this format
//! identical to the release tooling that makes and checks it:
//! scripts/updater_ml_dsa_sign.swift and crates/cfw-release-verifier.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use minisign_verify::Signature;
use sha2::{Digest as _, Sha256, Sha512};

use super::super::error::{Result, UpdateError};

/// The FIPS 204 context string. It keeps these statements apart from any
/// other message the key might ever sign.
pub(super) const CONTEXT: &[u8] = b"cfw-rs update archive v1";
/// The untrusted comment line up to the signature, which follows in
/// standard base64. A signature is 3309 bytes, so that is exactly 4412
/// characters without padding.
pub(super) const COMMENT_PREFIX: &str = "untrusted comment: cfw-rs ml-dsa-65 v1 ";
const EMBEDDED_PUBLIC_KEY_POINTER: &str = "/plugins/updater/mlDsa65Pubkey";

/// The release's ML-DSA-65 public key from the embedded updater configuration.
pub(super) fn embedded_public_key(config: &serde_json::Value) -> Result<ml_dsa_65::PublicKey> {
    let encoded = config
        .pointer(EMBEDDED_PUBLIC_KEY_POINTER)
        .and_then(serde_json::Value::as_str)
        .ok_or(UpdateError::InvalidMlDsaPublicKey)?;
    let bytes = STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| <[u8; ml_dsa_65::PK_LEN]>::try_from(bytes).ok())
        .ok_or(UpdateError::InvalidMlDsaPublicKey)?;
    ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|_| UpdateError::InvalidMlDsaPublicKey)
}

/// An ML-DSA-65 signature read from a minisign signature file.
pub(super) struct MlDsaSignature([u8; ml_dsa_65::SIG_LEN]);

impl MlDsaSignature {
    /// Reads the signature from the untrusted comment. A signature file
    /// without one, as every release up to 0.5.1 made, is refused.
    pub(super) fn from_untrusted_comment(signature: &Signature) -> Result<Self> {
        signature
            .untrusted_comment()
            .strip_prefix(COMMENT_PREFIX)
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .and_then(|bytes| <[u8; ml_dsa_65::SIG_LEN]>::try_from(bytes).ok())
            .map(Self)
            .ok_or(UpdateError::InvalidMlDsaSignature)
    }

    /// Verifies the signature of the statement for exactly this archive.
    pub(super) fn verify(
        &self,
        key: &ml_dsa_65::PublicKey,
        archive_name: &str,
        sha512: &[u8; 64],
    ) -> Result<()> {
        let statement = statement(archive_name, sha512);
        if key.verify(statement.as_bytes(), &self.0, CONTEXT) {
            Ok(())
        } else {
            Err(UpdateError::MlDsaSignatureVerification)
        }
    }
}

/// The signed statement: a `file` and a `sha512` line, each ending in a
/// newline. The archive name is the one the update's version and target
/// determine, as in the minisign trusted comment, so the statement binds
/// both. Callers pass a name that already matched that authenticated
/// comment and therefore holds no newline.
pub(super) fn statement(archive_name: &str, sha512: &[u8; 64]) -> String {
    let mut statement = format!("file={archive_name}\nsha512=");
    for byte in sha512 {
        write!(statement, "{byte:02x}").expect("writing to a String cannot fail");
    }
    statement.push('\n');
    statement
}

/// The SHA-256 that later stages bind to, and the SHA-512 that the ML-DSA
/// statement names, computed in one pass over the archive bytes.
#[derive(Default)]
pub(super) struct ArchiveDigests {
    sha256: Sha256,
    sha512: Sha512,
}

impl ArchiveDigests {
    pub(super) fn update(&mut self, bytes: &[u8]) {
        self.sha256.update(bytes);
        self.sha512.update(bytes);
    }

    pub(super) fn finalize(self) -> ([u8; 32], [u8; 64]) {
        (self.sha256.finalize().into(), self.sha512.finalize().into())
    }
}
