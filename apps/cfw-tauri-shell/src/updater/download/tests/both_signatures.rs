//! An update is authentic only when its minisign and its ML-DSA-65 signature
//! both verify. Neither admits an archive alone, on the download or on the
//! check that follows a process handoff.

use super::super::ml_dsa::{CONTEXT, MlDsaSignature, statement};
use super::vectors::{
    ARCHIVE, ARCHIVE_NAME, LEGACY_COMMENT, RELEASE_ARCHIVE, RELEASE_ARCHIVE_NAME, archive_sha512,
    authorization, authorization_with, hybrid_comment, keys, ml_dsa_sign,
    release_archive_authorization, release_archive_keys, sign_statement,
};
use super::*;

/// What the download and the handoff check make of the same input.
async fn verdicts(authorization: &UpdateAuthorization, archive: &[u8]) -> [Result<[u8; 32]>; 2] {
    verdicts_under(&keys(), authorization, archive).await
}

async fn verdicts_under(
    keys: &UpdateKeys,
    authorization: &UpdateAuthorization,
    archive: &[u8],
) -> [Result<[u8; 32]>; 2] {
    let (_guard, scratch) = scratch();
    let destination = scratch.join("archive");
    let downloaded = receive(keys, authorization, bounds(None), &[archive], &destination).await;
    assert_eq!(
        destination.exists(),
        downloaded.is_ok(),
        "only an authenticated archive is kept"
    );
    let reread = verify_archive_reader(keys, authorization, archive, 1024);
    [downloaded, reread]
}

/// An archive source that must never be consulted.
struct Unread;

impl std::io::Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("the archive was read");
    }
}

/// An authorization for `ARCHIVE_NAME` whose ML-DSA-65 half is this base64
/// signature.
fn with_ml_dsa_half(encoded: &str) -> UpdateAuthorization {
    authorization_with(ARCHIVE_NAME, &hybrid_comment(encoded))
}

#[tokio::test]
async fn an_archive_with_both_signatures_is_accepted() {
    for authorization in [
        authorization(ARCHIVE_NAME),
        with_ml_dsa_half(&sign_statement(ARCHIVE_NAME, ARCHIVE)),
    ] {
        for verdict in verdicts(&authorization, ARCHIVE).await {
            assert_eq!(
                verdict.expect("both signatures verify"),
                <[u8; 32]>::from(Sha256::digest(ARCHIVE))
            );
        }
    }
}

#[tokio::test]
async fn both_signatures_are_checked_for_the_name_of_the_authorized_archive() {
    // Every other archive here is named "test". This one carries a release's
    // archive name, so a check made for any fixed name cannot pass.
    let keys = release_archive_keys();
    let signed =
        release_archive_authorization(&sign_statement(RELEASE_ARCHIVE_NAME, RELEASE_ARCHIVE));
    for verdict in verdicts_under(&keys, &signed, RELEASE_ARCHIVE).await {
        assert_eq!(
            verdict.expect("both signatures verify"),
            <[u8; 32]>::from(Sha256::digest(RELEASE_ARCHIVE))
        );
    }

    let misnamed = release_archive_authorization(&sign_statement(ARCHIVE_NAME, RELEASE_ARCHIVE));
    for verdict in verdicts_under(&keys, &misnamed, RELEASE_ARCHIVE).await {
        assert!(
            matches!(verdict, Err(UpdateError::MlDsaSignatureVerification)),
            "{verdict:?}"
        );
    }
}

#[tokio::test]
async fn a_signature_file_made_before_the_second_signature_is_refused_before_any_byte_is_read() {
    let legacy = authorization_with(ARCHIVE_NAME, LEGACY_COMMENT);
    let keys = keys();
    let (_guard, scratch) = scratch();
    let destination = scratch.join("archive");
    let downloaded = receive_verified_archive(
        &keys,
        &legacy,
        bounds(None),
        unstarted_transfer(),
        &destination,
        &DownloadCancellation::new(),
        |_, _| Ok(()),
    )
    .await;
    let reread = verify_archive_reader(&keys, &legacy, Unread, 1024);
    for verdict in [downloaded, reread] {
        assert!(
            matches!(verdict, Err(UpdateError::InvalidMlDsaSignature)),
            "{verdict:?}"
        );
    }
    assert!(!destination.exists());
}

#[tokio::test]
async fn a_valid_minisign_signature_does_not_admit_an_archive_alone() {
    // The minisign half verifies in every case: it signs these bytes under
    // this name. Only the ML-DSA-65 half is of something else or by someone
    // else.
    let signed = statement(ARCHIVE_NAME, &archive_sha512(ARCHIVE));
    for (case, encoded) in [
        (
            "signed under another name",
            sign_statement("another", ARCHIVE),
        ),
        (
            "signed for other bytes",
            sign_statement(ARCHIVE_NAME, b"tesT"),
        ),
        (
            "signed by another key",
            ml_dsa_sign(&[0x11; 32], signed.as_bytes(), CONTEXT),
        ),
    ] {
        for verdict in verdicts(&with_ml_dsa_half(&encoded), ARCHIVE).await {
            assert!(
                matches!(verdict, Err(UpdateError::MlDsaSignatureVerification)),
                "{case}: {verdict:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_valid_ml_dsa_signature_does_not_admit_an_archive_alone() {
    // The ML-DSA-65 half is the key's signature of exactly the bytes that
    // arrive. The minisign half signs the bytes "test".
    let arriving = b"tesT";
    let authorization = with_ml_dsa_half(&sign_statement(ARCHIVE_NAME, arriving));
    let signature = decode_signature(&authorization.signature).expect("signature file");
    MlDsaSignature::from_untrusted_comment(&signature)
        .expect("well-formed signature")
        .verify(&keys().ml_dsa, ARCHIVE_NAME, &archive_sha512(arriving))
        .expect("the ML-DSA-65 half verifies");

    for verdict in verdicts(&authorization, arriving).await {
        assert!(
            matches!(verdict, Err(UpdateError::SignatureVerification)),
            "{verdict:?}"
        );
    }
}
