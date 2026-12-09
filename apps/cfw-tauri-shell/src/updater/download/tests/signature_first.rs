//! A signature file that cannot authenticate the archive is refused before
//! the archive is requested. The release is then refused for its
//! authentication, and remembered as such, also while its archive cannot be
//! reached.

use super::vectors::{ARCHIVE_NAME, LEGACY_COMMENT, authorization, authorization_with};
use super::*;
use crate::updater::error::{FailureCategory, UpdateFailure};

/// `authorization` with a download address that names no host, so a request
/// for the archive fails before anything is sent.
fn unreachable(authorization: UpdateAuthorization) -> UpdateAuthorization {
    UpdateAuthorization {
        download_url: "https://".into(),
        ..authorization
    }
}

fn authenticity(code: &'static str) -> UpdateFailure {
    UpdateFailure {
        code,
        category: FailureCategory::Authenticity,
    }
}

#[tokio::test]
async fn a_signature_file_that_cannot_authenticate_the_archive_is_refused_before_it_is_requested() {
    let cases = [
        (
            "a signature file that is not one",
            UpdateAuthorization {
                signature: "not base64".into(),
                ..unreachable(authorization(ARCHIVE_NAME))
            },
            authenticity("signature_invalid"),
        ),
        (
            "a signature for another archive",
            unreachable(authorization("Clash.for.Mac_9.9.9_aarch64.app.tar.gz")),
            authenticity("signature_archive_mismatch"),
        ),
        (
            "a signature file without its ML-DSA-65 signature",
            unreachable(authorization_with(ARCHIVE_NAME, LEGACY_COMMENT)),
            authenticity("ml_dsa_signature_invalid"),
        ),
        (
            // The vectors are signed with a test key, not the release key
            // built into the app.
            "a signature made with another minisign key",
            unreachable(authorization(ARCHIVE_NAME)),
            authenticity("signature_mismatch"),
        ),
    ];
    for (case, authorization, expected) in cases {
        let (_guard, scratch) = scratch();
        let destination = scratch.join("archive");
        let refused = download_verified_archive(
            &authorization,
            &destination,
            &DownloadCancellation::new(),
            |_, _| Ok(()),
        )
        .await
        .expect_err(case);
        assert_eq!(refused.failure(), expected, "{case}: {refused:?}");
        assert!(!destination.exists(), "{case} left a file");
    }
}
