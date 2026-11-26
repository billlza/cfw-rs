//! The ML-DSA-65 half on its own: where its signature is read from, what the
//! signature covers and which key it is checked against.

use fips204::traits::SerDes as _;

use super::super::ml_dsa::{
    COMMENT_PREFIX, CONTEXT, MlDsaSignature, embedded_public_key, statement,
};
use super::vectors::{
    ARCHIVE, ARCHIVE_NAME, ARCHIVE_SHA512_HEX, CRYPTOKIT_PUBLIC_KEY_SHA256, CRYPTOKIT_SIGNATURE,
    LEGACY_COMMENT, ML_DSA_SEED, archive_sha512, hybrid_comment, keys, ml_dsa_sign, sign_statement,
    signature_file,
};
use super::*;

fn read(comment: &str) -> Result<MlDsaSignature> {
    let signature = decode_signature(&signature_file(comment)).expect("signature file");
    MlDsaSignature::from_untrusted_comment(&signature)
}

fn verify(encoded: &str, archive_name: &str, archive: &[u8]) -> Result<()> {
    read(&hybrid_comment(encoded))
        .expect("well-formed signature")
        .verify(&keys().ml_dsa, archive_name, &archive_sha512(archive))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// The release tooling builds the same statement, context and comment line.
// A change here is a change of the signature format.
#[test]
fn the_statement_names_the_archive_and_its_digest() {
    assert_eq!(
        statement(ARCHIVE_NAME, &archive_sha512(ARCHIVE)),
        format!("file=test\nsha512={ARCHIVE_SHA512_HEX}\n")
    );
    assert_eq!(CONTEXT, b"cfw-rs update archive v1");
    assert_eq!(COMMENT_PREFIX, "untrusted comment: cfw-rs ml-dsa-65 v1 ");
}

#[test]
fn a_signature_made_by_cryptokit_verifies_against_the_key_both_derive_from_the_seed() {
    let public_key = keys().ml_dsa.into_bytes();
    assert_eq!(
        hex(&Sha256::digest(public_key)),
        CRYPTOKIT_PUBLIC_KEY_SHA256
    );
    verify(CRYPTOKIT_SIGNATURE, ARCHIVE_NAME, ARCHIVE).expect("CryptoKit signature");
}

#[test]
fn a_signature_is_refused_for_another_name_archive_key_or_context() {
    // The key's own signature of exactly this statement verifies, so each
    // refusal below is due to the one thing that differs.
    let signed = statement(ARCHIVE_NAME, &archive_sha512(ARCHIVE));
    let check = |encoded: &str| verify(encoded, ARCHIVE_NAME, ARCHIVE);
    check(&sign_statement(ARCHIVE_NAME, ARCHIVE)).expect("the key's own signature");

    let first = if CRYPTOKIT_SIGNATURE.starts_with('A') {
        'B'
    } else {
        'A'
    };
    let altered = format!("{first}{}", &CRYPTOKIT_SIGNATURE[1..]);
    for (case, outcome) in [
        (
            "another archive name",
            verify(CRYPTOKIT_SIGNATURE, "tesu", ARCHIVE),
        ),
        (
            "another archive",
            verify(CRYPTOKIT_SIGNATURE, ARCHIVE_NAME, b"tesT"),
        ),
        (
            "another key",
            check(&ml_dsa_sign(&[0x11; 32], signed.as_bytes(), CONTEXT)),
        ),
        (
            "another context",
            check(&ml_dsa_sign(
                &ML_DSA_SEED,
                signed.as_bytes(),
                b"cfw-rs update archive v2",
            )),
        ),
        (
            "no context",
            check(&ml_dsa_sign(&ML_DSA_SEED, signed.as_bytes(), b"")),
        ),
        ("an altered signature", check(&altered)),
        ("an empty signature", check(&"A".repeat(4412))),
    ] {
        assert!(
            matches!(outcome, Err(UpdateError::MlDsaSignatureVerification)),
            "{case}: {outcome:?}"
        );
    }
}

#[test]
fn the_signature_is_read_only_from_a_well_formed_untrusted_comment() {
    let signature = CRYPTOKIT_SIGNATURE;
    assert_eq!(signature.len(), 4412);
    assert!(read(&hybrid_comment(signature)).is_ok());
    for comment in [
        LEGACY_COMMENT.to_owned(),
        COMMENT_PREFIX.to_owned(),
        hybrid_comment(&signature[..4408]),
        hybrid_comment(&signature[..4411]),
        hybrid_comment(&format!("{signature}AAAA")),
        hybrid_comment(&format!("{signature} ")),
        hybrid_comment(&format!(" {}", &signature[1..])),
        hybrid_comment(&format!("{}*", &signature[..4411])),
        hybrid_comment(&format!("{}==", &signature[..4410])),
        format!("untrusted comment: cfw-rs ml-dsa-65 v2 {signature}"),
        format!("untrusted comment: cfw-rs ml-dsa-87 v1 {signature}"),
        format!("untrusted comment: CFW-RS ML-DSA-65 V1 {signature}"),
        format!("untrusted comment:  cfw-rs ml-dsa-65 v1 {signature}"),
        format!("cfw-rs ml-dsa-65 v1 {signature}"),
    ] {
        assert!(
            matches!(read(&comment), Err(UpdateError::InvalidMlDsaSignature)),
            "accepted a malformed comment: {comment:?}"
        );
    }
}

#[test]
fn the_embedded_key_must_be_exactly_one_ml_dsa_65_public_key() {
    let key = keys().ml_dsa.into_bytes();
    let encoded = STANDARD.encode(key);
    assert_eq!(encoded.len(), 2604);
    let configured = |value: serde_json::Value| serde_json::json!({"plugins": {"updater": {"mlDsa65Pubkey": value}}});
    let read_back = embedded_public_key(&configured(encoded.clone().into()))
        .expect("a well-formed embedded key");
    assert_eq!(read_back.into_bytes(), key);

    for malformed in [
        configured("".into()),
        configured(encoded[..2600].into()),
        configured(format!("{encoded}AAAA").into()),
        configured(format!("{}*", &encoded[..2603]).into()),
        configured(serde_json::json!([encoded])),
        configured(serde_json::Value::Null),
        serde_json::json!({"plugins": {"updater": {}}}),
        serde_json::json!({"mlDsa65Pubkey": encoded}),
        serde_json::json!({"plugins": {"updater": {"pubkey": encoded}}}),
    ] {
        assert!(
            matches!(
                embedded_public_key(&malformed),
                Err(UpdateError::InvalidMlDsaPublicKey)
            ),
            "accepted a malformed embedded key: {malformed}"
        );
    }
}
