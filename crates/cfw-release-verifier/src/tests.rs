use fips204::traits::{KeyGen as _, Signer as _};

use super::*;
use crate::fixture::{
    ARCHIVE as FIXTURE_ARCHIVE, ARCHIVE_NAME as FIXTURE_ARCHIVE_NAME,
    ML_DSA_PUBLIC_KEY as FIXTURE_ML_DSA_PUBLIC_KEY, PUBLIC_KEY as FIXTURE_PUBLIC_KEY,
    SIGNATURE as FIXTURE_SIGNATURE,
};

/// The public seed of the fixture's ML-DSA-65 key.
const ML_DSA_SEED: [u8; 32] = *b"cfw-rs ML-DSA-65 test key seed..";
/// The fixture's signature file as releases up to 0.5.1 made it: the
/// minisign signature alone.
const LEGACY_SIGNATURE: &str = concat!(
    "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUelh2",
    "ZnczQmw1SnRKNGFxMlVTVEd6K0FKdXgwaWlCUnBHYmZ2NUd6YU11aWdqSFNBdzlXVlo1Yjc5b3BE",
    "b2JNemgvaDlsLzhYek0xM21DQnYyeTJMUEtaRXNDaU9LaXdnPQp0cnVzdGVkIGNvbW1lbnQ6IHRp",
    "bWVzdGFtcDoxNzkzNjU1MjY0CWZpbGU6Q2xhc2guZm9yLk1hY185LjkuOV9hYXJjaDY0LmFwcC50",
    "YXIuZ3oKb2JDRkxhNjRUY3hTUnpnSjJ6ajFxNk9xYUVCa1ZVbXVWNEZrbFdmdm5jaDllTXNteHNF",
    "eWVtWGN0aytoMXJIaUthM0hFWE5WMnhoeVR0S3dSRFVDQ0E9PQo=",
);

const V035_SIGNATURE: &str = concat!(
    "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkK",
    "UlVUZElOVklSNGhuUVgrL3NFZk9VN0NkckJxbmxiVmFUcXl2QnQyUU9NYTVidm5MZjBD",
    "K2tIeTM5Yzd6YzZ2U3JuVU1zcFRxZ3dBZ2gwV256bUM1UnVhc0Jnek90eGl2Q0FrPQp0",
    "cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzg0NjM5ODc0CWZpbGU6Q2xhc2guZm9y",
    "Lk1hY18wLjMuNV9hYXJjaDY0LmFwcC50YXIuZ3oKckhKallPaXFqTjJIUDVxTDdYZzRI",
    "dldMNWl0akhqMGwxZkU4Yi8rZDMxNXBlUVBxVjgwejdxbDBIMm5kb0JaSW9vWDBRZW5v",
    "Y1U5UFVGMHJNMXRZQnc9PQo="
);

#[test]
fn extracts_only_the_expected_public_key_location() {
    let extract = |config: &[u8]| {
        extract_updater_public_key(&updater_configuration(config).expect("configuration"))
    };
    assert_eq!(
        extract(br#"{"plugins":{"updater":{"pubkey":"encoded"}}}"#),
        Ok("encoded".into())
    );
    assert!(extract(br#"{"pubkey":"wrong"}"#).is_err());
    assert!(extract(br#"{"plugins":{"updater":{"pubkey":""}}}"#).is_err());
    assert!(
        updater_configuration(b"{")
            .expect_err("invalid JSON")
            .starts_with("Tauri configuration is invalid JSON: ")
    );
}

#[test]
fn rejects_non_base64_envelopes() {
    assert!(decode_base64_utf8("%%%", "test").is_err());
}

#[test]
fn receipt_digests_use_fixed_lowercase_hex() {
    assert_eq!(
        sha256_hex(b"fixture"),
        "f16d05ec6b29248d2c61adb1e9263f78e4f7bace1b955014a2d17872cfe4064d"
    );
}

#[test]
fn signed_archive_filename_must_match_the_staged_archive() {
    let envelope =
        decode_base64_utf8(V035_SIGNATURE, "signature").expect("historical signature envelope");
    let signature = Signature::decode(&envelope).expect("historical signature");
    validate_signature_archive(&signature, "Clash.for.Mac_0.3.5_aarch64.app.tar.gz")
        .expect("matching staged archive");
    assert!(
        validate_signature_archive(&signature, "Clash.for.Mac_0.4.0_aarch64.app.tar.gz").is_err()
    );
}

#[test]
fn trusted_comment_requires_one_canonical_timestamp_and_safe_basename() {
    assert_eq!(
        parse_trusted_comment("timestamp:1784639874\tfile:archive.tar.gz")
            .expect("canonical trusted comment"),
        "archive.tar.gz"
    );
    for comment in [
        "file:archive.tar.gz\ttimestamp:1784639874",
        "timestamp:now\tfile:archive.tar.gz",
        "timestamp:01784639874\tfile:archive.tar.gz",
        "timestamp:18446744073709551616\tfile:archive.tar.gz",
        "timestamp:1784639874\tfile:../archive.tar.gz",
        "timestamp:1784639874\tfile:archive.tar.gz\tfile:second.tar.gz",
        "timestamp:1784639874\tfile:archive.tar.gz\nfile:second.tar.gz",
    ] {
        assert!(
            parse_trusted_comment(comment).is_err(),
            "malformed trusted comment was accepted: {comment:?}"
        );
    }
}

#[test]
fn a_trusted_comment_needs_a_bounded_timestamp_and_a_file_field() {
    assert_eq!(
        parse_trusted_comment("timestamp:123456789012345678901\tfile:archive.tar.gz"),
        Err("updater signature timestamp field is too long".into())
    );
    for comment in [
        "timestamp:1784639874",
        "timestamp:1784639874\tname:archive.tar.gz",
    ] {
        assert_eq!(
            parse_trusted_comment(comment),
            Err("updater signature trusted comment lacks a canonical file field".into()),
            "{comment:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_staged_path_without_a_utf8_file_name_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;

    for path in [
        Path::new("/"),
        Path::new(std::ffi::OsStr::from_bytes(b"/tmp/archive-\xff.tar.gz")),
    ] {
        let error = archive_file_name(path).expect_err("no UTF-8 file name");
        assert!(
            error.starts_with("updater archive path has no canonical UTF-8 file name: "),
            "{error}"
        );
    }
}

#[test]
fn staged_archive_path_must_have_a_safe_utf8_basename() {
    assert_eq!(
        archive_file_name(Path::new("/tmp/archive.tar.gz")),
        Ok("archive.tar.gz")
    );
    assert!(archive_file_name(Path::new("/tmp/archive:name.tar.gz")).is_err());
}

#[test]
fn trusted_comment_diagnostics_do_not_echo_untrusted_names() {
    let secret = "must-not-reach-diagnostics";
    let oversized = format!("timestamp:1784639874\tfile:{secret}{}", "a".repeat(1024));
    let diagnostic = parse_trusted_comment(&oversized).expect_err("oversized comment must fail");
    assert!(!diagnostic.contains(secret));

    let mismatch = validate_signature_archive_for_names(secret, "expected.tar.gz")
        .expect_err("mismatched names must fail");
    assert!(!mismatch.contains(secret));
}

fn validate_signature_archive_for_names(actual: &str, expected: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err("updater signature names a different archive".into())
    }
}

/// A private staging directory with a configuration, an archive and its
/// signature, removed at the end of the test.
struct Staging(std::path::PathBuf);

impl Staging {
    fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cfw-release-verifier-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("staging directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("private");
        }
        let staging = Self(root);
        staging.write_config(FIXTURE_PUBLIC_KEY);
        fs::write(staging.archive(), FIXTURE_ARCHIVE).expect("archive");
        fs::write(staging.signature(), FIXTURE_SIGNATURE).expect("signature");
        staging
    }

    fn write_config(&self, public_key: &str) {
        self.write_keys(public_key, json!(FIXTURE_ML_DSA_PUBLIC_KEY));
    }

    fn write_keys(&self, public_key: &str, ml_dsa_public_key: serde_json::Value) {
        let config = json!({ "plugins": { "updater": {
            "pubkey": public_key,
            "mlDsa65Pubkey": ml_dsa_public_key,
        } } });
        fs::write(self.config(), config.to_string()).expect("configuration");
    }

    fn config(&self) -> std::path::PathBuf {
        self.0.join("tauri.conf.json")
    }

    fn archive(&self) -> std::path::PathBuf {
        self.0.join(FIXTURE_ARCHIVE_NAME)
    }

    fn signature(&self) -> std::path::PathBuf {
        self.0.join(format!("{FIXTURE_ARCHIVE_NAME}.sig"))
    }

    fn arguments(&self, extra: &[&str]) -> Vec<OsString> {
        [self.config(), self.archive(), self.signature()]
            .into_iter()
            .map(OsString::from)
            .chain(extra.iter().map(OsString::from))
            .collect()
    }

    fn rejection(&self) -> String {
        run(&self.arguments(&[])).expect_err("verification must fail")
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove staging directory");
    }
}

#[test]
fn a_signed_archive_verifies_and_reports_every_digest() {
    let staging = Staging::new("verified");
    assert_eq!(run(&staging.arguments(&[])), Ok(None));

    let receipt = run(&staging.arguments(&["--json"]))
        .expect("verified")
        .expect("a receipt");
    let config = fs::read(staging.config()).expect("configuration");
    let public_key = decode_base64_utf8(FIXTURE_PUBLIC_KEY, "public key").expect("key");
    assert_eq!(
        receipt,
        json!({
            "archive_filename": FIXTURE_ARCHIVE_NAME,
            "archive_sha256": sha256_hex(FIXTURE_ARCHIVE),
            "archive_size": FIXTURE_ARCHIVE.len(),
            "document": "cfw-updater-embedded-pubkey-verification-v1",
            "embedded_public_key_sha256": sha256_hex(public_key.as_bytes()),
            "result": "verified",
            "schema_version": 1,
            "signature_filename": format!("{FIXTURE_ARCHIVE_NAME}.sig"),
            "signature_sha256": sha256_hex(FIXTURE_SIGNATURE.as_bytes()),
            "signature_size": FIXTURE_SIGNATURE.len(),
            "tauri_config_sha256": sha256_hex(&config),
        })
    );
}

#[test]
fn usage_is_three_paths_and_an_optional_json_flag() {
    let staging = Staging::new("usage");
    let usage = "usage: cfw-release-verifier <tauri.conf.json> <archive> <archive.sig> [--json]";
    assert_eq!(run(&[]), Err(usage.into()));
    assert_eq!(run(&staging.arguments(&["--text"])), Err(usage.into()));
    assert_eq!(
        run(&staging.arguments(&["--json", "--json"])),
        Err(usage.into())
    );
}

#[test]
fn altered_bytes_or_a_renamed_archive_fail_verification() {
    let staging = Staging::new("altered");
    fs::write(staging.archive(), b"cfw-release-verifier fixture archivE\n").expect("tamper");
    let error = staging.rejection();
    assert!(
        error.starts_with("updater signature does not match the embedded public key: "),
        "{error}"
    );

    let staging = Staging::new("renamed");
    let renamed = staging.0.join("Clash.for.Mac_9.9.8_aarch64.app.tar.gz");
    fs::rename(staging.archive(), &renamed).expect("rename");
    let arguments = [staging.config(), renamed, staging.signature()].map(OsString::from);
    assert_eq!(
        run(&arguments),
        Err("updater signature names a different archive".into())
    );
}

#[test]
fn a_signature_by_another_key_cannot_start_verification() {
    let staging = Staging::new("other-key");
    // The product key's signature of another archive, carrying the fixture's
    // well-formed ML-DSA-65 signature so that only the minisign key differs.
    fs::write(
        staging.signature(),
        with_untrusted_comment(V035_SIGNATURE, &fixture_comment()),
    )
    .expect("signature by the product key");
    let error = staging.rejection();
    assert!(
        error.starts_with("cannot initialize updater signature verification: "),
        "{error}"
    );
}

#[test]
fn malformed_keys_and_signatures_are_refused() {
    let staging = Staging::new("malformed");
    staging.write_config("%%%");
    assert!(
        staging
            .rejection()
            .starts_with("public key envelope is invalid base64: ")
    );
    staging.write_config(&STANDARD.encode("not a minisign key"));
    assert!(
        staging
            .rejection()
            .starts_with("embedded updater public key is invalid: ")
    );
    staging.write_config(FIXTURE_PUBLIC_KEY);

    fs::write(staging.signature(), b"\xff").expect("signature");
    assert!(
        staging
            .rejection()
            .starts_with("signature envelope is not UTF-8: ")
    );
    fs::write(staging.signature(), "%%%").expect("signature");
    assert!(
        staging
            .rejection()
            .starts_with("signature envelope is invalid base64: ")
    );
    fs::write(staging.signature(), STANDARD.encode("not a signature")).expect("signature");
    assert!(
        staging
            .rejection()
            .starts_with("updater signature is invalid: ")
    );
}

#[test]
fn every_input_must_be_a_bounded_single_link_regular_file() {
    let staging = Staging::new("inputs");
    fs::write(staging.signature(), b"").expect("empty signature");
    assert_eq!(
        staging.rejection(),
        format!(
            "{} size is outside the accepted 1..=16384 byte range",
            staging.signature().display()
        )
    );
    fs::write(staging.signature(), FIXTURE_SIGNATURE).expect("signature");

    let oversized = vec![b' '; MAX_CONFIG_BYTES as usize + 1];
    fs::write(staging.config(), &oversized).expect("oversized configuration");
    assert_eq!(
        staging.rejection(),
        format!(
            "{} size is outside the accepted 1..=1048576 byte range",
            staging.config().display()
        )
    );
    staging.write_config(FIXTURE_PUBLIC_KEY);

    #[cfg(unix)]
    {
        let linked = staging.0.join("linked.json");
        fs::rename(staging.config(), &linked).expect("move the configuration");
        std::os::unix::fs::symlink(&linked, staging.config()).expect("link");
        assert_eq!(
            staging.rejection(),
            format!("{} is not a regular file", staging.config().display())
        );
        fs::remove_file(staging.config()).expect("remove link");
        fs::rename(&linked, staging.config()).expect("restore the configuration");
    }

    let second = staging.0.join("second-link.tar.gz");
    fs::hard_link(staging.archive(), &second).expect("hard link");
    assert_eq!(
        staging.rejection(),
        format!(
            "{} must have exactly one hard link",
            staging.archive().display()
        )
    );
    fs::remove_file(&second).expect("remove hard link");

    fs::remove_file(staging.archive()).expect("remove the archive");
    let error = staging.rejection();
    let missing_file_operation = if cfg!(windows) { "open" } else { "inspect" };
    assert!(
        error.starts_with(&format!(
            "{missing_file_operation} {}: ",
            staging.archive().display()
        )),
        "{error}"
    );
}

#[cfg(windows)]
#[test]
fn a_verified_file_cannot_be_written_while_held() {
    let staging = Staging::new("deny-shared-write");
    let path = staging.archive();
    let file = open_regular_file(&path).expect("open the fixture");
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    drop(file);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("closing the verifier handle allows writes again");
}

/// The signature file with its untrusted comment line replaced, as the signing
/// tool does it. Minisign does not authenticate that line.
fn with_untrusted_comment(signature_file: &str, comment: &str) -> String {
    let envelope = decode_base64_utf8(signature_file, "signature").expect("signature envelope");
    let (_, signed_lines) = envelope.split_once('\n').expect("a comment line");
    STANDARD.encode(format!("{comment}\n{signed_lines}"))
}

fn fixture_comment() -> String {
    let envelope = decode_base64_utf8(FIXTURE_SIGNATURE, "signature").expect("signature envelope");
    envelope.lines().next().expect("a comment line").to_owned()
}

/// The comment line carrying the signature of `statement` under `context` by
/// the key that `seed` derives.
fn ml_dsa_comment(seed: &[u8; 32], statement: &str, context: &[u8]) -> String {
    let (_, secret_key) = ml_dsa_65::KG::keygen_from_seed(seed);
    let signature = secret_key
        .try_sign_with_seed(&[0x5a; 32], statement.as_bytes(), context)
        .expect("test signature");
    format!("{ML_DSA_COMMENT_PREFIX}{}", STANDARD.encode(signature))
}

// The runtime verifier and the signing tool build the same statement, context
// and comment line. A change here is a change of the signature format.
#[test]
fn the_ml_dsa_statement_names_the_archive_and_its_digest() {
    assert_eq!(
        ml_dsa_statement("test", Sha512::digest(b"test").as_ref()),
        concat!(
            "file=test\n",
            "sha512=ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db2",
            "7ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff\n",
        )
    );
    assert_eq!(ML_DSA_CONTEXT, b"cfw-rs update archive v1");
    assert_eq!(
        ML_DSA_COMMENT_PREFIX,
        "untrusted comment: cfw-rs ml-dsa-65 v1 "
    );
}

#[test]
fn a_signature_file_without_a_well_formed_ml_dsa_signature_is_refused() {
    let staging = Staging::new("no-ml-dsa");
    let comment = fixture_comment();
    let encoded = comment
        .strip_prefix(ML_DSA_COMMENT_PREFIX)
        .expect("the fixture's comment");
    assert_eq!(encoded.len(), 4412);
    let replaced = |comment: &str| with_untrusted_comment(FIXTURE_SIGNATURE, comment);
    for signature in [
        LEGACY_SIGNATURE.to_owned(),
        replaced(ML_DSA_COMMENT_PREFIX),
        replaced(&comment[..comment.len() - 4]),
        replaced(&comment[..comment.len() - 1]),
        replaced(&format!("{comment}AAAA")),
        replaced(&format!("{comment} ")),
        replaced(&format!("{}*", &comment[..comment.len() - 1])),
        replaced(&format!("untrusted comment: cfw-rs ml-dsa-65 v2 {encoded}")),
        replaced(&format!("untrusted comment: cfw-rs ml-dsa-87 v1 {encoded}")),
        replaced(&format!("cfw-rs ml-dsa-65 v1 {encoded}")),
    ] {
        fs::write(staging.signature(), &signature).expect("signature");
        assert_eq!(
            staging.rejection(),
            "updater signature carries no well-formed ML-DSA-65 signature",
            "{signature}"
        );
    }
}

#[test]
fn an_ml_dsa_signature_of_something_else_or_by_another_key_is_refused() {
    let staging = Staging::new("ml-dsa-mismatch");
    let digest = Sha512::digest(FIXTURE_ARCHIVE);
    let statement = ml_dsa_statement(FIXTURE_ARCHIVE_NAME, digest.as_ref());
    let sign = |comment: String| {
        fs::write(
            staging.signature(),
            with_untrusted_comment(FIXTURE_SIGNATURE, &comment),
        )
        .expect("signature");
    };
    // The key's own signature of this statement verifies, so each refusal
    // below is due to the one thing that differs. The minisign half verifies
    // throughout.
    sign(ml_dsa_comment(&ML_DSA_SEED, &statement, ML_DSA_CONTEXT));
    assert_eq!(run(&staging.arguments(&[])), Ok(None));

    let renamed = ml_dsa_statement("Clash.for.Mac_9.9.8_aarch64.app.tar.gz", digest.as_ref());
    let other_bytes = ml_dsa_statement(
        FIXTURE_ARCHIVE_NAME,
        Sha512::digest(b"another archive").as_ref(),
    );
    for (case, comment) in [
        (
            "another archive name",
            ml_dsa_comment(&ML_DSA_SEED, &renamed, ML_DSA_CONTEXT),
        ),
        (
            "another archive",
            ml_dsa_comment(&ML_DSA_SEED, &other_bytes, ML_DSA_CONTEXT),
        ),
        (
            "another key",
            ml_dsa_comment(&[0x11; 32], &statement, ML_DSA_CONTEXT),
        ),
        (
            "another context",
            ml_dsa_comment(&ML_DSA_SEED, &statement, b"cfw-rs update archive v2"),
        ),
        ("no context", ml_dsa_comment(&ML_DSA_SEED, &statement, b"")),
    ] {
        sign(comment);
        assert_eq!(
            staging.rejection(),
            "updater archive does not match its ML-DSA-65 signature",
            "{case}"
        );
    }
}

#[test]
fn the_ml_dsa_public_key_must_be_embedded_and_well_formed() {
    // CryptoKit made the fixture's key. The implementation that verifies here
    // derives the same key from the same seed.
    let derived = ml_dsa_65::KG::keygen_from_seed(&ML_DSA_SEED).0.into_bytes();
    assert_eq!(STANDARD.encode(derived), FIXTURE_ML_DSA_PUBLIC_KEY);

    let staging = Staging::new("ml-dsa-key");
    let minisign_only = json!({ "plugins": { "updater": { "pubkey": FIXTURE_PUBLIC_KEY } } });
    fs::write(staging.config(), minisign_only.to_string()).expect("configuration");
    assert_eq!(
        staging.rejection(),
        "Tauri updater ML-DSA-65 public key is missing"
    );
    staging.write_keys(FIXTURE_PUBLIC_KEY, json!([FIXTURE_ML_DSA_PUBLIC_KEY]));
    assert_eq!(
        staging.rejection(),
        "Tauri updater ML-DSA-65 public key is missing"
    );
    for malformed in [
        String::new(),
        "%%%".to_owned(),
        FIXTURE_ML_DSA_PUBLIC_KEY[..2600].to_owned(),
        format!("{FIXTURE_ML_DSA_PUBLIC_KEY}AAAA"),
    ] {
        staging.write_keys(FIXTURE_PUBLIC_KEY, json!(malformed));
        assert_eq!(
            staging.rejection(),
            "embedded updater ML-DSA-65 public key is invalid",
            "{malformed:?}"
        );
    }

    let another = ml_dsa_65::KG::keygen_from_seed(&[0x11; 32]).0.into_bytes();
    staging.write_keys(FIXTURE_PUBLIC_KEY, json!(STANDARD.encode(another)));
    assert_eq!(
        staging.rejection(),
        "updater archive does not match its ML-DSA-65 signature"
    );
}
