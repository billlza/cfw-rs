//! Exercise both sides of the archive signature contract with public test material.
use std::{fs, path::Path, process::Command};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use q_periapt_backends::MlDsa65;
use sha2::{Digest as _, Sha512};

#[path = "../../../crates/cfw-release-verifier/src/fixture.rs"]
mod fixture;

const CONTEXT: &[u8] = b"cfw-rs update archive v1";
const PREFIX: &str = "untrusted comment: cfw-rs ml-dsa-65 v1 ";

fn statement(name: &str, archive: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut message = format!("file={name}\nsha512=");
    for byte in Sha512::digest(archive) {
        write!(message, "{byte:02x}").unwrap();
    }
    message.push('\n');
    message
}

fn signature_parts() -> (Vec<u8>, String) {
    let envelope = String::from_utf8(STANDARD.decode(fixture::SIGNATURE).unwrap()).unwrap();
    let (first, minisign) = envelope.split_once('\n').unwrap();
    let signature = STANDARD
        .decode(first.strip_prefix(PREFIX).unwrap())
        .unwrap();
    (signature, minisign.to_owned())
}

#[test]
fn q_periapt_checks_the_cfw_archive_name_bytes_and_context() {
    let public_key = STANDARD.decode(fixture::ML_DSA_PUBLIC_KEY).unwrap();
    let (signature, _) = signature_parts();
    let original = statement(fixture::ARCHIVE_NAME, fixture::ARCHIVE);
    MlDsa65
        .verify_ctx(&public_key, original.as_bytes(), CONTEXT, &signature)
        .unwrap();
    for changed in [
        statement("another-archive", fixture::ARCHIVE),
        statement(fixture::ARCHIVE_NAME, b"changed"),
    ] {
        assert!(
            MlDsa65
                .verify_ctx(&public_key, changed.as_bytes(), CONTEXT, &signature)
                .is_err()
        );
    }
    assert!(
        MlDsa65
            .verify_ctx(&public_key, original.as_bytes(), b"", &signature)
            .is_err()
    );
}

fn verify_with_cli(directory: &Path) -> std::process::Output {
    let executable = std::env::var_os("CFW_RELEASE_VERIFIER")
        .expect("CFW_RELEASE_VERIFIER must point to the native cfw-release-verifier executable");
    Command::new(executable)
        .current_dir(directory)
        .args([
            "tauri.conf.json",
            fixture::ARCHIVE_NAME,
            "archive.sig",
            "--json",
        ])
        .output()
        .expect("run the native release verifier")
}

#[test]
fn the_cfw_cli_checks_a_q_periapt_signature_alongside_minisign() {
    let staging = tempfile::tempdir().unwrap();
    let dir = staging.path();
    let (secret_key, public_key) = MlDsa65::generate([37; 32]);
    let config = serde_json::json!({"plugins":{"updater":{
        "pubkey":fixture::PUBLIC_KEY, "mlDsa65Pubkey":STANDARD.encode(public_key)
    }}});
    fs::write(
        dir.join("tauri.conf.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    fs::write(dir.join(fixture::ARCHIVE_NAME), fixture::ARCHIVE).unwrap();
    let (_, minisign) = signature_parts();
    let original = statement(fixture::ARCHIVE_NAME, fixture::ARCHIVE);
    let changed = statement(fixture::ARCHIVE_NAME, b"changed");
    for (message, context, accepted) in [
        (&original, CONTEXT, true),
        (&original, b"".as_slice(), false),
        (&changed, CONTEXT, false),
    ] {
        let mut signature = [0; q_periapt_backends::ML_DSA_65_SIG_LEN];
        let length = MlDsa65
            .sign_ctx(
                &secret_key,
                message.as_bytes(),
                context,
                &[0; 32],
                &mut signature,
            )
            .unwrap();
        assert_eq!(length, signature.len());
        let envelope = format!("{PREFIX}{}\n{minisign}", STANDARD.encode(signature));
        fs::write(dir.join("archive.sig"), STANDARD.encode(envelope)).unwrap();
        let output = verify_with_cli(dir);
        if accepted {
            assert!(output.status.success(), "{output:?}");
            let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(receipt["result"], "verified");
            assert_eq!(receipt["archive_filename"], fixture::ARCHIVE_NAME);
        } else {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8(output.stderr).unwrap().trim_end(),
                "error: updater archive does not match its ML-DSA-65 signature"
            );
        }
    }
}
