use std::env;
use std::ffi::OsString;
#[cfg(any(unix, test))]
use std::fs;
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use minisign_verify::{PublicKey, Signature};
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha512};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;
const MAX_TRUSTED_COMMENT_BYTES: usize = 1024;
const MAX_ARCHIVE_NAME_BYTES: usize = 255;
// The ML-DSA-65 (FIPS 204) half of the update signature. Keep the context,
// the comment line and the statement identical to the runtime verifier in
// apps/cfw-tauri-shell/src/updater/download/ml_dsa.rs and to the signing tool
// scripts/updater_ml_dsa_sign.swift.
const ML_DSA_CONTEXT: &[u8] = b"cfw-rs update archive v1";
const ML_DSA_COMMENT_PREFIX: &str = "untrusted comment: cfw-rs ml-dsa-65 v1 ";

fn main() {
    match run(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(Some(receipt)) => println!("{receipt}"),
        Ok(None) => {}
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    }
}

fn run(arguments: &[OsString]) -> Result<Option<serde_json::Value>, String> {
    let (config_path, archive_path, signature_path, emit_json) = match arguments {
        [config_path, archive_path, signature_path] => {
            (config_path, archive_path, signature_path, false)
        }
        [config_path, archive_path, signature_path, output] if output == "--json" => {
            (config_path, archive_path, signature_path, true)
        }
        _ => {
            return Err(
                "usage: cfw-release-verifier <tauri.conf.json> <archive> <archive.sig> [--json]"
                    .into(),
            );
        }
    };

    let config = read_bounded_regular_file(Path::new(config_path), MAX_CONFIG_BYTES)?;
    let signature_envelope =
        read_bounded_regular_file(Path::new(signature_path), MAX_SIGNATURE_BYTES)?;
    let updater = updater_configuration(&config)?;
    let encoded_public_key = extract_updater_public_key(&updater)?;
    let public_key_envelope = decode_base64_utf8(&encoded_public_key, "public key")?;
    let ml_dsa_public_key = extract_updater_ml_dsa_public_key(&updater)?;
    let signature = decode_base64_utf8(
        std::str::from_utf8(&signature_envelope)
            .map_err(|error| format!("signature envelope is not UTF-8: {error}"))?
            .trim(),
        "signature",
    )?;

    let public_key = PublicKey::decode(&public_key_envelope)
        .map_err(|error| format!("embedded updater public key is invalid: {error}"))?;
    let signature = Signature::decode(&signature)
        .map_err(|error| format!("updater signature is invalid: {error}"))?;
    let ml_dsa_signature = decode_ml_dsa_signature(&signature)?;
    let expected_archive_name = archive_file_name(Path::new(archive_path))?;
    let mut verifier = public_key
        .verify_stream(&signature)
        .map_err(|error| format!("cannot initialize updater signature verification: {error}"))?;
    let mut archive = open_regular_file(Path::new(archive_path))?;
    let archive_size = archive
        .metadata()
        .map_err(|error| format!("inspect updater archive: {error}"))?
        .len();
    let mut archive_sha256 = Sha256::new();
    let mut archive_sha512 = Sha512::new();
    let mut bytes_read = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = archive
            .read(&mut buffer)
            .map_err(|error| format!("read updater archive: {error}"))?;
        if count == 0 {
            break;
        }
        bytes_read = bytes_read
            .checked_add(count as u64)
            .ok_or_else(|| "updater archive size overflowed".to_owned())?;
        archive_sha256.update(&buffer[..count]);
        archive_sha512.update(&buffer[..count]);
        verifier.update(&buffer[..count]);
    }
    if bytes_read != archive_size {
        return Err("updater archive changed while it was verified".into());
    }
    verifier.finalize().map_err(|error| {
        format!("updater signature does not match the embedded public key: {error}")
    })?;
    validate_signature_archive(&signature, expected_archive_name)?;
    let statement = ml_dsa_statement(expected_archive_name, archive_sha512.finalize().as_ref());
    if !ml_dsa_public_key.verify(statement.as_bytes(), &ml_dsa_signature, ML_DSA_CONTEXT) {
        return Err("updater archive does not match its ML-DSA-65 signature".into());
    }
    if !emit_json {
        return Ok(None);
    }
    Ok(Some(json!({
        "archive_filename": expected_archive_name,
        "archive_sha256": encode_hex(archive_sha256.finalize().as_ref()),
        "archive_size": archive_size,
        "document": "cfw-updater-embedded-pubkey-verification-v1",
        "embedded_public_key_sha256": sha256_hex(public_key_envelope.as_bytes()),
        "result": "verified",
        "schema_version": 1,
        "signature_filename": archive_file_name(Path::new(signature_path))?,
        "signature_sha256": sha256_hex(&signature_envelope),
        "signature_size": signature_envelope.len(),
        "tauri_config_sha256": sha256_hex(&config),
    })))
}

fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(Sha256::digest(bytes).as_ref())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn archive_file_name(path: &Path) -> Result<&str, String> {
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| {
            format!(
                "updater archive path has no canonical UTF-8 file name: {}",
                path.display()
            )
        })?;
    validate_archive_name(name)?;
    Ok(name)
}

fn validate_signature_archive(
    signature: &Signature,
    expected_archive_name: &str,
) -> Result<(), String> {
    let actual_archive_name = parse_trusted_comment(signature.trusted_comment())?;
    if actual_archive_name != expected_archive_name {
        return Err("updater signature names a different archive".into());
    }
    Ok(())
}

// Keep this grammar identical to the runtime verifier in
// apps/cfw-tauri-shell/src/updater/download.rs. Minisign authenticates this
// trusted comment only when stream finalization succeeds.
fn parse_trusted_comment(comment: &str) -> Result<&str, String> {
    if comment.len() > MAX_TRUSTED_COMMENT_BYTES
        || comment
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err("updater signature trusted comment is invalid".into());
    }
    let mut fields = comment.split('\t');
    let timestamp = fields
        .next()
        .and_then(|field| field.strip_prefix("timestamp:"))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| {
            "updater signature trusted comment lacks a canonical timestamp field".to_owned()
        })?;
    if timestamp.len() > 20 {
        return Err("updater signature timestamp field is too long".into());
    }
    let parsed_timestamp = timestamp
        .parse::<u64>()
        .map_err(|error| format!("updater signature timestamp is out of range: {error}"))?;
    if parsed_timestamp.to_string() != timestamp {
        return Err("updater signature timestamp is not canonical".into());
    }

    let archive_name = fields
        .next()
        .and_then(|field| field.strip_prefix("file:"))
        .ok_or_else(|| {
            "updater signature trusted comment lacks a canonical file field".to_owned()
        })?;
    validate_archive_name(archive_name)?;
    if fields.next().is_some() {
        return Err("updater signature trusted comment has an unexpected field".into());
    }
    Ok(archive_name)
}

fn validate_archive_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_ARCHIVE_NAME_BYTES
        || matches!(name, "." | "..")
        || name.contains(['/', '\\', ':'])
        || name.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err("updater signature archive name is not a safe basename".into());
    }
    Ok(())
}

/// The statement the ML-DSA-65 signature covers: the archive's name, which
/// carries its version and target, and the SHA-512 of its bytes.
fn ml_dsa_statement(archive_name: &str, sha512: &[u8]) -> String {
    format!("file={archive_name}\nsha512={}\n", encode_hex(sha512))
}

/// Reads the ML-DSA-65 signature from the untrusted comment, the one line of
/// a signature file that minisign does not authenticate.
fn decode_ml_dsa_signature(signature: &Signature) -> Result<[u8; ml_dsa_65::SIG_LEN], String> {
    signature
        .untrusted_comment()
        .strip_prefix(ML_DSA_COMMENT_PREFIX)
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "updater signature carries no well-formed ML-DSA-65 signature".into())
}

fn updater_configuration(config: &[u8]) -> Result<serde_json::Value, String> {
    serde_json::from_slice(config)
        .map_err(|error| format!("Tauri configuration is invalid JSON: {error}"))
}

fn extract_updater_public_key(config: &serde_json::Value) -> Result<String, String> {
    config
        .pointer("/plugins/updater/pubkey")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "Tauri updater public key is missing".into())
}

fn extract_updater_ml_dsa_public_key(
    config: &serde_json::Value,
) -> Result<ml_dsa_65::PublicKey, String> {
    let encoded = config
        .pointer("/plugins/updater/mlDsa65Pubkey")
        .and_then(serde_json::Value::as_str)
        .ok_or("Tauri updater ML-DSA-65 public key is missing")?;
    STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| <[u8; ml_dsa_65::PK_LEN]>::try_from(bytes).ok())
        .and_then(|bytes| ml_dsa_65::PublicKey::try_from_bytes(bytes).ok())
        .ok_or_else(|| "embedded updater ML-DSA-65 public key is invalid".into())
}

fn decode_base64_utf8(value: &str, label: &str) -> Result<String, String> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|error| format!("{label} envelope is invalid base64: {error}"))?;
    String::from_utf8(bytes).map_err(|error| format!("{label} envelope is not UTF-8: {error}"))
}

#[cfg(unix)]
fn open_regular_file(path: &Path) -> Result<File, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.nlink() != 1 {
        return Err(format!(
            "{} must have exactly one hard link",
            path.display()
        ));
    }
    let file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("inspect opened {}: {error}", path.display()))?;
    if metadata.dev() != opened.dev() || metadata.ino() != opened.ino() {
        return Err(format!("{} changed while it was opened", path.display()));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_regular_file(path: &Path) -> Result<File, String> {
    use std::fs::OpenOptions;
    use std::os::windows::{fs::OpenOptionsExt as _, io::AsRawHandle as _};
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_TYPE_DISK, GetFileInformationByHandle,
        GetFileType,
    };

    let absolute = std::path::absolute(path)
        .map_err(|error| format!("resolve {}: {error}", path.display()))?;
    let ordinary_volume = matches!(
        absolute.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)
                | Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _))
    );
    if !ordinary_volume
        || absolute.components().any(
            |part| matches!(part, Component::Normal(name) if name.to_string_lossy().contains(':')),
        )
    {
        return Err(format!("{} is not a regular file", path.display()));
    }

    // Hold the file without sharing writes or deletion for the whole
    // verification, and examine the opened handle instead of following links.
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&absolute)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the File retains the live handle and info is a valid out buffer.
    let ordinary_disk_file = unsafe {
        GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &mut info) != 0
    };
    if !ordinary_disk_file
        || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if info.nNumberOfLinks != 1 {
        return Err(format!(
            "{} must have exactly one hard link",
            path.display()
        ));
    }
    Ok(file)
}

fn read_bounded_regular_file(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let mut file = open_regular_file(path)?;
    let length = file
        .metadata()
        .map_err(|error| format!("inspect {}: {error}", path.display()))?
        .len();
    if length == 0 || length > maximum {
        return Err(format!(
            "{} size is outside the accepted 1..={maximum} byte range",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.by_ref()
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if bytes.len() as u64 > maximum {
        return Err(format!("{} exceeds {maximum} bytes", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod fixture;

#[cfg(test)]
mod tests;
