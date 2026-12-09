use super::*;
use cfw_singbox_config::CredentialAudience;
use cfw_windows_engine::{VerifiedExecutable, credential_lifecycle::WindowsCredentialLifecycle};
use std::sync::Arc;

const SETTINGS: &[u8] = b"retain_window_bounds: true\nlaunch_at_login: false\nsilent_start: false\nsystem_proxy: false\nactive_profile: active-profile\n";
const YAML: &[u8] = b"proxies:\n  - name: Sample\n    type: trojan\n    server: node.example.com\n    port: 443\n    password: migration-fixture-password\n";

fn populate(source: &Path) {
    let profiles = source.join("profiles");
    cfw_windows_storage::PrivateDirectory::open_or_create(&profiles).unwrap();
    write_legacy_file(source, cfw_core::LEGACY_SETTINGS_FILE_NAME, SETTINGS);
    write_candidate(&profiles, Some("https://subscription.example/profile"));
    write_legacy_file(&profiles, "active-profile.yaml", YAML);
}

fn read_copy(source: &Path) -> LegacyCandidate {
    let selected = legacy_source_directory(Some(source.to_str().unwrap().to_owned())).unwrap();
    let LegacyCandidateState::Ready(candidate) =
        read_selected_legacy_candidate(selected.as_deref()).unwrap()
    else {
        panic!("copied subscription must be migratable");
    };
    candidate
}

async fn import_copy(
    candidate: &LegacyCandidate,
    repository: &ProfileRepository,
    vault: &WindowsCredentialLifecycle,
) -> ExactProfileImportOutcome {
    let identity = &candidate.source.identity;
    let imported = validated_subscription_import_with_namespace(
        &candidate.document,
        &cfw_singbox_config::EngineSettings::default(),
        migration_namespace(identity),
    )
    .unwrap();
    assert!(imported.profile.routes_through_remote());
    commit_migrated_profile(
        repository,
        vault,
        &deterministic_profile_uuid(identity).to_string(),
        &candidate.name,
        candidate.source_url.as_str(),
        &imported,
    )
    .await
    .unwrap()
}

fn credential_lifecycle(root: &Path) -> WindowsCredentialLifecycle {
    // Cargo may hard-link its build outputs. Keep one ordinary, private copy
    // of the test image for the lifecycle's normal executable admission.
    let path = root.join("migration-fixture.exe");
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let hash = Sha256::digest(fs::read(&path).unwrap()).into();
    let image = VerifiedExecutable::open(&path, hash, env!("CARGO_PKG_VERSION")).unwrap();
    WindowsCredentialLifecycle::new(
        "cfw-migration-test".into(),
        Arc::new(image),
        root.join("credentials"),
    )
}

#[tokio::test]
async fn identical_copied_folders_remain_distinct_while_a_drive_case_alias_replays_the_import() {
    assert!(legacy_source_directory(None).is_err());
    assert!(legacy_source_directory(Some("relative".into())).is_err());
    let first = legacy_directory();
    let second = legacy_directory();
    populate(first.path());
    populate(second.path());
    let original = read_copy(first.path());
    assert_eq!(original.source_host, "subscription.example");
    let path = first.path().to_str().unwrap();
    let (drive, rest) = path.split_once(':').expect("fixture is on a Windows drive");
    let other_drive = if drive.ends_with(|ch: char| ch.is_ascii_lowercase()) {
        drive.to_ascii_uppercase()
    } else {
        drive.to_ascii_lowercase()
    };
    let alias = format!("{other_drive}:{rest}");
    assert_ne!(alias, path);
    let same = read_copy(Path::new(&alias));
    let trailing_separator = read_copy(Path::new(&format!("{path}\\")));
    let independent = read_copy(second.path());
    assert_eq!(same.source.identity, original.source.identity);
    assert_eq!(trailing_separator.source.identity, original.source.identity);
    assert_ne!(independent.source.identity, original.source.identity);
    assert_eq!(
        independent.source.metadata_digest,
        original.source.metadata_digest
    );
    assert_ne!(
        migration_namespace(&independent.source.identity),
        migration_namespace(&original.source.identity)
    );
    assert_ne!(
        deterministic_profile_uuid(&original.source.identity),
        deterministic_profile_uuid("active-profile")
    );

    let destination = legacy_directory();
    let repository = ProfileRepository::new(destination.path().join("saved"));
    let vault = credential_lifecycle(destination.path());
    let created = import_copy(&original, &repository, &vault).await;
    let replayed = import_copy(&same, &repository, &vault).await;
    let replayed_again = import_copy(&trailing_separator, &repository, &vault).await;
    let copied = import_copy(&independent, &repository, &vault).await;
    assert!(created.created && !replayed.created && copied.created);
    assert_eq!(replayed, replayed_again);
    assert_eq!(created.profile, replayed.profile);
    assert_ne!(created.profile.id, copied.profile.id);
    let mut references = Vec::new();
    for result in [&created, &replayed, &copied] {
        let saved = repository.load(&result.profile.id).unwrap().unwrap();
        let refs = saved.profile.credential_references();
        assert_eq!(refs.len(), 1);
        let audience = CredentialAudience::new(&result.profile.id, &result.profile.digest).unwrap();
        let material = vault.vault().resolve_for_engine(&audience, &refs).unwrap();
        assert!(
            material
                .expose_to_engine()
                .all(|(_, value)| value == "migration-fixture-password")
        );
        assert_eq!(material.expose_to_engine().count(), 1);
        references.push(refs);
    }
    assert_eq!(references[0], references[1]);
    assert_ne!(references[0], references[2]);
    assert_eq!(
        fs::read(first.path().join(cfw_core::LEGACY_SETTINGS_FILE_NAME)).unwrap(),
        SETTINGS
    );
    assert_eq!(
        fs::read(first.path().join("profiles/active-profile.yaml")).unwrap(),
        YAML
    );
}

#[test]
fn replacing_a_previewed_directory_with_an_identical_copy_requires_a_new_preview() {
    let directory = legacy_directory();
    let path = directory.path();
    populate(path);
    let authority = LegacyProfileMigrationAuthority {
        preview_id: Uuid::new_v4().to_string(),
        created_at: Instant::now(),
        source: read_copy(path).source,
        source_directory: Some(path.to_owned()),
    };
    assert!(reread_preview(&authority).is_ok());
    let moved = path.with_file_name("original");
    fs::rename(path, &moved).unwrap();
    assert_eq!(read_copy(&moved).source.identity, authority.source.identity);
    cfw_windows_storage::PrivateDirectory::open_or_create(path).unwrap();
    populate(path);
    let replaced = read_copy(path);
    assert_eq!(
        replaced.source.metadata_digest,
        authority.source.metadata_digest
    );
    assert!(reread_preview(&authority).is_err());
}
