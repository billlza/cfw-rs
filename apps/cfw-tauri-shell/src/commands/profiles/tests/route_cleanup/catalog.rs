//! The bound credential write and whole-catalog cleanup have different
//! requirements when an obsolete but intact neighbouring profile is present.
use super::{ProfileRepository, TempDir, ValidatedSingBoxProfile, evidence::Evidence};
use crate::profile_fixtures::store_selected_reality_without_utls;
use std::{fs, path::Path};

pub(super) fn profile(host: &str) -> ValidatedSingBoxProfile {
    ValidatedSingBoxProfile::parse(
        &serde_json::json!({
          "outbounds":[{"type":"trojan","tag":"fixture","server":host,"server_port":443,
            "credential_ref":{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","kind":"trojan_password"},
            "tls":{"enabled":true,"server_name":host}}]
        })
        .to_string(),
    )
    .unwrap()
}

pub(super) fn damage(root: &Path, id: &str, body: bool) {
    let path = root.join(format!("{id}.profile.json"));
    let original = fs::read_to_string(&path).unwrap();
    let bytes = if body {
        original.replace(".example", ".invalid")
    } else {
        let parsed: serde_json::Value = serde_json::from_str(&original).unwrap();
        original.replace(parsed["digest"].as_str().unwrap(), &"0".repeat(64))
    };
    assert_ne!(bytes, original);
    fs::write(path, bytes).unwrap();
}

#[test]
fn bound_catalog() {
    let mut log = Evidence::create("catalog");
    let mut total = 0;
    for round in 0..3 {
        for setup in ["single", "valid", "legacy"] {
            for change in [
                "none",
                "target_digest",
                "target_document",
                "peer_digest",
                "peer_document",
            ] {
                if (setup == "single"
                    && (change.starts_with("peer") || change == "target_document"))
                    || (setup == "valid" && change == "target_digest")
                {
                    continue;
                }
                let temp = TempDir::new().unwrap();
                let root = temp.path().join("profiles");
                let repo = ProfileRepository::new(&root);
                let target = profile("original.example");
                let id = repo.import(Some("Target"), &target).unwrap().id;
                let peer = match setup {
                    "valid" => Some(
                        repo.import(Some("Peer"), &profile("peer.example"))
                            .unwrap()
                            .id,
                    ),
                    "legacy" => Some(store_selected_reality_without_utls(&root, &repo)),
                    _ => None,
                };
                repo.select(&id).unwrap();
                if change != "none" {
                    let damaged = if change.starts_with("peer") {
                        peer.as_ref().unwrap()
                    } else {
                        &id
                    };
                    damage(&root, damaged, change.ends_with("document"));
                }
                let healthy = change == "none";
                let clean = healthy && setup != "legacy";
                assert_eq!(repo.credential_snapshot().is_ok(), clean);
                let guard = repo.begin_credential_profile_mutation().unwrap();
                let result = guard.credential_profile(&id, target.digest());
                assert_eq!(result.is_ok(), healthy, "{setup}/{change}");
                if healthy {
                    assert_eq!(result.unwrap().profile, target);
                }
                drop(guard);
                assert_eq!(
                    ProfileRepository::new(&root).credential_snapshot().is_ok(),
                    clean
                );
                log.record(serde_json::json!({"round":round,"setup":setup,"change":change,"bound":healthy,"cleanup":clean}));
                total += 1;
            }
        }
    }
    assert_eq!(total, 33);
    println!("Verified 33 credential catalog boundaries");
}

pub(super) fn remove_opened(repo: &ProfileRepository, id: &str, second: &str, reimport: bool) {
    use cfw_profiles::{InvalidSelection, ProfileError};

    // Deleting the healthy active profile is forbidden. Keep that check and
    // model a real switch before removing the document behind an open form.
    assert!(matches!(
        repo.delete(id, InvalidSelection::Keep),
        Err(ProfileError::SelectedProfileDeletion(selected)) if selected == id
    ));
    let changed = profile("changed.example");
    repo.import_with_id_and_source(second, Some("Other"), &changed, None)
        .unwrap();
    repo.select(second).unwrap();
    assert!(repo.delete(id, InvalidSelection::Keep).unwrap());
    assert_eq!(repo.require_selected().unwrap().record.id, second);
    if reimport {
        repo.import_with_id_and_source(id, Some("New"), &changed, None)
            .unwrap();
        repo.select(id).unwrap();
        assert_eq!(
            repo.require_selected().unwrap().record.digest,
            changed.digest()
        );
    }
}

#[test]
fn opened_credential_target_removed_after_switch() {
    for reimport in [false, true] {
        let temp = TempDir::new().unwrap();
        let repo = ProfileRepository::new(temp.path().join("profiles"));
        let original = profile("original.example");
        let id = repo.import(Some("Alpha"), &original).unwrap().id;
        repo.select(&id).unwrap();
        remove_opened(&repo, &id, "dddddddd-dddd-4ddd-8ddd-dddddddddddd", reimport);
        assert!(repo.credential_snapshot().is_ok());
        let guard = repo.begin_credential_profile_mutation().unwrap();
        assert!(guard.credential_profile(&id, original.digest()).is_err());
    }
}
