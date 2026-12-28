//! Use exactly the same real repository mutations and credential inputs on
//! both platforms. Only a Windows store and a second process can prove the
//! protected write and readback. The portable check ends at request validation.
use super::{
    ProfileRepository, TempDir,
    catalog::{damage, profile, remove_opened},
};
use crate::profile_fixtures::store_selected_reality_without_utls;
use serde_json::{Value, json};
use std::{fs, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Case {
    Body,
    Corrupt,
    DamageLegacyDigest,
    DamageLegacyDoc,
    DamageTarget,
    Duplicate,
    Gone,
    InFlight,
    LegacyLater,
    LegacyPeer,
    LegacyRenamed,
    LegacyReplaced,
    Normal,
    Reference,
    Reimport,
    Rename,
    ValidPeer,
}

pub(super) const CASES: [Case; 17] = [
    Case::Body,
    Case::Corrupt,
    Case::DamageLegacyDigest,
    Case::DamageLegacyDoc,
    Case::DamageTarget,
    Case::Duplicate,
    Case::Gone,
    Case::InFlight,
    Case::LegacyLater,
    Case::LegacyPeer,
    Case::LegacyRenamed,
    Case::LegacyReplaced,
    Case::Normal,
    Case::Reference,
    Case::Reimport,
    Case::Rename,
    Case::ValidPeer,
];
pub(super) const ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
pub(super) const SECOND: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

pub(super) fn allowed(case: Case) -> bool {
    matches!(
        case,
        Case::Normal
            | Case::InFlight
            | Case::Rename
            | Case::ValidPeer
            | Case::LegacyLater
            | Case::LegacyPeer
            | Case::LegacyRenamed
    )
}

pub(super) fn prepare(case: Case, state: &Path) -> (ProfileRepository, Value, bool) {
    let root = state.join("profiles");
    let repo = ProfileRepository::new(&root);
    let legacy = || store_selected_reality_without_utls(&root, &repo);
    let prior = matches!(
        case,
        Case::LegacyPeer | Case::LegacyRenamed | Case::DamageLegacyDigest | Case::DamageLegacyDoc
    )
    .then(legacy);
    let original = profile("original.example");
    let changed = profile("changed.example");
    repo.import_with_id_and_source(ID, Some("Alpha"), &original, None)
        .unwrap();
    repo.select(ID).unwrap();
    let opened = repo.require_selected().unwrap().record.digest;
    let mut credentials = vec![
        json!({"reference":original.credential_references()[0],"secret":"synthetic-validation-only"}),
    ];
    match case {
        Case::LegacyLater => {
            legacy();
            repo.select(ID).unwrap();
        }
        Case::ValidPeer | Case::Corrupt => {
            repo.import_with_id_and_source(SECOND, Some("Beta"), &changed, None)
                .unwrap();
            if case == Case::Corrupt {
                damage(&root, SECOND, true);
            }
        }
        Case::LegacyReplaced => {
            let old = legacy();
            let old_file = root.join(format!("{old}.profile.json"));
            let earlier = fs::read_to_string(&old_file).unwrap();
            fs::write(
                root.join(format!("{ID}.profile.json")),
                earlier.replacen(&old, ID, 1),
            )
            .unwrap();
            assert!(repo.snapshot().is_ok());
        }
        Case::DamageLegacyDoc | Case::DamageLegacyDigest => damage(
            &root,
            prior.as_ref().unwrap(),
            case == Case::DamageLegacyDoc,
        ),
        Case::DamageTarget => damage(&root, ID, true),
        Case::Body => {
            repo.replace(ID, Some("Alpha"), &changed, None).unwrap();
        }
        Case::Duplicate => credentials.push(credentials[0].clone()),
        Case::Reference => credentials[0]["reference"]["id"] = json!(SECOND),
        Case::Rename | Case::LegacyRenamed => {
            repo.rename(ID, "Beta").unwrap();
        }
        Case::Gone | Case::Reimport => remove_opened(&repo, ID, SECOND, case == Case::Reimport),
        Case::LegacyPeer => {
            let snapshot = repo.snapshot().unwrap();
            assert_eq!(snapshot.selected_profile_id.as_deref(), Some(ID));
            assert_eq!(snapshot.invalid_profiles.len(), 1);
            assert_eq!(snapshot.invalid_profiles[0].id, prior.unwrap());
        }
        Case::Normal | Case::InFlight => {}
    }
    let clean = !matches!(
        case,
        Case::LegacyLater
            | Case::LegacyPeer
            | Case::LegacyRenamed
            | Case::LegacyReplaced
            | Case::DamageTarget
            | Case::DamageLegacyDoc
            | Case::DamageLegacyDigest
            | Case::Corrupt
    );
    assert_eq!(
        repo.credential_snapshot().is_ok(),
        clean,
        "cleanup eligibility: {case:?}"
    );
    let args = json!({"profile_id":ID,"expected_digest":opened,"credentials":credentials});
    (repo, args, clean)
}

#[test]
fn credential_inputs_match_binding_and_request_validation() {
    use crate::commands::profiles::UiCredentialProvision;
    use cfw_engine_api::{CredentialProvision, CredentialProvisionRequest, CredentialSecret};
    let mut names = std::collections::BTreeSet::new();
    for case in CASES {
        assert!(names.insert(serde_json::to_string(&case).unwrap()));
        println!("Validate credential input: {case:?}");
        let dir = TempDir::new().unwrap();
        let (repo, args, _) = prepare(case, dir.path());
        let form: Vec<UiCredentialProvision> =
            serde_json::from_value(args["credentials"].clone()).unwrap();
        let guard = repo.begin_credential_profile_mutation().unwrap();
        let stored = guard.credential_profile(ID, args["expected_digest"].as_str().unwrap());
        assert_eq!(
            stored.is_ok(),
            allowed(case) || matches!(case, Case::Duplicate | Case::Reference),
            "{case:?}"
        );
        if let Ok(stored) = stored {
            let entries = form
                .iter()
                .map(|entry| {
                    CredentialProvision::new(
                        &entry.reference,
                        CredentialSecret::new(&entry.secret).unwrap(),
                    )
                })
                .collect();
            let request = CredentialProvisionRequest::new(ID, &stored.profile, entries);
            assert_eq!(request.is_ok(), allowed(case), "{case:?}");
        }
    }
    assert_eq!(names.len(), 17);
    println!("Verified 17 credential input and binding cases");
}
