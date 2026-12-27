//! Real private profile stores, with a controllable vault receipt boundary.
use super::*;
use crate::commands::subscriptions::tests::ScriptedCredentialVault;
use cfw_profiles::InvalidSelection;

fn document(host: &str) -> ValidatedSingBoxProfile {
    ValidatedSingBoxProfile::parse(
        &serde_json::json!({
            "outbounds":[{"type":"trojan","tag":"proxy","server":host,"server_port":443,
            "credential_ref":{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","kind":"trojan_password"},
            "tls":{"enabled":true,"server_name":host}}]
        })
        .to_string(),
    )
    .unwrap()
}

fn batch(profile: &ValidatedSingBoxProfile) -> Vec<UiCredentialProvision> {
    profile
        .credential_references()
        .into_iter()
        .map(|reference| UiCredentialProvision {
            reference,
            secret: "test-input".into(),
        })
        .collect()
}

#[tokio::test]
async fn stale_or_inconsistent_forms_never_reach_the_vault() {
    for case in [
        "changed",
        "reimported",
        "corrupt_peer",
        "deleted",
        "duplicate",
        "empty",
    ] {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("profiles");
        let repo = ProfileRepository::new(&root);
        let profile = document("original.example");
        let id = repo.import(Some("A"), &profile).unwrap().id;
        let replacement = document("other.example");
        assert_eq!(
            profile.credential_references(),
            replacement.credential_references()
        );
        let mut credentials = batch(&profile);
        match case {
            "changed" => {
                repo.replace(&id, Some("B"), &replacement, None).unwrap();
            }
            "reimported" | "deleted" => {
                assert!(repo.delete(&id, InvalidSelection::Keep).unwrap());
                if case == "reimported" {
                    repo.import_with_id_and_source(&id, Some("B"), &replacement, None)
                        .unwrap();
                }
            }
            "corrupt_peer" => {
                let old =
                    crate::profile_fixtures::store_selected_reality_without_utls(&root, &repo);
                repo.select(&id).unwrap();
                let path = root.join(format!("{old}.profile.json"));
                let raw = std::fs::read_to_string(&path).unwrap();
                let tampered = raw.replace("vless.example.com", "wrong.example.com");
                assert_ne!(raw, tampered);
                std::fs::write(path, tampered).unwrap();
                assert!(repo.snapshot().is_err());
            }
            "duplicate" => credentials.extend(batch(&profile)),
            "empty" => credentials.clear(),
            _ => unreachable!(),
        }
        let vault = ScriptedCredentialVault::new(root, vec![]);
        assert!(
            provision_bound_credentials(&repo, &vault, id, profile.digest().into(), credentials)
                .await
                .is_err(),
            "{case}"
        );
        assert!(vault.requests().is_empty(), "{case}");
    }
}

#[tokio::test]
async fn rename_is_allowed_but_replacement_waits_for_a_matching_receipt() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("profiles");
    let repo = ProfileRepository::new(&root);
    let profile = document("original.example");
    let id = repo.import(Some("A"), &profile).unwrap().id;
    repo.rename(&id, "Beta").unwrap();
    let receipt = CredentialVaultReceipt {
        profile_id: id.clone(),
        profile_digest: profile.digest().into(),
    };
    let (vault, entered, release) = ScriptedCredentialVault::new_paused(root.clone(), Ok(receipt));
    let writer = tokio::spawn({
        let id = id.clone();
        let repo = repo.clone();
        let profile = profile.clone();
        async move {
            provision_bound_credentials(&repo, &vault, id, profile.digest().into(), batch(&profile))
                .await
        }
    });
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .unwrap();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let mut edit = tokio::task::spawn_blocking({
        let id = id.clone();
        let repo = repo.clone();
        move || {
            let changed = document("changed.example");
            started.send(()).unwrap();
            repo.replace(&id, Some("Beta"), &changed, None)
        }
    });
    waiting.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut edit)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert_eq!(
        writer.await.unwrap().unwrap().profile_digest,
        profile.digest()
    );
    edit.await.unwrap().unwrap();
    let current = repo.load(&id).unwrap().unwrap();
    let wrong = ScriptedCredentialVault::new(
        root,
        vec![Ok(CredentialVaultReceipt {
            profile_id: id.clone(),
            profile_digest: profile.digest().into(),
        })],
    );
    let result = provision_bound_credentials(
        &repo,
        &wrong,
        id,
        current.record.digest,
        batch(&current.profile),
    )
    .await;
    assert!(result.unwrap_err().contains("receipt"));
    assert_eq!(wrong.requests().len(), 1);
}

#[tokio::test]
async fn intact_legacy_peer_blocks_cleanup_but_not_bound_provision() {
    for case in ["existing", "after_open", "renamed"] {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("profiles");
        let repo = ProfileRepository::new(&root);
        let profile = document("current.example");
        let legacy = || crate::profile_fixtures::store_selected_reality_without_utls(&root, &repo);
        let old = (case != "after_open").then(legacy);
        let id = repo.import(Some("Alpha"), &profile).unwrap().id;
        repo.select(&id).unwrap();
        let digest = repo.require_selected().unwrap().record.digest;
        let old = old.unwrap_or_else(|| {
            let old = legacy();
            repo.select(&id).unwrap();
            old
        });
        if case == "renamed" {
            repo.rename(&id, "Beta").unwrap();
        }
        let vault = ScriptedCredentialVault::new(
            root.clone(),
            vec![Ok(CredentialVaultReceipt {
                profile_id: id.clone(),
                profile_digest: digest.clone(),
            })],
        );
        assert!(repo.credential_snapshot().is_err());
        assert!(
            provision_bound_credentials(
                &repo,
                &vault,
                old.clone(),
                digest.clone(),
                batch(&profile)
            )
            .await
            .is_err()
        );
        assert!(vault.requests().is_empty());
        let receipt =
            provision_bound_credentials(&repo, &vault, id.clone(), digest.clone(), batch(&profile))
                .await
                .unwrap();
        assert_eq!(receipt.profile_id, id);
        assert_eq!(receipt.profile_digest, digest);
        assert_eq!(vault.requests().len(), 1);
        let reopened = ProfileRepository::new(&root);
        let selected = reopened.require_selected().unwrap().record;
        assert_eq!(selected.id, id);
        assert_eq!(
            selected.name,
            if case == "renamed" { "Beta" } else { "Alpha" }
        );
        assert_eq!(reopened.snapshot().unwrap().invalid_profiles[0].id, old);
        assert!(reopened.credential_snapshot().is_err());
    }
}
