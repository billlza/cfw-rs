//! Real credential IPC and the Windows protected store in a disposable
//! directory. Never query the machine's CFW directory or log secret values.
use cfw_engine_api::{
    CredentialGarbageCollectionCommitFuture, CredentialGarbageCollectionCommitRequest,
    CredentialGarbageCollectionPreviewFuture, CredentialGarbageCollectionRequest,
    CredentialPresenceFuture, CredentialPresenceRequest, CredentialProvisionRequest,
    CredentialVaultFuture, CredentialVaultProvisioner,
};
use cfw_profiles::InvalidSelection;
use cfw_windows_engine::{VerifiedExecutable, credential_lifecycle::WindowsCredentialLifecycle};
use serde_json::json;
use std::{env, fs, path::Path, sync::Arc, time::Duration};
use tokio::sync::Notify;

use super::{
    ProfileRepository, TempDir, call,
    catalog::{damage, profile},
    evidence::Evidence,
    offline, other_process,
    worker::Worker,
};
use crate::profile_fixtures::store_selected_reality_without_utls;

const CASES: [&str; 17] = [
    "body",
    "corrupt",
    "damage_legacy_digest",
    "damage_legacy_doc",
    "damage_target",
    "duplicate",
    "gone",
    "in_flight",
    "legacy_later",
    "legacy_peer",
    "legacy_renamed",
    "legacy_replaced",
    "normal",
    "reference",
    "reimport",
    "rename",
    "valid_peer",
];
const CHILD: &str = "CFW_TEST_READ_VAULTS";
const ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const SECOND: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

fn allowed(case: &str) -> bool {
    matches!(
        case,
        "normal"
            | "in_flight"
            | "rename"
            | "valid_peer"
            | "legacy_later"
            | "legacy_peer"
            | "legacy_renamed"
    )
}

fn store(dir: &Path, image: Arc<VerifiedExecutable>) -> WindowsCredentialLifecycle {
    WindowsCredentialLifecycle::new("cfw-test-vault".into(), image, dir)
}

#[derive(Default)]
struct Pause {
    entered: Notify,
    resume: Notify,
}
struct TimedStore {
    native: WindowsCredentialLifecycle,
    pause: Option<Arc<Pause>>,
}

impl CredentialVaultProvisioner for TimedStore {
    fn provision_profile_credentials<'a>(
        &'a self,
        request: CredentialProvisionRequest<'a>,
    ) -> CredentialVaultFuture<'a> {
        Box::pin(async move {
            if let Some(pause) = &self.pause {
                pause.entered.notify_one();
                pause.resume.notified().await;
            }
            self.native.provision_profile_credentials(request).await
        })
    }
    fn query_profile_credentials(
        &self,
        request: CredentialPresenceRequest,
    ) -> CredentialPresenceFuture<'_> {
        self.native.query_profile_credentials(request)
    }
    fn preview_credential_garbage_collection(
        &self,
        request: CredentialGarbageCollectionRequest,
    ) -> CredentialGarbageCollectionPreviewFuture<'_> {
        self.native.preview_credential_garbage_collection(request)
    }
    fn commit_credential_garbage_collection(
        &self,
        request: CredentialGarbageCollectionCommitRequest,
    ) -> CredentialGarbageCollectionCommitFuture<'_> {
        self.native.commit_credential_garbage_collection(request)
    }
}

fn inspect(vault: &WindowsCredentialLifecycle, case: &str) {
    let current = profile("original.example");
    let changed = profile("changed.example");
    for (id, doc, want) in [
        (ID, &current, allowed(case)),
        (ID, &changed, false),
        (SECOND, &current, false),
    ] {
        let query = CredentialPresenceRequest::new(id, doc).unwrap();
        let actual = vault.presence(&query).unwrap();
        assert_eq!(actual.len(), 1);
        assert_eq!(
            actual[0].present, want,
            "unexpected audience binding for {case}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn protected_store_matrix() {
    let image = Arc::new(Worker::image());
    if let Some(base) = env::var_os(CHILD) {
        let base = Path::new(&base);
        assert!(base.starts_with(env::temp_dir()));
        for case in CASES {
            inspect(&store(&base.join(case), image.clone()), case);
        }
        println!("Independent credential presence checks passed");
        return;
    }
    let mut log = Evidence::create("credentials");
    for round in 0..3 {
        let dir = TempDir::new().unwrap();
        let mut evidence = Vec::new();
        for case in CASES {
            let state = dir.path().join(case);
            fs::create_dir(&state).unwrap();
            let vault = store(&state, image.clone());
            let clean = tokio::time::timeout(
                Duration::from_secs(12),
                Box::pin(exercise(case, &state, &vault)),
            )
            .await
            .unwrap();
            inspect(&vault, case);
            evidence.push(
                json!({"case":case,"round":round,"accepted":allowed(case),"cleanup":clean,
                "reopened":true,"other_audiences_present":false}),
            );
        }
        other_process(
            "credentials::protected_store_matrix",
            CHILD,
            dir.path().as_os_str(),
            "Independent credential presence checks passed",
        );
        for row in evidence {
            log.record(row);
        }
    }
    println!("Verified 51 Windows protected-store cases and independent process readback");
}

async fn exercise(case: &str, state: &Path, vault: &WindowsCredentialLifecycle) -> bool {
    let root = state.join("profiles");
    let repo = ProfileRepository::new(&root);
    let legacy = || store_selected_reality_without_utls(&root, &repo);
    let prior = matches!(
        case,
        "legacy_peer" | "legacy_renamed" | "damage_legacy_digest" | "damage_legacy_doc"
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
        "legacy_later" => {
            legacy();
            repo.select(ID).unwrap();
        }
        "valid_peer" | "corrupt" => {
            repo.import_with_id_and_source(SECOND, Some("Beta"), &changed, None)
                .unwrap();
            if case == "corrupt" {
                damage(&root, SECOND, true);
            }
        }
        "legacy_replaced" => {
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
        "damage_legacy_doc" | "damage_legacy_digest" => {
            damage(&root, prior.as_ref().unwrap(), case.ends_with("_doc"))
        }
        "damage_target" => damage(&root, ID, true),
        "body" => {
            repo.replace(ID, Some("Alpha"), &changed, None).unwrap();
        }
        "duplicate" => credentials.push(credentials[0].clone()),
        "reference" => credentials[0]["reference"]["id"] = json!(SECOND),
        "rename" | "legacy_renamed" => {
            repo.rename(ID, "Beta").unwrap();
        }
        "gone" | "reimport" => {
            assert!(repo.delete(ID, InvalidSelection::Keep).unwrap());
            if case == "reimport" {
                repo.import_with_id_and_source(ID, Some("New"), &changed, None)
                    .unwrap();
            }
        }
        "normal" | "in_flight" => {}
        _ => unreachable!(),
    }
    let clean = !case.starts_with("legacy_") && !case.starts_with("damage_") && case != "corrupt";
    assert_eq!(
        repo.credential_snapshot().is_ok(),
        clean,
        "cleanup eligibility: {case}"
    );
    let pause = (case == "in_flight").then(|| Arc::new(Pause::default()));
    let app = offline(
        repo.clone(),
        TimedStore {
            native: vault.clone(),
            pause: pause.clone(),
        },
    )
    .await;
    let args = json!({"profile_id":ID,"expected_digest":opened,"credentials":credentials});
    let request = call(&app, "provision_profile_credentials", args);
    let alongside = async {
        if let Some(pause) = pause {
            pause.entered.notified().await;
            let (started, entered) = tokio::sync::oneshot::channel();
            let mut writer = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                repo.replace(ID, Some("Changed"), &changed, None)
            });
            entered.await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut writer)
                    .await
                    .is_err()
            );
            pause.resume.notify_one();
            writer.await.unwrap().unwrap();
        }
    };
    let (result, ()) = tokio::join!(request, alongside);
    assert_eq!(result.is_ok(), allowed(case), "credential decision: {case}");
    if let Ok(receipt) = result {
        assert_eq!(receipt["profile_id"], ID);
        assert_eq!(receipt["profile_digest"], opened);
    }
    assert_eq!(
        ProfileRepository::new(&root).credential_snapshot().is_ok(),
        clean
    );
    clean
}
