//! Real credential IPC and the Windows protected store in a disposable
//! directory. Never query the machine's CFW directory or log secret values.
use cfw_engine_api::{
    CredentialGarbageCollectionCommitFuture, CredentialGarbageCollectionCommitRequest,
    CredentialGarbageCollectionPreviewFuture, CredentialGarbageCollectionRequest,
    CredentialPresenceFuture, CredentialPresenceRequest, CredentialProvisionRequest,
    CredentialVaultFuture, CredentialVaultProvisioner,
};
use cfw_windows_engine::{VerifiedExecutable, credential_lifecycle::WindowsCredentialLifecycle};
use serde_json::json;
use std::{env, fs, path::Path, sync::Arc, time::Duration};
use tokio::sync::Notify;

use super::{
    ProfileRepository, TempDir, call,
    catalog::profile,
    credential_cases::{CASES, Case, ID, SECOND, allowed, prepare},
    evidence::Evidence,
    offline, other_process,
    worker::Worker,
};

const CHILD: &str = "CFW_TEST_READ_VAULTS";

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

fn inspect(vault: &WindowsCredentialLifecycle, case: Case) {
    let current = profile("original.example");
    let changed = profile("changed.example");
    for (id, doc, want) in [
        (ID, &current, allowed(case)),
        (ID, &changed, false),
        (SECOND, &current, false),
        (SECOND, &changed, false),
    ] {
        let query = CredentialPresenceRequest::new(id, doc).unwrap();
        let actual = vault.presence(&query).unwrap();
        assert_eq!(actual.len(), 1);
        assert_eq!(
            actual[0].present, want,
            "unexpected audience binding for {case:?}"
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
            inspect(&store(&base.join(format!("{case:?}")), image.clone()), case);
        }
        println!("Independent credential presence checks passed");
        return;
    }
    let mut log = Evidence::create("credentials");
    for round in 0..3 {
        let dir = TempDir::new().unwrap();
        let mut evidence = Vec::new();
        for case in CASES {
            println!("Protected store round {round}: {case:?}");
            let state = dir.path().join(format!("{case:?}"));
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

async fn exercise(case: Case, state: &Path, vault: &WindowsCredentialLifecycle) -> bool {
    let (repo, args, clean) = prepare(case, state);
    let opened = args["expected_digest"].clone();
    let changed = profile("changed.example");
    let pause = (case == Case::InFlight).then(|| Arc::new(Pause::default()));
    let app = offline(
        repo.clone(),
        TimedStore {
            native: vault.clone(),
            pause: pause.clone(),
        },
    )
    .await;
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
    assert_eq!(
        result.is_ok(),
        allowed(case),
        "credential decision: {case:?}"
    );
    if let Ok(receipt) = result {
        assert_eq!(receipt["profile_id"], ID);
        assert_eq!(receipt["profile_digest"], opened);
    }
    assert_eq!(
        ProfileRepository::new(state.join("profiles"))
            .credential_snapshot()
            .is_ok(),
        clean
    );
    clean
}
