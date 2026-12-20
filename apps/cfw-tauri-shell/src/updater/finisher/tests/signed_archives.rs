//! Two real, independently signed bundles in a private directory. No launch,
//! service mutation, user settings or installed application path is involved.
use super::*;
use crate::updater::{
    archive::extract_bundle,
    download::check_historical_archive,
    journal::tests::identity,
    outcome::{InstallOutcome, review_previous_attempt},
    staged_bundle::StagedBundleError,
};
use cfw_platform::{AppUpdateToolError, verify_update_application_signature};

fn archive(tag: &str, digest: &str) -> PathBuf {
    let root = PathBuf::from(std::env::var_os("CFW_TEST_RELEASE_ARCHIVES").expect("archive root"));
    let file = root
        .join(format!("v{tag}/Clash.for.Mac_{tag}_aarch64.app.tar.gz"))
        .canonicalize()
        .unwrap();
    check_historical_archive(&file, digest);
    file
}

#[test]
fn real_signed_archives() {
    if ran_alone_elsewhere() {
        return;
    }
    let first = archive(
        "0.5.1",
        "dba66e82e28201b3653ff175f4eee0f9bbe616e4811e2ff4ab476194bf33b367",
    );
    let second = archive(
        "0.5.1-build.51006",
        "4fb12fcb1732cf20429ed7adad4266b32f4c8eca40625934ef1b71d3d0e5c9da",
    );
    println!(
        "Historical SHA256, minisign and archive names verified; current ML-DSA gate rejects both"
    );
    let area = tempfile::tempdir().unwrap();
    let home = area.path().canonicalize().unwrap();
    let payload = home.join("applications");
    fs::create_dir(&payload).unwrap();
    let installed = extract_bundle(&first, &payload).unwrap();
    let tx = Uuid::new_v4();
    let staging = StagingArea::create(&home, &tx, &installed).unwrap();
    let staged = extract_bundle(&second, &staging.payload()).unwrap();
    assert_eq!(staged, staging.bundle());
    let old = identity("0.5.1", 51005);
    let new = identity("0.5.1", 51006);
    let os = operating_system_version().unwrap();
    let verify = |path: &Path, from, to| {
        verify_staged_bundle(
            path,
            StagedExpectation {
                version: "0.5.1",
                expected_build: to,
                installed_build: from,
                system_version: &os,
            },
        )
    };
    assert_eq!(verify(&installed, 51004, 51005).unwrap(), old);
    assert_eq!(verify(&staged, 51005, 51006).unwrap(), new);
    assert!(matches!(
        verify(&installed, 51006, 51005),
        Err(StagedBundleError::BuildNotNewer)
    ));
    assert!(matches!(
        verify(&staged, 51006, 51006),
        Err(StagedBundleError::BuildNotNewer)
    ));
    let record = InstallRecord::handed_off(tx, &old, &new, dashboard());
    let journal = InstallJournal::new(&home);
    let lease = UpdateInstallLease::acquire(&home).unwrap();
    journal.begin(&record).unwrap();
    let exchange = Exchange::capture(&installed, &staged, &record).unwrap();
    journal
        .advance(&tx, InstallPhase::HandedOff, InstallPhase::Decommissioned)
        .unwrap();
    exchange.replace().unwrap();
    assert_eq!(read_bundle_identity(&installed).unwrap(), new);
    assert_eq!(read_bundle_identity(&staged).unwrap(), old);
    println!("Signed 51005 -> 51006 exchange verified; same and lower builds blocked");
    let mut refused = LaunchRefusals::default();
    for _ in 0..START_ATTEMPTS {
        refused.observe(&Err(AppUpdateToolError::Rejected {
            tool: "open",
            status: Some(1),
            diagnostic: String::new(),
        }));
    }
    let quiet = || Ok((pair(ABSENT, ABSENT), false));
    assert_eq!(
        exchange.restore(&home, &refused, quiet),
        Err("installation_lease_unavailable")
    );
    drop(lease);
    assert_eq!(
        exchange.restore(&home, &refused, quiet),
        Err("exchange_record_changed")
    );
    journal
        .advance(&tx, InstallPhase::Decommissioned, InstallPhase::Swapped)
        .unwrap();
    assert_eq!(
        exchange.restore(&home, &LaunchRefusals::default(), quiet),
        Err("launch_result_uncertain")
    );
    assert_eq!(
        exchange.restore(&home, &refused, || Ok((pair(ENABLED, ABSENT), false))),
        Err("installation_in_use")
    );
    assert_eq!(
        exchange.restore(&home, &refused, || Ok((pair(ABSENT, ABSENT), true))),
        Err("installation_in_use")
    );
    assert_eq!(
        exchange.restore(&home, &refused, || Err("status_unknown")),
        Err("status_unknown")
    );
    let held = home.join("held.app");
    fs::rename(&staged, &held).unwrap();
    let replacement = staged.join("Contents/MacOS/clash-for-mac");
    fs::create_dir_all(replacement.parent().unwrap()).unwrap();
    fs::copy(held.join("Contents/MacOS/clash-for-mac"), &replacement).unwrap();
    assert_eq!(
        exchange.restore(&home, &refused, quiet),
        Err("update_bundle_replaced")
    );
    fs::remove_dir_all(&staged).unwrap();
    fs::rename(&held, &staged).unwrap();
    assert_eq!(read_bundle_identity(&installed).unwrap(), new);
    exchange.restore(&home, &refused, quiet).unwrap();
    assert_eq!(read_bundle_identity(&installed).unwrap(), old);
    assert_eq!(read_bundle_identity(&staged).unwrap(), new);
    verify_update_application_signature(&installed).unwrap();
    assert!(exchange.restore(&home, &refused, quiet).is_err());
    println!(
        "Refused ambiguous launch, stale journal, busy lease, running app/service and path substitution; restored 51005 once with explicit simulated launch refusals"
    );
    fs::write(
        staged.join("Contents/Resources/UnsealedRecoveryTest"),
        b"wrong",
    )
    .unwrap();
    assert!(matches!(
        verify(&staged, 51005, 51006),
        Err(StagedBundleError::SignatureRejected(_))
    ));
    let outcome =
        || review_previous_attempt(&home, &old, |_| panic!("swapped transaction")).unwrap();
    assert_eq!(
        outcome(),
        InstallOutcome::Failed {
            version: "0.5.1".to_string(),
            code: "installed_version_reverted".to_string()
        }
    );
    assert_eq!(outcome(), InstallOutcome::None);
    assert!(!staging.payload().exists());
    assert!(installed.exists());
    println!("Tampered bundle rejected; restoration reported once; staging cleaned");
}
