//! An attempt whose save the engine queue would refuse downloads nothing.

use std::sync::Arc;

use super::*;
use crate::engine::tests::{RestorationRightsBridge, engine_with_rights_bridge};

const ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
/// A loopback address, which a download refuses before it connects, so that
/// no test here reaches the network.
const LOOPBACK: &str = "https://127.0.0.1/subscription";

#[tokio::test]
async fn no_download_is_made_while_maintenance_holds_the_engine_queue() {
    let temporary = tempfile::TempDir::new().expect("temporary directory");
    let repository = ProfileRepository::new(temporary.path().join("profiles"));
    repository
        .import_with_id_and_source(
            ID,
            Some("Work"),
            &ValidatedSingBoxProfile::direct(),
            Some(LOOPBACK),
        )
        .expect("stored subscription");
    let stored = repository.load(ID).expect("load").expect("stored profile");
    let engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));

    // The save would be refused its turn: the attempt ends before its
    // download, and the next look tries again.
    let maintenance = engine.reserve_maintenance().expect("maintenance");
    assert!(matches!(
        download(&engine, &repository, stored.record.clone()).await,
        Err(Refresh::NotAdmitted)
    ));
    drop(maintenance);

    // Once maintenance is over, the attempt goes on to its download, which
    // refuses the address.
    let Ok(downloaded) = download(&engine, &repository, stored.record.clone()).await else {
        panic!("the attempt goes on to its download");
    };
    assert_eq!(downloaded.before_fetch, stored);
    assert_eq!(
        downloaded.document,
        Err("subscription URL host is not a public endpoint".to_owned())
    );
}
