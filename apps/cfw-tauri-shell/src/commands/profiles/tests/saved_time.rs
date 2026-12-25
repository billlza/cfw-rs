//! The time a profile was saved, which its card shows and from which its
//! subscription is due for a background update: choosing a node and
//! refreshing a provider keep it.

use cfw_profiles::StoredProfile;

use super::*;
use crate::commands::providers::prepare_resource_refresh;
use crate::subscription_import::{
    ProviderKind, import_subscription_document, materialize_providers, provider_requests,
    stored_provider_requests,
};

/// Long before any test runs, so that a save which renewed the time shows.
const SAVED: u64 = 1_000_000;
const SOURCE: &str = "https://subscription.example/work";
const CLASH: &str = "proxies:
  - {name: local, type: socks5, server: local.example.com, port: 1080}
proxy-providers:
  Japan: {type: http, url: 'https://provider.example.com/nodes', interval: 3600}
proxy-groups:
  - {name: PROXY, type: select, proxies: [local], use: [Japan]}
rules:
  - MATCH,PROXY
";

/// `profile` stored as the selected subscription and saved at [`SAVED`].
fn saved_long_ago(
    repository: &ProfileRepository,
    profile: &ValidatedSingBoxProfile,
) -> StoredProfile {
    let imported = repository
        .import_with_source(Some("Work"), profile, Some(SOURCE))
        .expect("import the subscription");
    repository.select(&imported.id).expect("select it");
    let mut stored = repository
        .load(&imported.id)
        .expect("load it")
        .expect("stored profile");
    stored.record.created_epoch_secs = SAVED;
    repository.restore(&stored).expect("save it long ago");
    assert_eq!(
        repository
            .load(&imported.id)
            .expect("load it again")
            .expect("stored profile"),
        stored
    );
    stored
}

/// A provider document with one node on `server`.
fn provider_nodes(server: &str) -> String {
    format!("proxies:\n  - {{name: node, type: socks5, server: {server}, port: 1080}}\n")
}

#[tokio::test]
async fn a_node_choice_keeps_the_time_the_profile_was_saved() {
    let directory = TempDir::new().expect("profile directory");
    let repository = ProfileRepository::new(directory.path().join("profiles"));
    let profile = ValidatedSingBoxProfile::parse(&serde_json::json!({
        "outbounds": [
            {"type": "socks5", "tag": "first", "server": "first.example.com", "server_port": 1080},
            {"type": "direct", "tag": "DIRECT"},
            {"type": "selector", "tag": "PROXY", "outbounds": ["first", "DIRECT"]}
        ], "route": {"final": "PROXY"}
    }).to_string()).expect("selector profile");
    let before = saved_long_ago(&repository, &profile);

    choose_node(&repository, &before.record.id, "PROXY", "DIRECT")
        .await
        .expect("choose a node");

    let chosen = repository
        .load(&before.record.id)
        .expect("load the profile")
        .expect("stored profile");
    assert_eq!(chosen.profile.proxy_selections()["PROXY"], "DIRECT");
    assert_eq!(chosen.record.created_epoch_secs, SAVED);
}

#[tokio::test]
async fn a_provider_refresh_keeps_the_time_the_profile_was_saved() {
    let directory = TempDir::new().expect("profile directory");
    let repository = ProfileRepository::new(directory.path().join("profiles"));
    let downloaded = provider_requests(CLASH)
        .expect("provider requests")
        .into_iter()
        .map(|request| (request, provider_nodes("first.example.com")))
        .collect::<Vec<_>>();
    let imported = import_subscription_document(
        &materialize_providers(CLASH, &downloaded).expect("materialize the provider"),
    )
    .expect("subscription with a provider");
    assert!(imported.credentials.is_empty());
    let before = saved_long_ago(&repository, &imported.profile);
    let refreshed = stored_provider_requests(&before.profile, ProviderKind::Proxy, None)
        .expect("the provider of the saved profile")
        .into_iter()
        .map(|request| (request, provider_nodes("second.example.com")))
        .collect::<Vec<_>>();

    let change = prepare_resource_refresh(
        &repository,
        &NoCredentials,
        &before,
        &refreshed,
        &cfw_singbox_config::EngineSettings::default(),
    )
    .await
    .expect("prepare the refresh");
    (change.commit)().expect("save the refresh");

    let after = repository
        .load(&before.record.id)
        .expect("load the profile")
        .expect("stored profile");
    assert_ne!(after.record.digest, before.record.digest);
    assert!(after.profile.as_json().contains("second.example.com"));
    assert_eq!(after.record.created_epoch_secs, SAVED);
}

#[tokio::test]
async fn selected_provider_lost_before_lock_cannot_write_the_other_profile() {
    use crate::commands::subscriptions::{UpdateSource, prepare_subscription_update_attempt};
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("profiles");
    let repo = ProfileRepository::new(&root);
    let downloaded = provider_requests(CLASH)
        .unwrap()
        .into_iter()
        .map(|request| (request, provider_nodes("first.example.com")))
        .collect::<Vec<_>>();
    let imported =
        import_subscription_document(&materialize_providers(CLASH, &downloaded).unwrap()).unwrap();
    let before = saved_long_ago(&repo, &imported.profile);
    let other = repo.import(Some("B"), &imported.profile).unwrap().id;
    repo.select(&other).unwrap();
    let prior = repo.load(&other).unwrap();
    let result = prepare_subscription_update_attempt(
        &repo,
        &NoCredentials,
        &before,
        before.source_url.as_deref(),
        &imported,
        UpdateSource::SelectedProviders(&cfw_singbox_config::EngineSettings::default()),
    )
    .await;
    let Err(error) = result else {
        panic!("stale provider was prepared")
    };
    assert!(error.to_string().contains("selected profile changed"));
    let reopened = ProfileRepository::new(&root);
    assert_eq!(reopened.load(&other).unwrap(), prior);
    assert_eq!(
        reopened.load(&before.record.id).unwrap().as_ref(),
        Some(&before)
    );
}
