// Prepare only new files in the hosted test installation, with the same
// per-user ACLs as the desktop. Never replace an existing record.
use cfw_windows_storage::PrivateDirectory;
use std::{env, path::PathBuf};

fn main() {
    for (name, value) in [
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("CFW_NATIVE_SERVICE_MUTATION_TESTS", "1"),
    ] {
        assert_eq!(env::var(name).unwrap(), value);
    }
    let source = env::var("GITHUB_SHA").unwrap();
    assert!(source.len() == 40 && source.bytes().all(|c| c.is_ascii_hexdigit()));
    let stage = PathBuf::from(env::var_os("RUNNER_TEMP").unwrap()).join("native-installed");
    assert!(stage.is_absolute() && stage.join("exit.json").is_file());
    let legacy = stage.join("legacy-example");
    assert!(!legacy.exists());
    let directory = PrivateDirectory::open_or_create(&legacy).unwrap();
    directory
        .write()
        .unwrap()
        .publish_new("cfw-settings.yaml", b"active_profile: legacy-one\n", 1024)
        .unwrap();
    let profiles = PrivateDirectory::open_or_create(&legacy.join("profiles")).unwrap();
    let mut writer = profiles.write().unwrap();
    let url = format!(
        "https://raw.githubusercontent.com/billlza/cfw-rs/{source}/native/desktop/tests/fixtures/interaction-nodes.yaml"
    );
    let sidecar = format!(
        r#"{{"id":"legacy-one","name":"Legacy sample","source_url":"{url}","home_web":null,"subscription_userinfo":null,"update_interval":"0"}}"#
    );
    writer
        .publish_new("legacy-one.json", sidecar.as_bytes(), 1024)
        .unwrap();
    writer
        .publish_new(
            "legacy-one.yaml",
            b"proxies:\n  - {name: OldProbe, type: socks5, server: old.invalid, port: 1080}\n",
            4096,
        )
        .unwrap();

    let store = PathBuf::from(env::var_os("LOCALAPPDATA").unwrap())
        .join("Clash for Windows")
        .join("sing-box-profiles-v1");
    let directory = PrivateDirectory::open_existing(&store).unwrap().unwrap();
    let broken = include_bytes!("fixtures/invalid-subscription.json");
    directory
        .write()
        .unwrap()
        .publish_new(
            "461eec08-07b3-42dc-9842-ed72e105697d.profile.json",
            broken,
            4096,
        )
        .unwrap();
}
