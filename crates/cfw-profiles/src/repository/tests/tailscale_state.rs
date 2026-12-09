use super::*;
use cfw_singbox_config::{EngineSettings, ProjectionMode};
use serde_json::{Value, json};

fn node(tag: &str, control: &str) -> Value {
    json!({
        "type": "tailscale", "tag": tag, "exit_node": "qa-exit", "control_server": control,
        "auth_key_credential_ref": {
            "id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "kind": "tailscale_auth_key"
        }
    })
}

fn saved(nodes: &[Value]) -> ValidatedSingBoxProfile {
    ValidatedSingBoxProfile::parse(&json!({"outbounds": nodes}).to_string()).unwrap()
}

fn directories(stored: &StoredProfile) -> std::collections::BTreeMap<String, String> {
    let projected = stored
        .profile
        .project(
            &stored.record.id,
            ProjectionMode::SystemProxy,
            &EngineSettings::default(),
        )
        .unwrap();
    let runtime: Value = serde_json::from_str(projected.as_json()).unwrap();
    runtime["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| {
            (
                node["tag"].as_str().unwrap().into(),
                node["state_directory"].as_str().unwrap().into(),
            )
        })
        .collect()
}

// Build the canonical envelope actually written before endpoint-scoped state.
// No migration metadata or manually assigned runtime paths are supplied.
fn store_old(root: &Path, repo: &ProfileRepository, nodes: &[Value]) -> StoredProfile {
    let original = saved(nodes);
    let record = repo.import(Some("Old"), &original).unwrap();
    let path = root.join("profiles").join(profile_file_name(&record.id));
    let bytes = format!(
        r#"{{"schema_version":1,"id":"{}","name":"Old","profile":{},"digest":"{}","created_epoch_secs":1}}"#,
        record.id,
        original.as_json(),
        original.digest()
    );
    write_private(&path, bytes.as_bytes());
    let stored = repo.load(&record.id).unwrap().unwrap();
    assert_eq!(
        stored_envelope_digest(&stored).unwrap(),
        sha256_hex(bytes.as_bytes())
    );
    stored
}

#[test]
fn singly_owned_legacy_registration_survives_reorder_and_rolls_back_with_the_profile() {
    let (root, repo) = repository("tailscale-owner");
    let a = node("A", "https://one.example.com");
    let b = node("B", "https://two.example.com");
    let old = store_old(&root, &repo, std::slice::from_ref(&a));
    let id = &old.record.id;
    let old_dir = directories(&old)["A"].clone();
    if cfg!(target_os = "macos") {
        assert_eq!(old_dir, format!("tailscale/{id}"));
    }
    repo.select(id).unwrap();
    let (_, both) = repo
        .replace_if_unchanged(&old, None, &saved(&[b.clone(), a.clone()]), None)
        .unwrap();
    assert_eq!(repo.load_selected().unwrap().unwrap(), both);
    let dirs = directories(&both);
    assert_eq!(dirs["A"], old_dir);
    assert_ne!(dirs["B"], old_dir);
    let (_, only_b) = repo
        .replace_if_unchanged(&both, None, &saved(std::slice::from_ref(&b)), None)
        .unwrap();
    assert_eq!(directories(&only_b)["B"], dirs["B"]);
    repo.restore_if_unchanged(&only_b, &both).unwrap();
    assert_eq!(repo.load_selected().unwrap().unwrap(), both);
    let (_, changed) = repo
        .replace_if_unchanged(
            &both,
            None,
            &saved(&[node("A", "https://another.example.com")]),
            None,
        )
        .unwrap();
    assert_ne!(directories(&changed)["A"], old_dir);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn ambiguous_legacy_state_is_never_assigned_to_a_remaining_node() {
    let (root, repo) = repository("tailscale-ambiguous");
    let a = node("A", "https://one.example.com");
    let b = node("B", "https://two.example.com");
    let old = store_old(&root, &repo, &[a.clone(), b]);
    let dirs = directories(&old);
    assert_ne!(dirs["A"], dirs["B"]);
    assert!(
        dirs.values()
            .all(|dir| dir != &format!("tailscale/{}", old.record.id))
    );
    let (_, single) = repo
        .replace_if_unchanged(&old, None, &saved(&[a]), None)
        .unwrap();
    assert_eq!(directories(&single)["A"], dirs["A"]);
    assert_eq!(repo.load(&old.record.id).unwrap().unwrap(), single);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn case_distinct_endpoints_reopen_their_own_files_after_reordering() {
    use std::io::Write as _;

    let (root, repo) = repository("tailscale-reopen");
    let first = node("work", "https://control.example.com");
    let second = node("Work", "https://control.example.com");
    let record = repo
        .import(None, &saved(&[first.clone(), second.clone()]))
        .unwrap();
    let stored = repo.load(&record.id).unwrap().unwrap();
    let runtime = root.join("runtime");
    for (tag, directory) in directories(&stored) {
        let directory = runtime.join(directory);
        fs::create_dir_all(&directory).unwrap();
        let mut marker = fs::File::create_new(directory.join("registration.fixture")).unwrap();
        marker.write_all(tag.as_bytes()).unwrap();
    }
    repo.replace_if_unchanged(&stored, None, &saved(&[second, first]), None)
        .unwrap();
    let reopened = ProfileRepository::new(root.join("profiles"))
        .load(&record.id)
        .unwrap()
        .unwrap();
    for (tag, directory) in directories(&reopened) {
        assert_eq!(
            fs::read(runtime.join(directory).join("registration.fixture")).unwrap(),
            tag.as_bytes()
        );
    }
    fs::remove_dir_all(root).unwrap();
}
