//! Profile documents as the renderer sees them: imports that project for both
//! modes, profile text without projections or paths, the app selector, and
//! QR codes that carry only a subscription URL.

use super::*;

#[test]
fn imports_require_a_profile_that_projects_for_both_modes() {
    let settings = EngineSettings::default();
    let profile = validated_profile(PROFILE_JSON, &settings).expect("valid profile");
    assert_eq!(profile.credential_references().len(), 1);

    // The projection owns listeners, logging, DNS and the experimental
    // controller, so a document that tries to supply them is refused before
    // anything is stored.
    for rejected in [
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}"#,
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":7890}]}"#,
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],"log":{"level":"debug"}}"#,
        "not json",
        "{}",
    ] {
        assert!(
            validated_profile(rejected, &settings).is_err(),
            "accepted unsupported document: {rejected}"
        );
    }
}

#[test]
fn profile_text_payload_carries_no_projection_or_path() {
    let payload = serde_json::to_value(UiProfileText {
        digest: "ab".repeat(32),
        source_revision: serde_json::from_value(serde_json::json!({
            "document":"cd".repeat(32), "source":"ef".repeat(32), "name":"aa".repeat(32)
        }))
        .unwrap(),
        id: "34db18b6-9903-4e9f-8854-15648e19e4f3".into(),
        name: "Work".into(),
        body: PROFILE_JSON.to_owned(),
        proxy_selections: std::collections::BTreeMap::new(),
        app_selector: None,
        active: true,
        source_url: Some("https://example.com/sub?token=t".into()),
        bytes: PROFILE_JSON.len(),
        updated_epoch_secs: 42,
    })
    .expect("serialize profile text");
    let keys = payload
        .as_object()
        .expect("object payload")
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        keys,
        [
            "active",
            "app_selector",
            "body",
            "bytes",
            "digest",
            "id",
            "name",
            "proxy_selections",
            "source_revision",
            "source_url",
            "updated_epoch_secs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>()
    );
    assert!(!payload.to_string().contains("generated_body"));
    assert!(!payload.to_string().contains("clash_api"));
}

#[test]
fn profile_text_offers_the_app_selector_of_a_profile_without_a_final_route() {
    const NODES_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const FINAL_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let nodes = serde_json::json!({"outbounds": [
        {"type":"socks5","tag":"first","server":"first.example.com","server_port":1080},
        {"type":"socks5","tag":"second","server":"second.example.com","server_port":1080},
        {"type":"direct","tag":"DIRECT"}
    ]});
    let mut explicit_final = nodes.clone();
    explicit_final["route"] = serde_json::json!({"final": "first"});
    let temporary = tempfile::TempDir::new().expect("temporary directory");
    let repository = ProfileRepository::new(temporary.path().join("profiles"));
    for (id, document) in [(NODES_ID, &nodes), (FINAL_ID, &explicit_final)] {
        let profile = ValidatedSingBoxProfile::parse(&document.to_string()).expect("profile");
        repository
            .import_with_id_and_source(id, Some("Nodes"), &profile, None)
            .expect("import profile");
    }
    let text = |id| {
        serde_json::to_value(profile_text(&repository, id).expect("profile text"))
            .expect("serialize profile text")
    };
    assert_eq!(
        text(NODES_ID)["app_selector"],
        serde_json::json!({"tag":"cfw-proxy-selector","members":["first","second"],"default":"first"})
    );
    assert_eq!(text(FINAL_ID)["app_selector"], serde_json::Value::Null);
}

#[test]
fn qrcode_rendering_encodes_only_a_subscription_url() {
    let code = QrCode::new(b"https://example.com/sub?token=t").expect("qr code");
    let rendered = code
        .render::<svg::Color<'_>>()
        .min_dimensions(190, 190)
        .dark_color(svg::Color("#2c3e50"))
        .light_color(svg::Color("#ffffff"))
        .build();
    assert!(rendered.starts_with("<?xml"));
    assert!(rendered.contains("svg"));
    assert!(
        !rendered.contains("token=t"),
        "the URL is encoded, not written"
    );
}

#[test]
fn replaying_a_copy_persists_one_local_profile_and_keeps_the_selection() {
    let root = tempfile::tempdir().expect("temporary profile repository");
    let repository = ProfileRepository::new(root.path().join("profiles"));
    let original = selected_direct_profile(&repository);
    let copy_id = Uuid::new_v4();
    let copy = |id, name: &str| {
        let candidate = import_transaction::prepare_profile_copy(
            &repository,
            &original.record.id,
            id,
            name.to_owned(),
            &EngineSettings::default(),
        )?;
        assert!(!candidate.activate);
        (candidate.commit)()
    };
    let results = std::thread::scope(|scope| {
        let one = scope.spawn(|| copy(copy_id, "Office"));
        let two = scope.spawn(|| copy(copy_id, "Office"));
        (one.join().unwrap().unwrap(), two.join().unwrap().unwrap())
    });
    assert_eq!(results.0, results.1);
    assert_eq!(repository.snapshot().unwrap().profiles.len(), 2);
    let stored = repository.load(&results.0.id).unwrap().unwrap();
    assert_eq!(stored.profile.as_json(), original.profile.as_json());
    assert_eq!(stored.source_url, None);
    assert_eq!(repository.load_selected().unwrap().unwrap(), original);
    assert!(copy(copy_id, "A different request").is_err());
    assert!(copy(Uuid::parse_str(&original.record.id).unwrap(), "Office").is_err());
    let separate = copy(Uuid::new_v4(), "Office").unwrap();
    assert_ne!(separate.id, results.0.id);
    assert_eq!(repository.snapshot().unwrap().profiles.len(), 3);
}

#[test]
fn stale_source_edits_keep_renames_and_refuse_drift_on_reopen() {
    use cfw_profiles::InvalidSelection;
    let first = Some("https://example.com/first");
    let next = Some("https://example.com/next");
    let third = Some("https://example.com/third");
    let original = ValidatedSingBoxProfile::parse(DIRECT_PROFILE_JSON).unwrap();
    let replaced = ValidatedSingBoxProfile::parse(PROFILE_JSON).unwrap();
    for case in [
        "fresh",
        "clear",
        "combined",
        "rename",
        "rename_clear",
        "echo",
        "echo_clear",
        "chosen_name",
        "source",
        "unset",
        "body",
        "recreated",
        "deleted",
        "same_goal",
        "switch",
        "unrelated",
        "bad_url",
        "missing_revision",
        "wrong_id",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profiles");
        let repository = ProfileRepository::new(&root);
        let id = repository
            .import_with_source(Some("Alpha"), &original, first)
            .unwrap()
            .id;
        let other = repository.import(Some("Other"), &original).unwrap().id;
        repository.select(&other).unwrap();
        let revision = profile_text(&repository, &id).unwrap().source_revision;
        let mut edit = serde_json::json!({"id":id,"url":next,"source_revision":revision});
        match case {
            "fresh" => {}
            "clear" => edit["url"] = "".into(),
            "combined" => edit["name"] = "Gamma".into(),
            "rename" | "rename_clear" | "echo" | "echo_clear" | "chosen_name" => {
                let rename: ProfileInfoEdit =
                    serde_json::from_value(serde_json::json!({"id":id,"name":"Beta"})).unwrap();
                rename.commit(&repository).unwrap();
                if matches!(case, "echo" | "echo_clear") {
                    edit["name"] = "Alpha".into();
                } else if case == "chosen_name" {
                    edit["name"] = "Gamma".into();
                }
                if matches!(case, "rename_clear" | "echo_clear") {
                    edit["url"] = "".into();
                }
            }
            "source" => {
                repository.update_metadata(&id, None, third).unwrap();
            }
            "unset" => {
                repository.update_metadata(&id, None, None).unwrap();
            }
            "body" => {
                repository
                    .replace(&id, Some("Alpha"), &replaced, first)
                    .unwrap();
            }
            "deleted" | "recreated" => {
                assert!(repository.delete(&id, InvalidSelection::Keep).unwrap());
                if case == "recreated" {
                    repository
                        .import_with_id_and_source(&id, Some("New"), &original, third)
                        .unwrap();
                }
            }
            "same_goal" => {
                repository.update_metadata(&id, None, next).unwrap();
            }
            "switch" => {
                repository.select(&id).unwrap();
            }
            "unrelated" => {
                repository.rename(&other, "Changed").unwrap();
            }
            "bad_url" => edit["url"] = "invalid".into(),
            "missing_revision" => {
                edit.as_object_mut().unwrap().remove("source_revision");
            }
            "wrong_id" => edit["id"] = other.clone().into(),
            _ => unreachable!(),
        }
        let before = repository.load(&id).unwrap();
        let control = repository.load(&other).unwrap();
        let selection = repository.require_selected().unwrap().record.id;
        let request: ProfileInfoEdit = serde_json::from_value(edit).unwrap();
        let result = request.commit(&repository);
        drop(repository);
        let cold = ProfileRepository::new(&root);
        let after = cold.load(&id).unwrap();
        assert_eq!(cold.load(&other).unwrap(), control);
        assert_eq!(cold.require_selected().unwrap().record.id, selection);
        if matches!(
            case,
            "fresh"
                | "clear"
                | "combined"
                | "rename"
                | "rename_clear"
                | "echo"
                | "echo_clear"
                | "chosen_name"
                | "switch"
                | "unrelated"
                | "same_goal"
        ) {
            result.unwrap();
            let saved = after.unwrap();
            let old = before.unwrap();
            assert_eq!(
                saved.record.name,
                if matches!(case, "combined" | "chosen_name") {
                    "Gamma"
                } else {
                    &old.record.name
                }
            );
            assert_eq!(
                saved.source_url.as_deref(),
                if matches!(case, "clear" | "rename_clear" | "echo_clear") {
                    None
                } else {
                    next
                }
            );
            assert_eq!(
                saved.record.created_epoch_secs,
                old.record.created_epoch_secs
            );
            assert_eq!(saved.profile, old.profile);
        } else {
            assert!(result.is_err(), "{case}");
            assert_eq!(before, after, "{case}");
        }
    }
}
