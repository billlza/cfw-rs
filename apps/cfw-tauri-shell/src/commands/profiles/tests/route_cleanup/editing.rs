//! Exercise actual metadata IPC, including a different process writing
//! between opening the editor and submitting its old title.
use cfw_profiles::InvalidSelection;
use serde_json::json;
use std::{env, path::PathBuf};

use super::{
    NoCredentials, ProfileRepository, TempDir, call, catalog::profile, evidence::Evidence, offline,
    other_process,
};

const WRITER: &str = "CFW_TEST_RENAME_TARGET";
const PROGRAM: &str = "editing::concurrent_source_edits";
const FRESH: &str = "https://example.com/one";
const NEW: &str = "https://example.com/two";
const OTHER: &str = "https://example.com/three";

const LOCAL: [&str; 18] = [
    "fresh",
    "clear",
    "rename",
    "rename_clear",
    "locked",
    "bad_url",
    "source",
    "unset",
    "same_goal",
    "body",
    "switch",
    "unrelated",
    "deleted",
    "recreated",
    "identical",
    "wrong_revision",
    "extra",
    "missing_revision",
];
const WRITES: [&str; 11] = [
    "combined",
    "combined_clear",
    "spaced",
    "spaced_clear",
    "chosen",
    "chosen_clear",
    "missing_name_revision",
    "conflict",
    "conflict_clear",
    "echo_idempotent",
    "echo_clear_idempotent",
];

#[tokio::test]
async fn concurrent_source_edits() {
    if let Some(target) = env::var_os(WRITER) {
        let target = PathBuf::from(target);
        assert!(target.starts_with(env::temp_dir()));
        let id = target.file_name().unwrap().to_str().unwrap();
        uuid::Uuid::parse_str(id).unwrap();
        let root = target.parent().unwrap();
        assert!(root.ends_with("profiles"));
        ProfileRepository::new(root).rename(id, "Beta").unwrap();
        println!("Renamed in second process");
        return;
    }
    let mut log = Evidence::create("editing");
    let mut total = 0;
    for round in 0..3 {
        for case in LOCAL.into_iter().chain(WRITES) {
            if !cfg!(windows) && case == "locked" {
                continue;
            }
            let accepted = Box::pin(check(case)).await;
            log.record(json!({"round":round,"case":case,"second_writer":WRITES.contains(&case),"accepted":accepted}));
            total += 1;
        }
    }
    assert_eq!(total, if cfg!(windows) { 87 } else { 84 });
    println!("Verified {total} profile edits including 33 second-process writes");
}

async fn check(case: &str) -> bool {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("profiles");
    let repo = ProfileRepository::new(&root);
    let original = profile("original.example");
    let id = repo
        .import_with_source(Some("Alpha"), &original, Some(FRESH))
        .unwrap()
        .id;
    let other = repo.import(Some("Control"), &original).unwrap().id;
    repo.select(&other).unwrap();
    let app = offline(repo.clone(), NoCredentials).await;
    let opened = call(&app, "read_profile_text", json!({"id":id}))
        .await
        .unwrap();
    let mut edit = json!({"id":id,"source_revision":opened["source_revision"],"url":NEW});
    let clear = case == "clear" || case.ends_with("_clear") || case == "echo_clear_idempotent";
    if clear {
        edit["url"] = json!("");
    }
    if WRITES.contains(&case) {
        other_process(
            PROGRAM,
            WRITER,
            root.join(&id).as_os_str(),
            "Renamed in second process",
        );
        assert_eq!(repo.load(&id).unwrap().unwrap().record.name, "Beta");
        edit["name"] = json!(if case.starts_with("chosen") {
            "Gamma"
        } else if case.starts_with("spaced") {
            "  Alpha  "
        } else {
            "Alpha"
        });
    }
    let lock = (case == "locked").then(|| super::lock_profile(&root, &id));
    match case {
        "rename" | "rename_clear" => {
            repo.rename(&id, "Beta").unwrap();
        }
        "source" | "conflict" | "conflict_clear" => {
            repo.update_metadata(&id, None, Some(OTHER)).unwrap();
        }
        "unset" => {
            repo.update_metadata(&id, None, None).unwrap();
        }
        "same_goal" | "echo_idempotent" | "echo_clear_idempotent" => {
            repo.update_metadata(&id, None, (!clear).then_some(NEW))
                .unwrap();
        }
        "body" => {
            repo.replace(&id, Some("Alpha"), &profile("changed.example"), Some(FRESH))
                .unwrap();
        }
        "switch" => {
            repo.select(&id).unwrap();
        }
        "unrelated" => {
            repo.rename(&other, "Third").unwrap();
        }
        "deleted" | "recreated" => {
            assert!(repo.delete(&id, InvalidSelection::Keep).unwrap());
            if case == "recreated" {
                repo.import_with_id_and_source(&id, Some("Beta"), &original, Some(OTHER))
                    .unwrap();
            }
        }
        "identical" => {
            repo.update_metadata(&id, Some("Alpha"), Some(FRESH))
                .unwrap();
        }
        "bad_url" => edit["url"] = json!("no URL"),
        "wrong_revision" => edit["source_revision"]["document"] = json!("0".repeat(64)),
        "extra" => edit["unexpected"] = json!(true),
        "missing_revision" => {
            edit.as_object_mut().unwrap().remove("source_revision");
        }
        "missing_name_revision" => {
            edit["source_revision"]
                .as_object_mut()
                .unwrap()
                .remove("name");
        }
        _ => {}
    }
    let before = repo.load(&id).unwrap();
    let selected = repo.require_selected().unwrap().record.id;
    let control = repo.load(&other).unwrap();
    let result = call(&app, "update_profile_info", edit).await;
    drop(lock);
    let cold = ProfileRepository::new(&root);
    let after = cold.load(&id).unwrap();
    assert_eq!(cold.load(&other).unwrap(), control);
    assert_eq!(cold.require_selected().unwrap().record.id, selected);
    let accepted = matches!(
        case,
        "fresh"
            | "clear"
            | "rename"
            | "rename_clear"
            | "same_goal"
            | "switch"
            | "unrelated"
            | "identical"
            | "combined"
            | "combined_clear"
            | "spaced"
            | "spaced_clear"
            | "chosen"
            | "chosen_clear"
            | "echo_idempotent"
            | "echo_clear_idempotent"
    );
    assert_eq!(result.is_ok(), accepted, "{case}: {result:?}");
    if accepted {
        let (before, after) = (before.unwrap(), after.unwrap());
        let expected_name = if case.starts_with("chosen") {
            "Gamma"
        } else {
            &before.record.name
        };
        assert_eq!(after.record.name, expected_name, "{case}");
        assert_eq!(after.source_url.as_deref(), (!clear).then_some(NEW));
        assert_eq!(
            after.record.created_epoch_secs,
            before.record.created_epoch_secs
        );
        assert_eq!(before.profile, after.profile);
    } else {
        assert_eq!(before, after, "rejected edit changed the record: {case}");
    }
    accepted
}
