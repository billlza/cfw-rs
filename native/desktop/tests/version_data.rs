// Compiled twice against different revisions' unmodified libraries. The
// caller creates an empty, disposable root and checks read-only file hashes.
use cfw_core::{
    AppPaths, AppearanceTheme, PRODUCT_VERSION, SettingsStore, UiLanguage, UiPreferences,
    WindowBounds,
};
use cfw_profiles::{ProfileRepository, ValidatedSingBoxProfile};
use cfw_singbox_config::RuntimePreferences;
use std::{env, path::PathBuf};

const REMOTE: &str = "e12a4018-78fe-45d7-8529-5cb5449dfada";
const LOCAL: &str = "2c4a684e-c0bb-4566-8616-645cec3a3405";
const SOURCE: &str = "https://example.invalid/test.yaml";

// Windows copy primitives can leave a lock or record owned by the runner's
// Administrators group. Restore the closed fixture through the application's
// private transactions. They validate the source lock, create the destination
// lock under the effective identity, and never import a lock file as data.
#[cfg(all(windows, candidate))]
fn copy_private_records(source: PathBuf, destination: &AppPaths) {
    use cfw_windows_storage::{EntryKind, PrivateDirectory, ReadPolicy};

    const LIMIT: usize = 1024 * 1024;
    assert!(source.is_absolute() && source.ends_with("compatibility-only"));
    let original = AppPaths::from_app_home(source);
    assert_ne!(original.app_home, destination.app_home);
    // Only the store root and the profile repository have records in this
    // test. The logs directory is empty and must not acquire a new lock file.
    for (from, to) in [
        (&original.app_home, &destination.app_home),
        (&original.profiles_dir, &destination.profiles_dir),
    ] {
        let reader = PrivateDirectory::open_existing(from)
            .unwrap()
            .unwrap()
            .read()
            .unwrap();
        let mut writer = PrivateDirectory::open_existing(to)
            .unwrap()
            .unwrap()
            .write()
            .unwrap();
        assert!(writer.entry_names(16).unwrap().iter().all(|name| {
            let path = to.join(name);
            path == destination.profiles_dir || path == destination.logs_dir
        }));
        for name in reader.entry_names(16).unwrap() {
            let kind = reader.entry_kind(&name).unwrap();
            if kind == EntryKind::Directory {
                let path = from.join(&name);
                assert!(path == original.profiles_dir || path == original.logs_dir);
                continue;
            }
            assert_eq!(kind, EntryKind::File);
            let name = name.to_str().unwrap();
            let data = reader
                .read(name, LIMIT, ReadPolicy::Private)
                .unwrap()
                .unwrap();
            writer.publish_new(name, &data.bytes, LIMIT).unwrap();
        }
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(
        args.len(),
        if cfg!(all(windows, candidate)) && args.get(2).is_some_and(|s| s == "layout") {
            5
        } else {
            4
        }
    );
    assert_eq!(args[1], PRODUCT_VERSION);
    let action = args[2].as_str();
    let root = PathBuf::from(&args[3]);
    assert!(root.is_absolute() && root.ends_with("compatibility-only"));
    if matches!(action, "seed" | "layout") {
        assert!(!root.exists());
    } else {
        assert!(root.is_dir());
    }
    let store = SettingsStore::new(AppPaths::from_app_home(root));
    store.ensure_layout().unwrap();
    if action == "layout" {
        #[cfg(all(windows, candidate))]
        copy_private_records(PathBuf::from(&args[4]), store.paths());
        println!("{PRODUCT_VERSION} private destination layout verified");
        return;
    }
    let repo = ProfileRepository::new(&store.paths().profiles_dir);
    let first = ValidatedSingBoxProfile::parse(
        r#"{"route":{"final":"First"},"outbounds":[{"tag":"First","type":"direct"}]}"#,
    )
    .unwrap();
    let second = ValidatedSingBoxProfile::parse(
        r#"{"route":{"final":"Second"},"outbounds":[{"tag":"Second","type":"direct"}]}"#,
    )
    .unwrap();
    let initial = UiPreferences {
        theme: AppearanceTheme::Dark,
        language: UiLanguage::SimplifiedChinese,
        silent_start: true,
        check_for_updates: true,
        ..UiPreferences::default()
    };
    let edited = UiPreferences {
        theme: AppearanceTheme::Light,
        language: UiLanguage::Japanese,
        ..initial.clone()
    };
    let bounds = WindowBounds::new(93, 61, 1130, 780).unwrap();
    let runtime = RuntimePreferences {
        preferred_mixed_port: Some(17890),
        ipv6_dns_enabled: Some(true),
        mainland_china_direct: true,
        dns_leak_protection: true,
        ..RuntimePreferences::default()
    };
    runtime.validate().unwrap();
    let changed = RuntimePreferences {
        preferred_mixed_port: Some(17891),
        ..runtime.clone()
    };
    if action == "seed" {
        store.write(&initial).unwrap();
        store.write_window_bounds(bounds).unwrap();
        store
            .compare_and_swap_runtime_settings(None, &runtime)
            .unwrap();
        repo.import_with_id_and_source(REMOTE, Some("测试订阅"), &first, Some(SOURCE))
            .unwrap();
        repo.import_with_id_and_source(LOCAL, Some("Local"), &second, None)
            .unwrap();
        repo.select(REMOTE).unwrap();
    }
    let snapshot = repo.snapshot().unwrap();
    assert!(snapshot.invalid_profiles.is_empty());
    assert_eq!(snapshot.profiles.len(), 2);
    assert_eq!(repo.source_url(REMOTE).unwrap().as_deref(), Some(SOURCE));
    assert_eq!(repo.source_url(LOCAL).unwrap(), None);
    assert_eq!(
        repo.load(REMOTE).unwrap().unwrap().profile.digest(),
        first.digest()
    );
    assert_eq!(
        repo.load(LOCAL).unwrap().unwrap().profile.digest(),
        second.digest()
    );
    assert_eq!(store.window_bounds().unwrap(), Some(bounds));
    let selected = repo.require_selected().unwrap();
    match action {
        "seed" | "read" | "edit" => {
            assert_eq!(selected.record.id, REMOTE);
            assert_eq!(selected.record.name, "测试订阅");
            assert_eq!(store.read_or_default().unwrap(), initial);
            let saved = store.runtime_settings::<RuntimePreferences>().unwrap();
            assert_eq!(saved.settings, runtime);
            #[cfg(candidate)]
            if action == "edit" {
                store.write(&edited).unwrap();
                repo.rename(REMOTE, "归档订阅").unwrap();
                repo.select(LOCAL).unwrap();
                store
                    .compare_and_swap_runtime_settings(saved.revision.as_deref(), &changed)
                    .unwrap();
                assert!(
                    store
                        .compare_and_swap_runtime_settings(saved.revision.as_deref(), &runtime)
                        .is_err()
                );
            }
        }
        "reopen" | "extend" => {
            assert_eq!(selected.record.id, LOCAL);
            assert_eq!(repo.load(REMOTE).unwrap().unwrap().record.name, "归档订阅");
            assert_eq!(store.read_or_default().unwrap(), edited);
            let saved = store.runtime_settings::<RuntimePreferences>().unwrap();
            assert_eq!(saved.settings, changed);
            #[cfg(candidate)]
            if action == "extend" {
                let extended = RuntimePreferences {
                    webrtc_leak_protection: true,
                    tcp_concurrency: false,
                    ..changed
                };
                extended.validate().unwrap();
                store
                    .compare_and_swap_runtime_settings(saved.revision.as_deref(), &extended)
                    .unwrap();
            }
        }
        #[cfg(not(candidate))]
        "refuse-new-schema" | "refuse-tcp" => {
            let error = store
                .runtime_settings::<RuntimePreferences>()
                .unwrap_err()
                .to_string();
            let field = if action == "refuse-tcp" {
                "tcp_concurrency"
            } else {
                "webrtc_leak_protection"
            };
            assert!(
                error.contains("unknown field") && error.contains(field),
                "{error}"
            );
        }
        #[cfg(candidate)]
        "reopen-extended" | "tcp-only" | "restore-compatible" => {
            let saved = store.runtime_settings::<RuntimePreferences>().unwrap();
            assert_eq!(
                saved.settings.webrtc_leak_protection,
                action != "restore-compatible"
            );
            assert!(!saved.settings.tcp_concurrency);
            assert!(saved.settings.dns_leak_protection);
            assert_eq!(saved.settings.preferred_mixed_port, Some(17891));
            assert_eq!(selected.record.id, LOCAL);
            assert_eq!(store.read_or_default().unwrap(), edited);
            if action != "reopen-extended" {
                // Simulate *explicit* preference edits in the disposable data
                // set only. A failure to install must never relax a policy.
                let mut next = saved.settings;
                if action == "tcp-only" {
                    next.webrtc_leak_protection = false;
                } else {
                    next.tcp_concurrency = true;
                    assert_eq!(next, changed);
                }
                next.validate().unwrap();
                store
                    .compare_and_swap_runtime_settings(saved.revision.as_deref(), &next)
                    .unwrap();
            }
        }
        _ => panic!("unexpected compatibility action"),
    }
    println!("{PRODUCT_VERSION} {action} verified");
}
