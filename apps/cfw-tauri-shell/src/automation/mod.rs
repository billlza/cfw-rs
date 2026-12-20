//! User-configured background controls. Hotkeys and network edges dispatch
//! through the existing engine coordinator and never own networking themselves.
mod hotkeys;
mod network;
mod policy;
#[cfg(test)]
mod tests;
use crate::checked_settings::Checked;
use crate::desktop::AppHandle;
use cfw_core::{RuntimeSettingsSnapshot, SettingsStore, SettingsStoreError};
use global_hotkey::{
    GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState as ShortcutState,
    hotkey::HotKey as Shortcut,
};
pub(crate) use policy::AutomationPreferences;
use policy::ShortcutAction;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    sync::{
        Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};
thread_local! {static KEYS:std::cell::OnceCell<GlobalHotKeyManager>=const{std::cell::OnceCell::new()};}
fn with_keys(
    f: impl FnOnce(&GlobalHotKeyManager) -> global_hotkey::Result<()>,
) -> Result<(), String> {
    KEYS.with(|keys| f(keys.get().ok_or(REGISTRATION_UNAVAILABLE)?).map_err(|e| e.to_string()))
}

pub(crate) struct ManagedAutomation {
    operation: tokio::sync::Mutex<()>,
    registered: RwLock<Vec<(Shortcut, ShortcutAction)>>,
    pressed: Mutex<BTreeSet<u32>>,
    installed: AtomicBool,
    blocked: AtomicBool,
    last_error: RwLock<Option<String>>,
    network_policy: tokio::sync::watch::Sender<network::NetworkPolicy>,
}
impl Default for ManagedAutomation {
    fn default() -> Self {
        Self {
            operation: tokio::sync::Mutex::new(()),
            registered: RwLock::new(Vec::new()),
            pressed: Mutex::new(BTreeSet::new()),
            installed: AtomicBool::new(false),
            blocked: AtomicBool::new(true),
            last_error: RwLock::new(None),
            network_policy: tokio::sync::watch::channel(network::NetworkPolicy::default()).0,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct AutomationView {
    settings: AutomationPreferences,
    revision: Option<String>,
    registered_shortcuts: Vec<String>,
    network_active: bool,
    error: Option<String>,
    network: Option<cfw_platform::NetworkContext>,
    network_error: Option<String>,
}

/// What a change is told when the shortcut plugin did not start.
#[cfg(target_os = "macos")]
const REGISTRATION_UNAVAILABLE: &str = "macOS global shortcut registration is unavailable";
#[cfg(windows)]
const REGISTRATION_UNAVAILABLE: &str = "Windows global shortcut registration is unavailable";

/// The saved automation settings, as each read of the file takes them: a
/// file whose settings [`AutomationPreferences::validate`] refuses cannot be
/// read.
pub(crate) fn read_saved_settings(
    store: &SettingsStore,
) -> Result<RuntimeSettingsSnapshot<AutomationPreferences>, SettingsStoreError> {
    store
        .automation_settings::<Checked<AutomationPreferences>>()
        .map(Checked::settings_of)
}

/// Replaces saved automation settings that cannot be read, as
/// [`read_saved_settings`] reads them, with their defaults, and returns the
/// name that the file is kept under beside it.
fn replace_unreadable_file(
    store: &SettingsStore,
    at: std::time::SystemTime,
) -> Result<String, SettingsStoreError> {
    store.replace_unreadable_automation_settings::<Checked<AutomationPreferences>>(at)
}

fn report(app: &AppHandle, message: String) {
    if let Ok(mut stored) = app.state::<ManagedAutomation>().last_error.write() {
        if stored.as_ref() == Some(&message) {
            return;
        }
        *stored = Some(message.clone())
    }
    if let Err(error) = app.emit(
        "cfw://shell-error",
        serde_json::json!({"code":"automation_failed","message":message}),
    ) {
        eprintln!("automation error notification failed: {error}")
    }
}

/// Starts the controls at launch with the saved settings, in turn with the
/// changes and replacements of them.
pub(crate) async fn initialize(app: AppHandle) -> Result<(), String> {
    let state = app.state::<ManagedAutomation>();
    let _operation = state.operation.lock().await;
    start_saved_controls(&app).await
}

/// Starts the controls with the saved settings, unless a replacement of them
/// has started them already. The caller holds the turn of the changes, so
/// that the controls are started once.
async fn start_saved_controls(app: &AppHandle) -> Result<(), String> {
    if controls_installed(app) {
        return Ok(());
    }
    // Settings that cannot be read leave the controls installed and held.
    let saved = crate::startup_state::prepare_off_main(|| {
        read_saved_settings(&crate::settings_store()?).map_err(|error| {
            format!(
                "the saved shortcuts and network rules could not be read ({error}); none of them runs until they are saved or replaced"
            )
        })
    })
    .await;
    app.state::<crate::startup_state::NativeStartup>()
        .wait()
        .await?;
    let result = crate::startup::on_main(app, move |app| {
        if !app
            .state::<crate::lifecycle::AppLifecycle>()
            .startup_work_allowed()
        {
            return Err("application exited before automation initialization".into());
        }
        initialize_controls(&app, saved)
    })
    .await;
    if let Err(error) = &result {
        report(app, error.clone());
    }
    result
}

/// Whether the controls are installed: by the start at launch, or by a
/// replacement of their settings made before it.
fn controls_installed(app: &AppHandle) -> bool {
    app.state::<ManagedAutomation>()
        .installed
        .load(Ordering::Acquire)
}

fn initialize_controls(
    app: &AppHandle,
    saved: Result<RuntimeSettingsSnapshot<AutomationPreferences>, String>,
) -> Result<(), String> {
    start_controls(
        || install_controls(app),
        saved,
        |saved| run_saved_settings(app, saved),
    )
}

/// Starts the controls: installs them, then has them run what is saved. They
/// are installed whether or not the saved settings can be read, and stay held
/// while they cannot, so that a change or a replacement of the settings, which
/// runs on the installed controls, brings them into force without a restart.
fn start_controls<S>(
    install: impl FnOnce() -> Result<(), String>,
    saved: Result<S, String>,
    run: impl FnOnce(S) -> Result<(), String>,
) -> Result<(), String> {
    install()?;
    run(saved?)
}

/// Installs the shortcut plugin and the watcher of the network rules, both
/// held until the controls run settings.
fn install_controls(app: &AppHandle) -> Result<(), String> {
    let manager = GlobalHotKeyManager::new().map_err(|e| e.to_string())?;
    KEYS.with(|keys| {
        keys.set(manager)
            .map_err(|_| "shortcut manager already installed")
    })?;
    let owner = app.clone();
    GlobalHotKeyEvent::set_event_handler(Some(move |event: GlobalHotKeyEvent| {
        let _guard = crate::desktop::runtime().enter();
        let app = &owner;
        let key = &event;
        let state = app.state::<ManagedAutomation>();
        let Ok(mut pressed) = state.pressed.lock() else {
            report(app, "shortcut key state is unavailable".into());
            return;
        };
        if event.state() == ShortcutState::Released {
            pressed.remove(&key.id());
            return;
        }
        if state.blocked.load(Ordering::Acquire) || !pressed.insert(key.id()) {
            return;
        }
        drop(pressed);
        let action = state.registered.read().ok().and_then(|keys| {
            keys.iter()
                .find(|(registered, _)| registered.id() == key.id())
                .map(|(_, action)| *action)
        });
        if let Some(action) = action {
            dispatch_shortcut(app, action)
        }
    }));
    app.state::<ManagedAutomation>()
        .installed
        .store(true, Ordering::Release);
    network::start(app.clone());
    Ok(())
}

/// Has the installed controls run `saved`.
fn run_saved_settings(
    app: &AppHandle,
    saved: RuntimeSettingsSnapshot<AutomationPreferences>,
) -> Result<(), String> {
    let revision = app
        .state::<crate::engine::ManagedEngine>()
        .mode_intent_revision()
        .map_err(|e| e.to_string())?;
    let keys = saved.settings.validate()?;
    hotkeys::replace_keys(app, &[], &keys, || Ok(())).map_err(|error| error.message)?;
    let state = app.state::<ManagedAutomation>();
    *state
        .registered
        .write()
        .map_err(|_| "shortcut state is unavailable")? = keys;
    network::publish(&state.network_policy, &saved.settings, revision);
    state.blocked.store(false, Ordering::Release);
    Ok(())
}

fn dispatch_shortcut(app: &AppHandle, action: ShortcutAction) {
    use crate::shell::TrayEngineAction;
    let snapshot = app
        .state::<crate::engine::ManagedEngine>()
        .coordinator
        .snapshot();
    let action = match action {
        ShortcutAction::ShowDashboard => {
            crate::shell::show_dashboard(app);
            return;
        }
        ShortcutAction::ToggleCore => {
            if snapshot.desired_mode == cfw_engine_api::EngineMode::Off {
                TrayEngineAction::StartCore
            } else {
                TrayEngineAction::StopCore
            }
        }
        ShortcutAction::ToggleSystemProxy => {
            TrayEngineAction::SystemProxy(!snapshot.desired_mode.system_proxy_enabled())
        }
        ShortcutAction::ToggleTunnel => {
            TrayEngineAction::Tunnel(!snapshot.desired_mode.tunnel_enabled())
        }
    };
    crate::shell::handle_tray_engine_event(app, action);
}

pub(crate) async fn read_automation_settings(app: AppHandle) -> Result<AutomationView, String> {
    let store = crate::settings_store()?;
    let saved = tokio::task::spawn_blocking(move || read_saved_settings(&store))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    let observation = tokio::task::spawn_blocking(cfw_platform::current_network_context)
        .await
        .map_err(|error| error.to_string())?;
    let (network, network_error) = match observation {
        Ok(network) => (network, None),
        Err(error) => (None, Some(error.to_string())),
    };
    let state = app.state::<ManagedAutomation>();
    let keys = state
        .registered
        .read()
        .map_err(|_| "shortcut state is unavailable")?;
    let blocked = state.blocked.load(Ordering::Acquire);
    Ok(AutomationView {
        settings: saved.settings,
        revision: saved.revision,
        registered_shortcuts: if blocked {
            Vec::new()
        } else {
            keys.iter().map(|(key, _)| key.to_string()).collect()
        },
        network_active: !blocked && !state.network_policy.borrow().rules.is_empty(),
        error: state
            .last_error
            .read()
            .map_err(|_| "automation status is unavailable")?
            .clone(),
        network,
        network_error,
    })
}

pub(crate) async fn request_wifi_name_access(app: AppHandle) -> Result<(), String> {
    if app.state::<crate::LaunchContext>().is_migration_handoff() {
        return Err("Wi-Fi permission cannot be requested during migration handoff".into());
    }
    let (send, receive) = tokio::sync::oneshot::channel();
    app.run_on_main_thread(move || {
        let result = cfw_platform::request_wifi_name_access().map_err(|error| error.to_string());
        let _ = send.send(result);
    })
    .map_err(|error| error.to_string())?;
    receive
        .await
        .map_err(|_| "Wi-Fi permission request did not reach the main thread".to_string())?
}

pub(crate) async fn write_automation_settings(
    app: AppHandle,
    settings: AutomationPreferences,
    revision: Option<String>,
) -> Result<AutomationView, String> {
    tokio::spawn(apply_settings(app, settings, revision))
        .await
        .map_err(|error| format!("automation transaction ended without a response: {error}"))?
}

/// Replaces automation settings that cannot be read with their defaults,
/// and returns the name that the file is kept under beside it. What is saved
/// then comes into force: it replaces what the controls run, as a change, or
/// they start with it where they are not installed, as when the start at
/// launch has not had its turn yet or could not install them.
pub(crate) async fn replace_unreadable_settings(app: AppHandle) -> Result<String, String> {
    let state = app.state::<ManagedAutomation>();
    let operation = state.operation.lock().await;
    let store = crate::settings_store()?;
    let kept_as = tokio::task::spawn_blocking(move || {
        replace_unreadable_file(&store, std::time::SystemTime::now())
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())?;
    let in_force = if controls_installed(&app) {
        drop(operation);
        apply_saved_settings(app.clone()).await
    } else {
        start_saved_controls(&app).await
    };
    in_force.map_err(|error| {
        format!(
            "the automation settings were replaced, and the unreadable file is kept as {kept_as}, but they are not in force: {error}"
        )
    })?;
    Ok(kept_as)
}

/// Has the controls run what is saved, as a change to it would.
async fn apply_saved_settings(app: AppHandle) -> Result<(), String> {
    let store = crate::settings_store()?;
    let saved = tokio::task::spawn_blocking(move || read_saved_settings(&store))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    apply_settings(app, saved.settings, saved.revision)
        .await
        .map(drop)
}

async fn apply_settings(
    app: AppHandle,
    settings: AutomationPreferences,
    revision: Option<String>,
) -> Result<AutomationView, String> {
    let state = app.state::<ManagedAutomation>();
    if !controls_installed(&app) {
        return Err(REGISTRATION_UNAVAILABLE.into());
    }

    if app.state::<crate::LaunchContext>().is_migration_handoff() {
        return Err("automation cannot change during migration handoff".into());
    }
    let mode_revision = app
        .state::<crate::engine::ManagedEngine>()
        .mode_intent_revision()
        .map_err(|e| e.to_string())?;
    let keys = settings.validate()?;
    let _operation = state.operation.lock().await;
    let before = state
        .registered
        .read()
        .map_err(|_| "shortcut state is unavailable")?
        .clone();
    let store = crate::settings_store()?;
    let (store, previous): (
        SettingsStore,
        RuntimeSettingsSnapshot<AutomationPreferences>,
    ) = tokio::task::spawn_blocking(move || {
        let previous = read_saved_settings(&store)?;
        Ok::<_, SettingsStoreError>((store, previous))
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())?;
    if previous.revision != revision {
        return Err(SettingsStoreError::RuntimeSettingsChanged.to_string());
    }
    state.blocked.store(true, Ordering::Release);
    let task_app = app.clone();
    let next = settings.clone();
    let next_keys = keys.clone();
    let result = tokio::task::spawn_blocking(move || {
        hotkeys::replace_keys(&task_app, &before, &next_keys, || {
            commit_settings(&store, &previous, &next)
        })
    })
    .await;
    match result {
        Ok(Ok(())) => {
            *state
                .registered
                .write()
                .map_err(|_| "shortcut state is unavailable")? = keys;
            state
                .pressed
                .lock()
                .map_err(|_| "shortcut state is unavailable")?
                .clear();
            *state
                .last_error
                .write()
                .map_err(|_| "automation status is unavailable")? = None;
            network::publish(&state.network_policy, &settings, mode_revision);
            state.blocked.store(false, Ordering::Release);
        }
        Ok(Err(error)) => {
            state.blocked.store(!error.restored, Ordering::Release);
            report(&app, error.message.clone());
            return Err(error.message);
        }
        Err(error) => {
            let message = format!("automation transaction did not complete: {error}");
            report(&app, message.clone());
            return Err(message);
        }
    }
    read_automation_settings(app.clone()).await
}

fn commit_settings(
    store: &SettingsStore,
    previous: &RuntimeSettingsSnapshot<AutomationPreferences>,
    next: &AutomationPreferences,
) -> Result<(), hotkeys::KeyChangeError> {
    match store.compare_and_swap_automation_settings(previous.revision.as_deref(), next) {
        Ok(()) => Ok(()),
        Err(SettingsStoreError::RuntimeSettingsChanged) => Err(hotkeys::KeyChangeError::preserved(
            SettingsStoreError::RuntimeSettingsChanged.to_string(),
        )),
        Err(error) => {
            let observed = read_saved_settings(store).map_err(|read| {
                hotkeys::KeyChangeError::uncertain(format!(
                    "{error}; preference storage is uncertain: {read}"
                ))
            })?;
            if observed.settings == *next && observed.revision != previous.revision {
                store
                    .compare_and_swap_automation_settings(
                        observed.revision.as_deref(),
                        &previous.settings,
                    )
                    .map_err(|restore| {
                        hotkeys::KeyChangeError::uncertain(format!(
                            "{error}; preference restoration failed: {restore}"
                        ))
                    })?;
            } else if observed.settings != previous.settings {
                return Err(hotkeys::KeyChangeError::uncertain(format!(
                    "{error}; stored preferences changed during recovery"
                )));
            }
            Err(hotkeys::KeyChangeError::preserved(error.to_string()))
        }
    }
}
