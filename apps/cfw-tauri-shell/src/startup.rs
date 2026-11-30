//! Construct the native shell immediately; initialize I/O on background workers.
use tauri::{AppHandle, Manager};

use crate::diagnostics::Diagnostics;
use crate::startup_state::{NativeStartup, prepare_off_main};

pub(crate) fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let result = initialize(app.clone()).await;
        if let Err(error) = &result {
            crate::emit_startup_error(&app, "native_initialization_failed", error.clone());
        }
        if let Err(error) = app.state::<NativeStartup>().finish(result) {
            // Cancellation is terminal. It never admits a late coordinator.
            crate::diagnostics::record(
                &app,
                cfw_core::DiagnosticTopic::Startup,
                "native_initialization_ended",
                &error,
            );
        }
    });
}

async fn initialize(app: AppHandle) -> Result<(), String> {
    let worker = app.clone();
    let (profiles, prepared, language) = prepare_off_main(move || {
        let diagnostics = worker.state::<Diagnostics>();
        let store = crate::settings_store()?;
        store.ensure_layout().map_err(|error| error.to_string())?;
        let services = diagnostics.startup_step("native_bridge", || {
            crate::platform_runtime::PlatformRuntime::load(&store.paths().app_home)
        })?;
        if let Some(error) = &services.unavailable_reason {
            diagnostics.record(
                cfw_core::DiagnosticTopic::Startup,
                "native_bridge_unavailable",
                error,
            );
        }
        let profiles = diagnostics.startup_step("profile_store", || {
            crate::commands::build_managed_profiles(std::sync::Arc::clone(&services.credentials))
        })?;
        let engine = diagnostics.startup_step("engine_manager", || {
            crate::engine::prepare_managed_engine(services)
        })?;
        let language = startup_language(&store, |reason| {
            diagnostics.record(
                cfw_core::DiagnosticTopic::Startup,
                "preferences_unavailable",
                reason,
            )
        });
        Ok((profiles, engine, language))
    })
    .await?;

    on_main(&app, move |app| {
        app.state::<NativeStartup>().install(|| {
            if !app.manage(profiles) {
                return Err("managed profiles were registered twice".into());
            }
            if !app.manage(prepared.engine) {
                return Err("managed engine was registered twice".into());
            }
            std::mem::drop(tauri::async_runtime::spawn(prepared.task));
            Ok(())
        })
    })
    .await?;

    crate::i18n::apply(&app, language).await?;
    let worker = app.clone();
    prepare_off_main(move || {
        crate::engine::start_engine_event_forwarder(worker.clone());
        crate::tunnel_approval::start(worker.clone())?;
        #[cfg(target_os = "macos")]
        worker
            .state::<Diagnostics>()
            .startup_step("launch_preflight", || {
                crate::legacy::run_launch_preflight(&worker)
            })?;
        Ok(())
    })
    .await?;

    #[cfg(target_os = "macos")]
    if app.state::<crate::LaunchContext>().is_migration_handoff() {
        app.state::<crate::LaunchContext>()
            .mark_renderer_native_ready()?;
    }
    if !app.state::<crate::LaunchContext>().is_migration_handoff() {
        on_main(&app, |app| {
            if !app
                .state::<crate::lifecycle::AppLifecycle>()
                .startup_work_allowed()
            {
                return Err("application exited before tray initialization".into());
            }
            app.state::<Diagnostics>()
                .startup_step("tray", || crate::shell::build_tray(&app))
                .map_err(|error| error.to_string())?;
            crate::commands::start_provider_refresh(app.clone())?;
            crate::commands::start_subscription_updates(app.clone());
            Ok(())
        })
        .await?;
        // Optional startup controls may complete after the dashboard is ready.
        // They must not hold the shell hostage to a filesystem or OS service.
        let optional = app.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(error) = crate::automation::initialize(optional.clone()).await {
                crate::emit_startup_error(&optional, "automation_initialization_failed", error);
            }
        });
        #[cfg(feature = "physical-release-evidence")]
        {
            let evidence = app.clone();
            tauri::async_runtime::spawn(async move {
                let worker = evidence.clone();
                let result = async {
                    worker.state::<NativeStartup>().wait().await?;
                    prepare_off_main(move || {
                        if !worker
                            .state::<crate::lifecycle::AppLifecycle>()
                            .startup_work_allowed()
                        {
                            return Err("application is exiting".into());
                        }
                        crate::packet_evidence_transport::run_packet_evidence_transaction(worker)
                            .map_err(|error| error.to_string())
                    })
                    .await
                }
                .await;
                if let Err(error) = result {
                    crate::emit_startup_error(&evidence, "evidence_control_unavailable", error);
                }
            });
        }
    }
    crate::diagnostics::record(
        &app,
        cfw_core::DiagnosticTopic::Startup,
        "native_setup_ready",
        "",
    );
    Ok(())
}

/// The language the startup applies: that of the preferences, or the
/// system's while they cannot be read, after `unavailable` is told why. They
/// choose only how the app looks, so the dashboard opens without them, shows
/// why they cannot be read and offers to replace a file whose contents are.
fn startup_language(
    store: &cfw_core::SettingsStore,
    unavailable: impl FnOnce(&str),
) -> cfw_core::UiLanguage {
    match store.read_or_default() {
        Ok(preferences) => preferences.language,
        Err(error) => {
            unavailable(&error.to_string());
            cfw_core::UiLanguage::System
        }
    }
}

/// Only short AppKit work belongs here. The caller awaits the main queue from
/// an async task; the main thread never waits for the caller or for I/O.
pub(crate) async fn on_main<T: Send + 'static>(
    app: &AppHandle,
    operation: impl FnOnce(AppHandle) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let result = operation(handle);
        if send.send(result).is_err() {
            eprintln!("native UI completion receiver closed");
        }
    })
    .map_err(|error| error.to_string())?;
    receive
        .await
        .map_err(|error| format!("native UI task did not complete: {error}"))?
}

pub(crate) fn command_available_before_ready(command: &str) -> bool {
    matches!(
        command,
        "boot_payload"
            | "report_dashboard_startup"
            | "reveal_logs_directory"
            | "reload_dashboard"
            | "quit_app"
            | "force_quit_app"
            | "open_page"
    )
}

#[cfg(test)]
mod tests;
