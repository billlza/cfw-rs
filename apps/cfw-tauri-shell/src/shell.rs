use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::desktop::AppHandle;
use cfw_controller::ProxiesSnapshot;
use cfw_engine_api::{EngineEvent, EngineMode, EngineSnapshot, EngineState};

use crate::commands::controller_client_for_app;
use crate::lifecycle::request_shutdown;
use crate::updater::check_for_updates;

mod app_menu;
mod tray;
mod tray_updates;
use app_menu::handle_app_menu_event;
use tray::{TRAY_PROXY_ID_PREFIX, build_tray_menu, tray_proxy_groups};
pub(crate) use tray::{TrayEngineAction, TrayMenuState, build_tray};
pub(crate) use tray_updates::{handle_tray_engine_event, refresh_tray_from_controller};
use tray_updates::{handle_tray_proxy_event, ready_mode, start_tray_state_updates};

/// Renderer pages that can be opened by native shell affordances.
///
/// Keeping this as a closed type prevents menu and tray handlers from emitting
/// ad-hoc page ids that the renderer cannot resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainPage {
    General,
    Feedback,
}

impl MainPage {
    #[cfg(test)]
    const ALL: [Self; 2] = [Self::General, Self::Feedback];

    const fn id(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Feedback => "feedback",
        }
    }
}

fn request_shell_shutdown(app: &AppHandle, exit_code: i32) {
    if let Err(error) = request_shutdown(app.clone(), exit_code) {
        emit_shell_error(app, "shutdown_rejected", error);
    }
}

fn open_diagnostic_logs(app: &AppHandle) {
    let app = app.clone();
    tokio::spawn(async move {
        let worker = app.clone();
        if let Err(error) = crate::startup_state::prepare_off_main(move || {
            worker.state::<crate::diagnostics::Diagnostics>().flush()
        })
        .await
        {
            eprintln!("diagnostic export flush failed: {error}");
        }
        if let Err(error) = crate::commands::reveal_logs_directory().await {
            emit_shell_error(&app, "diagnostic_folder_unavailable", error);
        }
    });
}

fn request_dashboard_reload(app: &AppHandle) {
    if let Err(error) = reload_dashboard(app) {
        emit_shell_error(app, "dashboard_reload_failed", error);
    }
}

pub(crate) fn reload_dashboard(app: &AppHandle) -> Result<(), String> {
    if app.state::<crate::LaunchContext>().is_migration_handoff() {
        return Err("Reload is unavailable during migration handoff".into());
    }
    app.emit("window", "refresh")
}

pub(crate) fn apply_silent_start(app: &AppHandle) -> Result<(), String> {
    app.emit("window", "silent")
}
pub(crate) fn prepare_migration_handoff_window(app: &AppHandle) -> Result<(), String> {
    app.emit("window", "show")
}
fn show_main_page(app: &AppHandle, page: MainPage) {
    app.state::<crate::LaunchContext>().note_window_presented();
    if let Err(e) = app
        .emit("window", "show")
        .and_then(|()| app.emit("cfw://page", page.id()))
    {
        emit_shell_error(app, "window_activation_failed", e)
    }
}
pub(crate) fn show_dashboard(app: &AppHandle) {
    show_main_page(app, MainPage::General)
}
pub(crate) fn menu_action(app: &AppHandle, id: &str) {
    use tray::{TrayAction, tray_action};
    if app_menu::app_menu_action(id).is_some() {
        return handle_app_menu_event(app, id);
    }
    match tray_action(id) {
        TrayAction::OpenPage(page) => show_main_page(app, page),
        TrayAction::Quit => request_shell_shutdown(app, 0),
        TrayAction::Engine(action) => handle_tray_engine_event(app, action),
        TrayAction::ReloadDashboard => request_dashboard_reload(app),
        TrayAction::OpenDiagnostics => open_diagnostic_logs(app),
        TrayAction::ProxySelection => handle_tray_proxy_event(app, id),
    }
}
fn emit_shell_error(app: &AppHandle, kind: &str, message: String) {
    if let Err(error) = app.emit(
        "cfw://engine-event",
        EngineEvent::boundary_failure(kind, message),
    ) {
        eprintln!("failed to publish shell error: {error}");
    }
}

#[cfg(test)]
mod tests;
