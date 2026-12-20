//! The application menu: its items, the actions they map to, and their
//! handling.

use super::*;

pub(super) const APP_MENU_ABOUT_ID: &str = "about";
pub(super) const APP_MENU_CHECK_UPDATE_ID: &str = "check-update";
pub(super) const APP_MENU_QUIT_ID: &str = "quit";
pub(super) const APP_MENU_DIAGNOSTICS_ID: &str = "diagnostic-logs";
pub(super) const APP_MENU_RELOAD_ID: &str = "reload-dashboard";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AppMenuAction {
    OpenPage(MainPage),
    CheckForUpdates(MainPage),
    Quit,
    OpenDiagnostics,
    ReloadDashboard,
}

pub(super) fn app_menu_action(id: &str) -> Option<AppMenuAction> {
    match id {
        APP_MENU_ABOUT_ID => Some(AppMenuAction::OpenPage(MainPage::Feedback)),
        APP_MENU_CHECK_UPDATE_ID => Some(AppMenuAction::CheckForUpdates(MainPage::Feedback)),
        APP_MENU_QUIT_ID => Some(AppMenuAction::Quit),
        APP_MENU_DIAGNOSTICS_ID => Some(AppMenuAction::OpenDiagnostics),
        APP_MENU_RELOAD_ID => Some(AppMenuAction::ReloadDashboard),
        _ => None,
    }
}

pub(crate) fn handle_app_menu_event(app: &AppHandle, id: &str) {
    match app_menu_action(id) {
        Some(AppMenuAction::OpenPage(page)) => show_main_page(app, page),
        Some(AppMenuAction::CheckForUpdates(page)) => {
            if app.state::<crate::LaunchContext>().is_migration_handoff() {
                emit_shell_error(
                    app,
                    "handoff_command_rejected",
                    "update checks are unavailable during migration handoff".into(),
                );
                return;
            }
            show_main_page(app, page);
            let app = app.clone();
            tokio::spawn(async move {
                if let Err(error) = check_for_updates(app.clone()).await {
                    emit_shell_error(&app, "update_check_failed", error);
                }
            });
        }
        Some(AppMenuAction::Quit) => request_shell_shutdown(app, 0),
        Some(AppMenuAction::OpenDiagnostics) => open_diagnostic_logs(app),
        Some(AppMenuAction::ReloadDashboard) => request_dashboard_reload(app),
        None => {}
    }
}
