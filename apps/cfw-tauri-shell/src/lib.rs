mod automation;
mod bootstrap;
mod checked_settings;
mod commands;
mod main_support;
#[cfg(target_os = "macos")]
use main_support::migration_handoff_command_allowed;
use main_support::{admit_dashboard_launch, emit_startup_error};
mod connection_diagnostics;
mod diagnostics;
use automation::{read_automation_settings, request_wifi_name_access, write_automation_settings};
use diagnostics::{Diagnostics, report_dashboard_startup};
mod desktop;
mod desktop_instance;
mod desktop_search;
mod engine;
mod engine_controls;
#[cfg(unix)]
mod file_open;
mod i18n;
mod launch;
#[cfg(target_os = "macos")]
mod legacy;
mod lifecycle;
#[cfg(target_os = "macos")]
mod main_run_loop_driver;
#[cfg(feature = "physical-release-evidence")]
mod packet_evidence_transport;
mod platform_maintenance;
mod platform_runtime;
mod private_store;
mod process_identity;
#[cfg(test)]
mod profile_fixtures;
mod release_observation;
mod router;
#[cfg(target_os = "macos")]
mod service_maintenance;
mod shell;
mod startup;
mod startup_state;
mod subscription_import;
#[cfg(all(test, unix))]
mod test_fifo;
#[cfg(all(test, unix))]
mod test_isolation;
mod transport_security;
mod tunnel_approval;
mod updater;
mod window_state;

#[cfg(feature = "physical-release-evidence")]
pub use engine::{ManagedEngine, packet_evidence};

#[cfg(target_os = "macos")]
use bootstrap::acknowledge_migration_handoff_renderer_ready;
use bootstrap::{LaunchContext, boot_payload, reload_dashboard};
use cfw_core::SettingsStore;
use cfw_engine_api::EngineEvent;
#[cfg(any(target_os = "macos", windows))]
use commands::connection_diagnostics::connection_network_revision;
use commands::connection_diagnostics::{
    cancel_connection_diagnostics, connection_diagnostics, connection_dns_check,
    connection_ip_information,
};
use commands::{
    LiveStreams, apply_active_profile, apply_restore_dns_servers, cancel_credential_gc,
    close_all_connections, close_connection, close_previous_connections, commit_credential_gc,
    commit_legacy_cfw_profile_migration, controller_snapshot, controller_version, copy_profile,
    current_platform_design, delete_profile, dns_query, flush_fake_ip_cache, force_quit_app,
    geoip_database_status, health_check_all_proxy_providers, health_check_proxy_provider,
    import_profile_file, import_profile_text, import_profile_url,
    move_dashboard_to_nearest_monitor, network_diagnostics, open_login_items_settings, open_page,
    open_profile_externally, parse_deep_links, preview_credential_gc,
    preview_legacy_cfw_profile_migration, profile_credential_presence,
    profile_credential_requirements, profile_qrcode_svg, profiles_snapshot, providers_snapshot,
    provision_profile_credentials, read_profile_source_url, read_profile_text,
    read_runtime_config_text, read_runtime_settings_snapshot, read_settings_snapshot,
    read_unreadable_settings, reconcile_startup_services, recover_installation_identity,
    refresh_tray_menu, replace_unreadable_settings, reset_settings_snapshot,
    restart_after_identity_recovery, reveal_home_directory, reveal_logs_directory, reveal_profile,
    rules_snapshot, save_profile_text, select_profile, select_proxy, set_allow_lan,
    set_bind_address, set_core_enabled, set_launch_at_login_enabled, set_log_level,
    set_mixin_enabled, set_proxy_mode, set_runtime_switch, set_subscription_update_interval,
    set_system_proxy_enabled, set_tun_enabled, start_connections_stream, start_log_stream,
    stop_connections_stream, stop_log_stream, subscription_updates, system_proxy_state,
    test_proxy_delays, tun_runtime_state, update_all_providers, update_all_proxy_providers,
    update_all_rule_providers, update_geoip_database, update_profile, update_profile_info,
    update_proxy_provider, update_rule_provider, write_runtime_settings_snapshot,
    write_settings_snapshot,
};
use engine::engine_snapshot;
#[cfg(target_os = "macos")]
use engine::prepare_legacy_cutover;
use launch::{LaunchMode, STARTUP_ADMISSION_EXIT_CODE, STARTUP_USAGE_EXIT_CODE, parse_launch_mode};
#[cfg(target_os = "macos")]
use legacy::{ConsumedHandoffTicket, MigrationHandoffLease};
#[cfg(target_os = "macos")]
use legacy::{begin_migration_handoff, disable_service_mode, recover_legacy_cutover};
use lifecycle::{AppLifecycle, quit_app};
use platform_maintenance::{PlatformMaintenanceGate, legacy_retirement_status};
use shell::TrayMenuState;

#[cfg(target_os = "macos")]
use updater::UpdateInstallLease;
use updater::{
    UpdaterSecurityState, cancel_update_install, check_for_updates, commit_update_install,
    open_available_update, prepare_update_install, resolve_update_install,
};
use window_state::WindowBoundsManager;

fn settings_store() -> Result<SettingsStore, String> {
    SettingsStore::default_for_current_user().map_err(|error| error.to_string())
}

fn launch_context() -> LaunchContext {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let launch_arguments = match parse_launch_mode(&arguments) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("startup argument admission failed: {error}");
            std::process::exit(STARTUP_USAGE_EXIT_CODE);
        }
    };
    match launch_arguments {
        LaunchMode::Dashboard => admit_dashboard_launch(),
        #[cfg(windows)]
        LaunchMode::ResumeAfterUpdate { transaction } => {
            if let Err(error) = updater::wait_for_finisher_exit(&transaction) {
                eprintln!("update restart admission failed: {error}");
                std::process::exit(STARTUP_ADMISSION_EXIT_CODE);
            }
            admit_dashboard_launch()
        }
        #[cfg(target_os = "macos")]
        LaunchMode::MigrationHandoff { token } => {
            let admitted = settings_store().and_then(|store| {
                store.ensure_layout().map_err(|error| error.to_string())?;
                let executable = std::env::current_exe()
                    .map_err(|error| format!("cannot resolve handoff executable: {error}"))?;
                let ticket = ConsumedHandoffTicket::consume(
                    &store.paths().app_home,
                    &token,
                    &executable,
                    &arguments,
                )?;
                let lease = MigrationHandoffLease::acquire(&store.paths().app_home)?;
                legacy::require_canonical_handoff_candidate()?;
                Ok((ticket, lease))
            });
            match admitted {
                Ok((ticket, lease)) => LaunchContext::handoff(ticket, lease),
                Err(error) => {
                    eprintln!("migration handoff admission failed: {error}");
                    std::process::exit(STARTUP_ADMISSION_EXIT_CODE);
                }
            }
        }
        #[cfg(target_os = "macos")]
        LaunchMode::ServiceMaintenance(action) => {
            if let Err(error) = service_maintenance::run(action) {
                eprintln!("service maintenance failed: {error}");
                std::process::exit(70);
            }
            std::process::exit(0);
        }
        LaunchMode::FinishUpdate { transaction } => {
            std::process::exit(updater::run_update_finisher(&transaction));
        }
        #[cfg(all(target_os = "macos", feature = "physical-release-evidence"))]
        LaunchMode::PacketEvidence => {
            if let Err(error) = packet_evidence_transport::run_packet_evidence_proxy() {
                eprintln!("physical Packet evidence Host control failed: {error}");
                std::process::exit(70);
            }
            std::process::exit(0);
        }
    }
}
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::migration_handoff_command_allowed;

    #[test]
    fn migration_handoff_backend_exposes_only_read_and_cutover_commands() {
        for command in [
            "acknowledge_migration_handoff_renderer_ready",
            "boot_payload",
            "report_dashboard_startup",
            "reveal_logs_directory",
            "engine_snapshot",
            "prepare_legacy_cutover",
            "disable_service_mode",
            "recover_legacy_cutover",
            "quit_app",
        ] {
            assert!(migration_handoff_command_allowed(command), "{command}");
        }
        for command in [
            "apply_active_profile",
            "write_settings_snapshot",
            "select_profile",
            "read_profile_source_url",
            "set_core_enabled",
            "reconcile_startup_services",
            "set_system_proxy_enabled",
            "set_tun_enabled",
            "check_for_updates",
            "open_available_update",
            "prepare_update_install",
            "cancel_update_install",
            "commit_update_install",
            "resolve_update_install",
            "refresh_tray_menu",
            "begin_migration_handoff",
            "reload_dashboard",
            "present_native_prompt_dialog",
            "present_native_window_glass",
        ] {
            assert!(!migration_handoff_command_allowed(command), "{command}");
        }
    }
}
