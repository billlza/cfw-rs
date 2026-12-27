//! Explicit allowlist for the in-process, versioned native clients. Typed
//! command argument deserialization stays at the boundary, before any I/O.
use super::*;
use desktop::AppHandle;
use serde_json::{Map, Value};

fn check_keys(args: &Map<String, Value>, keys: &[&str]) -> Result<(), String> {
    if args.keys().all(|k| keys.contains(&k.as_str())) {
        Ok(())
    } else {
        Err("unknown command parameter".into())
    }
}
fn take<T: serde::de::DeserializeOwned>(
    args: &mut Map<String, Value>,
    name: &str,
) -> Result<T, String> {
    serde_json::from_value(args.remove(name).unwrap_or(Value::Null))
        .map_err(|_| format!("invalid or missing {name}"))
}
fn value(data: impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(data).map_err(|e| e.to_string())
}
pub(crate) async fn invoke(
    app: &AppHandle,
    cmd: &str,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    if cmd == "hidden" {
        check_keys(&args, &[])?;
        app.state::<LaunchContext>().note_window_hidden();
        return Ok(Value::Null);
    }
    #[cfg(target_os = "macos")]
    if cmd == "reopen" {
        return bootstrap::reopen_main_window(app).map(|()| Value::Null);
    }
    if cmd == "geometry" {
        return window_state::observe(app, args).map(|()| Value::Null);
    }
    #[cfg(target_os = "macos")]
    if app.state::<LaunchContext>().is_migration_handoff()
        && !migration_handoff_command_allowed(cmd)
    {
        return Err("command unavailable during migration handoff".into());
    }
    if !startup::command_available_before_ready(cmd) {
        app.state::<startup_state::NativeStartup>()
            .require_ready()?
    }
    match cmd {
        "menu" => {
            check_keys(&args, &["item"])?;
            let item: String = take(&mut args, "item")?;
            shell::menu_action(app, &item);
            Ok(Value::Null)
        }
        #[cfg(target_os = "macos")]
        "acknowledge_migration_handoff_renderer_ready" => {
            check_keys(&args, &["generation", "challenge"])?;
            value(acknowledge_migration_handoff_renderer_ready(
                app.main_window(),
                app.state(),
                take(&mut args, "generation")?,
                take(&mut args, "challenge")?,
            )?)
        }
        "engine_snapshot" => {
            check_keys(&args, &[])?;
            value(engine_snapshot(app.state(), app.state())?)
        }
        "reconcile_startup_services" => {
            check_keys(&args, &[])?;
            value(reconcile_startup_services(app.state(), app.state()).await?)
        }
        "recover_installation_identity" => {
            check_keys(&args, &[])?;
            value(recover_installation_identity(app.clone()).await?)
        }
        "restart_after_identity_recovery" => {
            check_keys(&args, &[])?;
            value(restart_after_identity_recovery(app.clone())?)
        }
        "boot_payload" => {
            check_keys(&args, &[])?;
            value(boot_payload(app.main_window(), app.state(), app.state()).await?)
        }
        "report_dashboard_startup" => {
            check_keys(&args, &["code"])?;
            value(
                report_dashboard_startup(app.main_window(), app.state(), take(&mut args, "code")?)
                    .await?,
            )
        }
        "reload_dashboard" => {
            check_keys(&args, &[])?;
            value(reload_dashboard(app.main_window())?)
        }
        "quit_app" => {
            check_keys(&args, &[])?;
            value(quit_app(app.clone())?)
        }
        "read_settings_snapshot" => {
            check_keys(&args, &["include_login_item_status"])?;
            value(
                read_settings_snapshot(app.clone(), take(&mut args, "include_login_item_status")?)
                    .await?,
            )
        }
        "read_runtime_settings_snapshot" => {
            check_keys(&args, &[])?;
            value(read_runtime_settings_snapshot(app.state(), app.state()).await?)
        }
        "write_runtime_settings_snapshot" => {
            check_keys(&args, &["settings", "revision", "basis"])?;
            value(
                write_runtime_settings_snapshot(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "settings")?,
                    take(&mut args, "revision")?,
                    take(&mut args, "basis")?,
                )
                .await?,
            )
        }
        "read_automation_settings" => {
            check_keys(&args, &[])?;
            value(read_automation_settings(app.clone()).await?)
        }
        "write_automation_settings" => {
            check_keys(&args, &["settings", "revision"])?;
            value(
                write_automation_settings(
                    app.clone(),
                    take(&mut args, "settings")?,
                    take(&mut args, "revision")?,
                )
                .await?,
            )
        }
        "request_wifi_name_access" => {
            check_keys(&args, &[])?;
            value(request_wifi_name_access(app.clone()).await?)
        }
        "write_settings_snapshot" => {
            check_keys(&args, &["settings"])?;
            value(
                write_settings_snapshot(
                    app.clone(),
                    app.state(),
                    app.state(),
                    take(&mut args, "settings")?,
                )
                .await?,
            )
        }
        #[cfg(windows)]
        "legacy_retirement_status" => value(legacy_retirement_status(app.state())),
        #[cfg(target_os = "macos")]
        "legacy_retirement_status" => {
            check_keys(&args, &[])?;
            value(legacy_retirement_status(app.state())?)
        }
        #[cfg(target_os = "macos")]
        "begin_migration_handoff" => {
            check_keys(&args, &[])?;
            value(begin_migration_handoff(app.clone(), app.state()).await?)
        }
        #[cfg(target_os = "macos")]
        "prepare_legacy_cutover" => {
            check_keys(&args, &["target"])?;
            value(
                prepare_legacy_cutover(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "target")?,
                )
                .await?,
            )
        }
        #[cfg(target_os = "macos")]
        "disable_service_mode" => {
            check_keys(
                &args,
                &["receipt_id", "cutover_confirmed", "dns_review_confirmed"],
            )?;
            value(
                disable_service_mode(
                    app.clone(),
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "receipt_id")?,
                    take(&mut args, "cutover_confirmed")?,
                    take(&mut args, "dns_review_confirmed")?,
                )
                .await?,
            )
        }
        #[cfg(target_os = "macos")]
        "recover_legacy_cutover" => {
            check_keys(&args, &[])?;
            value(
                recover_legacy_cutover(
                    app.clone(),
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                )
                .await?,
            )
        }
        "set_launch_at_login_enabled" => {
            check_keys(&args, &["enabled"])?;
            value(set_launch_at_login_enabled(app.state(), take(&mut args, "enabled")?).await?)
        }
        "import_profile_text" => {
            check_keys(&args, &["name", "body"])?;
            value(
                import_profile_text(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "name")?,
                    take(&mut args, "body")?,
                )
                .await?,
            )
        }
        "profiles_snapshot" => {
            check_keys(&args, &[])?;
            value(profiles_snapshot(app.state()).await?)
        }
        "read_profile_source_url" => {
            check_keys(&args, &["id"])?;
            value(read_profile_source_url(app.state(), take(&mut args, "id")?).await?)
        }
        "profile_credential_requirements" => {
            check_keys(&args, &["id"])?;
            value(profile_credential_requirements(app.state(), take(&mut args, "id")?).await?)
        }
        "profile_credential_presence" => {
            check_keys(&args, &["id"])?;
            value(profile_credential_presence(app.state(), take(&mut args, "id")?).await?)
        }
        "provision_profile_credentials" => {
            check_keys(&args, &["profile_id", "expected_digest", "credentials"])?;
            value(
                provision_profile_credentials(
                    app.state(),
                    app.state(),
                    take(&mut args, "profile_id")?,
                    take(&mut args, "expected_digest")?,
                    take(&mut args, "credentials")?,
                )
                .await?,
            )
        }
        "preview_credential_gc" => {
            check_keys(&args, &[])?;
            value(preview_credential_gc(app.state(), app.state()).await?)
        }
        "commit_credential_gc" => {
            check_keys(&args, &["preview_id"])?;
            value(
                commit_credential_gc(app.state(), app.state(), take(&mut args, "preview_id")?)
                    .await?,
            )
        }
        "cancel_credential_gc" => {
            check_keys(&args, &["preview_id"])?;
            value(cancel_credential_gc(
                app.state(),
                take(&mut args, "preview_id")?,
            )?)
        }
        "select_profile" => {
            check_keys(&args, &["id"])?;
            value(
                select_profile(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "id")?,
                )
                .await?,
            )
        }
        "delete_profile" => {
            check_keys(&args, &["id"])?;
            value(delete_profile(app.state(), app.state(), take(&mut args, "id")?).await?)
        }
        "check_for_updates" => {
            check_keys(&args, &[])?;
            value(check_for_updates(app.clone()).await?)
        }
        "open_available_update" => {
            check_keys(&args, &["expected_version"])?;
            value(open_available_update(app.clone(), take(&mut args, "expected_version")?).await?)
        }
        "prepare_update_install" => {
            check_keys(&args, &["expected_version"])?;
            value(
                prepare_update_install(app.clone(), take(&mut args, "expected_version")?)
                    .await
                    .map_err(|e| format!("{:?} ({})", e.category, e.code))?,
            )
        }
        "cancel_update_install" => {
            check_keys(&args, &[])?;
            value(
                cancel_update_install(app.clone())
                    .await
                    .map_err(|e| format!("{:?} ({})", e.category, e.code))?,
            )
        }
        "commit_update_install" => {
            check_keys(&args, &["expected_version"])?;
            value(
                commit_update_install(app.clone(), take(&mut args, "expected_version")?)
                    .await
                    .map_err(|e| format!("{:?} ({})", e.category, e.code))?,
            )
        }
        "resolve_update_install" => {
            check_keys(&args, &[])?;
            value(
                resolve_update_install(app.clone())
                    .await
                    .map_err(|e| format!("{:?} ({})", e.category, e.code))?,
            )
        }
        "controller_snapshot" => {
            check_keys(&args, &[])?;
            value(controller_snapshot(app.state()).await?)
        }
        "controller_version" => {
            check_keys(&args, &[])?;
            value(controller_version(app.state()).await?)
        }
        "providers_snapshot" => {
            check_keys(&args, &["expected_profile_id"])?;
            value(
                providers_snapshot(
                    app.state(),
                    app.state(),
                    take(&mut args, "expected_profile_id")?,
                )
                .await?,
            )
        }
        "rules_snapshot" => {
            check_keys(&args, &[])?;
            value(rules_snapshot(app.state()).await?)
        }
        "select_proxy" => {
            check_keys(&args, &["profile_id", "group", "proxy"])?;
            value(
                app.state::<LiveStreams>()
                    .dashboard_route(select_proxy(
                        app.state(),
                        app.state(),
                        take(&mut args, "profile_id")?,
                        take(&mut args, "group")?,
                        take(&mut args, "proxy")?,
                    ))
                    .await?,
            )
        }
        "test_proxy_delays" => {
            check_keys(
                &args,
                &["profile_id", "proxies", "url", "timeout_ms", "concurrency"],
            )?;
            value(
                test_proxy_delays(
                    app.state(),
                    app.state(),
                    take(&mut args, "profile_id")?,
                    take(&mut args, "proxies")?,
                    take(&mut args, "url")?,
                    take(&mut args, "timeout_ms")?,
                    take(&mut args, "concurrency")?,
                )
                .await?,
            )
        }
        "health_check_proxy_provider" => {
            check_keys(&args, &["expected", "name"])?;
            value(
                health_check_proxy_provider(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                    take(&mut args, "name")?,
                )
                .await?,
            )
        }
        "health_check_all_proxy_providers" => {
            check_keys(&args, &["expected"])?;
            value(
                health_check_all_proxy_providers(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                )
                .await?,
            )
        }
        "update_proxy_provider" => {
            check_keys(&args, &["expected", "name"])?;
            value(
                update_proxy_provider(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                    take(&mut args, "name")?,
                )
                .await?,
            )
        }
        "update_all_providers" => {
            check_keys(&args, &["expected"])?;
            value(
                update_all_providers(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                )
                .await?,
            )
        }
        "update_all_proxy_providers" => {
            check_keys(&args, &["expected"])?;
            value(
                update_all_proxy_providers(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                )
                .await?,
            )
        }
        "update_rule_provider" => {
            check_keys(&args, &["expected", "name"])?;
            value(
                update_rule_provider(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                    take(&mut args, "name")?,
                )
                .await?,
            )
        }
        "update_all_rule_providers" => {
            check_keys(&args, &["expected"])?;
            value(
                update_all_rule_providers(
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "expected")?,
                )
                .await?,
            )
        }
        "start_log_stream" => {
            check_keys(&args, &[])?;
            value(start_log_stream(app.clone(), app.state())?)
        }
        "start_connections_stream" => {
            check_keys(&args, &[])?;
            value(start_connections_stream(app.clone(), app.state())?)
        }
        "stop_log_stream" => {
            check_keys(&args, &["expected"])?;
            value(stop_log_stream(take(&mut args, "expected")?, app.state())?)
        }
        "stop_connections_stream" => {
            check_keys(&args, &["expected"])?;
            value(stop_connections_stream(
                take(&mut args, "expected")?,
                app.state(),
            )?)
        }
        "inspect_connection" => {
            check_keys(&args, &["id", "expected"])?;
            app.state::<LiveStreams>()
                .inspect(take(&mut args, "expected")?, take(&mut args, "id")?)?;
            Ok(Value::Null)
        }
        "close_connection" => {
            check_keys(&args, &["id", "expected"])?;
            value(
                close_connection(app, take(&mut args, "expected")?, take(&mut args, "id")?).await?,
            )
        }
        "close_previous_connections" => {
            check_keys(&args, &["expected", "before_ns"])?;
            value(
                close_previous_connections(
                    app,
                    take(&mut args, "expected")?,
                    take(&mut args, "before_ns")?,
                )
                .await?,
            )
        }
        "close_all_connections" => {
            check_keys(&args, &["expected"])?;
            value(close_all_connections(app, take(&mut args, "expected")?).await?)
        }
        "connection_diagnostics" => {
            check_keys(&args, &["request_id"])?;
            value(
                connection_diagnostics(
                    app.main_window(),
                    app.state(),
                    app.state(),
                    take(&mut args, "request_id")?,
                )
                .await?,
            )
        }
        "connection_network_revision" => {
            check_keys(&args, &[])?;
            value(connection_network_revision(app.main_window(), app.state())?)
        }
        "connection_dns_check" => {
            check_keys(&args, &["request_id"])?;
            value(
                connection_dns_check(
                    app.main_window(),
                    app.state(),
                    app.state(),
                    take(&mut args, "request_id")?,
                )
                .await?,
            )
        }
        "connection_udp_check" => {
            check_keys(&args, &["request_id"])?;
            value(
                commands::connection_diagnostics::connection_udp_check(
                    app.main_window(),
                    app.state(),
                    app.state(),
                    take(&mut args, "request_id")?,
                )
                .await?,
            )
        }
        "connection_ip_information" => {
            check_keys(&args, &["request_id", "ip"])?;
            value(
                connection_ip_information(
                    app.main_window(),
                    app.state(),
                    app.state(),
                    take(&mut args, "request_id")?,
                    take(&mut args, "ip")?,
                )
                .await?,
            )
        }
        "cancel_connection_diagnostics" => {
            check_keys(&args, &["request_id"])?;
            value(cancel_connection_diagnostics(
                app.main_window(),
                app.state(),
                take(&mut args, "request_id")?,
            )?)
        }
        "dns_query" => {
            check_keys(&args, &["name", "record_type"])?;
            value(
                dns_query(
                    app.state(),
                    take(&mut args, "name")?,
                    take(&mut args, "record_type")?,
                )
                .await?,
            )
        }
        "flush_fake_ip_cache" => {
            check_keys(&args, &[])?;
            value(flush_fake_ip_cache(app.state()).await?)
        }
        "read_profile_text" => {
            check_keys(&args, &["id"])?;
            value(read_profile_text(app.state(), take(&mut args, "id")?).await?)
        }
        "save_profile_text" => {
            check_keys(&args, &["id", "expected_digest", "body"])?;
            value(
                save_profile_text(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "id")?,
                    take(&mut args, "expected_digest")?,
                    take(&mut args, "body")?,
                )
                .await?,
            )
        }
        "read_runtime_config_text" => {
            check_keys(&args, &[])?;
            value(read_runtime_config_text(app.state(), app.state()).await?)
        }
        "apply_active_profile" => {
            check_keys(&args, &[])?;
            value(apply_active_profile(app.state(), app.state(), app.state()).await?)
        }
        "import_profile_url" => {
            check_keys(&args, &["url", "name", "activate"])?;
            value(
                import_profile_url(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "url")?,
                    take(&mut args, "name")?,
                    take(&mut args, "activate")?,
                )
                .await?,
            )
        }
        "copy_profile" => {
            check_keys(&args, &["id", "copy_id", "name"])?;
            value(
                copy_profile(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "id")?,
                    take(&mut args, "copy_id")?,
                    take(&mut args, "name")?,
                )
                .await?,
            )
        }
        "import_profile_file" => {
            check_keys(&args, &["path", "name", "activate"])?;
            value(
                import_profile_file(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "path")?,
                    take(&mut args, "name")?,
                    take(&mut args, "activate")?,
                )
                .await?,
            )
        }
        "update_all_profiles" => {
            check_keys(&args, &[])?;
            value(
                commands::update_all_profiles(app.clone(), app.state(), app.state(), app.state())
                    .await?,
            )
        }
        "update_profile" => {
            check_keys(&args, &["id"])?;
            value(
                update_profile(
                    app.clone(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "id")?,
                )
                .await?,
            )
        }
        "update_profile_info" => {
            let edit = serde_json::from_value(Value::Object(args))
                .map_err(|_| "invalid profile metadata edit".to_owned())?;
            value(update_profile_info(app.clone(), app.state(), app.state(), edit).await?)
        }
        "subscription_updates" => {
            check_keys(&args, &[])?;
            value(subscription_updates(app.state(), app.state()).await?)
        }
        "set_subscription_update_interval" => {
            check_keys(&args, &["interval"])?;
            value(
                set_subscription_update_interval(app.state(), take(&mut args, "interval")?).await?,
            )
        }
        "profile_qrcode_svg" => {
            check_keys(&args, &["id"])?;
            value(profile_qrcode_svg(app.state(), take(&mut args, "id")?).await?)
        }
        "reveal_profile" => {
            check_keys(&args, &["id"])?;
            value(reveal_profile(app.state(), take(&mut args, "id")?).await?)
        }
        "open_profile_externally" => {
            check_keys(&args, &["id"])?;
            value(open_profile_externally(app.state(), take(&mut args, "id")?).await?)
        }
        "geoip_database_status" => {
            check_keys(&args, &[])?;
            value(geoip_database_status().await?)
        }
        "update_geoip_database" => {
            check_keys(&args, &["url"])?;
            value(update_geoip_database(take(&mut args, "url")?)?)
        }
        "preview_legacy_cfw_profile_migration" => {
            check_keys(&args, &["source_directory"])?;
            value(preview_legacy_cfw_profile_migration(
                app.state(),
                app.state(),
                take(&mut args, "source_directory")?,
            )?)
        }
        "commit_legacy_cfw_profile_migration" => {
            check_keys(&args, &["preview_id", "confirmed"])?;
            value(
                commit_legacy_cfw_profile_migration(
                    app.state(),
                    app.state(),
                    take(&mut args, "preview_id")?,
                    take(&mut args, "confirmed")?,
                )
                .await?,
            )
        }
        "set_core_enabled" => {
            check_keys(&args, &["enabled"])?;
            value(
                set_core_enabled(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "enabled")?,
                )
                .await?,
            )
        }
        "set_system_proxy_enabled" => {
            check_keys(&args, &["enabled"])?;
            value(
                set_system_proxy_enabled(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "enabled")?,
                )
                .await?,
            )
        }
        "system_proxy_state" => {
            check_keys(&args, &[])?;
            value(system_proxy_state(app.state()))
        }
        "set_tun_enabled" => {
            check_keys(&args, &["enabled"])?;
            value(
                set_tun_enabled(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "enabled")?,
                )
                .await?,
            )
        }
        "tun_runtime_state" => {
            check_keys(&args, &[])?;
            value(tun_runtime_state(app.state()))
        }
        "set_proxy_mode" => {
            check_keys(&args, &["mode"])?;
            value(
                app.state::<LiveStreams>()
                    .dashboard_route(set_proxy_mode(
                        app.clone(),
                        app.state(),
                        take(&mut args, "mode")?,
                    ))
                    .await?,
            )
        }
        "set_allow_lan" => {
            check_keys(&args, &["enabled"])?;
            value(
                set_allow_lan(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "enabled")?,
                )
                .await?,
            )
        }
        "set_bind_address" => {
            check_keys(&args, &["address"])?;
            value(
                set_bind_address(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "address")?,
                )
                .await?,
            )
        }
        "set_log_level" => {
            check_keys(&args, &["level"])?;
            value(
                set_log_level(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "level")?,
                )
                .await?,
            )
        }
        "set_runtime_switch" => {
            check_keys(&args, &["setting", "enabled"])?;
            value(
                set_runtime_switch(
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "setting")?,
                    take(&mut args, "enabled")?,
                )
                .await?,
            )
        }
        "set_mixin_enabled" => {
            check_keys(&args, &["enabled"])?;
            value(set_mixin_enabled(take(&mut args, "enabled")?).await?)
        }
        "apply_restore_dns_servers" => {
            check_keys(&args, &["servers"])?;
            value(apply_restore_dns_servers(take(&mut args, "servers")?)?)
        }
        "reset_settings_snapshot" => {
            check_keys(&args, &[])?;
            value(reset_settings_snapshot(app.clone(), app.state(), app.state()).await?)
        }
        "read_unreadable_settings" => {
            check_keys(&args, &[])?;
            value(read_unreadable_settings().await?)
        }
        "replace_unreadable_settings" => {
            check_keys(&args, &["file"])?;
            value(
                replace_unreadable_settings(
                    app.clone(),
                    app.state(),
                    app.state(),
                    app.state(),
                    app.state(),
                    take(&mut args, "file")?,
                )
                .await?,
            )
        }
        "current_platform_design" => {
            check_keys(&args, &[])?;
            value(current_platform_design())
        }
        "open_page" => {
            check_keys(&args, &["page"])?;
            value(open_page(app.clone(), take(&mut args, "page")?)?)
        }
        "reveal_home_directory" => {
            check_keys(&args, &[])?;
            value(reveal_home_directory().await?)
        }
        "reveal_logs_directory" => {
            check_keys(&args, &[])?;
            value(reveal_logs_directory().await?)
        }
        "open_login_items_settings" => {
            check_keys(&args, &[])?;
            value(open_login_items_settings().await?)
        }
        "move_dashboard_to_nearest_monitor" => {
            check_keys(&args, &[])?;
            value(move_dashboard_to_nearest_monitor(app.clone())?)
        }
        "refresh_tray_menu" => {
            check_keys(&args, &[])?;
            value(refresh_tray_menu(app.clone()).await?)
        }
        "force_quit_app" => {
            check_keys(&args, &[])?;
            value(force_quit_app(app.clone())?)
        }
        "parse_deep_links" => {
            check_keys(&args, &["urls"])?;
            value(parse_deep_links(take(&mut args, "urls")?)?)
        }
        "network_diagnostics" => {
            check_keys(&args, &[])?;
            value(network_diagnostics(app.state()).await?)
        }
        _ => Err("unsupported native command".into()),
    }
}
