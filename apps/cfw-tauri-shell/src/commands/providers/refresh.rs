use super::*;
use crate::commands::subscriptions::prepare_subscription_update_attempt;
use crate::subscription_import::replace_provider_resources;
use tauri::{AppHandle, Manager};

impl ManagedProviders {
    pub(crate) fn stop_refresh(&self) -> Result<(), String> {
        if let Some(task) = self
            .refresh_task
            .lock()
            .map_err(|_| "provider refresh task lock is unavailable")?
            .take()
        {
            task.abort();
        }
        Ok(())
    }

    fn due_requests(
        &self,
        stored: &StoredProfile,
        time: u64,
    ) -> Result<Vec<ProviderRequest>, String> {
        let Some(catalog) = stored.profile.providers() else {
            return Ok(Vec::new());
        };
        let status = self.synchronized(stored)?;
        let mut requests = Vec::new();
        for kind in [ProviderKind::Proxy, ProviderKind::Rule] {
            for request in stored_provider_requests(&stored.profile, kind, None)? {
                let interval = match kind {
                    ProviderKind::Proxy => catalog
                        .proxies
                        .iter()
                        .find(|provider| provider.name == request.name)
                        .map(|provider| provider.source.interval_seconds),
                    ProviderKind::Rule => catalog
                        .rules
                        .iter()
                        .find(|provider| provider.name == request.name)
                        .map(|provider| provider.source.interval_seconds),
                }
                .ok_or("scheduled provider disappeared")?;
                let state = status
                    .iter()
                    .find(|(key, _)| key.kind == kind && key.name == request.name)
                    .map(|(_, state)| state)
                    .ok_or("scheduled provider state is missing")?;
                if time.saturating_sub(state.updated) >= u64::from(interval)
                    && time.saturating_sub(state.attempted) >= 60
                {
                    requests.push(request);
                }
            }
        }
        Ok(requests)
    }
}

/// The selected profile with `resources` in place of what its providers
/// downloaded before, prepared as a change of the profile `before` was when
/// the download began. The profile keeps the time it was saved: refreshing
/// its providers does not update its subscription, which stays due one
/// interval after its own last update.
pub(in crate::commands) async fn prepare_resource_refresh(
    repository: &cfw_profiles::ProfileRepository,
    vault: &impl cfw_engine_api::CredentialVaultProvisioner,
    before: &StoredProfile,
    resources: &[(ProviderRequest, String)],
    settings: &cfw_singbox_config::EngineSettings,
) -> Result<cfw_application::ProfileChange<cfw_profiles::ProfileImportResult>, String> {
    let current = repository
        .require_selected()
        .map_err(|error| error.to_string())?;
    if !unchanged_source(before, &current) {
        return Err("selected provider configuration changed while downloading; the response was not applied".into());
    }
    let mut imported = replace_provider_resources(&current.profile, resources, false)?;
    // An endpoint change must never copy an old secret to that endpoint.
    // Only the freshly downloaded provider rotates; retained nodes keep
    // their original references and are rebound natively.
    if imported
        .profile
        .retained_credential_references(&current.profile)
        .is_err()
    {
        imported = replace_provider_resources(&current.profile, resources, true)?;
    }
    let attempt = async |imported: &crate::subscription_import::ImportedSubscription| {
        prepare_subscription_update_attempt(
            repository,
            vault,
            &current,
            current.source_url.as_deref(),
            imported,
            Some(settings),
            cfw_profiles::SavedTime::Kept,
        )
        .await
    };
    match attempt(&imported).await {
        Ok(candidate) => Ok(candidate),
        Err(error) if error.is_immutable_conflict() => {
            let rotated = replace_provider_resources(&current.profile, resources, true)?;
            attempt(&rotated).await.map_err(|error| error.to_string())
        }
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn start_provider_refresh(app: AppHandle) -> Result<(), String> {
    let manager = app.state::<ManagedProviders>();
    let mut task = manager
        .refresh_task
        .lock()
        .map_err(|_| "provider refresh task lock is unavailable")?;
    if task.is_some() {
        return Ok(());
    }
    let handle = app.clone();
    *task = Some(tauri::async_runtime::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(30));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous_error = None;
        loop {
            timer.tick().await;
            let engine = handle.state::<ManagedEngine>();
            // Remote intervals belong to a selected running profile. Stop does
            // not trigger background traffic or start a replacement runtime.
            if super::super::controller::controller_client(&engine).is_err() {
                continue;
            }
            let profiles = handle.state::<ManagedProfiles>();
            let providers = handle.state::<ManagedProviders>();
            if providers.update.try_lock().is_err() {
                continue;
            }
            let operation = async {
                let stored = selected(&profiles).await?;
                let requests = providers.due_requests(&stored, now()?)?;
                if requests.is_empty() {
                    return Ok(());
                }
                update_resources(
                    &engine,
                    &handle.state::<PlatformMaintenanceGate>(),
                    &profiles,
                    &providers,
                    stored,
                    requests,
                )
                .await
                .map(|_| ())
            }
            .await;
            match operation {
                Ok(()) => previous_error = None,
                Err(error) => {
                    if previous_error.as_ref() != Some(&error) {
                        eprintln!("provider refresh failed: {error}");
                    }
                    previous_error = Some(error);
                }
            }
        }
    }));
    Ok(())
}
