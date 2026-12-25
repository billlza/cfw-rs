//! Profile text, files, and subscriptions restored from 0.3.5.
//!
//! Every document that reaches the repository is a validated sing-box profile:
//! remote and local imports parse into [`ValidatedSingBoxProfile`] and are
//! projected for both modes before they are stored, exactly like the existing
//! text import. Subscription bodies in other syntaxes (Clash Meta YAML
//! `proxies`, Shadowsocks SIP008 JSON, node-URI bundles) are converted into
//! that closed schema at the import boundary by
//! [`import_subscription_document`]; only the node list is
//! converted, because the projection owns listeners, logging, the
//! experimental controller, and DNS. There is no template engine and no
//! mixin.
//!
//! A subscription URL is stored inside the profile envelope, so it is deleted
//! with the profile and cannot drift. Because it can carry an access token it is
//! never part of a profile list: only an explicit single-profile read returns
//! it.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::desktop::State;
use cfw_engine_api::CredentialVaultProvisioner;
use cfw_profiles::{
    ExactProfileImportOutcome, ProfileImportResult, ProfileRepository, SavedTime, StoredProfile,
};
use cfw_singbox_config::{AppSelector, EngineSettings, ProjectionMode, ValidatedSingBoxProfile};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::Serialize;
use uuid::Uuid;

mod auto_update;
mod fetch;
mod import_transaction;
mod local_file;
mod provisioning;
#[cfg(test)]
mod proxy_tests;
mod update_transaction;
mod validation;
pub(crate) use auto_update::{
    SubscriptionUpdates, UpdateInterval, replace_unreadable_update_settings,
    set_subscription_update_interval, start_subscription_updates, subscription_updates,
};
pub(super) use fetch::{SubscriptionRoute, fetch_provider_resources, validate_subscription_url};
use fetch::{fetch_subscription_bounded, resolve_provider_documents};
use import_transaction::{ProfileImportSource, prepare_profile_import};
#[cfg(test)]
use import_transaction::{commit_profile_import, profile_import_activation_error};
use provisioning::{
    provision_subscription_credentials, provision_subscription_credentials_attempt,
};
use update_transaction::{FetchedUpdate, prepare_update_by_hand};
#[cfg(test)]
use update_transaction::{
    RunningProfile, SubscriptionUpdateCommitError, UpdatePreparationError,
    commit_subscription_update, commit_subscription_update_attempt,
    commit_subscription_update_with_rotation, prepare_update,
};
pub(super) use update_transaction::{UpdateSource, prepare_subscription_update_attempt};
pub(super) use validation::validated_subscription_import_with_namespace;
use validation::{
    validated_profile, validated_subscription_import,
    validated_subscription_import_with_reusable_references,
};

use super::ManagedProfiles;
use super::imported_credentials::{
    ImportedCredentialProvisionAttemptError, ImportedCredentialProvisionError,
    provision_imported_credentials_with_exact_replay,
};
use super::profiles::read_repository;
use super::shell_ops::{open_path, owned_profile_path};
use crate::engine::{ManagedEngine, apply_profile_change};
use crate::platform_maintenance::PlatformMaintenanceGate;
use crate::settings_store;
use crate::subscription_import::{
    ImportedCredential, MAX_SUBSCRIPTION_DOCUMENT_BYTES, import_subscription_document,
    import_subscription_document_with_credential_namespace,
    import_subscription_document_with_reusable_references,
};

/// 0.3.5 returned `ProfileText`; the fields that survive the new profile model
/// keep their names. `generated_body` is gone: the materialised engine
/// configuration is a projection that carries the app-owned controller secret
/// and is never handed to the renderer as profile text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiProfileText {
    digest: String,
    source_revision: cfw_profiles::SourceRevision,
    id: String,
    name: String,
    body: String,
    proxy_selections: std::collections::BTreeMap<String, String>,
    app_selector: Option<UiAppSelector>,
    active: bool,
    source_url: Option<String>,
    bytes: usize,
    updated_epoch_secs: u64,
}

/// The selector the running core puts in front of a profile that names no
/// final route. The saved profile view offers it like a selector group, so a
/// node can be chosen while the core is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiAppSelector {
    tag: String,
    members: Vec<String>,
    default: String,
}

impl From<AppSelector> for UiAppSelector {
    fn from(selector: AppSelector) -> Self {
        Self {
            tag: selector.tag,
            members: selector.members,
            default: selector.default,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiProfileSaveResult {
    id: String,
    name: String,
    bytes: usize,
    digest: String,
    active: bool,
    reset_proxy_groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UiSubscriptionUpdateResult {
    #[serde(flatten)]
    profile: ProfileImportResult,
    credential_cleanup_removed: u32,
    credential_cleanup_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_cleanup_error: Option<String>,
    reset_proxy_groups: Vec<String>,
}

pub(crate) async fn import_profile_url(
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    url: String,
    name: Option<String>,
    activate: bool,
) -> Result<ProfileImportResult, String> {
    let target = validate_subscription_url(&url)?;
    let route = SubscriptionRoute::for_engine(engine)?;
    let body = fetch_remote_document(&target, &route).await?;
    import_resolved(
        engine,
        retirement,
        profiles,
        body,
        name,
        Some(target.to_string()),
        activate,
    )
    .await
}

pub(crate) async fn import_profile_text(
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    name: Option<String>,
    body: String,
) -> Result<ProfileImportResult, String> {
    let body = resolve_provider_documents(body, || SubscriptionRoute::for_engine(engine)).await?;
    import_resolved(engine, retirement, profiles, body, name, None, false).await
}

/// A copy has its own stable identity for the lifetime of the confirmation.
/// Retrying a lost reply can replay that copy, without provisioning secrets or
/// selecting the new local profile.
pub(crate) async fn copy_profile(
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    id: String,
    copy_id: Uuid,
    name: String,
) -> Result<ProfileImportResult, String> {
    let repository = profiles.repository().clone();
    apply_profile_change(engine, retirement, move |settings| async move {
        import_transaction::prepare_profile_copy(&repository, &id, copy_id, name, &settings)
    })
    .await
}

pub(crate) async fn import_profile_file(
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    path: String,
    name: Option<String>,
    activate: bool,
) -> Result<ProfileImportResult, String> {
    let body = read_local_profile(Path::new(&path))?;
    let name = name.or_else(|| {
        Path::new(&path)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
    });
    let body = resolve_provider_documents(body, || SubscriptionRoute::for_engine(engine)).await?;
    import_resolved(engine, retirement, profiles, body, name, None, activate).await
}

async fn import_resolved(
    engine: &ManagedEngine,
    retirement: &PlatformMaintenanceGate,
    profiles: &ManagedProfiles,
    body: String,
    name: Option<String>,
    source_url: Option<String>,
    activate: bool,
) -> Result<ProfileImportResult, String> {
    let repository = profiles.repository().clone();
    let vault = profiles.credential_vault().clone();
    apply_profile_change(engine, retirement, move |settings| async move {
        let imported = validated_subscription_import(&body, &settings)?;
        let id = Uuid::new_v4().hyphenated().to_string();
        let source = match source_url.as_deref() {
            Some(url) => ProfileImportSource::Subscription(url),
            None => ProfileImportSource::Local,
        };
        prepare_profile_import(
            &repository,
            &vault,
            &id,
            name.as_deref(),
            source,
            &imported,
            activate,
        )
        .await
    })
    .await
}

/// Downloads the subscription of profile `id`, outside the engine queue.
async fn fetch_update(
    engine: &ManagedEngine,
    profiles: &ManagedProfiles,
    id: &str,
) -> Result<FetchedUpdate, String> {
    let read_id = id.to_owned();
    let before_fetch = read_repository(profiles.repository(), move |repository| {
        load_profile(repository, &read_id)
    })
    .await?;
    let route = SubscriptionRoute::for_engine(engine)?;
    let (target, body) = fetch_subscription_of(&route, &before_fetch).await?;
    Ok(FetchedUpdate {
        before_fetch,
        target,
        body,
    })
}

/// Downloads the subscription a stored profile comes from, outside the engine
/// queue: the address it was fetched from and the document found there.
async fn fetch_subscription_of(
    route: &SubscriptionRoute,
    stored: &StoredProfile,
) -> Result<(reqwest::Url, String), String> {
    let source_url = stored.source_url.as_deref().ok_or_else(|| {
        format!(
            "profile has no subscription URL to update: {}",
            stored.record.id
        )
    })?;
    let target = validate_subscription_url(source_url)?;
    let body = fetch_remote_document(&target, route).await?;
    Ok((target, body))
}

async fn fetch_remote_document(
    target: &reqwest::Url,
    route: &SubscriptionRoute,
) -> Result<String, String> {
    let body = fetch_subscription_bounded(target, MAX_SUBSCRIPTION_DOCUMENT_BYTES, route).await?;
    resolve_provider_documents(body, || Ok(route.clone())).await
}

/// Fetch outside the engine queue, then prepare the download at admission; a
/// running engine is restarted onto a changed document.
#[derive(Serialize)]
pub(crate) struct ProfileUpdateBatch {
    updated: usize,
    local: usize,
    cleanup_pending: usize,
    failures: Vec<ProfileUpdateFailure>,
}

#[derive(Serialize)]
struct ProfileUpdateFailure {
    name: String,
    reason: String,
}

/// Keep the URL inside the repository. Each subscription uses the regular
/// per-profile validation and replacement transaction. A partial success is
/// explicit and never retries profiles that have already been replaced.
pub(crate) async fn update_all_profiles(
    app: crate::desktop::AppHandle,
    engine: &ManagedEngine,
    retirement: &PlatformMaintenanceGate,
    profiles: &ManagedProfiles,
) -> Result<ProfileUpdateBatch, String> {
    let snapshot = super::profiles::read_repository(profiles.repository(), |repository| {
        repository.snapshot().map_err(|error| error.to_string())
    })
    .await?;
    let mut batch = ProfileUpdateBatch {
        updated: 0,
        local: 0,
        cleanup_pending: 0,
        failures: Vec::new(),
    };
    for record in snapshot.profiles {
        if record.source_kind == cfw_profiles::ProfileSourceKind::Local {
            batch.local += 1;
            continue;
        }
        match update_profile(app.clone(), engine, retirement, profiles, record.id).await {
            Ok(result) => {
                batch.updated += 1;
                batch.cleanup_pending += usize::from(result.credential_cleanup_pending);
            }
            Err(reason) => batch.failures.push(ProfileUpdateFailure {
                name: record.name,
                reason,
            }),
        }
    }
    Ok(batch)
}

pub(crate) async fn update_profile(
    app: crate::desktop::AppHandle,
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    id: String,
) -> Result<UiSubscriptionUpdateResult, String> {
    let fetched = fetch_update(engine, profiles, &id).await?;
    let repository = profiles.repository().clone();
    let vault = profiles.credential_vault().clone();
    let (profile, reset_proxy_groups) = apply_profile_change(engine, retirement, move |settings| {
        prepare_update_by_hand(repository, vault, fetched, settings)
    })
    .await?;
    auto_update::settled_by_user(&app, &id);
    Ok(UiSubscriptionUpdateResult {
        profile,
        credential_cleanup_removed: 0,
        credential_cleanup_pending: true,
        credential_cleanup_error: None,
        reset_proxy_groups,
    })
}

/// An omitted URL is a rename. An explicit empty string removes the
/// subscription. Every source change needs the identity the editor read.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileInfoEdit {
    id: String,
    name: Option<String>,
    url: Option<String>,
    source_revision: Option<cfw_profiles::SourceRevision>,
}

impl ProfileInfoEdit {
    fn commit(&self, repository: &ProfileRepository) -> Result<(), String> {
        let result = match (&self.url, &self.source_revision, self.name.as_deref()) {
            (None, None, Some(name)) => repository.rename(&self.id, name),
            (Some(raw), Some(revision), name) => {
                let url = match raw.trim() {
                    "" => None,
                    value => Some(validate_subscription_url(value)?),
                };
                repository.update_metadata_if_current(
                    &self.id,
                    revision,
                    name,
                    url.as_ref().map(|url| url.as_str()),
                )
            }
            _ => return Err("Refresh the profile before editing its subscription.".into()),
        };
        result.map(drop).map_err(|error| error.to_string())
    }
}

pub(crate) async fn update_profile_info(
    app: crate::desktop::AppHandle,
    engine: State<'_, ManagedEngine>,
    profiles: State<'_, ManagedProfiles>,
    edit: ProfileInfoEdit,
) -> Result<(), String> {
    let lease = engine
        .reserve_maintenance()
        .map_err(|error| error.to_string())?;
    let repository = profiles.repository().clone();
    let (result, _lease) = lease
        .run_to_completion(async move {
            let id = edit.id.clone();
            crate::startup_state::prepare_off_main(move || edit.commit(&repository)).await?;
            auto_update::settled_by_user(&app, &id);
            Ok(())
        })
        .await
        .map_err(|_| "profile edit task ended without a response".to_owned())?;
    result
}

pub(crate) async fn read_profile_text(
    profiles: State<'_, ManagedProfiles>,
    id: String,
) -> Result<UiProfileText, String> {
    read_repository(profiles.repository(), move |repository| {
        profile_text(repository, &id)
    })
    .await
}

fn profile_text(repository: &ProfileRepository, id: &str) -> Result<UiProfileText, String> {
    let stored = load_profile(repository, id)?;
    Ok(UiProfileText {
        source_revision: stored
            .source_revision()
            .map_err(|error| error.to_string())?,
        digest: stored.record.digest,
        active: is_selected(repository, id)?,
        id: stored.record.id,
        name: stored.record.name,
        bytes: stored.record.bytes,
        updated_epoch_secs: stored.record.created_epoch_secs,
        source_url: stored.source_url,
        body: stored.profile.as_json().to_owned(),
        app_selector: stored.profile.app_selector().map(UiAppSelector::from),
        proxy_selections: stored.profile.proxy_selections().clone(),
    })
}

/// Replaces the document of an existing profile with edited text.
pub(crate) async fn save_profile_text(
    engine: State<'_, ManagedEngine>,
    retirement: State<'_, PlatformMaintenanceGate>,
    profiles: State<'_, ManagedProfiles>,
    id: String,
    expected_digest: String,
    body: String,
) -> Result<UiProfileSaveResult, String> {
    let repository = profiles.repository().clone();
    let vault = profiles.credential_vault().clone();
    apply_profile_change(engine, retirement, move |settings| async move {
        let mutation = repository
            .begin_credential_profile_mutation()
            .map_err(|error| error.to_string())?;
        let stored = mutation.profile(&id).map_err(|error| error.to_string())?;
        if stored.record.digest != expected_digest {
            return Err(
                "this profile changed while the editor was open; reload it before saving".into(),
            );
        }
        let previous = mutation
            .selected_profile()
            .map_err(|error| error.to_string())?
            .into_valid();
        let active = previous.as_ref().is_some_and(|prior| prior.record.id == id);
        let (profile, reset_proxy_groups) = validated_profile(&body, &settings)?
            .inherit_runtime_state(&stored.profile)
            .map_err(|error| error.to_string())?;
        let mut sources = stored.profile.provider_sources();
        sources.extend(profile.provider_sources());
        let valid_sources = profile
            .providers()
            .map(|catalog| {
                catalog
                    .proxies
                    .iter()
                    .map(|provider| format!("proxy:{}", provider.name))
                    .chain(
                        catalog
                            .rules
                            .iter()
                            .map(|provider| format!("rule:{}", provider.name)),
                    )
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        sources.retain(|key, _| valid_sources.contains(key));
        let profile = profile
            .with_provider_sources(sources)
            .map_err(|error| error.to_string())?;
        if profile.digest() != stored.profile.digest()
            && !profile.credential_references().is_empty()
        {
            let request = cfw_engine_api::CredentialRebindRequest::new(
                &id,
                &stored.profile,
                &profile,
                &settings,
            )?;
            super::imported_credentials::rebind_with_exact_replay(&vault, request).await?;
        }
        let commit_profile = profile.clone();
        Ok(cfw_application::ProfileChange {
            profile_id: id,
            profile,
            activate: active,
            previous_profile: previous.map(|prior| (prior.record.id, prior.profile)),
            commit: Box::new(move || {
                let (saved, _) = mutation
                    .commit_replace_if_unchanged(
                        &stored,
                        None,
                        &commit_profile,
                        stored.source_url.as_deref(),
                        SavedTime::Renewed,
                    )
                    .map_err(|error| error.to_string())?;
                Ok(UiProfileSaveResult {
                    active,
                    id: saved.id,
                    name: saved.name,
                    bytes: saved.bytes,
                    digest: saved.digest,
                    reset_proxy_groups,
                })
            }),
        })
    })
    .await
}

#[derive(Serialize)]
pub(crate) struct UiProfileQrCode {
    name: String,
    source_url: String,
    svg: String,
}

pub(crate) async fn profile_qrcode_svg(
    profiles: State<'_, ManagedProfiles>,
    id: String,
) -> Result<UiProfileQrCode, String> {
    let stored = read_repository(profiles.repository(), move |repository| {
        load_profile(repository, &id)
    })
    .await?;
    let source_url = stored
        .source_url
        .ok_or_else(|| "local profiles do not have subscription URLs to encode".to_owned())?;
    let code = QrCode::new(source_url.as_bytes()).map_err(|error| error.to_string())?;
    let svg = code
        .render::<svg::Color<'_>>()
        .min_dimensions(190, 190)
        .dark_color(svg::Color("#2c3e50"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(UiProfileQrCode {
        name: stored.record.name,
        source_url,
        svg,
    })
}

pub(crate) async fn reveal_profile(
    profiles: State<'_, ManagedProfiles>,
    id: String,
) -> Result<(), String> {
    let path = read_repository(profiles.repository(), move |repository| {
        existing_profile_path(repository, &id)
    })
    .await?;
    crate::startup_state::prepare_off_main(move || open_path(&path, true)).await
}

/// Opens the stored profile envelope with the user's default application.
/// On Windows an unassociated JSON file uses the default text editor.
///
/// The envelope is integrity-checked, so an external edit is rejected on the
/// next read; `save_profile_text` is the supported way to change a profile.
pub(crate) async fn open_profile_externally(
    profiles: State<'_, ManagedProfiles>,
    id: String,
) -> Result<(), String> {
    let path = read_repository(profiles.repository(), move |repository| {
        existing_profile_path(repository, &id)
    })
    .await?;
    crate::startup_state::prepare_off_main(move || open_path(&path, false)).await
}

fn load_profile(repository: &ProfileRepository, id: &str) -> Result<StoredProfile, String> {
    repository
        .load(id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("profile does not exist: {id}"))
}

fn is_selected(repository: &ProfileRepository, id: &str) -> Result<bool, String> {
    Ok(repository
        .snapshot()
        .map_err(|error| error.to_string())?
        .selected_profile_id
        .as_deref()
        == Some(id))
}

fn existing_profile_path(repository: &ProfileRepository, id: &str) -> Result<PathBuf, String> {
    let file_name = repository
        .profile_entry_name(id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("profile does not exist: {id}"))?;
    let store = settings_store()?;
    owned_profile_path(&store.paths().profiles_dir, &file_name)
}

fn read_local_profile(path: &Path) -> Result<String, String> {
    local_file::read(path, MAX_SUBSCRIPTION_DOCUMENT_BYTES)
}

#[cfg(test)]
pub(super) mod tests;
