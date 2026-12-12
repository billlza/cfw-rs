//! Subscriptions refreshed in the background.
//!
//! A subscription that is due is downloaded and validated exactly like a
//! manual update. What the engine runs is never replaced: a changed document
//! of the running profile stays at its source and is reported as waiting, for
//! the user to apply. Nothing here starts, stops or restarts the engine, and
//! nothing asks the system for authorization.

use std::future::Future;
use std::time::{Duration, SystemTime};

use cfw_application::EngineCoordinatorError;
use cfw_profiles::{ProfileRecord, StoredProfile};
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::watch;

use super::update_transaction::{RunningProfile, UpdatePreparationError, prepare_update};
use super::*;
use crate::engine::{EngineAtTurn, KeptEngineChangeError, apply_profile_change_keeping_engine};

mod ledger;
use ledger::{LookLedger, Outcome};
pub(crate) use ledger::{SubscriptionUpdates, UiSubscriptionUpdates, UpdateInterval};

/// How often the scheduler looks for subscriptions that are due.
const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);
/// The first look after launch, once startup work has settled.
const FIRST_LOOK_AFTER: Duration = Duration::from_secs(60);
/// A look that would come right after the computer slept waits this long
/// first, for the network to come back.
const LOOK_AFTER_WAKE: Duration = Duration::from_secs(60);
/// How much longer than the timer allowed a wait may seem by the wall clock
/// before it counts as slept through.
const WAIT_TOLERANCE: Duration = Duration::from_secs(15);
/// What the dashboard listens for.
const CHANGED_EVENT: &str = "cfw://subscription-updates";

/// A profile a look saved again, for the dashboard to read once more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct UiUpdatedProfile {
    id: String,
    name: String,
    reset_proxy_groups: Vec<String>,
}

#[derive(Clone, Serialize)]
struct UiSubscriptionUpdatesChanged {
    #[serde(flatten)]
    view: UiSubscriptionUpdates,
    updated: Vec<UiUpdatedProfile>,
}

/// What one attempt came to.
#[derive(Debug, PartialEq, Eq)]
enum Refresh {
    /// The profile was saved again, changed or not.
    Updated(UiUpdatedProfile),
    /// The profile stays as it was, with something for the user to see.
    Left(Outcome),
    /// The profile is no longer the one the look read, or it changed while
    /// the attempt ran: the attempt says nothing about it.
    Superseded,
    /// The engine queue refused the turn; the next look tries again.
    NotAdmitted,
}

/// What the first half of an attempt brings.
struct Downloaded {
    /// The profile as it was stored when the download began.
    before_fetch: StoredProfile,
    /// The address the document came from and the document, or why there is
    /// none.
    document: Result<(reqwest::Url, String), String>,
}

/// What a look did, for the dashboard to hear about.
#[derive(Debug, Default, PartialEq, Eq)]
struct Looked {
    /// The ledger is no longer what the dashboard last read.
    changed: bool,
    updated: Vec<UiUpdatedProfile>,
}

/// Reads the stored interval and has the scheduler follow it, so that what
/// the dashboard shows is what happens.
async fn follow_stored_interval(updates: &SubscriptionUpdates) -> Result<(), String> {
    follow_interval_in(updates, settings_store()).await
}

/// Has the scheduler follow the interval stored in `store`, the settings of
/// the user or why they cannot be found. An interval that cannot be read
/// leaves background updates off, as it does at startup, and the reason is
/// returned for the dashboard to show.
async fn follow_interval_in(
    updates: &SubscriptionUpdates,
    store: Result<cfw_core::SettingsStore, String>,
) -> Result<(), String> {
    let _preference = updates.preference.lock().await;
    match read_interval(store).await {
        Ok(interval) => updates.follow(interval),
        Err(error) => {
            updates.follow(UpdateInterval::Off)?;
            Err(error)
        }
    }
}

async fn read_interval(
    store: Result<cfw_core::SettingsStore, String>,
) -> Result<UpdateInterval, String> {
    let store = store?;
    tauri::async_runtime::spawn_blocking(move || UpdateInterval::stored(&store))
        .await
        .map_err(|error| format!("subscription update preference read did not complete: {error}"))?
        .map_err(|error| error.to_string())
}

/// The interval and what the last attempts left for the stored subscriptions.
#[tauri::command]
pub(crate) async fn subscription_updates(
    updates: State<'_, SubscriptionUpdates>,
    profiles: State<'_, ManagedProfiles>,
) -> Result<UiSubscriptionUpdates, String> {
    follow_stored_interval(&updates).await?;
    let listed = read_repository(profiles.repository(), |repository| {
        repository
            .snapshot()
            .map(|snapshot| snapshot.profiles)
            .map_err(|error| error.to_string())
    })
    .await;
    listed_view(&updates, listed)
}

/// What the dashboard reads once the stored interval is followed: the
/// interval and what the attempts left for `listed`, the stored profiles.
/// Profiles that cannot be listed leave the interval, which is in force and
/// can be changed, and the reason in place of the notes.
fn listed_view(
    updates: &SubscriptionUpdates,
    listed: Result<Vec<ProfileRecord>, String>,
) -> Result<UiSubscriptionUpdates, String> {
    match listed {
        Ok(records) => {
            updates.prune(&records)?;
            updates.view()
        }
        Err(reason) => Ok(updates.view_unlisted(reason)),
    }
}

/// Stores the interval and hands it to the scheduler, which looks for due
/// subscriptions at once. Turning updates off forgets what they reported.
#[tauri::command]
pub(crate) async fn set_subscription_update_interval(
    updates: State<'_, SubscriptionUpdates>,
    interval: UpdateInterval,
) -> Result<UiSubscriptionUpdates, String> {
    let _preference = updates.preference.lock().await;
    let store = settings_store()?;
    tauri::async_runtime::spawn_blocking(move || interval.store(&store))
        .await
        .map_err(|error| format!("subscription update preference write did not complete: {error}"))?
        .map_err(|error| error.to_string())?;
    updates.follow(interval)?;
    updates.view()
}

/// Replaces a stored interval that cannot be read with the default, off,
/// and has the scheduler follow that. Returns the name that the file is
/// kept under beside it.
pub(crate) async fn replace_unreadable_update_settings(
    updates: &SubscriptionUpdates,
) -> Result<String, String> {
    let _preference = updates.preference.lock().await;
    let store = settings_store()?;
    let kept_as = tauri::async_runtime::spawn_blocking(move || {
        UpdateInterval::replace_unreadable(&store, std::time::SystemTime::now())
    })
    .await
    .map_err(|error| {
        format!("subscription update preference replacement did not complete: {error}")
    })?
    .map_err(|error| error.to_string())?;
    updates.follow(UpdateInterval::default())?;
    Ok(kept_as)
}

/// The user updated profile `id` or changed where it comes from: what a
/// background attempt reported about it no longer applies.
pub(super) fn settled_by_user(app: &AppHandle, id: &str) {
    let updates = app.state::<SubscriptionUpdates>();
    let refreshed = updates.forget(id).and_then(|forgotten| {
        if forgotten {
            publish(app, Vec::new())
        } else {
            Ok(())
        }
    });
    if let Err(error) = refreshed {
        // The profile itself is saved; only the note beside it is stale.
        eprintln!("subscription update state was not refreshed: {error}");
    }
}

fn publish(app: &AppHandle, updated: Vec<UiUpdatedProfile>) -> Result<(), String> {
    let view = app.state::<SubscriptionUpdates>().view()?;
    app.emit(
        CHANGED_EVENT,
        UiSubscriptionUpdatesChanged { view, updated },
    )
    .map_err(|error| format!("subscription update notification failed: {error}"))
}

/// Follows the stored interval for the rest of the process. The task holds no
/// engine or repository state between looks; an exit in progress and exclusive
/// maintenance are observed by every look.
pub(crate) fn start_subscription_updates(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let updates = app.state::<SubscriptionUpdates>();
        if let Err(error) = follow_stored_interval(&updates).await {
            // The dashboard asks for the same and shows this reason beside
            // the setting.
            eprintln!(
                "the stored subscription update interval is not followed; background updates stay off: {error}"
            );
        }
        // Subscribed once the stored interval is followed, so only a later
        // change of the preference brings the first look forward.
        let interval = updates.subscribe();
        follow_schedule(interval, SystemTime::now, |seconds| look(&app, seconds)).await;
    });
}

/// Looks for due subscriptions through `look`, which is given the followed
/// interval in seconds: [`FIRST_LOOK_AFTER`] from now, every [`LOOK_EVERY`]
/// after that and at once when the followed interval changes, for as long as
/// that interval can be heard. A look that would come right after the
/// computer slept waits [`LOOK_AFTER_WAKE`] first, as the network may not be
/// back yet. The sleep shows on `wall_clock` as a wait longer than the timer
/// could have made it, whether the timer counted the sleep or not: a timer
/// that counted it comes at the wake, one that did not as long after the wake
/// as was left of its wait.
async fn follow_schedule<L, F>(
    mut interval: watch::Receiver<UpdateInterval>,
    wall_clock: impl Fn() -> SystemTime,
    mut look: L,
) where
    L: FnMut(u64) -> F,
    F: Future<Output = Result<(), String>>,
{
    let mut timer =
        tokio::time::interval_at(tokio::time::Instant::now() + FIRST_LOOK_AFTER, LOOK_EVERY);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The longest the timer can make a wait last before its next tick.
    let mut longest_wait = FIRST_LOOK_AFTER;
    // From a sleep to the tick that ends the wait after it: an interval
    // chosen in that time is looked at with that tick.
    let mut waking = false;
    let mut previous_error = None;
    loop {
        let waiting_since = wall_clock();
        let ticked = tokio::select! {
            changed = interval.changed() => {
                if changed.is_err() {
                    break;
                }
                false
            }
            _ = timer.tick() => true,
        };
        if slept_through(waiting_since, wall_clock(), longest_wait) {
            timer.reset_after(LOOK_AFTER_WAKE);
            longest_wait = LOOK_AFTER_WAKE;
            waking = true;
            continue;
        }
        if ticked {
            longest_wait = LOOK_EVERY;
            waking = false;
        } else if waking {
            continue;
        }
        let Some(seconds) = interval.borrow_and_update().seconds() else {
            continue;
        };
        match look(seconds).await {
            Ok(()) => previous_error = None,
            Err(error) => {
                if previous_error.as_ref() != Some(&error) {
                    eprintln!("subscription updates could not be looked up: {error}");
                }
                previous_error = Some(error);
            }
        }
    }
}

/// Whether a wait that began at `since` by the wall clock, and that the timer
/// could make last `longest` at most, ended at `now` only after a sleep of the
/// computer: the wall clock went further than the wait could. A clock set back
/// shows nothing.
fn slept_through(since: SystemTime, now: SystemTime, longest: Duration) -> bool {
    now.duration_since(since)
        .is_ok_and(|waited| waited > longest.saturating_add(WAIT_TOLERANCE))
}

/// The profile the engine may run: the selected one, unless the engine is
/// proven Off. One whose stop failed may still run it, so a change of it
/// that waits is not fetched again at every look.
fn running_profile(at_turn: EngineAtTurn, selected: Option<&str>) -> Option<&str> {
    match at_turn {
        EngineAtTurn::ProvenOff => None,
        EngineAtTurn::MayRun => selected,
    }
}

/// Fetches every subscription that is due and tells the dashboard what
/// changed.
async fn look(app: &AppHandle, interval: u64) -> Result<(), String> {
    let lifecycle = app.state::<crate::lifecycle::AppLifecycle>();
    if !lifecycle.startup_work_allowed() {
        return Ok(());
    }
    let updates = app.state::<SubscriptionUpdates>();
    // A change of the interval from here on ends this look, even if it is
    // changed back before the look's next step.
    let ledger = updates.begin_look();
    let engine = app.state::<ManagedEngine>();
    let profiles = app.state::<ManagedProfiles>();
    let snapshot = read_repository(profiles.repository(), |repository| {
        repository.snapshot().map_err(|error| error.to_string())
    })
    .await?;
    let running = running_profile(engine.at_turn(), snapshot.selected_profile_id.as_deref());
    let now = super::super::providers::now;
    let mut looked = Looked {
        changed: updates.prune(&snapshot.profiles)?,
        updated: Vec::new(),
    };
    let due = updates.due(now()?, interval, &snapshot.profiles, running)?;
    let attempted = attempt_each(
        ledger,
        due,
        // An exit in progress or a changed preference ends this look.
        || lifecycle.startup_work_allowed() && updates.followed().seconds() == Some(interval),
        |due| download(&engine, profiles.repository(), due),
        |downloaded| {
            let vault = profiles.credential_vault().clone();
            save_download(&engine, profiles.repository(), vault, downloaded)
        },
        now,
        &mut looked,
    )
    .await;
    if looked.changed || !looked.updated.is_empty() {
        publish(app, looked.updated)?;
    }
    attempted
}

/// Attempts each due subscription in turn for as long as `proceed` allows
/// and the followed interval has not changed since the look began, even if
/// it changed back: downloads it, saves the download and keeps what the
/// attempt left in the `ledger`. A look that ended while a download ran drops
/// that download unsaved; one that ended while a save ran completes the save
/// and keeps no note of it. `looked` holds what was done, also when the
/// ledger or the clock fails part of the way.
async fn attempt_each<T, D, S>(
    ledger: LookLedger<'_>,
    due: Vec<ProfileRecord>,
    proceed: impl Fn() -> bool,
    mut download: impl FnMut(ProfileRecord) -> D,
    mut save: impl FnMut(T) -> S,
    clock: impl Fn() -> Result<u64, String>,
    looked: &mut Looked,
) -> Result<(), String>
where
    D: Future<Output = T>,
    S: Future<Output = Refresh>,
{
    let goes_on = || proceed() && !ledger.interval_changed();
    for record in due {
        if !goes_on() {
            break;
        }
        let downloaded = download(record.clone()).await;
        // A download takes its time: the look may have ended meanwhile.
        if !goes_on() {
            break;
        }
        let different = match save(downloaded).await {
            Refresh::NotAdmitted => break,
            Refresh::Updated(profile) => {
                looked.updated.push(profile);
                ledger.updates.forget(&record.id)?
            }
            Refresh::Superseded => ledger.updates.forget(&record.id)?,
            // The look ended while this save ran: the save is complete, but
            // what it left is not noted. A change that comes after this check
            // counts as one that came after the note; `remember` checks for
            // Off again under the ledger's lock.
            Refresh::Left(_) if ledger.interval_changed() => false,
            Refresh::Left(outcome) => ledger.updates.remember(&record, clock()?, outcome)?,
        };
        looked.changed |= different;
    }
    Ok(())
}

/// The first half of an attempt: the due profile as it is stored now and,
/// from its address, the subscription's current document. Nothing is
/// downloaded while the engine queue would refuse the save its turn, as
/// exclusive maintenance holds it or it is full: the download would only be
/// dropped, and the next look tries again. A profile that is no longer the one
/// the look read ends the attempt before anything is downloaded too.
async fn download(
    engine: &ManagedEngine,
    repository: &ProfileRepository,
    due: ProfileRecord,
) -> Result<Downloaded, Refresh> {
    engine
        .admits_runtime_preserving_change()
        .map_err(|_refused| Refresh::NotAdmitted)?;
    let before_fetch = stored_now(repository, due).await?;
    let document = match super::SubscriptionRoute::when_ready(engine) {
        Ok(Some(route)) => {
            let result = fetch_subscription_of(&route, &before_fetch).await;
            if !route.is_current() {
                return Err(Refresh::NotAdmitted);
            }
            result
        }
        Ok(None) => return Err(Refresh::NotAdmitted),
        Err(error) => Err(error),
    };
    Ok(Downloaded {
        before_fetch,
        document,
    })
}

/// The profile the look found due, as it is stored now. One that was
/// updated, edited, renamed, made local or deleted since the look read it is
/// left for the next look, which reads it again. Another address alone keeps
/// it due: no list record carries the address, and the download goes to the
/// one stored now.
async fn stored_now(
    repository: &ProfileRepository,
    due: ProfileRecord,
) -> Result<StoredProfile, Refresh> {
    let id = due.id.clone();
    let stored = read_repository(repository, move |repository| {
        repository.load(&id).map_err(|error| error.to_string())
    })
    .await;
    match stored {
        Ok(Some(stored)) if stored.record == due => Ok(stored),
        Ok(_) => Err(Refresh::Superseded),
        Err(error) => Err(Refresh::Left(Outcome::failed(&error))),
    }
}

/// The second half: saves the download, if there is one, and says what the
/// attempt came to. An attempt that ended before its download is concluded
/// as it ended.
async fn save_download(
    engine: &ManagedEngine,
    repository: &ProfileRepository,
    vault: impl CredentialVaultProvisioner,
    downloaded: Result<Downloaded, Refresh>,
) -> Refresh {
    let Downloaded {
        before_fetch,
        document,
    } = match downloaded {
        Ok(downloaded) => downloaded,
        Err(ended) => return ended,
    };
    let result = match document {
        Ok((target, body)) => {
            // The engine queue takes the download with it; the profile it
            // began from is compared once more below.
            let fetched = FetchedUpdate {
                before_fetch: before_fetch.clone(),
                target,
                body,
            };
            save_keeping_engine(engine, repository.clone(), vault, fetched).await
        }
        Err(error) => Err(KeptEngineChangeError::Failed(error)),
    };
    let superseded = matches!(result, Err(KeptEngineChangeError::Failed(_)))
        && changed_meanwhile(repository, before_fetch).await;
    concluded(result, superseded)
}

/// Prepares a download as the replacement of its profile and commits it, in
/// the engine queue and without touching what the engine runs. While the
/// engine runs, its profile is saved again only when the download is the
/// document it already runs; asked to stop but not proven Off, not even
/// then. Any other profile is replaced.
pub(super) async fn save_keeping_engine(
    engine: &ManagedEngine,
    repository: ProfileRepository,
    vault: impl CredentialVaultProvisioner,
    fetched: FetchedUpdate,
) -> Result<(ProfileImportResult, Vec<String>), KeptEngineChangeError> {
    apply_profile_change_keeping_engine(engine, move |settings, at_turn| async move {
        // Only an engine proven Off runs no profile; one whose stop failed
        // may still run the selected one.
        let running_profile = match at_turn {
            EngineAtTurn::ProvenOff => RunningProfile::Replaceable,
            EngineAtTurn::MayRun => RunningProfile::Kept,
        };
        prepare_update(&repository, &vault, &fetched, &settings, running_profile)
            .await
            .map_err(|error| match error {
                UpdatePreparationError::RunningProfileChanged => {
                    EngineCoordinatorError::RunningEngineKept
                }
                UpdatePreparationError::Failed(message) => {
                    EngineCoordinatorError::ProfilePreparation(message)
                }
            })
    })
    .await
}

/// Whether the stored profile is no longer the one an attempt set out for:
/// the user updated, edited or renamed it, gave it another address or deleted
/// it meanwhile. Its whole stored identity counts, as it does for a
/// replacement: the address is part of it, although no list record carries
/// it. A download from the previous address says nothing about the profile
/// as it is now.
async fn changed_meanwhile(repository: &ProfileRepository, before_fetch: StoredProfile) -> bool {
    read_repository(repository, move |repository| {
        repository
            .load(&before_fetch.record.id)
            .map(|stored| stored != Some(before_fetch))
            .map_err(|error| error.to_string())
    })
    .await
    // An unreadable repository shows no change; the attempt's failure stands.
    .unwrap_or(false)
}

fn concluded(
    result: Result<(ProfileImportResult, Vec<String>), KeptEngineChangeError>,
    superseded: bool,
) -> Refresh {
    match result {
        Ok((profile, reset_proxy_groups)) => Refresh::Updated(UiUpdatedProfile {
            id: profile.id,
            name: profile.name,
            reset_proxy_groups,
        }),
        Err(KeptEngineChangeError::NotAdmitted(_)) => Refresh::NotAdmitted,
        Err(KeptEngineChangeError::RunningEngineKept) => Refresh::Left(Outcome::Waiting),
        Err(KeptEngineChangeError::Failed(_)) if superseded => Refresh::Superseded,
        Err(KeptEngineChangeError::Failed(error)) => Refresh::Left(Outcome::failed(&error)),
    }
}

#[cfg(test)]
mod tests;
