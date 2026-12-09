use std::{future::Future, pin::Pin};

use cfw_engine_api::{EngineCommandContext, EngineMode, EngineSnapshot};
use cfw_singbox_config::{EngineSettings, ProjectionMode, ValidatedSingBoxProfile};

use crate::runtime::{
    CoordinatorState, TransitionContext, backend_error, call_backend, proven_off,
};
use crate::{EngineCoordinatorError as Error, EngineOperation, EngineRestartSpec};

/// A prepared storage change. Preparation may provision immutable credential
/// audiences, but must leave the active catalog and runtime intact. The actor
/// checks and starts an active candidate before invoking the atomic commit.
pub struct ProfileChange<T> {
    pub profile_id: String,
    pub profile: ValidatedSingBoxProfile,
    pub activate: bool,
    /// Current saved manual selections for the prior profile. Its document
    /// digest must still match the actor-owned source; only selections may vary.
    pub previous_profile: Option<(String, ValidatedSingBoxProfile)>,
    pub commit: Box<dyn FnOnce() -> Result<T, String> + Send>,
}

/// What a profile change does when the engine is running and the candidate is
/// not what it runs. An engine asked to stop but not proven Off refuses every
/// change of the selected profile with [`Error::ProfileChangeRequiresOff`],
/// whichever is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningEngine {
    /// Check the candidate, start it in place of what is running, and restore
    /// the previous runtime if that fails.
    Replace,
    /// Decline the change with [`Error::RunningEngineKept`]: nothing is
    /// checked, stopped, started or committed. A change that needs no
    /// replacement is committed as usual.
    Keep,
}

pub(crate) type Preparation =
    Pin<Box<dyn Future<Output = Result<ProfileChange<()>, Error>> + Send>>;

pub(crate) async fn apply(
    context: TransitionContext<'_>,
    state: &mut CoordinatorState,
    settings: EngineSettings,
    running: RunningEngine,
    prepare: Preparation,
) -> Result<EngineSnapshot, Error> {
    // The whole operation runs inside the coordinator actor, so observation
    // polling and other mode changes cannot interleave with native preparation.
    let mode = state.snapshot.desired_mode;
    let candidate = prepare.await?;
    // A profile the engine cannot run, or an engine proven Off, needs no
    // runtime: the change is committed to storage alone.
    if !candidate.activate || proven_off(state) {
        (candidate.commit)().map_err(Error::ProfileCommit)?;
        return Ok(state.snapshot.clone());
    }
    // Off was asked for, but a stop or its proof failed: the lease, a
    // quarantine or a failed state remains, and the runtime may still run
    // the selected profile. With no ready runtime to compare with, no change
    // of it is committed, not even the document the runtime started with.
    if mode == EngineMode::Off {
        return Err(Error::ProfileChangeRequiresOff);
    }
    if mode.tunnel_enabled() {
        state
            .runtime_platform
            .tunnel_mtu_limits()
            .validate(settings.tunnel_mtu)?;
    }
    let mut previous = state
        .restart_spec
        .clone()
        .filter(|spec| spec.matches_ready_snapshot(&state.snapshot))
        .ok_or_else(|| Error::ProfilePreparation("the current runtime is not ready for an online change; cancel or recover the pending operation first".into()))?;
    if let Some((id, profile)) = &candidate.previous_profile {
        if id != previous.profile_id() || profile.digest() != previous.profile().digest() {
            return Err(Error::ProfilePreparation(
                "the selected profile differs from the active runtime; no change was applied"
                    .into(),
            ));
        }
        previous.replace_saved_selections(profile.clone());
    }
    if previous.profile_id() == candidate.profile_id
        && previous.profile().digest() == candidate.profile.digest()
        && previous.profile().proxy_selections() == candidate.profile.proxy_selections()
        && previous.settings() == &settings
    {
        (candidate.commit)().map_err(Error::ProfileCommit)?;
        state.restart_spec = Some(EngineRestartSpec::accepted(
            mode,
            candidate.profile_id,
            candidate.profile,
            settings,
            &state.snapshot,
        ));
        return Ok(state.snapshot.clone());
    }
    if running == RunningEngine::Keep {
        return Err(Error::RunningEngineKept);
    }
    let projected_mode = match mode {
        EngineMode::LocalProxy => ProjectionMode::LocalProxy,
        EngineMode::SystemProxy => ProjectionMode::SystemProxy,
        EngineMode::Tunnel => ProjectionMode::Tunnel,
        EngineMode::TunnelSystemProxy => ProjectionMode::TunnelSystemProxy,
        EngineMode::Off => unreachable!("a change while Off is asked for has returned above"),
    };
    let projected = candidate.profile.project_with_tunnel_stack(
        &candidate.profile_id,
        projected_mode,
        &settings,
        state.runtime_platform.tunnel_stack(),
    )?;
    let next_generation = state
        .snapshot
        .generation
        .checked_add(1)
        .ok_or(Error::GenerationExhausted)?;
    let request = crate::cutover::start_request(
        &projected,
        &settings,
        EngineCommandContext::new(context.session, next_generation),
    );
    call_backend(
        context.operation_timeout,
        EngineOperation::CheckConfiguration,
        context.backend.check_configuration(request),
    )
    .await
    .map_err(|source| backend_error(EngineOperation::CheckConfiguration, source))?;

    let result = crate::transition::transition(
        context,
        state,
        mode,
        &candidate.profile_id,
        &candidate.profile,
        &settings,
    )
    .await;
    if let Err(error) = result {
        return restore(context, state, &previous, error, false).await;
    }
    if let Err(error) = (candidate.commit)() {
        return restore(context, state, &previous, Error::ProfileCommit(error), true).await;
    }
    state.restart_spec = Some(EngineRestartSpec::accepted(
        mode,
        candidate.profile_id,
        candidate.profile,
        settings,
        &state.snapshot,
    ));
    Ok(state.snapshot.clone())
}

async fn restore(
    context: TransitionContext<'_>,
    state: &mut CoordinatorState,
    previous: &EngineRestartSpec,
    source: Error,
    candidate_started: bool,
) -> Result<EngineSnapshot, Error> {
    if previous.matches_ready_snapshot(&state.snapshot) {
        return Err(source);
    }
    // A failed start may have an unproven owner. Only a completed cleanup, or
    // an exactly active candidate whose commit failed, permits bounded restore.
    if state.quarantine.is_some() || (!candidate_started && state.native_lease.is_some()) {
        return Err(Error::ProfileChangeRecoveryRequired {
            source: Box::new(source),
        });
    }
    match crate::transition::transition(
        context,
        state,
        previous.mode(),
        previous.profile_id(),
        previous.profile(),
        previous.settings(),
    )
    .await
    {
        Ok(snapshot) => {
            state.restart_spec = Some(EngineRestartSpec::accepted(
                previous.mode(),
                previous.profile_id().into(),
                previous.profile().clone(),
                previous.settings().clone(),
                &snapshot,
            ));
            Err(Error::ProfileChangeRolledBack {
                source: Box::new(source),
            })
        }
        Err(rollback) => Err(Error::ProfileChangeRollbackFailed {
            source: Box::new(source),
            rollback: Box::new(rollback),
        }),
    }
}
