use std::time::Duration;

use cfw_engine_api::{
    BackendError, BackendErrorKind, EngineBackend, EngineCommandContext, EngineGenerationStore,
    EngineLineage, EngineMode, EngineOwner, EngineSessionIdentity, EngineSnapshot, EngineState,
    NativeEngineStatus, RetryDirective, RuntimeIdentity,
};
use tokio::{sync::watch, time::timeout};
use uuid::Uuid;

use crate::RecoveredRuntimeMismatch;
use crate::{EngineCoordinatorError, EngineOperation, EngineRestartSpec};

#[derive(Debug, Clone, Copy)]
pub(crate) enum NativeLeaseKind {
    LocalProxy,
    SystemProxy,
    TunnelInstallation,
    TunnelRuntime,
}

#[derive(Debug, Clone)]
pub(crate) struct NativeLease {
    pub(crate) kind: NativeLeaseKind,
    pub(crate) context: EngineCommandContext,
}

/// The context of the Tunnel installation whose System Extension approval the
/// published `observed` state awaits. A start that is waiting for the VPN
/// configuration consent holds a runtime lease instead and is not named.
pub(crate) fn pending_tunnel_approval(
    state: &CoordinatorState,
    observed: &EngineSnapshot,
) -> Option<EngineCommandContext> {
    if &state.snapshot != observed {
        return None;
    }
    let EngineState::AwaitingApproval { generation } = state.snapshot.state else {
        return None;
    };
    match &state.native_lease {
        Some(NativeLease {
            kind: NativeLeaseKind::TunnelInstallation,
            context,
        }) if context.generation == generation => Some(context.clone()),
        _ => None,
    }
}

/// Consecutive read-only observations of an attested runtime that may miss
/// before it is published as failed. The native lease is retained either way;
/// the grace only keeps a transport hiccup shorter than three polls out of
/// the published state.
pub(crate) const OBSERVATION_GRACE_MISSES: u32 = 3;
// A grace shorter than two polls would publish every hiccup.
const _: () = assert!(OBSERVATION_GRACE_MISSES >= 2);

pub(crate) struct CoordinatorState {
    pub(crate) runtime_platform: cfw_engine_api::EngineRuntimePlatform,
    pub(crate) snapshot: EngineSnapshot,
    pub(crate) native_lease: Option<NativeLease>,
    /// Fail-closed quarantine set when an accepted operation ends with cleanup
    /// or ownership that cannot be proven (compensation conflict, unproven
    /// cleanup, journal corruption, secret-lifecycle violation, recovering, or
    /// an explicit quarantine). While present, every non-Off transition is
    /// rejected with this exact typed error without touching the native
    /// backend; only an explicit Off reconciliation that proves the stop
    /// barrier clears it. Ambiguity is never treated as Off.
    pub(crate) quarantine: Option<EngineCoordinatorError>,
    /// Last accepted source inputs, retained only by this process so a closed
    /// maintenance transaction can restore an exact active baseline.
    pub(crate) restart_spec: Option<EngineRestartSpec>,
    /// Expected identity for continued, bounded read-only status observation.
    /// It is never published as active until a fresh native attestation agrees.
    /// Any transition failure, explicit Off or identity mismatch discards it.
    pub(crate) status_recheck: Option<EngineSnapshot>,
    /// Consecutive read-only observations of the attested runtime that missed
    /// (timed out, found a busy authority or an unavailable service). Reset by
    /// every successful observation and every definitive state change.
    pub(crate) missed_observations: u32,
}

/// Classifies a native failure whose only safe recovery is an explicit Off
/// reconciliation. These are exactly the Authority error kinds that leave
/// cleanup or ownership unproven, so the coordinator must retain its exact
/// native lease and stay fail-closed rather than assume the data plane is Off.
pub(crate) fn requires_explicit_reconciliation(kind: BackendErrorKind) -> bool {
    matches!(
        kind.retry_directive(),
        RetryDirective::ExplicitReconciliation | RetryDirective::MaintenanceRequired
    )
}

#[derive(Clone, Copy)]
pub(crate) struct TransitionContext<'a> {
    pub(crate) backend: &'a dyn EngineBackend,
    pub(crate) snapshots: &'a watch::Sender<EngineSnapshot>,
    pub(crate) session: &'a EngineSessionIdentity,
    pub(crate) generation_store: Option<&'a dyn EngineGenerationStore>,
    pub(crate) operation_timeout: Duration,
    pub(crate) authorization_timeout: Duration,
    pub(crate) status_query_timeout: Duration,
}

pub(crate) fn validate_runtime(
    runtime: &RuntimeIdentity,
    expected_owner: EngineOwner,
    expected_context: &EngineCommandContext,
    expected_digest: &str,
) -> Result<(), EngineCoordinatorError> {
    if runtime.owner == expected_owner
        && runtime.context == *expected_context
        && runtime.config_digest == expected_digest
        && runtime.ready
    {
        return Ok(());
    }

    Err(EngineCoordinatorError::RuntimeIdentityMismatch {
        expected_owner,
        expected_context: expected_context.clone(),
        expected_digest: expected_digest.to_owned(),
        actual: Box::new(runtime.clone()),
    })
}

/// Revalidates an active snapshot against a fresh native observation.
///
/// The coordinator actor is the only caller, so no transition can interleave
/// with the query. A failed observation deliberately preserves `native_lease`:
/// identity drift or a transport error is not proof of cleanup. A successful
/// native Off observation is the complete authenticated global stop barrier;
/// the native layer has already retired that owner and its generation.
pub(crate) async fn reconcile_active_runtime(
    backend: &dyn EngineBackend,
    state: &mut CoordinatorState,
    snapshots: &watch::Sender<EngineSnapshot>,
    operation_timeout: Duration,
) -> Result<(), EngineCoordinatorError> {
    if state.quarantine.is_some() {
        state.status_recheck = None;
        return Ok(());
    }
    let recovering = matches!(state.snapshot.state, EngineState::Failed { .. });
    let baseline = if recovering {
        let Some(previous) = state.status_recheck.take() else {
            return Ok(());
        };
        if previous.generation != state.snapshot.generation
            || previous.desired_mode != state.snapshot.desired_mode
            || previous.config_digest != state.snapshot.config_digest
        {
            return Ok(());
        }
        previous
    } else {
        state.status_recheck = None;
        state.snapshot.clone()
    };
    let (expected_mode, expected_owner, expected_runtime) = match &baseline.state {
        EngineState::LocalProxyActive { runtime } | EngineState::ProxyActive { runtime } => (
            baseline.state.active_mode(),
            state.runtime_platform.proxy_owner(),
            runtime.clone(),
        ),
        EngineState::TunnelActive { runtime }
        | EngineState::TunnelSystemProxyActive { runtime } => (
            baseline.state.active_mode(),
            state.runtime_platform.tunnel_owner(),
            runtime.clone(),
        ),
        _ => return Ok(()),
    };
    if recovering
        && !state
            .native_lease
            .as_ref()
            .is_some_and(|lease| lease.context == expected_runtime.context)
    {
        return Ok(());
    }

    let observation = match call_backend(
        operation_timeout,
        EngineOperation::QueryStatus,
        backend.query_status(),
    )
    .await
    {
        Ok(observation) => {
            state.missed_observations = 0;
            observation
        }
        Err(source) => {
            let transient = source.kind.allows_read_only_recheck();
            let error = backend_error(EngineOperation::QueryStatus, source);
            let generation = state.snapshot.generation;
            if !transient {
                set_failed(state, snapshots, expected_mode, generation, &error);
                return Err(error);
            }
            state.missed_observations = state.missed_observations.saturating_add(1);
            if !recovering && state.missed_observations < OBSERVATION_GRACE_MISSES {
                // A missed read proves nothing about the runtime and the lease
                // is retained either way: the attested snapshot stays published
                // through a short observation gap.
                return Err(error);
            }
            // Keep the actor's existing cadence and query deadline. No start,
            // stop, retry of a mutation or generation allocation is performed
            // to recover a missed observation.
            set_unobserved(
                state,
                snapshots,
                expected_mode,
                generation,
                &error,
                baseline,
            );
            return Err(error);
        }
    };

    if matches!(observation, NativeEngineStatus::Off) {
        // A system-originated stop can complete below the coordinator. Retain
        // the unexpected-disconnect error below, but retire our local lease:
        // replaying Stop against an owner already proven Off is rejected by
        // the native identity boundary and would prevent every later restart.
        state.native_lease = None;
    }

    let observed_runtime = match (&observation, expected_mode) {
        (NativeEngineStatus::LocalProxy { runtime }, EngineMode::LocalProxy)
        | (NativeEngineStatus::SystemProxy { runtime }, EngineMode::SystemProxy)
        | (
            NativeEngineStatus::Tunnel { runtime },
            EngineMode::Tunnel | EngineMode::TunnelSystemProxy,
        ) => runtime,
        _ => {
            let error = EngineCoordinatorError::ActiveRuntimeStatusMismatch {
                expected_mode,
                actual: Box::new(observation),
            };
            let generation = state.snapshot.generation;
            set_failed(state, snapshots, expected_mode, generation, &error);
            return Err(error);
        }
    };

    if let Err(error) = validate_runtime(
        observed_runtime,
        expected_owner,
        &expected_runtime.context,
        &expected_runtime.config_digest,
    ) {
        let generation = state.snapshot.generation;
        set_failed(state, snapshots, expected_mode, generation, &error);
        return Err(error);
    }

    if recovering {
        state.snapshot.state = baseline.state;
        publish(state, snapshots);
    }
    Ok(())
}

/// Independently proves the global Off barrier after the current owner has
/// attested stopped, before any fresh generation is allocated for the other
/// mode (Requirements 2.4, 2.5, 3.2, 3.3, 7.3).
///
/// The stop itself (via `stop_owned_runtime`) is the Authority revocation and
/// exact owner-stopped attestation. This helper adds the independent OS-state
/// observation: a fresh native query must report exactly
/// `NativeEngineStatus::Off`. The native boundary is responsible for only
/// reporting `Off` once ticket/secret/owner-endpoint removal and the effective
/// SystemConfiguration / `NEVPNStatus` (disconnected/invalid for the exact
/// managed descriptor) observations agree; `NEVPNStatus` or a connection loss
/// alone is never Off.
///
/// Any still-reported owner endpoint, or an unavailable observation, leaves the
/// coordinator fail-closed (published `Failed` plus a sticky quarantine) so a
/// missing Off predicate can never allocate a fresh generation, start the other
/// mode, or be mistaken for Off. `Failed`, an unavailable query (connection
/// loss), and a lingering owner are never aliased to Off. Only an explicit Off
/// reconciliation that proves the stop barrier clears the quarantine.
pub(crate) async fn prove_global_off(
    backend: &dyn EngineBackend,
    state: &mut CoordinatorState,
    snapshots: &watch::Sender<EngineSnapshot>,
    status_query_timeout: Duration,
) -> Result<(), EngineCoordinatorError> {
    let target = state.snapshot.desired_mode;
    let generation = state.snapshot.generation;
    let observation = match call_backend(
        status_query_timeout,
        EngineOperation::QueryStatus,
        backend.query_status(),
    )
    .await
    {
        Ok(observation) => observation,
        Err(source) => {
            // Connection loss or a failed observation is not proof of Off. Stay
            // fail-closed and quarantine until an explicit Off reconciliation
            // proves cleanup; never treat an unavailable query as Off.
            let error = backend_error(EngineOperation::QueryStatus, source);
            state.quarantine = Some(error.clone());
            set_failed(state, snapshots, target, generation, &error);
            return Err(error);
        }
    };
    match observation {
        NativeEngineStatus::Off => Ok(()),
        observed => {
            // An owner endpoint is still reported: the Off barrier is unproven.
            // Quarantine fail-closed rather than allocating a fresh generation
            // or starting the other mode from an ambiguous state.
            let error = EngineCoordinatorError::GlobalOffUnproven {
                observed: Box::new(observed),
            };
            state.quarantine = Some(error.clone());
            set_failed(state, snapshots, target, generation, &error);
            Err(error)
        }
    }
}

pub(crate) fn validate_recovered_runtime(
    runtime: &RuntimeIdentity,
    mode: EngineMode,
    expected_owner: EngineOwner,
    session: &EngineSessionIdentity,
    expected_generation: u64,
) -> Result<(), EngineCoordinatorError> {
    let mismatch = if runtime.owner != expected_owner {
        Some(RecoveredRuntimeMismatch::Owner {
            mode,
            expected: expected_owner,
            actual: runtime.owner,
        })
    } else if runtime.context.installation_id != session.installation_id {
        Some(RecoveredRuntimeMismatch::Installation)
    } else if runtime.context.config_epoch != session.config_epoch {
        Some(RecoveredRuntimeMismatch::Epoch)
    } else if runtime.context.generation != expected_generation {
        Some(RecoveredRuntimeMismatch::Generation {
            expected: expected_generation,
            actual: runtime.context.generation,
        })
    } else if runtime.config_digest.len() != 64
        || !runtime
            .config_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Some(RecoveredRuntimeMismatch::Digest)
    } else if !runtime.ready {
        Some(RecoveredRuntimeMismatch::NotReady)
    } else {
        None
    };
    match mismatch {
        Some(mismatch) => Err(EngineCoordinatorError::RecoveredRuntimeMismatch {
            mismatch,
            actual: Box::new(runtime.clone()),
        }),
        None => Ok(()),
    }
}

pub(crate) fn validate_cleanup_runtime(
    runtime: &RuntimeIdentity,
    mode: EngineMode,
    expected_owner: EngineOwner,
) -> Result<(), EngineCoordinatorError> {
    let canonical_installation = Uuid::parse_str(&runtime.context.installation_id)
        .ok()
        .map(|uuid| uuid.hyphenated().to_string());
    let mismatch = if runtime.owner != expected_owner {
        Some(RecoveredRuntimeMismatch::Owner {
            mode,
            expected: expected_owner,
            actual: runtime.owner,
        })
    } else if canonical_installation.as_deref() != Some(runtime.context.installation_id.as_str()) {
        Some(RecoveredRuntimeMismatch::InvalidInstallation)
    } else if runtime.context.config_epoch == 0 {
        Some(RecoveredRuntimeMismatch::InvalidEpoch)
    } else if runtime.context.generation == 0 {
        Some(RecoveredRuntimeMismatch::InvalidGeneration)
    } else if runtime.config_digest.len() != 64
        || !runtime
            .config_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Some(RecoveredRuntimeMismatch::Digest)
    } else if !runtime.ready {
        Some(RecoveredRuntimeMismatch::NotReady)
    } else {
        None
    };
    match mismatch {
        Some(mismatch) => Err(EngineCoordinatorError::RecoveredRuntimeMismatch {
            mismatch,
            actual: Box::new(runtime.clone()),
        }),
        None => Ok(()),
    }
}

pub(crate) async fn call_backend<T>(
    operation_timeout: Duration,
    operation: EngineOperation,
    future: cfw_engine_api::BackendFuture<'_, T>,
) -> Result<T, BackendError> {
    match timeout(operation_timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(BackendError::new(
            BackendErrorKind::Timeout,
            format!("{operation} exceeded {operation_timeout:?}"),
        )),
    }
}

pub(crate) fn reserve_next_generation(
    state: &CoordinatorState,
    generation_store: Option<&dyn EngineGenerationStore>,
) -> Result<u64, EngineCoordinatorError> {
    let expected = state
        .snapshot
        .generation
        .checked_add(1)
        .ok_or(EngineCoordinatorError::GenerationExhausted)?;
    let Some(generation_store) = generation_store else {
        return Ok(expected);
    };
    let actual = generation_store
        .reserve_next(state.snapshot.generation)
        .map_err(EngineCoordinatorError::Journal)?;
    if actual != expected {
        return Err(EngineCoordinatorError::JournalGenerationMismatch { expected, actual });
    }
    Ok(actual)
}

pub(crate) fn validate_lineage(lineage: &EngineLineage) -> Result<(), EngineCoordinatorError> {
    if lineage.session.installation_id.trim().is_empty() {
        return Err(EngineCoordinatorError::InvalidLineage(
            "installation identifier is empty".into(),
        ));
    }
    if lineage.session.config_epoch == 0 {
        return Err(EngineCoordinatorError::InvalidLineage(
            "configuration epoch must be nonzero".into(),
        ));
    }
    Ok(())
}

pub(crate) fn backend_error(
    operation: EngineOperation,
    source: BackendError,
) -> EngineCoordinatorError {
    EngineCoordinatorError::Backend { operation, source }
}

/// Off as observed, with no native lease or quarantine left: no runtime of
/// this coordinator can still run a profile.
pub(crate) fn observed_off(state: &CoordinatorState) -> bool {
    state.snapshot.state == EngineState::Off
        && state.native_lease.is_none()
        && state.quarantine.is_none()
}

/// Off as asked for and as observed. A failed stop or Off proof keeps the
/// desired mode Off without this.
pub(crate) fn proven_off(state: &CoordinatorState) -> bool {
    state.snapshot.desired_mode == EngineMode::Off && observed_off(state)
}

pub(crate) fn set_off(state: &mut CoordinatorState, snapshots: &watch::Sender<EngineSnapshot>) {
    state.status_recheck = None;
    state.missed_observations = 0;
    state.snapshot.state = EngineState::Off;
    state.snapshot.config_digest = None;
    publish(state, snapshots);
}

pub(crate) fn set_failed(
    state: &mut CoordinatorState,
    snapshots: &watch::Sender<EngineSnapshot>,
    target: EngineMode,
    generation: u64,
    error: &EngineCoordinatorError,
) {
    state.status_recheck = None;
    state.missed_observations = 0;
    state.snapshot.state = EngineState::Failed {
        generation,
        target,
        error: error.to_string(),
        recheck_pending: false,
    };
    publish(state, snapshots);
}

/// Publishes a missed observation of a still-leased runtime. The attested
/// baseline is retained so the next exact attestation restores it without any
/// transition.
pub(crate) fn set_unobserved(
    state: &mut CoordinatorState,
    snapshots: &watch::Sender<EngineSnapshot>,
    target: EngineMode,
    generation: u64,
    error: &EngineCoordinatorError,
    baseline: EngineSnapshot,
) {
    state.status_recheck = Some(baseline);
    state.snapshot.state = EngineState::Failed {
        generation,
        target,
        error: error.to_string(),
        recheck_pending: true,
    };
    publish(state, snapshots);
}

pub(crate) fn publish(state: &CoordinatorState, snapshots: &watch::Sender<EngineSnapshot>) {
    snapshots.send_replace(state.snapshot.clone());
}
