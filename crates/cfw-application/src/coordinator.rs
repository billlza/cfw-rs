use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use cfw_engine_api::{
    BackendErrorKind, CutoverPreflightRequest, EngineBackend, EngineCommandContext,
    EngineGenerationStore, EngineMode, EngineRuntimePlatform, EngineSessionIdentity,
    EngineSnapshot, EngineState,
};
use cfw_singbox_config::{EngineSettings, ValidatedSingBoxProfile};
use tokio::sync::{mpsc, oneshot, watch};

use crate::{
    EngineCoordinatorError, EngineRestartSpec,
    coordinator_actor::{
        Command, CoordinatorRuntime, SetModeCommand, StartupReconciliation, run_coordinator,
    },
    coordinator_startup::ReconciliationOutcome,
    runtime::validate_lineage,
};

pub(crate) const COMMAND_QUEUE_CAPACITY: usize = 32;
const DEFAULT_AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(325);
const DEFAULT_STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_STATUS_RECONCILIATION_INTERVAL: Duration = Duration::from_secs(2);

pub type CoordinatorTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorOptions {
    pub operation_timeout: Duration,
    /// Bounded user-consent wait, separate from runtime and cleanup deadlines.
    pub authorization_timeout: Duration,
    pub status_query_timeout: Duration,
    pub status_reconciliation_interval: Duration,
    pub initial_generation: u64,
}

impl Default for CoordinatorOptions {
    fn default() -> Self {
        Self {
            operation_timeout: Duration::from_secs(15),
            authorization_timeout: DEFAULT_AUTHORIZATION_TIMEOUT,
            status_query_timeout: DEFAULT_STATUS_QUERY_TIMEOUT,
            status_reconciliation_interval: DEFAULT_STATUS_RECONCILIATION_INTERVAL,
            initial_generation: 0,
        }
    }
}

#[derive(Clone)]
pub struct EngineModeCoordinator {
    runtime_platform: EngineRuntimePlatform,
    commands: mpsc::Sender<Command>,
    snapshots: watch::Receiver<EngineSnapshot>,
    reconciliation: watch::Receiver<Option<ReconciliationOutcome>>,
}

impl EngineModeCoordinator {
    /// The platform selected by the trusted backend at construction. Controller
    /// consumers use the same identity policy as the actor, never an incoming
    /// runtime's claimed owner or a later backend observation.
    pub fn runtime_platform(&self) -> EngineRuntimePlatform {
        self.runtime_platform
    }

    pub fn spawn(backend: Arc<dyn EngineBackend>, session: EngineSessionIdentity) -> Self {
        Self::spawn_with_options(backend, session, CoordinatorOptions::default())
    }

    pub fn spawn_with_options(
        backend: Arc<dyn EngineBackend>,
        session: EngineSessionIdentity,
        options: CoordinatorOptions,
    ) -> Self {
        Self::spawn_inner(backend, session, options, None)
    }

    pub fn spawn_persisted(
        backend: Arc<dyn EngineBackend>,
        generation_store: Arc<dyn EngineGenerationStore>,
        operation_timeout: Duration,
    ) -> Result<Self, EngineCoordinatorError> {
        Self::spawn_persisted_with(backend, generation_store, operation_timeout, |task| {
            tokio::spawn(task);
        })
    }

    pub fn spawn_persisted_with(
        backend: Arc<dyn EngineBackend>,
        generation_store: Arc<dyn EngineGenerationStore>,
        operation_timeout: Duration,
        spawn: impl FnOnce(CoordinatorTask),
    ) -> Result<Self, EngineCoordinatorError> {
        let lineage = generation_store
            .load()
            .map_err(EngineCoordinatorError::Journal)?;
        validate_lineage(&lineage)?;
        let (coordinator, task) = Self::create_inner(
            backend,
            lineage.session,
            CoordinatorOptions {
                operation_timeout,
                authorization_timeout: DEFAULT_AUTHORIZATION_TIMEOUT,
                status_query_timeout: DEFAULT_STATUS_QUERY_TIMEOUT,
                status_reconciliation_interval: DEFAULT_STATUS_RECONCILIATION_INTERVAL,
                initial_generation: lineage.generation,
            },
            Some(generation_store),
            StartupReconciliation::CleanupKnownLineage,
        );
        spawn(task);
        Ok(coordinator)
    }

    /// Starts a cleanup-only coordinator when the authoritative generation
    /// journal cannot be loaded. Native starts remain fail-closed because every
    /// generation reservation returns the original journal error. Startup still
    /// queries the signed native bridge and tears down any reported runtime;
    /// journal failure is never treated as evidence that the data plane is Off.
    pub fn spawn_journal_unavailable_with(
        backend: Arc<dyn EngineBackend>,
        journal_error: impl Into<String>,
        operation_timeout: Duration,
        spawn: impl FnOnce(CoordinatorTask),
    ) -> Self {
        Self::spawn_unavailable_with(backend, journal_error, operation_timeout, spawn)
    }

    /// Starts a capability-closed cleanup-only coordinator. This is used when
    /// an authoritative prerequisite is unavailable and no native mode can be
    /// opened. It may stop a reported native runtime but can never adopt it.
    pub fn spawn_unavailable_with(
        backend: Arc<dyn EngineBackend>,
        reason: impl Into<String>,
        operation_timeout: Duration,
        spawn: impl FnOnce(CoordinatorTask),
    ) -> Self {
        let generation_store = Arc::new(UnavailableGenerationStore {
            reason: reason.into(),
        });
        let (coordinator, task) = Self::create_inner(
            backend,
            EngineSessionIdentity {
                installation_id: "unavailable-keychain-lineage".into(),
                config_epoch: 1,
            },
            CoordinatorOptions {
                operation_timeout,
                authorization_timeout: DEFAULT_AUTHORIZATION_TIMEOUT,
                status_query_timeout: DEFAULT_STATUS_QUERY_TIMEOUT,
                status_reconciliation_interval: DEFAULT_STATUS_RECONCILIATION_INTERVAL,
                initial_generation: 0,
            },
            Some(generation_store),
            StartupReconciliation::CleanupWithoutLineage,
        );
        spawn(task);
        coordinator
    }

    fn spawn_inner(
        backend: Arc<dyn EngineBackend>,
        session: EngineSessionIdentity,
        options: CoordinatorOptions,
        generation_store: Option<Arc<dyn EngineGenerationStore>>,
    ) -> Self {
        let (coordinator, task) = Self::create_inner(
            backend,
            session,
            options,
            generation_store,
            StartupReconciliation::CleanupKnownLineage,
        );
        tokio::spawn(task);
        coordinator
    }

    fn create_inner(
        backend: Arc<dyn EngineBackend>,
        session: EngineSessionIdentity,
        options: CoordinatorOptions,
        generation_store: Option<Arc<dyn EngineGenerationStore>>,
        startup_reconciliation: StartupReconciliation,
    ) -> (Self, CoordinatorTask) {
        assert!(
            !options.status_reconciliation_interval.is_zero(),
            "status reconciliation interval must be nonzero"
        );
        assert!(
            !options.status_query_timeout.is_zero(),
            "status query timeout must be nonzero"
        );
        let runtime_platform = backend.runtime_platform();
        let (command_tx, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let mut initial_snapshot = EngineSnapshot {
            generation: options.initial_generation,
            ..EngineSnapshot::default()
        };
        initial_snapshot.state = EngineState::Failed {
            generation: options.initial_generation,
            target: EngineMode::Off,
            error: "native startup reconciliation is pending".into(),
            recheck_pending: false,
        };
        let (snapshot_tx, snapshot_rx) = watch::channel(initial_snapshot.clone());
        let (reconciliation_tx, reconciliation_rx) = watch::channel(None);
        let task = Box::pin(run_coordinator(
            command_rx,
            snapshot_tx,
            initial_snapshot,
            reconciliation_tx,
            CoordinatorRuntime {
                backend,
                runtime_platform,
                session,
                generation_store,
                options,
                startup_reconciliation,
            },
        ));
        (
            Self {
                runtime_platform,
                commands: command_tx,
                snapshots: snapshot_rx,
                reconciliation: reconciliation_rx,
            },
            task,
        )
    }

    /// Requests a stable target mode. Dropping this future after the command is
    /// accepted does not cancel a transition that may already own native state.
    pub async fn set_mode(
        &self,
        target: EngineMode,
        profile_id: String,
        profile: ValidatedSingBoxProfile,
        settings: EngineSettings,
    ) -> Result<EngineSnapshot, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::SetMode(Box::new(SetModeCommand {
                target,
                profile_id,
                profile,
                settings,
                expected_snapshot: None,
                response: response_tx,
            })))
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }

    /// Requests a mode only if the actor still owns the exact observed
    /// snapshot. This closes the observation-to-apply window for maintenance
    /// transactions without weakening the ordinary serialized set-mode API.
    pub async fn set_mode_if_snapshot(
        &self,
        expected_snapshot: EngineSnapshot,
        target: EngineMode,
        profile_id: String,
        profile: ValidatedSingBoxProfile,
        settings: EngineSettings,
    ) -> Result<EngineSnapshot, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::SetMode(Box::new(SetModeCommand {
                target,
                profile_id,
                profile,
                settings,
                expected_snapshot: Some(expected_snapshot),
                response: response_tx,
            })))
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }

    /// Builds both deterministic native projections for a one-way legacy
    /// cutover while the coordinator actor proves that its owned runtime is
    /// exactly Off. This does not reserve a generation or start native state.
    pub async fn prepare_cutover(
        &self,
        target: EngineMode,
        profile_id: String,
        profile: ValidatedSingBoxProfile,
        settings: EngineSettings,
    ) -> Result<CutoverPreflightRequest, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::PrepareCutover(Box::new(
                crate::coordinator_actor::PrepareCutoverCommand {
                    target,
                    profile_id,
                    profile,
                    settings,
                    response: response_tx,
                },
            )))
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        self.snapshots.borrow().clone()
    }

    /// The typed failure of the latest startup reconciliation, if any.
    /// Reading this value does not query or mutate native services. A successful
    /// explicit retry clears it through the existing reconciliation channel.
    pub fn startup_failure(&self) -> Option<EngineCoordinatorError> {
        self.reconciliation
            .borrow()
            .as_ref()
            .and_then(|outcome| outcome.result.as_ref().err().cloned())
    }

    /// Presentation-only eligibility for one explicit startup service recovery.
    /// The actor rechecks the failure identity and native ownership boundaries.
    pub fn can_reconcile_startup(&self) -> bool {
        self.startup_recovery_kind().is_some()
    }

    /// Report the cause and availability from the same published recovery offer.
    /// The actor still validates the offer when a retry reaches the queue.
    pub fn startup_recovery_kind(&self) -> Option<BackendErrorKind> {
        if self.commands.is_closed() {
            return None;
        }
        let current = self.reconciliation.borrow();
        let failure = current.as_ref()?.recovery.as_ref()?;
        match &failure.error {
            EngineCoordinatorError::Backend { source, .. } => Some(source.kind),
            _ => None,
        }
    }

    /// Reobserves the one recoverable startup service failure (an unproven
    /// cleanup, or a read the services could not answer yet) and settles only
    /// at Off. It never follows recovery with a start. Accepted work survives
    /// cancellation of its caller, like other ownership-bearing actor commands.
    /// Stale/repeated offers are rejected without native I/O.
    pub fn reconcile_startup(
        &self,
    ) -> impl Future<Output = Result<EngineSnapshot, EngineCoordinatorError>> + Send + 'static + use<>
    {
        // Capture at the user-action boundary, before a Host operation queue
        // may await its own permit. Polling later must not adopt a newer offer.
        let expected_failure = self
            .reconciliation
            .borrow()
            .as_ref()
            .and_then(|outcome| outcome.recovery.clone());
        let commands = self.commands.clone();
        async move {
            let (response_tx, response_rx) = oneshot::channel();
            commands
                .try_send(Command::ReconcileStartup {
                    expected_failure,
                    response: response_tx,
                })
                .map_err(map_send_error)?;
            response_rx
                .await
                .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
        }
    }

    /// Serializes native preparation, candidate validation, runtime replacement
    /// and the storage commit with status polling and mode changes. Fetch remote
    /// input before calling this method. The actor reads the current mode when
    /// it admits the command, so an earlier explicit stop remains stopped.
    pub async fn change_profile<T, F>(
        &self,
        settings: EngineSettings,
        prepare: F,
    ) -> Result<T, EngineCoordinatorError>
    where
        T: Send + 'static,
        F: Future<Output = Result<crate::ProfileChange<T>, EngineCoordinatorError>>
            + Send
            + 'static,
    {
        self.change_profile_with(settings, crate::RunningEngine::Replace, prepare)
            .await
    }

    /// [`Self::change_profile`] with the caller's answer for an engine that is
    /// running something other than the candidate.
    pub async fn change_profile_with<T, F>(
        &self,
        settings: EngineSettings,
        running: crate::RunningEngine,
        prepare: F,
    ) -> Result<T, EngineCoordinatorError>
    where
        T: Send + 'static,
        F: Future<Output = Result<crate::ProfileChange<T>, EngineCoordinatorError>>
            + Send
            + 'static,
    {
        let (value_tx, value_rx) = oneshot::channel();
        let preparation = Box::pin(async move {
            let candidate = prepare.await?;
            Ok(crate::ProfileChange {
                profile_id: candidate.profile_id,
                profile: candidate.profile,
                activate: candidate.activate,
                previous_profile: candidate.previous_profile,
                commit: Box::new(move || {
                    let value = (candidate.commit)()?;
                    let _waiter_dropped = value_tx.send(value);
                    Ok(())
                }),
            })
        });
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::ChangeProfile(Box::new(
                crate::coordinator_actor::ChangeProfileCommand {
                    settings,
                    running,
                    prepare: preparation,
                    response: response_tx,
                },
            )))
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)??;
        value_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)
    }

    pub fn subscribe(&self) -> watch::Receiver<EngineSnapshot> {
        self.snapshots.clone()
    }

    /// Returns the actor-owned source inputs of the last accepted set-mode
    /// command. The response is serialized with transitions and is never
    /// reconstructed from a profile repository or a native status query.
    pub async fn restart_spec(&self) -> Result<Option<EngineRestartSpec>, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::RestartSpec {
                response: response_tx,
            })
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }

    /// The exact context of the Tunnel installation whose System Extension
    /// approval `observed` shows as awaited, while the actor's state still
    /// equals `observed`; otherwise `None`. The answer is serialized with
    /// transitions, so it can never name a newer start.
    pub async fn pending_tunnel_approval(
        &self,
        observed: EngineSnapshot,
    ) -> Result<Option<EngineCommandContext>, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::PendingTunnelApproval {
                observed,
                response: response_tx,
            })
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)
    }

    /// Fail-closes the actor after a release-evidence restore cannot be proven.
    /// Only the existing explicit Off reconciliation may clear this quarantine.
    pub async fn quarantine_release_evidence_restore(
        &self,
    ) -> Result<EngineSnapshot, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::QuarantineReleaseEvidenceRestore {
                response: response_tx,
            })
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }

    /// Waits until the initial native status has either been reconciled or
    /// failed closed. Commands are serialized behind the same barrier.
    pub async fn wait_for_reconciliation(&self) -> Result<EngineSnapshot, EngineCoordinatorError> {
        let mut reconciliation = self.reconciliation.clone();
        loop {
            if let Some(outcome) = reconciliation.borrow().clone() {
                return outcome.result;
            }
            reconciliation
                .changed()
                .await
                .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?;
        }
    }

    /// Stops the active or partially-started native runtime and closes the
    /// coordinator. A successful return is a native stop barrier.
    pub async fn shutdown(&self) -> Result<EngineSnapshot, EngineCoordinatorError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.commands
            .try_send(Command::Shutdown {
                response: response_tx,
            })
            .map_err(map_send_error)?;
        response_rx
            .await
            .map_err(|_| EngineCoordinatorError::CoordinatorClosed)?
    }
}

fn map_send_error<T>(error: mpsc::error::TrySendError<T>) -> EngineCoordinatorError {
    match error {
        mpsc::error::TrySendError::Full(_) => EngineCoordinatorError::CommandQueueFull,
        mpsc::error::TrySendError::Closed(_) => EngineCoordinatorError::CoordinatorClosed,
    }
}

struct UnavailableGenerationStore {
    reason: String,
}

impl EngineGenerationStore for UnavailableGenerationStore {
    fn load(&self) -> Result<cfw_engine_api::EngineLineage, String> {
        Err(self.reason.clone())
    }

    fn reserve_next(&self, _expected_generation: u64) -> Result<u64, String> {
        Err(self.reason.clone())
    }
}
