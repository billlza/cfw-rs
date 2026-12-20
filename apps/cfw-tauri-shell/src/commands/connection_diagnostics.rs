//! Bind diagnostic transport to the observed runtime; never start a core or
//! silently fall back after a proxy failure. The native main window owns each run.
use crate::connection_diagnostics::{
    self as probes, ConnectivityReport, DiagnosticsGate, DnsReport, IpInformation, Route,
};
use crate::desktop::{MainWindow, State};
use crate::engine::ManagedEngine;
use cfw_engine_api::{EngineMode, EngineSnapshot, EngineState};
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

fn require_main(window: &MainWindow) -> Result<(), String> {
    if window.label() == "main" {
        Ok(())
    } else {
        Err("connection diagnostics require the main window".into())
    }
}

fn route(engine: &ManagedEngine, snapshot: &EngineSnapshot) -> Result<Route, String> {
    match &snapshot.state {
        EngineState::Off if snapshot.desired_mode == EngineMode::Off => Ok(Route::System),
        EngineState::TunnelActive { .. }
        | EngineState::LocalProxyActive { .. }
        | EngineState::ProxyActive { .. }
        | EngineState::TunnelSystemProxyActive { .. } => {
            let identity = super::controller::running_runtime_identity(
                engine.coordinator.runtime_platform(),
                snapshot,
            )
            .map_err(|_| "diagnostic runtime is not ready")?;
            if matches!(snapshot.state, EngineState::TunnelActive { .. }) {
                return Ok(Route::Tunnel);
            }
            let access = engine
                .active_controller_access(identity.context.generation, &identity.config_digest)?;
            Ok(Route::EngineProxy {
                port: access.settings().mixed_port,
            })
        }
        _ => Err("engine_transition_in_progress".into()),
    }
}

async fn selections(
    engine: &ManagedEngine,
    snapshot: &EngineSnapshot,
) -> Result<Vec<(String, Option<String>)>, String> {
    if snapshot.state == EngineState::Off {
        return Ok(Vec::new());
    }
    let proxies = super::controller::controller_client(engine)
        .map_err(|_| "runtime_changed")?
        .proxies()
        .await
        .map_err(|_| "node_selection_unavailable")?;
    let mut values = proxies
        .groups
        .into_iter()
        .map(|group| (group.name, group.now))
        .collect::<Vec<_>>();
    values.sort();
    Ok(values)
}

async fn observe<T, F, Fut>(
    engine: &ManagedEngine,
    gate: &DiagnosticsGate,
    id: Uuid,
    lookup: bool,
    operation: F,
) -> Result<T, String>
where
    F: FnOnce(Route) -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let mut activity = gate.begin(id, lookup)?;
    let mut changes = engine.coordinator.subscribe();
    let snapshot = changes.borrow_and_update().clone();
    let registered = engine
        .registered_mode_intents()
        .map_err(|_| "runtime_changed")?;
    let route = route(engine, &snapshot)?;
    let work = async {
        let initial_selection = selections(engine, &snapshot).await?;
        let result = operation(route).await?;
        validate_final_selection(selections(engine, &snapshot), initial_selection, || {
            Ok(engine
                .registered_mode_intents()
                .map_err(|_| "runtime_changed")?
                == registered
                && engine.coordinator.snapshot() == snapshot)
        })
        .await?;
        Ok(result)
    };
    tokio::select! {
        _ = activity.cancelled.changed() => Err("cancelled".into()),
        _ = wait_for_snapshot_change(&mut changes, &snapshot) => Err("runtime_changed".into()),
        result = tokio::time::timeout(Duration::from_secs(30), work) => result.map_err(|_| "timeout".to_owned())?,
    }
}

// The final controller read can itself overlap a node change. Validate the
// monotonic count of registered mode intents after that await, including an
// A -> B -> A change whose final selector value alone would look unchanged.
// A node change registers a reapplication of the mode; a settings change
// refused before its turn registers nothing.
async fn validate_final_selection<F, C>(
    read: F,
    expected: Vec<(String, Option<String>)>,
    current: C,
) -> Result<(), String>
where
    F: Future<Output = Result<Vec<(String, Option<String>)>, String>>,
    C: FnOnce() -> Result<bool, String>,
{
    let observed = read.await?;
    if !current()? || observed != expected {
        return Err("runtime_changed".into());
    }
    Ok(())
}

async fn wait_for_snapshot_change(
    changes: &mut tokio::sync::watch::Receiver<EngineSnapshot>,
    expected: &EngineSnapshot,
) {
    loop {
        if changes.changed().await.is_err() || *changes.borrow_and_update() != *expected {
            return;
        }
    }
}

#[cfg(any(target_os = "macos", windows))]
pub(crate) fn connection_network_revision(
    window: MainWindow,
    gate: State<'_, DiagnosticsGate>,
) -> Result<u32, String> {
    require_main(&window)?;
    gate.network_revision().map_err(str::to_owned)
}

pub(crate) async fn connection_diagnostics(
    window: MainWindow,
    engine: State<'_, ManagedEngine>,
    gate: State<'_, DiagnosticsGate>,
    request_id: Uuid,
) -> Result<ConnectivityReport, String> {
    require_main(&window)?;
    observe(engine, gate, request_id, false, probes::run_connectivity).await
}

pub(crate) async fn connection_udp_check(
    window: MainWindow,
    engine: &ManagedEngine,
    gate: &DiagnosticsGate,
    request_id: Uuid,
) -> Result<probes::udp::UdpReport, String> {
    require_main(&window)?;
    observe(engine, gate, request_id, false, |_| {
        probes::udp::check(gate)
    })
    .await
}

pub(crate) async fn connection_dns_check(
    window: MainWindow,
    engine: State<'_, ManagedEngine>,
    gate: State<'_, DiagnosticsGate>,
    request_id: Uuid,
) -> Result<DnsReport, String> {
    require_main(&window)?;
    observe(engine, gate, request_id, false, |route| async move {
        probes::run_dns_check(route, gate)
            .await
            .map_err(str::to_owned)
    })
    .await
}

pub(crate) async fn connection_ip_information(
    window: MainWindow,
    engine: State<'_, ManagedEngine>,
    gate: State<'_, DiagnosticsGate>,
    request_id: Uuid,
    ip: IpAddr,
) -> Result<IpInformation, String> {
    require_main(&window)?;
    observe(engine, gate, request_id, true, |route| async move {
        let result = probes::lookup_ip(route, ip).await;
        if matches!(result, Err("provider_rate_limited")) {
            gate.block_lookup()?;
        }
        result.map_err(str::to_owned)
    })
    .await
}

pub(crate) fn cancel_connection_diagnostics(
    window: MainWindow,
    gate: State<'_, DiagnosticsGate>,
    request_id: Uuid,
) -> Result<(), String> {
    require_main(&window)?;
    gate.cancel(request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{RestorationRightsBridge, engine_with_rights_bridge};
    use std::sync::Arc;

    /// A test engine that its startup reconciliation found off, so a check
    /// takes the system route.
    async fn engine_that_is_off() -> ManagedEngine {
        let engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
        let reconciled = tokio::time::timeout(
            Duration::from_secs(5),
            engine.coordinator.wait_for_reconciliation(),
        )
        .await
        .expect("the startup reconciliation ends")
        .expect("the reconciliation of an engine that is off");
        assert_eq!(reconciled.state, EngineState::Off);
        engine
    }

    /// A change of the runtime preferences that is refused before its turn
    /// leaves the runtime as it was, so a check that runs meanwhile stays
    /// current.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_stays_current_when_a_settings_change_is_refused_meanwhile() {
        use crate::engine::admit_runtime_preferences_change;
        use cfw_core::{AppPaths, SettingsStore};
        use cfw_profiles::ProfileRepository;

        let root = tempfile::tempdir().expect("temporary directory");
        let store = SettingsStore::new(AppPaths::from_app_home(root.path().join("app")));
        let repository = ProfileRepository::new(root.path().join("profiles"));
        let engine = &engine_that_is_off().await;
        let gate = DiagnosticsGate::default();
        let checked = observe(
            engine,
            &gate,
            Uuid::new_v4(),
            false,
            move |route| async move {
                assert!(matches!(route, Route::System), "an engine that is off");
                let refused = admit_runtime_preferences_change(engine, store, repository, |_| {
                    Err("the mixed port must not be 0".to_owned())
                })
                .await;
                assert!(refused.is_err(), "the change is refused before its turn");
                Ok(())
            },
        )
        .await;
        assert_eq!(checked, Ok(()));
        engine.coordinator.shutdown().await.expect("shutdown");
    }

    /// A change asked of the runtime while a check runs, such as the choice of
    /// a node, which reapplies the mode, makes the check report it, also when
    /// the runtime looks as it did once the change is done.
    #[tokio::test]
    async fn a_check_reports_a_change_asked_of_the_runtime_meanwhile() {
        let engine = &engine_that_is_off().await;
        let gate = DiagnosticsGate::default();
        let checked = observe(engine, &gate, Uuid::new_v4(), false, move |_| async move {
            let (_, lease) = engine
                .begin_current_mode_change()
                .await
                .map_err(|error| error.to_string())?;
            drop(lease);
            Ok(())
        })
        .await;
        assert_eq!(checked, Err("runtime_changed".into()));
        engine.coordinator.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn node_change_during_final_read_is_rejected_even_when_selection_returns_to_original() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let revision = AtomicU64::new(1);
        let original = vec![("group".into(), Some("node-a".into()))];
        let read = async {
            tokio::task::yield_now().await;
            revision.store(3, Ordering::SeqCst);
            Ok(original.clone())
        };
        let result = validate_final_selection(read, original.clone(), || {
            Ok(revision.load(Ordering::SeqCst) == 1)
        })
        .await;
        assert_eq!(result, Err("runtime_changed".into()));
    }

    #[tokio::test]
    async fn duplicate_attestations_do_not_cancel_but_new_generations_do() {
        let expected = EngineSnapshot::default();
        let (sender, mut receiver) = tokio::sync::watch::channel(expected.clone());
        let mut waiting =
            tokio::spawn(async move { wait_for_snapshot_change(&mut receiver, &expected).await });
        sender.send_replace(EngineSnapshot::default());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut waiting)
                .await
                .is_err()
        );
        sender.send_replace(EngineSnapshot {
            generation: 1,
            ..EngineSnapshot::default()
        });
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
    }
}
