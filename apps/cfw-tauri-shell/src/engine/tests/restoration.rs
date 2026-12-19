//! The recovery's settings restoration and the system proxy authorization:
//! asking only for restoration rights, a combined mode's own capability, and
//! what each authorization outcome tells the user.

use super::*;

/// What the recovery asks the platform for, and what the platform answers.
fn restoration_answer(
    requests: &Arc<Mutex<Vec<bool>>>,
    answer: Result<(), cfw_engine_api::BackendError>,
) -> impl FnOnce(bool) -> std::future::Ready<Result<(), cfw_engine_api::BackendError>> {
    let requests = requests.clone();
    move |restoration_only| {
        requests
            .lock()
            .expect("restoration requests")
            .push(restoration_only);
        std::future::ready(answer)
    }
}

#[tokio::test]
async fn a_declined_settings_restoration_ends_the_recovery_before_it_starts() {
    use cfw_engine_api::{BackendError, BackendErrorKind as Code};
    for code in [Code::Timeout, Code::ApprovalDenied, Code::PermissionDenied] {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recoveries = Arc::new(AtomicUsize::new(0));
        let recovered = recoveries.clone();
        let outcome = crate::engine::recover_after_settings_restoration(
            restoration_answer(&requests, Err(BackendError::new(code, "the prompt"))),
            async move {
                recovered.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        let message = outcome.expect_err("a declined restoration must end the recovery");
        #[cfg(target_os = "macos")]
        {
            let expected = if code == Code::Timeout {
                "or the ProxyAgent did not reply"
            } else {
                "cancelled or denied"
            };
            assert!(message.contains(expected), "{message}");
            assert!(
                message.contains("Recover background services again"),
                "{message}"
            );
        }
        #[cfg(windows)]
        assert_eq!(
            message,
            "Restoring System Proxy settings was not authorized: the prompt. Check Windows proxy policy and the user session, then recover background services again."
        );
        assert_eq!(recoveries.load(Ordering::SeqCst), 0, "{code:?}");
        assert_eq!(*requests.lock().expect("requests"), vec![true]);
    }
}

#[tokio::test]
async fn a_granted_settings_restoration_runs_the_recovery_and_reports_its_result() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    assert_eq!(
        crate::engine::recover_after_settings_restoration(
            restoration_answer(&requests, Ok(())),
            async { Ok(()) }
        )
        .await,
        Ok(())
    );
    assert_eq!(
        crate::engine::recover_after_settings_restoration(
            restoration_answer(&requests, Ok(())),
            async { Err("the services are not registered".to_owned()) }
        )
        .await,
        Err("the services are not registered".to_owned())
    );
    // Restoration rights alone: with nothing to restore, macOS shows no prompt.
    assert_eq!(*requests.lock().expect("requests"), vec![true, true]);
}

/// Answers every rights request, records whether it asked for restoration
/// rights alone, and has no other native operation.
#[derive(Default)]
pub(crate) struct RestorationRightsBridge {
    requests: Mutex<Vec<bool>>,
}

impl RestorationRightsBridge {
    pub(crate) fn requests(&self) -> Vec<bool> {
        self.requests.lock().expect("rights requests").clone()
    }
}

impl cfw_engine_api::SystemProxyAuthorization for RestorationRightsBridge {
    fn authorize_system_proxy(
        &self,
        restoration_only: bool,
    ) -> cfw_engine_api::BackendFuture<'_, ()> {
        self.requests
            .lock()
            .expect("rights requests")
            .push(restoration_only);
        Box::pin(async { Ok(()) })
    }
}

impl cfw_engine_api::ProfileDelayBackend for RestorationRightsBridge {
    fn test_profile_delays(
        &self,
        _request: cfw_engine_api::ProfileDelayTestRequest,
    ) -> cfw_engine_api::BackendFuture<'_, Vec<cfw_engine_api::ProfileProxyDelay>> {
        panic!("a network restoration rights test must never start a latency probe")
    }
}

/// An engine whose rights requests reach `bridge`.
pub(crate) fn engine_with_rights_bridge(
    bridge: Arc<RestorationRightsBridge>,
) -> crate::engine::ManagedEngine {
    engine_with_rights_bridge_and_settings(bridge, EngineSettings::default())
}

/// An engine whose rights requests reach `bridge` and whose engine settings,
/// the listener and controller ports among them, are `settings`.
pub(crate) fn engine_with_rights_bridge_and_settings(
    bridge: Arc<RestorationRightsBridge>,
    settings: EngineSettings,
) -> crate::engine::ManagedEngine {
    engine_on(EndpointRetryBackend::new(0), bridge, settings)
}

/// An engine whose rights requests reach `bridge` and whose stops cannot be
/// proven Off: every status read after a stop fails.
pub(crate) fn engine_whose_off_cannot_be_proven(
    bridge: Arc<RestorationRightsBridge>,
) -> crate::engine::ManagedEngine {
    let mut backend = EndpointRetryBackend::new(0);
    backend.off_proof_error = true;
    engine_on(backend, bridge, EngineSettings::default())
}

fn engine_on(
    backend: EndpointRetryBackend,
    bridge: Arc<RestorationRightsBridge>,
    settings: EngineSettings,
) -> crate::engine::ManagedEngine {
    crate::engine::ManagedEngine {
        coordinator: endpoint_retry_coordinator(Arc::new(backend)),
        capabilities: crate::engine::EngineCapabilities {
            local_proxy: true,
            system_proxy: true,
            tunnel: true,
            tunnel_system_proxy: true,
            provider_management: true,
        },
        unavailable_reason: None,
        preflight_backend: None,
        profile_delay_backend: bridge.clone(),
        system_proxy_authorization: bridge,
        tunnel_approval: None,
        #[cfg(target_os = "macos")]
        cutover: crate::engine::cutover::CutoverPreparationGate::default(),
        maintenance: EngineMaintenanceGate::default(),
        endpoints: Arc::new(std::sync::RwLock::new(endpoint_binding(settings))),
    }
}

/// Binds controller access to the runtime `snapshot` shows, as a mode switch
/// does once the coordinator answers.
pub(crate) fn bind_controller(engine: &crate::engine::ManagedEngine, snapshot: &EngineSnapshot) {
    record_endpoint_runtime(
        &engine.endpoints,
        engine.coordinator.runtime_platform(),
        snapshot,
    )
    .expect("bind the controller to the running engine");
}

/// Leaves the engine's endpoint state as a panic leaves a lock it held.
pub(crate) fn poison_endpoint_state(engine: &crate::engine::ManagedEngine) {
    let endpoints = engine.endpoints.clone();
    std::thread::spawn(move || {
        let _held = endpoints.write().expect("endpoint lock");
        panic!("a panic while the endpoint lock is held poisons it");
    })
    .join()
    .expect_err("the thread panicked");
}

/// Each integration on its own does not admit their combination: the
/// combined mode is a capability of its own, and the UI reads it from the
/// status payload.
#[tokio::test]
async fn combined_mode_requires_its_own_capability() {
    let mut engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
    engine.capabilities.tunnel_system_proxy = false;
    for mode in [
        EngineMode::LocalProxy,
        EngineMode::SystemProxy,
        EngineMode::Tunnel,
    ] {
        assert_eq!(engine.require_capability(mode), Ok(()));
    }
    assert!(
        engine
            .require_capability(EngineMode::TunnelSystemProxy)
            .is_err()
    );
    let payload = serde_json::to_value(engine.capabilities).unwrap();
    assert_eq!(payload["tunnel"], true);
    assert_eq!(payload["system_proxy"], true);
    assert_eq!(payload["tunnel_system_proxy"], false);
    engine.capabilities.tunnel_system_proxy = true;
    assert_eq!(
        engine.require_capability(EngineMode::TunnelSystemProxy),
        Ok(())
    );
}

/// A transition asks to take over this user's proxy settings exactly where
/// the platform writes them for that mode, so settings the user made by hand
/// refuse it before the running engine is touched. Every other transition,
/// to Off included, asks only to restore what an earlier run left. The
/// platform is the one the engine's own coordinator runs on.
#[tokio::test]
async fn a_mode_asks_for_the_proxy_settings_only_where_its_platform_writes_them() {
    use cfw_engine_api::EngineRuntimePlatform as Platform;
    for (platform, mode, takes_over) in [
        (Platform::MacOs, EngineMode::Off, false),
        (Platform::MacOs, EngineMode::LocalProxy, false),
        (Platform::MacOs, EngineMode::SystemProxy, true),
        (Platform::MacOs, EngineMode::Tunnel, false),
        // The tunnel's own network settings carry the proxy.
        (Platform::MacOs, EngineMode::TunnelSystemProxy, false),
        (Platform::Windows, EngineMode::Off, false),
        (Platform::Windows, EngineMode::LocalProxy, false),
        (Platform::Windows, EngineMode::SystemProxy, true),
        (Platform::Windows, EngineMode::Tunnel, false),
        (Platform::Windows, EngineMode::TunnelSystemProxy, true),
    ] {
        let bridge = Arc::new(RestorationRightsBridge::default());
        let mut backend = EndpointRetryBackend::new(0);
        backend.platform = platform;
        let engine = crate::engine::ManagedEngine {
            coordinator: endpoint_retry_coordinator(Arc::new(backend)),
            ..engine_with_rights_bridge(bridge.clone())
        };
        assert_eq!(
            engine.mode_authorization().authorize(mode).await,
            Ok(()),
            "{platform:?} {mode:?}"
        );
        assert_eq!(bridge.requests(), [!takes_over], "{platform:?} {mode:?}");
    }
}

/// "Recover background services" asks macOS for the rights to restore settings
/// alone, which shows no prompt when none are left, and runs the recovery once
/// they are granted.
#[tokio::test]
async fn background_recovery_asks_only_for_restoration_rights_then_recovers() {
    let bridge = Arc::new(RestorationRightsBridge::default());
    let engine = engine_with_rights_bridge(bridge.clone());
    let recoveries = Arc::new(AtomicUsize::new(0));
    let recovered = recoveries.clone();
    assert_eq!(
        engine
            .recover_with_restoration_rights(async move {
                recovered.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await,
        Ok(())
    );
    assert_eq!(bridge.requests(), vec![true]);
    assert_eq!(recoveries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_service_fault_before_the_restoration_leaves_the_recovery_to_repair_it() {
    use cfw_engine_api::{BackendError, BackendErrorKind as Code};
    let requests = Arc::new(Mutex::new(Vec::new()));
    let fault = || {
        restoration_answer(
            &requests,
            Err(BackendError::new(
                Code::Unavailable,
                "ProxyAgent connection-retired",
            )),
        )
    };
    assert_eq!(
        crate::engine::recover_after_settings_restoration(fault(), async { Ok(()) }).await,
        Ok(())
    );
    let failed = crate::engine::recover_after_settings_restoration(fault(), async {
        Err("the services are not registered".to_owned())
    })
    .await
    .expect_err("a failed recovery must report its cause");
    assert!(
        failed.starts_with("the services are not registered; "),
        "{failed}"
    );
    assert!(
        failed.contains("Unavailable: ProxyAgent connection-retired"),
        "{failed}"
    );
}

#[test]
#[cfg(target_os = "macos")]
fn system_proxy_authorization_outcomes_tell_the_user_what_to_do() {
    use cfw_engine_api::BackendErrorKind as Code;
    let timed_out = crate::engine::authorization_failure_message(
        Code::Timeout,
        "The native operation timed out.",
    );
    assert!(timed_out.contains("did not get an answer"), "{timed_out}");
    assert!(
        timed_out.contains("Turn System Proxy on again"),
        "{timed_out}"
    );
    for code in [Code::ApprovalDenied, Code::PermissionDenied] {
        let denied = crate::engine::authorization_failure_message(code, "denied");
        assert!(denied.contains("cancelled or denied"), "{denied}");
        assert!(denied.contains("Turn System Proxy on again"), "{denied}");
    }
    assert_eq!(
        crate::engine::authorization_failure_message(
            Code::Unavailable,
            "signed macOS Host Bridge is not linked"
        ),
        "System Proxy authorization failed: Unavailable: signed macOS Host Bridge is not linked"
    );
}

#[test]
#[cfg(windows)]
fn system_proxy_authorization_outcomes_preserve_windows_failure_and_recovery_guidance() {
    use cfw_engine_api::BackendErrorKind as Code;
    for (code, detail) in [
        (Code::Timeout, "The native operation timed out"),
        (Code::ApprovalDenied, "denied"),
        (Code::PermissionDenied, "denied"),
        (
            Code::Unavailable,
            "installed Windows runtime is unavailable",
        ),
    ] {
        let message = crate::engine::authorization_failure_message(code, detail);
        assert_eq!(
            message,
            format!(
                "System Proxy authorization failed: {code:?}: {detail}. Check Windows proxy policy and the user session before trying again."
            )
        );
    }
}

#[test]
fn service_approval_is_specific_to_the_offered_macos_service() {
    use crate::engine::preparation::RequiredServiceApproval;
    use cfw_engine_api::{BackendErrorKind as Kind, EngineRuntimePlatform as Platform};

    for (kind, wire) in [
        (Kind::ProxyAgentApprovalRequired, "proxy_agent"),
        (Kind::GlobalAuthorityApprovalRequired, "global_authority"),
    ] {
        let approval = RequiredServiceApproval::for_recovery(Platform::MacOs, Some(kind)).unwrap();
        assert_eq!(serde_json::to_value(approval).unwrap(), wire);
        assert_eq!(
            RequiredServiceApproval::for_recovery(Platform::Windows, Some(kind)),
            None
        );
    }
    for kind in [
        None,
        Some(Kind::Timeout),
        Some(Kind::CleanupUnproven),
        Some(Kind::PermissionDenied),
    ] {
        assert_eq!(
            RequiredServiceApproval::for_recovery(Platform::MacOs, kind),
            None
        );
    }
}
