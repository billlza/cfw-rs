//! What a download takes from the engine in each state.

use cfw_engine_api::{EngineCommandContext, EngineMode, EngineOwner, EngineState, RuntimeIdentity};

use super::*;

fn runtime() -> RuntimeIdentity {
    RuntimeIdentity {
        owner: EngineOwner::PacketTunnelSystemExtension,
        context: EngineCommandContext {
            installation_id: "installation".to_owned(),
            config_epoch: 1,
            generation: 7,
        },
        config_digest: "digest".to_owned(),
        ready: true,
    }
}

#[test]
fn downloads_require_proven_off_or_the_requested_active_mode() {
    let states = [
        EngineState::Off,
        EngineState::LocalProxyStarting { generation: 7 },
        EngineState::ProxyStarting { generation: 7 },
        EngineState::ProxyActive { runtime: runtime() },
        EngineState::LocalProxyActive { runtime: runtime() },
        EngineState::LocalProxyStopping { generation: 7 },
        EngineState::ProxyStopping { generation: 7 },
        EngineState::TunnelInstalling { generation: 7 },
        EngineState::AwaitingApproval { generation: 7 },
        EngineState::TunnelStarting { generation: 7 },
        EngineState::TunnelActive { runtime: runtime() },
        EngineState::TunnelSystemProxyActive { runtime: runtime() },
        EngineState::TunnelStopping { generation: 7 },
        EngineState::Failed {
            generation: 7,
            target: EngineMode::Tunnel,
            error: "failed".to_owned(),
            recheck_pending: true,
        },
    ];
    for state in states {
        let active = state.active_mode();
        let expected = match state {
            EngineState::Off => Some(EngineMode::Off),
            EngineState::LocalProxyActive { .. }
            | EngineState::ProxyActive { .. }
            | EngineState::TunnelActive { .. }
            | EngineState::TunnelSystemProxyActive { .. } => Some(active),
            _ => None,
        };
        let mut snapshot = EngineSnapshot {
            desired_mode: active,
            state,
            ..Default::default()
        };
        assert_eq!(download_mode(&snapshot), expected);
        snapshot.desired_mode = if active == EngineMode::Tunnel {
            EngineMode::Off
        } else {
            EngineMode::Tunnel
        };
        assert_eq!(download_mode(&snapshot), None);
    }
}

#[tokio::test]
async fn unconfirmed_stop_refuses_subscription_routing() {
    use crate::engine::tests::{RestorationRightsBridge, engine_whose_off_cannot_be_proven};
    use cfw_singbox_config::ValidatedSingBoxProfile;
    let engine =
        engine_whose_off_cannot_be_proven(std::sync::Arc::new(RestorationRightsBridge::default()));
    let profile = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    for mode in [EngineMode::SystemProxy, EngineMode::Off] {
        let result = engine
            .coordinator
            .set_mode(
                mode,
                profile.into(),
                ValidatedSingBoxProfile::direct(),
                engine.engine_settings().unwrap(),
            )
            .await;
        assert_eq!(result.is_ok(), mode == EngineMode::SystemProxy);
    }
    assert!(matches!(
        engine.coordinator.snapshot().state,
        EngineState::Failed { .. }
    ));
    assert!(
        SubscriptionRoute::for_engine(&engine).is_err(),
        "uncertain engine allowed a subscription route"
    );
}

#[tokio::test]
async fn a_stale_off_route_never_polls_the_request_and_cannot_be_reused_after_off_returns() {
    let (sender, changes) = watch::channel(EngineSnapshot::default());
    let route = SubscriptionRoute {
        changes,
        transport: SubscriptionTransport::Direct,
        resolver: SubscriptionResolver::System,
    };
    assert_eq!(route.while_current(async { Ok(7) }).await, Ok(7));
    let starting = EngineSnapshot {
        desired_mode: EngineMode::Tunnel,
        state: EngineState::TunnelStarting { generation: 1 },
        ..Default::default()
    };
    sender.send_replace(starting);
    sender.send_replace(EngineSnapshot::default());
    let result: Result<(), String> = route
        .while_current(async { panic!("stale route started network work") })
        .await;
    assert_eq!(result.unwrap_err(), ROUTE_CHANGED);
}

#[tokio::test]
async fn an_engine_change_cancels_in_flight_work_and_all_sibling_provider_routes() {
    let (sender, changes) = watch::channel(EngineSnapshot::default());
    let route = SubscriptionRoute {
        changes,
        transport: SubscriptionTransport::Direct,
        resolver: SubscriptionResolver::System,
    };
    let sibling = route.clone();
    let (started, running) = tokio::sync::oneshot::channel();
    let (finished, dropped) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(async move {
        route
            .while_current(async move {
                started.send(()).unwrap();
                let _held_during_io = finished;
                std::future::pending::<Result<(), String>>().await
            })
            .await
    });
    running.await.unwrap();
    sender.send_replace(EngineSnapshot {
        desired_mode: EngineMode::Tunnel,
        ..Default::default()
    });
    assert_eq!(worker.await.unwrap().unwrap_err(), ROUTE_CHANGED);
    assert!(dropped.await.is_err());
    assert!(!sibling.is_current());
}

#[test]
fn a_transition_during_controller_binding_defers_the_download_without_a_failure_cooldown() {
    let (sender, changes) = watch::channel(EngineSnapshot::default());
    let stable_error = "controller binding is unreadable".to_owned();
    let result = SubscriptionRoute::observe(changes.clone(), |_| Err(stable_error.clone()));
    assert_eq!(result.unwrap_err(), stable_error);
    let result = SubscriptionRoute::observe(changes, |_| {
        sender.send_replace(EngineSnapshot {
            desired_mode: EngineMode::Tunnel,
            ..Default::default()
        });
        Err("the previous controller is no longer bound".into())
    });
    assert!(result.unwrap().is_none());
}
