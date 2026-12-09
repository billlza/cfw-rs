//! What a download takes from the engine in each state.

use cfw_engine_api::{EngineCommandContext, EngineMode, EngineOwner, RuntimeIdentity};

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
fn only_a_running_tunnel_resolves_through_the_engine() {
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
        // Exhaustive on purpose: a new state must decide whether a download
        // goes through the engine's listener and whose resolver answers it.
        let (mixed_listener, resolver) = match &state {
            EngineState::LocalProxyActive { .. } | EngineState::ProxyActive { .. } => (true, false),
            EngineState::TunnelActive { .. } => (false, true),
            EngineState::TunnelSystemProxyActive { .. } => (true, true),
            EngineState::Off
            | EngineState::LocalProxyStarting { .. }
            | EngineState::ProxyStarting { .. }
            | EngineState::LocalProxyStopping { .. }
            | EngineState::ProxyStopping { .. }
            | EngineState::TunnelInstalling { .. }
            | EngineState::AwaitingApproval { .. }
            | EngineState::TunnelStarting { .. }
            | EngineState::TunnelStopping { .. }
            | EngineState::Failed { .. } => (false, false),
        };
        assert_eq!(
            EngineUse::for_state(&state),
            EngineUse {
                mixed_listener,
                resolver
            },
            "{state:?}"
        );
    }
}
