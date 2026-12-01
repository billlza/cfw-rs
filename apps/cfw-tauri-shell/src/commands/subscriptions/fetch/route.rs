//! Which way a download leaves this process and who answers its DNS lookups,
//! as the engine's state decides when the download starts.

use cfw_controller::ControllerClient;
use cfw_engine_api::EngineState;

/// How a subscription or provider download reaches its server.
#[derive(Clone, Debug)]
pub(in crate::commands) struct SubscriptionRoute {
    pub(in crate::commands) transport: SubscriptionTransport,
    pub(in crate::commands) resolver: SubscriptionResolver,
}

/// The socket a download uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum SubscriptionTransport {
    /// The ordinary socket. A running pure tunnel captures it.
    Direct,
    /// The running engine's own mixed listener on loopback, asked for the
    /// numeric address the resolver checked.
    LocalProxy(u16),
}

/// Who answers a download's DNS lookups. Whoever answers, every address must
/// be globally reachable before the download connects to it.
#[derive(Clone, Debug)]
pub(in crate::commands) enum SubscriptionResolver {
    /// The operating system's resolver.
    System,
    /// The running engine's own resolver, asked through its controller.
    ///
    /// While a tunnel runs, the engine also answers this process's system
    /// lookups, and for a profile with fake-IP DNS it answers them from its
    /// fake-IP pools, which tell nothing about the server behind a name. The
    /// engine gives fake addresses only to lookups that arrive through the
    /// tunnel; asked through its controller, it gives the real ones.
    Engine(ControllerClient),
}

/// What a download takes from the engine in one state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EngineUse {
    /// The engine's mixed listener carries the download.
    mixed_listener: bool,
    /// The engine's resolver answers the download's lookups.
    resolver: bool,
}

impl EngineUse {
    fn for_state(state: &EngineState) -> Self {
        Self {
            mixed_listener: matches!(
                state,
                EngineState::LocalProxyActive { .. }
                    | EngineState::ProxyActive { .. }
                    | EngineState::TunnelSystemProxyActive { .. }
            ),
            resolver: state.active_mode().tunnel_enabled(),
        }
    }
}

impl SubscriptionRoute {
    /// The route for the engine as it is now: transport and resolver come from
    /// one snapshot and the controller access bound to it.
    pub(in crate::commands) fn for_engine(
        engine: &crate::engine::ManagedEngine,
    ) -> Result<Self, String> {
        let snapshot = engine.coordinator.snapshot();
        let uses = EngineUse::for_state(&snapshot.state);
        if !uses.mixed_listener && !uses.resolver {
            // Off/failed configurations can still download repairs without
            // starting a network owner.
            return Ok(Self {
                transport: SubscriptionTransport::Direct,
                resolver: SubscriptionResolver::System,
            });
        }
        let identity = crate::commands::controller::running_runtime_identity(
            engine.coordinator.runtime_platform(),
            &snapshot,
        )
        .map_err(|_| "subscription download cannot bind an inconsistent active engine")?;
        let access = engine
            .active_controller_access(identity.context.generation, &identity.config_digest)?;
        let transport = if uses.mixed_listener {
            SubscriptionTransport::LocalProxy(access.settings().mixed_port)
        } else {
            // Pure TUN captures the ordinary socket.
            SubscriptionTransport::Direct
        };
        let resolver = if uses.resolver {
            SubscriptionResolver::Engine(
                crate::commands::controller::client_for_endpoint(access.client_endpoint())
                    .map_err(|error| error.to_ipc())?,
            )
        } else {
            SubscriptionResolver::System
        };
        Ok(Self {
            transport,
            resolver,
        })
    }
}

#[cfg(test)]
mod tests;
