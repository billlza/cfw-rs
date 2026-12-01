//! Which way a download leaves this process, and which DNS answers it may
//! connect to, as the engine's state decides when the download starts.

use std::net::IpAddr;

use cfw_engine_api::EngineState;

/// How a subscription or provider download reaches its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) struct SubscriptionRoute {
    pub(in crate::commands) transport: SubscriptionTransport,
    pub(in crate::commands) answers: SubscriptionAnswers,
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

/// The DNS answers a download may connect to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum SubscriptionAnswers {
    /// Globally reachable addresses only.
    Public,
    /// Globally reachable addresses and the engine's fake-IP pools
    /// ([`cfw_singbox_config::is_fake_ip_pool_address`]).
    ///
    /// While one of the engine's tunnels runs, the engine answers this
    /// process's lookups, and for a profile with fake-IP DNS it answers from
    /// those pools: refusing them stops every download in a Tunnel mode. The
    /// engine maps a pool address back to the name it answered for and routes
    /// the connection by that name, as it does for every application, so the
    /// real address is not checked here. The download stays HTTPS-only with
    /// certificate verification: a name that leads to a host-local service
    /// gets a TLS handshake that fails, never content.
    PublicOrTunnelFakeIp,
}

impl SubscriptionAnswers {
    /// The fake-IP pools count only while one of the engine's tunnels runs.
    pub(in crate::commands) fn for_state(state: &EngineState) -> Self {
        if state.active_mode().tunnel_enabled() {
            Self::PublicOrTunnelFakeIp
        } else {
            Self::Public
        }
    }

    pub(super) fn admit(self, address: IpAddr) -> bool {
        super::is_public_ip(address)
            || (self == Self::PublicOrTunnelFakeIp
                && cfw_singbox_config::is_fake_ip_pool_address(address))
    }
}

impl SubscriptionRoute {
    /// The route for the engine as it is now. Transport and answers come from
    /// one snapshot.
    pub(in crate::commands) fn for_engine(
        engine: &crate::engine::ManagedEngine,
    ) -> Result<Self, String> {
        let snapshot = engine.coordinator.snapshot();
        let transport = match snapshot.state {
            EngineState::LocalProxyActive { .. }
            | EngineState::ProxyActive { .. }
            | EngineState::TunnelSystemProxyActive { .. } => {
                let identity = crate::commands::controller::running_runtime_identity(
                    engine.coordinator.runtime_platform(),
                    &snapshot,
                )
                .map_err(|_| "subscription download cannot bind an inconsistent active engine")?;
                let access = engine.active_controller_access(
                    identity.context.generation,
                    &identity.config_digest,
                )?;
                SubscriptionTransport::LocalProxy(access.settings().mixed_port)
            }
            // Pure TUN captures the ordinary socket. Off/failed configurations
            // can still download repairs without starting a network owner.
            _ => SubscriptionTransport::Direct,
        };
        Ok(Self {
            transport,
            answers: SubscriptionAnswers::for_state(&snapshot.state),
        })
    }
}
