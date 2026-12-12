//! Which way a download leaves this process and who answers its DNS lookups,
//! as the engine's state decides when the download starts.

use cfw_engine_api::{EngineMode, EngineSnapshot};
use std::future::Future;
use tokio::sync::watch;

use crate::engine::RuntimeControllerAccess;

/// How a subscription or provider download reaches its server.
#[derive(Clone, Debug)]
pub(in crate::commands) struct SubscriptionRoute {
    changes: watch::Receiver<EngineSnapshot>,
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
    /// The running engine's own resolver, asked through the controller of
    /// the runtime that the route was chosen for, and only while that
    /// runtime runs.
    ///
    /// While a tunnel runs, the engine also answers this process's system
    /// lookups, and for a profile with fake-IP DNS it answers them from its
    /// fake-IP pools, which tell nothing about the server behind a name. The
    /// engine gives fake addresses only to lookups that arrive through the
    /// tunnel; asked through its controller, it gives the real ones.
    Engine(RuntimeControllerAccess),
}

const ROUTE_CHANGED: &str = "subscription download stopped because the engine route changed";

/// A failed or transitional state can still own sockets or a tunnel.
fn download_mode(snapshot: &EngineSnapshot) -> Option<EngineMode> {
    if crate::engine::engine_snapshot_is_off(snapshot) {
        return Some(EngineMode::Off);
    }
    let mode = snapshot.state.active_mode();
    (mode != EngineMode::Off && mode == snapshot.desired_mode).then_some(mode)
}

impl SubscriptionRoute {
    pub(in crate::commands) fn for_engine(
        engine: &crate::engine::ManagedEngine,
    ) -> Result<Self, String> {
        Self::when_ready(engine)?.ok_or_else(|| "Wait for the engine to finish changing mode or recover it before downloading a subscription.".to_owned())
    }

    pub(in crate::commands) fn when_ready(
        engine: &crate::engine::ManagedEngine,
    ) -> Result<Option<Self>, String> {
        Self::observe(engine.coordinator.subscribe(), |snapshot| {
            let Some(mode) = download_mode(snapshot) else {
                return Ok(None);
            };
            if mode == EngineMode::Off {
                return Ok(Some((
                    SubscriptionTransport::Direct,
                    SubscriptionResolver::System,
                )));
            }
            let identity = crate::commands::controller::running_runtime_identity(
                engine.coordinator.runtime_platform(),
                snapshot,
            )
            .map_err(|_| "subscription download cannot bind an inconsistent active engine")?;
            let runtime = engine.runtime_controller_access(identity);
            let access = runtime.current().map_err(|error| error.to_string())?;
            let transport = if mode != EngineMode::Tunnel {
                SubscriptionTransport::LocalProxy(access.settings().mixed_port)
            } else {
                // Pure TUN captures the ordinary socket.
                SubscriptionTransport::Direct
            };
            let resolver = if mode.tunnel_enabled() {
                SubscriptionResolver::Engine(runtime)
            } else {
                SubscriptionResolver::System
            };
            Ok(Some((transport, resolver)))
        })
    }

    fn observe(
        mut changes: watch::Receiver<EngineSnapshot>,
        select: impl FnOnce(
            &EngineSnapshot,
        )
            -> Result<Option<(SubscriptionTransport, SubscriptionResolver)>, String>,
    ) -> Result<Option<Self>, String> {
        // Release the watch lock before looking up the controller. A completed
        // transition can invalidate even a binding error during this lookup.
        let snapshot = changes.borrow_and_update().clone();
        let selected = select(&snapshot);
        if changes
            .has_changed()
            .map_err(|_| "the engine stopped reporting its state")?
        {
            return Ok(None);
        }
        Ok(selected?.map(|(transport, resolver)| Self {
            changes,
            transport,
            resolver,
        }))
    }

    pub(in crate::commands) fn is_current(&self) -> bool {
        matches!(self.changes.has_changed(), Ok(false))
    }

    /// A notification invalidates this choice even if the network later
    /// returns to the same mode. Drop all pending network I/O on that edge.
    pub(super) async fn while_current<T>(
        &self,
        request: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        let mut changes = self.changes.clone();
        tokio::select! {
            biased;
            _ = changes.changed() => Err(ROUTE_CHANGED.into()),
            result = request => {
                if self.is_current() { result } else { Err(ROUTE_CHANGED.into()) }
            }
        }
    }
}

#[cfg(test)]
mod tests;
