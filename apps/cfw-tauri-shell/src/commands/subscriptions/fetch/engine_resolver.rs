//! A download's lookups answered by the running engine's own resolver.

use std::error::Error as StdError;
use std::net::SocketAddr;

use cfw_controller::{AddressRecord, ControllerClient, ControllerError};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use super::SubscriptionResolutionError;
use crate::engine::{RuntimeControllerAccess, RuntimeControllerError};

/// Asks the engine for a name's A and AAAA records through the controller of
/// the runtime that the download's route was chosen for. Both must succeed.
/// The answers then pass the same public-address check as the system
/// resolver's.
#[derive(Debug)]
pub(in crate::commands::subscriptions) struct EngineSubscriptionDnsResolver {
    runtime: RuntimeControllerAccess,
}

impl EngineSubscriptionDnsResolver {
    pub(in crate::commands::subscriptions) fn new(runtime: RuntimeControllerAccess) -> Self {
        Self { runtime }
    }

    /// The runtime's controller, checked again for each lookup: a download
    /// goes on after its route was chosen, and no lookup, which carries the
    /// controller's secret, is sent once that runtime has stopped.
    fn controller(&self) -> Result<ControllerClient, SubscriptionResolutionError> {
        let access = self.runtime.current().map_err(|error| match error {
            RuntimeControllerError::NotBound => SubscriptionResolutionError::EngineChanged,
            RuntimeControllerError::EndpointStateUnreadable => {
                SubscriptionResolutionError::EngineQueryFailed
            }
        })?;
        crate::commands::controller::client_for_endpoint(access.client_endpoint())
            .map_err(|_| SubscriptionResolutionError::EngineQueryFailed)
    }

    /// Asks `controller` for `host`'s A and AAAA records. Both must succeed.
    pub(in crate::commands::subscriptions) async fn addresses(
        controller: ControllerClient,
        host: &str,
    ) -> Result<Addrs, Box<dyn StdError + Send + Sync>> {
        let (ipv4, ipv6) = tokio::join!(
            controller.lookup(host, AddressRecord::A),
            controller.lookup(host, AddressRecord::Aaaa),
        );
        let addresses = ipv4
            .and_then(|mut addresses| {
                addresses.extend(ipv6?);
                Ok(addresses)
            })
            .map_err(|error| resolution_error(&error))?;
        Ok(Box::new(
            addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, 0)),
        ) as Addrs)
    }
}

impl Resolve for EngineSubscriptionDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let controller = self.controller();
        Box::pin(async move { Self::addresses(controller?, name.as_str()).await })
    }
}

/// A failure response code is the name's own failure. Any other error means
/// the engine could not be asked, or answered with something unreadable.
fn resolution_error(error: &ControllerError) -> SubscriptionResolutionError {
    match error {
        ControllerError::DnsResponseCode { .. } => SubscriptionResolutionError::LookupFailed,
        _ => SubscriptionResolutionError::EngineQueryFailed,
    }
}
