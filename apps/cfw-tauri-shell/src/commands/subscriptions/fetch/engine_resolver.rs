//! A download's lookups answered by the running engine's own resolver.

use std::error::Error as StdError;
use std::net::SocketAddr;

use cfw_controller::{AddressRecord, ControllerClient, ControllerError};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use super::SubscriptionResolutionError;

/// Asks the engine for a name's A and AAAA records through its controller.
/// Both must succeed. The answers then pass the same public-address check as
/// the system resolver's.
#[derive(Debug)]
pub(in crate::commands::subscriptions) struct EngineSubscriptionDnsResolver {
    controller: ControllerClient,
}

impl EngineSubscriptionDnsResolver {
    pub(in crate::commands::subscriptions) fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl Resolve for EngineSubscriptionDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let controller = self.controller.clone();
        Box::pin(async move {
            let host = name.as_str();
            let (ipv4, ipv6) = tokio::join!(
                controller.lookup(host, AddressRecord::A),
                controller.lookup(host, AddressRecord::Aaaa),
            );
            let addresses = ipv4
                .and_then(|mut addresses| {
                    addresses.extend(ipv6?);
                    Ok(addresses)
                })
                .map_err(|error| {
                    Box::new(resolution_error(&error)) as Box<dyn StdError + Send + Sync>
                })?;
            Ok(Box::new(
                addresses
                    .into_iter()
                    .map(|address| SocketAddr::new(address, 0)),
            ) as Addrs)
        })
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
