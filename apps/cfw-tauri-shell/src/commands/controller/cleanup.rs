//! Automatic cleanup is a single-use continuation of a confirmed dashboard
//! change. Timestamps cannot identify the outbound used during a switch.
//! Use the controller's recorded route, including for overlapping connections.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use cfw_controller::{ConnectionsSnapshot, ControllerClient, RouteTarget};
use futures_util::{TryStreamExt, stream};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::{
    AppHandle, LiveStreams, ManagedEngine, RouteChange, StreamBinding, StreamKind, ipc_error,
    streams,
};

mod routes;
use routes::RetiredRoutes;

#[cfg(test)]
mod tests;

// The UI invokes cleanup immediately after the mutation completes. Do not
// authorize a delayed callback after navigation or a later intent.
const RECEIPT_LIFETIME: Duration = Duration::from_secs(30);
const STALE: &str = "The route or connection stream changed. Previous connections were left open.";

#[derive(Default)]
pub(super) struct CleanupSlot {
    revision: u64,
    last_key: i128,
    pending: Option<Pending>,
}

struct Pending {
    key: i128,
    issued: Instant,
    target: RouteTarget,
}

impl CleanupSlot {
    fn register(&mut self, reply: &mut RouteChange) -> Result<(), String> {
        let target = reply.target.take();
        if let Some(key) = &mut reply.close_before_ns {
            // Preserve the existing decimal IPC field. Even a coarse or
            // rewound wall clock must never reissue a key on this stream.
            let stamp = key.parse::<i128>().map_err(|_| "Invalid route receipt")?;
            self.last_key = stamp.max(
                self.last_key
                    .checked_add(1)
                    .ok_or("Route receipt exhausted")?,
            );
            *key = self.last_key.to_string();
        }
        if reply.revision >= self.revision {
            self.revision = reply.revision;
            self.pending = target.map(|target| Pending {
                key: self.last_key,
                issued: Instant::now(),
                target,
            });
        }
        Ok(())
    }

    fn take(&mut self, key: &str, revision: u64) -> Result<RouteTarget, String> {
        if revision != self.revision
            || self
                .pending
                .as_ref()
                .is_none_or(|p| key != p.key.to_string())
        {
            return Err(STALE.into());
        }
        let pending = self.pending.take().ok_or(STALE)?;
        if pending.issued.elapsed() > RECEIPT_LIFETIME {
            return Err(STALE.into());
        }
        Ok(pending.target)
    }
}

impl LiveStreams {
    /// Bind only to the connections stream that spanned the whole mutation.
    /// Tray actions do not create dashboard cleanup permissions.
    pub(crate) async fn dashboard_route(
        &self,
        change: impl Future<Output = Result<RouteChange, String>>,
    ) -> Result<RouteChange, String> {
        let slot = self.slot(StreamKind::Connections);
        let original = streams::lock_stream_slot(slot)?.binding().cloned();
        let mut reply = change.await?;
        if let Some(original) = original {
            let mut slot = streams::lock_stream_slot(slot)?;
            if slot.binding() == Some(&original) {
                slot.cleanup.register(&mut reply)?;
            }
        }
        Ok(reply)
    }

    fn take_cleanup(
        &self,
        expected: &StreamBinding,
        key: &str,
        revision: u64,
    ) -> Result<RouteTarget, String> {
        let mut slot = streams::lock_stream_slot(self.slot(StreamKind::Connections))?;
        if slot.binding() != Some(expected) {
            return Err(STALE.into());
        }
        slot.cleanup.take(key, revision)
    }
}

pub(crate) async fn close_previous_connections(
    app: &AppHandle,
    expected: StreamBinding,
    before_ns: String,
) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(10), async {
        // Serialize against all node, mode and runtime replacements. An older
        // receipt cannot clean up a route restored by a newer A -> B -> A.
        let engine = app.state::<ManagedEngine>();
        let (_, lease) = engine
            .begin_runtime_preserving_change()
            .await
            .map_err(|e| e.to_string())?;
        let target =
            app.state::<LiveStreams>()
                .take_cleanup(&expected, &before_ns, lease.revision())?;
        let result = close_retired(|| streams::for_close(app, &expected), &target).await;
        drop(lease);
        result
    })
    .await
    .map_err(|_| "Connection cleanup timed out. Some previous connections may remain open.")?
}

fn previous_ids(
    snapshot: ConnectionsSnapshot,
    routes: &RetiredRoutes,
) -> Result<Vec<Uuid>, String> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for connection in snapshot.connections {
        let id = Uuid::try_parse(&connection.id)
            .ok()
            .filter(|id| !id.is_nil() && seen.insert(*id))
            .ok_or("Missing, invalid or duplicate connection identity")?;
        // Retain snapshot integrity checks. No clock comparison authorizes a DELETE.
        OffsetDateTime::parse(&connection.start, &Rfc3339)
            .map_err(|_| "Unknown connection start time")?;
        if routes.contains(&connection)? {
            ids.push(id);
        }
    }
    Ok(ids)
}

async fn close_retired(
    current: impl Fn() -> Result<ControllerClient, String>,
    target: &RouteTarget,
) -> Result<(), String> {
    let snapshot = current()?.connections().await.map_err(ipc_error)?;
    // A later switch cannot add IDs to the plan. Recheck the live target
    // after enumerating candidates and before issuing any DELETE.
    let routes = RetiredRoutes::read(&current()?, target).await?;
    let ids = previous_ids(snapshot, &routes)?;
    stream::iter(ids.into_iter().map(Ok))
        .try_for_each_concurrent(8, |id| {
            let client = current();
            async move {
                client?
                    .close_connection(&id.to_string())
                    .await
                    .map_err(ipc_error)
            }
        })
        .await
}
