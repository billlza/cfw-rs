//! Automatic cleanup after a confirmed node or mode change.
//! The dashboard frame can predate the change. Conversely, DELETE /connections
//! also closes new traffic and resets the engine network. Take a fresh snapshot
//! and use only the pinned engine's per-connection UUIDs and creation times.
use std::collections::HashSet;
use std::time::Duration;

use cfw_controller::{ConnectionsSnapshot, ControllerClient};
use futures_util::{TryStreamExt, stream};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::{AppHandle, StreamBinding, ipc_error, streams};

pub(crate) async fn close_previous_connections(
    app: &AppHandle,
    expected: StreamBinding,
    before_ns: String,
) -> Result<(), String> {
    let cutoff = before_ns
        .parse::<i128>()
        .ok()
        .filter(|n| (1..=OffsetDateTime::now_utc().unix_timestamp_nanos()).contains(n))
        .ok_or("Invalid connection cleanup time")?;
    tokio::time::timeout(
        Duration::from_secs(10),
        close_older(|| streams::for_close(app, &expected), cutoff),
    )
    .await
    .map_err(|_| "Connection cleanup timed out. Some previous connections may remain open.")?
}

fn previous_ids(snapshot: ConnectionsSnapshot, cutoff: i128) -> Result<Vec<Uuid>, String> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for connection in snapshot.connections {
        let id = Uuid::try_parse(&connection.id)
            .ok()
            .filter(|id| !id.is_nil() && seen.insert(*id))
            .ok_or("Missing, invalid or duplicate connection identity")?;
        let start = OffsetDateTime::parse(&connection.start, &Rfc3339)
            .map_err(|_| "Unknown connection start time")?;
        if start.unix_timestamp_nanos() < cutoff {
            ids.push(id);
        }
    }
    Ok(ids)
}

async fn close_older(
    current: impl Fn() -> Result<ControllerClient, String>,
    cutoff: i128,
) -> Result<(), String> {
    let snapshot = current()?.connections().await.map_err(ipc_error)?;
    let ids = previous_ids(snapshot, cutoff)?;
    stream::iter(ids.into_iter().map(Ok))
        .try_for_each_concurrent(8, |id| {
            // Revalidate the original stream and runtime before each DELETE.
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

#[cfg(test)]
mod tests {
    use super::*;
    use cfw_controller::ControllerEndpoint;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    const OLD: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const NEW: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const AT: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const CUTOFF: i128 = 1_000_000_100;

    fn snapshot() -> ConnectionsSnapshot {
        serde_json::from_value(serde_json::json!({"connections":[
            {"id":NEW, "start":"1970-01-01T00:00:01.000000101Z"},
            {"id":AT, "start":"1970-01-01T00:00:01.0000001Z"},
            {"id":OLD, "start":"1970-01-01T01:00:01.000000099+01:00"}
        ]}))
        .unwrap()
    }

    #[test]
    fn ambiguous_snapshot_never_expands_cleanup() {
        let mut bad = snapshot();
        bad.connections[0].id = OLD.into();
        assert!(previous_ids(bad, CUTOFF).is_err());
        for value in ["", "..", "/", "00000000-0000-0000-0000-000000000000"] {
            let mut bad = snapshot();
            bad.connections[2].id = value.into();
            assert!(previous_ids(bad, CUTOFF).is_err());
        }
        let mut bad = snapshot();
        bad.connections[2].start.clear();
        assert!(previous_ids(bad, CUTOFF).is_err());
        assert_eq!(
            previous_ids(snapshot(), CUTOFF).unwrap(),
            [Uuid::try_parse(OLD).unwrap()]
        );
    }

    #[tokio::test]
    async fn cleanup_reads_current_connections_and_only_deletes_pre_write_ids() {
        for retire in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = super::super::client_for_endpoint(ControllerEndpoint::new(
                "127.0.0.1",
                listener.local_addr().unwrap().port(),
                None,
            ))
            .unwrap();
            let server = tokio::spawn(async move {
                let mut paths = vec!["GET /connections HTTP/1.1".to_owned()];
                if !retire {
                    paths.push(format!("DELETE /connections/{OLD} HTTP/1.1"));
                }
                for path in paths {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    socket.read_line(&mut line).await.unwrap();
                    assert_eq!(line.trim_end(), path);
                    loop {
                        line.clear();
                        assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let body = if path.starts_with("GET") {
                        serde_json::to_string(&snapshot()).unwrap()
                    } else {
                        String::new()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let calls = std::cell::Cell::new(0);
            let result = close_older(
                || {
                    calls.set(calls.get() + 1);
                    if retire && calls.get() > 1 {
                        return Err("stream retired".to_owned());
                    }
                    Ok(client.clone())
                },
                CUTOFF,
            )
            .await;
            assert_eq!(
                result,
                if retire {
                    Err("stream retired".into())
                } else {
                    Ok(())
                }
            );
            assert_eq!(calls.get(), 2);
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
