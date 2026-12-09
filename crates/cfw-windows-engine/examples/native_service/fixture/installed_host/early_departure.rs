//! A Desktop that exits or is ended while it connects closes the service pipe
//! before the installed service accepts it. With the Desktop listener held at
//! its connection limit, the service has a fresh listening instance that it has
//! not yet connected; this client opens that instance, closes it at once and
//! then frees the limit. The service must keep its endpoint.
use super::*;

/// Above the service's per-role connection limit, so a listener that never
/// stalls is reported instead of looping.
const MOST_HELD: usize = 64;
/// The service keeps an idle connection for 15 s and retries a full listener
/// every 100 ms. An open that stays busy this long has met the limit, not a
/// replacement instance that is still being created.
const STALL: Duration = Duration::from_secs(2);

/// One connection, or None once every open stayed busy until the deadline.
pub(super) fn open(deadline: Instant) -> Result<Option<LocalServicePipe>> {
    loop {
        match LocalServicePipe::open(SERVICE_NAME, ServiceClientRole::Desktop) {
            Ok(pipe) => return Ok(Some(pipe)),
            Err(ServicePeerError::Native { source, .. })
                if source.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) =>
            {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

pub(in super::super) fn depart_early() -> Result<()> {
    if std::env::var("CFW_NATIVE_SERVICE_MUTATION_TESTS").as_deref() != Ok("1") {
        return Err("installed early departure requires disposable CI opt-in".into());
    }
    // Each accepted connection stays idle and holds one of the listener's
    // slots. The last open that succeeds reaches the fresh instance that the
    // full listener has not started to connect.
    let mut held = Vec::new();
    while let Some(pipe) = open(Instant::now() + STALL)? {
        held.push(pipe);
        if held.len() > MOST_HELD {
            return Err("installed Desktop listener never reached its connection limit".into());
        }
    }
    let unaccepted = held
        .pop()
        .ok_or("installed Desktop listener accepted no connection")?;
    drop(unaccepted);
    let accepted = held.len();
    drop(held);
    let reopened = open(Instant::now() + LIMIT)
        .map_err(|error| format!("installed service endpoint after an early departure: {error}"))?
        .ok_or("installed service endpoint stayed busy after an early departure")?;
    drop(reopened);
    println!(
        "{}",
        serde_json::json!({"accepted_at_limit":accepted,"early_departure":true,"endpoint_kept":true})
    );
    Ok(())
}
