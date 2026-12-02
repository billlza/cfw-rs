use super::*;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

const BUSY: &str = "record store busy";

/// Keeps written records in memory. While a failure is set, every write fails
/// with it.
#[derive(Default)]
struct Store {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    failure: Mutex<Option<String>>,
    attempts: AtomicUsize,
}

impl RecordStore for Store {
    fn replace(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if let Some(failure) = self.failure.lock().unwrap().clone() {
            return Err(io::Error::other(failure).into());
        }
        self.files
            .lock()
            .unwrap()
            .insert(name.to_owned(), bytes.to_vec());
        Ok(())
    }
}

impl Store {
    fn fail_with(&self, failure: Option<&str>) {
        *self.failure.lock().unwrap() = failure.map(str::to_owned);
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    fn bytes(&self, stage: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(&file_name(stage)).cloned()
    }

    fn record(&self, stage: &str) -> Option<serde_json::Value> {
        self.bytes(stage)
            .map(|bytes| serde_json::from_slice(&bytes).unwrap())
    }
}

fn diagnostics() -> Diagnostics<Store> {
    Diagnostics::new(Store::default())
}

fn busy_deferral() -> String {
    format!("Windows runtime I/O: {BUSY}")
}

/// Closes on every exit, so a failed assertion ends the writer instead of
/// leaving the scope waiting for it.
struct CloseOnDrop<'a>(&'a Diagnostics<Store>);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn wait_until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "condition not reached in 10 s");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_noted_failure_is_written_as_its_stage_record() {
    let diagnostics = diagnostics();
    let noting = unix_ms().unwrap();
    diagnostics.note("connection", "pipe ended").unwrap();
    let noted = unix_ms().unwrap();
    diagnostics.close();
    diagnostics.persist().unwrap();
    let record = diagnostics.store.record("connection").unwrap();
    assert_eq!(record["stage"], "connection");
    assert_eq!(record["error"], "pipe ended");
    assert_eq!(record["process_id"], std::process::id());
    // The time of the failure, not of the write.
    let time = u128::from(record["unix_ms"].as_u64().unwrap());
    assert!(
        (noting..=noted).contains(&time),
        "{noting} <= {time} <= {noted}"
    );
    assert_eq!(record["deferred_attempts"], 0);
    assert!(record["deferral"].is_null());
}

#[test]
fn only_the_latest_unwritten_failure_of_each_stage_is_written() {
    let diagnostics = diagnostics();
    diagnostics.note("connection", "first").unwrap();
    diagnostics.note("connection", "second").unwrap();
    diagnostics.note("reply", "reply failed").unwrap();
    diagnostics.close();
    diagnostics.persist().unwrap();
    assert_eq!(diagnostics.store.attempts(), 2);
    assert_eq!(
        diagnostics.store.record("connection").unwrap()["error"],
        "second"
    );
    assert_eq!(
        diagnostics.store.record("reply").unwrap()["error"],
        "reply failed"
    );
}

#[test]
fn a_busy_store_defers_the_record_while_the_writer_keeps_running() {
    let diagnostics = diagnostics();
    diagnostics.store.fail_with(Some(BUSY));
    thread::scope(|scope| {
        let _close = CloseOnDrop(&diagnostics);
        let writer = scope.spawn(|| diagnostics.persist());
        diagnostics.note("connection", "pipe ended").unwrap();
        wait_until(|| diagnostics.store.attempts() >= 1);
        // The writer pauses and tries again instead of ending.
        assert!(!writer.is_finished());
        diagnostics.store.fail_with(None);
        wait_until(|| diagnostics.store.record("connection").is_some());
        diagnostics.close();
        writer.join().unwrap().unwrap();
    });
    let record = diagnostics.store.record("connection").unwrap();
    assert_eq!(record["error"], "pipe ended");
    assert!(record["deferred_attempts"].as_u64().unwrap() >= 1);
    assert_eq!(record["deferral"], busy_deferral());
}

#[test]
fn a_failure_noted_during_a_write_stays_pending() {
    let diagnostics = diagnostics();
    diagnostics.note("connection", "older").unwrap();
    let (batch, closing) = diagnostics.next_batch().unwrap().unwrap();
    assert!(!closing);
    diagnostics.note("connection", "newer").unwrap();
    assert!(diagnostics.write(batch).unwrap().is_none());
    assert_eq!(
        diagnostics.store.record("connection").unwrap()["error"],
        "older"
    );
    diagnostics.close();
    diagnostics.persist().unwrap();
    assert_eq!(
        diagnostics.store.record("connection").unwrap()["error"],
        "newer"
    );
}

#[test]
fn a_newer_failure_keeps_the_deferred_attempts_of_the_unwritten_one() {
    let diagnostics = diagnostics();
    diagnostics.note("connection", "older").unwrap();
    let (batch, _) = diagnostics.next_batch().unwrap().unwrap();
    diagnostics.store.fail_with(Some(BUSY));
    assert!(diagnostics.write(batch).unwrap().is_some());
    diagnostics.note("connection", "newer").unwrap();
    diagnostics.store.fail_with(None);
    diagnostics.close();
    diagnostics.persist().unwrap();
    let record = diagnostics.store.record("connection").unwrap();
    assert_eq!(record["error"], "newer");
    assert_eq!(record["deferred_attempts"], 1);
    assert_eq!(record["deferral"], busy_deferral());
}

#[test]
fn closing_with_a_busy_store_returns_why_a_record_is_unwritten() {
    let diagnostics = diagnostics();
    diagnostics.store.fail_with(Some(BUSY));
    diagnostics.note("supervision", "lease expired").unwrap();
    diagnostics.close();
    let error = diagnostics.persist().unwrap_err();
    assert_eq!(error.to_string(), busy_deferral());
    assert_eq!(diagnostics.store.attempts(), 1);
    assert!(diagnostics.store.record("supervision").is_none());
    // The record stays pending; another call makes one more attempt.
    diagnostics.store.fail_with(None);
    diagnostics.persist().unwrap();
    let record = diagnostics.store.record("supervision").unwrap();
    assert_eq!(record["error"], "lease expired");
    assert_eq!(record["deferred_attempts"], 1);
}

#[test]
fn a_failure_noted_after_close_is_refused() {
    let diagnostics = diagnostics();
    diagnostics.close();
    assert!(diagnostics.note("connection", "late").is_err());
    diagnostics.persist().unwrap();
    assert_eq!(diagnostics.store.attempts(), 0);
}

#[test]
fn the_final_record_is_written_at_once() {
    let diagnostics = diagnostics();
    diagnostics
        .record_now("service", "listener stopped")
        .unwrap();
    let record = diagnostics.store.record("service").unwrap();
    assert_eq!(record["error"], "listener stopped");
    assert_eq!(record["deferred_attempts"], 0);
    let long = "e".repeat(ERROR_CHARACTERS + 1);
    diagnostics.record_now("service", &long).unwrap();
    let record = diagnostics.store.record("service").unwrap();
    assert_eq!(record["error"], long[..ERROR_CHARACTERS]);
    diagnostics.store.fail_with(Some(BUSY));
    assert_eq!(
        diagnostics
            .record_now("service", "again")
            .unwrap_err()
            .to_string(),
        busy_deferral()
    );
}

#[test]
fn texts_are_bounded_so_the_largest_record_fits_its_file() {
    // Control characters take the longest JSON escape.
    let text = "\u{1}".repeat(ERROR_CHARACTERS + 100);
    let diagnostics = diagnostics();
    diagnostics.note("request_admission", &text).unwrap();
    let (batch, _) = diagnostics.next_batch().unwrap().unwrap();
    diagnostics.store.fail_with(Some(text.as_str()));
    assert!(diagnostics.write(batch).unwrap().is_some());
    diagnostics.store.fail_with(None);
    diagnostics.close();
    diagnostics.persist().unwrap();
    let bytes = diagnostics.store.bytes("request_admission").unwrap();
    assert!(bytes.len() <= RECORD_BYTES, "{} bytes", bytes.len());
    let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let kept = |key: &str| record[key].as_str().unwrap().chars().count();
    assert_eq!(kept("error"), ERROR_CHARACTERS);
    assert_eq!(kept("deferral"), DEFERRAL_CHARACTERS);
    // Even the widest numbers keep the largest texts within the limit.
    let widest = Record {
        error: truncate(&text, ERROR_CHARACTERS),
        unix_ms: u128::from(u64::MAX),
        sequence: u64::MAX,
        deferred_attempts: u32::MAX,
        deferral: Some(truncate(&text, DEFERRAL_CHARACTERS)),
    };
    let encoded = encode("request_admission", &widest).unwrap();
    assert!(encoded.len() <= RECORD_BYTES, "{} bytes", encoded.len());
}
