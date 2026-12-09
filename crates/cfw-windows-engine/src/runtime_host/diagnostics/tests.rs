use super::*;
use std::{
    collections::BTreeSet,
    io,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

const BUSY: &str = "record store busy";
const BLOCKED: &str = "record file in use";

/// Keeps written records in memory. While the directory is busy, every
/// transaction fails before it writes a file. A blocked file fails only its
/// own writes.
#[derive(Default)]
struct Store {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    busy: Mutex<Option<String>>,
    blocked: Mutex<BTreeSet<String>>,
    transactions: AtomicUsize,
    writes: AtomicUsize,
}

struct Transaction<'a>(&'a Store);

impl RecordStore for Store {
    fn transaction(&self) -> Result<impl RecordTransaction> {
        self.transactions.fetch_add(1, Ordering::SeqCst);
        if let Some(failure) = self.busy.lock().unwrap().clone() {
            return Err(io::Error::other(failure).into());
        }
        Ok(Transaction(self))
    }
}

impl RecordTransaction for Transaction<'_> {
    fn replace_record(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.0.writes.fetch_add(1, Ordering::SeqCst);
        if self.0.blocked.lock().unwrap().contains(name) {
            return Err(io::Error::other(format!("{BLOCKED}: {name}")).into());
        }
        self.0
            .files
            .lock()
            .unwrap()
            .insert(name.to_owned(), bytes.to_vec());
        Ok(())
    }
}

impl Store {
    /// Fails every transaction with the failure, as a directory whose lock
    /// stays busy does.
    fn busy_with(&self, failure: Option<&str>) {
        *self.busy.lock().unwrap() = failure.map(str::to_owned);
    }

    /// Fails every write of one stage's file, as a reader that holds the file
    /// without delete sharing does.
    fn block(&self, stage: &str, blocked: bool) {
        let mut files = self.blocked.lock().unwrap();
        if blocked {
            files.insert(file_name(stage));
        } else {
            files.remove(&file_name(stage));
        }
    }

    /// Transactions started, each one wait for the directory's lock.
    fn transactions(&self) -> usize {
        self.transactions.load(Ordering::SeqCst)
    }

    /// Record files the store was asked to replace.
    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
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

fn blocked_deferral(stage: &str) -> String {
    format!("Windows runtime I/O: {BLOCKED}: {}", file_name(stage))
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
    // Both stages are written under one lock of the directory.
    assert_eq!(diagnostics.store.transactions(), 1);
    assert_eq!(diagnostics.store.writes(), 2);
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
    diagnostics.store.busy_with(Some(BUSY));
    thread::scope(|scope| {
        let _close = CloseOnDrop(&diagnostics);
        let writer = scope.spawn(|| diagnostics.persist());
        diagnostics.note("connection", "pipe ended").unwrap();
        wait_until(|| diagnostics.store.transactions() >= 1);
        // The writer pauses and tries again instead of ending.
        assert!(!writer.is_finished());
        diagnostics.store.busy_with(None);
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
    diagnostics.store.busy_with(Some(BUSY));
    assert!(diagnostics.write(batch).unwrap().is_some());
    diagnostics.note("connection", "newer").unwrap();
    diagnostics.store.busy_with(None);
    diagnostics.close();
    diagnostics.persist().unwrap();
    let record = diagnostics.store.record("connection").unwrap();
    assert_eq!(record["error"], "newer");
    assert_eq!(record["deferred_attempts"], 1);
    assert_eq!(record["deferral"], busy_deferral());
}

#[test]
fn closing_with_a_busy_store_returns_why_the_records_are_unwritten() {
    let diagnostics = diagnostics();
    diagnostics.store.busy_with(Some(BUSY));
    diagnostics.note("supervision", "lease expired").unwrap();
    diagnostics.note("reply", "reply failed").unwrap();
    diagnostics.close();
    let error = diagnostics.persist().unwrap_err();
    assert_eq!(error.to_string(), busy_deferral());
    // One wait for the directory's lock, not one for each stage.
    assert_eq!(diagnostics.store.transactions(), 1);
    assert_eq!(diagnostics.store.writes(), 0);
    // The records stay pending; another call makes one more attempt.
    diagnostics.store.busy_with(None);
    diagnostics.persist().unwrap();
    for (stage, error) in [("supervision", "lease expired"), ("reply", "reply failed")] {
        let record = diagnostics.store.record(stage).unwrap();
        assert_eq!(record["error"], error);
        assert_eq!(record["deferred_attempts"], 1, "{stage}");
        assert_eq!(record["deferral"], busy_deferral(), "{stage}");
    }
}

#[test]
fn a_file_that_cannot_be_replaced_holds_back_no_other_stage() {
    let diagnostics = diagnostics();
    diagnostics.store.block("connection", true);
    // Records are written in stage order, and "connection" comes first.
    diagnostics.note("reply", "reply failed").unwrap();
    diagnostics.note("connection", "pipe ended").unwrap();
    let (batch, _) = diagnostics.next_batch().unwrap().unwrap();
    let failure = diagnostics.write(batch).unwrap().unwrap();
    assert_eq!(failure.to_string(), blocked_deferral("connection"));
    let reply = diagnostics.store.record("reply").unwrap();
    assert_eq!(reply["error"], "reply failed");
    assert_eq!(reply["deferred_attempts"], 0);
    assert!(diagnostics.store.record("connection").is_none());
    // The blocked stage stays pending and counts the failed attempt.
    diagnostics.store.block("connection", false);
    diagnostics.close();
    diagnostics.persist().unwrap();
    let connection = diagnostics.store.record("connection").unwrap();
    assert_eq!(connection["deferred_attempts"], 1);
    assert_eq!(connection["deferral"], blocked_deferral("connection"));
}

#[test]
fn closing_attempts_every_stage_after_one_fails() {
    let diagnostics = diagnostics();
    diagnostics.store.block("connection", true);
    diagnostics.store.block("reply", true);
    diagnostics.note("connection", "pipe ended").unwrap();
    diagnostics.note("lease_ending", "lease lost").unwrap();
    diagnostics.note("reply", "reply failed").unwrap();
    diagnostics.close();
    // The first failure in stage order says why records are unwritten.
    let error = diagnostics.persist().unwrap_err();
    assert_eq!(error.to_string(), blocked_deferral("connection"));
    assert_eq!(
        diagnostics.store.record("lease_ending").unwrap()["error"],
        "lease lost"
    );
    assert!(diagnostics.store.record("connection").is_none());
    assert!(diagnostics.store.record("reply").is_none());
}

#[test]
fn a_failure_noted_after_close_is_refused() {
    let diagnostics = diagnostics();
    diagnostics.close();
    assert!(diagnostics.note("connection", "late").is_err());
    diagnostics.persist().unwrap();
    assert_eq!(diagnostics.store.transactions(), 0);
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
    diagnostics.store.busy_with(Some(BUSY));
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
    diagnostics.store.busy_with(Some(text.as_str()));
    assert!(diagnostics.write(batch).unwrap().is_some());
    diagnostics.store.busy_with(None);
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
