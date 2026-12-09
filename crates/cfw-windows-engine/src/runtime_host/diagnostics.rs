//! The SYSTEM service's record of the latest failure of each stage. Each stage
//! has its own file, so a later rejection or reply failure of the same episode
//! cannot overwrite the error that caused it.
//!
//! Failures are noted in memory and written by one writer thread. It writes
//! every pending record under one hold of the diagnostics directory's
//! transaction lock, which waits at most 3 s, and flushes each file and the
//! directory. A slow or busy directory therefore delays the records but never
//! stops the service, and a file that cannot be replaced holds back only its
//! own stage. A record that could not be written stays pending and is retried;
//! when it is written, it carries the number of deferred attempts and why the
//! last one failed. A record still unwritten when the service ends becomes part
//! of the service's error.
use super::{HostError, Result};
use std::{
    collections::BTreeMap,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
mod tests;

/// Longest kept error text, in characters.
const ERROR_CHARACTERS: usize = 2048;
/// Longest kept reason for a deferred write, in characters.
const DEFERRAL_CHARACTERS: usize = 512;
/// Largest record file. A character escapes to at most 6 JSON bytes, so both
/// texts and the fixed fields stay below it.
pub(super) const RECORD_BYTES: usize = 16384;
/// Pause after a failed write before the next attempt.
const RETRY: Duration = Duration::from_secs(1);

/// The directory that holds the record files.
pub(super) trait RecordStore: Send + Sync {
    /// Locks the directory for writing. Fails before any file is written when
    /// it cannot be locked.
    fn transaction(&self) -> Result<impl RecordTransaction>;
}

/// Replaces record files while the directory stays locked.
pub(super) trait RecordTransaction {
    /// Replaces one stage's record file. After a failure the transaction still
    /// writes the other files.
    fn replace_record(&mut self, name: &str, bytes: &[u8]) -> Result<()>;
}

pub(super) struct Diagnostics<S> {
    store: S,
    state: Mutex<Pending>,
    changed: Condvar,
}

#[derive(Default)]
struct Pending {
    /// The latest unwritten failure of each stage.
    records: BTreeMap<&'static str, Record>,
    next_sequence: u64,
    closed: bool,
}

#[derive(Clone)]
struct Record {
    error: String,
    unix_ms: u128,
    /// Identifies the note, so a write never retires a newer one.
    sequence: u64,
    /// Failed attempts to write the stage since its file was last written.
    deferred_attempts: u32,
    /// Why the latest of those attempts failed.
    deferral: Option<String>,
}

type Batch = Vec<(&'static str, Record)>;

impl Pending {
    /// Counts a failed attempt against the stage's pending record, which may
    /// be a newer failure noted during the attempt.
    fn defer(&mut self, stage: &str, error: &HostError) {
        if let Some(current) = self.records.get_mut(stage) {
            current.deferred_attempts = current.deferred_attempts.saturating_add(1);
            current.deferral = Some(truncate(&error.to_string(), DEFERRAL_CHARACTERS));
        }
    }
}

impl<S: RecordStore> Diagnostics<S> {
    pub(super) fn new(store: S) -> Self {
        Self {
            store,
            state: Mutex::new(Pending::default()),
            changed: Condvar::new(),
        }
    }

    /// Keeps the failure as the stage's latest, for the writer to persist.
    pub(super) fn note(&self, stage: &'static str, error: &str) -> Result<()> {
        let unix_ms = unix_ms()?;
        let mut pending = self.lock()?;
        if pending.closed {
            return Err(HostError::State(
                "service diagnostics closed before a failure was noted",
            ));
        }
        let sequence = pending.next_sequence;
        pending.next_sequence = sequence.wrapping_add(1);
        // The attempts already deferred did not write the stage's file either.
        let (deferred_attempts, deferral) = pending.records.get(stage).map_or((0, None), |older| {
            (older.deferred_attempts, older.deferral.clone())
        });
        pending.records.insert(
            stage,
            Record {
                error: truncate(error, ERROR_CHARACTERS),
                unix_ms,
                sequence,
                deferred_attempts,
                deferral,
            },
        );
        drop(pending);
        self.changed.notify_all();
        Ok(())
    }

    /// The writer: persists noted failures until it is closed. After close it
    /// makes one more attempt at every pending record and returns why one is
    /// still unwritten.
    pub(super) fn persist(&self) -> Result<()> {
        while let Some((batch, closing)) = self.next_batch()? {
            match self.write(batch)? {
                None => {}
                Some(error) if closing => return Err(error),
                Some(_) => self.back_off()?,
            }
        }
        Ok(())
    }

    /// Lets the writer finish. Only a flag is set, so a panic elsewhere cannot
    /// leave it inconsistent; this also runs while unwinding.
    pub(super) fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.changed.notify_all();
    }

    /// Writes a record at once, for the service's final failure after its
    /// writer has ended.
    pub(super) fn record_now(&self, stage: &'static str, error: &str) -> Result<()> {
        let record = Record {
            error: truncate(error, ERROR_CHARACTERS),
            unix_ms: unix_ms()?,
            sequence: 0,
            deferred_attempts: 0,
            deferral: None,
        };
        let bytes = encode(stage, &record)?;
        self.store
            .transaction()?
            .replace_record(&file_name(stage), &bytes)
    }

    /// Waits for a pending record, or returns None once closed with nothing
    /// left. The flag says whether this is the attempt made after close.
    fn next_batch(&self) -> Result<Option<(Batch, bool)>> {
        let mut pending = self.lock()?;
        while pending.records.is_empty() && !pending.closed {
            pending = self.changed.wait(pending).map_err(|_| poisoned())?;
        }
        if pending.records.is_empty() {
            return Ok(None);
        }
        let batch = pending
            .records
            .iter()
            .map(|(stage, record)| (*stage, record.clone()))
            .collect();
        Ok(Some((batch, pending.closed)))
    }

    /// Writes the batch under one lock of the directory and attempts every
    /// record, so one stage's failure holds back no other. Each failure is
    /// counted against its stage's pending record, and the first is returned.
    /// When the directory cannot be locked, no file is attempted and every
    /// record of the batch counts that failure.
    fn write(&self, batch: Batch) -> Result<Option<HostError>> {
        let mut transaction = match self.store.transaction() {
            Ok(transaction) => transaction,
            Err(error) => {
                let mut pending = self.lock()?;
                for (stage, _) in &batch {
                    pending.defer(stage, &error);
                }
                return Ok(Some(error));
            }
        };
        let mut failure = None;
        for (stage, record) in batch {
            let written = encode(stage, &record)
                .and_then(|bytes| transaction.replace_record(&file_name(stage), &bytes));
            let mut pending = self.lock()?;
            match written {
                Ok(()) => {
                    // A newer failure of the stage, noted meanwhile, stays pending.
                    if pending
                        .records
                        .get(stage)
                        .is_some_and(|current| current.sequence == record.sequence)
                    {
                        pending.records.remove(stage);
                    }
                }
                Err(error) => {
                    pending.defer(stage, &error);
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        Ok(failure)
    }

    /// Pauses before the next attempt; closing ends the pause early.
    fn back_off(&self) -> Result<()> {
        let resume = Instant::now() + RETRY;
        let mut pending = self.lock()?;
        while !pending.closed {
            let now = Instant::now();
            if now >= resume {
                break;
            }
            pending = self
                .changed
                .wait_timeout(pending, resume - now)
                .map_err(|_| poisoned())?
                .0;
        }
        Ok(())
    }

    fn lock(&self) -> Result<MutexGuard<'_, Pending>> {
        self.state.lock().map_err(|_| poisoned())
    }
}

fn poisoned() -> HostError {
    HostError::State("service diagnostics guard poisoned")
}

fn file_name(stage: &str) -> String {
    format!("last-runtime-error-{stage}.json")
}

fn truncate(text: &str, characters: usize) -> String {
    text.chars().take(characters).collect()
}

fn unix_ms() -> Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| HostError::State("system clock precedes the Unix epoch"))?
        .as_millis())
}

fn encode(stage: &str, record: &Record) -> Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "stage": stage,
        "error": record.error,
        "process_id": std::process::id(),
        "unix_ms": record.unix_ms,
        "deferred_attempts": record.deferred_attempts,
        "deferral": record.deferral,
    }))
    .map_err(|_| HostError::State("diagnostic encoding failed"))
}
