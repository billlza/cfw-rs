//! The SYSTEM service's record of the latest failure of each stage. Each stage
//! has its own file, so a later rejection or reply failure of the same episode
//! cannot overwrite the error that caused it.
//!
//! Failures are noted in memory and written by one writer thread. A write takes
//! the diagnostics directory's transaction lock, which waits at most 3 s, and
//! flushes the file and the directory. A slow or busy directory therefore
//! delays a record but never stops the service. A record that could not be
//! written stays pending and is retried; when it is written, it carries the
//! number of deferred attempts and why the last one failed. A record still
//! unwritten when the service ends becomes part of the service's error.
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

/// Replaces one stage's record file.
pub(super) trait RecordStore: Send + Sync {
    fn replace(&self, name: &str, bytes: &[u8]) -> Result<()>;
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
        self.store
            .replace(&file_name(stage), &encode(stage, &record)?)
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

    /// Writes the batch in order and stops at the first failure, which the
    /// stage's pending record counts and the caller receives.
    fn write(&self, batch: Batch) -> Result<Option<HostError>> {
        for (stage, record) in batch {
            let written = encode(stage, &record)
                .and_then(|bytes| self.store.replace(&file_name(stage), &bytes));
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
                    if let Some(current) = pending.records.get_mut(stage) {
                        current.deferred_attempts = current.deferred_attempts.saturating_add(1);
                        current.deferral = Some(truncate(&error.to_string(), DEFERRAL_CHARACTERS));
                    }
                    return Ok(Some(error));
                }
            }
        }
        Ok(None)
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
