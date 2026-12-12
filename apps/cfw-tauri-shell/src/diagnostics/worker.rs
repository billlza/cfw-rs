//! One worker owns both the journal and the status returned by each flush.
use std::collections::BTreeMap;

use cfw_core::SettingsStoreError;

use super::*;

#[derive(Default)]
struct WriteStatus {
    failures: BTreeMap<DiagnosticTopic, String>,
    not_queued: u64,
    unwritten: u64,
    uncertain: u64,
}

impl WriteStatus {
    fn counts(&self) -> String {
        format!(
            "not_queued={} unwritten={} uncertain={}",
            self.not_queued, self.unwritten, self.uncertain
        )
    }

    fn finish(
        &mut self,
        topic: DiagnosticTopic,
        queued: u64,
        result: Result<(), SettingsStoreError>,
    ) {
        match result {
            Ok(()) => {
                if self.failures.remove(&topic).is_some() {
                    eprintln!(
                        "local diagnostics recovered for {topic:?} ({})",
                        self.counts()
                    );
                }
            }
            Err(error) => {
                // A post-rename flush failure may already have published every
                // entry. Never replay this batch or claim it was lost.
                if matches!(error, SettingsStoreError::CommitUncertain(_)) {
                    self.uncertain += queued;
                } else {
                    self.unwritten += queued;
                }
                let error = cfw_core::redact_diagnostic_text(&error.to_string());
                if self.failures.get(&topic) != Some(&error) {
                    eprintln!(
                        "local diagnostics unavailable for {topic:?}: {error} ({})",
                        self.counts()
                    );
                    self.failures.insert(topic, error);
                }
            }
        }
    }

    fn flush_result(&self, requested: Option<DiagnosticTopic>) -> Result<(), String> {
        if self.failures.is_empty()
            || requested.is_some_and(|topic| !self.failures.contains_key(&topic))
        {
            return Ok(());
        }
        let failures = self
            .failures
            .iter()
            .filter(|(topic, _)| requested.is_none_or(|wanted| wanted == **topic))
            .map(|(topic, error)| format!("{topic:?}: {error}"))
            .collect::<Vec<_>>();
        Err(format!(
            "diagnostic storage failed: {} ({})",
            failures.join(", "),
            self.counts()
        ))
    }

    fn write_batch(
        &mut self,
        journal: &DiagnosticJournal,
        commands: impl Iterator<Item = WriteCommand>,
        dropped: &AtomicU64,
    ) {
        let mut batches = BTreeMap::<DiagnosticTopic, Vec<DiagnosticEntry>>::new();
        let mut acknowledgements = Vec::new();
        for command in commands {
            match command {
                WriteCommand::Entry(topic, entry, receipt) => {
                    batches.entry(topic).or_default().push(entry);
                    if let Some(sender) = receipt {
                        acknowledgements.push((Some(topic), sender));
                    }
                }
                WriteCommand::Flush(sender) => acknowledgements.push((None, sender)),
            }
        }
        let lost = dropped.swap(0, Ordering::AcqRel);
        self.not_queued += lost;
        if lost != 0 {
            batches.entry(DiagnosticTopic::Startup).or_default();
        }
        for (topic, mut entries) in batches {
            // Only count real producer entries. An overflow notice represents
            // lost submissions, not one more entry accepted by the queue.
            let queued = entries.len() as u64;
            if topic == DiagnosticTopic::Startup && lost != 0 {
                match DiagnosticEntry::new(
                    "diagnostic_queue_overflow",
                    &format!("{lost} diagnostic entries were not queued"),
                ) {
                    Ok(entry) => entries.push(entry),
                    Err(error) => eprintln!(
                        "cannot encode diagnostic overflow notice ({lost} not queued): {error}"
                    ),
                }
            }
            if entries.is_empty() {
                continue;
            }
            if self.failures.contains_key(&topic) {
                match DiagnosticEntry::new("diagnostic_storage_recovered", &self.counts()) {
                    Ok(entry) => entries.push(entry),
                    Err(error) => eprintln!("cannot encode diagnostic recovery counts: {error}"),
                }
            }
            self.finish(topic, queued, journal.append(topic, &entries));
        }
        for (topic, sender) in acknowledgements {
            if sender.send(self.flush_result(topic)).is_err() {
                eprintln!("diagnostic flush acknowledgement expired");
            }
        }
    }
}

pub(super) fn run(
    journal: DiagnosticJournal,
    receiver: mpsc::Receiver<WriteCommand>,
    dropped: Arc<AtomicU64>,
    batch_delay: Duration,
) {
    let mut status = WriteStatus::default();
    while let Ok(first) = receiver.recv() {
        let commands = std::iter::once(first)
            .chain(receiver.try_iter())
            .take(QUEUE_CAPACITY);
        status.write_batch(&journal, commands, &dropped);
        // Bound disk traffic during a failure storm. Producers never wait
        // for filesystem locks, flushes or the journal worker.
        std::thread::sleep(batch_delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_overflow_notice_does_not_inflate_the_number_of_unwritten_entries() {
        let root = tempfile::tempdir().unwrap();
        let journal = DiagnosticJournal::new(&root.path().join("logs"));
        let topic = DiagnosticTopic::Startup;
        let path = root.path().join("logs/diagnostics/startup.json");
        journal
            .append(topic, &[DiagnosticEntry::new("first", "").unwrap()])
            .unwrap();
        std::fs::write(&path, b"bad journal").unwrap();
        let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
        let diagnostics = Diagnostics {
            sender: Ok(sender),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        let mut status = WriteStatus::default();
        for excess in [32, 83] {
            for _ in 0..QUEUE_CAPACITY + excess {
                diagnostics.record(topic, "queued", "");
            }
            assert_eq!(diagnostics.dropped.load(Ordering::Relaxed), excess as u64);
            status.write_batch(&journal, receiver.try_iter(), &diagnostics.dropped);
            assert!(status.flush_result(None).is_err());
        }
        assert_eq!(status.not_queued, 115);
        assert_eq!(status.unwritten, 256);
        assert_eq!(status.uncertain, 0);
        std::fs::remove_file(&path).unwrap();
        diagnostics.record(topic, "restored", "");
        status.write_batch(&journal, receiver.try_iter(), &diagnostics.dropped);
        status.flush_result(None).unwrap();
        let entries: Vec<DiagnosticEntry> =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].code, "restored");
        assert_eq!(
            entries[1].message,
            "not_queued=115 unwritten=256 uncertain=0"
        );
    }

    #[test]
    fn a_post_rename_failure_is_uncertain_and_never_replayed() {
        let root = tempfile::tempdir().unwrap();
        let journal = DiagnosticJournal::new(&root.path().join("logs"));
        let topic = DiagnosticTopic::Network;
        let mut status = WriteStatus::default();
        let entries = [
            DiagnosticEntry::new("one", "").unwrap(),
            DiagnosticEntry::new("two", "").unwrap(),
        ];
        journal.append(topic, &entries).unwrap();
        status.finish(
            topic,
            2,
            Err(SettingsStoreError::CommitUncertain(std::io::Error::other(
                "flush token=private",
            ))),
        );
        let error = status.flush_result(None).unwrap_err();
        assert!(error.contains("not_queued=0 unwritten=0 uncertain=2"));
        assert!(!error.contains("private"));
        let next = WriteCommand::Entry(topic, DiagnosticEntry::new("three", "").unwrap(), None);
        status.write_batch(&journal, std::iter::once(next), &AtomicU64::new(0));
        status.flush_result(None).unwrap();
        let path = root.path().join("logs/diagnostics/network-errors.json");
        let saved: Vec<DiagnosticEntry> =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            saved.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            ["one", "two", "three", "diagnostic_storage_recovered"]
        );
        assert_eq!(saved[3].message, "not_queued=0 unwritten=0 uncertain=2");
    }
}
