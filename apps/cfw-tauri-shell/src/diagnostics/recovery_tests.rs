use std::fs;

use super::*;

const TOPICS: [(DiagnosticTopic, &str); 4] = [
    (DiagnosticTopic::Startup, "startup.json"),
    (DiagnosticTopic::Network, "network-errors.json"),
    (DiagnosticTopic::NetworkWarnings, "network-warnings.json"),
    (DiagnosticTopic::Update, "update.json"),
];

#[test]
fn only_a_successful_write_to_each_failed_journal_recovers_flush() {
    let root = tempfile::tempdir().unwrap();
    let logs = root.path().join("logs");
    let directory = logs.join("diagnostics");
    let diagnostics = Diagnostics::with_journal(Ok(DiagnosticJournal::new(&logs)), Duration::ZERO);
    for (topic, _) in TOPICS {
        diagnostics.record(topic, "initial", "");
    }
    diagnostics.flush().unwrap();
    let mut rounds = 0;
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                if a == b || b == c || a == c {
                    continue;
                }
                let order = [a, b, c, 6 - a - b - c];
                for _ in 0..2 {
                    rounds += 1;
                    for (topic, file) in TOPICS {
                        fs::write(directory.join(file), b"{damaged").unwrap();
                        diagnostics.record(topic, "lost", "never written");
                    }
                    assert!(diagnostics.flush().is_err());
                    for (step, index) in order.into_iter().enumerate() {
                        let (topic, file) = TOPICS[index];
                        let path = directory.join(file);
                        assert_eq!(fs::read(&path).unwrap(), b"{damaged");
                        fs::remove_file(&path).unwrap();
                        assert!(diagnostics.flush().is_err(), "empty flush cleared {file}");
                        let id = format!("round_{rounds}_{index}");
                        diagnostics.record(topic, "restored", &id);
                        let result = diagnostics.flush();
                        let entries: Vec<DiagnosticEntry> =
                            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                        assert_eq!(entries.iter().filter(|e| e.message == id).count(), 1);
                        assert!(!entries.iter().any(|entry| entry.code == "lost"));
                        if step == 3 {
                            result.unwrap();
                            diagnostics.flush().unwrap();
                        } else {
                            assert!(result.is_err(), "order {order:?} step {step}");
                        }
                    }
                }
            }
        }
    }
    assert_eq!(rounds, 48);
}

#[test]
fn startup_receipt_describes_its_own_batch_even_when_other_journals_fail() {
    let root = tempfile::tempdir().unwrap();
    let logs = root.path().join("logs");
    let diagnostics = Diagnostics::with_journal(Ok(DiagnosticJournal::new(&logs)), Duration::ZERO);
    let receipt = || {
        let (sender, receiver) = mpsc::sync_channel(1);
        diagnostics
            .enqueue(DiagnosticTopic::Startup, "renderer_ready", "", Some(sender))
            .unwrap();
        receiver
    };
    diagnostics.record(DiagnosticTopic::Update, "initial", "");
    Diagnostics::wait_for_receipt(receipt()).unwrap();
    let startup = logs.join("diagnostics/startup.json");
    let update = logs.join("diagnostics/update.json");
    fs::write(&startup, b"broken").unwrap();
    fs::write(&update, b"broken").unwrap();
    diagnostics.record(DiagnosticTopic::Update, "update_failed", "");
    let failed = receipt();
    assert!(diagnostics.flush().is_err());
    fs::remove_file(&startup).unwrap();
    Diagnostics::wait_for_receipt(receipt()).unwrap();
    assert!(
        Diagnostics::wait_for_receipt(failed)
            .unwrap_err()
            .contains("Startup")
    );
    let current = diagnostics.flush().unwrap_err();
    assert!(!current.contains("Startup"));
    assert!(current.contains("Update"));
    fs::remove_file(update).unwrap();
    diagnostics.record(DiagnosticTopic::Update, "restored", "");
    diagnostics.flush().unwrap();
}
