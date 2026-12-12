//! Local diagnostics are supervised separately from packet forwarding.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use cfw_core::{DiagnosticEntry, DiagnosticJournal, DiagnosticTopic};
use serde::Deserialize;
use tauri::{AppHandle, Manager, State, WebviewWindow};

mod worker;

const QUEUE_CAPACITY: usize = 128;

type Receipt = mpsc::SyncSender<Result<(), String>>;

enum WriteCommand {
    Entry(DiagnosticTopic, DiagnosticEntry, Option<Receipt>),
    Flush(Receipt),
}

pub(crate) struct Diagnostics {
    sender: Result<mpsc::SyncSender<WriteCommand>, String>,
    dropped: Arc<AtomicU64>,
}

impl Diagnostics {
    pub(crate) fn start() -> Self {
        let journal =
            crate::settings_store().map(|store| DiagnosticJournal::new(&store.paths().logs_dir));
        Self::with_journal(journal, Duration::from_millis(200))
    }

    fn with_journal(journal: Result<DiagnosticJournal, String>, batch_delay: Duration) -> Self {
        let dropped = Arc::new(AtomicU64::new(0));
        let sender = journal
            .and_then(|journal| {
                let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
                let worker_dropped = dropped.clone();
                std::thread::Builder::new()
                    .name("cfm-diagnostics".into())
                    .spawn(move || worker::run(journal, receiver, worker_dropped, batch_delay))
                    .map_err(|error| error.to_string())?;
                Ok(sender)
            })
            .map_err(|error| cfw_core::redact_diagnostic_text(&error));
        Self { sender, dropped }
    }

    pub(crate) fn record(&self, topic: DiagnosticTopic, code: &str, message: &str) {
        if let Err(error) = self.enqueue(topic, code, message, None)
            && self.dropped.load(Ordering::Relaxed) == 1
        {
            eprintln!("local diagnostic entry not queued: {error}");
        }
    }

    fn enqueue(
        &self,
        topic: DiagnosticTopic,
        code: &str,
        message: &str,
        receipt: Option<Receipt>,
    ) -> Result<(), String> {
        let submit = || {
            let sender = self.sender.as_ref().map_err(Clone::clone)?;
            let entry = DiagnosticEntry::new(code, message).map_err(|error| error.to_string())?;
            sender
                .try_send(WriteCommand::Entry(topic, entry, receipt))
                .map_err(|error| match error {
                    mpsc::TrySendError::Full(_) => "diagnostic queue full".to_owned(),
                    mpsc::TrySendError::Disconnected(_) => {
                        "diagnostic worker disconnected".to_owned()
                    }
                })
        };
        submit().inspect_err(|_| {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        })
    }

    pub(crate) fn startup_step<T, E: std::fmt::Display>(
        &self,
        stage: &'static str,
        operation: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        self.record(DiagnosticTopic::Startup, &format!("{stage}_started"), "");
        let started = std::time::Instant::now();
        let result = operation();
        let (outcome, detail) = match &result {
            Ok(_) => ("completed", String::new()),
            Err(error) => ("failed", format!("; {error}")),
        };
        self.record(
            DiagnosticTopic::Startup,
            &format!("{stage}_{outcome}"),
            &format!("elapsed_ms={}{}", started.elapsed().as_millis(), detail),
        );
        result
    }

    pub(crate) fn flush(&self) -> Result<(), String> {
        let sender = self.sender.as_ref().map_err(Clone::clone)?;
        let (reply, receive) = mpsc::sync_channel(1);
        sender
            .try_send(WriteCommand::Flush(reply))
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => "diagnostic flush could not be queued",
                mpsc::TrySendError::Disconnected(_) => "diagnostic worker disconnected",
            })?;
        Self::wait_for_receipt(receive)
    }

    fn wait_for_receipt(receive: mpsc::Receiver<Result<(), String>>) -> Result<(), String> {
        receive
            .recv_timeout(Duration::from_secs(2))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => "diagnostic flush timed out",
                mpsc::RecvTimeoutError::Disconnected => "diagnostic worker disconnected",
            })?
    }
}

pub(crate) fn record(app: &AppHandle, topic: DiagnosticTopic, code: &str, message: &str) {
    app.state::<Diagnostics>().record(topic, code, message);
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DashboardStartupCode {
    ScriptLoaded,
    Ready,
    ScriptFailed,
    BootstrapFailed,
    StartupTimeout,
    UnhandledRejection,
}

impl DashboardStartupCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::ScriptLoaded => "renderer_script_loaded",
            Self::Ready => "renderer_ready",
            Self::ScriptFailed => "renderer_script_failed",
            Self::BootstrapFailed => "renderer_bootstrap_failed",
            Self::StartupTimeout => "renderer_startup_timeout",
            Self::UnhandledRejection => "renderer_unhandled_rejection",
        }
    }
}

#[tauri::command]
pub(crate) async fn report_dashboard_startup(
    window: WebviewWindow,
    diagnostics: State<'_, Diagnostics>,
    code: DashboardStartupCode,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("startup reports are restricted to the main window".into());
    }
    // The panel asks about this event, not the state of unrelated journals
    // or of a later batch that might have overtaken a separate flush.
    let (reply, receive) = mpsc::sync_channel(1);
    diagnostics.enqueue(DiagnosticTopic::Startup, code.as_str(), "", Some(reply))?;
    tauri::async_runtime::spawn_blocking(move || Diagnostics::wait_for_receipt(receive))
        .await
        .map_err(|error| format!("startup diagnostic task failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_saturation_is_nonblocking_and_counted() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let diagnostics = Diagnostics {
            sender: Ok(sender),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        diagnostics.record(DiagnosticTopic::Network, "request_error", "first");
        diagnostics.record(DiagnosticTopic::Network, "request_error", "second");
        assert_eq!(diagnostics.dropped.load(Ordering::Relaxed), 1);
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn a_disconnected_worker_is_an_explicit_failure() {
        let (sender, receiver) = mpsc::sync_channel(1);
        drop(receiver);
        let diagnostics = Diagnostics {
            sender: Ok(sender),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        diagnostics.record(DiagnosticTopic::Startup, "renderer_ready", "");
        assert_eq!(
            diagnostics.flush().unwrap_err(),
            "diagnostic worker disconnected"
        );
        assert_eq!(diagnostics.dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn startup_report_accepts_only_closed_non_sensitive_codes() {
        assert!(serde_json::from_str::<DashboardStartupCode>("\"ready\"").is_ok());
        assert!(serde_json::from_str::<DashboardStartupCode>("\"secret=arbitrary-text\"").is_err());
        assert!(serde_json::from_str::<DashboardStartupCode>("{\"ready\":true}").is_err());
    }

    #[test]
    fn native_startup_steps_preserve_errors_and_redact_their_diagnostic_copy() {
        let (sender, receiver) = mpsc::sync_channel(4);
        let diagnostics = Diagnostics {
            sender: Ok(sender),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        let error = "Keychain unavailable; token=private-value";
        assert_eq!(
            diagnostics.startup_step("engine", || Err::<(), _>(error)),
            Err(error)
        );
        assert_eq!(
            diagnostics.startup_step("menu", || Ok::<_, &str>(42)),
            Ok(42)
        );
        let entries: Vec<_> = receiver
            .try_iter()
            .map(|command| match command {
                WriteCommand::Entry(DiagnosticTopic::Startup, entry, None) => entry,
                _ => panic!("expected a native startup entry"),
            })
            .collect();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.code.as_str())
                .collect::<Vec<_>>(),
            [
                "engine_started",
                "engine_failed",
                "menu_started",
                "menu_completed"
            ]
        );
        assert!(entries[1].message.contains("Keychain unavailable"));
        assert!(!entries[1].message.contains("private-value"));
    }
}

#[cfg(test)]
mod recovery_tests;
