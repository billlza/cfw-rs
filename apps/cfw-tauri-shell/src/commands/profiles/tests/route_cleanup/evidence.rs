//! Synthetic cases only. Keep user paths, secrets and headers out of artifacts.
use std::{fs::File, io::Write, path::PathBuf};

pub(super) struct Evidence(Option<File>);
impl Evidence {
    pub(super) fn create(name: &str) -> Self {
        Self(std::env::var_os("CFW_WINDOWS_EVIDENCE").map(|root| {
            File::create_new(PathBuf::from(root).join(format!("{name}.jsonl"))).unwrap()
        }))
    }

    pub(super) fn record(&mut self, row: serde_json::Value) {
        if let Some(f) = &mut self.0 {
            writeln!(f, "{row}").unwrap();
        }
    }
}
