//! The Windows lane uses the verified host that will enter the MSI. The
//! macOS lane uses a local CLI build of the pinned core, in a temporary home.
use std::{path::Path, time::Duration};

use cfw_singbox_config::ProjectedConfig;

#[cfg(windows)]
pub(super) struct Worker(cfw_windows_engine::EngineProcess);

#[cfg(windows)]
impl Worker {
    pub(super) fn image() -> cfw_windows_engine::VerifiedExecutable {
        use cfw_windows_engine::VerifiedExecutable;
        let hash = std::env::var("CFW_ENGINE_HOST_SHA256").expect("host digest");
        assert_eq!(hash.len(), 64);
        let digest =
            std::array::from_fn(|i| u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap());
        let path = std::env::var_os("CFW_ENGINE_HOST_PATH").expect("Windows host path");
        let version = std::env::var("CFW_ENGINE_HOST_VERSION").expect("engine version");
        VerifiedExecutable::open(Path::new(&path), digest, &version).unwrap()
    }

    pub(super) fn start(root: &Path, config: &ProjectedConfig) -> Self {
        use cfw_windows_engine::{EngineProcess, PreparedConfig};
        let image = Self::image();
        let prepared = PreparedConfig::local_proxy(config, []).unwrap();
        let mut child =
            EngineProcess::spawn(image, &root.join("runtime"), Duration::from_secs(15)).unwrap();
        let running = child.start(&prepared, Duration::from_secs(15)).unwrap();
        assert_eq!(running.configuration_digest, config.digest());
        Self(child)
    }

    pub(super) fn finish(mut self) {
        self.0.stop(Duration::from_secs(15)).unwrap();
    }
}

#[cfg(target_os = "macos")]
pub(super) struct Worker(std::process::Child);

#[cfg(target_os = "macos")]
impl Worker {
    pub(super) fn start(root: &Path, config: &ProjectedConfig) -> Self {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let path = std::env::var_os("CFW_ROUTE_TEST_CLI").expect("path to the local engine CLI");
        let mut worker = Self(
            Command::new(path)
                .current_dir(root)
                .env_clear()
                .env("HOME", root)
                .args(["run", "-c", "stdin"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        worker
            .0
            .stdin
            .take()
            .unwrap()
            .write_all(config.as_json().as_bytes())
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let endpoint = config.clash_api();
        while std::net::TcpStream::connect((endpoint.address(), endpoint.port())).is_err() {
            assert!(
                worker.0.try_wait().unwrap().is_none(),
                "engine exited before admission"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "controller did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        worker
    }

    pub(super) fn finish(mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "core exited early");
    }
}

#[cfg(target_os = "macos")]
impl Drop for Worker {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().expect("terminate local core");
        }
        self.0.wait().expect("reap local core");
    }
}
