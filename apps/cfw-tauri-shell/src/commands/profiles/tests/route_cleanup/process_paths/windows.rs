//! Real process lookups must run on Windows. Each slot is a different file,
//! even if two names normalize or fold to the same spelling.
use super::{
    super::{
        controller_listener,
        evidence::Evidence,
        traffic::{listen, private_address, receiver},
        worker::Worker,
    },
    paths,
};
use cfw_singbox_config::{EngineSettings, ProjectionMode};
use serde_json::json;
use std::{collections::HashSet, fs, path::Path, process::Command, time::Duration};
use tempfile::TempDir;
use tokio::{task::JoinSet, time::timeout};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_process_exits() {
    timeout(Duration::from_secs(360), Box::pin(run()))
        .await
        .expect("Windows process route checks timed out");
}

async fn run() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("sender images");
    fs::create_dir(&root).unwrap();
    let path = root.to_str().unwrap();
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    assert!(path.as_bytes()[0].is_ascii_uppercase() && path[1..].starts_with(":\\"));
    let source = std::env::var_os("CFW_WINDOWS_SENDER").expect("compiled process sender");
    let mut copied = HashSet::new();
    let plans = paths(path);
    for slot in plans.iter().flat_map(|p| &p.files) {
        if copied.insert(slot) {
            let dest = root.join(slot);
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            assert!(
                !dest.try_exists().unwrap(),
                "test files not distinct: {slot}"
            );
            fs::copy(&source, &dest).unwrap();
        }
    }
    assert_eq!(copied.len(), 13);
    let addr = private_address();
    let mut tasks = JoinSet::new();
    let mut ports = [0; 3];
    for (n, tag) in b"ABP".iter().enumerate() {
        ports[n] = receiver(&mut tasks, *tag, addr).await.port;
    }
    let sink = listen().await;
    let dest = sink.local_addr().unwrap().port();
    let mut log = Evidence::create("process");
    let mut nonce = 0;
    for group in [&plans[..15], &plans[15..]] {
        for clash in [false, true] {
            for plan in group {
                let profile = plan.profile(clash, addr, ports);
                let mixed = listen().await;
                let controller = controller_listener().await;
                let settings = EngineSettings {
                    mixed_port: mixed.local_addr().unwrap().port(),
                    controller_port: controller.local_addr().unwrap().port(),
                    bypass_private_networks: false,
                    ..Default::default()
                };
                let projection = profile
                    .project(
                        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        ProjectionMode::LocalProxy,
                        &settings,
                    )
                    .unwrap();
                let home = TempDir::new_in(temp.path()).unwrap();
                drop((mixed, controller));
                let worker = Worker::start(home.path(), &projection);
                for (slot, (file, exit)) in plan.files.iter().zip(plan.exits.chars()).enumerate() {
                    nonce += 1;
                    let image = root.join(file);
                    let answers = tokio::task::spawn_blocking(move || {
                        request(&image, settings.mixed_port, dest, nonce)
                    })
                    .await
                    .unwrap();
                    for (i, protocol) in ["HTTP", "CONNECT"].iter().enumerate() {
                        let peer = answers[i];
                        assert_eq!(
                            peer, exit,
                            "{} slot {slot} {protocol} clash={clash}",
                            plan.name
                        );
                        log.record(json!({"policy":plan.name,"format":if clash{"CLASH"}else{"JSON"},
                            "protocol":protocol,"slot":slot,"image":file,"peer":peer,"request":nonce*2+i,
                            "uploaded":81,"downloaded":157}));
                    }
                }
                worker.finish();
                assert!(tasks.try_join_next().is_none());
            }
        }
    }
    assert_eq!(nonce, 170);
    tasks.shutdown().await;
    println!("Verified 340 Windows process exits, 19 policies, 2 inputs and 2 transports");
}

fn request(image: &Path, port: u16, dest: u16, nonce: usize) -> [char; 2] {
    let out = Command::new(image)
        .args([port.to_string(), dest.to_string(), nonce.to_string()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "process sender {nonce}: {:?}",
        out.status
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    std::array::from_fn(|index| {
        let (key, peer) = lines[index].split_once(' ').unwrap();
        assert_eq!(key, (nonce * 2 + index).to_string());
        assert_eq!(peer.len(), 1);
        peer.chars().next().unwrap()
    })
}
