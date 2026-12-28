//! Real local engine, native command dispatch, profile persistence and
//! sockets. The test coordinator supplies the runtime identity without taking
//! over system networking. Only the dashboard's automatic cleanup is invoked.

use std::time::Duration;

use cfw_engine_api::EngineMode;
use cfw_singbox_config::{DEFAULT_CLASH_API_PORT, EngineSettings, ProjectionMode};
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

use super::{
    Arc, ManagedProfiles, NoCredentials, ProfileRepository, RestorationRightsBridge, TempDir,
    ValidatedSingBoxProfile,
};
use crate::{
    desktop::AppHandle,
    engine::tests::{bind_controller, engine_with_rights_bridge_and_settings},
    router,
};

mod automatic;
mod cases;
mod controls;
use cases::lock_profile;
mod catalog;
mod credential_cases;
#[cfg(windows)]
mod credentials;
mod editing;
mod evidence;
mod matrix;
mod process_paths;
mod relay;
mod traffic;
mod worker;
mod writes;
use traffic::{listen, receiver};

#[derive(Clone, Copy, PartialEq)]
enum Suite {
    Smoke,
    Matrix,
    SameDirectExit,
}

struct Scenario {
    suite: Suite,
    app: AppHandle,
    stream: Value,
    mixed: u16,
    dest: u16,
    independent: u16,
    root: std::path::PathBuf,
}

fn disconnect(changed: bool, enabled: bool, paused: bool, original: bool, nonempty: bool) -> bool {
    let index = usize::from(changed)
        | usize::from(enabled) << 1
        | usize::from(paused) << 2
        | usize::from(original) << 3
        | usize::from(nonempty) << 4;
    let policy =
        std::env::var("CFW_TEST_ROUTE_POLICY").expect("run interaction_state --route-policy");
    assert_eq!(policy.len(), 32);
    assert!(policy.bytes().all(|b| matches!(b, b'0' | b'1')));
    policy.as_bytes()[index] == b'1'
}

async fn call(app: &AppHandle, command: &str, args: Value) -> Result<Value, String> {
    // Keep the full desktop router future out of the combined stack of
    // concurrent test clients on the default Rust test thread.
    Box::pin(router::invoke(
        app,
        command,
        args.as_object().unwrap().clone(),
    ))
    .await
}

async fn offline(
    repo: ProfileRepository,
    vault: impl cfw_engine_api::CredentialVaultProvisioner,
) -> AppHandle {
    let app = crate::desktop::route_test_handle();
    let engine = super::engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
    engine.coordinator.wait_for_reconciliation().await.unwrap();
    assert!(app.manage(engine));
    assert!(app.manage(ManagedProfiles::new(repo, vault)));
    assert!(app.manage(crate::commands::SubscriptionUpdates::default()));
    app
}

fn other_process(test: &str, key: &str, value: &std::ffi::OsStr, marker: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("commands::profiles::tests::route_cleanup::{test}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(key, value)
        .env_remove("CFW_WINDOWS_EVIDENCE")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{test} child returned {:?}",
        output.status
    );
    let log = String::from_utf8(output.stdout).unwrap();
    assert!(
        log.contains(marker) && log.contains("1 passed; 0 failed; 0 ignored"),
        "missing subprocess receipt"
    );
}

async fn select(app: &AppHandle, name: &str) -> Value {
    call(app, "select_proxy", json!({"group":"Group","proxy":name}))
        .await
        .unwrap()
}

async fn mode(app: &AppHandle, name: &str) -> Value {
    call(app, "set_proxy_mode", json!({"mode":name}))
        .await
        .unwrap()
}

async fn cleanup(app: &AppHandle, stream: &Value, receipt: &Value) -> Result<Value, String> {
    assert_eq!(receipt["live_changed"], true);
    let key = receipt["close_before_ns"].as_str().unwrap();
    call(
        app,
        "close_previous_connections",
        json!({"expected":stream,"before_ns":key}),
    )
    .await
}

async fn controller_listener() -> TcpListener {
    for port in DEFAULT_CLASH_API_PORT..DEFAULT_CLASH_API_PORT + 8 {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(socket) => return socket,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("controller reservation failed: {e}"),
        }
    }
    panic!("no free controller test port")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_route_cleanup() {
    timeout(Duration::from_secs(90), Box::pin(run(Suite::Smoke)))
        .await
        .expect("route cleanup timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_switch_matrix() {
    timeout(Duration::from_secs(480), Box::pin(run(Suite::Matrix)))
        .await
        .expect("route switch matrix timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_direct_exit() {
    timeout(
        Duration::from_secs(90),
        Box::pin(run(Suite::SameDirectExit)),
    )
    .await
    .expect("same-exit cleanup timed out");
}

async fn run(suite: Suite) {
    let shared = suite == Suite::SameDirectExit;
    let matrix = suite == Suite::Matrix;
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("profiles");
    let repo = ProfileRepository::new(&root);
    let mut receivers = JoinSet::new();
    let address = traffic::private_address();
    // In the extra Direct cases the rule's A and Direct are the *same*
    // outbound and the same TCP receiver. Only the matching rule differs.
    let local = std::net::Ipv4Addr::LOCALHOST;
    let mut a = receiver(&mut receivers, b'A', if shared { local } else { address }).await;
    let mut b = receiver(&mut receivers, b'B', address).await;
    let mut direct = receiver(&mut receivers, b'D', local).await;
    let dest = if shared { a.port } else { direct.port };
    let mut other = receiver(&mut receivers, if shared { b'A' } else { b'D' }, local).await;
    let independent = other.port;
    let mixed_socket = listen().await;
    let mixed = mixed_socket.local_addr().unwrap().port();
    let control = controller_listener().await;
    let settings = EngineSettings {
        controller_port: control.local_addr().unwrap().port(),
        mixed_port: mixed,
        bypass_private_networks: false,
        // The upstream macOS CLI lacks the Windows host's dial extension.
        tcp_concurrency: cfg!(windows),
        ..Default::default()
    };
    let mut document = json!({
        "outbounds":[
            {"type":"socks5","tag":"A","server":address,"server_port":a.port},
            {"type":"socks5","tag":"B","server":address,"server_port":b.port},
            {"type":"selector","tag":"Group","outbounds":["A","B"],"default":"A"}
        ],
        "route":{"final":"Group","rules":[{"type":"port","value":independent.to_string(),"outbound":"A"}]}
    });
    // In the overlap matrix Rule ends at Group (initially A), while
    // Global uses the first selector, which stays on B independently.
    if shared {
        document["outbounds"][0] = json!({"type":"direct","tag":"A"});
    }
    if matrix || shared {
        document["outbounds"].as_array_mut().unwrap().insert(
            2,
            json!({
                "type":"selector","tag":"GlobalChoice","outbounds":["B","A"],"default":"B"
            }),
        );
    }
    let profile = ValidatedSingBoxProfile::parse(&document.to_string())
        .unwrap()
        .with_selected_outbound("Group", "A")
        .unwrap();
    let id = repo.import(Some("Routing"), &profile).unwrap().id;
    repo.select(&id).unwrap();
    let mut backend = settings.clone();
    let mut gate = None;
    let reserved = if matrix {
        let port = controller_listener().await;
        backend.controller_port = port.local_addr().unwrap().port();
        gate = Some(relay::Relay::start(
            &mut receivers,
            control,
            backend.controller_port,
        ));
        port
    } else {
        control
    };
    let projection = profile
        .project(&id, ProjectionMode::LocalProxy, &backend)
        .unwrap();
    let engine = engine_with_rights_bridge_and_settings(
        Arc::new(RestorationRightsBridge::default()),
        settings.clone(),
    );
    engine.coordinator.wait_for_reconciliation().await.unwrap();
    drop((mixed_socket, reserved));
    let worker = worker::Worker::start(temp.path(), &projection);
    let running = engine
        .coordinator
        .set_mode(EngineMode::LocalProxy, id.clone(), profile, settings)
        .await
        .unwrap();
    bind_controller(&engine, &running);
    let app = crate::desktop::route_test_handle();
    assert!(app.manage(engine));
    assert!(app.manage(ManagedProfiles::new(repo, NoCredentials)));
    let stream = call(&app, "start_connections_stream", json!({}))
        .await
        .unwrap();

    let mut cases = Scenario {
        suite,
        app,
        stream,
        mixed,
        dest,
        independent,
        root,
    };
    if shared {
        let mut log = evidence::Evidence::create("direct");
        for round in 0..3 {
            for socks in [false, true] {
                let edge = Box::pin(cases.callback_case(&id, "mode-same-exit", socks)).await;
                let write = Box::pin(cases.write_case(
                    &id,
                    "mode-direct",
                    socks,
                    &mut [&mut a, &mut b, &mut other],
                ))
                .await;
                log.record(json!({"round":round,"protocol":controls::transport(socks),
                    "callback":edge,"write":write}));
            }
        }
        assert_eq!((a.count(), b.count(), other.count()), (24, 0, 6));
    } else if let Some(gate) = gate {
        Box::pin(cases.overlaps(&id, &gate)).await;
        Box::pin(cases.controlled_windows(&id, &gate)).await;
        Box::pin(cases.callback_cases(&id)).await;
        Box::pin(cases.pending_writes(&id, [&mut a, &mut b, &mut direct])).await;
    } else {
        cases.exercise(&mut a, &id).await;
    }
    call(
        &cases.app,
        "stop_connections_stream",
        json!({"expected":cases.stream}),
    )
    .await
    .unwrap();
    worker.finish();
    assert!(receivers.try_join_next().is_none());
    receivers.shutdown().await;
    if shared {
        println!("Verified 6 Direct same-exit callbacks and 30 same-exit commits");
    } else if matrix {
        println!("Verified native route switch matrix");
    } else {
        println!("Verified native route cleanup and persistence");
    }
}
