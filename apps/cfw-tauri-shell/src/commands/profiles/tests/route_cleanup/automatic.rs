//! Observe a real URLTest reevaluation. The only changing input is how
//! quickly each local SOCKS endpoint returns a health-check response.
use super::{
    AppHandle, Arc, Duration, EngineMode, EngineSettings, JoinSet, ProjectionMode,
    RestorationRightsBridge, TempDir, ValidatedSingBoxProfile, bind_controller, call,
    controller_listener, engine_with_rights_bridge_and_settings, json, listen, timeout,
    traffic::{Flow, private_address, receiver_with_probe},
    worker::Worker,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::sleep,
};

pub(super) struct Probe {
    pub port: u16,
    slow: AtomicBool,
    replies: AtomicUsize,
}

impl Probe {
    fn new(port: u16, slow: bool) -> Arc<Self> {
        Arc::new(Self {
            port,
            slow: AtomicBool::new(slow),
            replies: AtomicUsize::new(0),
        })
    }

    pub async fn answer(&self, mut socket: TcpStream) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 4096);
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HEAD /cfw-health HTTP/1.1\r\n"));
        if self.slow.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(400)).await;
        }
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        self.replies.fetch_add(1, Ordering::SeqCst);
    }
}

async fn observe(app: &AppHandle, left: &Probe, right: &Probe, sweep: usize, expected: &str) {
    loop {
        if [left, right]
            .iter()
            .all(|p| p.replies.load(Ordering::SeqCst) >= sweep)
        {
            let current = call(app, "controller_snapshot", json!({})).await.unwrap();
            let group = current["proxies"]["groups"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["name"] == "Automatic")
                .unwrap();
            assert!(
                group["kind"]
                    .as_str()
                    .unwrap()
                    .eq_ignore_ascii_case("urltest")
            );
            if group["now"] == expected {
                return;
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_group_refresh() {
    timeout(Duration::from_secs(98), Box::pin(exercise()))
        .await
        .expect("URLTest did not confirm both changes within three intervals");
}

async fn exercise() {
    let root = TempDir::new().unwrap();
    let mut services = JoinSet::new();
    let address = private_address();
    let probe = listen().await;
    let port = probe.local_addr().unwrap().port();
    let a = Probe::new(port, false);
    let b = Probe::new(port, true);
    let left = receiver_with_probe(&mut services, b'A', address, Some(a.clone())).await;
    let right = receiver_with_probe(&mut services, b'B', address, Some(b.clone())).await;
    let target = listen().await;
    let destination = target.local_addr().unwrap().port();
    let mixed = listen().await;
    let control = controller_listener().await;
    let settings = EngineSettings {
        controller_port: control.local_addr().unwrap().port(),
        mixed_port: mixed.local_addr().unwrap().port(),
        bypass_private_networks: false,
        tcp_concurrency: cfg!(windows),
        ..Default::default()
    };
    let document = json!({
        "outbounds":[
            {"type":"socks5","tag":"A","server":address,"server_port":left.port},
            {"type":"socks5","tag":"B","server":address,"server_port":right.port},
            {"type":"urltest","tag":"Automatic","outbounds":["A","B"],
             "url":format!("http://127.0.0.1:{port}/cfw-health"),"interval_seconds":30,
             "tolerance_ms":50,"idle_timeout_seconds":180}
        ],
        "route":{"final":"Automatic"}
    });
    let profile = ValidatedSingBoxProfile::parse(&document.to_string()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let projection = profile
        .project(&id, ProjectionMode::LocalProxy, &settings)
        .unwrap();
    let engine = engine_with_rights_bridge_and_settings(
        Arc::new(RestorationRightsBridge::default()),
        settings.clone(),
    );
    engine.coordinator.wait_for_reconciliation().await.unwrap();
    let inbound = settings.mixed_port;
    drop((mixed, control));
    let worker = Worker::start(root.path(), &projection);
    let running = engine
        .coordinator
        .set_mode(EngineMode::LocalProxy, id, profile, settings)
        .await
        .unwrap();
    bind_controller(&engine, &running);
    let app = crate::desktop::route_test_handle();
    assert!(app.manage(engine));

    observe(&app, &a, &b, 1, "A").await;
    let mut original = Flow::open(inbound, destination, false).await;
    assert_eq!(original.via, b'A');
    a.slow.store(true, Ordering::SeqCst);
    b.slow.store(false, Ordering::SeqCst);
    observe(&app, &a, &b, 2, "B").await;
    let mut fresh = Flow::open(inbound, destination, true).await;
    assert_eq!(fresh.via, b'B');
    original.reuse().await;
    fresh.reuse().await;
    drop((original, fresh));
    worker.finish();
    assert!(services.try_join_next().is_none());
    services.shutdown().await;
    println!("Verified URLTest switched from A to B with the original flow intact");
}
