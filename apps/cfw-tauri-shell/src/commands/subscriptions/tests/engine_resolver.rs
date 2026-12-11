//! Downloads while a tunnel runs: their lookups go to the engine's controller,
//! which answers with the real addresses, and those pass the same
//! public-address check as any other answer.

use cfw_controller::{ControllerClient, ControllerEndpoint};
use cfw_engine_api::{EngineMode, EngineSnapshot};
use cfw_singbox_config::DEFAULT_CLASH_API_PORT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::engine::ManagedEngine;
use crate::engine::tests::{
    RestorationRightsBridge, bind_controller, engine_with_rights_bridge,
    engine_with_rights_bridge_and_settings, poison_endpoint_state,
};

const A_PUBLIC: &str = r#"{"Status":0,"Answer":[{"name":"subscription.example.","type":5,"TTL":60,"data":"edge.example."},{"name":"edge.example.","type":1,"TTL":60,"data":"93.184.216.34"}]}"#;
const AAAA_PUBLIC: &str = r#"{"Status":0,"Answer":[{"name":"subscription.example.","type":28,"TTL":60,"data":"2606:2800:220:1::248"}]}"#;
const A_FAKE_IP: &str = r#"{"Status":0,"Answer":[{"name":"subscription.example.","type":1,"TTL":1,"data":"198.19.0.9"}]}"#;
const A_PRIVATE: &str = r#"{"Status":0,"Answer":[{"name":"subscription.example.","type":1,"TTL":60,"data":"192.168.1.2"}]}"#;
const A_MALFORMED: &str = r#"{"Status":0,"Answer":[{"name":"subscription.example.","type":1,"TTL":60,"data":"edge.example."}]}"#;
const NO_ADDRESS: &str = r#"{"Status":0}"#;
const SERVFAIL: &str = r#"{"Status":2}"#;
const NXDOMAIN: &str = r#"{"Status":3}"#;
const QUERIES: [&str; 2] = [
    "/dns/query?name=subscription.example&type=A",
    "/dns/query?name=subscription.example&type=AAAA",
];

fn is_aaaa(target: &str) -> bool {
    target.ends_with("&type=AAAA")
}

/// The engine's controller as far as a download uses it: it records each
/// request target and answers with `reply`'s status and JSON body.
struct FakeController {
    port: u16,
    targets: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}

type Reply = fn(&str) -> (u16, &'static str);

impl FakeController {
    async fn start(reply: impl Fn(&str) -> (u16, &'static str) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake controller");
        Self::serve(listener, Duration::ZERO, reply)
    }

    /// On the first free port of the eight an engine may give its
    /// controller, so the engine's settings can name it.
    async fn start_on_a_controller_port(reply: Reply) -> Self {
        Self::start_late_on_a_controller_port(Duration::ZERO, reply).await
    }

    /// As [`Self::start_on_a_controller_port`], answering each query `delay`
    /// after it arrived.
    async fn start_late_on_a_controller_port(delay: Duration, reply: Reply) -> Self {
        for offset in 0..8 {
            if let Ok(listener) =
                TcpListener::bind(("127.0.0.1", DEFAULT_CLASH_API_PORT + offset)).await
            {
                return Self::serve(listener, delay, reply);
            }
        }
        panic!("every controller port is taken");
    }

    fn serve(
        listener: TcpListener,
        delay: Duration,
        reply: impl Fn(&str) -> (u16, &'static str) + Send + Sync + 'static,
    ) -> Self {
        let port = listener.local_addr().expect("controller address").port();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let recorded = targets.clone();
        let reply = Arc::new(reply);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept a query");
                let (recorded, reply) = (recorded.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0_u8; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.expect("read a query");
                        if read == 0 {
                            return;
                        }
                        head.extend_from_slice(&chunk[..read]);
                    }
                    let head = String::from_utf8_lossy(&head);
                    let target = head.split(' ').nth(1).expect("request target").to_owned();
                    let (status, body) = reply(&target);
                    recorded.lock().expect("targets").push(target);
                    tokio::time::sleep(delay).await;
                    let response = format!(
                        "HTTP/1.1 {status} Fake\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let written = stream.write_all(response.as_bytes()).await;
                    // Only an answer that comes late may find that the client
                    // stopped waiting for it.
                    assert!(
                        written.is_ok() || !delay.is_zero(),
                        "write a reply: {written:?}"
                    );
                });
            }
        });
        Self {
            port,
            targets,
            server,
        }
    }

    fn client(&self) -> ControllerClient {
        ControllerClient::new(ControllerEndpoint::new(
            "127.0.0.1".to_owned(),
            self.port,
            None,
        ))
        .expect("controller client")
    }

    /// The targets asked so far, sorted: the A and AAAA queries run at once.
    fn targets(&self) -> Vec<String> {
        let mut targets = self.targets.lock().expect("targets").clone();
        targets.sort();
        targets
    }
}

impl Drop for FakeController {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn name() -> Name {
    "subscription.example".parse().expect("DNS name")
}

/// The engine's resolver as it asks a controller and reads the answers, for
/// a controller that no engine runtime owns. Whether a runtime still owns
/// it is checked by the tests that run one.
struct ControllerLookups(ControllerClient);

impl Resolve for ControllerLookups {
    fn resolve(&self, name: Name) -> Resolving {
        let controller = self.0.clone();
        Box::pin(async move {
            EngineSubscriptionDnsResolver::addresses(controller, name.as_str()).await
        })
    }
}

/// What a download reports when the engine's controller answers its lookups.
async fn download_error(controller: ControllerClient) -> String {
    let client = subscription_client_with_resolver(
        SubscriptionTransport::Direct,
        ControllerLookups(controller),
        SUBSCRIPTION_CONNECT_TIMEOUT,
    )
    .expect("subscription client");
    let error = client
        .get("https://subscription.example/sub?token=t")
        .send()
        .await
        .expect_err("these answers end the request before any connection");
    sanitized_fetch_error("request", &error)
}

#[tokio::test]
async fn the_engines_real_answers_pass_the_public_check_as_they_are() {
    let controller = FakeController::start(|target| {
        (
            200,
            if is_aaaa(target) {
                AAAA_PUBLIC
            } else {
                A_PUBLIC
            },
        )
    })
    .await;
    let resolver = PublicSubscriptionDnsResolver::new(ControllerLookups(controller.client()));
    let addresses = resolver
        .resolve(name())
        .await
        .map_err(|error| error.to_string())
        .expect("public answers")
        .collect::<Vec<_>>();
    assert_eq!(
        addresses,
        [
            SocketAddr::from(([93, 184, 216, 34], 0)),
            "[2606:2800:220:1::248]:0".parse().expect("IPv6 answer"),
        ]
    );
    assert_eq!(controller.targets(), QUERIES);
}

#[tokio::test]
async fn an_engine_answer_that_names_no_public_server_is_refused() {
    for (a, aaaa, expected) in [
        (
            A_FAKE_IP,
            NO_ADDRESS,
            "subscription request DNS answer was not globally reachable",
        ),
        (
            A_PRIVATE,
            AAAA_PUBLIC,
            "subscription request DNS answer was not globally reachable",
        ),
        (
            NO_ADDRESS,
            NO_ADDRESS,
            "subscription request DNS answer was empty",
        ),
    ] {
        let controller =
            FakeController::start(move |target| (200, if is_aaaa(target) { aaaa } else { a }))
                .await;
        assert_eq!(download_error(controller.client()).await, expected, "{a}");
        assert_eq!(controller.targets(), QUERIES, "{a}");
    }
}

#[tokio::test]
async fn a_failure_code_for_either_family_fails_the_lookup() {
    for (a, aaaa) in [
        (NXDOMAIN, NXDOMAIN),
        (A_PUBLIC, SERVFAIL),
        (SERVFAIL, AAAA_PUBLIC),
    ] {
        let controller =
            FakeController::start(move |target| (200, if is_aaaa(target) { aaaa } else { a }))
                .await;
        assert_eq!(
            download_error(controller.client()).await,
            "subscription request DNS lookup failed",
            "{a} {aaaa}"
        );
    }
}

#[tokio::test]
async fn an_engine_that_cannot_answer_is_reported_as_such() {
    for (status, body) in [
        (500, r#"{"message":"exchange failed"}"#),
        (200, "not JSON"),
        (200, A_MALFORMED),
    ] {
        let controller = FakeController::start(move |_| (status, body)).await;
        assert_eq!(
            download_error(controller.client()).await,
            "subscription request DNS query to the engine failed",
            "{status} {body}"
        );
    }

    // A peer that accepts and closes before answering fails the same way on
    // every platform.
    let hangs_up = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a peer that hangs up");
    let port = hangs_up.local_addr().expect("peer address").port();
    let peer = tokio::spawn(async move {
        loop {
            let (stream, _) = hangs_up.accept().await.expect("accept a query");
            drop(stream);
        }
    });
    let client = ControllerClient::new(ControllerEndpoint::new("127.0.0.1".to_owned(), port, None))
        .expect("controller client");
    assert_eq!(
        download_error(client).await,
        "subscription request DNS query to the engine failed"
    );
    peer.abort();
}

async fn running(engine: &ManagedEngine, mode: EngineMode) -> EngineSnapshot {
    engine
        .coordinator
        .set_mode(
            mode,
            TRANSACTION_PROFILE_ID.to_owned(),
            ValidatedSingBoxProfile::parse(DIRECT_PROFILE_JSON).expect("direct profile"),
            engine.engine_settings().expect("engine settings"),
        )
        .await
        .expect("running engine")
}

fn engine_with_controller(controller: &FakeController) -> ManagedEngine {
    engine_with_rights_bridge_and_settings(
        Arc::new(RestorationRightsBridge::default()),
        EngineSettings {
            controller_port: controller.port,
            ..EngineSettings::default()
        },
    )
}

#[tokio::test]
async fn each_running_mode_takes_its_transport_and_resolver_from_the_bound_engine() {
    let engine = engine_with_rights_bridge(Arc::new(RestorationRightsBridge::default()));
    let mixed = SubscriptionTransport::LocalProxy(EngineSettings::default().mixed_port);
    engine
        .coordinator
        .wait_for_reconciliation()
        .await
        .expect("reconciled Off");
    let at_rest = SubscriptionRoute::for_engine(&engine).expect("route at rest");
    assert_eq!(at_rest.transport, SubscriptionTransport::Direct);
    assert!(matches!(at_rest.resolver, SubscriptionResolver::System));
    for (mode, transport, through_engine) in [
        (EngineMode::LocalProxy, mixed, false),
        (EngineMode::SystemProxy, mixed, false),
        (EngineMode::Tunnel, SubscriptionTransport::Direct, true),
        (EngineMode::TunnelSystemProxy, mixed, true),
    ] {
        let snapshot = running(&engine, mode).await;
        assert_eq!(
            SubscriptionRoute::for_engine(&engine).expect_err("not bound yet"),
            "active engine identity does not match the controller binding",
            "{mode:?}"
        );
        bind_controller(&engine, &snapshot);
        let route = SubscriptionRoute::for_engine(&engine).expect("route");
        assert_eq!(route.transport, transport, "{mode:?}");
        assert_eq!(
            matches!(route.resolver, SubscriptionResolver::Engine(_)),
            through_engine,
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_download_in_tunnel_mode_asks_the_bound_controller_and_keeps_the_check() {
    let controller = FakeController::start_on_a_controller_port(|target| {
        (
            200,
            if is_aaaa(target) {
                NO_ADDRESS
            } else {
                A_FAKE_IP
            },
        )
    })
    .await;
    let engine = engine_with_controller(&controller);
    let snapshot = running(&engine, EngineMode::Tunnel).await;
    bind_controller(&engine, &snapshot);
    let route = SubscriptionRoute::for_engine(&engine).expect("tunnel route");
    let target =
        validate_subscription_url("https://subscription.example/sub?token=t").expect("URL");
    assert_eq!(
        fetch_subscription_bounded(&target, 1_024, &route)
            .await
            .expect_err("a refused answer"),
        "subscription request DNS answer was not globally reachable"
    );
    assert_eq!(controller.targets(), QUERIES);
}

/// How the engine that a download's route was chosen for stops being the one
/// that runs while the download goes on.
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// It stopped, and its controller was unbound.
    Stopped,
    /// It stopped, and its controller was not unbound yet.
    StoppedStillBound,
    /// It stopped, and another run of the engine took its place.
    Replaced,
    /// It stopped, another run took its place, and the controller was not
    /// bound to that run yet.
    ReplacedStillBound,
}

/// A lookup carries the controller's secret. Once the engine that a route
/// was chosen for has stopped, its controller's port may be any process's,
/// so no lookup of the download is sent there, nor to a run that replaced it.
#[tokio::test]
async fn no_lookup_is_sent_once_the_engine_of_the_route_stopped() {
    let controller = FakeController::start_on_a_controller_port(|_| (200, NXDOMAIN)).await;
    let target =
        validate_subscription_url("https://subscription.example/sub?token=t").expect("URL");
    for ending in [
        Ending::Stopped,
        Ending::StoppedStillBound,
        Ending::Replaced,
        Ending::ReplacedStillBound,
    ] {
        let engine = engine_with_controller(&controller);
        let tunnel = running(&engine, EngineMode::Tunnel).await;
        bind_controller(&engine, &tunnel);
        let route = SubscriptionRoute::for_engine(&engine).expect("tunnel route");
        let off = running(&engine, EngineMode::Off).await;
        match ending {
            Ending::Stopped => bind_controller(&engine, &off),
            Ending::StoppedStillBound => {}
            Ending::Replaced => {
                bind_controller(&engine, &off);
                let replacement = running(&engine, EngineMode::Tunnel).await;
                assert_ne!(replacement.generation, tunnel.generation);
                bind_controller(&engine, &replacement);
            }
            Ending::ReplacedStillBound => {
                let replacement = running(&engine, EngineMode::Tunnel).await;
                assert_ne!(replacement.generation, tunnel.generation);
            }
        }
        assert_eq!(
            fetch_subscription_bounded(&target, 1_024, &route)
                .await
                .expect_err("a lookup for an engine that stopped"),
            "subscription download stopped because the engine route changed",
            "{ending:?}"
        );
        assert_eq!(controller.targets(), Vec::<String>::new(), "{ending:?}");
    }
}

/// Endpoint state that cannot be read sends no lookup either, and is not
/// reported as an engine that stopped.
#[tokio::test]
async fn no_lookup_is_sent_while_the_endpoint_state_cannot_be_read() {
    let controller = FakeController::start_on_a_controller_port(|_| (200, NXDOMAIN)).await;
    let engine = engine_with_controller(&controller);
    let tunnel = running(&engine, EngineMode::Tunnel).await;
    bind_controller(&engine, &tunnel);
    let route = SubscriptionRoute::for_engine(&engine).expect("tunnel route");
    poison_endpoint_state(&engine);
    let target =
        validate_subscription_url("https://subscription.example/sub?token=t").expect("URL");
    assert_eq!(
        fetch_subscription_bounded(&target, 1_024, &route)
            .await
            .expect_err("unreadable endpoint state"),
        "subscription request DNS query to the engine failed"
    );
    assert_eq!(controller.targets(), Vec::<String>::new());
}

/// reqwest bounds a new connection's lookups together with the connection
/// itself. A download through the engine gets the controller's whole lookup
/// time on top of the connection's own.
#[test]
fn a_download_through_the_engine_has_the_whole_lookup_time() {
    const {
        assert!(
            SUBSCRIPTION_CONNECT_BUDGET.engine_lookup.as_nanos()
                == cfw_controller::DNS_LOOKUP_TIMEOUT.as_nanos()
        )
    };
}

/// So an answer that the engine gives after the connection's own time has
/// passed still ends the download as that answer, not as a timeout. Once the
/// lookup time has passed too, the download times out.
#[tokio::test]
async fn an_engine_answer_counts_until_the_lookup_time_has_passed_too() {
    const LATE: Duration = Duration::from_millis(300);
    let controller =
        FakeController::start_late_on_a_controller_port(LATE, |_| (200, NXDOMAIN)).await;
    let engine = engine_with_controller(&controller);
    let tunnel = running(&engine, EngineMode::Tunnel).await;
    bind_controller(&engine, &tunnel);
    let route = SubscriptionRoute::for_engine(&engine).expect("tunnel route");
    for (engine_lookup, expected) in [
        (LATE * 3, "subscription request DNS lookup failed"),
        (LATE / 3, "subscription request timed out"),
    ] {
        let budget = ConnectBudget {
            connect: LATE / 3,
            engine_lookup,
        };
        let client = subscription_client_within(&route, budget).expect("subscription client");
        let error = client
            .get("https://subscription.example/sub?token=t")
            .send()
            .await
            .expect_err("no connection is made");
        assert_eq!(
            sanitized_fetch_error("request", &error),
            expected,
            "{engine_lookup:?}"
        );
    }
    assert_eq!(
        controller.targets(),
        [QUERIES[0], QUERIES[0], QUERIES[1], QUERIES[1]]
    );
}
