use super::*;
use cfw_controller::ControllerEndpoint;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const OLD: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const NEW: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const AT: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
fn target() -> RouteTarget {
    RouteTarget::Selector {
        group: "Group".into(),
        previous: "A".into(),
        selected: "B".into(),
    }
}
fn selector() -> RetiredRoutes {
    RetiredRoutes::Selector {
        group: "Group".into(),
        selected: "B".into(),
        members: ["A".into(), "B".into()].into_iter().collect(),
    }
}

fn snapshot() -> ConnectionsSnapshot {
    serde_json::from_value(serde_json::json!({"connections":[
        {"id":NEW, "start":"1970-01-01T00:00:01.000000101Z","chains":["B","Group"]},
        {"id":AT, "start":"1970-01-01T00:00:01.0000001Z","chains":["A","Other"]},
        {"id":OLD, "start":"1970-01-01T01:00:01.000000099+01:00","chains":["A","Group"]}
    ]}))
    .unwrap()
}

#[test]
fn switch_uses_the_routed_member_even_when_registration_order_is_reversed() {
    // B is already serving the first request before cleanup. Its engine
    // start precedes the controller write by 116.8 us. The late A tracker
    // appears 311.7 us on the other side. A standalone A never used Group.
    let observed = serde_json::from_value(serde_json::json!({"connections":[
        {"id":NEW,"start":"1970-01-01T00:00:00.9998832Z","chains":["B","Group"]},
        {"id":OLD,"start":"1970-01-01T00:00:01.0003117Z","chains":["A","Group"]},
        {"id":AT,"start":"1970-01-01T00:00:00Z","chains":["A"]}
    ]}))
    .unwrap();
    assert_eq!(
        previous_ids(observed, &selector()).unwrap(),
        [Uuid::try_parse(OLD).unwrap()]
    );
}

#[test]
fn ambiguous_snapshot_never_expands_cleanup() {
    let mut bad = snapshot();
    bad.connections[0].id = OLD.into();
    assert!(previous_ids(bad, &selector()).is_err());
    for value in ["", "..", "/", "00000000-0000-0000-0000-000000000000"] {
        let mut bad = snapshot();
        bad.connections[2].id = value.into();
        assert!(previous_ids(bad, &selector()).is_err());
    }
    let mut bad = snapshot();
    bad.connections[2].start.clear();
    assert!(previous_ids(bad, &selector()).is_err());
    assert_eq!(
        previous_ids(snapshot(), &selector()).unwrap(),
        [Uuid::try_parse(OLD).unwrap()]
    );
}

#[tokio::test]
async fn cleanup_rechecks_selection_and_only_deletes_superseded_routes() {
    for retire in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = super::super::client_for_endpoint(ControllerEndpoint::new(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            None,
        ))
        .unwrap();
        let server = tokio::spawn(async move {
            let mut paths = vec![
                "GET /connections HTTP/1.1".to_owned(),
                "GET /proxies HTTP/1.1".to_owned(),
            ];
            if !retire {
                paths.push(format!("DELETE /connections/{OLD} HTTP/1.1"));
            }
            for path in paths {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), path);
                loop {
                    line.clear();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = if path.starts_with("GET /proxies") {
                    r#"{"proxies":{"Group":{"type":"Selector","now":"B","all":["A","B"]}}}"#
                        .to_owned()
                } else if path.starts_with("GET") {
                    serde_json::to_string(&snapshot()).unwrap()
                } else {
                    String::new()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let calls = std::cell::Cell::new(0);
        let result = close_retired(
            || {
                calls.set(calls.get() + 1);
                if retire && calls.get() > 2 {
                    return Err("stream retired".to_owned());
                }
                Ok(client.clone())
            },
            &target(),
        )
        .await;
        assert_eq!(
            result,
            if retire {
                Err("stream retired".into())
            } else {
                Ok(())
            }
        );
        assert_eq!(calls.get(), 3);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

fn confirmed(revision: u64, nanos: u64) -> RouteChange {
    RouteChange::selection(
        revision,
        Some(cfw_controller::RouteTransition {
            before_write: std::time::SystemTime::UNIX_EPOCH + Duration::from_nanos(nanos),
            target: target(),
        }),
        Err("read-only profile".into()),
    )
    .unwrap()
}

#[test]
fn cleanup_permission_is_one_use_and_late_replies_cannot_claim_a_newer_switch() {
    let mut slot = CleanupSlot::default();
    let mut first = confirmed(1, 777);
    slot.register(&mut first).unwrap();
    // Simulate a clock rewind followed by delivery out of order.
    let mut latest = confirmed(3, 700);
    slot.register(&mut latest).unwrap();
    let mut late = confirmed(2, 777);
    slot.register(&mut late).unwrap();
    let key = latest.close_before_ns.as_deref().unwrap();
    assert_ne!(key, first.close_before_ns.as_deref().unwrap());
    for stale in [
        "0",
        "-1",
        "",
        "9999999999999999999999",
        "777",
        late.close_before_ns.as_deref().unwrap(),
    ] {
        assert!(slot.take(stale, 3).is_err());
    }
    assert!(slot.take(key, 4).is_err());
    assert_eq!(slot.take(key, 3).unwrap(), target());
    assert!(slot.take(key, 3).is_err());
    let mut expired = confirmed(4, 900);
    slot.register(&mut expired).unwrap();
    slot.pending.as_mut().unwrap().issued -= RECEIPT_LIFETIME;
    assert!(slot.take("900", 4).is_err());
}

#[tokio::test]
async fn stream_replacement_and_noop_resave_invalidate_cleanup() {
    let streams = LiveStreams::default();
    let slot = streams.slot(StreamKind::Connections);
    let start = || {
        streams::reserve_stream(
            slot,
            StreamKind::Connections,
            super::super::tests::runtime(true),
        )
        .unwrap()
        .binding
    };
    let first = start();
    let reply = streams
        .dashboard_route(async {
            streams::stop_stream(slot, &first)?;
            let _ = start();
            Ok(confirmed(1, 1))
        })
        .await
        .unwrap();
    let active = start();
    assert_ne!(active, first);
    assert!(
        streams
            .take_cleanup(&active, reply.close_before_ns.as_deref().unwrap(), 1)
            .is_err()
    );
    let receipt = streams
        .dashboard_route(async { Ok(confirmed(2, 2)) })
        .await
        .unwrap();
    assert!(receipt.save_error.is_some());
    assert!(streams.take_cleanup(&first, "2", 2).is_err());
    let noop = streams
        .dashboard_route(async { RouteChange::selection(3, None, Ok(())) })
        .await
        .unwrap();
    assert!(!noop.live_changed && noop.close_before_ns.is_none());
    assert!(streams.take_cleanup(&active, "2", 3).is_err());
    assert!(streams.take_cleanup(&active, "2", 2).is_err());
}

#[test]
fn nested_groups_use_the_immediate_member_even_with_a_shared_leaf() {
    let routes = selector();
    let mut conn = cfw_controller::Connection::default();
    for (chain, retired) in [
        (vec!["Shared", "A", "Group", "Parent"], true),
        (vec!["Shared", "B", "Group", "Parent"], false),
        (vec!["A", "SomeGroup"], false),
        (vec!["A"], false),
        (vec!["B", "A", "Group"], true),
        (vec!["A", "B", "Group"], false),
    ] {
        conn.chains = chain.into_iter().map(str::to_owned).collect();
        assert_eq!(routes.contains(&conn).unwrap(), retired);
    }
    for bad in [
        vec![],
        vec!["Group"],
        vec!["A", "Group", "Group"],
        vec!["Unknown", "Group"],
        vec!["", "Group"],
    ] {
        conn.chains = bad.into_iter().map(str::to_owned).collect();
        assert!(routes.contains(&conn).is_err());
    }
}

#[test]
fn mode_uses_ordered_rules_and_preserves_independent_and_new_connections() {
    let rules = || {
        serde_json::from_value(serde_json::json!({"rules":[
            {"type":"default","payload":"port=7878","proxy":"route(A)"},
            {"type":"default","payload":"clash_mode=Direct","proxy":"route(A)"},
            {"type":"default","payload":"clash_mode=Global","proxy":"route(B)"},
            {"type":"default","payload":"process_name=clash_mode=Global","proxy":"route(B)"}
        ]}))
        .unwrap()
    };
    let direct = RetiredRoutes::mode(rules(), "rule", "Direct").unwrap();
    let global = RetiredRoutes::mode(rules(), "Direct", "global").unwrap();
    let normal = RetiredRoutes::mode(rules(), "Global", "Rule").unwrap();
    for (rule, outcomes) in [
        ("port=7878 => route(A)", [false, false, false]),
        ("clash_mode=Direct => route(A)", [false, true, true]),
        ("clash_mode=Global => route(B)", [true, false, true]),
        (
            "process_name=clash_mode=Global => route(B)",
            [true, true, false],
        ),
        ("final", [true, true, false]),
    ] {
        let conn = cfw_controller::Connection {
            rule: rule.into(),
            chains: vec!["A".into()],
            ..Default::default()
        };
        for (routes, expected) in [&direct, &global, &normal].into_iter().zip(outcomes) {
            assert_eq!(routes.contains(&conn).unwrap(), expected, "{rule}");
        }
    }
    let mut ambiguous = rules();
    ambiguous.rules.push(ambiguous.rules[0].clone());
    assert!(RetiredRoutes::mode(ambiguous, "Rule", "Global").is_err());
    assert!(RetiredRoutes::mode(Default::default(), "Rule", "Global").is_err());
    let mut drift = snapshot();
    drift.connections[0].rule = "changed => route(B)".into();
    assert!(previous_ids(drift, &direct).is_err());
}
