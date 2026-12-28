//! Controlled request/response timing and callback edge cases supplement
//! the natural races. UI policy comes from the compiled WinUI predicate.
use super::{
    Scenario, call, cleanup, disconnect, evidence::Evidence, matrix::Action, mode, relay::Relay,
    select, traffic::Flow,
};
use futures_util::future::join_all;
use serde_json::{Value, json};
use std::time::Duration;

const NORMAL: [&str; 16] = [
    "same",
    "same-mode",
    "rejected",
    "changed",
    "off",
    "reverse",
    "new-mode",
    "mode-same-exit",
    "paused",
    "stream-late",
    "list-empty",
    "off-after",
    "many",
    "cut-guards",
    "save-error",
    "save-off",
];

pub(super) fn transport(socks: bool) -> &'static str {
    if socks { "socks5" } else { "connect" }
}

impl Scenario {
    pub(super) async fn controlled_windows(&mut self, id: &str, gate: &Relay) {
        let mut log = Evidence::create("timing");
        let mut totals = [0usize; 2];
        for before in [true, false] {
            let delays: &[u64] = if before {
                &[0, 0, 0, 1, 1, 1]
            } else {
                &[0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 24]
            };
            for (round, &padding) in delays.iter().enumerate() {
                for socks in [false, true] {
                    for action in Action::ALL {
                        if !cfg!(windows) && action == Action::Denied {
                            continue;
                        }
                        self.reset(action).await;
                        self.start_stream().await;
                        let (from, to) = action.endpoints();
                        let mut prior = Flow::open(self.mixed, self.dest, socks).await;
                        assert_eq!(prior.via, from.as_bytes()[0]);
                        let pin = (action == Action::Denied).then(|| self.refuse_save(id));
                        let (written, answered) = gate.arm();
                        let (reply, mut during) = tokio::join!(self.change(action), async {
                            let deliver = written.reach().await;
                            let open = async {
                                if padding > 0 {
                                    tokio::time::sleep(Duration::from_millis(padding)).await;
                                }
                                Flow::open(self.mixed, self.dest, socks).await
                            };
                            if before {
                                let f = open.await;
                                deliver.send(()).unwrap();
                                answered.reach().await.send(()).unwrap();
                                f
                            } else {
                                deliver.send(()).unwrap();
                                let release = answered.reach().await;
                                let f = open.await;
                                release.send(()).unwrap();
                                f
                            }
                        });
                        assert_eq!(reply["save_error"].is_string(), pin.is_some());
                        assert_eq!(during.via, (if before { from } else { to }).as_bytes()[0]);
                        let mut fresh = Flow::open(self.mixed, self.dest, socks).await;
                        assert_eq!(fresh.via, to.as_bytes()[0]);
                        cleanup(&self.app, &self.stream, &reply).await.unwrap();
                        prior.closed().await;
                        if before {
                            during.closed().await;
                        } else {
                            during.reuse().await;
                        }
                        fresh.reuse().await;
                        let mut post = Flow::open(self.mixed, self.dest, socks).await;
                        assert_eq!(post.via, fresh.via);
                        if let Some(lock) = pin {
                            assert_eq!(self.saved(), from);
                            drop(lock);
                            self.retry(to).await;
                            if !before {
                                during.reuse().await;
                            }
                        }
                        fresh.reuse().await;
                        post.reuse().await;
                        totals[usize::from(!before)] += 1;
                        log.record(json!({"phase":if before{"before"}else{"after"},"round":round,
                            "protocol":transport(socks),"action":action.name(),"padding_ms":padding,
                            "prior":prior.via as char,"during":during.via as char,"fresh":fresh.via as char,
                            "post":post.via as char,"inflight_closed":before}));
                    }
                }
            }
        }
        assert_eq!(totals, if cfg!(windows) { [48, 88] } else { [36, 66] });
        println!("Verified delayed delivery and response groups: {totals:?}");
    }

    pub(super) async fn retry(&self, to: &str) {
        let reply = select(&self.app, to).await;
        assert_eq!(reply["live_changed"], false);
        assert!(reply["save_error"].is_null() && reply["close_before_ns"].is_null());
        assert_eq!(self.saved(), to);
    }

    pub(super) async fn callback_cases(&mut self, id: &str) {
        let mut log = Evidence::create("callbacks");
        let mut n = 0;
        for round in 0..3 {
            for socks in [false, true] {
                for case in NORMAL {
                    if !cfg!(windows) && case.starts_with("save-") {
                        continue;
                    }
                    let mut row = Box::pin(self.callback_case(id, case, socks)).await;
                    row["round"] = json!(round);
                    log.record(row);
                    n += 1;
                }
            }
        }
        assert_eq!(n, if cfg!(windows) { 96 } else { 84 });
        println!("Verified {n} native callback scenarios");
    }

    pub(super) async fn callback_case(&mut self, id: &str, case: &str, socks: bool) -> Value {
        let denied = case.starts_with("save-");
        let from = if case == "reverse" { "B" } else { "A" };
        let to = match case {
            "same" | "same-mode" | "rejected" | "reverse" | "mode-same-exit" => "A",
            _ => "B",
        };
        let changed = !matches!(case, "same" | "same-mode" | "rejected");
        let expect_close = matches!(
            case,
            "changed"
                | "reverse"
                | "new-mode"
                | "mode-same-exit"
                | "many"
                | "cut-guards"
                | "save-error"
        );
        self.reset(if from == "A" {
            Action::ToB
        } else {
            Action::ToA
        })
        .await;
        let global = if case == "mode-same-exit" { "A" } else { "B" };
        let configured = call(
            &self.app,
            "select_proxy",
            json!({"group":"GlobalChoice","proxy":global}),
        )
        .await
        .unwrap();
        assert!(configured["save_error"].is_null());
        self.start_stream().await;
        let mut reference = Flow::reference(self.dest).await;
        let open = || Flow::open(self.mixed, self.dest, socks);
        let mut old = join_all((0..if case == "many" { 16 } else { 2 }).map(|_| open())).await;
        let client = crate::commands::controller::client_from_app(&self.app).unwrap();
        let preview = client.connections().await.unwrap();
        for f in &old {
            f.tracker(&preview);
        }
        old.push(open().await);
        old.push(open().await);
        assert!(old.iter().all(|f| f.via == from.as_bytes()[0]));
        let initial = self.stream.clone();
        let pin = denied.then(|| self.refuse_save(id));
        let reply = match case {
            "same-mode" => mode(&self.app, "Rule").await,
            "mode-same-exit" if self.suite == super::Suite::SameDirectExit => {
                mode(&self.app, "Direct").await
            }
            "new-mode" | "mode-same-exit" => mode(&self.app, "Global").await,
            "rejected" => {
                let error = call(
                    &self.app,
                    "select_proxy",
                    json!({"group":"Group","proxy":"missing"}),
                )
                .await
                .unwrap_err();
                assert!(!error.is_empty());
                Value::Null
            }
            _ => select(&self.app, to).await,
        };
        if case != "rejected" {
            assert_eq!(reply["live_changed"], changed);
            assert_eq!(reply["save_error"].is_string(), denied);
            assert_eq!(reply["close_before_ns"].is_string(), changed);
        }
        assert_eq!(
            self.saved(),
            if denied || case == "new-mode" {
                from
            } else {
                to
            }
        );
        let mut fresh = vec![open().await, open().await];
        assert!(fresh.iter().all(|f| f.via == to.as_bytes()[0]));
        if self.suite == super::Suite::SameDirectExit {
            let observed = client.connections().await.unwrap();
            for f in &old {
                let record = f.tracker(&observed);
                assert_eq!(record.chains, ["A", "Group"]);
                assert_eq!(record.rule, "final");
            }
            for f in &fresh {
                let record = f.tracker(&observed);
                assert_eq!(record.chains, ["A"]);
                assert_eq!(record.rule, "clash_mode=Direct => route(A)");
            }
        }
        if case == "cut-guards" {
            self.invalid_receipts(&reply, &mut old[0], &mut fresh[0])
                .await;
        }
        if case == "stream-late" {
            call(
                &self.app,
                "stop_connections_stream",
                json!({"expected":initial}),
            )
            .await
            .unwrap();
            self.start_stream().await;
            assert_ne!(initial, self.stream);
            for stream in [&initial, &self.stream] {
                assert!(cleanup(&self.app, stream, &reply).await.is_err());
            }
        }
        let close = disconnect(
            reply["live_changed"] == true,
            !matches!(case, "off" | "save-off" | "off-after"),
            case == "paused",
            initial == self.stream,
            case != "list-empty",
        );
        assert_eq!(close, expect_close, "{case}");
        if close {
            cleanup(&self.app, &initial, &reply).await.unwrap();
        }
        for flow in &mut old {
            if close {
                flow.closed().await;
            } else {
                flow.reuse().await;
            }
        }
        let mut post = Flow::open(self.mixed, self.dest, socks).await;
        assert_eq!(post.via, to.as_bytes()[0]);
        for f in &mut fresh {
            f.reuse().await;
        }
        if let Some(lock) = pin {
            drop(lock);
            self.retry(to).await;
            if !close {
                for f in &mut old {
                    f.reuse().await;
                }
            }
            for f in &mut fresh {
                f.reuse().await;
            }
            let check = Flow::open(self.mixed, self.dest, socks).await;
            assert_eq!(check.via, post.via);
        }
        post.reuse().await;
        reference.reuse().await;
        json!({"case":case,"protocol":transport(socks),"old":old.len(),"new":fresh.len(),
            "changed":changed,"cleanup":close,"retained_new":fresh.len(),"saved":self.saved(),
            "retry":denied,"post":post.via as char})
    }

    async fn invalid_receipts(&self, reply: &Value, old: &mut Flow, new: &mut Flow) {
        let mut previous = self.stream.clone();
        previous["stream_id"] = json!(999999);
        for args in [
            json!({"expected":self.stream,"before_ns":"0"}),
            json!({"expected":self.stream,"before_ns":123}),
            json!({"expected":self.stream,"before_ns":"99999999999999999999999"}),
            json!({"expected":self.stream}),
            json!({"expected":previous,"before_ns":reply["close_before_ns"]}),
            json!({"expected":self.stream,"before_ns":reply["close_before_ns"],"target":"A"}),
        ] {
            assert!(
                call(&self.app, "close_previous_connections", args)
                    .await
                    .is_err()
            );
            old.reuse().await;
            new.reuse().await;
        }
    }
}
