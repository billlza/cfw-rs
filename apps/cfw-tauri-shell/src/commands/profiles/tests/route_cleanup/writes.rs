//! Hold replies after the receiver has recorded the full payload. A missing
//! response on a retired route must not be mistaken for a missing commit.
use super::{
    Scenario, call, cleanup,
    controls::transport,
    disconnect,
    evidence::Evidence,
    matrix::Action,
    mode, select,
    traffic::{Flow, Receiver},
};
use serde_json::{Value, json};

const CASES: [&str; 10] = [
    "same",
    "rejected",
    "keep",
    "close",
    "back",
    "fail-save",
    "fail-keep",
    "mode-global",
    "mode-direct",
    "mode-same",
];

fn receiver<'a>(endpoints: &'a mut [&mut Receiver; 3], tag: u8) -> &'a mut Receiver {
    let index = match tag {
        b'A' => 0,
        b'B' => 1,
        b'D' => 2,
        _ => panic!("unexpected receiver"),
    };
    endpoints[index]
}

impl Scenario {
    pub(super) async fn pending_writes(&mut self, id: &str, mut endpoints: [&mut Receiver; 3]) {
        let mut log = Evidence::create("writes");
        let mut n = 0;
        for round in 0..3 {
            for socks in [false, true] {
                for case in CASES {
                    if !cfg!(windows) && case.starts_with("fail-") {
                        continue;
                    }
                    let mut result =
                        Box::pin(self.write_case(id, case, socks, &mut endpoints)).await;
                    result["round"] = json!(round);
                    log.record(result);
                    n += 1;
                }
            }
        }
        let committed = endpoints.iter().map(|r| r.count()).sum::<usize>();
        assert_eq!(n, if cfg!(windows) { 60 } else { 48 });
        assert_eq!(committed, n * 5);
        println!("Verified {n} pending-write groups, {committed} unique commits");
    }

    pub(super) async fn write_case(
        &mut self,
        id: &str,
        case: &str,
        socks: bool,
        peers: &mut [&mut Receiver; 3],
    ) -> Value {
        let shared = self.suite == super::Suite::SameDirectExit;
        let from = if case == "back" { b'B' } else { b'A' };
        let to = match case {
            "same" | "rejected" | "back" | "mode-same" => b'A',
            "mode-direct" if shared => b'A',
            "mode-direct" => b'D',
            _ => b'B',
        };
        let denied = case.starts_with("fail-");
        let enabled = !matches!(case, "keep" | "fail-keep");
        let is_mode = case.starts_with("mode-");
        self.reset(if from == b'A' {
            Action::ToB
        } else {
            Action::ToA
        })
        .await;
        let mut held = Vec::new();
        for (port, via) in [
            (self.independent, b'A'),
            (self.dest, from),
            (self.dest, from),
        ] {
            if held.len() == 2 {
                self.start_stream().await;
            }
            let mut flow = Flow::open(self.mixed, port, socks).await;
            assert_eq!(flow.via, via);
            let endpoint = if shared && port == self.independent {
                &mut *peers[2]
            } else {
                receiver(peers, via)
            };
            let event = flow.begin_write(endpoint).await;
            held.push((flow, event));
        }
        let pin = denied.then(|| self.refuse_save(id));
        let reply = match case {
            "mode-global" => mode(&self.app, "Global").await,
            "mode-direct" => mode(&self.app, "Direct").await,
            "mode-same" => mode(&self.app, "Rule").await,
            "rejected" => {
                assert!(
                    call(
                        &self.app,
                        "select_proxy",
                        json!({"group":"Group","proxy":"missing"})
                    )
                    .await
                    .is_err()
                );
                Value::Null
            }
            _ => select(&self.app, if to == b'A' { "A" } else { "B" }).await,
        };
        let mut fresh = Flow::open(self.mixed, self.dest, socks).await;
        assert_eq!(fresh.via, to);
        let event = fresh.begin_write(receiver(peers, to)).await;
        held.push((fresh, event));
        assert_eq!(reply["save_error"].is_string(), denied);
        let close = disconnect(reply["live_changed"] == true, enabled, false, true, true);
        assert_eq!(
            close,
            matches!(
                case,
                "close" | "back" | "fail-save" | "mode-global" | "mode-direct"
            )
        );
        if close {
            cleanup(&self.app, &self.stream, &reply).await.unwrap();
        }
        let mut after = Flow::open(self.mixed, self.dest, socks).await;
        assert_eq!(after.via, to);
        let event = after.begin_write(receiver(peers, to)).await;
        held.push((after, event));
        let mut receipts = Vec::new();
        let mut kept = Vec::new();
        for (pos, (mut flow, (digest, release))) in held.into_iter().enumerate() {
            // The port rule does not use Group. Global and Direct, however,
            // preempt that rule in this projected profile.
            let retired = close && (pos == 1 || pos == 2 || (pos == 0 && is_mode));
            if retired {
                flow.closed().await;
            }
            release.send(()).unwrap();
            receipts.push(
                json!({"position":pos,"peer":flow.via as char,"body_sha256":digest,"ack":!retired}),
            );
            if !retired {
                flow.response().await;
                flow.reuse().await;
                kept.push(flow);
            }
        }
        if let Some(lock) = pin {
            assert_eq!(self.saved(), "A");
            drop(lock);
            self.retry("B").await;
            for f in &mut kept {
                f.reuse().await;
            }
        }
        json!({"case":case,"protocol":transport(socks),"cleanup":close,"receipts":receipts})
    }
}
