//! Match the two Windows batches: 64 combined, 48 switching, 16 save
//! refusals. Every group has two warm sockets, five simultaneous pairs
//! and one positive control opened after the dashboard acknowledges.
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use crate::commands::controller::client_from_app;
use futures_util::future::join_all;
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{
    Scenario, call, cleanup, evidence::Evidence, mode, relay::Relay, select, traffic::Flow,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    ToB,
    ToA,
    Denied,
    Global,
}

impl Action {
    pub(super) const ALL: [Self; 4] = [Self::ToB, Self::ToA, Self::Denied, Self::Global];

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::ToB => "B",
            Self::ToA => "A",
            Self::Denied => "blocked",
            Self::Global => "global",
        }
    }

    pub(super) fn endpoints(self) -> (&'static str, &'static str) {
        match self {
            Self::ToA => ("B", "A"),
            _ => ("A", "B"),
        }
    }
}

impl Scenario {
    pub(super) async fn overlaps(&mut self, id: &str, gate: &Relay) {
        let mut log = Evidence::create("overlaps");
        let mut boundaries = Evidence::create("boundaries");
        let mut batches = [0; 3];
        let mut total = [0; 3];
        for (batch, actions) in [
            &Action::ALL[..],
            &[Action::ToB, Action::ToA, Action::Global][..],
            &[Action::Denied][..],
        ]
        .into_iter()
        .enumerate()
        {
            // Keep the original 16 rounds unforced. Add two more per action
            // to guarantee both sides of the change independent of scheduling.
            for round in 0..18 {
                for &action in actions {
                    // Only the Windows worker can deny atomic replacement
                    // through file sharing. Never count a macOS substitute.
                    if !cfg!(windows) && action == Action::Denied {
                        continue;
                    }
                    let result = timeout(
                        Duration::from_secs(15),
                        Box::pin(self.overlap(id, gate, action, round)),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("stalled: batch {batch} round {round} {action:?}"));
                    let (mut row, retired, kept, retried) = result;
                    row["batch"] = json!(["race", "03overlap", "04overlap"][batch]);
                    if round >= 16 {
                        boundaries.record(row);
                        continue;
                    }
                    log.record(row);
                    batches[batch] += 1;
                    total[0] += retired;
                    total[1] += kept;
                    total[2] += retried;
                }
            }
            println!("Route overlap batch {batch}: {} groups", batches[batch]);
        }
        let expected = if cfg!(windows) {
            [64, 48, 16]
        } else {
            [48, 48, 0]
        };
        assert_eq!(batches, expected);
        let count = batches.iter().sum::<usize>() * 13;
        assert_eq!(total[0] + total[1], count);
        println!(
            "Overlaps: {count} sockets, {} retired, {} preserved, {} rechecked after save retry",
            total[0], total[1], total[2]
        );
    }

    pub(super) async fn reset(&mut self, action: Action) {
        call(
            &self.app,
            "stop_connections_stream",
            json!({"expected":self.stream}),
        )
        .await
        .unwrap();
        mode(&self.app, "Rule").await;
        let (from, _) = action.endpoints();
        let saved = select(&self.app, from).await;
        assert!(saved["save_error"].is_null());
        assert_eq!(self.saved(), from);
    }

    pub(super) async fn start_stream(&mut self) {
        self.stream = call(&self.app, "start_connections_stream", json!({}))
            .await
            .unwrap();
    }
    pub(super) async fn change(&self, action: Action) -> Value {
        if action == Action::Global {
            mode(&self.app, "Global").await
        } else {
            select(&self.app, action.endpoints().1).await
        }
    }

    async fn overlap(
        &mut self,
        id: &str,
        gate: &Relay,
        action: Action,
        round: usize,
    ) -> (Value, usize, usize, usize) {
        let enabled = round % 4 != 3;
        let (from, to) = action.endpoints();
        self.reset(action).await;
        let mut flows = vec![Flow::open(self.mixed, self.dest, false).await];
        self.start_stream().await;
        let client = client_from_app(&self.app).unwrap();
        let prior = client.connections().await.unwrap();
        let warm_id = flows[0].tracker(&prior).id.clone();
        flows.push(Flow::open(self.mixed, self.dest, true).await);
        assert!(flows.iter().all(|f| f.via == from.as_bytes()[0]));
        let denied = action == Action::Denied;
        let pin = denied.then(|| self.refuse_save(id));
        let start = Instant::now();
        let (mixed, dest) = (self.mixed, self.dest);
        let clients = || {
            join_all((0..10).map(|n| async move {
                let offset = if round % 3 == 1 { n / 2 } else { 0 };
                if offset > 0 {
                    tokio::time::sleep(Duration::from_millis(offset)).await;
                }
                let opened = start.elapsed().as_micros();
                let flow = Flow::open(mixed, dest, n % 2 == 1).await;
                (flow, opened, start.elapsed().as_micros())
            }))
        };
        let window = match round {
            16 => "before",
            17 => "after",
            _ => "race",
        };
        let armed = (window != "race").then(|| gate.arm());
        let ((reply, reply_us), racing) = tokio::join!(
            async {
                let r = self.change(action).await;
                (r, start.elapsed().as_micros())
            },
            async {
                let Some((before, after)) = armed else {
                    return clients().await;
                };
                let forward = before.reach().await;
                if window == "before" {
                    let result = clients().await;
                    forward.send(()).unwrap();
                    after.reach().await.send(()).unwrap();
                    result
                } else {
                    forward.send(()).unwrap();
                    let respond = after.reach().await;
                    let result = clients().await;
                    respond.send(()).unwrap();
                    result
                }
            }
        );
        assert_eq!(reply["live_changed"], true);
        assert_eq!(reply["save_error"].is_string(), denied);
        let persisted = if denied || action == Action::Global {
            from
        } else {
            to
        };
        assert_eq!(self.saved(), persisted);
        assert!(racing.iter().any(|(_, issued, _)| *issued < reply_us));
        let mut timings = vec![Value::Null; 2];
        for (flow, opened, done) in racing {
            if window != "race" {
                assert!(done <= reply_us);
                assert_eq!(
                    flow.via,
                    (if window == "before" { from } else { to }).as_bytes()[0]
                );
            }
            flows.push(flow);
            timings.push(json!([opened, done]));
        }
        let at = start.elapsed().as_micros();
        flows.push(Flow::open(self.mixed, self.dest, false).await);
        timings.push(json!([at, start.elapsed().as_micros()]));
        assert_eq!(flows.len(), 13);
        assert_eq!(flows[12].via, to.as_bytes()[0]);
        let snapshot = client.connections().await.unwrap();
        let prior = flows[0].tracker(&snapshot);
        let fresh = flows[12].tracker(&snapshot);
        assert_eq!(prior.id, warm_id);
        if action == Action::Global {
            assert_ne!(prior.rule, fresh.rule);
        }
        let mut unique = HashSet::new();
        for flow in &flows {
            let tr = flow.tracker(&snapshot);
            assert!(unique.insert(&tr.id));
            assert_eq!(tr.chains.first().unwrap().as_bytes(), [flow.via]);
            let expected = if flow.via == from.as_bytes()[0] {
                prior
            } else {
                fresh
            };
            assert_eq!(tr.rule, expected.rule);
            assert_eq!(tr.chains, expected.chains);
        }
        let cleanup_us = start.elapsed().as_micros();
        let requested = super::disconnect(true, enabled, false, true, true);
        assert_eq!(requested, enabled);
        if requested {
            cleanup(&self.app, &self.stream, &reply).await.unwrap();
        }
        let after = client.connections().await.unwrap();
        let mut rows = Vec::new();
        let mut survivors = Vec::new();
        for (i, flow) in flows.iter_mut().enumerate() {
            let tr = flow.tracker(&snapshot);
            let old = flow.via == from.as_bytes()[0];
            let close = enabled && old;
            assert_eq!(after.connections.iter().any(|x| x.id == tr.id), !close);
            let role = match i {
                0 => "prior".into(),
                1 => "late".into(),
                12 => "postack".into(),
                _ => format!(
                    "{}{}",
                    if i % 2 == 0 { "connect" } else { "socks5" },
                    (i - 2) / 2
                ),
            };
            if close {
                flow.closed().await;
            } else {
                flow.reuse().await;
                assert_eq!(flow.tracker(&after).id, tr.id);
                survivors.push(i);
            }
            rows.push(json!({"role":role,"peer":flow.via as char,"id":tr.id,
                "protocol":if i%2==0{"connect"}else{"socks5"},
                "start":tr.start,"chain":tr.chains,"rule":tr.rule,"port":tr.metadata.source_port,
                "timing_us":timings[i],"closed":close,"reused":!close,"retried":false}));
        }
        drop(pin);
        if denied {
            let retry = select(&self.app, to).await;
            assert_eq!(retry["live_changed"], false);
            assert!(retry["close_before_ns"].is_null() && retry["save_error"].is_null());
            assert_eq!(self.saved(), to);
            let cold = client.connections().await.unwrap();
            for &i in &survivors {
                let flow = &mut flows[i];
                flow.reuse().await;
                assert_eq!(flow.tracker(&cold).id, flow.tracker(&snapshot).id);
                rows[i]["retried"] = json!(true);
            }
        }
        let kept = survivors.len();
        let row = json!({"round":round,"action":action.name(),"enabled":enabled,
            "window":window,"old":from,"new":to,"reply_us":reply_us,"cleanup_us":cleanup_us,
            "receipt":reply["close_before_ns"],"save_error":denied,"saved":persisted,
            "final_saved":self.saved(),"flows":rows});
        (row, 13 - kept, kept, if denied { kept } else { 0 })
    }
}
