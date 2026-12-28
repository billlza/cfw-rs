use super::{
    ProfileRepository, Scenario, cleanup, mode, select,
    traffic::{Flow, Receiver},
};
use crate::commands::controller::client_from_app;

impl Scenario {
    pub(super) async fn exercise(&self, a: &mut Receiver, id: &str) {
        assert_eq!(self.saved(), "A");
        assert_eq!(mode(&self.app, "Rule").await["live_changed"], false);
        self.selector_rounds(a, id).await;
        self.mode_rounds().await;
        self.external_change().await;
        self.mode_priority().await;
        self.rapid_switches().await;
    }

    pub(super) fn saved(&self) -> String {
        ProfileRepository::new(&self.root)
            .require_selected()
            .unwrap()
            .profile
            .proxy_selections()["Group"]
            .clone()
    }

    pub(super) fn refuse_save(&self, id: &str) -> std::fs::File {
        super::lock_profile(&self.root, id)
    }
}

pub(super) fn lock_profile(root: &std::path::Path, id: &str) -> std::fs::File {
    let file = root.join(format!("{id}.profile.json"));
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    options.open(file).unwrap()
}

impl Scenario {
    async fn selector_rounds(&self, a: &mut Receiver, id: &str) {
        let file = self.root.join(format!("{id}.profile.json"));
        assert!(file.is_file());
        for round in 0..8 {
            // The last pair models the dashboard with cleanup disabled. The UI
            // issues no follow-up command on these transitions.
            let enabled = round < 6;
            let refuse = cfg!(windows) && matches!(round, 2 | 6);
            let (from, to) = if round % 2 == 0 {
                ("A", "B")
            } else {
                ("B", "A")
            };
            let mut old = Flow::open(self.mixed, self.dest, true).await;
            assert_eq!(old.via, from.as_bytes()[0]);
            let mut other = Flow::open(self.mixed, self.independent, false).await;
            assert_eq!(other.via, b'A');
            let same = select(&self.app, from).await;
            assert_eq!(same["live_changed"], false);
            assert!(same["close_before_ns"].is_null());
            old.reuse().await;
            let pin = refuse.then(|| self.refuse_save(id));
            let (_, release) = other.begin_write(a).await;
            let (reply, mut racing) = tokio::join!(
                select(&self.app, to),
                futures_util::future::join_all((0..10).map(|n| Flow::open(
                    self.mixed,
                    self.dest,
                    n % 2 == 0
                )))
            );
            assert_eq!(reply["live_changed"], true);
            assert_eq!(reply["save_error"].is_string(), refuse);
            assert_eq!(self.saved(), if refuse { from } else { to });
            let mut fresh = Flow::open(self.mixed, self.dest, false).await;
            assert_eq!(fresh.via, to.as_bytes()[0]);
            old.reuse().await;
            if enabled {
                cleanup(&self.app, &self.stream, &reply).await.unwrap();
                old.closed().await;
                assert!(cleanup(&self.app, &self.stream, &reply).await.is_err());
            } else {
                old.reuse().await;
            }
            release.send(()).unwrap();
            other.response().await;
            other.reuse().await;
            fresh.reuse().await;
            for flow in &mut racing {
                assert!(flow.via == old.via || flow.via == fresh.via);
                if enabled && flow.via == old.via {
                    flow.closed().await;
                } else {
                    flow.reuse().await;
                }
            }
            drop(pin);
            let retry = select(&self.app, to).await;
            assert_eq!(retry["live_changed"], false);
            assert!(retry["save_error"].is_null() && retry["close_before_ns"].is_null());
            assert_eq!(self.saved(), to);
            fresh.reuse().await;
            other.reuse().await;
            if !enabled {
                // A delayed message for the original switch must be invalid
                // after the save-only retry, even if it has not been used.
                assert!(cleanup(&self.app, &self.stream, &reply).await.is_err());
                old.reuse().await;
            }
            for flow in racing
                .iter_mut()
                .filter(|flow| !enabled || flow.via == fresh.via)
            {
                flow.reuse().await;
            }
            assert!(matches!(
                a.commits.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
            let retained = racing.iter().filter(|flow| flow.via == fresh.via).count();
            println!(
                "selector round {round}: new {retained}/10, old {}, cleanup={enabled}, independent write acknowledged once, save refused={refuse}, reselect kept survivors",
                10 - retained
            );
        }
    }

    async fn mode_rounds(&self) {
        let client = client_from_app(&self.app).unwrap();
        // Change rules, preserving the very same physical exit in one direction.
        for (next, from, to) in [
            ("Global", b'A', b'A'),
            ("Direct", b'A', b'D'),
            ("Rule", b'D', b'A'),
        ] {
            let mut old = Flow::open(self.mixed, self.dest, false).await;
            assert_eq!(old.via, from);
            let (reply, mut racing) = tokio::join!(
                mode(&self.app, next),
                futures_util::future::join_all((0..10).map(|n| Flow::open(
                    self.mixed,
                    self.dest,
                    n % 2 == 0
                )))
            );
            let mut fresh = Flow::open(self.mixed, self.dest, true).await;
            assert_eq!(fresh.via, to);
            // The old and new flow can share the same physical exit. Compare
            // with the two observed controls independently of the cleanup code.
            let snapshot = client.connections().await.unwrap();
            let before = old.rule(&snapshot);
            let after = fresh.rule(&snapshot);
            assert_ne!(before, after);
            cleanup(&self.app, &self.stream, &reply).await.unwrap();
            old.closed().await;
            fresh.reuse().await;
            let mut retained = 0;
            for flow in &mut racing {
                let rule = flow.rule(&snapshot);
                if rule == before {
                    assert_eq!(flow.via, from);
                    flow.closed().await;
                } else {
                    assert_eq!(rule, after);
                    assert_eq!(flow.via, to);
                    flow.reuse().await;
                    retained += 1;
                }
            }
            println!(
                "mode {next}: new {retained}/10, old {} retired, controls passed",
                10 - retained
            );
        }
    }

    async fn external_change(&self) {
        let client = client_from_app(&self.app).unwrap();
        // The controller can also change independently of the dashboard. A
        // matching stream and revision alone cannot authorize the stale reply.
        let stale = select(&self.app, "B").await;
        let mut on_b = Flow::open(self.mixed, self.dest, true).await;
        client.select_proxy("Group", "A").await.unwrap();
        let mut on_a = Flow::open(self.mixed, self.dest, false).await;
        assert_eq!((on_b.via, on_a.via), (b'B', b'A'));
        assert!(cleanup(&self.app, &self.stream, &stale).await.is_err());
        assert_eq!(self.saved(), "B");
        let resaved = select(&self.app, "A").await;
        assert_eq!(resaved["live_changed"], false);
        assert!(resaved["close_before_ns"].is_null() && resaved["save_error"].is_null());
        assert_eq!(self.saved(), "A");
        on_a.reuse().await;
        on_b.reuse().await;
        println!("out-of-band change: stale cleanup rejected, save-only retry kept both sockets");
    }

    async fn mode_priority(&self) {
        // The same port rule that survives a selector change is shadowed by
        // Global, so this time it must be retired. Verify both directions.
        let node = select(&self.app, "B").await;
        cleanup(&self.app, &self.stream, &node).await.unwrap();
        let mut prior = Flow::open(self.mixed, self.independent, true).await;
        let to_global = mode(&self.app, "Global").await;
        let mut switched = Flow::open(self.mixed, self.independent, false).await;
        assert_eq!((prior.via, switched.via), (b'A', b'B'));
        cleanup(&self.app, &self.stream, &to_global).await.unwrap();
        prior.closed().await;
        switched.reuse().await;
        let to_normal = mode(&self.app, "Rule").await;
        let mut again = Flow::open(self.mixed, self.independent, true).await;
        assert_eq!(again.via, b'A');
        cleanup(&self.app, &self.stream, &to_normal).await.unwrap();
        switched.closed().await;
        again.reuse().await;
        let node = select(&self.app, "A").await;
        cleanup(&self.app, &self.stream, &node).await.unwrap();
        again.reuse().await;
        println!("mode priority: explicit A to global B and back passed");
    }

    async fn rapid_switches(&self) {
        // A late callback must never delete A following a rapid A -> B -> A.
        let to_b = select(&self.app, "B").await;
        let mut middle = Flow::open(self.mixed, self.dest, true).await;
        let to_a = select(&self.app, "A").await;
        let mut restored = Flow::open(self.mixed, self.dest, false).await;
        assert!(cleanup(&self.app, &self.stream, &to_b).await.is_err());
        cleanup(&self.app, &self.stream, &to_a).await.unwrap();
        middle.closed().await;
        restored.reuse().await;
        // When the first cleanup is superseded, the new one also needs to
        // retire the older Direct flow, which precedes Global in rule order.
        let direct = mode(&self.app, "Direct").await;
        let mut old_direct = Flow::open(self.mixed, self.dest, false).await;
        assert_eq!(old_direct.via, b'D');
        let global = mode(&self.app, "Global").await;
        let mut old_global = Flow::open(self.mixed, self.dest, false).await;
        let rule = mode(&self.app, "Rule").await;
        let mut current = Flow::open(self.mixed, self.dest, true).await;
        assert!(cleanup(&self.app, &self.stream, &direct).await.is_err());
        assert!(cleanup(&self.app, &self.stream, &global).await.is_err());
        cleanup(&self.app, &self.stream, &rule).await.unwrap();
        old_direct.closed().await;
        old_global.closed().await;
        restored.reuse().await;
        current.reuse().await;
    }
}
