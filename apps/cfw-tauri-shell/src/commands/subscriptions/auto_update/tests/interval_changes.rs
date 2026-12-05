//! A look belongs to the interval it began under. Once that interval has
//! changed, even if the change was undone before the look's next step, the
//! look ends: a download that ends after the change is neither saved nor
//! noted, and a save under way is completed without a note.

use cfw_core::{AppPaths, SettingsStore};

use super::*;

/// Changes of the followed interval that leave it as it was.
fn undone_changes() -> [(&'static str, [UpdateInterval; 2]); 2] {
    [
        (
            "turned off and on again",
            [UpdateInterval::Off, UpdateInterval::Daily],
        ),
        (
            "another interval and back",
            [UpdateInterval::Weekly, UpdateInterval::Daily],
        ),
    ]
}

fn follow_each(updates: &SubscriptionUpdates, intervals: [UpdateInterval; 2]) {
    for interval in intervals {
        updates.follow(interval).expect("follow");
    }
}

/// What the scheduler's look asks before each step besides: whether the
/// interval it was given is the followed one.
fn still_daily(updates: &SubscriptionUpdates) -> bool {
    updates.followed() == UpdateInterval::Daily
}

fn due() -> Vec<ProfileRecord> {
    vec![subscription("a"), subscription("b")]
}

#[tokio::test]
async fn a_change_undone_during_a_download_ends_the_look_unsaved() {
    for (name, intervals) in undone_changes() {
        let updates = following(UpdateInterval::Daily);
        let saves = Cell::new(0_usize);
        let mut looked = Looked::default();
        let result = attempt_each(
            updates.begin_look(),
            due(),
            || still_daily(&updates),
            |_due| {
                follow_each(&updates, intervals);
                std::future::ready(())
            },
            |()| {
                saves.set(saves.get() + 1);
                std::future::ready(Refresh::Left(Outcome::Waiting))
            },
            || Ok(CLOCK),
            &mut looked,
        )
        .await;
        assert_eq!(result, Ok(()), "{name}");
        assert_eq!(saves.get(), 0, "{name}");
        assert_eq!(looked, Looked::default(), "{name}");
        assert_eq!(notes(&updates), serde_json::json!([]), "{name}");
    }
}

/// A look begins before it reads which subscriptions are due, which takes
/// its time too: a change undone meanwhile ends it before any download.
#[tokio::test]
async fn a_change_undone_before_the_first_download_ends_the_look() {
    for (name, intervals) in undone_changes() {
        let updates = following(UpdateInterval::Daily);
        let ledger = updates.begin_look();
        follow_each(&updates, intervals);
        let downloads = Cell::new(0_usize);
        let mut looked = Looked::default();
        let result = attempt_each(
            ledger,
            due(),
            || still_daily(&updates),
            |_due| {
                downloads.set(downloads.get() + 1);
                std::future::ready(())
            },
            |()| std::future::ready(Refresh::Left(Outcome::Waiting)),
            || Ok(CLOCK),
            &mut looked,
        )
        .await;
        assert_eq!(result, Ok(()), "{name}");
        assert_eq!(downloads.get(), 0, "{name}");
        assert_eq!(looked, Looked::default(), "{name}");
        assert_eq!(notes(&updates), serde_json::json!([]), "{name}");
    }
}

#[tokio::test]
async fn a_change_undone_during_a_save_completes_it_without_a_note_and_ends_the_look() {
    // What the save of "a" came to, and what the look then tells the
    // dashboard: a profile saved again is reported, a note is not kept.
    let outcomes: [fn() -> (Refresh, Looked); 2] = [
        || (Refresh::Left(Outcome::Waiting), Looked::default()),
        || {
            (
                Refresh::Updated(saved_again("a")),
                Looked {
                    changed: false,
                    updated: vec![saved_again("a")],
                },
            )
        },
    ];
    for (name, intervals) in undone_changes() {
        for (outcome, expected) in outcomes.map(|outcome| outcome()) {
            let updates = following(UpdateInterval::Daily);
            let downloaded = RefCell::new(Vec::new());
            let outcome = Cell::new(Some(outcome));
            let mut looked = Looked::default();
            let result = attempt_each(
                updates.begin_look(),
                due(),
                || still_daily(&updates),
                |due| {
                    downloaded.borrow_mut().push(due.id.clone());
                    std::future::ready(due.id)
                },
                |_id: String| {
                    follow_each(&updates, intervals);
                    std::future::ready(outcome.take().expect("one save"))
                },
                || Ok(CLOCK),
                &mut looked,
            )
            .await;
            assert_eq!(result, Ok(()), "{name}");
            assert_eq!(downloaded.into_inner(), ["a"], "{name}");
            assert_eq!(looked, expected, "{name}");
            assert_eq!(notes(&updates), serde_json::json!([]), "{name}");
        }
    }
}

/// Each read of the stored interval follows it again, and the dashboard reads
/// it whenever it shows the setting: that is no change, and the look goes on.
#[tokio::test]
async fn the_same_interval_followed_again_is_no_change() {
    let updates = following(UpdateInterval::Daily);
    let mut looked = Looked::default();
    let result = attempt_each(
        updates.begin_look(),
        due(),
        || still_daily(&updates),
        |due| {
            updates.follow(UpdateInterval::Daily).expect("daily again");
            std::future::ready(due.id)
        },
        |_id: String| {
            updates.follow(UpdateInterval::Daily).expect("daily again");
            std::future::ready(Refresh::Left(Outcome::Waiting))
        },
        || Ok(CLOCK),
        &mut looked,
    )
    .await;
    assert_eq!(result, Ok(()));
    assert!(looked.changed);
    assert_eq!(
        notes(&updates),
        serde_json::json!([
            { "id": "a", "attempted_epoch_secs": CLOCK, "state": "waiting" },
            { "id": "b", "attempted_epoch_secs": CLOCK, "state": "waiting" },
        ])
    );
}

/// An interval that cannot be read leaves background updates off, as it
/// does at startup: the dashboard is given the reason, and a look under way
/// ends. Once the file is put right, the interval in it is followed.
#[tokio::test]
async fn an_interval_that_cannot_be_read_turns_updates_off() {
    let root = tempfile::TempDir::new().expect("temporary directory");
    let store = SettingsStore::new(AppPaths::from_app_home(root.path().join("app")));
    UpdateInterval::Weekly.store(&store).expect("store weekly");
    let file = store
        .paths()
        .app_home
        .join("cfw-subscription-settings.json");
    let weekly = std::fs::read(&file).expect("stored interval");
    // A later build may store an interval that this one does not know.
    std::fs::write(
        &file,
        br#"{"schema_version":1,"settings":{"interval":"monthly"}}"#,
    )
    .expect("unknown interval");
    let updates = following(UpdateInterval::Daily);
    let ledger = updates.begin_look();
    assert_eq!(
        updates.remember(&subscription("a"), CLOCK, Outcome::Waiting),
        Ok(true)
    );
    let refused = follow_interval_in(&updates, Ok(store.clone()))
        .await
        .expect_err("an interval this build does not know");
    assert!(refused.contains("monthly"), "{refused}");
    assert_eq!(updates.followed(), UpdateInterval::Off);
    assert!(ledger.interval_changed());
    assert_eq!(
        view(&updates),
        serde_json::json!({ "interval": "off", "profiles": [] })
    );
    // Put right by hand, the file is read again and its interval followed.
    std::fs::write(&file, weekly).expect("weekly again");
    assert_eq!(follow_interval_in(&updates, Ok(store)).await, Ok(()));
    assert_eq!(updates.followed(), UpdateInterval::Weekly);
    // Settings that cannot be found hold no interval to follow either.
    assert_eq!(
        follow_interval_in(&updates, Err("no settings folder".to_owned())).await,
        Err("no settings folder".to_owned())
    );
    assert_eq!(updates.followed(), UpdateInterval::Off);
}
