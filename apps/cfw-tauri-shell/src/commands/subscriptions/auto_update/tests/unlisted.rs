//! What the dashboard reads while the stored profiles cannot be listed.

use super::*;

/// The interval stays in force and can be changed. Only what the attempts
/// left cannot be matched to the stored profiles: none of it is shown, and
/// the reason is.
#[test]
fn profiles_that_cannot_be_listed_leave_the_interval_shown_without_notes() {
    let updates = following(UpdateInterval::Daily);
    let work = subscription("work");
    assert_eq!(updates.remember(&work, CLOCK, Outcome::Waiting), Ok(true));

    let read = listed_view(&updates, Err("profile entry is not canonical".into()));
    assert_eq!(
        serde_json::to_value(read.expect("the interval is read")).expect("serialize"),
        serde_json::json!({
            "interval": "daily",
            "profiles_unavailable": "profile entry is not canonical",
        })
    );
    assert_eq!(updates.followed(), UpdateInterval::Daily);

    // What the attempts left is kept for a read that lists the profiles.
    let read = listed_view(&updates, Ok(vec![work]));
    assert_eq!(
        serde_json::to_value(read.expect("read")).expect("serialize"),
        serde_json::json!({
            "interval": "daily",
            "profiles": [{ "id": "work", "attempted_epoch_secs": CLOCK, "state": "waiting" }],
        })
    );
}

/// A listed profile that is gone, or was saved since, loses its note.
#[test]
fn listed_profiles_drop_the_notes_they_no_longer_match() {
    let updates = following(UpdateInterval::Weekly);
    let work = subscription("work");
    let home = subscription("home");
    assert_eq!(updates.remember(&work, CLOCK, Outcome::Waiting), Ok(true));
    assert_eq!(
        updates.remember(&home, CLOCK, Outcome::failed("timed out")),
        Ok(true)
    );
    let saved_since = ProfileRecord {
        created_epoch_secs: SAVED + 1,
        ..work
    };

    let read = listed_view(&updates, Ok(vec![saved_since]));
    assert_eq!(
        serde_json::to_value(read.expect("read")).expect("serialize"),
        serde_json::json!({ "interval": "weekly", "profiles": [] })
    );
}
