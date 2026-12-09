//! The order of the checks for updates and of the rechecks, driven with
//! checks and rechecks whose answers and turns the tests give.

use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Waker};

use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::*;

/// The checks made and the turns the rechecks took, in the order they came.
#[derive(Clone, Default)]
struct Turns(Arc<Mutex<Vec<&'static str>>>);

impl Turns {
    fn take(&self, name: &'static str) {
        self.0.lock().expect("turns").push(name);
    }

    fn taken(&self) -> Vec<&'static str> {
        self.0.lock().expect("turns").clone()
    }
}

/// A check named `name`, answered as the test says, which notes its turn as
/// it is made. A check that joined another is never made.
fn check(
    turns: &Turns,
    name: &'static str,
) -> (
    oneshot::Sender<Result<serde_json::Value>>,
    impl Future<Output = Result<serde_json::Value>> + Send + 'static,
) {
    let (answer, answered) = oneshot::channel();
    let turns = turns.clone();
    let made = async move {
        turns.take(name);
        answered.await.expect("the test answers each check made")
    };
    (answer, made)
}

/// Asks `line` for a check, in a task of its own.
fn ask_check(
    line: &Arc<CheckLine>,
    check: impl Future<Output = Result<serde_json::Value>> + Send + 'static,
) -> JoinHandle<CheckAnswer> {
    let line = Arc::clone(line);
    tokio::spawn(async move { line.check(check).await })
}

/// Asks `line` for the turn of a recheck named `name`, in a task of its own,
/// which notes the turn and holds it until the test releases it.
fn ask_recheck(
    line: &Arc<CheckLine>,
    turns: &Turns,
    name: &'static str,
) -> (oneshot::Sender<()>, JoinHandle<Result<()>>) {
    let line = Arc::clone(line);
    hold_turn(turns, name, async move { line.recheck_turn().await })
}

/// Waits for the turn of the recheck whose place in line is `place`, in a
/// task of its own, as `ask_recheck` does.
fn wait_for_turn(
    place: Place,
    turns: &Turns,
    name: &'static str,
) -> (oneshot::Sender<()>, JoinHandle<Result<()>>) {
    hold_turn(turns, name, async move { Ok(place.await) })
}

/// Waits for `turn` in a task of its own, which notes the turn as `name`
/// and holds it until the test releases it.
fn hold_turn(
    turns: &Turns,
    name: &'static str,
    turn: impl Future<Output = Result<OwnedMutexGuard<()>>> + Send + 'static,
) -> (oneshot::Sender<()>, JoinHandle<Result<()>>) {
    let (release, released) = oneshot::channel();
    let turns = turns.clone();
    let held = tokio::spawn(async move {
        let _turn = turn.await?;
        turns.take(name);
        released.await.expect("the test releases each turn taken");
        Ok(())
    });
    (release, held)
}

/// Spends the budget Tokio gives the task that runs the test, as a busy
/// task may have spent it when it asks for a place in line.
fn spend_budget() {
    let mut context = Context::from_waker(Waker::noop());
    let spent = (0..1024).any(|_| {
        pin!(tokio::task::consume_budget())
            .poll(&mut context)
            .is_pending()
    });
    assert!(spent, "the task has spent its budget");
}

/// Lets every task that can go on do so.
async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

/// What `task` ended with, once every task that can go on did so. A task
/// that has not ended by then fails the test, where awaiting it would wait
/// for what may never come.
async fn ended<T>(task: JoinHandle<T>, what: &str) -> T {
    settle().await;
    assert!(task.is_finished(), "{what} has ended");
    task.await.expect("the task did not panic")
}

fn found(version: &str) -> serde_json::Value {
    serde_json::json!({ "available": true, "version": version })
}

#[tokio::test]
async fn a_check_asked_for_while_one_is_under_way_joins_it_and_is_answered_as_it_is() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, first) = check(&turns, "first");
    let first = ask_check(&line, first);
    settle().await;
    let (_unmade, second) = check(&turns, "second");
    let second = ask_check(&line, second);
    settle().await;
    assert!(
        !second.is_finished(),
        "the second check waits for the answer of the first"
    );
    answer
        .send(Ok(found("0.5.2")))
        .expect("the first check is made");
    assert_eq!(
        ended(first, "the first check").await.expect("answer"),
        found("0.5.2")
    );
    assert_eq!(turns.taken(), ["first"], "the second check is not made");
    assert_eq!(
        ended(second, "the second check").await.expect("answer"),
        found("0.5.2")
    );
}

#[tokio::test]
async fn a_check_that_fails_fails_every_check_that_joined_it() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, first) = check(&turns, "first");
    let first = ask_check(&line, first);
    settle().await;
    let (_unmade, second) = check(&turns, "second");
    let second = ask_check(&line, second);
    settle().await;
    assert!(!second.is_finished(), "the second check joins the first");
    answer
        .send(Err(UpdateError::HttpStatus(
            reqwest::StatusCode::BAD_GATEWAY,
        )))
        .expect("the first check is made");
    let first = ended(first, "the first check")
        .await
        .expect_err("the check fails");
    assert_eq!(turns.taken(), ["first"], "the second check is not made");
    let second = ended(second, "the second check")
        .await
        .expect_err("so does its join");
    assert!(
        Arc::ptr_eq(&first, &second),
        "with the failure of one check"
    );
    assert!(matches!(
        *first,
        UpdateError::HttpStatus(status) if status == reqwest::StatusCode::BAD_GATEWAY
    ));
}

#[tokio::test]
async fn a_check_asked_for_during_a_recheck_waits_for_it_and_is_joined_meanwhile() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (release, recheck) = ask_recheck(&line, &turns, "recheck");
    settle().await;
    let (answer, first) = check(&turns, "first");
    let first = ask_check(&line, first);
    let (_unmade, second) = check(&turns, "second");
    let second = ask_check(&line, second);
    settle().await;
    assert!(!first.is_finished(), "the check waits for the recheck");
    assert_eq!(turns.taken(), ["recheck"], "and is not made during it");
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
    settle().await;
    assert_eq!(turns.taken(), ["recheck", "first"], "it is made after it");
    answer
        .send(Ok(found("0.5.2")))
        .expect("the first check is made");
    assert_eq!(
        ended(first, "the first check").await.expect("answer"),
        found("0.5.2")
    );
    assert_eq!(
        turns.taken(),
        ["recheck", "first"],
        "the second check is not made"
    );
    assert_eq!(
        ended(second, "the second check").await.expect("answer"),
        found("0.5.2")
    );
}

#[tokio::test]
async fn a_recheck_waits_for_the_check_under_way() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, made) = check(&turns, "check");
    let made = ask_check(&line, made);
    settle().await;
    let (release, recheck) = ask_recheck(&line, &turns, "recheck");
    settle().await;
    assert!(!recheck.is_finished(), "the recheck waits for the check");
    assert_eq!(turns.taken(), ["check"]);
    answer.send(Ok(found("0.5.2"))).expect("the check is made");
    assert_eq!(
        ended(made, "the check").await.expect("answer"),
        found("0.5.2")
    );
    settle().await;
    assert_eq!(
        turns.taken(),
        ["check", "recheck"],
        "and then takes its turn"
    );
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
}

#[tokio::test]
async fn a_check_asked_for_after_a_recheck_is_made_after_it_and_joins_no_earlier_check() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, before) = check(&turns, "before");
    let before = ask_check(&line, before);
    settle().await;
    let (release, recheck) = ask_recheck(&line, &turns, "recheck");
    settle().await;
    let (later_answer, after) = check(&turns, "after");
    let after = ask_check(&line, after);
    settle().await;
    answer
        .send(Ok(found("0.5.2")))
        .expect("the earlier check is made");
    assert_eq!(
        ended(before, "the earlier check").await.expect("answer"),
        found("0.5.2")
    );
    // Asked for once the earlier check ended, a check joins the later one.
    let (_unmade, also) = check(&turns, "also");
    let also = ask_check(&line, also);
    settle().await;
    assert!(
        !after.is_finished(),
        "the later check waits for the recheck"
    );
    assert_eq!(turns.taken(), ["before", "recheck"]);
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
    settle().await;
    assert_eq!(turns.taken(), ["before", "recheck", "after"]);
    later_answer
        .send(Ok(found("0.5.3")))
        .expect("the later check is made");
    assert_eq!(
        ended(after, "the later check").await.expect("answer"),
        found("0.5.3"),
        "it answers what it found itself"
    );
    assert_eq!(
        turns.taken(),
        ["before", "recheck", "after"],
        "the check asked for last joined it"
    );
    assert_eq!(
        ended(also, "the check asked for last")
            .await
            .expect("answer"),
        found("0.5.3")
    );
}

#[tokio::test]
async fn a_check_asked_for_once_one_ended_is_made_anew_while_an_answer_is_unread() {
    let (line, turns) = (CheckLine::default(), Turns::default());
    let (answer, first) = check(&turns, "first");
    let first = line.joined_or_made(first).expect("the first check");
    // One that joined the first check and has not read its answer yet.
    let unread = first.clone();
    let first = tokio::spawn(first);
    answer
        .send(Ok(found("0.5.2")))
        .expect("the first check waits");
    assert_eq!(
        ended(first, "the first check").await.expect("answer"),
        found("0.5.2")
    );
    let (later_answer, second) = check(&turns, "second");
    let second = line.joined_or_made(second).expect("the second check");
    assert!(!second.ptr_eq(&unread), "an ended check is not joined");
    let second = tokio::spawn(second);
    later_answer
        .send(Ok(found("0.5.3")))
        .expect("the second check waits");
    assert_eq!(
        ended(second, "the second check").await.expect("answer"),
        found("0.5.3")
    );
    let unread = unread
        .now_or_never()
        .expect("the answer of the ended check is there to read");
    assert_eq!(unread.expect("answer"), found("0.5.2"));
    assert_eq!(turns.taken(), ["first", "second"]);
}

#[tokio::test]
async fn a_check_nobody_awaits_any_more_gives_up_its_turn_and_is_not_joined() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (_unanswered, abandoned) = check(&turns, "abandoned");
    let abandoned = ask_check(&line, abandoned);
    settle().await;
    abandoned.abort();
    settle().await;
    assert!(abandoned.is_finished(), "the abandoned check has ended");
    assert!(abandoned.await.expect_err("abandoned").is_cancelled());
    let (answer, made) = check(&turns, "made");
    let made = ask_check(&line, made);
    settle().await;
    assert_eq!(
        turns.taken(),
        ["abandoned", "made"],
        "a check asked for then is made at once"
    );
    answer.send(Ok(found("0.5.2"))).expect("the check is made");
    assert_eq!(
        ended(made, "the check").await.expect("answer"),
        found("0.5.2")
    );
}

#[tokio::test]
async fn a_check_asked_for_once_a_recheck_took_its_place_is_made_after_it() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, before) = check(&turns, "before");
    let before = ask_check(&line, before);
    settle().await;
    // The recheck takes its place, and only later waits for its turn, as a
    // recheck on another thread may when a check is asked for meanwhile.
    let place = line.recheck_place().expect("the recheck's place");
    let (later_answer, after) = check(&turns, "after");
    let after = ask_check(&line, after);
    settle().await;
    let (release, recheck) = wait_for_turn(place, &turns, "recheck");
    answer
        .send(Ok(found("0.5.2")))
        .expect("the earlier check is made");
    assert_eq!(
        ended(before, "the earlier check").await.expect("answer"),
        found("0.5.2")
    );
    settle().await;
    assert_eq!(
        turns.taken(),
        ["before", "recheck"],
        "the recheck has its turn before the check asked for after it"
    );
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
    settle().await;
    assert_eq!(turns.taken(), ["before", "recheck", "after"]);
    later_answer
        .send(Ok(found("0.5.3")))
        .expect("the later check is made");
    assert_eq!(
        ended(after, "the later check").await.expect("answer"),
        found("0.5.3")
    );
}

#[tokio::test]
async fn a_recheck_asked_for_once_a_check_was_made_waits_for_it() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    let (answer, made) = check(&turns, "check");
    // The check is made, and only later awaited, as a check on another
    // thread may be when a recheck is asked for meanwhile.
    let made = line.joined_or_made(made).expect("the check");
    let place = line.recheck_place().expect("the recheck's place");
    let (release, recheck) = wait_for_turn(place, &turns, "recheck");
    settle().await;
    assert!(
        turns.taken().is_empty(),
        "the recheck waits for the check asked for before it"
    );
    let made = tokio::spawn(made);
    settle().await;
    assert_eq!(turns.taken(), ["check"]);
    answer.send(Ok(found("0.5.2"))).expect("the check is made");
    assert_eq!(
        ended(made, "the check").await.expect("answer"),
        found("0.5.2")
    );
    settle().await;
    assert_eq!(turns.taken(), ["check", "recheck"]);
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
}

#[tokio::test]
async fn a_recheck_takes_its_place_also_when_its_task_spent_its_budget() {
    let (line, turns) = (Arc::new(CheckLine::default()), Turns::default());
    spend_budget();
    let place = line.recheck_place().expect("the recheck's place");
    let (answer, after) = check(&turns, "after");
    let after = ask_check(&line, after);
    settle().await;
    assert!(
        turns.taken().is_empty(),
        "the check asked for after the recheck waits for it"
    );
    let (release, recheck) = wait_for_turn(place, &turns, "recheck");
    settle().await;
    assert_eq!(turns.taken(), ["recheck"]);
    release.send(()).expect("the recheck holds its turn");
    ended(recheck, "the recheck").await.expect("its turn");
    settle().await;
    assert_eq!(turns.taken(), ["recheck", "after"]);
    answer.send(Ok(found("0.5.2"))).expect("the check is made");
    assert_eq!(
        ended(after, "the check").await.expect("answer"),
        found("0.5.2")
    );
}
