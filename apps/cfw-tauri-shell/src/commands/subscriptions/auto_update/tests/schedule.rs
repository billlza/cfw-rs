//! When the scheduler looks: a minute after launch, every five minutes after
//! that and at once for a new interval, and a minute later than that when the
//! computer has just slept, as its network may not be back yet.

use std::sync::{Arc, Mutex};

use tokio::time::Instant;

use super::*;

const DAY: u64 = 24 * 60 * 60;
const WEEK: u64 = 7 * DAY;
const TWELVE_HOURS: u64 = 12 * 60 * 60;
/// A sleep of the computer.
const NIGHT: Duration = Duration::from_secs(2 * 60 * 60);
/// A short sleep that still counts as one.
const NAP: Duration = Duration::from_secs(20);

/// The wall clock of a test: it moves with the paused timer, on by the sleeps
/// that the timer does not count, and back when it is set back.
#[derive(Clone)]
struct WallClock {
    started: Instant,
    ahead: Arc<Mutex<Duration>>,
    behind: Arc<Mutex<Duration>>,
}

impl WallClock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            ahead: Arc::default(),
            behind: Arc::default(),
        }
    }

    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(1_800_000_000)
            + self.started.elapsed()
            + *self.ahead.lock().expect("wall clock")
            - *self.behind.lock().expect("wall clock")
    }

    /// The computer sleeps for `duration` and its timer does not count it, as
    /// on macOS: a tick then comes as long after the wake as was left of its
    /// wait before the sleep.
    fn sleep_uncounted(&self, duration: Duration) {
        *self.ahead.lock().expect("wall clock") += duration;
    }

    fn set_back(&self, duration: Duration) {
        *self.behind.lock().expect("wall clock") += duration;
    }
}

/// The scheduler with a look that records when it was asked to look, in
/// seconds from the start, and the interval it was given.
struct Schedule {
    interval: watch::Sender<UpdateInterval>,
    clock: WallClock,
    looks: Arc<Mutex<Vec<(u64, u64)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Schedule {
    async fn start(interval: UpdateInterval) -> Self {
        let (sender, receiver) = watch::channel(interval);
        let clock = WallClock::new();
        let looks = Arc::new(Mutex::new(Vec::new()));
        let wall = clock.clone();
        let recorded = looks.clone();
        let started = clock.started;
        let task = tokio::spawn(follow_schedule(
            receiver,
            move || wall.now(),
            move |seconds| {
                recorded
                    .lock()
                    .expect("looks")
                    .push((started.elapsed().as_secs(), seconds));
                std::future::ready(Ok(()))
            },
        ));
        // The scheduler sets its timer when it first runs: let it run, so that
        // its times count from here.
        settle().await;
        Self {
            interval: sender,
            clock,
            looks,
            task,
        }
    }

    /// Moves the timer on by `seconds` and lets the scheduler act on it.
    async fn pass(&self, seconds: u64) {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        settle().await;
    }

    /// Chooses an interval, as the setting does.
    async fn choose(&self, interval: UpdateInterval) {
        self.interval
            .send(interval)
            .expect("the scheduler hears the interval");
        settle().await;
    }

    fn looks(&self) -> Vec<(u64, u64)> {
        self.looks.lock().expect("looks").clone()
    }

    /// Ends the schedule as the app does: its interval can no longer be heard.
    async fn end(self) {
        drop(self.interval);
        settle().await;
        assert!(
            self.task.is_finished(),
            "the scheduler ends with its interval"
        );
    }
}

/// Lets the scheduler run until it waits again. Bounded: a scheduler that
/// does not get there fails the assertion that follows.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn while_the_computer_stays_awake_the_looks_keep_their_time() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(59).await;
    assert!(schedule.looks().is_empty());
    schedule.pass(1).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(300).await;
    assert_eq!(schedule.looks(), [(60, DAY), (360, DAY)]);
    // A new interval is looked at once, and the ticks keep their time.
    schedule.pass(40).await;
    schedule.choose(UpdateInterval::Weekly).await;
    assert_eq!(schedule.looks(), [(60, DAY), (360, DAY), (400, WEEK)]);
    schedule.pass(260).await;
    assert_eq!(
        schedule.looks(),
        [(60, DAY), (360, DAY), (400, WEEK), (660, WEEK)]
    );
    // Turned off, the schedule looks for nothing.
    schedule.choose(UpdateInterval::Off).await;
    schedule.pass(300).await;
    assert_eq!(schedule.looks().len(), 4);
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_look_due_right_after_a_sleep_waits_a_minute_for_the_network() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(60).await;
    schedule.pass(299).await;
    // The computer sleeps one second before the tick; the timer does not
    // count the night, so the tick comes one second after the wake.
    schedule.clock.sleep_uncounted(NIGHT);
    schedule.pass(1).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(59).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(1).await;
    assert_eq!(schedule.looks(), [(60, DAY), (420, DAY)]);
    // Then every five minutes from there.
    schedule.pass(300).await;
    assert_eq!(schedule.looks(), [(60, DAY), (420, DAY), (720, DAY)]);
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_tick_that_fell_due_in_a_counted_sleep_waits_a_minute_too() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(60).await;
    schedule.pass(100).await;
    // The timer counts the night: the tick that fell due during it comes at
    // the wake.
    schedule.pass(NIGHT.as_secs()).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(60).await;
    assert_eq!(schedule.looks(), [(60, DAY), (7420, DAY)]);
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_sleep_before_the_first_look_puts_it_off_too() {
    // The first wait is a minute: a nap that would hide in a wait of five
    // minutes does not hide in it.
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(30).await;
    schedule.clock.sleep_uncounted(NAP);
    schedule.pass(30).await;
    assert!(schedule.looks().is_empty());
    schedule.pass(60).await;
    assert_eq!(schedule.looks(), [(120, DAY)]);
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn another_sleep_in_the_minute_after_a_wake_starts_that_minute_again() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(60).await;
    schedule.pass(299).await;
    schedule.clock.sleep_uncounted(NIGHT);
    schedule.pass(1).await;
    schedule.pass(40).await;
    schedule.clock.sleep_uncounted(NAP);
    schedule.pass(20).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(60).await;
    assert_eq!(schedule.looks(), [(60, DAY), (480, DAY)]);
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn an_interval_chosen_in_the_minute_after_a_wake_is_looked_at_when_it_is_over() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(60).await;
    schedule.pass(40).await;
    schedule.clock.sleep_uncounted(NIGHT);
    // Chosen right after the wake, it is put off as a tick is.
    schedule.choose(UpdateInterval::Weekly).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(30).await;
    schedule.choose(UpdateInterval::TwelveHours).await;
    assert_eq!(schedule.looks(), [(60, DAY)]);
    schedule.pass(30).await;
    assert_eq!(schedule.looks(), [(60, DAY), (160, TWELVE_HOURS)]);
    // Once that minute is over, a new interval is looked at at once again.
    schedule.pass(40).await;
    schedule.choose(UpdateInterval::Daily).await;
    assert_eq!(
        schedule.looks(),
        [(60, DAY), (160, TWELVE_HOURS), (200, DAY)]
    );
    schedule.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_short_pause_or_a_clock_set_back_is_no_sleep() {
    let schedule = Schedule::start(UpdateInterval::Daily).await;
    schedule.pass(60).await;
    schedule.pass(299).await;
    // As much as the tolerance, uncounted by the timer, is no sleep.
    schedule.clock.sleep_uncounted(WAIT_TOLERANCE);
    schedule.pass(1).await;
    assert_eq!(schedule.looks(), [(60, DAY), (360, DAY)]);
    // One second more is.
    schedule.pass(299).await;
    schedule
        .clock
        .sleep_uncounted(WAIT_TOLERANCE + Duration::from_secs(1));
    schedule.pass(1).await;
    assert_eq!(schedule.looks(), [(60, DAY), (360, DAY)]);
    schedule.pass(60).await;
    assert_eq!(schedule.looks(), [(60, DAY), (360, DAY), (720, DAY)]);
    // A clock set back shows no sleep.
    schedule.clock.set_back(NIGHT);
    schedule.pass(300).await;
    assert_eq!(
        schedule.looks(),
        [(60, DAY), (360, DAY), (720, DAY), (1020, DAY)]
    );
    schedule.end().await;
}
