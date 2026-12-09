//! The order in which the host checks for updates and rechecks the update a
//! check presented.
//!
//! The host makes one check or recheck at a time, in the order they were
//! asked for. A check asked for while another is under way or waits for its
//! turn joins it, unless a recheck was asked for since: it is answered as that
//! check is, and nothing more is requested. A recheck takes from the app the
//! update a check authorized, so a check asked for after one waits for it and
//! finds what is published once that update was taken.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use futures_util::future::{self, BoxFuture, FutureExt as _, Shared, WeakShared};
use tokio::sync::OwnedMutexGuard;

use super::error::{Result, UpdateError};

/// What a check found, as every check that joined it is answered.
pub(super) type CheckAnswer = std::result::Result<serde_json::Value, Arc<UpdateError>>;

type MadeCheck = BoxFuture<'static, CheckAnswer>;

/// The place of a check or recheck in the line, which ends with its turn.
type Place = BoxFuture<'static, OwnedMutexGuard<()>>;

#[derive(Default)]
pub(super) struct CheckLine {
    asked: Arc<Mutex<Asked>>,
}

/// What a check or recheck asked for finds in the line: the check it may
/// join, and the place it takes. Each takes them under this lock, so the
/// places are taken in the order the checks and rechecks were asked for.
#[derive(Default)]
struct Asked {
    /// Held by the check or recheck whose turn it is. Tokio's mutex is fair:
    /// it is handed over in the order the places were taken.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// How many checks were made.
    made: u64,
    /// The check made last, by its number, until it ends or a recheck is
    /// asked for. It is held weakly, so a check that nobody awaits any more is
    /// dropped and gives up its turn.
    check: Option<(u64, WeakShared<MadeCheck>)>,
}

impl CheckLine {
    /// The answer of the check under way or waiting for its turn, which this
    /// one joins, or of `check`, made once every check and recheck asked for
    /// before it has had its turn.
    pub(super) async fn check<F>(&self, check: F) -> CheckAnswer
    where
        F: Future<Output = Result<serde_json::Value>> + Send + 'static,
    {
        self.joined_or_made(check).map_err(Arc::new)?.await
    }

    fn joined_or_made<F>(&self, check: F) -> Result<Shared<MadeCheck>>
    where
        F: Future<Output = Result<serde_json::Value>> + Send + 'static,
    {
        let mut asked = self.asked.lock().map_err(|_| UpdateError::StateLock)?;
        if let Some(joined) = asked.check.as_ref().and_then(|(_, check)| check.upgrade()) {
            return Ok(joined);
        }
        let number = asked
            .made
            .checked_add(1)
            .ok_or(UpdateError::StateCounterExhausted)?;
        let ended = Ended {
            asked: Arc::clone(&self.asked),
            number,
        };
        let place = asked.place();
        let made = async move {
            let _turn = place.await;
            let answer = check.await.map_err(Arc::new);
            // A check asked for from now on is made anew.
            drop(ended);
            answer
        }
        .boxed()
        .shared();
        let held = made
            .downgrade()
            .expect("a check that was never polled has not ended");
        asked.made = number;
        asked.check = Some((number, held));
        Ok(made)
    }

    /// Waits for the turn of a recheck, after every check and recheck asked
    /// for before it. A check asked for from now on is made after this
    /// recheck, and joins no check asked for before it.
    pub(super) async fn recheck_turn(&self) -> Result<OwnedMutexGuard<()>> {
        Ok(self.recheck_place()?.await)
    }

    /// The place in line of the recheck asked for now. It is taken as the
    /// check made last stops being joinable, so no check asked for from now
    /// on can take its place first.
    fn recheck_place(&self) -> Result<Place> {
        let mut asked = self.asked.lock().map_err(|_| UpdateError::StateLock)?;
        asked.check = None;
        Ok(asked.place())
    }
}

impl Asked {
    /// A place in line after every check and recheck asked for before.
    fn place(&self) -> Place {
        let mut place = Arc::clone(&self.turn).lock_owned().boxed();
        // Tokio's mutex queues a request for the turn when it is first
        // polled, or hands the turn over at once if it is free. The task that
        // waits for the place polls it again later, and its waker replaces
        // this one, which wakes nothing. A turn handed over before then is
        // found by that poll.
        match place.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(turn) => future::ready(turn).boxed(),
            Poll::Pending => place,
        }
    }
}

/// Takes a check out of the line's joinable place as it ends, also when it
/// is dropped because nobody awaits it any more.
struct Ended {
    asked: Arc<Mutex<Asked>>,
    number: u64,
}

impl Drop for Ended {
    fn drop(&mut self) {
        match self.asked.lock() {
            Ok(mut asked) => {
                if asked
                    .check
                    .as_ref()
                    .is_some_and(|(number, _)| *number == self.number)
                {
                    asked.check = None;
                }
            }
            Err(_) => eprintln!("updater check line lock failed while a check ended"),
        }
    }
}

#[cfg(test)]
mod tests;
