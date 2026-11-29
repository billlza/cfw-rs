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

use futures_util::future::{BoxFuture, FutureExt as _, Shared, WeakShared};
use tokio::sync::OwnedMutexGuard;

use super::error::{Result, UpdateError};

/// What a check found, as every check that joined it is answered.
pub(super) type CheckAnswer = std::result::Result<serde_json::Value, Arc<UpdateError>>;

type MadeCheck = BoxFuture<'static, CheckAnswer>;

#[derive(Default)]
pub(super) struct CheckLine {
    /// Held by the check or recheck whose turn it is. Tokio's mutex is fair:
    /// it is handed over in the order it was asked for.
    turn: Arc<tokio::sync::Mutex<()>>,
    joinable: Arc<Mutex<Joinable>>,
}

#[derive(Default)]
struct Joinable {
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
        let mut joinable = self.joinable.lock().map_err(|_| UpdateError::StateLock)?;
        if let Some(joined) = joinable
            .check
            .as_ref()
            .and_then(|(_, check)| check.upgrade())
        {
            return Ok(joined);
        }
        let number = joinable
            .made
            .checked_add(1)
            .ok_or(UpdateError::StateCounterExhausted)?;
        let ended = Ended {
            joinable: Arc::clone(&self.joinable),
            number,
        };
        let turn = Arc::clone(&self.turn);
        let made = async move {
            let _turn = turn.lock_owned().await;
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
        joinable.made = number;
        joinable.check = Some((number, held));
        Ok(made)
    }

    /// Waits for the turn of a recheck, after every check and recheck asked
    /// for before it. A check asked for from now on is made after this
    /// recheck, and joins no check asked for before it.
    pub(super) async fn recheck_turn(&self) -> Result<OwnedMutexGuard<()>> {
        self.joinable
            .lock()
            .map_err(|_| UpdateError::StateLock)?
            .check = None;
        Ok(Arc::clone(&self.turn).lock_owned().await)
    }
}

/// Takes a check out of the line's joinable place as it ends, also when it
/// is dropped because nobody awaits it any more.
struct Ended {
    joinable: Arc<Mutex<Joinable>>,
    number: u64,
}

impl Drop for Ended {
    fn drop(&mut self) {
        match self.joinable.lock() {
            Ok(mut joinable) => {
                if joinable
                    .check
                    .as_ref()
                    .is_some_and(|(number, _)| *number == self.number)
                {
                    joinable.check = None;
                }
            }
            Err(_) => eprintln!("updater check line lock failed while a check ended"),
        }
    }
}

#[cfg(test)]
mod tests;
