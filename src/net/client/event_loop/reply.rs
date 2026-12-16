//! The answer to a call that another thread makes to the loop. The loop sends it once through a [`Reply`], and the
//! caller takes it once through a [`Pending`], which it awaits or blocks for.

use crate::sync::{Arc, Condvar, Mutex};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// A call that the loop dropped without an answer: the work that held its [`Reply`] was dropped, or never answered,
/// or the loop stopped or was dropped before running it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dropped;

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the loop dropped the call without an answer")
    }
}

impl std::error::Error for Dropped {}

enum State<R> {
    /// No answer yet, with the waker of the last poll.
    Waiting(Option<Waker>),
    Answered(R),
    Dropped,
    /// The caller took the answer.
    Taken,
}

struct Shared<R> {
    state: Mutex<State<R>>,
    answered: Condvar,
}

/// The loop's half of a call. [`send`](Self::send) answers the caller, and dropping it unsent answers [`Dropped`].
pub struct Reply<R>(Option<Arc<Shared<R>>>);

/// The caller's half of a call, a future of the loop's answer that [`wait`](Self::wait) can block for instead.
#[must_use = "the answer arrives only through the `Pending`"]
pub struct Pending<R>(Arc<Shared<R>>);

/// A fresh call's two halves.
pub(super) fn pair<R>() -> (Reply<R>, Pending<R>) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State::Waiting(None)),
        answered: Condvar::new(),
    });
    (Reply(Some(Arc::clone(&shared))), Pending(shared))
}

/// Settle the call and wake its caller. The waker runs after the lock is released, since it may poll at once.
fn settle<R>(shared: &Shared<R>, answer: State<R>) {
    let waker = {
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        match std::mem::replace(&mut *state, answer) {
            State::Waiting(waker) => waker,
            // A `Reply` settles its call once, so this does not happen.
            other => {
                *state = other;
                None
            }
        }
    };
    shared.answered.notify_all();
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl<R> Reply<R> {
    /// Answer the call with `value`.
    pub fn send(mut self, value: R) {
        if let Some(shared) = self.0.take() {
            settle(&shared, State::Answered(value));
        }
    }
}

impl<R> Drop for Reply<R> {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            settle(&shared, State::Dropped);
        }
    }
}

impl<R> std::fmt::Debug for Reply<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply").finish_non_exhaustive()
    }
}

impl<R> Pending<R> {
    /// Block the calling thread until the loop answers. Never call it on the loop's own thread, which would then wait
    /// for itself.
    pub fn wait(self) -> Result<R, Dropped> {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match std::mem::replace(&mut *state, State::Taken) {
                State::Answered(value) => return Ok(value),
                State::Dropped | State::Taken => return Err(Dropped),
                waiting @ State::Waiting(_) => {
                    *state = waiting;
                    state = self.0.answered.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }
}

impl<R> Future for Pending<R> {
    type Output = Result<R, Dropped>;

    /// A poll after the answer was taken answers [`Dropped`], since the answer went to the first.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        match std::mem::replace(&mut *state, State::Taken) {
            State::Answered(value) => Poll::Ready(Ok(value)),
            State::Dropped | State::Taken => Poll::Ready(Err(Dropped)),
            State::Waiting(_) => {
                *state = State::Waiting(Some(cx.waker().clone()));
                Poll::Pending
            }
        }
    }
}

impl<R> std::fmt::Debug for Pending<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending").finish_non_exhaustive()
    }
}
