//! A value that one callback gives once and one task awaits, on the loop thread.

use crate::uring::task::{Fire, Slot, Took};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

/// No value will come, since what would have given it was dropped first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("what would have given the value was dropped")
    }
}

impl std::error::Error for Gone {}

/// A fresh oneshot's two halves. [`Settle::settle`] gives the value that the [`Settled`] future resolves with.
///
/// It lets a protocol build futures over callbacks of its own. The callback keeps the [`Settle`], and a task of the
/// loop awaits the [`Settled`]. Both halves are `!Send`, since they live on the loop thread. A [`Reply`](super::Reply)
/// answers from another thread instead.
pub fn oneshot<T>() -> (Settle<T>, Settled<T>) {
    let slot = Slot::new();
    (Settle(Fire(Some(Rc::clone(&slot)))), Settled(slot))
}

/// The giving half of a [`oneshot`]. Dropping it unsettled resolves the [`Settled`] as [`Gone`].
pub struct Settle<T>(Fire<T>);

impl<T> Settle<T> {
    /// Resolve the [`Settled`] with `value`, and wake the task that awaits it.
    pub fn settle(self, value: T) {
        self.0.fire(value);
    }

    /// [`settle`](Self::settle), or hand `value` back when the [`Settled`] was dropped first, for a callback that
    /// undoes what nobody will take.
    pub fn try_settle(mut self, value: T) -> Result<(), T> {
        match self.0.0.take() {
            Some(slot) => slot.try_fill(value),
            None => Err(value),
        }
    }
}

impl<T> std::fmt::Debug for Settle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settle").finish_non_exhaustive()
    }
}

/// The awaiting half of a [`oneshot`], a future of the value that its [`Settle`] gives.
///
/// It resolves `Err(Gone)` when the [`Settle`] was dropped unsettled, and when it is polled again after it resolved,
/// since the value went to the first poll. Dropped before it resolves, it drops the value when it comes and wakes no
/// task.
#[must_use = "the value arrives only through the `Settled`"]
pub struct Settled<T>(Rc<Slot<T>>);

impl<T> Settled<T> {
    /// The value, when it has come and no poll has taken it, for a future that undoes what it drops untaken. A poll
    /// after it took the value resolves `Err(Gone)`.
    pub fn try_take(&mut self) -> Option<T> {
        self.0.take_landed()
    }
}

impl<T> Future for Settled<T> {
    type Output = Result<T, Gone>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<T, Gone>> {
        self.0.poll_take(cx).map(|took| match took {
            Took::Value(value) => Ok(value),
            Took::Gone | Took::Spent => Err(Gone),
        })
    }
}

impl<T> Drop for Settled<T> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

impl<T> std::fmt::Debug for Settled<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settled").finish_non_exhaustive()
    }
}
