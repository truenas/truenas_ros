//! The slot that one operation's outcome lands in, which the fs reactor's futures and tasks and the client loop's
//! futures await, and the error a task or a job ends with.

use std::cell::RefCell;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

// ---- completion slots -----------------------------------------------------

/// One completion slot: filled at most once by a [`Fire`], read at most once by its future.
enum SlotState<V> {
    /// Unfired; the waker parked by the most recent poll, if any.
    Pending(Option<Waker>),
    /// A staged reason sink's refusal, parked until the callback route settles it, since a real completion supersedes
    /// it and the callback dropping unfired adopts it. **Do not settle `Ready` straight from the sink**, or a refusal
    /// from another submission answers for an op still in flight, and its real completion (a fresh `File` included) is
    /// dropped.
    Refused(V, Option<Waker>),
    /// Fired; the next poll takes it.
    Ready(V),
    /// The callback was dropped unfired (a refused submission, or teardown): resolve rather than pend forever.
    Gone,
    /// Read; nothing left. A poll after readiness resolves as [`Gone`] rather than parking a waker nothing will ever
    /// wake.
    Spent,
}

pub(crate) struct Slot<V>(RefCell<SlotState<V>>);

impl<V> Slot<V> {
    pub(crate) fn new() -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Pending(None))))
    }

    /// A slot born resolved-as-gone: teardown took the submission, and there is nothing to say about it beyond that.
    pub(crate) fn gone() -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Gone)))
    }

    /// A slot born already holding `v`, for an answer settled before any op could exist - see `uring_fs::task`'s
    /// `no_facade`.
    pub(crate) fn ready(v: V) -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Ready(v))))
    }

    /// Fill through the callback route (`None` = the callback dropped unfired) and wake whoever parked.
    pub(crate) fn fill(&self, landed: Option<V>) {
        let woken = {
            let mut s = self.0.borrow_mut();
            let (next, waker) = match (std::mem::replace(&mut *s, SlotState::Spent), landed) {
                // A real answer is final, and a taken slot stays taken.
                (cur @ (SlotState::Ready(_) | SlotState::Spent), _) => {
                    *s = cur;
                    return;
                }
                // `Gone` is not final: a refused submission drops its callback (which lands as `Gone`) and reports its
                // errno through the waiter's sink, in either order, and the errno is the better answer.
                (SlotState::Gone, Some(v)) => (SlotState::Ready(v), None),
                (SlotState::Gone, None) => {
                    *s = SlotState::Gone;
                    return;
                }
                // The callback route settles a parked refusal: a real completion supersedes it - the op the caller
                // awaited answers for itself - and the callback dropping unfired adopts it.
                (SlotState::Refused(_, w), Some(v)) => (SlotState::Ready(v), w),
                (SlotState::Refused(r, w), None) => (SlotState::Ready(r), w),
                (SlotState::Pending(w), Some(v)) => (SlotState::Ready(v), w),
                (SlotState::Pending(w), None) => (SlotState::Gone, w),
            };
            *s = next;
            waker
        };
        if let Some(w) = woken {
            w.wake();
        }
    }

    /// Park a staged reason sink's refusal (see [`SlotState::Refused`]). The first refusal wins, and a slot already
    /// `Gone` takes the reason at once, the callback route having ended.
    pub(crate) fn fill_refused(&self, v: V) {
        let mut s = self.0.borrow_mut();
        match &*s {
            SlotState::Pending(_) => {
                let SlotState::Pending(w) = std::mem::replace(&mut *s, SlotState::Spent) else {
                    unreachable!("matched Pending above");
                };
                *s = SlotState::Refused(v, w);
            }
            SlotState::Gone => *s = SlotState::Ready(v),
            SlotState::Refused(..) | SlotState::Ready(_) | SlotState::Spent => {}
        }
    }

    /// Give up on the outcome, for a future dropped before it resolved, so a later fill wakes no one and drops what it
    /// lands.
    pub(crate) fn abandon(&self) {
        // Bound rather than dropped in place, so the old state's destructor runs after the borrow is released.
        let _old = std::mem::replace(&mut *self.0.borrow_mut(), SlotState::Spent);
    }

    #[inline]
    pub(crate) fn poll_take(&self, cx: &mut Context<'_>) -> Poll<Took<V>> {
        let mut s = self.0.borrow_mut();
        match std::mem::replace(&mut *s, SlotState::Spent) {
            SlotState::Ready(v) => Poll::Ready(Took::Value(v)),
            SlotState::Gone => Poll::Ready(Took::Gone),
            SlotState::Spent => Poll::Ready(Took::Spent),
            SlotState::Pending(_) => {
                *s = SlotState::Pending(Some(cx.waker().clone()));
                Poll::Pending
            }
            SlotState::Refused(v, _) => {
                *s = SlotState::Refused(v, Some(cx.waker().clone()));
                Poll::Pending
            }
        }
    }
}

/// What a poll took out of a slot. Three outcomes, because the two empty ones need different answers: nothing ever
/// landed, against an earlier poll having taken what did.
pub(crate) enum Took<V> {
    Value(V),
    /// The filler was dropped unfired - a refused submission with no reason to report, or teardown.
    Gone,
    /// A previous poll took the outcome. A slot is not a broadcast.
    Spent,
}

/// The filling half of a slot: firing consumes it; dropping it unfired fills [`SlotState::Gone`], so the future
/// resolves either way.
pub(crate) struct Fire<V>(pub(crate) Option<Rc<Slot<V>>>);

impl<V> Fire<V> {
    pub(crate) fn fire(mut self, v: V) {
        if let Some(s) = self.0.take() {
            s.fill(Some(v));
        }
    }
}

impl<V> Drop for Fire<V> {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            s.fill(None);
        }
    }
}

/// Why a task, or a job that a loop offloaded, produced no output.
#[derive(Debug)]
#[non_exhaustive]
pub enum JoinError {
    /// The task or the job panicked. The payload is what it unwound with, as [`catch_unwind`](std::panic::catch_unwind)
    /// yields it.
    ///
    /// **Keep panic-on-drop guards out of task state.** The poll's unwind drops the future's state, and a `Drop` that
    /// panics during an unwind aborts the process before any guard in this crate can run.
    Panic(Box<dyn std::any::Any + Send>),
    /// The task or the job produced no output and never will, since it was dropped at teardown, or a task handle's
    /// `spawn` called out of turn in a release build never ran its body.
    Dropped,
    /// This handle already yielded the task's output, so the caller polled a resolved handle.
    Consumed,
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::Panic(_) => f.write_str("the task or the job panicked"),
            JoinError::Dropped => f.write_str("the task or the job produced no output and never will"),
            JoinError::Consumed => f.write_str("this join handle was already consumed"),
        }
    }
}

impl std::error::Error for JoinError {}
