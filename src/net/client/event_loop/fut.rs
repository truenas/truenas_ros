//! The loop's operations as futures.
//!
//! An operation's future form submits at once, so the operation is under way when the method returns whether or not the
//! future is polled, and the operation's callback fills the future. A callback that the loop drops unrun resolves its
//! future as gone rather than leaving it pending.
//!
//! A task ([`ClientLoop::spawn`]) polls them on the loop thread, and so can any other executor there, such as one that
//! drives an embedded loop through [`turn_ready`](ClientLoop::turn_ready). The futures are not `Send`, since the loop
//! is not. Their wakers may be any.

use super::oneshot::{Gone, Settled, oneshot};
use super::{Abandoned, ClientLoop, Message};
use crate::errno::Errno;
use crate::net::client::{ConnId, ConnectOpts};
use crate::net::core::protocol::{CloseReason, Framing, ServerAddr};
pub use crate::uring::task::JoinError;
use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

impl<U, F> ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// [`timer`](Self::timer) as a future, which resolves once `after` has passed. Dropping the [`Sleep`] before then
    /// cancels its timer.
    pub fn sleep(&mut self, after: Duration) -> Sleep {
        let (settle, settled) = oneshot();
        let timer = self.timer(after, move |_| settle.settle(()));
        Sleep {
            settled,
            timer: Some((Abandoned::Timer(timer), Rc::clone(&self.abandoned))),
        }
    }

    /// [`offload`](Self::offload) as a future, which resolves with what `done` would have been given.
    pub fn offload_fut<T: Send + 'static>(&mut self, job: impl FnOnce() -> T + Send + 'static) -> JobFuture<T> {
        let (settle, settled) = oneshot();
        self.offload(job, move |_, outcome| settle.settle(outcome));
        JobFuture(settled)
    }

    /// [`connect`](Self::connect) as a future, which resolves with the connection once it is up or with the errno of
    /// its failure. Dropping the future before it resolves closes the connection once it is up.
    ///
    /// # Errors
    ///
    /// Those of [`connect`](Self::connect).
    pub fn connect_fut(&mut self, addr: ServerAddr, opts: ConnectOpts, state: U) -> io::Result<ConnectFuture> {
        let (settle, settled) = oneshot();
        let conn = self.connect(addr, opts, state, move |event_loop, up| {
            if let Err(Ok(conn)) = settle.try_settle(up) {
                event_loop.close_now(conn);
            }
        })?;
        Ok(ConnectFuture {
            conn,
            settled,
            abandoned: Rc::clone(&self.abandoned),
        })
    }

    /// [`request`](Self::request) as a future, which resolves with the reply, or [`RequestError::Closed`] with the
    /// reason the connection closed first.
    ///
    /// # Errors
    ///
    /// Those of [`request`](Self::request).
    pub fn request_fut(&mut self, conn: ConnId, pdu: Vec<u8>) -> io::Result<ReplyFuture> {
        let (settle, settled) = oneshot();
        let scrub = self.client.cfg.scrub_buffers;
        self.request(conn, pdu, move |_, reply| {
            settle.settle(reply.map(|message| Untaken {
                message: Some(message),
                scrub,
            }));
        })?;
        Ok(ReplyFuture(settled))
    }
}

/// A [`ClientLoop::sleep`] as a future.
///
/// It resolves once its period has passed. Dropped before then, it cancels its timer at the loop's next turn. A host
/// that drives the loop with [`turn_ready`](ClientLoop::turn_ready) can still wake once for it. A sleep whose timer
/// the loop dropped unfired, which happens only as the loop drops, resolves at once.
pub struct Sleep {
    settled: Settled<()>,
    /// The timer, and the list it joins if the sleep is dropped before the timer fires. `None` once the sleep has
    /// resolved, and for a sleep that never had a timer.
    timer: Option<(Abandoned, Rc<RefCell<Vec<Abandoned>>>)>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let fired = Pin::new(&mut self.settled).poll(cx);
        if fired.is_ready() {
            self.timer = None;
        }
        fired.map(|_| ())
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some((timer, abandoned)) = self.timer.take() {
            abandoned.borrow_mut().push(timer);
        }
    }
}

impl std::fmt::Debug for Sleep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sleep").finish_non_exhaustive()
    }
}

/// A [`ClientLoop::offload_fut`] job's outcome, as a future.
///
/// It resolves with what the job returned, [`JoinError::Panic`] with the payload of its panic, or
/// [`JoinError::Refused`] when no worker thread could take it. A job whose answer the loop dropped, which happens only
/// as the loop drops, resolves [`JoinError::Dropped`], and so does a poll after the future has resolved.
pub struct JobFuture<T>(Settled<Result<T, JoinError>>);

impl<T> JobFuture<T> {
    /// A job that a [`TaskLoop`](super::TaskLoop) could not start, which resolves as gone at once.
    pub(super) fn gone() -> JobFuture<T> {
        let (_, settled) = oneshot();
        JobFuture(settled)
    }
}

impl<T> Future for JobFuture<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<T, JoinError>> {
        Pin::new(&mut self.0).poll(cx).map(|outcome| match outcome {
            Ok(done) => done,
            Err(Gone) => Err(JoinError::Dropped),
        })
    }
}

impl<T> std::fmt::Debug for JobFuture<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobFuture").finish_non_exhaustive()
    }
}

/// A [`ClientLoop::connect_fut`] dial, as a future.
///
/// It resolves with the connection once it is up, or with the errno of its failure. A dial whose answer the loop
/// dropped, which happens only as the loop drops, resolves [`Errno::ECANCELED`], and so does a poll after the future
/// has resolved.
///
/// Dropped before it resolves, it closes the connection, as the dial brings it up or at the loop's next turn when it
/// is up already, since nobody else holds it.
pub struct ConnectFuture {
    conn: ConnId,
    settled: Settled<Result<ConnId, Errno>>,
    /// The list that the connection joins when the future drops holding it untaken.
    abandoned: Rc<RefCell<Vec<Abandoned>>>,
}

impl ConnectFuture {
    /// The connection being dialed, for a call that names it before it is up, such as
    /// [`on_close`](ClientLoop::on_close).
    pub fn conn(&self) -> ConnId {
        self.conn
    }
}

impl Future for ConnectFuture {
    type Output = Result<ConnId, Errno>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<ConnId, Errno>> {
        Pin::new(&mut self.settled)
            .poll(cx)
            .map(|up| up.unwrap_or(Err(Errno::ECANCELED)))
    }
}

impl Drop for ConnectFuture {
    fn drop(&mut self) {
        if let Some(Ok(conn)) = self.settled.try_take() {
            self.abandoned.borrow_mut().push(Abandoned::Conn(conn));
        }
    }
}

impl std::fmt::Debug for ConnectFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectFuture")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

/// A [`ClientLoop::request_fut`] request's reply, as a future.
///
/// It resolves with the reply, or [`RequestError::Closed`] with the reason the connection closed first. A request whose
/// answer the loop dropped, which happens only as the loop drops, resolves [`RequestError::Dropped`], and so does a
/// poll after the future has resolved.
pub struct ReplyFuture(Settled<Result<Untaken, CloseReason>>);

impl Future for ReplyFuture {
    type Output = Result<Message, RequestError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Message, RequestError>> {
        Pin::new(&mut self.0).poll(cx).map(|reply| match reply {
            Ok(Ok(mut reply)) => reply.message.take().ok_or(RequestError::Dropped),
            Ok(Err(reason)) => Err(RequestError::Closed(reason)),
            Err(Gone) => Err(RequestError::Dropped),
        })
    }
}

/// A reply on its way to its [`ReplyFuture`]. A reply that the future never takes, because the future was dropped
/// first, reaches nobody who could scrub it. So it is scrubbed here when the client scrubs its buffers.
struct Untaken {
    message: Option<Message>,
    scrub: bool,
}

impl Drop for Untaken {
    fn drop(&mut self) {
        if let (true, Some(message)) = (self.scrub, &mut self.message) {
            crate::scrub::scrub_vec(&mut message.header);
            message.body.scrub_owned();
        }
    }
}

/// Why a [`ReplyFuture`] resolved without a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The connection closed first, for this reason. A close that the client asked for reports
    /// [`CloseReason::ShuttingDown`].
    Closed(CloseReason),
    /// The loop dropped the request unanswered, which happens only as the loop drops, or the future was polled again
    /// after it resolved.
    Dropped,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::Closed(reason) => write!(f, "the connection closed before the reply ({reason:?})"),
            RequestError::Dropped => f.write_str("the loop dropped the request unanswered"),
        }
    }
}

impl std::error::Error for RequestError {}

impl std::fmt::Debug for ReplyFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplyFuture").finish_non_exhaustive()
    }
}
