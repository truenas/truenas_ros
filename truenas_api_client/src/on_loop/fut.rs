//! The future form of the loop's API operations.

use crate::{ApiError, SessionId};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use truenas_ros::net::client::Settled;

/// What an operation's future resolves with when the loop dropped its callback unrun, which happens only as the loop
/// drops, and when it is polled again after it resolved.
pub(super) fn dropped_unrun() -> ApiError {
    ApiError::Closed {
        reason: "the loop dropped the operation before it was answered".into(),
    }
}

/// An operation of [`ApiLoopExt`](super::ApiLoopExt) as a future, which resolves with what its callback would have
/// been given.
///
/// It resolves at once with the operation's refusal, where the callback form returns `Err`. It resolves
/// [`ApiError::Closed`] when the loop dropped the operation unanswered, which happens only as the loop drops, and when
/// it is polled again after it resolved.
#[must_use = "the answer arrives only through the future"]
pub struct ApiFuture<T> {
    state: State<T>,
    /// What undoes a success that the future drops before a poll takes it.
    undo: Option<Box<dyn FnOnce(T)>>,
}

enum State<T> {
    Refused(Option<ApiError>),
    Waiting(Settled<Result<T, ApiError>>),
}

impl<T> ApiFuture<T> {
    pub(super) fn refused(e: ApiError) -> Self {
        ApiFuture {
            state: State::Refused(Some(e)),
            undo: None,
        }
    }

    pub(super) fn waiting(settled: Settled<Result<T, ApiError>>) -> Self {
        ApiFuture {
            state: State::Waiting(settled),
            undo: None,
        }
    }

    /// Have `undo` undo a success that the future drops before a poll takes it.
    pub(super) fn undone_by(mut self, undo: impl FnOnce(T) + 'static) -> Self {
        self.undo = Some(Box::new(undo));
        self
    }
}

impl<T> Drop for ApiFuture<T> {
    fn drop(&mut self) {
        if let (State::Waiting(settled), Some(undo)) = (&mut self.state, self.undo.take())
            && let Some(Ok(value)) = settled.try_take()
        {
            undo(value);
        }
    }
}

impl<T> Future for ApiFuture<T> {
    type Output = Result<T, ApiError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.state {
            State::Refused(e) => Poll::Ready(Err(e.take().unwrap_or_else(dropped_unrun))),
            State::Waiting(settled) => Pin::new(settled)
                .poll(cx)
                .map(|answer| answer.unwrap_or_else(|_| Err(dropped_unrun()))),
        }
    }
}

impl<T> std::fmt::Debug for ApiFuture<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiFuture").finish_non_exhaustive()
    }
}

/// An [`api_open_fut`](super::ApiLoopExt::api_open_fut) open, as a future, which resolves as [`ApiFuture`] does.
///
/// Dropped before it resolves, it closes the session at the loop's next turn, and an open still under way fails.
#[must_use = "the answer arrives only through the future"]
pub struct OpenFuture {
    session: Option<SessionId>,
    answer: ApiFuture<SessionId>,
    /// What closes the session if the future drops before it resolves.
    close: Option<Box<dyn FnOnce(SessionId)>>,
}

impl OpenFuture {
    pub(super) fn waiting(
        session: SessionId,
        settled: Settled<Result<SessionId, ApiError>>,
        close: impl FnOnce(SessionId) + 'static,
    ) -> Self {
        OpenFuture {
            session: Some(session),
            answer: ApiFuture::waiting(settled),
            close: Some(Box::new(close)),
        }
    }

    pub(super) fn refused(e: ApiError) -> Self {
        OpenFuture {
            session: None,
            answer: ApiFuture::refused(e),
            close: None,
        }
    }

    /// The session being opened, for a call that names it before it is ready, such as
    /// [`api_close`](super::ApiLoopExt::api_close), or `None` when the open was refused.
    pub fn session(&self) -> Option<SessionId> {
        self.session
    }
}

impl Future for OpenFuture {
    type Output = Result<SessionId, ApiError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let answer = Pin::new(&mut self.answer).poll(cx);
        if answer.is_ready() {
            self.close = None;
        }
        answer
    }
}

impl Drop for OpenFuture {
    fn drop(&mut self) {
        if let (Some(close), Some(session)) = (self.close.take(), self.session) {
            close(session);
        }
    }
}

impl std::fmt::Debug for OpenFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFuture")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}
