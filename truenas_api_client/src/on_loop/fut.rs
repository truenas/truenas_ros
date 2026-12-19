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
/// [`ApiError::Closed`] when the loop dropped the operation unanswered, which happens only as the loop drops.
#[must_use = "the answer arrives only through the future"]
pub struct ApiFuture<T>(State<T>);

enum State<T> {
    Refused(Option<ApiError>),
    Waiting(Settled<Result<T, ApiError>>),
}

impl<T> ApiFuture<T> {
    pub(super) fn refused(e: ApiError) -> Self {
        ApiFuture(State::Refused(Some(e)))
    }

    pub(super) fn waiting(settled: Settled<Result<T, ApiError>>) -> Self {
        ApiFuture(State::Waiting(settled))
    }
}

impl<T> Future for ApiFuture<T> {
    type Output = Result<T, ApiError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.0 {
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
/// Dropping it neither cancels the open nor closes the session.
#[must_use = "the answer arrives only through the future"]
pub struct OpenFuture {
    session: Option<SessionId>,
    answer: ApiFuture<SessionId>,
}

impl OpenFuture {
    pub(super) fn waiting(session: SessionId, settled: Settled<Result<SessionId, ApiError>>) -> Self {
        OpenFuture {
            session: Some(session),
            answer: ApiFuture::waiting(settled),
        }
    }

    pub(super) fn refused(e: ApiError) -> Self {
        OpenFuture {
            session: None,
            answer: ApiFuture::refused(e),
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
        Pin::new(&mut self.answer).poll(cx)
    }
}

impl std::fmt::Debug for OpenFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFuture")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}
