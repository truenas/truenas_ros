//! The handle through which other threads use the API client on a loop.

use super::{ApiConn, ApiLoopExt, Driver, OnOpen, OnResult, OnSubscribed, OnUpdate};
use crate::{ApiError, CollectionUpdate, OwnedResult, SessionId, SessionOpts, SubscriptionId, array_params};
use serde::Serialize;
use serde_json::value::RawValue;
use std::marker::PhantomData;
use truenas_ros::net::Framing;
use truenas_ros::net::client::{ClientLoop, LoopHandle, Pending};

/// A `Send` and `Sync` handle to the API client on a loop, from [`attach`](super::attach), which runs its operations
/// on the loop thread from any other. Cloning it is cheap.
///
/// [`open`](Self::open) and [`call`](Self::call) answer through a [`Pending`], which the caller awaits under any
/// executor or blocks for with [`Pending::wait`]. **Never call `wait` on the loop thread**, which would then wait for
/// itself. A call that the loop drops unanswered answers [`Dropped`](super::Dropped): one still queued when the loop
/// stops answers as [`run`](ClientLoop::run) returns, and one under way answers when the loop is dropped.
///
/// The `*_with` forms run their callback on the loop thread instead, once. One that the loop drops unrun runs as it
/// drops with [`ApiError::Closed`], which is on the calling thread when the loop has stopped already.
pub struct ApiHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    lh: LoopHandle<U, F>,
}

impl<U, F> Clone for ApiHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn clone(&self) -> Self {
        ApiHandle { lh: self.lh.clone() }
    }
}

impl<U, F> std::fmt::Debug for ApiHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiHandle").finish_non_exhaustive()
    }
}

impl<U, F> ApiHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    pub(super) fn new(lh: LoopHandle<U, F>) -> Self {
        ApiHandle { lh }
    }

    /// The handle of the loop itself, to stop it or to run other work on it.
    pub fn loop_handle(&self) -> &LoopHandle<U, F> {
        &self.lh
    }
}

impl<U, F> ApiHandle<U, F>
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    /// Open a session, as [`ApiLoopExt::api_open`] does, and answer with it once it is ready or with why it never
    /// became ready. A session whose [`Pending`] is dropped without its answer taken is closed once it is ready.
    pub fn open(&self, opts: SessionOpts) -> Pending<Result<SessionId, ApiError>> {
        let lh = self.lh.clone();
        self.lh
            .call(move |lp, reply| {
                start_open(lp, opts, Box::new(move |_, result| reply.send(result)));
            })
            .reclaim_with(move |answer| {
                if let Ok(session) = answer {
                    let _ = lh.submit(move |lp| lp.api_close(session));
                }
            })
    }

    /// [`open`](Self::open), with `done` run on the loop thread in place of an answer.
    pub fn open_with(&self, opts: SessionOpts, done: impl FnOnce(Result<SessionId, ApiError>) + Send + 'static) {
        let done = Guarded::new(done);
        let _ = self.lh.submit(move |lp| {
            start_open(lp, opts, Box::new(move |_, result| done.answer(result)));
        });
    }

    /// Call `method` on `session`, as [`ApiLoopExt::api_call`] does, and answer with its result. `params` is
    /// serialized on the calling thread.
    pub fn call<P: Serialize + ?Sized>(
        &self,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> Pending<Result<OwnedResult, ApiError>> {
        let params = array_params(params);
        let method = method.to_owned();
        self.lh.call(move |lp, reply| {
            start_call(
                lp,
                session,
                &method,
                params,
                Box::new(move |_, result| reply.send(result)),
            );
        })
    }

    /// [`call`](Self::call), with `done` run on the loop thread in place of an answer.
    pub fn call_with<P: Serialize + ?Sized>(
        &self,
        session: SessionId,
        method: &str,
        params: &P,
        done: impl FnOnce(Result<OwnedResult, ApiError>) + Send + 'static,
    ) {
        let params = array_params(params);
        let method = method.to_owned();
        let done = Guarded::new(done);
        let _ = self.lh.submit(move |lp| {
            start_call(
                lp,
                session,
                &method,
                params,
                Box::new(move |_, result| done.answer(result)),
            );
        });
    }

    /// Subscribe to `collection` on `session`, as [`ApiLoopExt::api_subscribe`] does, with `on_update` and `done` run
    /// on the loop thread.
    pub fn subscribe_with(
        &self,
        session: SessionId,
        collection: &str,
        mut on_update: impl FnMut(CollectionUpdate) + Send + 'static,
        done: impl FnOnce(Result<SubscriptionId, ApiError>) + Send + 'static,
    ) {
        let collection = collection.to_owned();
        let done = Guarded::new(done);
        let _ = self.lh.submit(move |lp| {
            let on_update: OnUpdate<U, F> = Box::new(move |_, update| on_update(update));
            let done: OnSubscribed<U, F> = Box::new(move |_, result| done.answer(result));
            if let Err((e, done)) = Driver::subscribe(lp, session, &collection, on_update, done) {
                done(lp, Err(e));
            }
        });
    }

    /// Close `session`, as [`ApiLoopExt::api_close`] does.
    pub fn close(&self, session: SessionId) {
        let _ = self.lh.submit(move |lp| lp.api_close(session));
    }
}

/// Start an open whose refusal answers `done` at once, which is safe here because the work that a handle submits runs
/// with nothing of the caller's borrowed.
fn start_open<U, F>(lp: &mut ClientLoop<U, F>, opts: SessionOpts, done: OnOpen<U, F>)
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    if let Err((e, done)) = Driver::open(lp, opts, done) {
        done(lp, Err(e));
    }
}

/// Start a call whose refusal, or the failure to serialize its params, answers `done` at once, as in
/// [`start_open`].
fn start_call<U, F>(
    lp: &mut ClientLoop<U, F>,
    session: SessionId,
    method: &str,
    params: Result<Box<RawValue>, ApiError>,
    done: OnResult<U, F>,
) where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    let refused = match params {
        Ok(params) => Driver::call_raw(lp, session, method, &params, done).err(),
        Err(e) => Some((e, done)),
    };
    if let Some((e, done)) = refused {
        done(lp, Err(e));
    }
}

/// A callback that answers [`ApiError::Closed`] if it is dropped unrun, so its caller hears once whatever happens to
/// the work that holds it.
struct Guarded<T, D>
where
    D: FnOnce(Result<T, ApiError>),
{
    done: Option<D>,
    _answer: PhantomData<fn(T)>,
}

impl<T, D> Guarded<T, D>
where
    D: FnOnce(Result<T, ApiError>),
{
    fn new(done: D) -> Self {
        Guarded {
            done: Some(done),
            _answer: PhantomData,
        }
    }

    fn answer(mut self, result: Result<T, ApiError>) {
        if let Some(done) = self.done.take() {
            done(result);
        }
    }
}

impl<T, D> Drop for Guarded<T, D>
where
    D: FnOnce(Result<T, ApiError>),
{
    fn drop(&mut self) {
        // Most often this runs while the loop drops, where a second panic in the same unwind would abort the process.
        if let Some(done) = self.done.take() {
            let dropped = ApiError::Closed {
                reason: "the loop dropped the operation before it was answered".into(),
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| done(Err(dropped))));
        }
    }
}
