//! An HTTP server on the reactor whose handlers call middlewared through callbacks.
//!
//! The callback form of `server_await`, with no tasks and no futures. The API client's loop runs on the server's
//! own thread. The server watches the loop's ring with [`Server::add_reader`] and turns the loop there, so the loop's
//! callbacks run between requests. A handler starts its call with a callback that answers the deferred request, and
//! flushes the loop so that the call goes out. A session that closes is opened again from a timer.
//!
//!   cargo run --example server_callbacks --features loop
//!
//! Then `curl http://127.0.0.1:8080/ping` or `curl http://127.0.0.1:8080/version`. The server talks to middlewared on
//! its default socket, or on the one that `MIDDLEWARE_SOCKET` names. Every call runs with the server's own
//! credentials, so it serves only these two read-only calls, and only on loopback.

use std::cell::{Cell, RefCell};
use std::os::fd::AsFd;
use std::rc::Rc;
use std::time::Duration;

use truenas_api_client::on_loop::{ApiLoop, ApiLoopExt, LoopOptions, api_loop};
use truenas_api_client::{ApiConfig, ApiError, OwnedResult, SessionId, SessionOpts, params};
use truenas_ros::http::{HttpConfig, HttpDeferred, HttpRequest, HttpResponse, HttpVerdict, protocol_deferrable};
use truenas_ros::net::server::{Incoming, Server, ServerAddr};

type Session = Rc<Cell<Option<SessionId>>>;

/// Open a session and keep it in `session` until it closes. A session that closes or fails to open is tried again a
/// second later.
fn keep_session(api: &mut ApiLoop, session: Session) {
    let opened = Rc::clone(&session);
    let started = api.api_open(SessionOpts::default(), move |api, result| match result {
        Ok(sid) => {
            println!("connected to middlewared");
            opened.set(Some(sid));
            api.api_on_closed(sid, move |api, why| {
                eprintln!("the session closed: {why}");
                opened.set(None);
                retry(api, opened);
            });
        }
        Err(err) => {
            eprintln!("cannot open a session: {err}");
            retry(api, opened);
        }
    });
    if let Err(err) = started {
        eprintln!("cannot open a session: {err}");
        retry(api, session);
    }
}

fn retry(api: &mut ApiLoop, session: Session) {
    api.timer(Duration::from_secs(1), move |api| keep_session(api, session));
}

fn respond(answer: Result<OwnedResult, ApiError>) -> HttpResponse {
    match answer {
        Ok(result) => HttpResponse::new(200)
            .header("content-type", "application/json")
            .body(format!("{}\n", result.get())),
        Err(err) => HttpResponse::new(502).body(format!("{err}\n")),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ApiConfig::default();
    if let Some(socket) = std::env::var_os("MIDDLEWARE_SOCKET") {
        cfg.socket_path = socket.into();
    }
    let (api, _handle) = api_loop(cfg, LoopOptions::default())?;
    let api = Rc::new(RefCell::new(api));
    let session: Session = Rc::new(Cell::new(None));
    keep_session(&mut api.borrow_mut(), Rc::clone(&session));
    // Code that runs outside the loop's turns, as this does, hands what it started to the kernel with a flush.
    api.borrow_mut().flush()?;

    let handler = {
        let api = Rc::clone(&api);
        move |req: HttpRequest<'_>, _: &mut ()| {
            let method = match req.target {
                "/ping" => "core.ping",
                "/version" => "system.version",
                _ => return HttpVerdict::Respond(HttpResponse::new(404).body("try /ping or /version\n")),
            };
            let Some(sid) = session.get() else {
                return HttpVerdict::Respond(HttpResponse::new(503).body("not connected to middlewared\n"));
            };
            // The request is deferred only once the call is accepted. The callback runs in a later turn of the loop,
            // so it finds the deferred request here.
            let deferred: Rc<Cell<Option<HttpDeferred>>> = Rc::new(Cell::new(None));
            let answered = Rc::clone(&deferred);
            let mut api = api.borrow_mut();
            let started = api.api_call(sid, method, &params!(), move |_, answer| {
                if let Some(deferred) = answered.take() {
                    deferred.reply(respond(answer));
                }
            });
            if let Err(err) = started {
                return HttpVerdict::Respond(respond(Err(err)));
            }
            api.flush().expect("the API loop's ring failed");
            let (parked, permit) = req.defer();
            deferred.set(Some(parked));
            HttpVerdict::Defer(permit)
        }
    };
    let protocol = protocol_deferrable(HttpConfig::default(), |_: Incoming<'_>| Some(()), handler)?;
    let mut server = Server::bind([ServerAddr::Tcp("127.0.0.1:8080".parse()?)], protocol)?;

    // The API loop's callbacks run on this thread whenever its ring has something for them.
    let turned = Rc::clone(&api);
    server.add_reader(api.borrow().as_fd(), move || {
        let mut api = turned.borrow_mut();
        api.turn_ready().expect("the API loop's ring failed");
        !api.is_stopped()
    })?;
    println!("listening on {:?}", server.local_addrs());
    server.serve_forever()?;
    Ok(())
}
