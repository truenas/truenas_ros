//! An HTTP server on the reactor whose handlers await middlewared calls.
//!
//! The API client's loop runs on the server's own thread. The server watches the loop's ring with
//! [`Server::add_reader`] and turns the loop there, so the loop's callbacks and tasks run between requests. Each
//! request becomes a task on the loop ([`ClientLoop::spawn`]), which awaits its call and answers the deferred request,
//! so nothing blocks the server's thread and no other thread takes part. `server_callbacks` is the same server written
//! with callbacks.
//!
//!   cargo run --example server_await --features loop
//!
//! Then `curl http://127.0.0.1:8080/ping` or `curl http://127.0.0.1:8080/version`. The server talks to middlewared on
//! its default socket, or on the one that `MIDDLEWARE_SOCKET` names. Every call runs with the server's own
//! credentials, so it serves only these two read-only calls, and only on loopback.
//!
//! [`ClientLoop::spawn`]: truenas_api_client::on_loop::ClientLoop::spawn

use std::cell::{Cell, RefCell};
use std::os::fd::AsFd;
use std::rc::Rc;
use std::time::Duration;

use truenas_api_client::on_loop::{ApiFramer, ApiLoopExt, LoopOptions, TaskLoop, WsState, api_loop};
use truenas_api_client::{ApiConfig, SessionId, SessionOpts, params};
use truenas_ros::http::{HttpConfig, HttpRequest, HttpResponse, HttpVerdict, protocol_deferrable};
use truenas_ros::net::client::oneshot;
use truenas_ros::net::server::{Incoming, Server, ServerAddr};

/// Keep a session to middlewared open, and open it again a second after it closes or fails to open. It ends when the
/// loop goes away.
async fn keep_session(api: TaskLoop<WsState, ApiFramer>, session: Rc<Cell<Option<SessionId>>>) {
    loop {
        let Some(open) = api.with(|api| api.api_open_fut(SessionOpts::default())) else {
            return;
        };
        match open.await {
            Ok(sid) => {
                let (settle, closed) = oneshot();
                api.with(|api| api.api_on_closed(sid, move |_, why| settle.settle(why)));
                session.set(Some(sid));
                println!("connected to middlewared");
                let why = closed.await.unwrap_or_default();
                session.set(None);
                eprintln!("the session closed: {why}");
            }
            Err(err) => eprintln!("cannot open a session: {err}"),
        }
        let Ok(pause) = api.sleep(Duration::from_secs(1)) else {
            return;
        };
        pause.await;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = ApiConfig::default();
    if let Some(socket) = std::env::var_os("MIDDLEWARE_SOCKET") {
        cfg.socket_path = socket.into();
    }
    let (api, _handle) = api_loop(cfg, LoopOptions::default())?;
    let api = Rc::new(RefCell::new(api));
    let session = Rc::new(Cell::new(None));
    {
        let mut api = api.borrow_mut();
        let keeper = Rc::clone(&session);
        api.spawn(move |api| keep_session(api, keeper));
        // Code that runs outside the loop's turns, as this does, hands what it started to the kernel with a flush.
        api.flush()?;
    }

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
            let (deferred, permit) = req.defer();
            let mut api = api.borrow_mut();
            api.spawn(move |api| async move {
                // The loop is going away, and the deferred request closes with it.
                let Some(call) = api.with(|api| api.api_call_fut(sid, method, &params!())) else {
                    return;
                };
                let response = match call.await {
                    Ok(result) => HttpResponse::new(200)
                        .header("content-type", "application/json")
                        .body(format!("{}\n", result.get())),
                    Err(err) => HttpResponse::new(502).body(format!("{err}\n")),
                };
                deferred.reply(response);
            });
            api.flush().expect("the API loop's ring failed");
            HttpVerdict::Defer(permit)
        }
    };
    let protocol = protocol_deferrable(HttpConfig::default(), |_: Incoming<'_>| Some(()), handler)?;
    let mut server = Server::bind([ServerAddr::Tcp("127.0.0.1:8080".parse()?)], protocol)?;

    // The API loop's callbacks and tasks run on this thread whenever its ring has something for them.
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
