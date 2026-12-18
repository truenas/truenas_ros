//! An HTTP server on the reactor whose handlers await middlewared calls.
//!
//! The API client's loop runs on the server's own thread. The server watches the loop's ring with
//! [`Server::add_reader`] and turns the loop there, so the loop's callbacks run between requests. Each request becomes
//! a task on a small executor that the server drives through a second reader. The task awaits its call and answers the
//! deferred request, so nothing blocks the server's thread and no other thread takes part. `server_callbacks` is the
//! same server written with callbacks.
//!
//!   cargo run --example server_await --features loop
//!
//! Then `curl http://127.0.0.1:8080/ping` or `curl http://127.0.0.1:8080/version`. The server talks to middlewared on
//! its default socket, or on the one that `MIDDLEWARE_SOCKET` names. Every call runs with the server's own
//! credentials, so it serves only these two read-only calls, and only on loopback.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use truenas_api_client::on_loop::{ApiLoop, ApiLoopExt, LoopOptions, api_loop};
use truenas_api_client::{ApiConfig, SessionId, SessionOpts, params};
use truenas_ros::http::{HttpConfig, HttpRequest, HttpResponse, HttpVerdict, protocol_deferrable};
use truenas_ros::net::client::oneshot;
use truenas_ros::net::server::{Incoming, Server, ServerAddr};

/// The tasks woken since the executor last ran, and a socket that reads ready while there are any. A waker must be
/// `Send` and `Sync`, so this part is shared through an `Arc`, while the tasks themselves stay on the server's thread.
struct Woken {
    ids: Mutex<Vec<u64>>,
    signalled: AtomicBool,
    tx: UnixStream,
    rx: UnixStream,
}

impl Woken {
    fn push(&self, id: u64) {
        self.ids.lock().unwrap().push(id);
        if !self.signalled.swap(true, Ordering::AcqRel) {
            let _ = (&self.tx).write(&[1]);
        }
    }

    fn take(&self) -> Vec<u64> {
        let mut drained = [0u8; 64];
        while matches!((&self.rx).read(&mut drained), Ok(n) if n > 0) {}
        self.signalled.store(false, Ordering::Release);
        std::mem::take(&mut *self.ids.lock().unwrap())
    }
}

struct TaskWaker {
    id: u64,
    woken: Arc<Woken>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.woken.push(self.id);
    }
}

type Task = Pin<Box<dyn Future<Output = ()>>>;

/// A single-threaded executor, which the server runs from a reader on the socket of [`Woken`].
struct Executor {
    tasks: RefCell<HashMap<u64, Task>>,
    next: Cell<u64>,
    woken: Arc<Woken>,
}

impl Executor {
    fn new() -> std::io::Result<Executor> {
        let (tx, rx) = UnixStream::pair()?;
        tx.set_nonblocking(true)?;
        rx.set_nonblocking(true)?;
        Ok(Executor {
            tasks: RefCell::new(HashMap::new()),
            next: Cell::new(0),
            woken: Arc::new(Woken {
                ids: Mutex::new(Vec::new()),
                signalled: AtomicBool::new(false),
                tx,
                rx,
            }),
        })
    }

    fn spawn(&self, task: impl Future<Output = ()> + 'static) {
        let id = self.next.get();
        self.next.set(id + 1);
        self.tasks.borrow_mut().insert(id, Box::pin(task));
        self.woken.push(id);
    }

    fn run_woken(&self) {
        for id in self.woken.take() {
            // Out of the table while it runs, so that it can spawn another task.
            let Some(mut task) = self.tasks.borrow_mut().remove(&id) else {
                continue;
            };
            let waker = Waker::from(Arc::new(TaskWaker {
                id,
                woken: Arc::clone(&self.woken),
            }));
            if task.as_mut().poll(&mut Context::from_waker(&waker)).is_pending() {
                self.tasks.borrow_mut().insert(id, task);
            }
        }
    }
}

/// Keep a session to middlewared open, and open it again a second after it closes or fails to open.
async fn keep_session(api: Rc<RefCell<ApiLoop>>, session: Rc<Cell<Option<SessionId>>>) {
    loop {
        let open = api.borrow_mut().api_open_fut(SessionOpts::default());
        match open.await {
            Ok(sid) => {
                let (settle, closed) = oneshot();
                api.borrow_mut().api_on_closed(sid, move |_, why| settle.settle(why));
                session.set(Some(sid));
                println!("connected to middlewared");
                let why = closed.await.unwrap_or_default();
                session.set(None);
                eprintln!("the session closed: {why}");
            }
            Err(err) => eprintln!("cannot open a session: {err}"),
        }
        let pause = api.borrow_mut().sleep(Duration::from_secs(1));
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
    let executor = Rc::new(Executor::new()?);
    let session = Rc::new(Cell::new(None));
    executor.spawn(keep_session(Rc::clone(&api), Rc::clone(&session)));

    let handler = {
        let (api, executor) = (Rc::clone(&api), Rc::clone(&executor));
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
            let api = Rc::clone(&api);
            executor.spawn(async move {
                let call = api.borrow_mut().api_call_fut(sid, method, &params!());
                let response = match call.await {
                    Ok(result) => HttpResponse::new(200)
                        .header("content-type", "application/json")
                        .body(format!("{}\n", result.get())),
                    Err(err) => HttpResponse::new(502).body(format!("{err}\n")),
                };
                deferred.reply(response);
            });
            HttpVerdict::Defer(permit)
        }
    };
    let protocol = protocol_deferrable(HttpConfig::default(), |_: Incoming<'_>| Some(()), handler)?;
    let mut server = Server::bind([ServerAddr::Tcp("127.0.0.1:8080".parse()?)], protocol)?;

    // The API loop's callbacks run on this thread whenever its ring has something for them.
    let turned = Rc::clone(&api);
    server.add_reader(api.borrow().as_fd(), move || {
        turned.borrow_mut().turn_ready().expect("the API loop's ring failed");
    })?;
    // The woken tasks run on this thread too, and what they started goes to the kernel once they have run.
    let (polled, flushed) = (Rc::clone(&executor), Rc::clone(&api));
    server.add_reader(executor.woken.rx.as_fd(), move || {
        polled.run_woken();
        flushed.borrow_mut().flush().expect("the API loop's ring failed");
    })?;
    println!("listening on {:?}", server.local_addrs());
    server.serve_forever()?;
    Ok(())
}
