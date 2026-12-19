use super::*;
use std::any::Any;

/// The dedup edge publishes what a deduped waker wrote, spelled for **Miri**, whose weak-memory emulation under
/// `-Zmiri-many-seeds` supplies the stale value x86 never shows. Natively it passes vacuously.
///
/// **The payload must be an atomic read with `Relaxed`, and the assertion a value, not a race.** A non-atomic payload
/// is UB on the *correct* code, since a poll already in flight reads concurrently with the racing waker's pre-wake
/// write, which no edge orders.
#[test]
fn miri_a_deduped_wake_publishes_what_it_wrote() {
    let run = Arc::new(RunShared {
        queue: Mutex::new(VecDeque::new()),
        ready: AtomicUsize::new(0),
        draining: AtomicBool::new(false),
        wake: Arc::new(crate::uring::wake::LoopShared {
            stop: std::sync::atomic::AtomicBool::new(false),
            graceful: std::sync::atomic::AtomicBool::new(false),
            grace_ms: std::sync::atomic::AtomicU64::new(0),
            wake: crate::uring::wake::WakeHandle::new().expect("eventfd"),
            #[cfg(feature = "net-server")]
            handed: std::sync::atomic::AtomicUsize::new(0),
        }),
        loop_thread: std::thread::current().id(),
    });
    // Iterated, because one seed is one schedule and a single race per execution leaves whole seed ranges never
    // opening the stale-read window.
    for round in 0..16u64 {
        let w = Arc::new(TaskWake {
            id: TaskId { idx: 0, generation: 0 },
            queued: AtomicBool::new(false),
            run: Arc::clone(&run),
        });
        let payload = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let want = round + 1;

        // Latch the edge, so the racing wake below is the deduped one whenever the scheduler runs it before the window.
        // Where it runs after, the wake enqueues and the post-join drain covers it through the queue lock instead.
        // Either way the last poll is the covering one, the same case split as the loom model.
        wake_task(&w);
        let t = {
            let (w, p) = (Arc::clone(&w), Arc::clone(&payload));
            std::thread::spawn(move || {
                p.store(want, std::sync::atomic::Ordering::Relaxed);
                wake_task(&w);
            })
        };
        let mut last = 0u64;
        while let Some(_id) = run.take_ready() {
            last = poll_window(&w, || payload.load(std::sync::atomic::Ordering::Relaxed));
        }
        t.join().expect("waker thread");
        while let Some(_id) = run.take_ready() {
            last = poll_window(&w, || payload.load(std::sync::atomic::Ordering::Relaxed));
        }
        assert_eq!(last, want, "the poll covering the wake did not see what it published");
    }
}

// ---- the scoped-pointer protocol, without a ring ----------------
//
// Miri aborts on `io_uring_setup`, so these drive `park_in`/`reach_in` with plain types to let Miri check the module's
// only `unsafe`.

std::thread_local! {
    static PROBE: Cell<Option<NonNull<u32>>> = const { Cell::new(None) };
    static DYN_PROBE: Cell<Option<NonNull<dyn Any>>> = const { Cell::new(None) };
}

/// The parked value is reachable inside the extent and nowhere else, and a reach hands out a usable `&mut`.
#[test]
fn a_parked_pointer_is_reachable_only_inside_its_extent() {
    assert!(reach_in(&PROBE, |_: &mut u32| ()).is_none(), "before");
    let mut v = 7u32;
    park_in(&PROBE, NonNull::from(&mut v), || {
        let doubled = reach_in(&PROBE, |p: &mut u32| {
            *p *= 2;
            *p
        });
        assert_eq!(doubled, Some(14));
    });
    assert!(reach_in(&PROBE, |_: &mut u32| ()).is_none(), "after");
    assert_eq!(v, 14, "the reach wrote through to the parked value");
}

/// A reach nested inside a reach finds an empty cell: the pointer is *taken* for the call, so no second live `&mut`
/// to the same value can be derived. This is the aliasing claim the module's SAFETY comment rests on.
#[test]
fn a_nested_reach_cannot_alias_the_outer_borrow() {
    let mut v = 1u32;
    park_in(&PROBE, NonNull::from(&mut v), || {
        let inner = reach_in(&PROBE, |outer: &mut u32| {
            *outer += 1;
            let nested = reach_in(&PROBE, |_: &mut u32| ());
            // Still holding `outer` here: the nested reach must have found nothing.
            *outer += 1;
            nested
        });
        assert_eq!(inner, Some(None), "a nested reach aliased");
    });
    assert_eq!(v, 3);
}

/// Both halves restore the cell when their closure unwinds - a panicking task unwinds through the host loop, and a
/// cell left naming a dead frame is a dangling pointer for the next poll.
#[test]
fn an_unwind_restores_the_cell() {
    let mut v = 5u32;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        park_in(&PROBE, NonNull::from(&mut v), || {
            reach_in(&PROBE, |_: &mut u32| panic!("boom"));
        });
    }));
    assert!(caught.is_err(), "the panic must propagate");
    assert!(
        reach_in(&PROBE, |_: &mut u32| ()).is_none(),
        "the cell still names a frame that is gone"
    );
}

/// Parks nest: an inner park shadows the outer and the outer is restored on the way out, so a task spawned from
/// inside a poll does not strand its parent's facade.
#[test]
fn parks_nest_and_restore_in_order() {
    let (mut outer, mut inner) = (1u32, 2u32);
    park_in(&PROBE, NonNull::from(&mut outer), || {
        park_in(&PROBE, NonNull::from(&mut inner), || {
            assert_eq!(reach_in(&PROBE, |p: &mut u32| *p), Some(2));
        });
        assert_eq!(reach_in(&PROBE, |p: &mut u32| *p), Some(1));
    });
}

/// An unsized value parks and is reached through the vtable its pointer carries, inside the extent and nowhere else.
#[test]
fn a_parked_dyn_value_is_reachable_only_inside_its_extent() {
    assert!(reach_in(&DYN_PROBE, |_| ()).is_none(), "before");
    let mut v = 7u32;
    park_in(&DYN_PROBE, NonNull::from(&mut v as &mut (dyn Any + 'static)), || {
        let doubled = reach_in(&DYN_PROBE, |p| {
            let p = p.downcast_mut::<u32>().expect("the vtable names a u32");
            *p *= 2;
            *p
        });
        assert_eq!(doubled, Some(14));
    });
    assert!(reach_in(&DYN_PROBE, |_| ()).is_none(), "after");
    assert_eq!(v, 14, "the reach wrote through to the parked value");
}

/// A nested reach of an unsized value finds an empty cell too, so the outer `&mut` stays the only one.
#[test]
fn a_nested_dyn_reach_cannot_alias_the_outer_borrow() {
    let mut v = 1u32;
    park_in(&DYN_PROBE, NonNull::from(&mut v as &mut (dyn Any + 'static)), || {
        let inner = reach_in(&DYN_PROBE, |outer| {
            let outer = outer.downcast_mut::<u32>().expect("the vtable names a u32");
            *outer += 1;
            let nested = reach_in(&DYN_PROBE, |_| ());
            // Still holding `outer` here: the nested reach must have found nothing.
            *outer += 1;
            nested
        });
        assert_eq!(inner, Some(None), "a nested reach aliased");
    });
    assert_eq!(v, 3);
}

// ---- a host that parks itself, without a ring ----------------
//
// The client loop is its own facade and parks itself as `dyn Any`. Building one needs a ring, so this host stands in
// for it and lets Miri check the borrows of a task that reaches its host and spawns through it.

std::thread_local! {
    static HOST_PROBE: Cell<Option<NonNull<dyn Any>>> = const { Cell::new(None) };
}

struct SelfParked {
    tasks: Tasks<()>,
    wake: Arc<crate::uring::wake::LoopShared>,
    log: Vec<&'static str>,
}

impl TaskHost for SelfParked {
    type Meta = ();
    type Ctx = ();

    fn tasks(&mut self) -> &mut Tasks<()> {
        &mut self.tasks
    }

    fn with_facade<R>(&mut self, _: &mut (), _: (), _: TaskId, poll: impl FnOnce() -> R) -> R {
        park_any(&HOST_PROBE, self, poll)
    }
}

impl SelfParked {
    fn spawn(&mut self, fut: impl Future<Output = ()> + 'static) -> JoinHandle<()> {
        let (task, panicked, handle) = boxed_task(move || fut);
        let id = self.tasks.insert(&self.wake, (), task, panicked);
        poll_one(self, &mut (), id);
        handle
    }
}

/// A task reaches a host parked as `dyn Any`, spawns a child through it that reaches the host in turn, and writes
/// through its own borrow again once the child is done, as `TaskLoop::with(|lp| lp.spawn(..))` does. The host refuses a
/// reach for another type and is parked nowhere once its poll ends.
#[test]
fn a_task_spawns_through_a_host_parked_as_dyn_any() {
    let mut host = SelfParked {
        tasks: Tasks::new(),
        wake: Arc::new(crate::uring::wake::LoopShared {
            stop: std::sync::atomic::AtomicBool::new(false),
            graceful: std::sync::atomic::AtomicBool::new(false),
            grace_ms: std::sync::atomic::AtomicU64::new(0),
            wake: crate::uring::wake::WakeHandle::new().expect("eventfd"),
            #[cfg(feature = "net-server")]
            handed: std::sync::atomic::AtomicUsize::new(0),
        }),
        log: Vec::new(),
    };
    // A task's panic stops at the executor, so each assertion inside one reaches the test through its handle.
    let parent = host.spawn(async {
        let child = reach_any(&HOST_PROBE, |host: &mut SelfParked| {
            host.log.push("parent");
            let child = host.spawn(async {
                let reached = reach_any(&HOST_PROBE, |host: &mut SelfParked| host.log.push("child"));
                assert!(reached.is_some(), "the child found no host");
            });
            host.log.push("parent again");
            child
        });
        let child = child.expect("the parent found no host");
        assert!(
            reach_any(&HOST_PROBE, |_: &mut u32| ()).is_none(),
            "the host was reached as another type"
        );
        match child.await {
            Ok(()) => {}
            Err(JoinError::Panic(payload)) => std::panic::resume_unwind(payload),
            Err(e) => panic!("the child did not finish: {e}"),
        }
    });
    let finished = std::pin::pin!(parent).poll(&mut Context::from_waker(std::task::Waker::noop()));
    match finished {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(JoinError::Panic(payload))) => std::panic::resume_unwind(payload),
        other => panic!("the parent did not finish in its first poll: {other:?}"),
    }
    assert_eq!(host.log, ["parent", "child", "parent again"]);
    assert!(
        reach_any(&HOST_PROBE, |_: &mut SelfParked| ()).is_none(),
        "the host stayed parked after its poll"
    );
}
