use super::*;
use crate::uring_fs::broker::tests::root_or_skip;
use crate::uring_fs::core::offload::CallerSeam;
use crate::uring_fs::{AsUser, Caps};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

const USER: u32 = 4242;
const GROUP: u32 = 4343;
const OTHER_GROUP: u32 = 4344;

/// What a thread holds, as the kernel reports it, the uid and the gid as its file system IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    effective: u64,
    umask: u32,
}

fn held() -> Held {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let field = |name: &str| -> Vec<&str> {
        let line = status.lines().find(|l| l.starts_with(name)).unwrap();
        line[name.len()..].split_whitespace().collect()
    };
    Held {
        uid: field("Uid:")[3].parse().unwrap(),
        gid: field("Gid:")[3].parse().unwrap(),
        groups: field("Groups:").iter().map(|g| g.parse().unwrap()).collect(),
        effective: u64::from_str_radix(field("CapEff:")[0], 16).unwrap(),
        umask: u32::from_str_radix(field("Umask:")[0], 8).unwrap(),
    }
}

fn user() -> AsUser {
    AsUser::new(USER, GROUP).groups(vec![OTHER_GROUP]).caps(Caps::FOWNER)
}

/// What `job` answers on the caller lane of `fs` as `who`.
fn answer<T: Send + 'static>(
    eng: &mut Engine,
    fs: &mut FsCore,
    who: AsUser,
    job: impl FnOnce() -> crate::Result<T> + Send + 'static,
) -> crate::Result<T> {
    let got: Rc<RefCell<Option<crate::Result<T>>>> = Rc::default();
    let g = got.clone();
    drive(
        eng,
        fs,
        move |c| {
            c.offload_as(who, job, move |r, _c| *g.borrow_mut() = Some(r));
            assert!(got_nothing_yet(c), "answered inside the call");
        },
        || got.borrow().is_some(),
    );
    assert!(
        fs.offload_reg.is_empty(),
        "no continuation may be stranded in the registry"
    );
    got.take().unwrap()
}

/// Whether the continuation of the one job on the ring is still owed.
fn got_nothing_yet(c: &FsConn<'_>) -> bool {
    c.fs.offload_reg.len() == 1
}

/// The errno `r` failed with.
fn errno<T>(r: crate::Result<T>) -> Option<Errno> {
    match r {
        Err(crate::Error::Errno(e)) => Some(e),
        _ => None,
    }
}

/// Catches a job that runs with any of the ring's identity, groups, capabilities or umask, or on a thread of another
/// pool.
#[test]
fn a_job_runs_as_the_user_it_is_given() {
    if !root_or_skip("a_job_runs_as_the_user_it_is_given") {
        return;
    }
    let (mut eng, mut fs, _me) = setup();
    let (seen, name) = answer(&mut eng, &mut fs, user(), || {
        Ok((held(), std::thread::current().name().map(str::to_owned)))
    })
    .unwrap();
    assert_eq!(
        seen,
        Held {
            uid: USER,
            gid: GROUP,
            groups: vec![OTHER_GROUP],
            effective: u64::from(Caps::FOWNER.bits()),
            umask: 0,
        }
    );
    assert_eq!(name.as_deref(), Some(CALLER_WORKER));
}

/// Catches a thread that keeps any of a user's credentials past its job, whether the job returned or panicked, and a
/// lane that sets the umask of the ring with its own.
#[test]
fn a_thread_is_itself_again_after_a_job_that_returned_or_panicked() {
    if !root_or_skip("a_thread_is_itself_again_after_a_job_that_returned_or_panicked") {
        return;
    }
    // The ring's thread takes an `fs_struct` of its own, since a test of another module sets the umask of the process.
    std::thread::spawn(|| {
        truenas_thread::unshare_fs().unwrap();
        truenas_thread::umask(0o027);
        let own = held();
        let (mut eng, mut fs, _me) = setup();
        // One thread at most, so each job finds what the one before it left.
        fs.set_caller_bounds(OffloadBounds { floor: 1, ceiling: 1 });
        for panics in [false, true] {
            let ran = answer(&mut eng, &mut fs, user(), move || {
                let _quiet = panics.then(crate::uring_fs::quiet_panics_on_this_thread);
                assert!(!panics, "the job blew up");
                Ok(())
            });
            assert_eq!(errno(ran), panics.then_some(Errno::EIO));
            let (tx, rx) = mpsc::channel();
            assert!(fs.submit_caller(Box::new(move || drop(tx.send(held())))).is_ok());
            fs.flush_offloads();
            let after = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("it ran");
            assert_eq!(
                after,
                Held {
                    umask: 0,
                    ..own.clone()
                },
                "panicked {panics}"
            );
        }
        assert_eq!(held(), own, "the ring's own thread");
    })
    .join()
    .unwrap();
}

/// Catches a job that runs though its thread could not take the user's identity.
#[test]
fn a_job_whose_switch_fails_never_runs() {
    let (mut eng, mut fs, _me) = setup();
    let ran = Arc::new(AtomicBool::new(false));
    let r = ran.clone();
    let got = answer(&mut eng, &mut fs, AsUser::new(u32::MAX, GROUP), move || {
        r.store(true, Ordering::Relaxed);
        Ok(())
    });
    assert_eq!(errno(got), Some(Errno::EINVAL));
    assert!(!ran.load(Ordering::Relaxed), "the job ran as the ring");
}

/// Catches a lane that runs a job on the loop when it has no thread, where it would block the ring.
#[test]
fn a_caller_lane_with_no_thread_answers_eagain_without_running_the_job() {
    let (mut eng, mut fs, _me) = setup();
    fs.caller.back_off();
    let ran = Arc::new(AtomicBool::new(false));
    let r = ran.clone();
    let got = answer(&mut eng, &mut fs, user(), move || {
        r.store(true, Ordering::Relaxed);
        Ok(())
    });
    assert_eq!(errno(got), Some(Errno::EAGAIN));
    assert!(!ran.load(Ordering::Relaxed), "the job ran on the loop");
}

/// Catches a thread that runs a job with the umask of the ring because it could not have one of its own, and one that
/// does not try again on its next job.
#[test]
fn a_thread_with_no_umask_of_its_own_runs_nothing_and_tries_again() {
    let (mut eng, mut fs, _me) = setup();
    fs.set_caller_bounds(OffloadBounds { floor: 1, ceiling: 1 });
    fs.caller_seam = CallerSeam { unshare_fails: true };
    let ran = Arc::new(AtomicBool::new(false));
    let r = ran.clone();
    let got = answer(&mut eng, &mut fs, user(), move || {
        r.store(true, Ordering::Relaxed);
        Ok(())
    });
    assert_eq!(errno(got), Some(Errno::ENOMEM));
    assert!(!ran.load(Ordering::Relaxed), "the job ran with the ring's umask");
    if !root_or_skip("a_thread_with_no_umask_of_its_own_runs_nothing_and_tries_again") {
        return;
    }
    fs.caller_seam = CallerSeam::default();
    let umask = answer(&mut eng, &mut fs, user(), || Ok(held().umask)).unwrap();
    assert_eq!(umask, 0);
}

/// Catches a loop that sleeps past the deadline of this lane's flush, which alone grows the lane past its floor. The
/// jobs wait for each other, so they end in time only if each gets a thread.
#[test]
fn jobs_that_wait_together_each_get_a_thread_of_the_caller_lane() {
    use std::time::{Duration, Instant};
    const JOBS: usize = 3;
    const { assert!(CALLER_FLOOR < JOBS, "the fixture must need growth") };
    if !root_or_skip("jobs_that_wait_together_each_get_a_thread_of_the_caller_lane") {
        return;
    }
    let (mut eng, mut fs, _me) = setup();
    let here = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let met: Rc<RefCell<Vec<bool>>> = Rc::default();
    let m = met.clone();
    drive(
        &mut eng,
        &mut fs,
        move |c| {
            for _ in 0..JOBS {
                let (here, m) = (here.clone(), m.clone());
                let job = move || {
                    here.fetch_add(1, Ordering::SeqCst);
                    let began = Instant::now();
                    while here.load(Ordering::SeqCst) < JOBS && began.elapsed() < Duration::from_millis(500) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Ok(here.load(Ordering::SeqCst) == JOBS)
                };
                c.offload_as(user(), job, move |r, _c| m.borrow_mut().push(r.unwrap()));
            }
        },
        || met.borrow().len() == JOBS,
    );
    assert_eq!(*met.borrow(), [true; JOBS]);
}
