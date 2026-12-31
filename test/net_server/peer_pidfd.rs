//! `unix_peerpidfd`: what a server reads of a Unix peer's process through its pidfd before the accept handler runs, and
//! what it reads of the process again by its number.

use super::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use truenas_ros::net::server::{PeerNamespace, PeerProcess, PeerProcessMask, ServerStats};

/// What the server saw of the connection that one request came on.
#[derive(Debug)]
struct Seen {
    cred: Option<PeerCred>,
    process: Option<PeerProcess>,
    /// What the body handler read of the process again, of the fields in `AGAIN`.
    again: Option<Result<PeerProcess, Errno>>,
    /// The inode numbers that `/proc` gave this process for the namespaces in `IN_PROC` of the peer's process while
    /// the body handler ran, where `unix_peercred` gave its pid.
    in_proc: Option<[io::Result<u64>; 5]>,
    /// The pidfds of this process that were open in this process while the accept handler ran.
    own_pidfds: usize,
    request: Vec<u8>,
}

/// `unix_peerpidfd` needs the kernel that `unix_peercred` needs, so the variable that forces the one forces the other.
fn peerpidfd_unsupported(e: &Error) -> bool {
    let unsupported = matches!(e, Error::Validation(m) if m.contains("unix_peerpidfd requires"));
    if unsupported {
        assert!(
            std::env::var_os("TRUENAS_ROS_REQUIRE_PEERCRED").is_none(),
            "TRUENAS_ROS_REQUIRE_PEERCRED set but the kernel does not serve unix_peerpidfd: {e}"
        );
    }
    unsupported
}

/// Held by each test while it builds and runs a server, since one test counts the pidfds of this process. A server
/// holds one while it probes the kernel, and one for each peer of this process whose fetch is under way.
fn serving_alone() -> MutexGuard<'static, ()> {
    static SERVING: Mutex<()> = Mutex::new(());
    SERVING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many pidfds of this process are open in this process (`pidfd_show_fdinfo` in `fs/pidfs.c`).
fn own_pidfds() -> usize {
    let own = format!("Pid:\t{}\n", std::process::id());
    std::fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path()).ok())
        .filter(|info| info.contains(&own))
        .count()
}

/// The inode number of a namespace of this process.
fn own_ns(kind: &str) -> u64 {
    std::fs::metadata(format!("/proc/self/ns/{kind}")).unwrap().ino()
}

/// The namespaces that the body handler of `serve` reads of each peer's process in `/proc`, as `/proc` names them.
const IN_PROC: [&str; 5] = ["user", "pid", "pid_for_children", "time", "time_for_children"];

/// The inode number of a namespace of the process `pid`, which `/proc` gives to a process that may read `pid`
/// (`proc_ns_get_link` in `fs/proc/namespaces.c`).
fn ns_of(pid: libc::pid_t, kind: &str) -> io::Result<u64> {
    Ok(std::fs::metadata(format!("/proc/{pid}/ns/{kind}"))?.ino())
}

/// The number that pidfs gives `pid`, which is the inode number of a pidfd of it on a 64-bit kernel (`pidfs_add_pid` in
/// `fs/pidfs.c`).
fn pidfs_number(pid: libc::pid_t) -> u64 {
    // SAFETY: pidfd_open takes two integers.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: the call returned a descriptor that nothing else owns.
    let pidfd = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw as RawFd) });
    pidfd.metadata().unwrap().ino()
}

/// The inode number of this process's cgroup directory, which is the cgroup's id (`cgroup_id` in
/// `include/linux/cgroup.h`), or `None` where `/sys/fs/cgroup` does not hold the directory.
fn own_cgroup() -> Option<u64> {
    let table = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = table.lines().find_map(|line| line.strip_prefix("0::"))?;
    Some(std::fs::metadata(format!("/sys/fs/cgroup{path}")).ok()?.ino())
}

/// A stream connected to `path`. The connection waits in the listener's backlog until the server runs.
fn queued(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).expect("connect to a bound listener");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream
}

fn fetching(unix_peercred: bool, unix_peerpidfd: PeerProcessMask) -> ServerConfig {
    ServerConfig {
        unix_peercred,
        unix_peerpidfd,
        ..ServerConfig::default()
    }
}

/// What the body handler of `serve` reads of each peer's process again.
const AGAIN: PeerProcessMask = PeerProcessMask::USER_NS
    .union(PeerProcessMask::PID_NS)
    .union(PeerProcessMask::CGROUP);

/// Run an echo server on a Unix socket under `cfg`. `queue` runs once the socket listens and before the server serves,
/// and `client` runs beside the server, which stops when it returns. Gives what the server saw of each request, its
/// counters and what `client` returned, or `None` where this kernel cannot run the server.
fn serve<Q, T>(
    cfg: ServerConfig,
    queue: impl FnOnce(&Path) -> Q,
    client: impl FnOnce(Q) -> T + Send + 'static,
) -> Option<(Vec<Seen>, ServerStats, T)>
where
    Q: Send + 'static,
    T: Send + 'static,
{
    let dir = truenas_ros::tempdir().unwrap();
    let path = dir.path().join("peer.sock");
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let proto = Protocol {
        accept: |_: Incoming<'_>| Some(own_pidfds()),
        header: length_prefix_header::<usize>(PrefixWidth::U32, Endian::Big, false),
        body: move |req: Request<'_, usize>| {
            let Request { body, peer, state, .. } = req;
            if let ClientAddr::Unix { cred, process } = peer {
                sink.lock().unwrap().push(Seen {
                    cred: *cred,
                    process: process.as_deref().cloned(),
                    again: process.as_deref().map(|process| process.reread(AGAIN)),
                    in_proc: cred.map(|cred| IN_PROC.map(|kind| ns_of(cred.pid, kind))),
                    own_pidfds: *state,
                    request: body.to_vec(),
                });
            }
            Response::Reply(echo_frame(&body))
        },
    };
    let mut server = match Server::with_config([ServerAddr::Unix(path.clone())], cfg, proto) {
        Ok(s) => s,
        Err(e) if should_skip(&e) || peercred_unsupported(&e) || peerpidfd_unsupported(&e) => return None,
        Err(e) => panic!("bind: {e}"),
    };
    let queued = queue(&path);
    let stats = server.stats_handle();
    let stop = ShutdownOnDrop(server.shutdown_handle());
    let client = thread::spawn(move || {
        let _stop = stop; // stops the server when the client returns or panics
        client(queued)
    });
    server.serve_forever().expect("serve_forever");
    let returned = client.join().expect("the client thread");
    drop(server);
    let seen = std::mem::take(&mut *log.lock().unwrap());
    Some((seen, stats.snapshot(), returned))
}

/// The cgroup id that the server read of a peer of this process is the inode number of this process's cgroup
/// directory.
fn assert_own_cgroup(read: Result<u64, Errno>) {
    match own_cgroup() {
        Some(id) => assert_eq!(read, Ok(id)),
        None => {
            let why = "/sys/fs/cgroup does not hold this process's cgroup";
            assert!(
                std::env::var_os("TRUENAS_ROS_REQUIRE_PEERCRED").is_none(),
                "TRUENAS_ROS_REQUIRE_PEERCRED set but {why}"
            );
            eprintln!("SKIP the cgroup id of a peer, since {why}");
        }
    }
}

/// A peer beside the server reads as in each of the server's own namespaces, under the numbers that `/proc` gives
/// them, in the cgroup whose directory has the id for its inode number, and under the number of a pidfd of it.
#[test]
fn a_peer_of_this_process_runs_where_the_server_runs() {
    let _alone = serving_alone();
    let served = serve(fetching(true, PeerProcessMask::all()), queued, |stream| {
        framed_roundtrips(stream, &[b"beside"]).unwrap()
    });
    let Some((seen, _, echoes)) = served else {
        return;
    };
    assert_eq!(echoes, [b"beside".to_vec()]);
    let [seen] = &seen[..] else {
        panic!("the server saw {seen:?} of one request");
    };
    assert_eq!(seen.cred.map(|c| c.pid), Some(std::process::id() as i32));
    let process = seen
        .process
        .as_ref()
        .expect("unix_peerpidfd gives every peer's process");
    type Namespace = fn(&PeerProcess) -> Result<PeerNamespace, Errno>;
    let namespaces: [(Namespace, &str); 10] = [
        (PeerProcess::cgroup_ns, "cgroup"),
        (PeerProcess::ipc_ns, "ipc"),
        (PeerProcess::mnt_ns, "mnt"),
        (PeerProcess::net_ns, "net"),
        (PeerProcess::pid_ns, "pid"),
        (PeerProcess::pid_for_children_ns, "pid_for_children"),
        (PeerProcess::time_ns, "time"),
        (PeerProcess::time_for_children_ns, "time_for_children"),
        (PeerProcess::user_ns, "user"),
        (PeerProcess::uts_ns, "uts"),
    ];
    for (namespace, kind) in namespaces {
        let own = PeerNamespace {
            inode: own_ns(kind),
            own: true,
        };
        assert_eq!(namespace(process), Ok(own), "the {kind} namespace");
    }
    assert_eq!(process.id(), Ok(pidfs_number(std::process::id() as libc::pid_t)));
    assert_own_cgroup(process.cgroup());
}

/// The server reads the fields that its mask asks for and no other, and a later read takes a mask of its own. It finds
/// the process by its number and marks its namespaces as the server's, which the first read did not ask for.
#[test]
fn a_field_is_read_where_its_mask_asks_for_it() {
    let _alone = serving_alone();
    let asked = PeerProcessMask::ID | PeerProcessMask::CGROUP | PeerProcessMask::MNT_NS;
    let served = serve(fetching(false, asked), queued, |stream| {
        framed_roundtrips(stream, &[b"asked"]).unwrap()
    });
    let Some((seen, _, _)) = served else {
        return;
    };
    let [seen] = &seen[..] else {
        panic!("the server saw {seen:?} of one request");
    };
    let own = |kind| {
        Ok(PeerNamespace {
            inode: own_ns(kind),
            own: true,
        })
    };
    let id = Ok(pidfs_number(std::process::id() as libc::pid_t));

    let first = seen
        .process
        .as_ref()
        .expect("unix_peerpidfd gives every peer's process");
    assert_eq!(first.id(), id);
    assert_own_cgroup(first.cgroup());
    assert_eq!(first.mnt_ns(), own("mnt"));
    assert_eq!(first.user_ns(), Err(Errno::ENODATA));
    assert_eq!(first.pid_ns(), Err(Errno::ENODATA));
    let (number, cgroup, mnt) = (first.id(), first.cgroup(), first.mnt_ns());
    assert_eq!(
        format!("{first:?}"),
        format!("PeerProcess {{ id: {number:?}, cgroup: {cgroup:?}, mnt: {mnt:?} }}")
    );

    let again = seen.again.as_ref().expect("a process to read again");
    let again = again.as_ref().expect("a process that lives is read again");
    assert_eq!(again.id(), id);
    assert_own_cgroup(again.cgroup());
    assert_eq!(again.user_ns(), own("user"));
    assert_eq!(again.pid_ns(), own("pid"));
    assert_eq!(again.mnt_ns(), Err(Errno::ENODATA));
}

/// More connections than the server fetches pidfds for at once all reach the accept handler, with no more than 31
/// other pidfds open when it runs, and none is left open afterwards. The connections wait in the backlog when the
/// server starts, so one multishot accept completes them together (`io_accept` in `io_uring/net.c`) and the first 32
/// fetches are in flight at once.
#[test]
fn a_burst_holds_a_bounded_number_of_pidfds() {
    const PEERS: usize = 80;
    let _alone = serving_alone();
    let served = serve(
        fetching(false, PeerProcessMask::USER_NS),
        |path| (0..PEERS).map(|_| queued(path)).collect::<Vec<_>>(),
        |peers| {
            for stream in peers {
                assert_eq!(framed_roundtrips(stream, &[b"burst"]).unwrap(), [b"burst".to_vec()]);
            }
        },
    );
    let Some((seen, _, ())) = served else {
        return;
    };
    assert_eq!(seen.len(), PEERS);
    for seen in &seen {
        assert_eq!(seen.cred, None, "unix_peercred is off");
        let process = seen
            .process
            .as_ref()
            .expect("unix_peerpidfd gives every peer's process");
        assert_eq!(process.user_ns().map(|ns| ns.own), Ok(true));
        assert_eq!(process.id(), Err(Errno::ENODATA), "the server asked for no number");
        assert_eq!(process.cgroup(), Err(Errno::ENODATA), "the server asked for no cgroup");
        let again = seen.again.as_ref().expect("a process to read again");
        assert_eq!(again.as_ref().err(), Some(&Errno::ENODATA), "no number finds it again");
    }
    let most = seen.iter().map(|seen| seen.own_pidfds).max().unwrap();
    assert_eq!(most, 31, "the pidfds open beside the one whose connection is delivered");
    assert_eq!(own_pidfds(), 0, "a pidfd outlived its fetch");
}

/// A stream socket that is not connected yet, and the address of `path` for `connect(2)`.
fn unconnected(path: &Path) -> (OwnedFd, libc::sockaddr_un) {
    // SAFETY: socket(2) touches no memory.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: socket(2) returned a descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    UnixStream::from(socket.try_clone().unwrap())
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // SAFETY: sockaddr_un is plain data, and zeroed it holds an empty path that is NUL-ended.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < addr.sun_path.len(), "{path:?} fits a sockaddr_un");
    for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    (socket, addr)
}

/// `connect(2)` for a child that may make system calls alone.
fn connect_raw(socket: RawFd, addr: &libc::sockaddr_un) -> bool {
    let len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `addr` is a whole `sockaddr_un` that the call only reads.
    unsafe { libc::connect(socket, std::ptr::from_ref(addr).cast(), len) == 0 }
}

/// `clone3(2)` for a child like `fork(3)`'s, with `flags` besides. The C library's `fork` blocks signals while it runs,
/// and the `SIGCHLD` of a child that ends meanwhile interrupts a timed wait of another test's thread (`sig_ignored` in
/// `kernel/signal.c`). Returns as `fork` does.
///
/// # Safety
///
/// The child must call only what is async-signal-safe before it `_exit`s.
unsafe fn fork_raw(flags: libc::c_int) -> libc::pid_t {
    // SAFETY: clone_args is plain data; zeroed asks for a child that shares nothing.
    let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
    args.flags = flags as u64;
    args.exit_signal = libc::SIGCHLD as u64;
    // SAFETY: `args` is a whole `clone_args`.
    unsafe { libc::syscall(libc::SYS_clone3, &raw mut args, size_of::<libc::clone_args>()) as libc::pid_t }
}

/// Closes each descriptor of a child above the standard three but `keep`. A child holds a copy of every descriptor of
/// the tests beside its own, and a socket closes for its peer with its last copy.
fn keep_only(keep: RawFd) -> bool {
    let keep = keep as libc::c_uint;
    let close = |first: libc::c_uint, last: libc::c_uint| {
        // SAFETY: close_range touches no memory, and the descriptors are the child's own copies.
        first > last || unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } == 0
    };
    close(3, keep - 1) && close(keep + 1, libc::c_uint::MAX)
}

fn wait_for(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer and `pid` is a child that nothing else waits for.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    status
}

/// The process that connected has exited and been reaped, and its socket lives on in the process that forked it. The
/// kernel still hands out the pidfd of such a peer (`PIDFD_STALE` in `sk_getsockopt`, `net/core/sock.c`) and answers
/// `ESRCH` through it (`pidfd_info` and `pidfd_ioctl` in `fs/pidfs.c`), and the connection is served. The pidfd still
/// gives the number of the process, which finds no process again (`pidfs_ino_get_pid`).
#[test]
fn a_peer_whose_process_exited_is_served_and_reads_as_gone() {
    let _alone = serving_alone();
    let asked = PeerProcessMask::ID | PeerProcessMask::CGROUP | PeerProcessMask::USER_NS | PeerProcessMask::PID_NS;
    let served = serve(
        fetching(true, asked),
        |path| {
            let (socket, addr) = unconnected(path);
            // SAFETY: the child calls `connect` and `_exit` alone, which are async-signal-safe.
            let pid = unsafe { fork_raw(0) };
            assert!(pid >= 0, "clone3: {}", io::Error::last_os_error());
            if pid == 0 {
                let failed = !connect_raw(socket.as_raw_fd(), &addr);
                // SAFETY: async-signal-safe exit with the verdict as the status.
                unsafe { libc::_exit(i32::from(failed)) };
            }
            let number = pidfs_number(pid);
            let status = wait_for(pid);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "the child did not connect ({status:#x})"
            );
            (UnixStream::from(socket), pid, number)
        },
        |(stream, pid, number)| (framed_roundtrips(stream, &[b"orphan"]).unwrap(), pid, number),
    );
    let Some((seen, _, (echoes, pid, number))) = served else {
        return;
    };
    assert_eq!(echoes, [b"orphan".to_vec()]);
    let [seen] = &seen[..] else {
        panic!("the server saw {seen:?} of one request");
    };
    assert_eq!(
        seen.cred.map(|c| c.pid),
        Some(pid),
        "the peer is the process that connected"
    );
    let process = seen
        .process
        .as_ref()
        .expect("unix_peerpidfd gives every peer's process");
    assert_eq!(process.id(), Ok(number));
    assert_eq!(process.cgroup(), Err(Errno::ESRCH));
    assert_eq!(process.user_ns(), Err(Errno::ESRCH));
    assert_eq!(process.pid_ns(), Err(Errno::ESRCH));
    let again = seen.again.as_ref().expect("a process to read again");
    assert_eq!(again.as_ref().err(), Some(&Errno::ESTALE));
}

/// The length of the request of the child of `a_peer_in_namespaces_of_its_own_is_told_from_one_beside_the_server`,
/// which is the `errno` of its `unshare(2)` or 0 in eight bytes.
const UNSHARED: usize = 8;

/// Set in the exit status of that child where its request was sent and its reply is what failed. The other seven bits
/// hold the `errno` of the step that failed, which is 0 where the server closed the connection.
const NO_REPLY: i32 = 0x80;

/// The `errno` of a system call of that child that just failed, as its exit status holds it.
fn failed() -> i32 {
    match Errno::last_raw() {
        errno @ 1..NO_REPLY => errno,
        _ => libc::EIO,
    }
}

/// Whether `errno` is how the kernel refuses a process what it may not do.
fn refusal(errno: i32) -> bool {
    matches!(errno, libc::EPERM | libc::EACCES)
}

/// Says what that test leaves out and why. It fails instead under `TRUENAS_ROS_REQUIRE_ROOT`, which says that a root
/// run must reach all of the test.
#[track_caller]
fn left_out(what: &str, why: &str) {
    assert!(
        std::env::var_os("TRUENAS_ROS_REQUIRE_ROOT").is_none(),
        "TRUENAS_ROS_REQUIRE_ROOT set but {why}"
    );
    eprintln!("SKIP {what}, since {why}");
}

/// What that child does, which is system calls and a read of `errno` alone. It keeps its socket alone of the
/// descriptors that it was made with. It asks for a PID namespace and a time namespace for the children that it
/// makes. Where it gets them it makes a child, since `/proc` shows a PID namespace for children once it holds a
/// process (`pidns_for_children_get` in `kernel/pid_namespace.c`). It sends what `unshare(2)` answered as one frame
/// and waits for the reply, which follows the body handler, so that the server reads it while it lives. Returns its
/// exit status.
fn peer_in_own_namespaces(socket: RawFd, addr: &libc::sockaddr_un) -> i32 {
    if !keep_only(socket) {
        return failed();
    }
    // SAFETY: unshare takes flags alone.
    let refused = match unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWTIME) } {
        0 => 0,
        _ => Errno::last_raw(),
    };
    if refused == 0 {
        // SAFETY: the child only waits for the signal that ends it.
        let child = unsafe { fork_raw(0) };
        if child < 0 {
            return failed();
        }
        if child == 0 {
            loop {
                // SAFETY: pause touches no memory.
                unsafe { libc::pause() };
            }
        }
    }
    let mut frame = [0u8; 4 + UNSHARED];
    frame[..4].copy_from_slice(&(UNSHARED as u32).to_be_bytes());
    frame[4..].copy_from_slice(&(refused as u64).to_be_bytes());
    if !connect_raw(socket, addr) {
        return failed();
    }
    // SAFETY: the call reads the whole of `frame`.
    let sent = unsafe { libc::write(socket, frame.as_ptr().cast(), frame.len()) };
    if sent < 0 {
        return failed();
    }
    if sent != frame.len() as isize {
        return libc::EIO;
    }
    let mut reply = [0u8; 4 + UNSHARED];
    // SAFETY: the call writes no more than the whole of `reply`.
    match unsafe { libc::read(socket, reply.as_mut_ptr().cast(), reply.len()) } {
        0 => NO_REPLY,
        read if read < 0 => NO_REPLY | failed(),
        _ => 0,
    }
}

/// A peer in a user namespace and a PID namespace of its own has the credentials of a peer beside the server, and its
/// namespaces alone tell it apart. The server reads them under the numbers that `/proc` gives this process for them,
/// at accept and again while the peer lives. The namespaces that the peer took for its children read apart from its
/// own, and its time namespace reads as the server's.
///
/// A security module can confine a process in a user namespace that an unprivileged process made. `unshare(2)` then
/// answers `EPERM` to the peer, which is without `CAP_SYS_ADMIN` in its user namespace (`unshare_nsproxy_namespaces`
/// in `kernel/nsproxy.c`). Such a peer takes no namespace for its children, and theirs read as its own. AppArmor also
/// answers `EACCES` to a confined peer's `stat(2)` that ends on a namespace file, unless its profile attaches
/// disconnected paths (`d_namespace_path` in `security/apparmor/path.c`). The peer reads no namespace of its own for
/// that reason. This process reads them in `/proc` instead, which the kernel lets it do wherever it lets the server
/// read them through a pidfd (`proc_ns_get_link` in `fs/proc/namespaces.c` and `pidfd_ioctl` in `fs/pidfs.c`).
///
/// The test leaves out what the peer or this process is refused, and fails instead under `TRUENAS_ROS_REQUIRE_ROOT`.
#[test]
fn a_peer_in_namespaces_of_its_own_is_told_from_one_beside_the_server() {
    let _alone = serving_alone();
    let asked = PeerProcessMask::ID
        | PeerProcessMask::USER_NS
        | PeerProcessMask::PID_NS
        | PeerProcessMask::PID_FOR_CHILDREN_NS
        | PeerProcessMask::TIME_NS
        | PeerProcessMask::TIME_FOR_CHILDREN_NS;
    let served = serve(
        fetching(true, asked),
        |path| {
            let (socket, addr) = unconnected(path);
            // SAFETY: the child makes system calls and reads `errno` alone, which are async-signal-safe.
            let pid = unsafe { fork_raw(libc::CLONE_NEWUSER | libc::CLONE_NEWPID) };
            if pid < 0 {
                return Err(io::Error::last_os_error());
            }
            if pid == 0 {
                let status = peer_in_own_namespaces(socket.as_raw_fd(), &addr);
                // SAFETY: async-signal-safe exit.
                unsafe { libc::_exit(status) };
            }
            Ok(pid)
        },
        |child: io::Result<libc::pid_t>| child.map(wait_for),
    );
    let Some((seen, _, status)) = served else {
        return;
    };
    let whole = "the peer in namespaces of its own";
    let status = match status {
        Ok(status) => status,
        Err(e) => return left_out(whole, &format!("clone3 made no user and PID namespace: {e}")),
    };
    assert!(libc::WIFEXITED(status), "the peer was ended ({status:#x})");
    let status = libc::WEXITSTATUS(status);
    if status != 0 {
        let errno = status & !NO_REPLY;
        let why = match (status & NO_REPLY != 0, errno) {
            (false, _) => format!("the peer failed before it sent its request: {}", Errno::from_raw(errno)),
            (true, 0) => "the server closed the peer's connection with no reply".to_owned(),
            (true, _) => format!("the peer read no reply: {}", Errno::from_raw(errno)),
        };
        assert!(refusal(errno), "{why}");
        return left_out(whole, &why);
    }
    let [seen] = &seen[..] else {
        panic!("the server saw {seen:?} of one request");
    };
    let Ok(refused) = <[u8; UNSHARED]>::try_from(&seen.request[..]) else {
        panic!("the peer's request was {:?}", seen.request);
    };
    let refused = u64::from_be_bytes(refused) as i32;
    let in_proc = seen.in_proc.as_ref().expect("unix_peercred gives every peer's pid");
    let mut numbers = [0; 5];
    for ((number, read), kind) in numbers.iter_mut().zip(in_proc).zip(IN_PROC) {
        *number = match read {
            Ok(inode) => *inode,
            Err(e) if e.raw_os_error().is_some_and(refusal) => {
                return left_out(
                    whole,
                    &format!("this process may not read the peer's {kind} namespace: {e}"),
                );
            }
            Err(e) => panic!("/proc gave no {kind} namespace of the peer: {e}"),
        };
    }
    let [user, pid, pid_for_children, time, time_for_children] = numbers;
    let took = refused == 0;
    if !took {
        let why = format!(
            "unshare gave the peer no namespace for its children: {}",
            Errno::from_raw(refused)
        );
        left_out("the namespaces that a peer takes for its children", &why);
    }
    assert_ne!(user, own_ns("user"), "the peer has a user namespace of its own");
    assert_ne!(pid, own_ns("pid"), "the peer has a PID namespace of its own");
    assert_eq!(time, own_ns("time"), "the peer keeps the server's time namespace");
    if took {
        assert_ne!(
            pid_for_children, pid,
            "the peer's children have a PID namespace of their own"
        );
        assert_ne!(
            time_for_children, time,
            "the peer's children have a time namespace of their own"
        );
    } else {
        assert_eq!(pid_for_children, pid, "the peer's children have its PID namespace");
        assert_eq!(time_for_children, time, "the peer's children have its time namespace");
    }
    let other = |inode| Ok::<_, Errno>(PeerNamespace { inode, own: false });
    let process = seen
        .process
        .as_ref()
        .expect("unix_peerpidfd gives every peer's process");
    assert_eq!(process.user_ns(), other(user));
    assert_eq!(process.pid_ns(), other(pid));
    assert_eq!(process.pid_for_children_ns(), other(pid_for_children));
    let own = PeerNamespace { inode: time, own: true };
    assert_eq!(process.time_ns(), Ok(own));
    let for_children = PeerNamespace {
        inode: time_for_children,
        own: !took,
    };
    assert_eq!(process.time_for_children_ns(), Ok(for_children));
    let again = seen.again.as_ref().expect("a process to read again");
    let again = again.as_ref().expect("a process that lives is read again");
    assert_eq!(again.id(), process.id());
    assert_eq!(again.user_ns(), other(user));
    assert_eq!(again.pid_ns(), other(pid));
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    assert_eq!(
        seen.cred.map(|c| c.uid),
        Some(uid),
        "its credentials are a local peer's"
    );
}

fn nofile() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for the call.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
    limit
}

fn set_nofile(limit: &libc::rlimit) {
    // SAFETY: a valid rlimit, which the call only reads.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) }, 0);
}

/// A fetch that the kernel refuses sheds its connection, and the connection after it is served. The refusal is
/// `EMFILE` for a process that may open no descriptor (`pidfd_prepare` in `kernel/fork.c`). The test runs in a process
/// of its own, since the limit is the process's and a binary's tests share one.
#[test]
fn a_refused_fetch_sheds_its_connection() {
    const CHILD: &str = "TRUENAS_ROS_PEERPIDFD_REFUSED_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let me = "peer_pidfd::a_refused_fetch_sheds_its_connection";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", me, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "the child failed: {status}");
        return;
    }
    let _alone = serving_alone();
    let open = nofile();
    let served = serve(
        fetching(true, PeerProcessMask::USER_NS),
        |path| {
            let first = queued(path);
            set_nofile(&libc::rlimit { rlim_cur: 0, ..open });
            (first, PathBuf::from(path))
        },
        move |(first, path)| {
            let refused = framed_roundtrips(first, &[b"refused"]);
            set_nofile(&open);
            (refused, framed_roundtrips(queued(&path), &[b"served"]))
        },
    );
    let Some((seen, stats, (refused, after))) = served else {
        return;
    };
    assert!(
        refused.is_err(),
        "the connection whose fetch was refused got {refused:?}"
    );
    assert_eq!(after.unwrap(), [b"served".to_vec()]);
    assert_eq!(stats.shed, 1);
    let [seen] = &seen[..] else {
        panic!("the server saw {seen:?} of one served request");
    };
    assert_eq!(seen.request, b"served");
    assert!(seen.process.is_some());
}
